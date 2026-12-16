"""Checks for the final delivery boundary. All artifacts are synthetic."""

import gzip
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import export
import prerelease as preview


class ExportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.source = self.base / "candidate"
        self.out = self.base / "output"
        for name in export.METADATA | {preview.QCOW}:
            file = self.source / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(name)

    def publish(self):
        export.export(self.source, self.out, None, None, "ab" * 32, ())

    def test_excludes_aliases_even_for_allowed_filenames(self):
        path = self.source / "inputs.json"
        private = self.base / "private"
        private.write_bytes(b"private")
        for link in (os.link, os.symlink):
            with self.subTest(link=link.__name__), patch("export.verify") as verify:
                path.unlink()
                link(private, path)
                with self.assertRaises(ValueError):
                    self.publish()
                verify.assert_not_called()
                self.assertFalse(self.out.exists())

    def test_cannot_embed_output_in_source(self):
        self.out = self.source / "assets"
        with patch("export.verify") as verify, self.assertRaises(ValueError):
            self.publish()
        verify.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_readback_failure_cannot_create_partial_assets(self):
        with patch("export.readback", side_effect=ValueError("bad release")):
            with self.assertRaisesRegex(ValueError, "bad release"):
                self.publish()
        self.assertFalse(self.out.exists())
        self.assertEqual([self.source], list(self.base.iterdir()))

    def test_rejects_credentials_and_banned_markers_in_early_userspace(self):
        for name, raw in (
            ("other", b"harmless"),
            ("init", b"from=local ssh-ed25519 " + b"A" * 72),
            ("init", b"-----BEGIN OPENSSH " + b"PRIVATE KEY-----\nsample\n"),
            ("modules/00.ko", b"site-specific"),
            ("private/authorized_keys", b"hidden"),
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                export.check_early({name: (0o100644, raw)}, (b"site-specific",))
        export.check_early(
            {"init": (0o100755, b"#!/bin/sh\n"), "modules/01.ko": (0o100644, b"abc")},
            (),
        )

    def test_final_checks_require_approved_binaries_and_clean_payloads(self):
        def write(name, data):
            (self.source / name).write_text(
                json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n"
            )

        init = self.source / "boot/initramfs.cpio.gz"
        init.write_bytes(gzip.compress(b"synthetic"))
        os_files = {path: "ab" * 32 for path in export.OS_COMPONENTS.values()}
        os_files["opt/actr/bin/syd-oci"] = "cd" * 32
        inputs = {
            "os": os_files,
            "runtime": "ab" * 32,
            "source_pins": {name: "ab" * 32 for name in export.COMPONENTS},
        }
        write("release.json", {})
        write("runtime/manifest.json", {})
        work = self.base / "work"
        tree = work / "root"
        tree.mkdir(parents=True)
        sensitive = tree / "unrelated"
        with patch("export.readback"), patch("export.init_entries", return_value={}):
            def verify():
                write("inputs.json", inputs)
                export.verify(self.source, None, None, work, needles=(b"private-marker",))

            self.assertEqual(len(export.COMPONENTS), 7)
            verify()
            inputs["runtime"] = "cd" * 32
            with self.assertRaisesRegex(ValueError, "Runtime pin"):
                verify()
            inputs["runtime"] = "ab" * 32
            inputs["source_pins"]["extra"] = "cd" * 32
            with self.assertRaisesRegex(ValueError, "inventory"):
                verify()
            del inputs["source_pins"]["extra"]
            os_files["usr/local/bin/nahwa-asp-agent"] = "cd" * 32
            with self.assertRaisesRegex(ValueError, "executable"):
                verify()
            os_files["usr/local/bin/nahwa-asp-agent"] = "ab" * 32
            sensitive.write_bytes(b"A" * (2**20 - 6) + b"ssh-ed25519 " + b"A" * 70)
            with self.assertRaisesRegex(ValueError, "SSH"):
                verify()
            sensitive.unlink()
            (self.source / preview.QCOW).write_bytes(b"private-marker")
            with self.assertRaisesRegex(ValueError, "excluded"):
                verify()

    def test_approved_inventory_does_not_accept_site_data(self):
        for value in (
            {"work": "/home/operator/build"},
            {"nested": ["./state/../file"]},
            {"key": "ssh-rsa " + "A" * 250},
            {"remote": "https://host.invalid"},
            {"nested": {"token": "value"}},
            {"host": ".".join(map(str, (198, 51, 100, 5)))},
            {"volume": "C:\\projects\\machine"},
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                export.check_metadata(value)
        export.check_metadata(
            {"kernel": "6.8.0-151-generic", "os": {"usr/local/bin/nahwa-asp-agent": "aa" * 32}}
        )


if __name__ == "__main__":
    unittest.main()
