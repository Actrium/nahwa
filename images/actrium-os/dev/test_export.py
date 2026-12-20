"""Checks for the final delivery boundary. All artifacts are synthetic."""

import gzip
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import build
import export
import verify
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
        export.export(self.source, self.out, None, "ab" * 32, ())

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

    def test_reject_replaced_snapshot_after_readback(self):
        for name in ("inputs.json", preview.QCOW):
            def replace(source, *args, **kwargs):
                file = source / name
                file.rename(source / "old")
                file.write_text("replacement")
            with self.subTest(name=name), patch("export.verify", side_effect=replace):
                with self.assertRaisesRegex(ValueError, "verified snapshot changed"):
                    self.publish()
                self.assertFalse(self.out.exists())

    def test_reject_changed_bytes_during_pack(self):
        pack = export.pack
        for name in ("runtime/manifest.json", preview.QCOW):
            def changed(source, assets):
                (source / name).write_text("replacement")
                pack(source, assets)
            with self.subTest(name=name), patch("export.verify"), patch("export.pack", changed):
                with self.assertRaisesRegex(ValueError, "changed"):
                    self.publish()
                self.assertFalse(self.out.exists())

    def test_compact_build_checks_original_before_publication(self):
        raw = self.source / preview.IMAGE
        raw.write_bytes(b"original")
        with patch("export.verify") as readback, patch("export.check_original") as compare:
            def reject(source, verified, original):
                self.assertEqual(raw, original)
                self.assertNotEqual(source, self.source)
                self.assertFalse(self.out.exists())
                original.write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "original RAW changed"):
                export.export(self.source, self.out, None, "ab" * 32, (), qualify=reject)
            readback.assert_called_once()
            self.assertTrue(readback.call_args.kwargs["qcow_only"])
            compare.assert_called_once()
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

    def test_initrd_selinux_requires_exact_origin_mode_digest_and_context(self):
        name = "lib/x86_64-linux-gnu/libselinux.so.1"
        data = b"\0/contexts/users/\0/users/\0/seusers\0"
        excluded = (preview.HOME_ROOT, b"restricted-host")
        with patch.dict(preview.SYSTEM_FILES, {"usr/" + name: hashlib.sha256(data).hexdigest()}):
            export.check_early({name: (0o100755, data)}, excluded)
            for other, mode, value in (
                ("usr/" + name, 0o100755, data),
                (name + ".bak", 0o100755, data),
                ("lib/libselinux.so.1", 0o100755, data),
                (name, 0o120777, data),
                (name, 0o40755, b""),
                (name, 0o100777, data),
                (name, 0o104755, data),
                (name, 0o100644, data),
                (name, 0o100755, b"replacement"),
                (name, 0o100755, data + b"changed"),
            ):
                with self.subTest(path=other, mode=mode), self.assertRaises(ValueError):
                    export.check_early({other: (mode, value)}, excluded)
        for extra in (
            b"/UsErs/hidden",
            b"/prefix/contexts/users/\0",
            b"RESTRICTED-HOST",
            b"\n-----BEGIN " + b"PRIVATE KEY-----\n",
            b"ssh-ed25519 " + b"Q" * 60,
        ):
            payload = data + extra
            with patch.dict(preview.SYSTEM_FILES, {"usr/" + name: hashlib.sha256(payload).hexdigest()}):
                with self.assertRaises(ValueError) as err:
                    export.check_early({name: (0o100755, payload)}, excluded)
                self.assertNotIn(extra.decode(), str(err.exception))

    def test_build_and_readback_scan_the_actual_archive(self):
        def entry(name, payload=b"", links=1):
            fields = (1, 0o100755, 0, 0, links, 0, len(payload), 0, 0, 0, 0, len(name) + 1, 0)
            header = b"070701" + b"".join(b"%08x" % value for value in fields) + name + b"\0"
            return header + bytes(-len(header) % 4) + payload + bytes(-len(payload) % 4)

        trailer = entry(b"TRAILER!!!")
        unsafe = entry(b"init", b"restricted-host") + trailer
        tree, path = self.base / "tree", self.base / "early.gz"
        tree.mkdir()
        with patch("build.run") as cpio:
            cpio.return_value.stdout = unsafe
            with self.assertRaisesRegex(ValueError, "sensitive"):
                build.archive(tree, path, needles=(b"restricted-host",))
        self.assertFalse(path.exists())
        path.write_bytes(gzip.compress(unsafe))
        with self.assertRaisesRegex(ValueError, "sensitive"):
            verify.check_initrd(path, self.source, {}, needles=(b"restricted-host",))
        with self.assertRaises(ValueError):
            verify.init_entries(entry(b"init", b"boot", links=2) + trailer)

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
        for i, (name, path) in enumerate(preview.HOST_ROLES.items(), start=1):
            os_files[path] = inputs["source_pins"][name] = str(i) * 64
        os_files[preview.PROVISION] = inputs["source_pins"]["nahwa-provision"] = "ef" * 32
        write("release.json", {})
        write("runtime/manifest.json", {})
        work = self.base / "work"
        tree = work / "root"
        tree.mkdir(parents=True)
        sensitive = tree / "unrelated"
        with patch("export.readback"), patch("export.init_entries", return_value={}):
            def verify():
                write("inputs.json", inputs)
                export.verify(self.source, None, work, needles=(b"private-marker",))

            self.assertEqual(len(export.COMPONENTS), 9)
            verify()
            inputs["runtime"] = "cd" * 32
            with self.assertRaisesRegex(ValueError, "Runtime pin"):
                verify()
            inputs["runtime"] = "ab" * 32
            for name in ("actr-manager", "actr-cli", "runtime-update"):
                with self.subTest(name=name), patch.dict(inputs["source_pins"], {name: "cd" * 32}):
                    with self.assertRaisesRegex(ValueError, "inventory"):
                        verify()
            for name, path in {**preview.HOST_ROLES, "nahwa-provision": preview.PROVISION}.items():
                saved = os_files[path]
                os_files[path] = "cd" * 32
                with self.subTest(role=name), self.assertRaisesRegex(ValueError, "executable"):
                    verify()
                os_files[path] = inputs["source_pins"][name] = inputs["runtime"]
                with self.subTest(role=name), self.assertRaisesRegex(ValueError, "distinct"):
                    verify()
                os_files[path] = inputs["source_pins"][name] = saved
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
            {"kernel": "6.8.0-151-generic", "os": {"opt/actr/agent/actr": "aa" * 32}}
        )


if __name__ == "__main__":
    unittest.main()
