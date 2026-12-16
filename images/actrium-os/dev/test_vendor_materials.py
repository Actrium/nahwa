"""Synthetic tests for offline accelerator distribution material."""
import hashlib
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import vendor_materials as vm


def stream(entries):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        for path, value in entries:
            member = tarfile.TarInfo(path)
            if value is None:
                member.type = tarfile.SYMTYPE
                member.linkname = "/outside"
                tar.addfile(member)
            else:
                member.size = len(value)
                tar.addfile(member, io.BytesIO(value))
    data.seek(0)
    return data


class Materials(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def write(self, name, value=b"component"):
        file = self.root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(value)
        file.chmod(0o644)
        return file

    def test_input_authentication_precedes_extraction(self):
        sample = self.write("sample")
        digest = hashlib.sha256(sample.read_bytes()).hexdigest()
        with vm.verified(sample, digest) as f:
            self.assertEqual(f.read(), b"component")
        with self.assertRaises(ValueError):
            with vm.verified(sample, digest) as f:
                sample.write_bytes(b"replacement")
        with self.assertRaises(ValueError):
            with vm.verified(sample, digest):
                self.fail("untrusted source")
        (self.root / "alias").symlink_to(sample)
        with self.assertRaises(ValueError):
            with vm.verified(self.root / "alias", digest):
                self.fail("followed link")

    def test_license_and_installed_bytes_are_both_required(self):
        expected = {"usr/bin/tool": "tool", "copyright": None}
        path = self.write("tool")
        items = [("./usr/bin/tool", b"component"), ("./copyright", b"license")]
        records = {}
        self.assertEqual(vm.compare(stream(items), self.root, expected, records), b"license")
        self.assertEqual(records["tool"], vm.sha(b"component"))
        for entries in (
            items[:1], items[1:], items + items[:1],
            [("usr/bin/tool", None), items[1]], [items[0], ("copyright", b"")],
            [("../usr/bin/tool", b"component"), items[1]],
        ):
            with self.assertRaises(ValueError):
                vm.compare(stream(entries), self.root, expected, {})
        path.write_bytes(b"altered")
        with self.assertRaises(ValueError):
            vm.compare(stream(items), self.root, expected, {})
        path.write_bytes(b"component")
        os.link(path, self.root / "other")
        with self.assertRaises(ValueError):
            vm.compare(stream(items), self.root, expected, {})

    def test_all_driver_aliases_and_auxiliary_payloads(self):
        mapping = vm.driver_map()
        self.assertEqual(len(vm.DRIVER_MOUNTS), 8)
        self.assertEqual(len(mapping), 13)
        self.assertIn(f"libnvidia-pkcs11-openssl3.so.{vm.DRIVER}", mapping)
        self.assertIn(f"libnvidia-allocator.so.{vm.DRIVER}", mapping)
        self.assertIn("firmware/gsp_ga10x.bin", mapping)
        for name in vm.DRIVER_NAMES:
            real = vm.driver_file(name)
            path = self.write(f"{vm.LIB}/{real}")
            if name != real:
                (path.parent / name).symlink_to(real)
        vm.aliases(self.root)
        bad = self.root / vm.LIB / "libcuda.so.1"
        bad.unlink()
        bad.symlink_to("/outside")
        with self.assertRaises(ValueError):
            vm.aliases(self.root)

    def test_source_archive_must_have_canonical_complete_members(self):
        body = [("pkg/a", b"original"), ("pkg/COPYING", b"terms")]
        required = {"a", "COPYING"}
        self.assertEqual(vm.source_members(stream(body), "pkg", required)["COPYING"], b"terms")
        for items in (
            body[:-1], body + body, body + [("outside", b"content")],
            body + [("pkg/path/../file", b"content")], body + [("pkg/file", None)],
        ):
            with self.assertRaises(ValueError):
                vm.source_members(stream(items), "pkg", required)

    def test_module_signature_header_and_unsigned_content(self):
        content = b"kernel"
        cms = b"signature"
        trailer = b"\x00\x00\x02" + bytes(5) + len(cms).to_bytes(4, "big")
        signed = content + cms + trailer + vm.MAGIC
        self.assertEqual(vm.module_parts(signed), (content, cms))
        for malformed in (content, signed[:-1], signed.replace(trailer, bytes(12)),
                          signed.replace(trailer, b"\xff" + trailer[1:])):
            with self.assertRaises(ValueError):
                vm.module_parts(malformed)

    def test_linked_library_notices_are_pinned_separately(self):
        out = self.root / "dest"
        out.mkdir()
        with patch.object(vm, "SUPPLEMENTAL", {"notice": vm.sha(b"original")}), \
                patch.object(vm, "SOURCES", {}):
            with self.assertRaises(FileNotFoundError):
                vm.sources(self.root, out)
            self.write("notice", b"replacement")
            with self.assertRaises(ValueError):
                vm.sources(self.root, out)
            self.write("notice", b"original")
            vm.sources(self.root, out)
            self.assertEqual((out / "notice").read_bytes(), b"original")

    def test_no_export_on_failure_or_overwrite(self):
        output = self.root / "out"
        with patch.object(vm, "prepare", side_effect=ValueError("rejected")):
            with self.assertRaises(ValueError):
                vm.export(None, output)
        self.assertFalse(output.exists())
        self.write("out/existing")
        with self.assertRaises(ValueError):
            vm.export(None, output)
        self.assertEqual((output / "existing").read_bytes(), b"component")


if __name__ == "__main__":
    unittest.main()
