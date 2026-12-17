"""Generate tiny audit fixtures locally. No imported image, keys or captured results."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import library_inventory as audit


def elf(name, needed=(), data="same"):
    return dict(abi=audit.ABI, soname=name, interpreter=None, needed=list(needed),
                requires={}, provides=[], custom_search=False,
                sha256=hashlib.sha256((name + data).encode()).hexdigest())


class InventoryTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.tmp = Path(d.name).resolve()
        self.host = self.tmp / "os"
        self.guest = self.tmp / "guest"
        self.entries = {}
        for root in [self.host, self.guest]:
            for name in [audit.LOADER, "libc.so.6", "libz.so.1"]:
                obj = elf(name, ["libc.so.6"] if name == "libz.so.1" else [])
                if name == "libc.so.6":
                    obj["provides"] = ["GLIBC_2.34"]
                elif name == "libz.so.1":
                    obj["requires"] = {"libc.so.6": ["GLIBC_2.34"]}
                self.put(root / audit.LIB / name, obj)
            self.put(root / "usr/bin/app", dict(elf("app", ["libz.so.1"]), soname=None,
                                               interpreter="/lib64/" + audit.LOADER))
            (root / "lib64").symlink_to("/" + audit.LIB)
        self.args = SimpleNamespace(os_root=self.host, os_image=None, guest_root=self.guest,
                                    guest_image=None, entry=["usr/bin/app"], retain=[],
                                    manifest=self.tmp / "output", contract=None, strict=False)

    def put(self, path, obj):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(obj["sha256"].encode())
        self.entries[path] = obj

    def run_audit(self):
        with patch.object(audit, "inspect_elf", side_effect=lambda f: self.entries[Path(f.name)]):
            return audit.audit(self.args)

    def test_parse_versions_and_reject_unsafe_names(self):
        fields = audit.metadata("""
        [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]
        0x01 (NEEDED) Shared library: [libc.so.6]
        0x0e (SONAME) Library soname: [libz.so.1]
        0x1d (RUNPATH) Library runpath: [$ORIGIN]
Version definition section '.gnu.version_d' contains 1 entry:
  0: Rev: 1  Flags: none Index: 2 Cnt: 1 Name: ZLIB_1.2.2
Version needs section '.gnu.version_r' contains 1 entry:
  0: Version: 1 File: libc.so.6 Cnt: 1
  0x10: Name: GLIBC_2.34 Flags: none Version: 3
""".splitlines())
        self.assertEqual(fields["soname"], "libz.so.1")
        self.assertTrue(fields["custom_search"])
        self.assertEqual(fields["requires"], {"libc.so.6": ["GLIBC_2.34"]})
        self.assertEqual(fields["provides"], ["ZLIB_1.2.2"])
        with self.assertRaises(ValueError):
            audit.metadata([" (NEEDED) Shared library: [../foreign.so]"])
        with self.assertRaises(ValueError):
            audit.metadata(["  0x6fffffff (VERNEEDNUM) 1"])

    def test_deterministic_inventory_tracks_actual_artifact_lengths(self):
        self.args.os_image = self.tmp / "os.img"
        self.args.os_image.write_bytes(b"compressed")
        first = self.run_audit()
        raw = self.args.manifest.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), first["manifest_sha256"])
        self.assertNotIn(str(self.tmp).encode(), raw)
        self.assertEqual(first["os"]["image_bytes"], 10)
        self.assertEqual(first["closure_count"], 4)
        self.assertEqual(first["review_bytes"], 64)
        self.assertEqual(first["review_count"], 1)
        self.assertNotIn("image_bytes", first["guest"])
        self.assertEqual(json.loads(raw)["comparison"]["libc.so.6"], "retain")
        with self.assertRaises(FileExistsError):
            self.run_audit()
        self.args.manifest = None
        self.assertEqual(self.run_audit(), first)
        self.args.guest_root = None
        self.assertNotIn("review_count", self.run_audit())

    def test_changed_closure_or_dynamic_load_never_becomes_a_candidate(self):
        self.args.manifest = None
        self.args.retain = [audit.LIB + "libz.so.1"]
        self.assertEqual(self.run_audit()["review_count"], 0)
        self.args.retain = []
        for root, name, field, wrong in [
            (self.guest, "libz.so.1", "sha256", "a" * 64),
            (self.guest, "libz.so.1", "soname", "libother.so.1"),
            (self.host, "libc.so.6", "provides", []),
            (self.host, "libc.so.6", "sha256", "b" * 64),
            (self.host, audit.LOADER, "sha256", "a" * 64),
            (self.guest, "libz.so.1", "abi", "ELF64-LE-183"),
            (self.guest, "libz.so.1", "custom_search", True),
        ]:
            with self.subTest(name=name, field=field), patch.dict(
                self.entries[root / audit.LIB / name], {field: wrong}
            ):
                self.assertEqual(self.run_audit()["review_count"], 0)
        self.put(self.guest / "plugins/libz.so.1", elf("libz.so.1"))
        self.assertEqual(self.run_audit()["review_count"], 0)

    def test_reject_link_escape_cycle_or_unexpected_path(self):
        for target in ["../escape", "/lib64"]:
            with self.assertRaises(ValueError):
                audit.resolve("lib64/libz.so.1", {"lib64": target})
        self.args.manifest = self.host / "report"
        with self.assertRaises(ValueError):
            self.run_audit()
        self.args.manifest = None
        self.args.entry = ["not/a/real/elf"]
        with self.assertRaises(ValueError):
            self.run_audit()

    def test_hard_links_count_once_but_cannot_be_pruned(self):
        obj = self.guest / audit.LIB / "libz.so.1"
        link = self.guest / "other"
        os.link(obj, link)
        self.entries[link] = self.entries[obj]
        report = self.run_audit()
        self.assertEqual(report["guest"]["elf_bytes"], 4 * 64)
        self.assertEqual(report["review_count"], 0)

    def test_missing_link_or_redirected_loader_blocks_the_workload_closure(self):
        self.args.manifest = None
        self.args.strict = True
        source = self.guest / audit.LIB / "libz.so.1"
        real = source.with_name("libz.so.1.1")
        source.rename(real)
        self.entries[real] = self.entries.pop(source)
        with self.assertRaises(ValueError):
            self.run_audit()
        source.symlink_to(real.name)
        self.assertEqual(self.run_audit()["review_count"], 1)
        self.entries[self.guest / "usr/bin/app"]["interpreter"] = "/" + audit.LIB + "libz.so.1"
        with self.assertRaises(ValueError):
            self.run_audit()
        self.args.strict = False
        self.assertEqual(self.run_audit()["closure_issues"], 1)
        self.assertEqual(self.run_audit()["review_count"], 0)

    def test_same_name_with_an_unexpected_provider_fails_strict_inspection(self):
        self.args.manifest = None
        self.args.strict = True
        self.put(self.guest / "private/libz.so.1", elf("libz.so.1", data="different"))
        with self.assertRaises(ValueError):
            self.run_audit()
        self.args.strict = False
        self.assertEqual(self.run_audit()["review_count"], 0)

    def test_driver_contract_rejects_missing_duplicate_and_changed_soname(self):
        self.args.contract = self.tmp / "contract.toml"
        links = [f"libdevice{i}.so.1" for i in range(7)]
        self.args.contract.write_text(
            "[nvidia]\ndriver=\"1.2.3\"\ndriver_sonames=" + json.dumps(links))
        for name in links:
            obj = self.host / audit.LIB / name
            target = obj.with_name(name + ".2.3")
            self.put(target, elf(name))
            obj.symlink_to(target.name)
        self.assertEqual(self.run_audit()["driver_count"], 7)
        self.args.manifest = None
        with patch.dict(self.entries[target], {"soname": "libother.so.1"}):
            with self.assertRaises(ValueError):
                self.run_audit()
        obj.unlink()
        with self.assertRaises(ValueError):
            self.run_audit()
        obj.symlink_to(target.name)
        self.put(self.host / "plugins" / name, elf(name))
        with self.assertRaises(ValueError):
            self.run_audit()

    @unittest.skipUnless(sys.platform == "linux" and Path("/usr/bin/readelf").is_file(),
                         "requires GNU readelf on Linux")
    def test_readelf_inspects_an_actual_image_object_without_execution(self):
        path = self.tmp / "probe"
        shutil.copyfile("/usr/bin/true", path)
        path.chmod(0o600)
        with path.open("rb") as f:
            obj = audit.inspect_elf(f)
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), obj["sha256"])
        self.assertTrue(obj["interpreter"])
        self.assertIn("libc.so.6", obj["needed"])
        self.assertIn("libc.so.6", obj["requires"])


if __name__ == "__main__":
    unittest.main()
