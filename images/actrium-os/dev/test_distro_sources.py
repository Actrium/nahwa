"""Synthetic package and mirror inputs. No system packages or signing material."""
import io
import lzma
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import distro_sources as ds


class Sources(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def test_exact_static_sources_with_epochs(self):
        entry = {
            "Package": "tool-bin", "Version": "3+b1", "Source": "tool (3)",
            "Built-Using": "alpha (= 2:3-1),\n beta (= 5.0~rc1)",
            "Static-Built-Using": "alpha (= 2:3-1)",
        }
        self.assertEqual(ds.requirements(entry), [("tool", "3"), ("alpha", "2:3-1"), ("beta", "5.0~rc1")])
        entry["Built-Using"] = "alpha (>= 1)"
        with self.assertRaises(ValueError):
            ds.requirements(entry)

    def test_signed_index_checks_both_size_and_digest(self):
        raw = b"Package: sample\nVersion: 3\n\n"
        index = self.root / "Packages.xz"
        payload = lzma.compress(raw)
        index.write_bytes(payload)
        for digest, length in [(ds.sha(payload), len(payload) + 1), ("a" * 64, len(payload))]:
            with self.assertRaises(ValueError):
                list(ds.index(index, (digest, length), {"sample"}))
        result = list(ds.index(index, (ds.sha(payload), len(payload)), {"sample"}))
        self.assertEqual(result, [{"Package": "sample", "Version": "3"}])

    def test_metadata_rejects_duplicate_keys_and_untrusted_paths(self):
        with self.assertRaises(ValueError):
            ds.fields(b"Package: one\npackage: other\n")
        for path in ("../other", "pool/main/../file", "/pool/main/a", "pool/main/a/%2F", "pool/main/./other"):
            with self.assertRaises(ValueError):
                ds.pool(path)

    def test_missing_or_conflicting_material_fails_closed(self):
        row = {"Package": "example", "Version": "1", "Directory": "pool/main/e/example",
               "Files": "ignored 6 example_1.dsc\nignored 7 example_1.orig.tar.xz"}
        dsc = f"{'0' * 64} 6 example_1.dsc"
        tar = f"{'1' * 64} 7 example_1.orig.tar.xz"
        for files in (dsc, tar, dsc + "\n" + tar + "\n" + tar):
            with self.assertRaises(ValueError):
                ds.source_files({**row, "Checksums-Sha256": files})
        complete = ds.source_files({**row, "Checksums-Sha256": dsc + "\n" + tar})
        self.assertEqual(len(complete), 2)
        with self.assertRaises(ValueError):
            ds.merge({"example": 1}, "example", 2)
        row["Files"] += "\nignored 7 extra.diff.gz"
        with self.assertRaises(ValueError):
            ds.source_files({**row, "Checksums-Sha256": dsc + "\n" + tar})

    def test_missing_file_and_symlink_never_accepted(self):
        path = self.root / "sample"
        data = b"sample"
        allowed = ds.sha(data), len(data)
        with self.assertRaises(OSError):
            ds.check(path, allowed)
        alt = self.root / "other"
        alt.write_bytes(data)
        path.symlink_to(alt)
        with self.assertRaises(ValueError):
            ds.check(path, allowed)
        path.unlink()
        path.write_bytes(data)
        out = io.BytesIO()
        ds.check(path, allowed, out)
        self.assertEqual(out.getvalue(), data)
        path.write_bytes(b"edited")
        with self.assertRaises(ValueError):
            ds.check(path, allowed)

    def test_signature_failure_before_reading_index(self):
        key = self.root / "key.gpg"
        key.write_bytes(b"synthetic")
        meta = self.root / "dists/noble/InRelease"
        meta.parent.mkdir(parents=True)
        meta.write_bytes(b"untrusted")
        with patch("subprocess.run") as gpg:
            gpg.return_value.returncode = 1
            with self.assertRaises(ValueError):
                ds.authenticate(self.root, "noble", key, ds.sha(key.read_bytes()))
            gpg.assert_called_once()

    def test_inventory_cannot_drop_kernel_or_alias_an_architecture(self):
        with self.assertRaises(ValueError):
            ds.inventory("linux-image-test:arm64 1 amd64\n")
        with self.assertRaises(ValueError):
            ds.inventory("one 1 amd64\none 2 amd64\n")
        with self.assertRaises(ValueError):
            ds.activate_tools({}, "6.8.0-1-generic")

    def test_alias_resolution_flattens_only_known_notice_targets(self):
        docs = {"real": b"notice"}
        ds.resolve(docs, {"alias": "real"})
        self.assertEqual(docs["alias"], b"notice")
        for links in ({"alias": "real"}, {"other": "missing"}, {"a": "b", "b": "a"}):
            with self.assertRaises(ValueError):
                ds.resolve(docs, links)

    def test_release_digest_and_package_hashes_are_bound(self):
        conf = {"mkosi": {"kernel": "6.8.0-1-generic"}}
        raw = ds.encode(conf)
        sums = (ds.sha(raw) + "  inputs.json\n").encode()
        approved = ds.encode({"checksums": ds.sha(sums)})
        (self.root / "SHA256SUMS").write_bytes(sums)
        (self.root / "inputs.json").write_bytes(raw)
        (self.root / "release.json").write_bytes(approved)
        self.assertEqual(ds.release_inputs(self.root, ds.sha(approved))[2], conf)
        for name in ("inputs.json", "SHA256SUMS", "release.json"):
            path = self.root / name
            valid = path.read_bytes()
            path.write_bytes(valid + b" ")
            with self.assertRaises(ValueError):
                ds.release_inputs(self.root, ds.sha(approved))
            path.write_bytes(valid)

    def test_export_rejects_plan_drift_partial_or_replaced_source(self):
        src = self.root / "mirror"
        entry = ds.asset("pool/main/a/aa/aa.tar.xz", ds.sha(b"original"), 8)
        report = {"missing": [], "files": [entry]}
        args = SimpleNamespace(output=self.root / "new", archive=src, sources=src,
                               release=src, historical=[], plan_sha256=ds.sha(ds.encode(report)))
        file = src / entry["path"]
        file.parent.mkdir(parents=True)
        with patch.object(ds, "copyright_files", return_value={"notice": b"sample"}):
            with self.assertRaises(ValueError):
                ds.export(args, {**report, "unexpected": True})
            with self.assertRaises(OSError):
                ds.export(args, report)
            file.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                ds.export(args, report)
            self.assertEqual(list(self.root.iterdir()), [src])
            file.write_bytes(b"original")
            ds.export(args, report)
            self.assertEqual((args.output / entry["path"]).read_bytes(), b"original")
            self.assertEqual((args.output / "notice").read_bytes(), b"sample")
            self.assertIn(args.plan_sha256, (args.output / "SHA256SUMS").read_text())
            with self.assertRaises(ValueError):
                ds.export(args, report)


if __name__ == "__main__":
    unittest.main()
