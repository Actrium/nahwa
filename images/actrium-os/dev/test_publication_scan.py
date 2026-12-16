"""Synthetic qualification for exact-context exceptions and trimmed catalogs."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import prerelease as review


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class PublicationScan(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.needles = (review.HOME_ROOT, b"example-customer", b"example.vendor")

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def check(self, path):
        review.inspect([path], self.needles, system_root=self.root)

    def test_four_linux_constants_are_file_and_digest_specific(self):
        for name in review.SYSTEM_FILES:
            with self.subTest(name=name):
                data = (b"\0/contexts/users/\0/users/\0/seusers\0" if name.endswith("libselinux.so.1")
                        else b"\0/run/systemd/users/\0/run/systemd/users/%u\0")
                path = self.write(name, data)
                with patch.dict(review.SYSTEM_FILES, {name: sha(data)}):
                    self.check(path)
                    with self.assertRaises(ValueError):
                        self.check(self.write("workload/test", data))
                    path.write_bytes(data + b"altered")
                    with self.assertRaisesRegex(ValueError, "digest"):
                        self.check(path)
                    path.unlink()
                    path.symlink_to(self.write("misc/copy", data))
                    with self.assertRaises(ValueError):
                        self.check(path)

    def test_never_skip_a_complete_file_or_another_exclusion(self):
        name = next(iter(review.SYSTEM_FILES))
        for marker in (b"/UsErs/test/build", b"EXAMPLE-CUSTOMER", b"\n-----BEGIN PRIVATE KEY-----\n",
                       b"/run/systemd/users/private", b"/prefix/run/systemd/users/%u\0"):
            data = b"\0/run/systemd/users/%u\0" + marker
            path = self.write(name, data)
            with patch.dict(review.SYSTEM_FILES, {name: sha(data)}):
                with self.assertRaisesRegex(ValueError, "excluded") as err:
                    self.check(path)
                self.assertNotIn("test/build", str(err.exception))
                self.assertNotIn("EXAMPLE-CUSTOMER", str(err.exception))

    def test_binary_and_link_paths_are_case_insensitive_and_streamed(self):
        for data in (b"/Users/person/build", b"/uSeRs/someone", b"example-CUSTOMER", b"EXAMPLE.VENDOR"):
            path = self.write("binary", b"x" * ((1 << 20) - 3) + data)
            with self.assertRaisesRegex(ValueError, "excluded"):
                self.check(path)
            path.unlink()
            path.symlink_to("target" + data.decode())
            with self.assertRaisesRegex(ValueError, "excluded"):
                self.check(path)
            path.unlink()

    def test_three_catalog_locations_cannot_hide_other_content(self):
        # Only the rebuilt database remains. All other lookups are absent.
        for name in (*review.TRIM, "usr/lib/udev/hwdb.bin"):
            with self.subTest(name=name):
                path = self.write(name, b"display=example.vendor\0EXAMPLE-CUSTOMER")
                with self.assertRaisesRegex(ValueError, "excluded"):
                    self.check(path)
                with self.assertRaises(ValueError):
                    review.verify_catalog(self.root)
                path.unlink()

    def test_changed_database_source_or_tool_fails_closed(self):
        info = self.write("usr/lib/udev/hwdb.d/10-device.hwdb", b"numeric")
        expected = sha(info.name.encode() + b"\0" + hashlib.sha256(b"numeric").digest())
        with patch.object(review, "HWDB_INPUTS", expected):
            review.check_database_inputs(self.root)
            info.write_bytes(b"replacement")
            with self.assertRaisesRegex(ValueError, "inventory"):
                review.check_database_inputs(self.root)
        for filename in ("usr/lib/udev/hwdb.bin", "usr/bin/systemd-hwdb"):
            with self.assertRaisesRegex(ValueError, "digest"):
                review.trusted_payload(self.write(filename, b"other"), sha(b"trusted"))
