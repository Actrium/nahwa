"""Exercise disk metadata and gaps with a sparse, synthetic GPT image."""

import os
import struct
import tempfile
import unittest
import uuid
import zlib
from pathlib import Path
from unittest.mock import patch

from disk_integrity import ESP, LINUX, layout_digest, zero_range


class DiskIntegrityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "image.raw"
        self.size = 8 << 20
        last = self.size // 512 - 1
        entries = bytearray(16384)
        self.parts = []
        for index in range(4):
            start = 2048 + 16 * index
            label = f"part{index}"
            struct.pack_into("<16s16sQQQ72s", entries, index * 128, LINUX if index else ESP,
                             uuid.uuid4().bytes_le, start, start + 7, 0, label.encode("utf-16le"))
            self.parts.append(dict(start=start * 512, end=(start + 8) * 512, length=4096, label=label))
        disk = uuid.uuid4().bytes_le
        with self.path.open("wb") as out:
            out.truncate(self.size)
            out.seek(446)
            out.write(bytes.fromhex("00000200eeffffff") + struct.pack("<II", 1, last))
            out.seek(510)
            out.write(b"\x55\xaa")
            for here, other, table in [(1, last, 2), (last, 1, last - 32)]:
                header = bytearray(struct.pack(
                    "<8sIIIIQQQQ16sQIII", b"EFI PART", 65536, 92, 0, 0,
                    here, other, 2048, last - 33, disk, table, 128, 128, zlib.crc32(entries)))
                struct.pack_into("<I", header, 16, zlib.crc32(header))
                out.seek(here * 512)
                out.write(header)
                out.seek(table * 512)
                out.write(entries)

    def check(self):
        return layout_digest(self.path, self.size, self.parts)

    def test_rejects_mbr_headers_arrays_gaps_and_unused_tail(self):
        expected = self.check()
        for pos in (0, 450, 510, 512, 605, 1024, 17408, (1 << 20) - 1,
                    (1 << 20) + 4096, self.size - 33 * 512 - 1, self.size - 1024, self.size - 1):
            with self.subTest(pos=pos), self.path.open("r+b", buffering=0) as f:
                old = os.pread(f.fileno(), 1, pos)
                os.pwrite(f.fileno(), bytes([old[0] ^ 1]), pos)
                with self.assertRaises(ValueError):
                    self.check()
                os.pwrite(f.fileno(), old, pos)
        self.assertEqual(self.check(), expected)

    def test_truncated_disk_and_changed_boundaries(self):
        self.parts[-1]["end"] += 512
        with self.assertRaises(ValueError):
            self.check()
        self.parts[-1]["end"] -= 512
        os.truncate(self.path, self.size - 1)
        with self.assertRaises(ValueError):
            self.check()

    def test_dense_fallback_rejects_nonzero_bytes(self):
        with self.path.open("rb") as f, patch("os.lseek", side_effect=OSError(22, "unsupported")):
            zero_range(f.fileno(), 17408, 1 << 20)
            with self.assertRaises(ValueError):
                zero_range(f.fileno(), 0, 1 << 20)
