"""Exercise capacity arithmetic without writing large disk images."""

import json
import shutil
import subprocess
import uuid
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from build import ESP_BYTES, GIB, MAX_CAPACITY, MIB, MIN_CAPACITY, disk, disk_capacity
from build import state_image
from verify import LABELS, check_empty_state, signed_capacity, standalone_header


def layout(root_bytes):
    parts = []
    offset = MIB
    sizes = (ESP_BYTES, 8192, 4096, root_bytes, GIB)
    for label, length in zip(LABELS, sizes, strict=True):
        parts.append({
            "label": label, "length": length, "start": offset, "end": offset + length,
            "sha256": "ab" * 32,
        })
        offset += length
    return {"capacity": disk_capacity(sizes), "partitions": parts}


class CapacityTests(unittest.TestCase):
    @unittest.skipUnless(all(shutil.which(name) for name in ("mkfs.ext4", "e2fsck", "debugfs")),
                         "requires e2fsprogs")
    def test_factory_state_is_clean_and_cannot_be_reinitialized(self):
        with tempfile.TemporaryDirectory() as folder:
            image = Path(folder) / "state.img"
            state_image(image, uuid.uuid4())
            check_empty_state(image)
            with self.assertRaises(FileExistsError):
                state_image(image, uuid.uuid4())
            subprocess.run(["debugfs", "-w", "-R", "mkdir pool", image], check=True)
            with self.assertRaisesRegex(ValueError, "pre-populated"):
                check_empty_state(image)

    def test_round_only_after_adding_the_esp_and_both_gpt_reservations(self):
        overhead = 2 * MIB + ESP_BYTES + 8192 + 4096 + GIB
        for logical in (MIN_CAPACITY, MIN_CAPACITY + GIB, MAX_CAPACITY):
            exact = logical - overhead
            with self.subTest(logical=logical):
                self.assertEqual(signed_capacity(layout(exact)), logical)
                self.assertEqual(signed_capacity(layout(exact - 4096)), logical)
                if logical == MAX_CAPACITY:
                    with self.assertRaises(ValueError):
                        layout(exact + 4096)
                else:
                    self.assertEqual(signed_capacity(layout(exact + 4096)), logical + GIB)
        self.assertEqual(signed_capacity(layout(12288)), MIN_CAPACITY)

    def test_reject_bad_size_fields_and_invalid_layouts(self):
        for value in (0, -4096, True, 8192.0, "8192", None, 4097, 1 << 128):
            with self.subTest(value=value), self.assertRaises(ValueError):
                disk_capacity([ESP_BYTES, 8192, value, 4096, GIB])
        for sizes in ([4096] * 4, [ESP_BYTES, 4096], [ESP_BYTES] * 5, [ESP_BYTES, 8192, 4096, 12288]):
            with self.subTest(sizes=sizes), self.assertRaises(ValueError):
                disk_capacity(sizes)
        for field, value in (
            ("start", MIB), ("start", True), ("end", 1 << 64),
            ("length", 1.5), ("label", LABELS[0]), ("sha256", "invalid"),
        ):
            altered = layout(12288)
            altered["partitions"][2][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                signed_capacity(altered)

    def test_header_requires_exact_capacity_even_above_the_platform_minimum(self):
        capacity = signed_capacity(layout(MIN_CAPACITY))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.qcow2"
            raw = bytearray(104)
            raw[:8] = b"QFI\xfb\0\0\0\3"
            raw[24:32] = capacity.to_bytes(8, "big")
            path.write_bytes(raw)
            standalone_header(path, capacity)
            for size in (MIN_CAPACITY, capacity + 1, 1 << 63, float(capacity)):
                with self.subTest(size=size), self.assertRaises(ValueError):
                    standalone_header(path, size)

    def test_repart_receives_the_rounded_capacity_and_rejects_drift(self):
        # Simulate a large, nearly full RAW file. Read only the small ESP.
        desc = layout(MIN_CAPACITY)
        parts = [
            {
                "start": item["start"] // 512,
                "size": item["length"] // 512,
                "name": item["label"],
                "type": (
                    "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" if i == 0
                    else "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
                ),
            }
            for i, item in enumerate(desc["partitions"])
        ]
        table = {"label": "gpt", "sectorsize": 512, "partitions": parts}
        sizes = {
            "root.img": MIN_CAPACITY, "runtime.squashfs": 8192,
            "runtime.verity": 4096, "state.img": GIB, "fixture.raw": MIN_CAPACITY + 2 * GIB,
        }

        real_stat = Path.stat

        def metadata(path, **kwargs):
            # Python 3.12 may stat the builder itself during Path.resolve().
            if path.name not in sizes:
                return real_stat(path, **kwargs)
            return SimpleNamespace(
                st_mode=stat.S_IFREG, st_size=sizes[path.name],
                st_blocks=MIN_CAPACITY // 512,
            )

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            with (
                patch.object(Path, "stat", metadata),
                patch.object(Path, "is_file", return_value=True),
                patch.object(Path, "is_symlink", return_value=False),
                patch.object(Path, "open") as stream,
                patch("build.in_tools") as repart,
                patch("build.state_image"),
                patch("build.output", return_value=json.dumps({"partitiontable": table})),
                patch("build.digest", return_value="ab" * 32),
                patch("build.run"),
            ):
                stream.return_value.__enter__.return_value.read.return_value = bytes(MIB)
                items = disk(work, work, work, "fixture.raw", "fixture.qcow2")
                self.assertIn(f"--size={MIN_CAPACITY + 2 * GIB}", repart.call_args.args)
                self.assertIn("--discard=yes", repart.call_args.args)
                self.assertEqual(signed_capacity({**desc, "partitions": items}), MIN_CAPACITY + 2 * GIB)
                sizes["fixture.raw"] = MIN_CAPACITY
                with self.assertRaisesRegex(ValueError, "GPT disk"):
                    disk(work, work, work, "fixture.raw", "fixture.qcow2")
