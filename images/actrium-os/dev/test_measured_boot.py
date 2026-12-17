"""Synthetic PE layout, payload substitution and signed reference tests."""
import hashlib
import struct
import tempfile
import unittest
from pathlib import Path
from build import boot_reference


class MeasuredBoot(unittest.TestCase):
    def test_unsigned_pe_profile(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            efi = root / "BOOTX64.EFI"
            data = bytearray(3072)
            data[:2] = b"MZ"
            struct.pack_into("<I", data, 60, 64)
            struct.pack_into("<4sHH", data, 64, b"PE\0\0", 0x8664, 3)
            struct.pack_into("<H", data, 84, 240)
            struct.pack_into("<H", data, 88, 523)
            struct.pack_into("<I", data, 148, 512)
            struct.pack_into("<I", data, 196, 16)
            for i, (section, file) in enumerate(((b".linux", "vmlinuz"),
                                                  (b".initrd", "initramfs.cpio.gz"),
                                                  (b".cmdline", "cmdline.txt"))):
                offset = [512, 2048, 2560][i]
                payload = section
                if not i:
                    kernel = bytearray(data[:512])
                    struct.pack_into("<H", kernel, 70, 1)
                    struct.pack_into("<II", kernel, 232, 1024, 8)
                    struct.pack_into("<8sIIII", kernel, 328, b".text", 512, 0, 512, 512)
                    payload = bytes(kernel) + bytes(512) + b"testcert"
                size = 1536 if i == 0 else 512
                struct.pack_into("<8sIIII", data, 328+i*40, section, len(payload), 0, size, offset)
                data[offset:offset+len(payload)] = payload
                (root / file).write_bytes(payload)
            efi.write_bytes(data)
            ref = boot_reference(root)
            expected = hashlib.sha384(data[:152] + data[156:232] + data[240:]).hexdigest()
            self.assertEqual(ref["pe_sha384"], expected)
            self.assertEqual(ref["initrd_sha384"], hashlib.sha384(b".initrd").hexdigest())
            self.assertEqual(ref["load_options_sha384"],
                             hashlib.sha384((".cmdline" + chr(0)).encode("utf-16le")).hexdigest())
            k = (root / "vmlinuz").read_bytes()
            self.assertEqual(ref["kernel_pe_sha384"], hashlib.sha384(k[:152]+k[156:232]+k[240:1024]).hexdigest())
            for offset in (232, 236, 348, 512, 2048, 2560):
                changed = bytearray(data)
                changed[offset] ^= 1
                efi.write_bytes(changed)
                with self.subTest(offset=offset), self.assertRaises(ValueError):
                    boot_reference(root)
            data[152] ^= 1
            efi.write_bytes(data)
            self.assertEqual(boot_reference(root)["pe_sha384"], expected)
            self.assertNotEqual(boot_reference(root)["uki_sha256"], ref["uki_sha256"])
