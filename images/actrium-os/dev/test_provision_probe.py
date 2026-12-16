"""Verify synthetic provisioning fixtures and the networkless QEMU harness."""

import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

import provision_media as media
import provision_probe as probe
from build import sign
from stage import digest, document


class ProbeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_verdict_requires_boot_evidence_and_explicit_network_off(self):
        evidence = [
            "secureboot: Secure boot enabled", "ACTRIUM_VERITY_OK", "ACTRIUM_NO_TDX",
            "ACTRIUM_OS_READY prerelease admission=none", "multi-user.target",
        ]
        for expected in ("prepared", "resumed", "denied", "prepared-storage-offline"):
            marker = f"ACTRIUM_PROVISIONED state={expected} network=off\r\n"
            text = "\n".join(evidence) + "\n"
            self.assertFalse(probe.check(text, expected))
            self.assertTrue(probe.check(text + marker, expected))
            for field in evidence[:-1]:
                with self.subTest(missing=field), self.assertRaises(ValueError):
                    probe.check(text.replace(field, "") + marker, expected)
            for bad in (marker.replace("network=off", "network=on"), marker.replace(expected, "enrolled"),
                        marker + "ACTRIUM_BOOT_REJECTED", marker + "Kernel panic"):
                with self.assertRaises(ValueError):
                    probe.check(text + bad, expected)

    def test_never_launch_privileged_qemu(self):
        with patch.object(os, "geteuid", return_value=0), patch.object(subprocess, "Popen") as process:
            with self.assertRaisesRegex(ValueError, "unprivileged"):
                probe.boot_once(self.root / "work", None, None, "prepared")
            process.assert_not_called()

    def test_guest_may_write_only_the_disposable_data_volume(self):
        with patch.object(probe.boot, "prepare", return_value=["qemu", "-nic", "none"]) as prepare:
            cmd = probe.command(self.root, self.root / "config.raw", self.root / "data.raw")
        args = prepare.call_args.args[0]
        self.assertTrue(args.qcow2 and args.prerelease)
        self.assertEqual(args.secure_vars, Path("/inputs/enrolled.fd"))
        self.assertEqual(cmd[-2:], ["-nic", "none"])
        drives = [cmd[i + 1] for i, word in enumerate(cmd) if word == "-drive"]
        self.assertEqual(len(drives), 2)
        self.assertIn("id=config,format=raw,readonly=on", drives[0])
        self.assertIn("id=data,format=raw,readonly=off", drives[1])
        self.assertNotIn("snapshot=on", drives[1])
        self.assertNotIn("-netdev", cmd)

    def test_missing_disk_keeps_only_readonly_config_and_no_network(self):
        with patch.object(probe.boot, "prepare", return_value=["qemu", "-nic", "none"]):
            cmd = probe.command(self.root, self.root / "config.raw", None)
        self.assertEqual(cmd[-2:], ["-nic", "none"])
        self.assertNotIn("-netdev", cmd)
        self.assertEqual(cmd.count("-drive"), 1)
        self.assertIn("id=config,format=raw,readonly=on", cmd[cmd.index("-drive") + 1])
        self.assertFalse(any("drive=data" in arg for arg in cmd))
        config = {"device": "config", "stats": {"wr_bytes": 0, "wr_operations": 0}}
        offline = "prepared-storage-offline"
        probe.check_writes([config], offline, attached=False)
        for invalid in ([], [config, config], [config, dict(config, device="data")],
                        [dict(config, stats={"wr_bytes": 0, "wr_operations": 1})]):
            with self.assertRaises(ValueError):
                probe.check_writes(invalid, offline, attached=False)
        with self.assertRaises(ValueError):
            probe.check_writes([config], "prepared", attached=False)

    def test_denial_and_offline_require_zero_qmp_writes_and_discards(self):
        clean = {"wr_bytes": 0, "wr_operations": 0}
        row = {"device": "data", "stats": clean}
        for state in ("denied", "prepared-storage-offline"):
            probe.check_writes([row], state)
            for invalid in ([], [row, row], [dict(row, device="os")]):
                with self.assertRaises(ValueError):
                    probe.check_writes(invalid, state)
            for field in ("wr_bytes", "wr_operations", "unmap_bytes", "unmap_operations",
                          "failed_wr_operations", "invalid_wr_operations",
                          "failed_unmap_operations", "invalid_unmap_operations"):
                with self.subTest(state=state, field=field), self.assertRaises(ValueError):
                    probe.check_writes([dict(row, stats={**clean, field: 1})], state)
        with self.assertRaises(ValueError):
            probe.check_writes([row], "prepared")

    def test_resume_preserves_disk_and_denial_detects_mutations(self):
        images = self.root / "images"
        images.mkdir()
        for name in {name for pair in probe.CASES.values() for name in pair if name}:
            item = images / (name + ".raw")
            with item.open("xb") as out:
                data = {"empty", "occupied", "replaced", "unformatted"}
                out.truncate(512 if name in data else 4 * probe.MIB)
            item.chmod(0o444)
        observations = []

        def boot_once(work, config, disk, expected):
            observations.append((config.name, expected, disk is not None))
            if expected == "resumed":
                self.assertEqual(disk.read_bytes(), b"x" * 512)
            elif expected == "prepared":
                disk.write_bytes(b"x" * 512)

        def copy(*cmd):
            shutil.copyfile(*cmd[-2:])

        with patch.object(probe, "DISK_BYTES", 512), patch.object(probe, "run", copy):
            with patch.object(probe, "boot_once", boot_once):
                probe.exercise("resume", self.root, images)
                self.assertEqual(observations, [("valid.raw", "prepared", True),
                                                ("valid.raw", "resumed", True)])
                offline = {"occupied", "replaced", "missing", "no-volume", "unformatted", "low-space"}
                denied = {"expired", "bad-signature", "wrong-root", "wrong-authority"}
                self.assertEqual(set(probe.CASES), offline | denied | {"resume"})
                for case in offline | denied:
                    probe.exercise(case, self.root, images)
                    config = case if case in denied | {"low-space", "no-volume"} else "valid"
                    state = "denied" if case in denied else "prepared-storage-offline"
                    self.assertEqual(observations[-1], (config + ".raw", state,
                                                        case not in {"missing", "no-volume"}))
            with patch.object(probe, "boot_once", lambda w, c, d, e: d.write_bytes(b"x" * 512)):
                for case in (offline | denied) - {"missing", "no-volume"}:
                    with self.subTest(case=case), self.assertRaisesRegex(ValueError, "modified"):
                        probe.exercise(case, self.root, images)
            self.assertFalse((self.root / "data.raw").exists())

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
    def test_fixture_media_binds_exact_signed_readback_and_no_keys(self):
        key = probe.new_key(self.root / "dev.pem")
        release = self.root / "release"
        release.mkdir()
        readback = self.root / "readback"
        anchor = readback / "root/etc/actrium/runtime.pub"
        anchor.parent.mkdir(parents=True)
        anchor.write_bytes(probe.run("openssl", "pkey", "-in", key, "-pubout"))
        inputs = {"os": {}}
        self.assertEqual(set(probe.TOOLS), media.TOOLS)
        for name, rel in probe.TOOLS.items():
            file = readback / rel
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(name.encode())
            if name == "actr":
                inputs["runtime"] = digest(file)
            else:
                inputs["os"][rel.removeprefix("root/")] = digest(file)
        document(release / "inputs.json", inputs)
        sums = release / "SHA256SUMS"
        sums.write_text(digest(release / "inputs.json") + "  inputs.json\n")
        root = hashlib.sha256(os.urandom(32)).hexdigest()
        desc = release / "release.json"
        document(desc, dict(format=probe.preview.FORMAT, admission="none", checksums=digest(sums),
                            rootfs={"hash": root}))
        sign(self.root, desc)
        rootfs, pins = probe.reviewed_inputs(readback, release, key)
        self.assertEqual(root, rootfs)
        images = self.root / "images"
        images.mkdir(mode=0o700)
        volume = probe.config_images(self.root, images, key, rootfs, pins)
        self.assertNotEqual(volume["filesystem_uuid"], volume["partition_uuid"])
        now = time.time_ns() // 1_000_000
        public = bytes.fromhex(media.public_hex(key))
        self.assertEqual({p.stem for p in images.iterdir()}, {v[0] for v in probe.CASES.values()})
        for item in images.iterdir():
            raw = item.read_bytes()
            self.assertFalse(b"PRIVATE KEY" in raw)
            if item.stem in {"valid", "no-volume", "low-space"}:
                media.verify(raw, public, now, rootfs=rootfs, mode="prepare")
                delegation, length = struct.unpack_from("<II", raw, media.OFFSET + 16)
                offset = media.OFFSET + 24 + delegation + 64
                payload = media.parse(raw[offset:offset + length], 65536)
                observed = payload["volume"]
                if item.stem == "no-volume":
                    self.assertIsNone(observed)
                elif item.stem == "low-space":
                    for key_name in ("filesystem_uuid", "partition_uuid"):
                        self.assertEqual(observed[key_name], volume[key_name])
                    self.assertGreater(observed["free_bytes"], probe.PARTITION_BYTES * 9 // 10)
                    self.assertLess(observed["minimum_bytes"], probe.PARTITION_BYTES)
                else:
                    self.assertEqual(observed, volume)
            else:
                with self.subTest(case=item.stem), self.assertRaises(ValueError):
                    media.verify(raw, public, now, rootfs=rootfs, mode="prepare")
        file.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "changed"):
            probe.reviewed_inputs(readback, release, key)
        totals = release / "inputs.json"
        totals.write_bytes(totals.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "source"):
            probe.reviewed_inputs(readback, release, key)

    def test_unformatted_requires_a_matching_gpt_and_an_entirely_blank_partition(self):
        part = uuid.uuid4()
        volume = {"filesystem_uuid": str(uuid.uuid4()), "partition_uuid": str(part)}
        for corrupt in (None, 1040, 2 * probe.MIB - 1, media.SIZE - 512):
            def partition(*cmd):
                self.assertEqual(cmd[0], "sgdisk")
                if cmd[1] == "--clear":
                    raw = media.disk(bytes(1), uuid.uuid4(), part)
                    if corrupt is not None:
                        raw[corrupt] ^= 1
                    cmd[-1].write_bytes(raw)
                else:
                    self.assertEqual(cmd[1], "--verify")

            path = self.root / f"blank-{corrupt}.raw"
            with self.subTest(corrupt=corrupt), patch.object(probe, "run", partition), \
                    patch.object(probe, "DISK_BYTES", media.SIZE), \
                    patch.object(probe, "PARTITION_BYTES", probe.MIB):
                if corrupt is not None:
                    with self.assertRaises(probe.ProbeError):
                        probe.data_image(path, volume, formatted=False)
                else:
                    probe.data_image(path, volume, formatted=False)
                    with self.assertRaises(FileExistsError):
                        probe.data_image(path, volume, formatted=False)

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("mkfs.ext4") and shutil.which("sgdisk"),
                         "Linux GPT and ext4 tools required")
    def test_synthetic_disks_are_partitioned_without_mounting(self):
        volume = {"filesystem_uuid": str(uuid.uuid4()), "partition_uuid": str(uuid.uuid4())}
        for occupied in (None, self.root / "content"):
            image = self.root / ("occupied.raw" if occupied else "empty.raw")
            probe.data_image(image, volume, occupied)
            self.assertEqual(image.stat().st_size, probe.DISK_BYTES)
            subprocess.run(["sgdisk", "--verify", image], check=True, capture_output=True)
        blank = self.root / "unformatted.raw"
        probe.data_image(blank, volume, formatted=False)
        subprocess.run(["sgdisk", "--verify", blank], check=True, capture_output=True)
        with blank.open("rb") as stream:
            stream.seek(1040)
            self.assertEqual(stream.read(16), uuid.UUID(volume["partition_uuid"]).bytes_le)
            stream.seek(probe.MIB)
            self.assertEqual(stream.read(4096), bytes(4096))


if __name__ == "__main__":
    unittest.main()
