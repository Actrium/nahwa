"""Verify synthetic provisioning fixtures and the networkless QEMU harness."""

import hashlib
import os
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import provision_media as media
import provision_probe as probe
from build import sign
from stage import digest, document

cli = runpy.run_path(str(Path(__file__).resolve().parents[1] / "actrium-os"))


class ProbeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_optional_provision_operator_inventory_rejects_untrusted_files(self):
        keys = self.root / "keys"
        keys.mkdir(mode=0o700)
        pin = keys / "provision-operator.pub"
        self.assertIsNone(cli["provision_operator"](keys))
        pin.write_bytes(b"synthetic public key")
        pin.chmod(0o644)
        self.assertEqual(cli["provision_operator"](keys), digest(pin))
        pin.chmod(0o666)
        with self.assertRaisesRegex(ValueError, "provision operator"):
            cli["provision_operator"](keys)
        pin.chmod(0o644)
        alias = keys / "alias"
        os.link(pin, alias)
        with self.assertRaisesRegex(ValueError, "provision operator"):
            cli["provision_operator"](keys)
        alias.unlink()
        pin.unlink()
        pin.symlink_to("missing")
        with self.assertRaisesRegex(ValueError, "provision operator"):
            cli["provision_operator"](keys)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required")
    def test_release_readback_binds_the_reviewed_fresh_profile_and_rejects_operator(self):
        keys = self.root / "keys"
        keys.mkdir(mode=0o700)
        private = probe.new_key(keys / "fixture.pem")
        public = keys / "provision-operator.pub"
        public.write_bytes(probe.run("openssl", "pkey", "-in", private, "-pubout"))
        public.chmod(0o644)
        approved = cli["provision_operator"](keys)
        readback = self.root / "readback"
        trust = readback / "root/etc/actrium/provision-trust.json"
        trust.parent.mkdir(parents=True)
        document(trust, {"format": "nahwa.provision-trust/1", "operator": media.public_hex(private),
                         "tools": {}})
        release = self.root / "release"
        release.mkdir()
        document(release / "release.json", {"provision_trust_sha256": digest(trust)})
        check = cli["check_release_operator"]
        with self.assertRaisesRegex(ValueError, "no longer supported"):
            check(readback, release, keys, approved)
        with self.assertRaisesRegex(ValueError, "unexpected provision trust"):
            check(readback, release, keys, None)
        public.unlink()
        fresh = keys / "fresh-asp-profile.json"
        fresh.write_bytes(b'{"format":"actrium.fresh-asp-profile/1"}\n')
        fresh.chmod(0o644)
        approved_fresh = cli["fresh_asp_profile"](keys)
        rb_fresh = readback / "root/etc/actrium/fresh-asp-profile.json"
        rb_fresh.write_bytes(fresh.read_bytes())
        rb_fresh.chmod(0o644)
        document(trust, {"asp_profile_sha256": approved_fresh, "format": "nahwa.provision-trust/1",
                         "tools": {}})
        document(release / "release.json", {"provision_trust_sha256": digest(trust)})
        check(readback, release, keys, None, approved_fresh)
        with self.assertRaisesRegex(ValueError, "input changed"):
            check(readback, release, keys, None, "0" * 64)
        document(trust, {"asp_profile_sha256": "0" * 64, "format": "nahwa.provision-trust/1",
                         "tools": {}})
        document(release / "release.json", {"provision_trust_sha256": digest(trust)})
        with self.assertRaisesRegex(ValueError, "differs"):
            check(readback, release, keys, None, approved_fresh)

    def test_qemu_runs_signed_and_metadata_probes_only_with_a_fixture_key(self):
        release = self.root / "release"
        release.mkdir()
        boot_files = ("release.json", "boot/BOOTX64.EFI", "boot/initramfs.cpio.gz",
                      "boot/cmdline.txt", "boot/vmlinuz", "runtime/manifest.sig", cli["preview"].QCOW)
        for name in boot_files:
            path = release / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"synthetic boot input")
            path.chmod(0o644)
        raw = self.root / "raw.img"
        raw.write_bytes(b"synthetic disk")
        raw.chmod(0o644)
        tools = self.root / "tools"
        tools.mkdir()
        profile = self.root / "metadata.toml"
        profile.write_text('address = "192.0.2.5"\nttl_header = "X-Ttl"\ntoken_header = "X-Token"\n')
        keys = self.root / "keys"
        keys.mkdir(mode=0o700)
        fixture = keys / "provision-operator-fixture.pem"
        public = keys / "provision-operator.pub"
        calls = []

        def fake_run(*args):
            calls.append(tuple(map(str, args)))

        boot = cli["boot"]
        replacements = {"run": fake_run,
                        "view": lambda qa, state: (qa, state),
                        "sandbox": lambda qa, state, uid, gid: ["sandbox"],
                        "pwd": SimpleNamespace(getpwnam=lambda name: SimpleNamespace(pw_uid=1001, pw_gid=1002))}
        with patch.dict(boot.__globals__, replacements), patch("os.chown"), \
                patch.object(os, "sched_getaffinity", create=True, return_value={0, 1, 2, 3}), \
                patch("builtins.print"):
            host = {"work": self.root / "work-without-key", "qemu_user": "test", "qemu_tools": tools}
            host["work"].mkdir()
            self.assertFalse(boot(host, release, raw, keys, profile))
            self.assertFalse(any("fixtures" in c or "metadata_probe.py" in " ".join(c) for c in calls))
            calls.clear()
            fixture.write_bytes(b"fixture")
            fixture.chmod(0o600)
            host["work"] = self.root / "work-missing-public"
            host["work"].mkdir()
            with self.assertRaisesRegex(ValueError, "fixture operator requires"):
                boot(host, release, raw, keys, profile)
            calls.clear()
            public.write_bytes(b"public")
            public.chmod(0o644)
            host["work"] = self.root / "work-with-key"
            host["work"].mkdir()
            self.assertTrue(boot(host, release, raw, keys, profile))
            fixture_commands = [c for c in calls if "fixtures" in c]
            self.assertEqual(len(fixture_commands), 1)
            self.assertIn(str(fixture), fixture_commands[0])
            metadata_commands = [c for c in calls if "/sdk/dev/metadata_probe.py" in c]
            self.assertEqual(len(metadata_commands), 5)
            provisioning_commands = [c for c in calls if "/sdk/dev/provision_probe.py" in c]
            for case in ("resume", "wrong-operator", "wrong-tools"):
                self.assertTrue(any(case in command for command in provisioning_commands))

    def test_verdict_requires_boot_evidence_and_explicit_network_off(self):
        evidence = [
            "ACTRIUM_VERITY_OK", "ACTRIUM_NO_TDX",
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
        self.assertIsNone(args.secure_vars)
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
                denied = {"expired", "bad-signature", "wrong-root", "wrong-authority",
                          "wrong-operator", "wrong-tools"}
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
        operator = probe.new_key(self.root / "fixture-operator.pem")
        trust = readback / "root/etc/actrium/provision-trust.json"
        document(trust, {"format": "nahwa.provision-trust/1", "operator": media.public_hex(operator),
                         "tools": {name: digest(readback / rel) for name, rel in probe.TOOLS.items()}})
        trust.chmod(0o644)
        inputs["os"]["etc/actrium/provision-trust.json"] = digest(trust)
        document(release / "inputs.json", inputs)
        sums = release / "SHA256SUMS"
        sums.write_text(digest(release / "inputs.json") + "  inputs.json\n")
        root = hashlib.sha256(os.urandom(32)).hexdigest()
        desc = release / "release.json"
        document(desc, dict(format=probe.preview.FORMAT, admission="none", checksums=digest(sums),
                            rootfs={"hash": root}, provision_trust_sha256=digest(trust)))
        sign(self.root, desc)
        rootfs, pins = probe.reviewed_inputs(readback, release, key, operator)
        self.assertEqual(root, rootfs)
        other_operator = probe.new_key(self.root / "unmatched-operator.pem")
        with self.assertRaisesRegex(ValueError, "fixture operator"):
            probe.reviewed_inputs(readback, release, key, other_operator)
        trust_bytes = trust.read_bytes()
        trust.write_bytes(trust_bytes + b" ")
        with self.assertRaisesRegex(ValueError, "signed release"):
            probe.reviewed_inputs(readback, release, key, operator)
        trust.write_bytes(trust_bytes)
        images = self.root / "images"
        images.mkdir(mode=0o700)
        volume = probe.config_images(self.root, images, key, rootfs, pins, operator)
        self.assertNotEqual(volume["filesystem_uuid"], volume["partition_uuid"])
        now = time.time_ns() // 1_000_000
        public = bytes.fromhex(media.public_hex(key))
        self.assertEqual({p.stem for p in images.iterdir()}, {v[0] for v in probe.CASES.values()})
        for item in images.iterdir():
            raw = item.read_bytes()
            self.assertFalse(b"PRIVATE KEY" in raw)
            if item.stem in {"valid", "no-volume", "low-space", "wrong-operator", "wrong-tools"}:
                media.verify(raw, public, now, rootfs=rootfs, mode="prepare")
                delegation, length = struct.unpack_from("<II", raw, media.OFFSET + 16)
                offset = media.OFFSET + 24 + delegation + 64
                payload = media.parse(raw[offset:offset + length], 65536)
                if item.stem == "wrong-operator":
                    self.assertNotEqual(payload["enrollment"]["operator"], media.public_hex(operator))
                elif item.stem == "wrong-tools":
                    self.assertNotEqual(payload["enrollment"]["tools"], pins)
                else:
                    self.assertEqual(payload["enrollment"]["operator"], media.public_hex(operator))
                    self.assertEqual(payload["enrollment"]["tools"], pins)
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
            probe.reviewed_inputs(readback, release, key, operator)
        totals = release / "inputs.json"
        totals.write_bytes(totals.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "source"):
            probe.reviewed_inputs(readback, release, key, operator)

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
