"""Exercise the target-only mount, tool and driver checks with synthetic files."""
import os
import tempfile
import unittest
from pathlib import Path

from stage import (
    COMMANDS, DRIVER, DRIVER_MOUNTS, DRIVER_NAMES, LATE, LIB, MOUNTS,
    MOUNT_INPUTS, NVAT, SPEC, driver_file, driver_payloads, launcher_inputs,
)


class LauncherInputs(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        (self.root / "data").mkdir()
        (self.root / "data").chmod(0o711)
        (self.root / "bin").symlink_to("usr/bin")
        (self.root / "usr/sbin").mkdir(parents=True)
        (self.root / "usr/sbin/ip").symlink_to("/bin/ip")
        for rel in COMMANDS + (DRIVER_MOUNTS[0],):
            self.write(rel, b"tool", 0o755)
        self.write(NVAT, b"library")
        for name in DRIVER_NAMES:
            payload = driver_file(name)
            self.write(f"{LIB}/{payload}", b"library")
            if payload != name:
                (self.root / LIB / name).symlink_to(payload)
        self.write(MOUNT_INPUTS[0], "\n".join(MOUNTS["kernel_config"]).encode())
        self.write(MOUNT_INPUTS[1], b"module")
        launcher_inputs(self.root)

    def write(self, rel, content, mode=0o644):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        path.chmod(mode)
        return path

    def test_runtime_is_embedded_and_has_no_update_or_developer_profile(self):
        host = SPEC["runtime_bundle"]
        self.assertEqual(host["version"], SPEC["os_version"])
        self.assertEqual(host["delivery"], "embedded")
        self.assertEqual(host["upgrade"], "replace-image")
        self.assertEqual(host["features"], ["runtime"])
        self.assertFalse(host["default_features"])
        commands = [row for row in SPEC["launcher"]["binaries"] if row["name"] == "actr"]
        self.assertEqual({row["input"] for row in commands}, {"actr-agent", "actr-launcher"})
        for row in commands:
            self.assertEqual(row["features"], [row["input"].removeprefix("actr-")])
            self.assertFalse(row["default_features"])

    def test_host_and_workload_contracts_match(self):
        self.assertEqual(
            set(DRIVER_NAMES),
            {
                "libcuda.so.1", "libnvidia-ml.so.1", "libnvidia-ptxjitcompiler.so.1",
                "libnvidia-nvvm.so.4", f"libnvidia-gpucomp.so.{DRIVER}",
                "libnvidia-allocator.so.1", f"libnvidia-pkcs11-openssl3.so.{DRIVER}",
            },
        )
        self.assertEqual(len(DRIVER_MOUNTS), 8)
        self.assertIn(f"libnvidia-allocator.so.{DRIVER}", driver_payloads())
        self.assertIn("overlay", LATE.split())
        self.assertIn("ext4", LATE.split())
        self.assertIn("virtio_net", LATE.split())
        for tool in ("timeout", "lsblk", "networkctl", "timedatectl", "systemd-analyze", "openssl"):
            self.assertIn(f"usr/bin/{tool}", COMMANDS)
        self.assertIn("usr/sbin/blkid", COMMANDS)
        self.assertIn("usr/sbin/veritysetup", COMMANDS)
        os.link(self.root / NVAT, self.root / "second-link")
        with self.assertRaisesRegex(ValueError, "unsafe driver"):
            launcher_inputs(self.root)
        self.assertIn("loop", LATE.split())
        for tool in ("systemd-run", "nsenter", "timeout", "mount", "umount", "ip", "umoci", "bwrap"):
            self.assertIn(f"usr/bin/{tool}", COMMANDS)

    def test_untrusted_aliases_and_missing_drivers_fail_closed(self):
        for alias in ("usr/sbin/ip", "bin", f"{LIB}/libnvidia-allocator.so.1"):
            path = self.root / alias
            target = path.readlink()
            path.unlink()
            path.symlink_to("/usr/bin/true")
            with self.subTest(alias=alias), self.assertRaises(ValueError):
                launcher_inputs(self.root)
            path.unlink()
            path.symlink_to(target)
        os.link(
            self.root / LIB / f"libnvidia-pkcs11-openssl3.so.{DRIVER}",
            self.root / "unexpected",
        )
        with self.assertRaisesRegex(ValueError, "unsafe driver"):
            launcher_inputs(self.root)
        (self.root / "unexpected").unlink()
        (self.root / LIB / f"libnvidia-allocator.so.{DRIVER}").unlink()
        with self.assertRaises(FileNotFoundError):
            launcher_inputs(self.root)

    def test_tool_modes_and_data_mountpoint(self):
        ip = self.root / "usr/bin/ip"
        ip.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "non-executable"):
            launcher_inputs(self.root)
        ip.chmod(0o755)
        mount = self.root / "data"
        mount.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "empty data"):
            launcher_inputs(self.root)
        mount.chmod(0o711)
        (mount / "file").touch()
        with self.assertRaisesRegex(ValueError, "empty data"):
            launcher_inputs(self.root)

    def test_missing_kernel_capability_or_module(self):
        for flag in MOUNTS["kernel_config"]:
            contents = [value for value in MOUNTS["kernel_config"] if value != flag]
            self.write(MOUNT_INPUTS[0], "\n".join(contents).encode())
            with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, "configuration"):
                launcher_inputs(self.root)
        self.write(MOUNT_INPUTS[0], "\n".join(MOUNTS["kernel_config"]).encode())
        (self.root / MOUNT_INPUTS[1]).unlink()
        with self.assertRaises(FileNotFoundError):
            launcher_inputs(self.root)
