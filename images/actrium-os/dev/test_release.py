"""Fast release, manifest and early-boot checks without a privileged builder."""

import shutil
import stat
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

import prerelease as preview
from boot import check
from build import ESP_BYTES, GIB, IMAGE, MAX_CAPACITY, MIB, MIN_CAPACITY, QCOW, sign
from stage import (
    BASE,
    BUILD,
    DRIVER,
    EPOCH,
    KERNEL,
    OS_RELEASE,
    RUNTIME_ABI,
    role_probe,
    digest,
    document,
    normalize_account_dates,
)
from verify import FILES, LABELS, canonical, init_entries, standalone_header, verify_files


def record(name, data=b""):
    fields = (
        1,
        stat.S_IFREG | 0o755,
        0,
        0,
        1,
        0,
        len(data),
        0,
        0,
        0,
        0,
        len(name) + 1,
        0,
    )
    head = (
        b"070701" + "".join(f"{n:08x}" for n in fields).encode() + name.encode() + b"\0"
    )
    return head + bytes(-len(head) % 4) + data + bytes(-len(data) % 4)


def qcow_header(capacity=MIN_CAPACITY):
    data = bytearray(104)
    data[:8] = b"QFI\xfb\x00\x00\x00\x03"
    data[24:32] = capacity.to_bytes(8, "big")
    return data


class ReadbackTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_checked_profile_rejects_cross_role_commands_and_incomplete_flags(self):
        probe = role_probe()
        programs = {
            "runtime": {"oci managed-relay": ["--directory", "--ipc", "--guest-uid", "--deployment"]},
            "launcher": {"confidential broker": ["--root", "--service"],
                         "confidential workload": ["--root", "--deployment"]},
            "agent": {"asp-agent run": ["--root", "--config"]},
        }
        for role, commands in programs.items():
            path = self.root / role
            wrapper = probe.replace(f"/opt/actr/{role}/bin/actr" if role == "runtime"
                                    else f"/opt/actr/{role}/actr", str(path))

            expected = f"actr {preview.RUNTIME_VERSION} (service runtime)"
            if role == "runtime":
                expected = (f"actr {preview.RUNTIME_VERSION} (service runtime) "
                            f"hyper {RUNTIME_ABI['hyper_version']} revision {RUNTIME_ABI['actrium_revision']}")

            def accepted(extra="", missing="", denied=2, version=expected):
                entries = "".join(
                    f'"{cmd} --help") echo "{" ".join(f for f in args if f != missing)}";;\n'
                    for cmd, args in commands.items() if cmd != missing
                )
                path.write_text("#!/bin/sh\ncase \"$*\" in\n"
                                f'version|--version) echo "{version}";;\n' + entries + extra
                                + f"*) exit {denied};;\nesac\n")
                path.chmod(0o700)
                return subprocess.run(["/bin/sh", "-s", role],
                                      text=True, input=wrapper, capture_output=True).returncode == 0

            with self.subTest(role=role):
                self.assertTrue(accepted())
                self.assertFalse(accepted(version=expected[:-1] + "x"))
                for command in commands:
                    self.assertFalse(accepted(missing=command))
                for flags in commands.values():
                    for flag in flags:
                        self.assertFalse(accepted(missing=flag))
                blocked = ("confidential evidence", "confidential runtime") if role == "launcher" else ("confidential",)
                for wrong in ("build", *blocked, "oci" if role == "agent" else "asp-agent"):
                    self.assertFalse(accepted(extra=f'"{wrong} --help") exit 0;;\n'))
                self.assertFalse(accepted(denied=126))

    def test_cross_day_rebuild_keeps_locked_account_metadata_stable(self):
        shadow = self.root / "etc/shadow"
        shadow.parent.mkdir()
        other = "other:!:1234:0:99999:7:::\n"

        def accounts(day):
            return other + "".join(
                f"asp-{name}:!*:{day}:0:99999:7:::\n"
                for name in ("agent", "service", "launcher", "sandbox")
            )

        for day in (1, 99999):
            shadow.write_text(accounts(day))
            shadow.chmod(0o640)
            normalize_account_dates(self.root)
            self.assertEqual(shadow.read_text(), accounts(EPOCH // 86400))
            self.assertEqual(stat.S_IMODE(shadow.stat().st_mode), 0o640)

        valid = accounts(1)
        for broken in (
            valid.replace(":!*:", "::", 1),
            valid.replace("asp-agent", "asp-launcher"),
            valid.replace("asp-sandbox", "other-sandbox"),
        ):
            shadow.write_text(broken)
            with self.assertRaisesRegex(ValueError, "ASP account"):
                normalize_account_dates(self.root)
            self.assertEqual(shadow.read_text(), broken)

    def test_bounded_newc(self):
        init = record("init", b"boot")
        trailer = record("TRAILER!!!")
        self.assertEqual(init_entries(init + trailer)["init"][1], b"boot")
        for invalid in (
            init,
            init + init + trailer,
            record("../escape") + trailer,
            record("/etc/host") + trailer,
            init + trailer + b"extra",
            init[:-2],
        ):
            with self.assertRaises(ValueError):
                init_entries(invalid)

    def test_forbid_external_qcow_resources(self):
        path = self.root / "disk"
        path.write_bytes(qcow_header())
        standalone_header(path, MIN_CAPACITY)
        for offset in (0, 7, 8, 18, 24, 32, 60, 67, 79):
            data = qcow_header()
            data[offset] ^= 1
            path.write_bytes(data)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                standalone_header(path, MIN_CAPACITY)

    def test_duplicate_signed_metadata(self):
        p = self.root / "manifest"
        p.write_text('{"admission":"other","admission":"none"}\n')
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            canonical(p)

    def test_boot_verdict_requires_the_expected_layer(self):
        positive = "ACTRIUM_VERITY_OK ACTRIUM_NO_TDX ACTRIUM_OS_READY dev admission=none multi-user.target"
        self.assertFalse(check(positive, "nvme", False))
        positive += "\nACTRIUM_PROVISIONED state=unenrolled network=off\n"
        self.assertTrue(check(positive, "nvme", False))
        self.assertTrue(check(positive, "virtio", False))
        for bad in ("network=on", "network=offline", "network=off extra"):
            with self.assertRaisesRegex(ValueError, "unexpected guest provisioning"):
                check(positive.replace("network=off", bad), "nvme", False)
        with self.assertRaisesRegex(ValueError, "accepted"):
            check("ACTRIUM_PROVISIONED state=unenrolled network=off\n", "bad-root", False)
        with self.assertRaisesRegex(ValueError, "Secure Boot"):
            check(positive, "nvme", True)
        for case in (
            "bad-uki",
            "bad-runtime-signature",
            "bad-root",
            "missing-runtime",
            "duplicate-root",
        ):
            with self.assertRaisesRegex(ValueError, "accepted"):
                check(positive, case, True)
        self.assertFalse(check("Access Denied", "bad-uki", True))
        self.assertFalse(check("Kernel panic", "bad-root", False))
        self.assertFalse(
            check("ACTRIUM_BOOT_REJECTED parameters", "bad-runtime-signature", False)
        )
        self.assertTrue(
            check("ACTRIUM_BOOT_REJECTED partitions", "duplicate-root", False)
        )


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL 3 unavailable")
class SignedFileSetTests(unittest.TestCase):
    """Exercise actual Ed25519 signatures over a tiny synthetic inventory."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.keys = Path(tmp.name)
        self.out = self.keys / "release"
        for name in FILES - {IMAGE}:
            file = self.out / name
            file.parent.mkdir(exist_ok=True, parents=True)
            file.write_bytes(b"fixture")
        (self.out / QCOW).write_bytes(qcow_header())
        (self.out / "runtime/runtime.squashfs").write_bytes(bytes(8192))
        (self.out / "runtime/runtime.verity").write_bytes(bytes(4096))
        self.key = self.keys / "expected.pub"
        subprocess.run(
            [
                "openssl",
                "genpkey",
                "-algorithm",
                "ed25519",
                "-out",
                self.keys / "dev.pem",
            ],
            check=True,
        )
        subprocess.run(
            [
                "openssl",
                "pkey",
                "-in",
                self.keys / "dev.pem",
                "-pubout",
                "-out",
                self.key,
            ],
            check=True,
        )
        shutil.copyfile(self.key, self.out / "dev.pub")
        (self.out / "boot/os-release").write_text(OS_RELEASE)
        document(
            self.out / "inputs.json",
            {"mkosi": BUILD, "kernel": KERNEL, "driver": DRIVER, **RUNTIME_ABI},
        )
        parts = []
        start = MIB
        for name, length in zip(LABELS, (ESP_BYTES, 8192, 4096, 12288, GIB), strict=True):
            parts.append({
                "label": name, "start": start, "length": length, "end": start + length,
                "sha256": "ab" * 32,
            })
            start += length
        self.release = {
            "format": "nahwa.uefi.dev/3",
            "os_version": preview.OS_VERSION,
            "runtime_version": preview.RUNTIME_VERSION,
            **RUNTIME_ABI,
            "base": BASE.copy(),
            "platform": "tdx",
            "profile": "oci_h20",
            "image": IMAGE,
            "qcow2": QCOW,
            "capacity": MIN_CAPACITY,
            "partitions": parts,
            "admission": "none",
            "private_release": False,
            "rootfs": {"hash": "01" * 32},
            "runtime": {"hash": "02" * 32},
        }
        self.manifest = {
            "format": "nahwa.runtime.dev/1",
            "version": preview.RUNTIME_VERSION,
            "entry": "bin/actr",
            "rootfs": "01" * 32,
            "verity": self.release["runtime"],
            "admission": "none",
        }
        self.issue()

    def issue(self, *, prerelease=False):
        document(self.out / "runtime/manifest.json", self.manifest)
        sign(self.keys, self.out / "runtime/manifest.json")
        files, image = FILES, IMAGE
        if prerelease:
            image = preview.IMAGE
            files = (FILES - {IMAGE, QCOW, "dev.pub"}) | {image, preview.QCOW, preview.PUBLIC}
        items = {
            name: digest(self.out / name)
            for name in files - {image}
        }
        sums = self.out / "SHA256SUMS"
        sums.write_text("".join(f"{items[name]}  {name}\n" for name in sorted(items)))
        self.release["checksums"] = digest(sums)
        self.release["gpt_sha256"] = "ab" * 32
        self.release["qcow2_sha256"] = items[self.release["qcow2"]]
        document(self.out / "release.json", self.release)
        sign(self.keys, self.out / "release.json")

    def verify(self, pin=None):
        return verify_files(
            self.out, self.key, qcow_only=True, expected_release=pin
        )

    def test_wrong_distro_or_kernel_rejected_even_if_signed(self):
        for name, value in (
            ("distribution", "debian"),
            ("release", "trixie"),
            ("kernel", "unexpected"),
        ):
            self.release["base"] = {**BASE, name: value}
            self.issue()
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(ValueError, "release class"),
            ):
                self.verify()
        self.release["base"] = BASE.copy()
        (self.out / "boot/os-release").write_text("ID=ubuntu\n")
        self.issue()
        with self.assertRaisesRegex(ValueError, "Ubuntu build inputs"):
            self.verify()

    def test_pinned_release_and_tamper(self):
        pin = digest(self.out / "release.json")
        self.assertEqual(self.verify(pin)["qcow2_sha256"], digest(self.out / QCOW))
        with self.assertRaisesRegex(ValueError, "digest"):
            self.verify("ff" * 32)
        with self.assertRaisesRegex(ValueError, "missing"):
            verify_files(self.out, self.key)
        (self.out / QCOW).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.verify(pin)

    def test_mismatched_pair_even_with_valid_signatures(self):
        self.manifest["rootfs"] = "cd" * 32
        self.issue()
        with self.assertRaisesRegex(ValueError, "pairing"):
            self.verify()

    def test_signed_detached_runtime_cannot_replace_the_boot_manifest(self):
        self.manifest["format"] = "nahwa.runtime/2"
        self.issue()
        with self.assertRaisesRegex(ValueError, "pairing"):
            self.verify()

    def test_release_pins_both_os_and_embedded_runtime(self):
        self.assertEqual(preview.OS_VERSION, "0.1.0-alpha.38")
        self.assertEqual(preview.RUNTIME_VERSION, "0.1.0-alpha.38")
        root = Path(__file__).resolve().parents[3]
        for manifest in ("bins/actr/Cargo.toml", "crates/nahwa-provision/Cargo.toml"):
            with self.subTest(manifest=manifest), (root / manifest).open("rb") as file:
                self.assertEqual(tomllib.load(file)["package"]["version"], preview.RUNTIME_VERSION)
        for name in ("os_version", "runtime_version", *RUNTIME_ABI):
            original = self.release[name]
            self.release[name] = "9.9.9"
            self.issue()
            with self.subTest(field=name), self.assertRaisesRegex(ValueError, "release class"):
                self.verify()
            self.release[name] = original
        self.manifest["version"] = "9.9.9"
        self.issue()
        with self.assertRaisesRegex(ValueError, "pairing"):
            self.verify()

    def test_capacity_and_qcow_are_checked_against_the_signed_geometry(self):
        for value in (True, float(MIN_CAPACITY), 0, MIN_CAPACITY + GIB, MAX_CAPACITY + GIB, 1 << 128):
            self.release["capacity"] = value
            self.issue()
            with self.subTest(capacity=value), self.assertRaisesRegex(ValueError, "capacity"):
                self.verify()
        self.release["capacity"] = MIN_CAPACITY
        (self.out / QCOW).write_bytes(qcow_header(MIN_CAPACITY + GIB))
        self.issue()
        with self.assertRaisesRegex(ValueError, "QCOW2"):
            self.verify()
        root, state = self.release["partitions"][-2:]
        root["length"] = MIN_CAPACITY - GIB
        root["end"] = root["start"] + root["length"]
        state["start"] = root["end"]
        state["end"] = state["start"] + GIB
        self.release["capacity"] = MIN_CAPACITY + GIB
        self.issue()
        self.verify()

    def test_unlisted_or_linked_inputs(self):
        extra = self.out / "extra"
        extra.write_text("x")
        with self.assertRaisesRegex(ValueError, "extra"):
            self.verify()
        extra.unlink()
        extra.symlink_to(self.key)
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.verify()

    def test_overclaim(self):
        self.release["private_release"] = True
        self.issue()
        with self.assertRaisesRegex(ValueError, "release class"):
            self.verify()

    def test_bad_release_signature(self):
        sig = self.out / "release.sig"
        sig.write_bytes(b"\0" * 64)
        with self.assertRaises(subprocess.CalledProcessError):
            self.verify()

    def test_prerelease_requires_exact_signed_class_and_runtime(self):
        def check():
            return verify_files(
                self.out, self.key, qcow_only=True, prerelease=True
            )
        with self.assertRaisesRegex(ValueError, "missing"):
            check()
        (self.out / QCOW).rename(self.out / preview.QCOW)
        (self.out / "dev.pub").rename(self.out / preview.PUBLIC)
        (self.out / "boot/os-release").write_text(preview.OS_RELEASE)
        self.release.update(
            image=preview.IMAGE, qcow2=preview.QCOW, profile="oci_gpu", format=preview.FORMAT,
        )
        self.issue(prerelease=True)
        with self.assertRaisesRegex(ValueError, "pairing"):
            check()
        self.manifest["format"] = preview.RUNTIME
        self.issue(prerelease=True)
        self.assertEqual(check()["qcow2_sha256"], digest(self.out / preview.QCOW))
        with self.assertRaisesRegex(ValueError, "missing"):
            self.verify()
