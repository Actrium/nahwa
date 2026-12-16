"""Exercise the offline publication boundary without booting or touching a host disk."""
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import prerelease as preview
from boot import QCOW, check, prepare
from export import ARCHIVE, METADATA, export
from stage import check_runtime, digest, provision


class PrereleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.tree = self.base / "root"
        self.runtime = self.base / "runtime"
        for rel in ("tmp", "run", "root", "home", "etc/systemd/system", "usr/local/bin"):
            (self.tree / rel).mkdir(parents=True)
        (self.runtime / "bin").mkdir(parents=True)
        (self.runtime / "bin/actr").write_bytes(b"runtime")
        (self.runtime / "bin/actr").chmod(0o755)
        (self.tree / "usr/local/bin/actr").symlink_to("/opt/actr/runtime/bin/actr")
        (self.tree / "usr/local/bin/nahwa-asp-agent").write_bytes(b"agent")
        (self.tree / "usr/local/bin/nahwa-asp-agent").chmod(0o755)
        (self.tree / "etc/machine-id").touch()
        (self.tree / "etc/hostname").write_text("actrium-os\n")
        (self.tree / "etc/shadow").write_text("root:!*:1:0:99999:7:::\n")
        (self.tree / "etc/gshadow").write_text("root:*::\n")
        self.units = self.tree / "etc/systemd/system"
        for name in ("ssh.service", "ssh.socket", "getty@.service", "serial-getty@.service"):
            (self.units / name).symlink_to("/dev/null")

    def test_fresh_staging_and_reconstructed_boundary(self):
        for rel in preview.OMIT:
            file = self.tree / rel
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("fixture")
        (self.tree / "root/.profile").touch()
        preview.masks(self.tree)
        preview.check_tree(self.tree, self.runtime, ())
        for rel in (*preview.OMIT, *preview.FORBIDDEN, "home/admin/.ssh/authorized_keys"):
            item = self.tree / rel
            item.parent.mkdir(parents=True, exist_ok=True)
            self.assertFalse(item.exists())
            item.write_bytes(b"fixture")
            with self.subTest(rel=rel), self.assertRaises(ValueError):
                preview.check_tree(self.tree, self.runtime, ())
            item.unlink()

    def test_locks_users_services_and_runtime(self):
        preview.masks(self.tree)
        preview.check_tree(self.tree, self.runtime, ())
        for path, payload in [
            (self.tree / "etc/shadow", b"root::1::::::\n"),
            (self.tree / "etc/machine-id", b"another-guest"),
            (self.runtime / "client", b"unexpected"),
            (self.runtime / "bin/actr", b"-----BEGIN PRIVATE KEY-----\nfixture"),
        ]:
            prior = path.read_bytes() if path.exists() else None
            path.write_bytes(payload)
            with self.subTest(file=path.name), self.assertRaises(ValueError):
                preview.check_tree(self.tree, self.runtime, ())
            if prior is not None:
                path.write_bytes(prior)
            else:
                path.unlink()
        (self.units / "ssh.service").unlink()
        with self.assertRaisesRegex(ValueError, "mask"):
            preview.check_tree(self.tree, self.runtime, ())

    def test_external_exclusions_cover_split_binary_blocks_and_links(self):
        denied = self.base / "operator-input"
        denied.write_text("External-Fixture\n")
        needles = preview.markers(denied)
        target = self.base / "file"
        target.write_bytes(b"_" * (2**20 - 3) + b"external-FIXTURE")
        with self.assertRaisesRegex(ValueError, "excluded"):
            preview.inspect([target], needles)
        target.unlink()
        target.symlink_to("external-fixture")
        with self.assertRaisesRegex(ValueError, "excluded"):
            preview.inspect([target], needles)
        denied.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "exclusions"):
            preview.markers(denied)

    def test_no_ssh_material_or_publicly_readable_signing_inputs(self):
        for name in ("dev.pem", "uki.key", "uki.crt"):
            path = self.base / name
            path.write_bytes(b"fixture")
            path.chmod(0o600)
        preview.check_keys(self.base)
        operator = self.base / "operator.pub"
        operator.symlink_to("missing")
        with self.assertRaisesRegex(ValueError, "operator"):
            preview.check_keys(self.base)
        operator.unlink()
        (self.base / "uki.key").chmod(0o640)
        with self.assertRaisesRegex(ValueError, "unprotected"):
            preview.check_keys(self.base)

    def test_both_profiles_exclude_operator_access_before_staging(self):
        for prerelease in (True, False):
            with self.subTest(prerelease=prerelease), patch("stage.run") as sign:
                dest = self.base / str(prerelease)
                (dest / "etc").mkdir(parents=True)
                key = self.base / "operator.pub"
                key.symlink_to("missing")
                with self.assertRaisesRegex(ValueError, "operator"):
                    provision(dest, self.base, prerelease=prerelease)
                sign.assert_not_called()
                self.assertFalse((dest / "etc/actrium").exists())
                key.unlink()
                provision(dest, self.base, prerelease=prerelease)
                units = dest / "etc/systemd/system"
                self.assertEqual(
                    {p.name for p in units.iterdir()},
                    {"actrium-check.service", "actrium-h20.service"},
                )
                self.assertEqual(list((dest / "etc/actrium").iterdir()), [])
                sign.assert_called_once()

    def test_no_unsigned_runtime_fallback(self):
        preview.masks(self.tree)
        alias = self.tree / "usr/local/bin/actr"
        extra = alias.parent / "extra"
        extra.write_bytes(b"additional relay")
        with self.assertRaisesRegex(ValueError, "launcher inventory"):
            preview.check_tree(self.tree, self.runtime, ())
        extra.unlink()
        alias.unlink()
        alias.write_bytes(b"local runtime")
        with self.assertRaisesRegex(ValueError, "Runtime link"):
            preview.check_tree(self.tree, self.runtime, ())
        alias.unlink()
        alias.symlink_to("/untrusted/bin/actr")
        with self.assertRaisesRegex(ValueError, "Runtime link"):
            preview.check_tree(self.tree, self.runtime, ())

    def test_runtime_requires_private_agent_roles(self):
        for last, success in (("--root --deployment", True), ("--deployment", False)):
            responses = [
                "--root --config", "--root --service", last,
                "--directory --ipc --guest-uid --deployment",
            ]
            with (
                patch("stage.output", side_effect=responses) as calls,
                patch("stage.run") as version,
            ):
                if success:
                    check_runtime(self.tree, self.runtime)
                    version.assert_called_once()
                    self.assertEqual(
                        version.call_args.args[-2:], ("/opt/actr/runtime/bin/actr", "version")
                    )
                    self.assertEqual(calls.call_count, 4)
                    self.assertEqual(
                        calls.call_args.args[-4:],
                        ("/opt/actr/runtime/bin/actr", "oci", "managed-relay", "--help"),
                    )
                else:
                    with self.assertRaisesRegex(ValueError, "protected ASP"):
                        check_runtime(self.tree, self.runtime)
                    version.assert_not_called()
                self.assertEqual(
                    [c.args[-2] for c in calls.call_args_list[:3]], ["run", "broker", "workload"]
                )
                for c in calls.call_args_list[:3]:
                    self.assertEqual(c.args[-3], "/usr/local/bin/nahwa-asp-agent")
                    self.assertIn("--unshare-all", c.args)

    def test_emulator_always_uses_only_the_selected_disk_and_no_network(self):
        args = SimpleNamespace(
            release=self.base, ovmf=self.base, prerelease=True, qcow2=True,
            case="nvme", cpus=1, secure_vars=None, data_dir=None,
        )
        (self.base / "OVMF_VARS_4M.fd").touch()
        for args.prerelease, name in ((True, preview.QCOW), (False, QCOW)):
            with self.subTest(name=name):
                (self.base / name).touch()
                cmd = prepare(args, self.base)
                self.assertEqual(cmd[-2:], ["-nic", "none"])
                self.assertNotIn("-netdev", cmd)
                self.assertNotIn("hostfwd", " ".join(cmd))
                self.assertEqual(cmd.count("-drive"), 3)  # Two firmware drives and the OS.
                self.assertIn(f"file={self.base.resolve() / name},", " ".join(cmd))

    def test_emulator_cli_rejects_host_forwarding_and_external_disks(self):
        command = [sys.executable, "-B", Path(__file__).with_name("boot.py"),
                   "--release", self.base, "--ovmf", self.base, "--work", self.base]
        for option in ("--ssh-port", "--fixture"):
            with self.subTest(option=option):
                result = subprocess.run([*command, option, "1234"], capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertIn(b"unrecognized arguments", result.stderr)

    def test_emulator_rejects_wrong_image_class(self):
        log = "ACTRIUM_VERITY_OK ACTRIUM_NO_TDX ACTRIUM_OS_READY prerelease admission=none multi-user.target"
        self.assertTrue(check(log, "nvme", False, prerelease=True))
        with self.assertRaisesRegex(ValueError, "class"):
            check(log, "nvme", False)

    def test_verified_export_has_only_regular_public_files(self):
        source = self.base / "release"
        out = self.base / "output"
        for name in (*METADATA, preview.QCOW, preview.IMAGE, "unlisted"):
            file = source / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(name)
        params = (source, out, None, None, "pin", ())
        with patch("export.verify") as verify:
            with self.assertRaisesRegex(ValueError, "inventory"):
                export(*params)
            (source / "unlisted").unlink()
            verify.side_effect = ValueError("invalid")
            with self.assertRaisesRegex(ValueError, "invalid"):
                export(*params)
            self.assertFalse(out.exists())
            verify.side_effect = None
            export(*params)
            self.assertTrue(verify.call_args.kwargs["prerelease"])
            self.assertTrue(verify.call_args.kwargs["qcow_only"])
            self.assertEqual(verify.call_args.kwargs["expected_release"], "pin")
        self.assertEqual({f.name for f in out.iterdir()}, {preview.QCOW, ARCHIVE, "SHA256SUMS"})
        checks = (out / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(checks, [f"{digest(out / n)}  {n}" for n in (preview.QCOW, ARCHIVE)])
        with tarfile.open(out / ARCHIVE) as metadata:
            self.assertEqual(metadata.getnames(), sorted(METADATA))
            for entry in metadata:
                self.assertTrue(entry.isfile())
                self.assertEqual(entry.mode, 0o644)
                self.assertEqual(metadata.extractfile(entry).read().decode(), entry.name)
        self.assertTrue((source / preview.QCOW).is_file())
        self.assertTrue((source / preview.IMAGE).is_file())
