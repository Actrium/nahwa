"""Exercise the offline publication boundary without booting or touching a host disk."""
import json
import os
import shutil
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
from stage import COMPONENTS, SPEC, application, check_runtime, digest, provision, provision_inputs


class PrereleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.tree = self.base / "root"
        self.runtime = self.base / "runtime"
        for rel in ("tmp", "run", "root", "home", "etc/systemd/system", "usr/local/bin"):
            (self.tree / rel).mkdir(parents=True)
        (self.runtime / "bin").mkdir(parents=True)
        (self.runtime / "bin/actr").write_bytes(b"runtime")
        (self.runtime / "bin/actr").chmod(0o755)
        (self.tree / "usr/local/bin/actr").symlink_to("/opt/actr/runtime/bin/actr")
        (self.tree / "etc/group").write_text("asp-agent:x:97:\n")
        # A temporary test tree cannot chown files to synthetic accounts.
        self.identity = patch("prerelease.agent_identity", return_value=(98, os.getegid()))
        self.identity.start()
        self.addCleanup(self.identity.stop)
        for role, mode in (("agent", 0o750), ("launcher", 0o700)):
            exe = self.tree / f"opt/actr/{role}/actr"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(role.encode())
            exe.chmod(mode)
        program = self.tree / preview.PROVISION
        program.parent.mkdir(parents=True)
        program.write_bytes(b"provision")
        program.chmod(0o700)
        (self.tree / "etc/hosts").touch()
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
            (self.tree / "etc/hosts", b"unexpected mapping"),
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
        for name in ("dev.pem",):
            path = self.base / name
            path.write_bytes(b"fixture")
            path.chmod(0o600)
        preview.check_keys(self.base)
        operator = self.base / "operator.pub"
        operator.symlink_to("missing")
        with self.assertRaisesRegex(ValueError, "operator"):
            preview.check_keys(self.base)
        operator.unlink()
        (self.base / "dev.pem").chmod(0o640)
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
                    {"actrium-check.service", "actrium-h20.service", "actrium-gpu-nodes.service", "actrium-asp-sync.service", preview.PROVISION_UNIT},
                )
                self.assertEqual(list((dest / "etc/actrium").iterdir()), [])
                self.assertFalse((dest / "etc/systemd/network/20-uplink.network").exists())
                self.assertEqual({p.name for p in (dest / "usr/lib/actrium").iterdir()},
                                 set(preview.TEMPLATES))
                sign.assert_called_once()

    def test_provisioning_gate_and_templates_survive_readback(self):
        with patch("stage.run"):
            provision(self.tree, self.base, prerelease=True)
        extra = Path(__file__).resolve().parents[1] / "mkosi/assembly/mkosi.extra"
        for rel in ("etc/tmpfiles.d/actrium.conf", "etc/fstab"):
            (self.tree / rel).parent.mkdir(exist_ok=True)
            shutil.copy(extra / rel, self.tree / rel)
        vendor = self.tree / "usr/lib/systemd/system"
        vendor.mkdir(parents=True)
        wants = self.units / "multi-user.target.wants"
        wants.mkdir()
        for unit in ("actrium-check.service", "actrium-h20.service", preview.PROVISION_UNIT):
            (wants / unit).symlink_to("../" + unit)
        for name in preview.NETWORK_UNITS:
            (vendor / name).write_text("[Unit]\n")
            (self.units / name).symlink_to("/dev/null")
            (wants / name).symlink_to("/usr/lib/systemd/system/" + name)
        alias = self.units / "dbus-org.freedesktop.resolve1.service"
        alias.symlink_to("/usr/lib/systemd/system/systemd-resolved.service")
        preview.network_policy(self.tree)
        assets = provision_inputs(self.tree)
        self.assertTrue(alias.is_symlink())
        self.assertIn("etc/systemd/system/actrium-provision.service", assets)
        for name in preview.NETWORK_UNITS:
            self.assertFalse((wants / name).is_symlink())
            path = self.units / (name + ".d") / preview.GATE_FILE
            path.write_text("[Unit]\n")
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "authorization"):
                provision_inputs(self.tree)
            path.write_text(preview.NETWORK_GATE)
        override = path.parent / "99-other.conf"
        override.write_text("[Unit]\nConditionPathExists=\n")
        with self.assertRaisesRegex(ValueError, "authorization"):
            provision_inputs(self.tree)
        override.unlink()
        static = self.tree / "etc/systemd/network/20-unapproved.network"
        static.parent.mkdir()
        static.touch()
        with self.assertRaisesRegex(ValueError, "autostart"):
            provision_inputs(self.tree)
        static.unlink()
        alias = wants / "unrelated.service"
        alias.symlink_to("/usr/lib/systemd/system/systemd-resolved.service")
        with self.assertRaisesRegex(ValueError, "autostart"):
            provision_inputs(self.tree)
        alias.unlink()
        for name in preview.TEMPLATES:
            template = self.tree / "usr/lib/actrium" / name
            text = template.read_text()
            template.write_text(text + "Environment=EXTRA=1\n")
            with self.assertRaisesRegex(ValueError, "asset"):
                provision_inputs(self.tree)
            template.write_text(text)
        link = wants / preview.PROVISION_UNIT
        link.unlink()
        with self.assertRaisesRegex(ValueError, "boot dependency"):
            provision_inputs(self.tree)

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

    def test_no_extra_roles_and_no_writable_or_linked_entry(self):
        preview.masks(self.tree)
        preview.check_tree(self.tree, self.runtime, ())
        for name, mode in (("agent", 0o750), ("launcher", 0o700)):
            entry = self.tree / f"opt/actr/{name}/actr"
            entry.chmod(0o755)
            with self.subTest(name=name), self.assertRaises(ValueError):
                preview.check_tree(self.tree, self.runtime, ())
            entry.chmod(mode)
            extra = entry.with_name("operator")
            extra.touch()
            with self.assertRaises(ValueError):
                preview.check_tree(self.tree, self.runtime, ())
            extra.unlink()
            copy = self.base / name
            entry.rename(copy)
            entry.symlink_to(copy)
            with self.assertRaises(ValueError):
                preview.check_tree(self.tree, self.runtime, ())
            entry.unlink()
            copy.rename(entry)
        provisioner = self.tree / preview.PROVISION
        provisioner.chmod(0o750)
        with self.assertRaisesRegex(ValueError, "provisioning executable"):
            preview.check_tree(self.tree, self.runtime, ())
        provisioner.chmod(0o700)
        for unit in ("actr-asp-agent.service", "actr-confidential-broker.service",
                     "asp-workload@.service"):
            path = self.units / unit
            self.assertFalse(path.is_symlink())
            path.touch()
            with self.assertRaises(ValueError):
                preview.check_tree(self.tree, self.runtime, ())
            path.unlink()

    def test_no_manager_operator_or_live_runtime_updater(self):
        preview.masks(self.tree)
        self.assertEqual(set(preview.HOST_ROLES), {"actr-agent", "actr-launcher"})
        for rel in ("opt/actr/manager/actr", "opt/actr/operator/actr",
                    "etc/systemd/system/actr-runtime-update.service"):
            path = self.tree / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
            with self.subTest(path=rel), self.assertRaises(ValueError):
                preview.check_tree(self.tree, self.runtime, ())
            path.unlink()
            if rel.startswith("opt/"):
                path.parent.rmdir()
        preview.check_tree(self.tree, self.runtime, ())

    def test_empty_extra_tree_receives_exactly_the_reviewed_profiles(self):
        tools, extra, runtime = (self.base / f"staged-{k}" for k in ("tools", "extra", "runtime"))
        tools.mkdir()
        for name in COMPONENTS:
            (tools / name).write_text(name)
        src = self.base / SPEC["asp"]["source_dir"]
        src.mkdir(parents=True)
        (src / "asp.sysusers").write_text("asp-agent")
        args = SimpleNamespace(actrium=self.base, tools=tools, pins=self.base / "pins")
        args.pins.write_text(json.dumps({name: digest(tools / name) for name in COMPONENTS}))
        with patch("stage.run"):
            binaries = application(extra, runtime, args)
        self.assertEqual((runtime / "bin/actr").read_text(), "actr")
        self.assertEqual((extra / "usr/local/bin/actr").readlink(), Path("/opt/actr/runtime/bin/actr"))
        self.assertEqual(len(COMPONENTS), 9)
        for row in SPEC["launcher"]["binaries"]:
            name = row.get("input", row["name"])
            rel = row["path"].removeprefix("/")
            self.assertIn(rel, binaries)
            self.assertEqual((extra / rel).read_text(), name)

    def test_broker_sync_depends_on_enrollment_and_local_storage(self):
        guest = Path(__file__).parent / "guest"
        provision = (guest / "actrium-provision.service").read_text()
        sync = (guest / "actrium-asp-sync.service").read_text()
        self.assertIn("Wants=actrium-asp-sync.service", provision)
        self.assertIn("After=actrium-provision.service", sync)
        self.assertIn("Requires=actrium-provision.service", sync)
        self.assertIn("ConditionPathExists=/run/actrium/data-device", sync)
        self.assertIn("ExecStart=/usr/local/libexec/nahwa-provision watch-boot", sync)
        self.assertIn("Restart=on-failure", sync)
        self.assertTrue({"/usr/sbin/mke2fs", "/usr/sbin/sfdisk", "/usr/bin/partx"}
                        <= set(SPEC["base"]["mounts"]["commands"]))

    def test_unenrolled_templates_limit_roles_and_bind_the_service_root(self):
        folder = Path(__file__).parent / "guest"
        agent, broker = [(folder / name).read_text() for name in SPEC["asp"]["unit_templates"]]
        self.assertIn("ReadWritePaths=-/data\n", agent)
        self.assertNotIn("ConditionPathIsMountPoint=/data", agent)
        self.assertNotIn("broker", agent)
        self.assertFalse((folder / "actr-enroll.service.in").exists())
        self.assertIn("User=asp-agent\n", agent)
        self.assertIn("User=root\n", broker)
        self.assertIn("BindPaths=/var/lib/actrium/pool/agent/state:/var/lib/asp-agent\n", agent)
        self.assertIn("ReadWritePaths=/var/lib/asp-agent\n", agent)
        self.assertIn("ConditionPathIsMountPoint=/var/lib/actrium\n", agent)
        self.assertIn("ConditionPathIsMountPoint=/data\n", broker)
        self.assertIn("ExecStart=/opt/actr/agent/actr asp-agent run --root /var/lib/actrium/pool "
                      "--config /run/actrium/agent/config.toml\n", agent)
        self.assertIn("ExecStart=@ROOT@/tools/launcher/actr confidential broker --root @ROOT@ "
                      "--service @SERVICE_UUID@\n", broker)
        for unit in (agent, broker):
            self.assertNotIn("[Install]", unit)
            self.assertIn("NoNewPrivileges=yes\n", unit)
            self.assertEqual(unit.count("ExecStart="), 1)

    def test_runtime_probes_use_the_exact_role_identity(self):
        self.identity.stop()
        (self.tree / "etc/passwd").write_text("asp-agent:x:98:97:agent:/nonexistent:/bin/false\n")
        with patch("stage.run") as run:
            check_runtime(self.tree, self.runtime)
        self.assertEqual(run.call_count, 3)
        for call, expected in zip(run.call_args_list,
                                  (("agent", "98", "97"), ("launcher", "0", "0"),
                                   ("runtime", "65534", "65534")), strict=True):
            args = call.args
            self.assertEqual(args[-2:], ("/usr/local/libexec/actrium-profiles", expected[0]))
            self.assertIn("--unshare-all", args)
            self.assertEqual(args[args.index("--cap-drop") + 1], "ALL")
            self.assertEqual(args[args.index("--uid") + 1], expected[1])
            self.assertEqual(args[args.index("--gid") + 1], expected[2])
        (self.tree / "etc/passwd").write_text("asp-agent:x:0:0:bad:/nonexistent:/bin/false\n")
        with self.assertRaises(ValueError):
            check_runtime(self.tree, self.runtime)
        (self.tree / "etc/group").unlink()
        (self.tree / "etc/group").symlink_to("passwd")
        with self.assertRaisesRegex(ValueError, "untrusted ASP account database"):
            check_runtime(self.tree, self.runtime)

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
        self.assertFalse(check(log, "nvme", False, prerelease=True))
        log += "\nACTRIUM_PROVISIONED state=unenrolled network=off\n"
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
        params = (source, out, None, "pin", ())
        with patch("export.verify") as verify, patch("export.check_original"):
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
