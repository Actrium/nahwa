"""Fast trust, gating and isolation checks for the release command."""
import hashlib
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

cli = runpy.run_path(str(Path(__file__).resolve().parents[1] / "actrium-os"))


class OneCommandTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()

    def test_inventory_uses_names_modes_and_bytes_but_not_locations(self):
        trees = [self.root / name for name in ("left", "right")]
        for tree in trees:
            tree.mkdir()
            (tree / "file").write_text("original")
            (tree / "file").chmod(0o644)
            (tree / "link").symlink_to("file")
        digest = cli["tree_digest"]
        self.assertEqual(digest(trees[0]), digest(trees[1]))
        (trees[0] / "file").chmod(0o600)
        self.assertNotEqual(digest(trees[0]), digest(trees[1]))
        (trees[0] / "file").chmod(0o644)
        (trees[0] / "file").write_text("tampered")
        self.assertNotEqual(digest(trees[0]), digest(trees[1]))
        (trees[0] / "file").write_text("original")
        (trees[0] / "link").unlink()
        (trees[0] / "link").symlink_to("different")
        self.assertNotEqual(digest(trees[0]), digest(trees[1]))

    def test_selected_module_must_not_use_a_link_to_unreviewed_bytes(self):
        (self.root / "module").write_bytes(b"approved")
        (self.root / "alias").symlink_to("module")
        with self.assertRaises(ValueError):
            cli["tree_digest"](self.root, ("alias",))

    def test_download_reverification_requires_no_signing_directory(self):
        config = self.root / "verify.toml"
        release = self.root / "release"
        release.mkdir()
        emu = self.root / "emu"
        emu.mkdir()
        anchor = self.root / "public"
        anchor.write_bytes(b"pinned")
        settings = f"""
[run]
work = "{self.root / 'work'}"
key = "{anchor}"
qemu_tools = "{emu}"
qemu_user = "tester"
[verify]
release = "{release}"
release_sha256 = "{'a' * 64}"
"""
        config.write_text(settings)
        cfg = cli["load"](config, "verify")
        self.assertEqual(set(cli["inventory"](cfg)), {"qemu_tools", "key"})
        self.assertFalse(cfg["run"]["work"].exists())
        for change in (settings.replace("a" * 64, "0" * 63),
                       settings.replace(str(self.root / "work"), str(release / "work")),
                       settings + 'extra = "unexpected"'):
            config.write_text(change)
            with self.assertRaises(ValueError):
                cli["load"](config, "verify")

    def test_reject_unknown_missing_and_changed_pins(self):
        pins = {"mkosi": hashlib.sha256(b"tool").hexdigest()}
        cli["check_pins"](pins, pins)
        for wrong in ({}, dict(pins, unexpected="x"), {"mkosi": "0" * 64}):
            with self.assertRaises(ValueError):
                cli["check_pins"](pins, wrong)

    def test_boot_failure_prevents_export(self):
        calls = []
        command = cli["qualify"]
        config = {"run": {"work": self.root, "key": self.root},
                  "build": {"output": self.root / "out"}}

        def fail(*args, **kwargs):
            calls.append("boot")
            raise RuntimeError("boot rejected")

        def run(*args, **kwargs):
            calls.append(str(args))

        def snapshot(source, output, key, pin, needles, *, readback_dir, qualify):
            calls.append("readback")
            qualify(source, readback_dir, source / "original.raw")
            calls.append("published")

        with patch.dict(command.__globals__, {"run": run, "boot": fail, "export": snapshot}):
            with self.assertRaisesRegex(RuntimeError, "boot rejected"):
                command(config, self.root, "1" * 64)
        self.assertEqual(calls[0], "readback")
        self.assertEqual(calls[-1], "boot")
        self.assertNotIn("export.py", str(calls))
        self.assertFalse(config["build"]["output"].exists())

    def test_boot_namespace_has_no_keys_or_device_passthrough(self):
        cmd = cli["sandbox"](self.root, self.root / "state", 1001, 1002)
        self.assertIn("--unshare-net", cmd)
        self.assertIn("--no-new-privs", cmd)
        self.assertIn("--clear-groups", cmd)
        self.assertNotIn("--dev-bind", cmd)
        self.assertNotIn("keys", str(cmd))
        self.assertIn("--reuid=1001", cmd)
        self.assertIn("--regid=1002", cmd)
        self.assertLess(cmd.index("--no-new-privs"), cmd.index("bwrap"))
        self.assertIn("--unshare-user", cmd)
        self.assertNotIn("--cap-add", cmd)
        self.assertEqual(cmd[cmd.index("--cap-drop") + 1], "ALL")

    def test_never_mount_the_emulator_view_in_the_host_namespace(self):
        with patch("os.stat") as stat:
            stat.return_value.st_ino = 1
            with self.assertRaisesRegex(ValueError, "private mount namespace"):
                cli["view"](self.root, self.root / "state")

    def test_no_publication_when_only_reverifying_a_download(self):
        run = cli["qualify"]
        host = {"work": self.root, "key": self.root}
        history = []
        calls = {"readback": lambda *a, **kw: history.append(("readback", kw["qcow_only"])),
                 "boot": lambda *a: history.append(("boot", a[2])),
                 "run": lambda *a: self.fail("verify must not export")}
        with patch.dict(run.__globals__, calls), patch("builtins.print"):
            run({"run": host}, self.root, "1" * 64)
        self.assertEqual(history, [
            ("readback", True),
            ("boot", self.root / "readback" / cli["preview"].IMAGE),
        ])

    def test_suite_has_disk_positives_and_independent_failures(self):
        secure = cli["DISK_CASES"]
        self.assertTrue({"nvme", "virtio", "bad-root", "bad-tree",
                         "bad-runtime", "missing-runtime", "duplicate-root"} <= set(secure))
        self.assertIn("bad-runtime-signature", cli["EMBEDDED"])


if __name__ == "__main__":
    unittest.main()
