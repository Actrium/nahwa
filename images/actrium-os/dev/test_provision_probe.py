"""Inspect Fresh ASP release inputs and the isolated metadata boot matrix."""
import os
import runpy
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from metadata_probe import CASES
from stage import digest, document

cli = runpy.run_path(str(Path(__file__).resolve().parents[1] / "actrium-os"))


class ProbeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_optional_fresh_asp_profile_inventory_rejects_untrusted_files(self):
        keys = self.root / "keys"
        keys.mkdir(mode=0o700)
        pin = keys / "fresh-asp-profile.json"
        self.assertIsNone(cli["fresh_asp_profile"](keys))
        pin.write_bytes(b"synthetic profile")
        pin.chmod(0o644)
        self.assertEqual(cli["fresh_asp_profile"](keys), digest(pin))
        pin.chmod(0o666)
        with self.assertRaisesRegex(ValueError, "fresh ASP profile"):
            cli["fresh_asp_profile"](keys)
        pin.chmod(0o644)
        alias = keys / "alias"
        os.link(pin, alias)
        with self.assertRaisesRegex(ValueError, "fresh ASP profile"):
            cli["fresh_asp_profile"](keys)
        alias.unlink()
        pin.unlink()
        pin.symlink_to("missing")
        with self.assertRaisesRegex(ValueError, "fresh ASP profile"):
            cli["fresh_asp_profile"](keys)

    def test_release_readback_binds_the_reviewed_fresh_profile_and_rejects_operator(self):
        keys = self.root / "keys"
        keys.mkdir(mode=0o700)
        public = keys / "provision-operator.pub"
        public.write_bytes(b"legacy")
        readback = self.root / "readback"
        trust = readback / "root/etc/actrium/provision-trust.json"
        trust.parent.mkdir(parents=True)
        document(trust, {"format": "nahwa.provision-trust/1", "operator": "00" * 32,
                         "tools": {}})
        release = self.root / "release"
        release.mkdir()
        document(release / "release.json", {"provision_trust_sha256": digest(trust)})
        check = cli["check_release_profile"]
        with self.assertRaisesRegex(ValueError, "no longer supported"):
            check(readback, release, keys, None)
        public.unlink()
        from stage import default_fresh_profile
        generic = readback / "root/etc/actrium/fresh-asp-profile.json"
        document(generic, default_fresh_profile({}))
        with self.assertRaisesRegex(ValueError, "differs"):
            check(readback, release, keys, None)
        document(trust, {"format": "nahwa.provision-trust/1", "tools": {},
                         "asp_profile_sha256": digest(generic)})
        document(release / "release.json", {"provision_trust_sha256": digest(trust)})
        check(readback, release, keys, None)
        fresh = keys / "fresh-asp-profile.json"
        fresh.write_bytes(b'{"format":"actrium.fresh-asp-profile/2"}\n')
        fresh.chmod(0o644)
        approved_fresh = cli["fresh_asp_profile"](keys)
        rb_fresh = readback / "root/etc/actrium/fresh-asp-profile.json"
        rb_fresh.write_bytes(fresh.read_bytes())
        rb_fresh.chmod(0o644)
        document(trust, {"asp_profile_sha256": approved_fresh, "format": "nahwa.provision-trust/1",
                         "tools": {}})
        document(release / "release.json", {"provision_trust_sha256": digest(trust)})
        check(readback, release, keys, approved_fresh)
        with self.assertRaisesRegex(ValueError, "input changed"):
            check(readback, release, keys, "0" * 64)
        document(trust, {"asp_profile_sha256": "0" * 64, "format": "nahwa.provision-trust/1",
                         "tools": {}})
        document(release / "release.json", {"provision_trust_sha256": digest(trust)})
        with self.assertRaisesRegex(ValueError, "differs"):
            check(readback, release, keys, approved_fresh)

    def test_metadata_probes_need_only_the_protocol_constants(self):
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
            self.assertFalse(boot(host, release, raw))
            self.assertFalse(any("metadata_probe.py" in " ".join(c) for c in calls))
            calls.clear()
            host["work"] = self.root / "with-metadata"
            host["work"].mkdir()
            self.assertTrue(boot(host, release, raw, profile))
            self.assertEqual({c[c.index("--case") + 1] for c in calls if "/sdk/dev/metadata_probe.py" in c},
                             set(CASES))
            self.assertFalse(any("fixtures" in c for c in calls))
