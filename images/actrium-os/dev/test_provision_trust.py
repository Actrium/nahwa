"""Exercise the immutable provisioning trust manifest with generated test keys."""

import base64
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from provision_media import public
from stage import (
    FRESH_ASP_PROFILE,
    FRESH_ASP_PROFILE_FORMAT,
    FRESH_ASP_PROFILE_INPUT,
    PROVISION_TOOLS,
    PROVISION_TRUST,
    PROVISION_TRUST_FORMAT,
    PROVISION_TRUST_FORMAT_V2,
    check_provision_trust,
    installed_provision_tools,
    stage_provision_trust,
)
from verify import verify_provision_trust


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required")
class ProvisionTrustTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.root = self.base / "root"
        self.runtime = self.base / "runtime"
        self.keys = self.base / "keys"
        self.root.mkdir()
        self.runtime.mkdir()
        self.keys.mkdir()
        self.operator = self.keys / "provision-operator.pub"

        for idx, (_, (partition, relative)) in enumerate(PROVISION_TOOLS.items()):
            root = self.root if partition == "root" else self.runtime
            file = root / relative
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(f"synthetic installed component {idx}".encode())
            file.chmod(0o644)

        self.key_pair("release")
        self.key_pair("operator")
        anchor = self.root / "etc/actrium/runtime.pub"
        anchor.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.base / "release.pub", anchor)
        shutil.copyfile(self.base / "operator.pub", self.operator)
        self.operator.chmod(0o644)

    def key_pair(self, name):
        private = self.base / f"{name}.pem"
        public_key = self.base / f"{name}.pub"
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "ED25519", "-out", private],
            check=True, capture_output=True,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", private, "-pubout", "-out", public_key],
            check=True, capture_output=True,
        )

    def stage(self):
        return stage_provision_trust(self.root, self.runtime, self.keys)

    def test_signed_inputs_include_final_tools_and_operator(self):
        digest = self.stage()
        path = self.root / PROVISION_TRUST
        raw = path.read_bytes()
        manifest = json.loads(raw)
        self.assertEqual(
            raw,
            (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode(),
        )
        self.assertEqual(manifest["format"], PROVISION_TRUST_FORMAT)
        self.assertEqual(manifest["operator"], public(self.operator.read_bytes()).hex())
        self.assertEqual(set(manifest["tools"]), set(PROVISION_TOOLS))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        for role, (partition, relative) in PROVISION_TOOLS.items():
            root = self.root if partition == "root" else self.runtime
            expected = hashlib.sha256((root / relative).read_bytes()).hexdigest()
            self.assertEqual(manifest["tools"][role], expected)
        self.assertEqual(check_provision_trust(self.root, self.runtime), digest)
        release = {"provision_trust_sha256": digest}
        inputs = {"os": {PROVISION_TRUST: digest}}
        verify_provision_trust(self.root, self.runtime, release, inputs)

    def test_missing_optional_key_has_no_manifest_or_commitment(self):
        self.operator.unlink()
        self.assertIsNone(self.stage())
        verify_provision_trust(self.root, self.runtime, {}, {"os": {}})
        self.assertFalse((self.root / PROVISION_TRUST).exists())
        with self.assertRaisesRegex(ValueError, "signed release"):
            verify_provision_trust(
                self.root, self.runtime, {"provision_trust_sha256": "a" * 64}, {"os": {}}
            )
        with self.assertRaisesRegex(ValueError, "signed release"):
            verify_provision_trust(self.root, self.runtime, {"provision_trust_sha256": None}, {"os": {}})

    def test_rejects_altered_root_and_runtime_tools(self):
        self.stage()
        for role in ("syd-oci", "actr"):
            partition, relative = PROVISION_TOOLS[role]
            root = self.root if partition == "root" else self.runtime
            path = root / relative
            before = path.read_bytes()
            path.write_bytes(before + b" modified")
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, "installed tools"):
                check_provision_trust(self.root, self.runtime)
            path.write_bytes(before)

    def test_rejects_missing_or_unmatched_signed_commitments(self):
        digest = self.stage()
        correct = {"provision_trust_sha256": digest}
        inputs = {"os": {PROVISION_TRUST: digest}}
        for release, record in (
            ({}, inputs),
            ({"provision_trust_sha256": "a" * 64}, inputs),
            (correct, {"os": {}}),
            (correct, {"os": {PROVISION_TRUST: "b" * 64}}),
        ):
            with self.subTest(release=release, record=record):
                with self.assertRaisesRegex(ValueError, "signed release"):
                    verify_provision_trust(self.root, self.runtime, release, record)

    def test_rejects_reused_release_key_and_private_or_malformed_inputs(self):
        shutil.copyfile(self.base / "release.pub", self.operator)
        with self.assertRaisesRegex(ValueError, "reused"):
            self.stage()
        shutil.copyfile(self.base / "operator.pem", self.operator)
        with self.assertRaises(ValueError):
            self.stage()
        self.operator.write_bytes(b"invalid")
        with self.assertRaises(ValueError):
            self.stage()
        spki = bytes.fromhex("302a300506032b6570032100") + bytes(32)
        self.operator.write_bytes(
            b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(spki) + b"\n-----END PUBLIC KEY-----\n"
        )
        with self.assertRaisesRegex(ValueError, "operator"):
            self.stage()
        self.operator.unlink()
        self.operator.symlink_to(self.base / "operator.pub")
        with self.assertRaisesRegex(ValueError, "operator"):
            self.stage()

    def test_rejects_writable_trust_directory_during_build_and_readback(self):
        directory = (self.root / PROVISION_TRUST).parent
        directory.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "directory"):
            self.stage()
        directory.chmod(0o755)
        self.stage()
        directory.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "manifest"):
            check_provision_trust(self.root, self.runtime)

    def test_rejects_manifest_tampering_and_noncanonical_encoding(self):
        self.stage()
        path = self.root / PROVISION_TRUST
        raw = path.read_bytes()
        original = json.loads(raw)
        mutations = []
        changed = dict(original)
        changed["extra"] = True
        mutations.append(json.dumps(changed, sort_keys=True, separators=(",", ":")).encode() + b"\n")
        changed = dict(original)
        changed["operator"] = "0" * 64
        mutations.append(json.dumps(changed, sort_keys=True, separators=(",", ":")).encode() + b"\n")
        changed = dict(original)
        changed["tools"] = dict(original["tools"])
        changed["tools"].pop("bwrap")
        mutations.append(json.dumps(changed, sort_keys=True, separators=(",", ":")).encode() + b"\n")
        mutations.append(raw.rstrip(b"\n") + b" ")
        for content in mutations:
            path.write_bytes(content)
            with self.subTest(content=content[:30]), self.assertRaises(ValueError):
                check_provision_trust(self.root, self.runtime)
        path.write_bytes(raw)
        path.chmod(0o666)
        with self.assertRaisesRegex(ValueError, "manifest"):
            check_provision_trust(self.root, self.runtime)

    def test_rejects_symlink_and_hardlink_substitution(self):
        partition, relative = PROVISION_TOOLS["bwrap"]
        self.assertEqual(partition, "root")
        file = self.root / relative
        original = file.read_bytes()
        file.unlink()
        file.symlink_to(self.base / "operator.pub")
        with self.assertRaisesRegex(ValueError, "tool"):
            self.stage()
        file.unlink()
        file.write_bytes(original)
        os.link(file, self.base / "extra-hardlink")
        with self.assertRaisesRegex(ValueError, "tool"):
            self.stage()

    def write_fresh_profile(self, *, tools=None):
        profile = {
            "agent_ca_pem": "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n",
            "ca_pem": "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n",
            "cpu_millis": 2000,
            "format": FRESH_ASP_PROFILE_FORMAT,
            "memory_bytes": 4 * 1024 * 1024 * 1024,
            "network": None,
            "port": 8443,
            "tools": installed_provision_tools(self.root, self.runtime) if tools is None else tools,
        }
        raw = (json.dumps(profile, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
        path = self.keys / FRESH_ASP_PROFILE_INPUT
        path.write_bytes(raw)
        path.chmod(0o644)
        return path, raw

    def test_fresh_asp_profile_stages_trust_v2_without_operator(self):
        self.operator.unlink()
        _, raw_profile = self.write_fresh_profile()
        profile_digest = hashlib.sha256(raw_profile).hexdigest()
        digest = self.stage()
        trust_path = self.root / PROVISION_TRUST
        profile_path = self.root / FRESH_ASP_PROFILE
        manifest = json.loads(trust_path.read_bytes())
        self.assertEqual(manifest["format"], PROVISION_TRUST_FORMAT_V2)
        self.assertEqual(manifest["asp_profile_sha256"], profile_digest)
        self.assertNotIn("operator", manifest)
        self.assertEqual(profile_path.read_bytes(), raw_profile)
        self.assertEqual(stat.S_IMODE(profile_path.stat().st_mode), 0o644)
        self.assertEqual(check_provision_trust(self.root, self.runtime), digest)
        release = {"provision_trust_sha256": digest, "debug_enabled": True}
        inputs = {"os": {PROVISION_TRUST: digest, FRESH_ASP_PROFILE: profile_digest}}
        verify_provision_trust(self.root, self.runtime, release, inputs)
        with self.assertRaisesRegex(ValueError, "signed release"):
            verify_provision_trust(
                self.root, self.runtime, {"provision_trust_sha256": digest, "debug_enabled": False}, inputs
            )
        with self.assertRaisesRegex(ValueError, "signed release"):
            verify_provision_trust(self.root, self.runtime, release, {"os": {PROVISION_TRUST: digest}})
        with self.assertRaisesRegex(ValueError, "signed release"):
            verify_provision_trust(
                self.root,
                self.runtime,
                release,
                {"os": {PROVISION_TRUST: digest, FRESH_ASP_PROFILE: "0" * 64}},
            )

    def test_fresh_asp_profile_rejects_operator_mix_and_tampering(self):
        self.write_fresh_profile()
        with self.assertRaisesRegex(ValueError, "cannot combine"):
            self.stage()
        self.operator.unlink()
        self.stage()
        profile_path = self.root / FRESH_ASP_PROFILE
        profile_path.write_bytes(profile_path.read_bytes() + b"\n")
        with self.assertRaises(ValueError):
            check_provision_trust(self.root, self.runtime)

    def test_fresh_asp_profile_rejects_embedded_provider(self):
        self.operator.unlink()
        path, raw = self.write_fresh_profile()
        profile = json.loads(raw)
        profile["provider"] = "pool.example"
        path.write_bytes(
            (json.dumps(profile, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
        )
        with self.assertRaisesRegex(ValueError, "fresh ASP profile"):
            self.stage()


if __name__ == "__main__":
    unittest.main()
