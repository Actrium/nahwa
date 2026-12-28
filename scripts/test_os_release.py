"""Offline release tests. Never contact a service or load a signing key."""
import json
import io
import hashlib
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from unittest.mock import patch

ci = runpy.run_path(str(Path(__file__).with_name("os_release.py")))
Error = ci["ReleaseError"]
ABSENT = object()


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.folder = self.work / "delivery"
        self.folder.mkdir()
        self.tag = "v1.0.0-alpha.1"
        self.disk = self.folder / "actrium-os-1.0.0-alpha.1-x86_64.qcow2"
        self.bundle = self.folder / "verification.tar.gz"
        self.disk.write_bytes(b"generated disk")
        self.bundle.write_bytes(b"generated bundle")
        self.attestation = self.folder / "attestation.json"
        self.attestation.write_bytes(b'{}\n')
        self.signature = self.folder / "attestation.sig"
        self.signature.write_bytes(bytes(64))
        self.sums = self.folder / "SHA256SUMS"
        self.sums.write_text("".join(f"{ci['digest'](p)}  {p.name}\n" for p in
                                     (self.disk, self.bundle, self.attestation, self.signature)))
        self.hashes = ci["asset_set"](self.folder, self.tag)

    def test_exact_version_contract(self):
        for version in ("1.0.0-alpha.1", "1.0.0-rc.2", "1.0.0"):
            for file in ("images/actrium-os/runtime.toml", "bins/actr/Cargo.toml",
                         "crates/nahwa-provision/Cargo.toml"):
                target = self.work / file
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(f'os_version="{version}"\n[runtime_bundle]\nversion="{version}"\n'
                                  f'[package]\nversion="{version}"\n')
            self.assertEqual(ci["version"]("v" + version, self.work), version)
        for tag in ("v2.0.0", "v1.0.0-alpha.0", "v1.0.0/extra", "v01.0.0", "v1.0.0\n"):
            with self.assertRaises(Error):
                ci["version"](tag, self.work)

    def test_os_tag_is_independent_of_pinned_runtime(self):
        spec = self.work / "images/actrium-os/runtime.toml"
        spec.parent.mkdir(parents=True)
        spec.write_text('os_version="1.2.0"\n[runtime_bundle]\nversion="1.0.0"\n')
        for folder in ("bins/actr", "crates/nahwa-provision"):
            manifest = self.work / folder / "Cargo.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text('[package]\nversion="1.0.0"\n')
        self.assertEqual(ci["version"]("v1.2.0", self.work), "1.2.0")
        manifest.write_text('[package]\nversion="1.2.0"\n')
        with self.assertRaises(Error):
            ci["version"]("v1.2.0", self.work)

    def test_reject_additions_changes_and_links(self):
        extra = self.folder / "extra"
        extra.touch()
        with self.assertRaises(Error):
            ci["asset_set"](self.folder, self.tag)
        extra.unlink()
        self.disk.write_bytes(b"modified")
        with self.assertRaises(Error):
            ci["asset_set"](self.folder, self.tag)
        self.disk.unlink()
        self.disk.symlink_to(self.bundle)
        with self.assertRaises(Error):
            ci["asset_set"](self.folder, self.tag)

    def test_no_overwrite_or_partial_publication(self):
        release = dict(isDraft=True, isPrerelease=True, tagName=self.tag, body="expected", assets=[])
        check = ci["outstanding"]
        self.assertEqual(len(check(release, self.hashes, self.tag, "expected")), 5)
        asset = dict(name=self.disk.name, state="uploaded", digest="sha256:" + self.hashes[self.disk.name])
        self.assertEqual(len(check(dict(release, assets=[asset]), self.hashes, self.tag, "expected")), 4)
        for fields in (dict(isDraft=False), dict(tagName="other"), dict(body="other"),
                       dict(assets=[asset, asset]), dict(assets=[dict(asset, state="pending")]),
                       dict(assets=[dict(asset, digest="different")]), dict(assets=[dict(asset, name="extra")])):
            with self.assertRaises(Error):
                check(dict(release, **fields), self.hashes, self.tag, "expected")

    def test_tag_must_still_resolve_to_original_commit(self):
        tag = ci["tag_unchanged"]
        ref = "refs/tags/" + self.tag
        for raw in (f"aa\t{ref}", f"bb\t{ref}\naa\t{ref}^{{}}"):
            with patch.dict(tag.__globals__, command=lambda *a: raw.encode()):
                tag(self.tag, "aa")
                with self.assertRaises(Error):
                    tag(self.tag, "cc")

    def test_draft_until_all_remote_hashes_match(self):
        publish = ci["publish"]
        for fail in (True, False):
            actions, draft = [], {}

            def github(action, tag, *args):
                actions.append(action)
                if action == "view":
                    if not draft:
                        raise subprocess.CalledProcessError(1, "gh")
                    return json.dumps(draft)
                if action == "create":
                    self.assertIn("--draft", args)
                    self.assertIn("--prerelease", args)
                    draft.update(tagName=tag, body=args[args.index("--notes") + 1], isDraft=True, isPrerelease=True, assets=[])
                elif action == "upload":
                    file = args[0]
                    draft["assets"].append(dict(name=file.name, state="uploaded",
                                                digest="sha256:" + ("bad" if fail else ci["digest"](file))))
                elif action == "edit":
                    self.assertEqual(len(draft["assets"]), 5)
                    draft["isDraft"] = False
                else:
                    self.fail("unknown operation")

            with patch.dict(publish.__globals__, gh=github, tag_unchanged=lambda *args: None,
                            verify_attestation=lambda *args: None,
                            readback_attestation=lambda *args: None), patch("builtins.print"):
                if fail:
                    with self.assertRaises(Error):
                        publish(self.work, self.tag, "abc")
                    self.assertNotIn("edit", actions)
                else:
                    publish(self.work, self.tag, "abc")
                    self.assertFalse(draft["isDraft"])

    def test_invalid_bundle_fails_before_any_remote_mutation(self):
        publish = ci["publish"]
        with patch.dict(publish.__globals__, gh=lambda *args: self.fail("unexpected GitHub call"),
                        tag_unchanged=lambda *args: None), self.assertRaises(ci["tarfile"].ReadError):
            publish(self.work, self.tag, "abc")

    def test_real_compact_generation_signature_and_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            make_fixture(work)
            hashes = ci["asset_set"](work / "delivery", self.tag)
            ci["verify_attestation"](work, self.tag, hashes)
            body = work / "delivery/attestation.json"
            self.assertLess(len(body.read_bytes()), 4096)
            statement = json.loads(body.read_bytes())
            self.assertEqual(statement["os_version"], self.tag[1:])
            self.assertNotIn("release.pub", statement)
            self.assertEqual(statement["provision_trust_sha256"], "a1" * 32)
            for name in ("attestation.json", "attestation.sig"):
                target = work / "delivery" / name
                original = target.read_bytes()
                target.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                with self.assertRaises((Error, subprocess.CalledProcessError)):
                    ci["verify_attestation"](work, self.tag, hashes)
                target.write_bytes(original)

    def test_compact_attestation_commits_to_authenticated_provision_trust(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            trust = "a1" * 32
            make_fixture(work, release_trust=trust, input_trust=trust)
            folder = work / "delivery"
            hashes = ci["asset_set"](folder, self.tag)
            ci["verify_attestation"](work, self.tag, hashes)
            body = folder / "attestation.json"
            statement = json.loads(body.read_bytes())
            self.assertEqual(statement["provision_trust_sha256"], trust)
            with tarfile.open(folder / "verification.tar.gz", "r:gz") as archive:
                release_bytes = archive.extractfile("release.json").read()
            self.assertEqual(json.loads(release_bytes)["provision_trust_sha256"], trust)
            self.assertEqual(statement["os_release_sha256"], hashlib.sha256(release_bytes).hexdigest())

            # Recomputing the outer checksum cannot substitute the signed pin.
            statement["provision_trust_sha256"] = "b2" * 32
            body.write_bytes(ci["canonical"](statement))
            names = (self.disk.name, "verification.tar.gz", "attestation.json", "attestation.sig")
            (folder / "SHA256SUMS").write_text("".join(
                f"{ci['digest'](folder / name)}  {name}\n" for name in names))
            hashes = ci["asset_set"](folder, self.tag)
            with self.assertRaises(Error):
                ci["verify_attestation"](work, self.tag, hashes)

    def test_compact_attestation_omits_debug_enabled(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, mode in (("legacy", ABSENT), ("non-debug", False), ("debug", True)):
                work = root / name
                work.mkdir()
                make_fixture(work, debug_enabled=mode)
                statement = json.loads((work / "delivery/attestation.json").read_bytes())
                self.assertNotIn("debug_enabled", statement)

    def test_reject_inconsistent_or_invalid_signed_provision_trust(self):
        good = "a1" * 32
        bad_values = (None, False, {}, [], "", "0" * 64, "A1" * 32,
                      "g1" * 32, "1" * 63, "1" * 65)
        cases = [(value, value) for value in bad_values]
        cases += [(ABSENT, ABSENT), (good, ABSENT), (ABSENT, good), (good, "b2" * 32)]
        with tempfile.TemporaryDirectory() as tmp:
            for index, (release_trust, input_trust) in enumerate(cases):
                with self.subTest(release_trust=release_trust, input_trust=input_trust):
                    with self.assertRaises(Error):
                        make_fixture(Path(tmp) / str(index),
                                     release_trust=release_trust, input_trust=input_trust)

    def test_reject_unpaired_fresh_trust(self):
        for name, trust in (("provision-trust", "a1" * 32), ("fresh-asp-profile", ABSENT)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp, self.assertRaises(Error):
                raw = ci["canonical"]({"os": {"etc/actrium/" + name + ".json": "a1" * 32}})
                make_fixture(Path(tmp), release_trust=trust, raw_inputs=raw)

    def test_reject_ambiguous_authenticated_inputs(self):
        # A duplicate object could otherwise conceal a trust-file commitment.
        raw = (b'{"os":{"etc/actrium/provision-trust.json":"' + b"a1" * 32
               + b'"},"os":{}}\n')
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(Error):
            make_fixture(Path(tmp), raw_inputs=raw)

    def test_readback_requires_exact_remote_bytes(self):
        function = ci["readback_attestation"]
        def download(action, tag, *args):
            self.assertEqual(action, "download")
            folder = Path(args[args.index("--dir") + 1])
            for name in ("attestation.json", "attestation.sig"):
                (folder / name).write_bytes((self.folder / name).read_bytes())
        with patch.dict(function.__globals__, gh=download):
            function(self.tag, self.hashes)
            self.attestation.write_bytes(b"different")
            with self.assertRaises(Error):
                function(self.tag, self.hashes)

    def test_signed_source_corruption_is_rejected_even_after_rehash(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            make_fixture(work)
            bundle = work / "delivery/verification.tar.gz"
            with tarfile.open(bundle, "r:gz") as archive:
                parts = {entry.name: archive.extractfile(entry).read() for entry in archive}
            signature = parts["runtime/manifest.sig"]
            parts["runtime/manifest.sig"] = bytes([signature[0] ^ 1]) + signature[1:]
            with tarfile.open(bundle, "w:gz") as archive:
                for name, value in sorted(parts.items()):
                    entry = tarfile.TarInfo(name)
                    entry.size = len(value)
                    archive.addfile(entry, io.BytesIO(value))
            folder = work / "delivery"
            names = (self.disk.name, "verification.tar.gz", "attestation.json", "attestation.sig")
            (folder / "SHA256SUMS").write_text("".join(
                f"{ci['digest'](folder / name)}  {name}\n" for name in names))
            hashes = ci["asset_set"](folder, self.tag)
            with self.assertRaises((Error, subprocess.CalledProcessError)):
                ci["verify_attestation"](work, self.tag, hashes)


def make_fixture(work, *, release_trust="a1" * 32, input_trust="a1" * 32, raw_inputs=ABSENT, debug_enabled=ABSENT):
    """Generate a disposable release using synthetic inputs and a temporary key."""
    work.mkdir(parents=True, exist_ok=True)
    folder = work / "delivery"
    folder.mkdir()
    anchors = work / "inputs/anchors"
    anchors.mkdir(parents=True)
    tag = "v1.0.0-alpha.1"
    image = f"actrium-os-{tag[1:]}-x86_64.qcow2"
    (folder / image).write_bytes(b"synthetic image")
    repo = Path(__file__).resolve().parent.parent
    osdir = repo / "images/actrium-os"
    runtime_version = tomllib.loads((osdir / "runtime.toml").read_text())["runtime_bundle"]["version"]
    sha = lambda data: __import__("hashlib").sha256(data).hexdigest()
    boot_names = ("boot/BOOTX64.EFI", "boot/cmdline.txt", "boot/initramfs.cpio.gz", "boot/vmlinuz")
    parts = {name: ("synthetic " + name).encode() for name in (
        *boot_names, "boot/os-release", "guest.packages", "inputs.json",
        "runtime/runtime.squashfs", "runtime/runtime.verity", "tools.packages")}
    inputs = {"os": {}}
    if input_trust is not ABSENT:
        inputs["os"]["etc/actrium/provision-trust.json"] = input_trust
        inputs["os"]["etc/actrium/fresh-asp-profile.json"] = "c3" * 32
    parts["inputs.json"] = ci["canonical"](inputs) if raw_inputs is ABSENT else raw_inputs
    with tempfile.TemporaryDirectory() as tmp:
        private = Path(tmp) / "synthetic.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", private],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with (anchors / "release.pub").open("wb") as public:
            subprocess.run(["openssl", "pkey", "-in", private, "-pubout"], check=True,
                           stdout=public, stderr=subprocess.DEVNULL)

        class Signer:
            def sign(self, value):
                src, dst = Path(tmp) / "input", Path(tmp) / "signature"
                src.write_bytes(value)
                subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", private,
                                "-in", src, "-out", dst], check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return dst.read_bytes()

        signer = Signer()
        parts["release.pub"] = (anchors / "release.pub").read_bytes()
        root = sha(b"synthetic root")
        verity = {"hash": sha(b"synthetic runtime root")}
        runtime = {"format": "nahwa.runtime.preview/1", "version": runtime_version,
                   "rootfs": root, "admission": "none", "entry": "bin/actr",
                   "sha256": sha(b"synthetic executable"), "verity": verity}
        parts["runtime/manifest.json"] = ci["canonical"](runtime)
        parts["runtime/manifest.sig"] = signer.sign(parts["runtime/manifest.json"])
        checks = {name: sha(value) for name, value in parts.items()}
        checks[image] = ci["digest"](folder / image)
        parts["SHA256SUMS"] = "".join(f"{checks[name]}  {name}\n" for name in sorted(checks)).encode()
        boot = {name: "12" * 48 for name in (
            "pe_sha384", "kernel_pe_sha384", "load_options_sha384", "initrd_sha384")}
        for field, name in zip(("uki_sha256", "cmdline_sha256", "initrd_sha256", "linux_sha256"), boot_names):
            boot[field] = checks[name]
        release = {"format": "nahwa.uefi.preview/2", "private_release": False,
                   "platform": "tdx", "profile": "oci_gpu", "base": {"architecture": "x86-64"},
                   "os_version": tag[1:], "runtime_version": runtime_version,
                   "qcow2_sha256": checks[image], "gpt_sha256": sha(b"test GPT"),
                   "qcow2": image, "image": image[:-6] + ".raw", "checksums": sha(parts["SHA256SUMS"]),
                   "rootfs": {"hash": root}, "runtime": verity, "admission": "none", "boot_reference": boot}
        if release_trust is not ABSENT:
            release["provision_trust_sha256"] = release_trust
        if debug_enabled is not ABSENT:
            release["debug_enabled"] = debug_enabled
        parts["release.json"] = ci["canonical"](release)
        parts["release.sig"] = signer.sign(parts["release.json"])
        with tarfile.open(folder / "verification.tar.gz", "w:gz") as archive:
            for name, value in sorted(parts.items()):
                entry = tarfile.TarInfo(name)
                entry.size = len(value)
                archive.addfile(entry, io.BytesIO(value))
        (folder / "SHA256SUMS").write_text("".join(
            f"{ci['digest'](folder / name)}  {name}\n" for name in (image, "verification.tar.gz")))
        with patch.dict(ci["authenticate"].__globals__, OS=osdir):
            ci["create_attestation"](work, tag, signer)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--emit-fixture":
        make_fixture(Path(sys.argv[2]))
    else:
        unittest.main()
