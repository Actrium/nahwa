"""Offline release tests. Never contact a service or load a signing key."""
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ci = runpy.run_path(str(Path(__file__).with_name("os_release.py")))
Error = ci["ReleaseError"]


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
        self.sums = self.folder / "SHA256SUMS"
        self.sums.write_text("".join(f"{ci['digest'](p)}  {p.name}\n" for p in (self.disk, self.bundle)))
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
        self.assertEqual(len(check(release, self.hashes, self.tag, "expected")), 3)
        asset = dict(name=self.disk.name, state="uploaded", digest="sha256:" + self.hashes[self.disk.name])
        self.assertEqual(len(check(dict(release, assets=[asset]), self.hashes, self.tag, "expected")), 2)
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
                    self.assertEqual(len(draft["assets"]), 3)
                    draft["isDraft"] = False
                else:
                    self.fail("unknown operation")

            with patch.dict(publish.__globals__, gh=github, tag_unchanged=lambda *args: None,
                            authenticate=lambda *args: None), patch("builtins.print"):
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


if __name__ == "__main__":
    unittest.main()
