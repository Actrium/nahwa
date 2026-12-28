"""Offline tests for the hosted builder. All private keys are temporary."""
import base64
import hashlib
import io
import os
from pathlib import Path
import runpy
import tarfile
import tempfile
import tomllib
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sources = runpy.run_path(str(HERE / "os_sources.py"))
ubuntu = runpy.run_path(str(HERE / "os_ubuntu.py"))
release = runpy.run_path(str(HERE / "os_release.py"))


class SourceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.cache = sources["Cache"](self.root / "objects")
        self.sha = hashlib.sha256(b"official").hexdigest()

    def test_pins_and_platform_are_consistent(self):
        sources["validate"]()
        self.assertNotIn("dstack", sources["LOCK"]["archives"])
        with patch.dict(sources["SPEC"], dstack_revision="0" * 40):
            with self.assertRaisesRegex(ValueError, "dstack revision"):
                sources["validate"]()
        with patch.dict(sources["LOCK"]["archives"]["sdk"], version="wrong"):
            with self.assertRaises(ValueError):
                sources["validate"]()

    def test_sdk_lock_must_match_the_runtime_and_archive(self):
        root = HERE.parent
        for name in ("Cargo.toml", "Cargo.lock", "crates/nahwa-collector/Cargo.lock",
                     "images/actrium-os/runtime.toml",
                     "images/actrium-os/sources.toml"):
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((root / name).read_bytes())
        checked = sources["SDK_CHECK"]["checked_sdk"]
        revision, source = checked(self.root)
        self.assertTrue(source.endswith("#" + revision))
        collector = self.root / "crates/nahwa-collector/Cargo.lock"
        original = collector.read_text()
        version, = [p["version"] for p in tomllib.loads(original)["package"]
                    if p["name"] == "actr-protocol"]
        for wrong in (original.replace(source, source[:-40] + "f" * 40),
                      original.replace(f'source = "{source}"', ""),
                      original.replace(f'version = "{version}"', 'version = "0.0.0"'),
                      original.replace('name = "actr-protocol"', 'name = "other"')):
            collector.write_text(wrong)
            with self.assertRaisesRegex(ValueError, "Collector lock"):
                checked(self.root)
        collector.write_text(original)
        lock = self.root / "Cargo.lock"
        original_lock = lock.read_text()
        lock.write_text(original_lock.replace("#" + revision, "#" + "f" * 40, 1))
        with self.assertRaisesRegex(ValueError, "unapproved locked"):
            checked(self.root)
        lock.write_text(original_lock)
        manifest = self.root / "Cargo.toml"
        manifest.write_text(manifest.read_text().replace(
            f'git = "https://github.com/Actrium/actrium.git", rev = "{revision}"',
            'path = ".local/actrium"', 1,
        ))
        with self.assertRaisesRegex(ValueError, "missing Git-pinned"):
            checked(self.root)

    def test_offline_inputs_include_collector_registry_dependencies_only(self):
        for name in ("sdk", "syd"):
            (self.root / name).mkdir()
            (self.root / name / "Cargo.lock").write_text("version = 4\npackage = []\n")
        registry = sources["registry_crates"](self.root)
        lock = HERE.parent / "crates/nahwa-collector/Cargo.lock"
        for package in tomllib.loads(lock.read_text())["package"]:
            key = f"{package['name']}-{package['version']}"
            if "checksum" in package:
                self.assertEqual(registry[key], (package["name"], package["checksum"]))
            else:
                self.assertNotIn(key, registry)
        # The standalone SDK and Syd locks cannot supply Git replacements.
        (self.root / "syd/Cargo.lock").write_bytes(lock.read_bytes())
        with self.assertRaisesRegex(ValueError, "ambiguous or unpinned"):
            sources["registry_crates"](self.root)

    def test_reverify_cache_hit_and_repair_corruption(self):
        url = "https://packages.example/source"
        def fetch(cmd, **kwargs):
            Path(cmd[cmd.index("--output") + 1]).write_bytes(b"official")

        with patch("subprocess.run", side_effect=fetch) as call:
            blob = self.cache.get(url, self.sha)
            self.assertEqual(blob.read_bytes(), b"official")
            self.assertEqual(blob, self.cache.get(url, self.sha))
            call.assert_called_once()
            blob.write_bytes(b"wrong")
            self.assertEqual(self.cache.get(url, self.sha).read_bytes(), b"official")
            self.assertEqual(call.call_count, 2)

    def test_no_unsafe_fallback(self):
        for url, pin in [("http://packages.example/x", self.sha), ("https://packages.example/x", "../input")]:
            with self.assertRaises(ValueError):
                self.cache.get(url, pin)
        with patch("subprocess.run"), self.assertRaises(ValueError):
            self.cache.get("https://packages.example/source", self.sha)
        self.assertEqual(list(self.cache.folder.iterdir()), [])
        (self.cache.folder / self.sha).symlink_to(self.root / "missing")
        with self.assertRaises(ValueError):
            self.cache.get("https://packages.example/source", self.sha)

    def test_exact_signed_index_name_and_size(self):
        name = "main/binary-amd64/Packages.xz"
        line = f" {self.sha}   12345 {name}\n"
        parser = ubuntu["index_digest"]
        self.assertEqual(parser("\nSHA256:\n" + line, name), (self.sha, 12345))
        for raw in (line * 2, line.replace("main/", "universe/"), line.replace(".xz", "axz")):
            with self.assertRaises(ValueError):
                parser("\nSHA256:\n" + raw, name)

    def test_archive_escape_is_rejected(self):
        archive = self.root / "source"
        with tarfile.open(archive, "w") as t:
            entry = tarfile.TarInfo("source/../outside")
            entry.size = 1
            t.addfile(entry, io.BytesIO(b"x"))
        with self.assertRaises(ValueError):
            sources["unpack"](archive, self.root / "tree")
        self.assertFalse((self.root / "outside").exists())

    def test_metadata_is_text_only(self):
        path = self.root / "usr/lib/python3/dist-packages/cloudinit/sources"
        path.mkdir(parents=True)
        script = path / "DataSourceExample.py"
        script.write_text('raise Exception("never import this file")\nmetadata_urls = ["http://192.0.2.1"]\n'
                          'return "X-example-ecs-metadata-token"\n'
                          'return self.imdsv2_token_put_header + "-ttl-seconds"\n')
        output = self.root / "metadata.toml"
        sources["metadata_constants"](self.root, output)
        self.assertIn("X-example-ecs-metadata-token-ttl-seconds", output.read_text())
        (path / "DataSourceSecond.py").write_bytes(script.read_bytes())
        with self.assertRaises(ValueError):
            sources["metadata_constants"](self.root, output)

    def test_one_signing_secret_produces_stable_anchor(self):
        from cryptography.hazmat.primitives import serialization as enc
        from cryptography.hazmat.primitives.asymmetric import ed25519
        key = ed25519.Ed25519PrivateKey.generate()
        pem = key.private_bytes(enc.Encoding.PEM, enc.PrivateFormat.PKCS8, enc.NoEncryption())
        body = "".join(pem.decode("ascii").splitlines()[1:-1])
        for i, value in (("a", body), ("b", body[:32] + "\r\n" + body[32:] + "\n")):
            private = self.root / ("keys-" + i)
            private.mkdir()
            anchors = self.root / i
            with patch.dict(os.environ, {"OS_RELEASE_KEY_B64": value}):
                signing_key = release["load_release_key"]()
                self.assertNotIn("OS_RELEASE_KEY_B64", os.environ)
                release["prepare_keys"](private, anchors, signing_key)
            self.assertEqual(sorted(p.name for p in anchors.iterdir()), ["release.pub"])
            self.assertEqual(enc.load_pem_public_key((anchors / "release.pub").read_bytes()),
                             key.public_key())
            self.assertEqual({p.name for p in private.iterdir()}, {"dev.pem", "exclude"})
            self.assertEqual((private / "dev.pem").stat().st_mode & 0o777, 0o600)
            self.assertTrue((private / "dev.pem").read_bytes() == pem)
            self.assertTrue(body in (private / "exclude").read_text().splitlines())
        self.assertEqual((self.root / "a/release.pub").read_bytes(), (self.root / "b/release.pub").read_bytes())

    def test_signing_secret_rejects_invalid_inputs_before_running_commands(self):
        from cryptography.hazmat.primitives import serialization as enc
        from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
        key = ed25519.Ed25519PrivateKey.generate()
        pem = key.private_bytes(enc.Encoding.PEM, enc.PrivateFormat.PKCS8, enc.NoEncryption())
        body = "".join(pem.decode("ascii").splitlines()[1:-1])
        wrong = x25519.X25519PrivateKey.generate().private_bytes(
            enc.Encoding.DER, enc.PrivateFormat.PKCS8, enc.NoEncryption())
        encrypted = key.private_bytes(enc.Encoding.DER, enc.PrivateFormat.PKCS8,
                                      enc.BestAvailableEncryption(os.urandom(16)))
        for value in (None, "", " ", "!" + body, body[:-4], pem.decode("ascii"),
                      base64.b64encode(pem).decode(), base64.b64encode(wrong).decode(),
                      base64.b64encode(encrypted).decode(), body + body):
            with patch.dict(os.environ, {} if value is None else {"OS_RELEASE_KEY_B64": value}, clear=True), \
                    patch("sys.argv", ["os_release.py", "qualify"]), \
                    patch("os.umask"), patch("subprocess.run") as run:
                with self.assertRaises(release["ReleaseError"]) as caught:
                    release["main"]()
                self.assertNotIn("OS_RELEASE_KEY_B64", os.environ)
                self.assertTrue(body not in str(caught.exception))
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
