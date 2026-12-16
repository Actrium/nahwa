"""Offline tests for the hosted builder. All private keys are temporary."""
import base64
import hashlib
import io
import os
from pathlib import Path
import runpy
import tarfile
import tempfile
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
        with patch.dict(sources["LOCK"]["archives"]["sdk"], version="wrong"):
            with self.assertRaises(ValueError):
                sources["validate"]()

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

    def test_two_signing_secrets_produce_stable_independent_anchors(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization as enc
        from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
        keys = {"RELEASE_KEY": ed25519.Ed25519PrivateKey.generate(),
                "UKI_KEY": rsa.generate_private_key(public_exponent=65537, key_size=2048)}
        values = {name: base64.b64encode(key.private_bytes(
            enc.Encoding.PEM, enc.PrivateFormat.PKCS8, enc.NoEncryption())).decode()
                  for name, key in keys.items()}
        for i in ("a", "b"):
            private = self.root / ("keys-" + i)
            private.mkdir()
            anchors = self.root / i
            with patch.dict(os.environ, values):
                release["prepare_keys"](private, anchors)
                self.assertNotIn("RELEASE_KEY", os.environ)
                self.assertNotIn("UKI_KEY", os.environ)
            self.assertEqual(sorted(p.name for p in anchors.iterdir()), ["release.pub", "uki.crt"])
            self.assertEqual(enc.load_pem_public_key((anchors / "release.pub").read_bytes()),
                             keys["RELEASE_KEY"].public_key())
            cert = x509.load_pem_x509_certificate((anchors / "uki.crt").read_bytes())
            self.assertEqual(cert.public_key(), keys["UKI_KEY"].public_key())
            for file in ("dev.pem", "uki.key"):
                self.assertEqual((private / file).stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / "a/uki.crt").read_bytes(), (self.root / "b/uki.crt").read_bytes())


if __name__ == "__main__":
    unittest.main()
