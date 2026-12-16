"""Local publication checks with synthetic objects and isolated Git metadata."""
import hashlib
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

MODULE = Path(__file__).with_name("publication.py").resolve()
P = runpy.run_path(str(MODULE))
Blocked = P["Blocked"]


class Policy(unittest.TestCase):
    def test_reject_unreviewed_payloads(self):
        for sample in (b"\x7fELF", b"PK\3\4", b"abc\0", b"\xff",
                       b"version https://git-lfs.github.com/spec/v1\n",
                       b"ssh-ed25519 " + b"T" * 50, b"prefix Synthetic-Target suffix"):
            with self.subTest(length=len(sample)), self.assertRaises((Blocked, UnicodeError)):
                P["check_text"](sample, (b"synthetic-target",))
        P["check_text"](b"plain source\n", (b"synthetic-target",))

    def test_experiment_root_including_dotfiles(self):
        for path in ("PLAN.md", "lAb/.nested/t", "lab/README.md", "lab", "lab/a.sh",
                     ".gitmodules", "image.raw", "work/records/a", "a\\.env", "model.safetensors"):
            with self.subTest(path=path), self.assertRaises(Blocked):
                P["allow_path"](path)
        P["allow_path"]("crates/label.rs")

    def test_public_email_is_scoped_to_one_exact_git_field(self):
        email = b"123+fixture@users.noreply.github.com"
        line = b"Example <" + email + b"> 1 +0000"
        pin = hashlib.sha256(email).hexdigest()
        for names in ((b"author", b"committer"), (b"tagger",)):
            headers = b"\n".join(n + b" " + line for n in names)
            good = headers + b"\n\nReview\n"
            view = lambda raw: P["metadata_view"](raw, names, pin)
            self.assertNotIn(email, view(good))
            self.assertIn(email, view(good + email))
            self.assertIn(b"fixture", view(good.replace(b"Example", b"fixture")))
            self.assertIn(email, P["metadata_view"](good, names, None))
            self.assertIn(b"other", view(good.replace(b"fixture", b"other")))
            with self.assertRaises(Blocked):
                view(headers + b"\n" + good)
            with self.assertRaises(Blocked):
                view(good.replace(b"users.noreply.github.com", b"example.test"))

    def test_incomplete_detection_blocks_release(self):
        for code, output in ((1, b""), (2, b""), (0, b"WRN partial"), (0, b"ERR incomplete")):
            with patch("subprocess.run", return_value=subprocess.CompletedProcess([], code, stderr=output)):
                with self.assertRaises(Blocked):
                    P["run_scanner"]("synthetic", [b"content"])

    def test_private_config_permissions_and_symlinks(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / "config"
            p.write_bytes(b"SYNTHETIC\n")
            p.chmod(0o600)
            self.assertEqual(P["rules"](p), (b"synthetic",))
            l = Path(temp) / "link"
            l.symlink_to(p)
            with self.assertRaises(Blocked):
                P["rules"](l)
            p.chmod(0o644)
            with self.assertRaises(Blocked):
                P["rules"](p)


@unittest.skipUnless(os.getenv("VERIFIED_GITLEAKS"), "needs a separately verified scanner")
class Hooks(unittest.TestCase):
    def test_review_all_intermediate_commits_and_preserve_hooks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            repo = root / "work"
            repo.mkdir()
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            env.update(HOME=temp, GIT_CONFIG_NOSYSTEM="1")
            def run(*cmd, data=None, ok=True):
                p = subprocess.run(cmd, cwd=repo, env=env, input=data, capture_output=True)
                self.assertEqual(p.returncode == 0, ok, p.stderr.decode(errors="replace")[-200:])
                return p.stdout.strip() if ok else p.stderr
            def git(*args, **kwargs):
                return run("git", *args, **kwargs)
            def check(*args, **kwargs):
                return run(sys.executable, "-IB", MODULE, *args, **kwargs)
            def commit(message):
                git("add", "source")
                git("commit", "-qm", message)
                return git("rev-parse", "HEAD")
            git("init", "-q")
            git("config", "--local", "user.name", "Example")
            git("config", "--local", "user.email", "123+fixture@users.noreply.github.com")
            file = repo / "source"
            file.write_text("start\n")
            base = commit("Start")
            file.write_text("restricted-marker\n")
            commit("Change")
            file.write_text("ready\n")
            tip = commit("Finish")
            rules = root / "excluded"
            rules.write_bytes(b"restricted-marker\nfixture\n")
            rules.chmod(0o600)
            installer = ["install", Path(os.environ["VERIFIED_GITLEAKS"]).resolve(), rules]
            hook = repo / ".git/hooks/pre-push"
            hook.write_bytes(b"existing")
            check(*installer, ok=False)
            self.assertEqual(hook.read_bytes(), b"existing")
            hook.unlink()
            check(*installer)
            check(*installer, ok=False)
            check("staged", ok=False)
            check("pin-noreply")
            check("staged")
            err = check("range", base, tip, ok=False)
            self.assertIn(b"local exclusion", err)
            self.assertNotIn(b"restricted-marker", err)
            push = b"refs/heads/main " + tip + b" refs/heads/main " + base + b"\n"
            run(hook, data=push, ok=False)
            git("commit", "--allow-empty", "-m", "restricted-marker", ok=False)
            for name, raw in (("plan.md", b"plain"), ("lab/.hidden", b"plain"), ("data", b"ELF\0")):
                f = repo / name
                f.parent.mkdir(exist_ok=True)
                f.write_bytes(raw)
                git("add", "-f", name)
                git("commit", "-m", "Refuse", ok=False)
                git("rm", "--cached", "-q", name)
            file.write_text("safe\n")
            new = commit("Allow reviewed text")
            run(hook, data=b"refs/heads/main " + new + b" refs/heads/main " + tip + b"\n")


if __name__ == "__main__":
    unittest.main()
