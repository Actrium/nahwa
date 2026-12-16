#!/usr/bin/env python3
"""Fail closed on unreviewed Git objects. Do not print matched values."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

VERSION = "8.30.1"
MAX_BLOB = 4 << 20
MAX_TOTAL = 256 << 20
DENIED = {".env", ".ssh", ".netrc", ".aws", ".local", ".credentials", "target",
          ".cache", "node_modules", ".gitmodules", "authorized_keys", "records"}
SUFFIX = (".actr", ".tar", ".gz", ".zip", ".img", ".raw", ".qcow2", ".bin",
          ".safetensors", ".pem", ".p12", ".der", ".key", ".sig", ".log", ".jsonl",
          ".whl", ".so", ".dylib", ".deb", ".tgz", ".xz", ".bz2", ".wasm", ".efi")
OID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
SSH = re.compile(rb"(?:ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-\S+)\s+[A-Za-z0-9+/]{40,}")
PRIVATE = re.compile(rb"(?m)^-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----\s*$")


class Blocked(Exception):
    pass


def require(ok, kind):
    if not ok:
        raise Blocked(kind)


def git(*args):
    cmd = ["git", "--no-replace-objects", *map(str, args)]
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    require(result.returncode == 0, "incomplete Git object walk")
    return result.stdout


def oid(value):
    require(OID.fullmatch(value), "invalid object ID")
    return value


def common():
    return Path(os.fsdecode(git("rev-parse", "--git-common-dir").rstrip(b"\n"))).resolve(strict=True)


def allow_path(name):
    parts = name.casefold().split("/")
    require(parts[0] not in {"lab", "plan.md"}, "excluded local work")
    require(not any(c in DENIED or not c or c in (".", "..") or c.startswith(".env.") for c in parts)
            and not name.casefold().endswith(SUFFIX)
            and "\\" not in name and name.isprintable(), "unreviewed path or artifact")


def check_text(raw, needles, *, local_view=None):
    require(len(raw) <= MAX_BLOB and not any(b < 32 and b not in (9, 10, 13) for b in raw)
            and not raw.startswith((b"PK\x03\x04", b"\x7fELF", b"\x1f\x8b"))
            and raw[257:262] != b"ustar", "binary or oversized object")
    raw.decode("utf-8", errors="strict")
    require(not raw.startswith(b"version https://git-lfs.github.com/spec/v1"),
            "unresolved large-file pointer")
    require(not PRIVATE.search(raw) and not SSH.search(raw), "key material")
    folded = (raw if local_view is None else local_view).lower()
    require(not any(n in folded for n in needles), "local exclusion")


def rules(path):
    m = path.lstat()
    require(stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_uid == os.getuid()
            and not m.st_mode & 0o077 and 0 < m.st_size <= 65536, "unsafe local exclusions")
    lines = tuple(v.strip().lower() for v in path.read_bytes().splitlines() if v.strip())
    require(lines and all(3 <= len(v) <= 2048 and b"\0" not in v for v in lines),
            "empty or invalid local exclusions")
    return lines


def run_scanner(scanner, entries):
    # Neutral filenames prevent an input from selecting extension-based ignores.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GITLEAKS")}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        folder = root / "checked"
        folder.mkdir(mode=0o700)
        for idx, data in enumerate(entries):
            (folder / str(idx)).write_bytes(data)
        config = root / "rules.toml"
        config.write_text("[extend]\nuseDefault = true\n")
        ignore = root / "empty"
        ignore.touch()
        result = subprocess.run([scanner, "dir", "--no-banner", "--no-color", "--redact=100",
                                 "--ignore-gitleaks-allow", "--config", config,
                                 "--gitleaks-ignore-path", ignore,
                                 "--max-decode-depth", "8", "--max-archive-depth", "4",
                                 "--report-path", root / "report.json", "--report-format", "json",
                                 folder], cwd=root, env=env, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, timeout=300)
        require(result.returncode != 1, "secret detector reported a finding")
        require(result.returncode == 0 and b"ERR " not in result.stderr and b"WRN " not in result.stderr,
                "incomplete secret detection")


def validate_scanner(folder):
    executable = folder / "gitleaks"
    info = executable.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and not info.st_mode & 0o022, "untrusted detector")
    digest = (folder / "scanner.sha256").read_text().strip()
    require(hashlib.sha256(executable.read_bytes()).hexdigest() == digest,
            "detector checksum changed")
    require(subprocess.check_output([executable, "version"], stderr=subprocess.DEVNULL,
                                    timeout=15).decode().strip() == VERSION, "wrong detector version")
    return executable


def identity(data):
    match = re.fullmatch(
        rb"[^<>\n]+ <([a-zA-Z0-9_.+-]+@users\.noreply\.github\.com)> [0-9]+ [+-][0-9]{4}",
        data.removesuffix(b"\n"))
    require(match, "unapproved commit identity")
    return match.group(1)


def pin_noreply(folder):
    # This only applies to a reviewed public login in a Git identity field.
    # Secret detection always receives the original raw objects.
    name = identity(git("var", "GIT_AUTHOR_IDENT"))
    require(name == identity(git("var", "GIT_COMMITTER_IDENT"))
            and re.fullmatch(rb"[1-9][0-9]*\+[A-Za-z0-9-]{1,39}@users\.noreply\.github\.com", name),
            "expected a single public account with a numeric noreply address")
    with (folder / "noreply.sha256").open("x") as fp:
        fp.write(hashlib.sha256(name).hexdigest() + "\n")
    print("Pinned the reviewed public noreply address for Git identity headers only.")


def identity_view(data, pin):
    email = identity(data)
    if not pin or hashlib.sha256(email).hexdigest() != pin:
        return data
    return data.replace(b"<" + email + b">", b"<>", 1)


def metadata_view(raw, names, pin):
    headers, sep, message = raw.partition(b"\n\n")
    require(sep and headers, "malformed Git metadata")
    result = []
    remaining = set(names)
    for line in headers.split(b"\n"):
        name, space, data = line.partition(b" ")
        if name in names:
            require(space and name in remaining, "duplicate or malformed Git identity")
            remaining.remove(name)
            line = name + space + identity_view(data, pin)
        result.append(line)
    require(not remaining, "missing commit identity")
    return b"\n".join(result) + sep + message


class Review:
    def __init__(self, folder):
        self.scanner = validate_scanner(folder)
        self.needles = rules(folder / "excluded")
        public = folder / "noreply.sha256"
        self.pin = None
        if os.path.lexists(public):
            m = public.lstat()
            require(stat.S_ISREG(m.st_mode) and m.st_uid == os.getuid() and m.st_nlink == 1
                    and not m.st_mode & 0o077 and m.st_size == 65, "invalid identity pin")
            self.pin = public.read_text().strip()
            require(re.fullmatch(r"[0-9a-f]{64}", self.pin), "invalid identity pin")
        self.files = {}
        self.trees = set()
        self.commits = set()
        self.denials = set()
        self.size = 0

    def add(self, label, raw, *, local_view=None):
        if label in self.files:
            return
        self.size += len(raw)
        require(self.size <= MAX_TOTAL, "review budget exceeded")
        try:
            check_text(raw, self.needles, local_view=local_view)
        except (Blocked, UnicodeError) as err:
            self.denials.add(str(err) if isinstance(err, Blocked) else "non-UTF-8 object")
        self.files[label] = raw

    def tree(self, tree):
        tree = oid(tree)
        if tree in self.trees:
            return
        self.trees.add(tree)
        for rec in git("ls-tree", "-rlz", "--full-tree", tree).split(b"\0"):
            if not rec:
                continue
            key, raw = rec.split(b"\t", 1)
            mode, kind, obj, size = key.split()
            require(mode in (b"100644", b"100755") and kind == b"blob", "symlink or submodule")
            require(int(size) <= MAX_BLOB, "unreviewed binary or oversized object")
            self.add(("path", raw), raw)
            try:
                allow_path(raw.decode("utf-8", errors="strict"))
            except (Blocked, UnicodeError) as e:
                self.denials.add(str(e) if isinstance(e, Blocked) else "invalid path")
            digest = oid(obj.decode())
            if digest not in self.files:
                content = git("cat-file", "blob", digest)
                require(len(content) == int(size), "incomplete blob")
                self.add(digest, content)

    def commits_between(self, tip, base=None):
        tip = oid(tip)
        kind = git("cat-file", "-t", tip).strip()
        if kind == b"tag":
            tag = git("cat-file", "tag", tip)
            self.add(("tag", tip), tag, local_view=metadata_view(tag, (b"tagger",), self.pin))
            target = oid(tag.splitlines()[0].split()[1].decode())
            require(git("cat-file", "-t", target).strip() == b"commit", "unsupported tag target")
            tip = target
        else:
            require(kind == b"commit", "non-commit push")
        args = ["rev-list", tip]
        if base and int(oid(base), 16):
            require(git("merge-base", "--is-ancestor", base, tip) == b"", "non-fast-forward push")
            args.append("^" + base)
        for item in git(*args).decode().splitlines():
            if item in self.commits:
                continue
            self.commits.add(oid(item))
            data = git("cat-file", "commit", item)
            checked = metadata_view(data, (b"author", b"committer"), self.pin)
            self.add(("commit", item), data, local_view=checked)
            self.tree(data.splitlines()[0].split()[1].decode())
        self.tree(git("rev-parse", tip + "^{tree}").decode().strip())

    def finish(self):
        require(self.files, "empty or incomplete review")
        try:
            run_scanner(self.scanner, self.files.values())
        except Blocked as err:
            self.denials.add(str(err))
        print(f"Reviewed {len(self.commits)} commits, {len(self.trees)} trees, "
              f"{len(self.files)} unique objects, paths and messages.", file=sys.stderr)
        require(not self.denials, ", ".join(sorted(self.denials)))


def install(executable, exclusions):
    base = common()
    hooks = Path(os.fsdecode(git("rev-parse", "--git-path", "hooks").strip()))
    require(hooks.resolve() == base / "hooks" and not hooks.is_symlink(), "existing hook manager requires integration")
    rules(exclusions)
    guard = base / "publication-guard"
    names = ["pre-commit", "commit-msg", "pre-push"]
    require(all(not os.path.lexists(hooks / name) for name in names) and not os.path.lexists(guard),
            "existing local check must be preserved")
    hooks.mkdir(exist_ok=True)
    guard.mkdir(mode=0o700)
    shutil.copyfile(executable, guard / "gitleaks")
    (guard / "gitleaks").chmod(0o700)
    (guard / "scanner.sha256").write_text(hashlib.sha256(executable.read_bytes()).hexdigest())
    validate_scanner(guard)
    shutil.copyfile(exclusions, guard / "excluded")
    (guard / "excluded").chmod(0o600)
    shutil.copyfile(__file__, guard / "review.py")
    for name in names:
        path = hooks / name
        with path.open("x") as target:
            target.write("#!/bin/sh\nset -eu\nexec python3 -I \"$(git rev-parse --git-common-dir)/publication-guard/review.py\" "
                         + name + ' "$@"\n')
        path.chmod(0o700)
    print("Installed repository-local checks. No global settings were changed.")


def main(args):
    os.umask(0o077)
    require(args, "choose install, pin-noreply, staged, range, or history")
    if args[0] == "install":
        require(len(args) == 3, "install requires the verified scanner and a private exclusions file")
        return install(Path(args[1]).resolve(strict=True), Path(args[2]))
    folder = common() / "publication-guard"
    if args == ["pin-noreply"]:
        return pin_noreply(folder)
    review = Review(folder)
    require(git("rev-parse", "--is-shallow-repository").strip() == b"false", "shallow history")
    if args[0] in ("staged", "pre-commit", "commit-msg"):
        tree = oid(git("write-tree").decode().strip())
        review.tree(tree)
        for ident in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
            data = git("var", ident)
            review.add(ident, data, local_view=identity_view(data, review.pin))
        if args[0] == "commit-msg":
            review.add("pending message", Path(args[1]).read_bytes())
    elif args[0] == "range":
        require(len(args) == 3, "range requires remote and local object IDs")
        review.commits_between(oid(args[2]), oid(args[1]))
    elif args[0] == "pre-push":
        for line in sys.stdin.buffer:
            local, tip, remote, base = line.split()
            require(remote.startswith((b"refs/heads/", b"refs/tags/")) and int(tip, 16),
                    "unexpected ref or deletion")
            review.add(("ref", remote), local + b" " + remote)
            review.commits_between(tip.decode(), base.decode())
    elif args == ["history"]:
        refs = git("for-each-ref", "--format=%(objectname) %(refname)").splitlines()
        for row in refs:
            digest, name = row.split(b" ", 1)
            review.add(("ref", name), name)
            review.commits_between(digest.decode())
    else:
        raise Blocked("invalid review mode")
    review.finish()


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Blocked as exc:
        sys.exit("Publication blocked: " + str(exc))
    except Exception:
        sys.exit("Publication blocked: review could not complete")
