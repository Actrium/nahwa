#!/usr/bin/env python3
"""Acquire public, digest-locked source inputs for one clean Linux build."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import ipaddress
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / "images/actrium-os"
LOCK = tomllib.loads((IMAGE / "sources.toml").read_text())
SPEC = tomllib.loads((IMAGE / "runtime.toml").read_text())
VENDOR = runpy.run_path(str(IMAGE / "dev/vendor_materials.py"))
SDK_CHECK = runpy.run_path(str(ROOT / "scripts/sdk_source.py"))
RUST_SOURCES = runpy.run_path(str(IMAGE / "dev/rust_sources.py"))
MIB = 1024 * 1024


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def pin(value):
    require(re.fullmatch("[0-9a-f]{64}", value), "invalid source digest")
    return value


class Cache:
    """Only original download bytes may be restored from Actions cache."""

    def __init__(self, folder):
        folder.mkdir(parents=True, exist_ok=True)
        require(folder.resolve() == folder.absolute(), "unexpected cache link")
        self.folder = folder

    def get(self, url, expected):
        require(url.startswith("https://"), "HTTPS source required")
        path = self.folder / pin(expected)
        if os.path.lexists(path):
            md = path.lstat()
            require(stat.S_ISREG(md.st_mode) and md.st_nlink == 1, "cache alias")
            if sha(path) == expected:
                return path
        with tempfile.NamedTemporaryFile(dir=self.folder, delete=False) as f:
            tmp = Path(f.name)
        try:
            subprocess.run(["curl", "-qfsSL", "--proto", "=https", "--proto-redir", "=https",
                            "--retry", "4", "--retry-all-errors", "--connect-timeout", "30", "--max-time", "900",
                            "--output", tmp, url], check=True)
            require(sha(tmp) == expected, "upstream checksum mismatch")
            tmp.chmod(0o644)
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)
        return path


def unpack(archive, dest):
    dest.mkdir()
    prefix = None
    with tarfile.open(archive, "r:*") as tar:
        for member in tar:
            parts = PurePosixPath(member.name).parts
            require(parts and not member.name.startswith("/") and ".." not in parts, "unsafe archive")
            prefix = prefix or parts[0]
            require(prefix == parts[0], "multiple source roots")
            if len(parts) < 2:
                continue
            member.name = "/".join(parts[1:])
            tar.extract(member, dest, filter="data")
    require(any(dest.iterdir()), "empty source tree")


def validate():
    versions = {k: v["version"] for k, v in LOCK["archives"].items()}
    RUST_SOURCES["vendored_dstack"](ROOT, SPEC["dstack_revision"])
    require(versions == dict(sdk=SPEC["actrium_revision"],
                             mkosi=SPEC["build"]["mkosi_revision"], syd=SPEC["sandbox"]["syd_version"],
                             seccomp=SPEC["sandbox"]["libseccomp_minimum"]), "source version drift")
    require(LOCK["ubuntu"]["snapshot"] == SPEC["build"]["snapshot"]
            and SPEC["nvidia"]["driver"] == VENDOR["VERSION"], "platform version drift")
    require(all(isinstance(v, str) and v for v in LOCK["emulator"].values()), "invalid emulator version")
    for item in LOCK["archives"].values():
        pin(item["sha256"])
    for key in ("noble", "noble-updates", "noble-security"):
        pin(LOCK["ubuntu"][key])
    pin(LOCK["rust"]["manifest_sha256"])


def archives(cache, data):
    for name, source in LOCK["archives"].items():
        blob = cache.get(source["url"].format(version=source["version"]), source["sha256"])
        unpack(blob, data / name)
    require((data / "sdk/crates/asp-agent/deploy/systemd/asp.sysusers").is_file(),
            "incomplete SDK archive")


def sdk_files(archive, *, strip=0):
    files = {}
    for member in archive:
        path = PurePosixPath(member.name)
        require(path.parts and not path.is_absolute() and ".." not in path.parts,
                "unsafe SDK archive path")
        if member.isdir():
            continue
        name = PurePosixPath(*path.parts[strip:]).as_posix()
        require(name != "." and name not in files, "duplicate or empty SDK archive entry")
        if member.isfile():
            with archive.extractfile(member) as blob:
                digest = hashlib.file_digest(blob, "sha256").hexdigest()
        else:
            require(member.issym(), "unsupported SDK archive entry")
            digest = member.linkname
        files[name] = (member.type, member.mode, digest)
    return files


def cargo_sdk(cache, data):
    revision, _ = SDK_CHECK["checked_sdk"](ROOT)
    # This is the normal Cargo 1.99 Git cache key for the canonical SDK URL.
    db = data / "cargo-git/db/actrium-dc44fd8f0fc7d88e"
    db.parent.mkdir(parents=True)
    subprocess.run(["git", "init", "--bare", "--quiet", db], check=True)
    subprocess.run(["git", "-C", db, "fetch", "--depth=1", "--no-tags", SDK_CHECK["SDK_URL"],
                    revision], timeout=900, check=True)
    fetched = subprocess.check_output(["git", "-C", db, "rev-parse", "FETCH_HEAD"], text=True).strip()
    require(fetched == revision, "unexpected Actrium Git commit")
    subprocess.run(["git", "-C", db, "fsck", "--full"], check=True)
    source = LOCK["archives"]["sdk"]
    approved = cache.get(source["url"].format(version=revision), source["sha256"])
    with tarfile.open(approved, "r:gz") as archive:
        expected = sdk_files(archive, strip=1)
    with subprocess.Popen(["git", "-C", db, "archive", "--format=tar", revision],
                          stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
            actual = sdk_files(archive)
        require(proc.wait() == 0 and expected == actual, "Actrium Git and approved archive differ")


def rust(cache, data):
    lock = LOCK["rust"]
    manifest = cache.get(f"https://static.rust-lang.org/dist/channel-rust-{lock['version']}.toml",
                         lock["manifest_sha256"])
    dist = tomllib.loads(manifest.read_text())
    dest = data / "rust"
    for name in lock["components"]:
        item = dist["pkg"][name]["target"][lock["target"]]
        url = item["xz_url"]
        require(url.startswith("https://static.rust-lang.org/dist/") and
                url.endswith(f"/{name}-{lock['version']}-{lock['target']}.tar.xz"),
                "unexpected compiler component")
        with tempfile.TemporaryDirectory(dir=data) as tmp:
            unpack(cache.get(url, item["xz_hash"]), Path(tmp) / "src")
            subprocess.run(["bash", Path(tmp) / "src/install.sh", "--disable-ldconfig",
                            f"--prefix={dest}"], check=True)


def registry_crates(data):
    """Collect the crates.io inputs for all four offline builds."""
    crates = {}
    _, sdk_source = SDK_CHECK["checked_sdk"](ROOT)
    local = (ROOT, ROOT / "crates/nahwa-collector")
    for project in (*local, data / "sdk", data / "syd"):
        for pkg in tomllib.loads((project / "Cargo.lock").read_text())["package"]:
            if "source" not in pkg:
                continue
            if project in local and pkg["source"] == sdk_source:
                continue
            name, version = pkg["name"], pkg["version"]
            key = f"{name}-{version}"
            require(pkg["source"] == "registry+https://github.com/rust-lang/crates.io-index"
                    and re.fullmatch(r"[a-zA-Z0-9_+-]+", name)
                    and re.fullmatch(r"[a-zA-Z0-9.+_-]+", version)
                    and crates.setdefault(key, (name, pin(pkg["checksum"]))) == (name, pkg["checksum"]),
                    "ambiguous or unpinned Cargo source")
    return crates


def vendor(cache, data):
    crates = registry_crates(data)
    directory = data / "vendor"
    directory.mkdir()

    def prepare(key):
        name, checksum = crates[key]
        blob = cache.get(f"https://static.crates.io/crates/{name}/{key}.crate", checksum)
        dest = directory / key
        unpack(blob, dest)
        files = {p.relative_to(dest).as_posix(): sha(p) for p in dest.rglob("*") if p.is_file()}
        (dest / ".cargo-checksum.json").write_text(json.dumps({"files": files, "package": checksum}))

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        list(pool.map(prepare, crates))
    print(f"Verified {len(crates)} locked crate archives", flush=True)


def copy_entry(tar, entry, dest, mode):
    require(entry.isfile() and 0 < entry.size <= 256 * MIB, "unexpected upstream member")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tar.extractfile(entry) as src, dest.open("xb") as out:
        shutil.copyfileobj(src, out, MIB)
    dest.chmod(mode)


def accelerator(cache, data):
    version = VENDOR["VERSION"]
    driver = cache.get(f"https://download.nvidia.com/XFree86/Linux-x86_64/{version}/"
                       f"NVIDIA-Linux-x86_64-{version}.run", VENDOR["INSTALLER"])
    pending = {k: v for k, v in VENDOR["driver_map"]().items() if v}
    modules = data / "module-source"
    # Use the release's reviewed kernel-open interface and matching binary
    # objects. Never execute the self-extracting installer or its DKMS hooks.
    with driver.open("rb", buffering=0) as f:
        f.seek(160395)
        with subprocess.Popen(["zstd", "-qdc"], stdin=f, stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout, mode="r|", bufsize=MIB) as tar:
                for member in tar:
                    path = member.name.removeprefix("./")
                    if path in pending:
                        dest = pending.pop(path)
                        copy_entry(tar, member, data / "driver" / dest, 0o755 if "/bin/" in dest else 0o644)
                    elif path.startswith("kernel-open/") and not member.isdir():
                        rel = PurePosixPath(path).relative_to("kernel-open")
                        require(".." not in rel.parts and not rel.is_absolute(), "invalid module source")
                        copy_entry(tar, member, modules / rel, 0o755 if member.mode & 0o111 else 0o644)
            while proc.stdout.read(MIB):
                pass
            require(proc.wait() == 0 and not pending and (modules / "Makefile").is_file(),
                    "incomplete driver payload")
    for name, (release, checksum, members) in VENDOR["DEBS"].items():
        url = f"https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2404/x86_64/{name}_{release}_amd64.deb"
        with tempfile.TemporaryDirectory(dir=data) as tmp:
            subprocess.run(["dpkg-deb", "-x", cache.get(url, checksum), tmp], check=True)
            for src, target in members.items():
                origin = Path(tmp) / src
                require(origin.is_file() and not origin.is_symlink(), "invalid tool package")
                dest = data / ("cdi" if name.startswith("nvidia-container") else "nvat") / target
                dest.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(origin, dest)
                dest.chmod(0o755 if "/bin/" in target else 0o644)


def metadata_constants(directory, output):
    # Read protocol constants as text from the locked distribution source.
    # The provider package is never executed or installed into the image.
    matches = []
    for path in directory.glob("usr/lib/python3/dist-packages/cloudinit/sources/DataSource*.py"):
        text = path.read_text()
        token = re.findall(r'return "(X-[A-Za-z0-9]+-ecs-metadata-token)"', text)
        if token:
            ip, = re.findall(r'metadata_urls = \["http://([0-9.]+)"\]', text)
            require('return self.imdsv2_token_put_header + "-ttl-seconds"' in text, "header drift")
            matches.append((ip, token[0]))
    require(len(matches) == 1, "metadata protocol missing or ambiguous")
    ip, token = matches[0]
    require(str(ipaddress.IPv4Address(ip)) == ip, "invalid endpoint")
    output.write_text(f'address="{ip}"\nttl_header="{token}-ttl-seconds"\ntoken_header="{token}"\n')


def main():
    os.umask(0o022)
    validate()
    # After unsharing, root lacks DAC override on the runner's private
    # home. A separate search-only parent keeps those permissions intact.
    work = Path(tempfile.mkdtemp(prefix="os-build-", dir="/var/tmp"))
    work.chmod(0o711)
    with Path(os.environ["GITHUB_ENV"]).open("a") as env:
        print(f"OS_WORK={work}", file=env)
    data = work / "inputs"
    data.mkdir()
    cache = Cache(Path(os.environ["OS_CACHE"]))
    archives(cache, data)
    cargo_sdk(cache, data)
    rust(cache, data)
    vendor(cache, data)
    accelerator(cache, data)
    sys.path.insert(0, str(ROOT / "scripts"))
    from os_ubuntu import build
    build(cache, data, IMAGE, LOCK, metadata_constants)


if __name__ == "__main__":
    main()
