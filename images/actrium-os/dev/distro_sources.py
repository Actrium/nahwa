#!/usr/bin/env python3
"""Offline package provenance for a previously authenticated Noble release."""

import argparse
import datetime
import email.utils
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

SUITES = ("noble", "noble-security", "noble-updates")
COMPONENTS = ("main", "universe")
NAME = r"[a-z0-9][a-z0-9.+-]+"
VERSION = r"(?:[0-9]+:)?[0-9][a-zA-Z0-9.+:~-]*"
SHA256 = r"[0-9a-f]{64}"
MIB = 1 << 20


class Rejected(ValueError):
    """Fixed diagnostic safe to emit without exposing paths or raw archive fields."""


def require(ok, reason):
    if not ok:
        raise Rejected(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def encode(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()


def merge(table, key, value):
    require(table.setdefault(key, value) == value, "conflicting archive entries")


def pool(name):
    parts = name.split("/")
    require(parts[:2] in (["pool", "main"], ["pool", "universe"]) and len(parts) >= 4
            and all(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9+._~-]*", p) for p in parts),
            "unexpected pool path")
    return name


def regular(path):
    require(path.absolute() == path.resolve(), "symlink or ambiguous input path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    f = os.fdopen(fd, "rb")
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        f.close()
        raise Rejected("expected regular file")
    return f


def check(path, expected, out=None):
    digest, size = expected
    with regular(path) as f:
        before = os.fstat(f.fileno())
        require(before.st_size == size, "size mismatch")
        h = hashlib.sha256()
        while chunk := f.read(MIB):
            h.update(chunk)
            if out:
                out.write(chunk)
        require(h.hexdigest() == digest and before.st_ctime_ns == os.fstat(f.fileno()).st_ctime_ns,
                "checksum mismatch or changed input")


def read(path, digest=None, limit=4 * MIB):
    with regular(path) as f:
        data = f.read(limit + 1)
    require(0 < len(data) <= limit and (digest is None or sha(data) == digest),
            "invalid or unpinned metadata")
    return data


def fields(data):
    table, seen, key = {}, set(), None
    for line in data.decode("utf-8").split("\n"):
        if not line:
            continue
        if line[0] in " \t":
            require(key is not None, "orphan continuation")
            table[key] += "\n" + line
            continue
        key, sep, rest = line.partition(":")
        require(sep and key and key.lower() not in seen, "ambiguous control field")
        seen.add(key.lower())
        table[key] = rest.strip()
    return table


def authenticate(archive, suite, keyring, key_digest):
    read(keyring, key_digest)
    data = read(archive / "dists" / suite / "InRelease")
    signed = subprocess.run(
        ["/usr/bin/gpgv", "--keyring", str(keyring.absolute()), "--output", "-", "-"],
        input=data, capture_output=True, timeout=30, env={"LC_ALL": "C"},
    )
    require(signed.returncode == 0, "archive signature failed")
    read(keyring, key_digest)
    meta = fields(signed.stdout)
    require(meta["Suite"] == suite and meta["Codename"] == "noble" and meta["Origin"] == "Ubuntu",
            "inconsistent release identity")
    claims = {}
    for line in meta["SHA256"].strip().splitlines():
        digest, size, path = line.split()
        require(re.fullmatch(SHA256, digest) and path not in claims, "ambiguous index commitment")
        claims[path] = (digest, int(size))
    return {"suite": suite, "date": meta["Date"], "sha256": sha(data)}, claims


def index(path, expected, names):
    content = io.BytesIO()
    require(0 < expected[1] <= 64 * MIB, "unexpected index size")
    check(path, expected, content)
    content.seek(0)
    wanted = {b"Package: " + name.encode() for name in names}
    with lzma.open(content) as f:
        size, record = 0, bytearray()
        for line in f:
            size += len(line)
            require(size <= 512 * MIB and len(record) + len(line) < 4 * MIB, "oversized index")
            if line == b"\n":
                if record and bytes(record).partition(b"\n")[0] in wanted:
                    yield fields(record)
                record.clear()
            else:
                record.extend(line)
        if record and bytes(record).partition(b"\n")[0] in wanted:
            yield fields(record)


def inventory(text):
    data = {}
    for line in text.splitlines():
        package, version, arch = line.split()
        name, sep, suffix = package.partition(":")
        require(re.fullmatch(NAME, name) and re.fullmatch(VERSION, version)
                and arch in {"amd64", "all"} and (not sep or suffix == arch)
                and name not in data, "invalid or duplicate package")
        data[name] = (version, arch)
    return data


def activate_tools(tools, kernel):
    require(re.fullmatch(r"[0-9.]+-[0-9]+-generic", kernel), "unsupported kernel")
    names = {"linux-" + k + "-" + kernel for k in ("image", "modules", "modules-extra", "headers")}
    names.add("linux-headers-" + kernel.removesuffix("-generic"))
    require(names <= tools.keys() and "systemd-boot-efi" in tools, "missing kernel or EFI input")
    require(len({tools[name][0] for name in names}) == 1, "inconsistent kernel package versions")
    return {name: tools[name] for name in names | {"systemd-boot-efi"}}


def release_inputs(root, release_digest):
    release = json.loads(read(root / "release.json", release_digest))
    hashes = {}
    for line in read(root / "SHA256SUMS", release["checksums"]).decode().splitlines():
        digest, name = line.split("  ", 1)
        require(re.fullmatch(SHA256, digest) and name not in hashes, "invalid release checksums")
        hashes[name] = digest

    inputs = json.loads(read(root / "inputs.json", hashes["inputs.json"]))
    return release, hashes, inputs


def packages(root, release_digest):
    release, hashes, inputs = release_inputs(root, release_digest)
    conf = inputs["mkosi"]
    require(conf["distribution"] == "ubuntu" and conf["release"] == "noble"
            and conf["architecture"] == "x86-64" and re.fullmatch(r"\d{8}T\d{6}Z", conf["snapshot"])
            and release["base"]["kernel"] == conf["kernel"], "inconsistent build inputs")
    wanted = inventory(read(root / "guest.packages", hashes["guest.packages"]).decode())
    require({"base-files", "systemd", "busybox-static", "cryptsetup-bin", "umoci"} <= wanted.keys(),
            "incomplete guest inventory")
    tools = inventory(read(root / "tools.packages", hashes["tools.packages"]).decode())
    for k, v in activate_tools(tools, conf["kernel"]).items():
        merge(wanted, k, v)
    return wanted, conf["snapshot"]


def requirements(row):
    match = re.fullmatch(rf"({NAME})(?: \(({VERSION})\))?", row.get("Source", row["Package"]))
    require(match, "invalid source version")
    result = [(match[1], match[2] or row["Version"])]
    for field in ("Built-Using", "Static-Built-Using"):
        if field in row:
            for value in row[field].split(","):
                m = re.fullmatch(rf"({NAME})\s+\(=\s+({VERSION})\)", value.strip())
                require(m, "unresolved static dependency")
                if m.groups() not in result:
                    result.append(m.groups())
    return result


def asset(path, digest, size):
    require(re.fullmatch(SHA256, digest) and 0 < int(size) <= 2**32, "invalid package checksum")
    return {"path": pool(path), "sha256": digest, "size": int(size)}


def source_files(row):
    files = {}
    for line in row["Checksums-Sha256"].strip().splitlines():
        digest, size, name = line.split()
        require("/" not in name and name not in files, "invalid source file list")
        files[name] = asset(row["Directory"] + "/" + name, digest, size)
    require(sum(n.endswith(".dsc") for n in files) == 1
            and any(".tar." in n for n in files), "incomplete source package")
    # Check that every listed member, including Debian packaging files, has
    # a strong hash. Never trust the older checksums in Files themselves.
    sizes = {}
    for line in row["Files"].strip().splitlines():
        _, size, name = line.split()
        require(name not in sizes, "duplicate source package member")
        sizes[name] = int(size)
    require(sizes == {n: f["size"] for n, f in files.items()}, "missing source checksum")
    return [files[n] for n in sorted(files)]


def plan(args):
    wanted, snapshot = packages(args.release, args.release_sha256)
    releases, sources, binaries = [], {}, {}
    cutoff = datetime.datetime.strptime(snapshot, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
    for archive in (args.archive, *args.historical):
        count = len(sources)
        for suite in SUITES:
            current = archive == args.archive
            prefix = Path("dists") / suite
            if not current and not (archive / prefix / "InRelease").exists():
                continue
            detail, claims = authenticate(archive, suite, args.keyring, args.keyring_sha256)
            require(email.utils.parsedate_to_datetime(detail["date"]) <= cutoff,
                    "metadata postdates the pinned snapshot")
            releases.append(detail)
            for component in COMPONENTS:
                if current:
                    name = component + "/binary-amd64/Packages.xz"
                    for row in index(archive / prefix / name, claims[name], wanted):
                        pkg = row["Package"]
                        if (row["Version"], row["Architecture"]) != wanted[pkg]:
                            continue
                        entry = asset(row["Filename"], row["SHA256"], row["Size"])
                        entry.update(package=pkg, version=row["Version"], architecture=row["Architecture"],
                                     sources=requirements(row))
                        merge(binaries, pkg, entry)
                name = component + "/source/Sources.xz"
                path = (args.sources if current else archive) / prefix / name
                if current or path.exists():
                    sources[path] = claims[name]
        require(len(sources) > count, "empty or duplicate source mirror")
    require(binaries.keys() == wanted.keys(), "unresolved binary packages")
    required = {s for pkg in binaries.values() for s in pkg["sources"]}
    require({"linux", "linux-signed"} <= {s[0] for s in required}, "missing kernel sources")
    supplied, files = {}, {}
    for index_path, pin in sources.items():
        for row in index(index_path, pin, {s[0] for s in required}):
            item = row["Package"], row["Version"]
            if item in required:
                entries = source_files(row)
                merge(supplied, item, [f["path"] for f in entries])
                for f in entries:
                    merge(files, f["path"], f)
    return {
        "format": "ubuntu-sources/1", "release_sha256": args.release_sha256,
        "snapshot": snapshot, "keyring_sha256": args.keyring_sha256, "archives": releases,
        "binaries": [binaries[n] for n in sorted(binaries)],
        "sources": [{"name": n, "version": v, "paths": supplied[n, v]} for n, v in sorted(supplied)],
        "files": [files[k] for k in sorted(files)], "missing": sorted(required - supplied.keys()),
        "total_bytes": sum(f["size"] for f in files.values()),
    }


def notice(out, name, value):
    require(0 < len(value) <= 4 * MIB and b"\x00" not in value, "invalid notice")
    merge(out, name, value)


def collect(file, data, docs, links, boot):
    name = file["package"]
    doc = f"usr/share/doc/{name}"
    common = "usr/share/common-licenses/"
    with subprocess.Popen(
        ["/usr/bin/dpkg-deb", "--fsys-tarfile", "-"], stdin=data, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, env={"LC_ALL": "C"},
    ) as proc:
        with proc.stdout, tarfile.open(fileobj=proc.stdout, mode="r|") as stream:
            for member in stream:
                path = member.name.removeprefix("./")
                if member.isdir():
                    continue
                if path in boot:
                    require(member.isfile() and 0 < member.size <= 64 * MIB, "invalid boot payload")
                    require(hashlib.file_digest(stream.extractfile(member), "sha256").hexdigest()
                            == boot.pop(path), "boot input differs from archive")
                elif path == doc:
                    require(member.issym() and re.fullmatch(NAME, member.linkname), "unsafe doc alias")
                    merge(links, doc + "/copyright", f"usr/share/doc/{member.linkname}/copyright")
                elif path == doc + "/copyright" and member.issym():
                    target = re.fullmatch(rf"\.\./({NAME})/copyright", member.linkname)
                    require(target, "unsafe notice alias")
                    merge(links, path, f"usr/share/doc/{target[1]}/copyright")
                elif path == doc + "/copyright" or (name == "base-files" and path.startswith(common)):
                    if path.startswith(common):
                        safe = r"[A-Za-z0-9][a-zA-Z0-9.+_-]*"
                        require(re.fullmatch(safe, path.removeprefix(common)), "invalid common license")
                        if member.issym():
                            require(re.fullmatch(safe, member.linkname), "unsafe license alias")
                            merge(links, path, common + member.linkname)
                            continue
                    require(member.isfile() and 0 < member.size <= 4 * MIB, "invalid archive notice")
                    notice(docs, path, stream.extractfile(member).read())
            # Consume any tar padding before checking the decompressor's exit status.
            while proc.stdout.read(MIB):
                pass
        require(proc.wait(timeout=30) == 0, "package extraction failed")


def resolve(docs, links):
    for path, target in links.items():
        require(path not in docs and target in docs and target not in links,
                "missing or ambiguous license target")
        docs[path] = docs[target]


def copyright_files(args, report):
    # Authenticate those UKI components obtained from the tools tree against
    # the exact distribution packages as well as the release's signed hashes.
    root = args.release
    desc, hashes, inputs = release_inputs(root, args.release_sha256)
    kernel = desc["base"]["kernel"]
    boot = {
        "boot/vmlinuz-" + kernel: hashes["boot/vmlinuz"],
        "usr/lib/systemd/boot/efi/linuxx64.efi.stub": inputs["stub"],
    }
    docs, links = {}, {}
    for row in report["binaries"]:
        path = args.archive / row["path"]
        with regular(path) as package:
            before = os.fstat(package.fileno())
            require(before.st_size == row["size"]
                    and hashlib.file_digest(package, "sha256").hexdigest() == row["sha256"],
                    "unverified binary package")
            package.seek(0)
            collect(row, package, docs, links, boot)
            require(before.st_ctime_ns == os.fstat(package.fileno()).st_ctime_ns, "changed package")
    resolve(docs, links)
    require(not boot, "missing kernel or EFI stub")
    for row in report["binaries"]:
        require("usr/share/doc/" + row["package"] + "/copyright" in docs, "missing copyright file")
    for license_name in ("GPL-2", "GPL-3", "LGPL-2.1", "LGPL-3", "Apache-2.0"):
        require("usr/share/common-licenses/" + license_name in docs, "missing license text")
    return docs


def export(args, report):
    require(not report["missing"] and report["files"] and sha(encode(report)) == args.plan_sha256,
            "incomplete or unapproved plan")
    output = args.output.absolute()
    parent = output.parent
    require(not os.path.lexists(output) and parent.resolve(strict=True) == parent
            and parent.stat().st_uid == os.getuid() and not parent.stat().st_mode & 0o022,
            "need a fresh output under a trusted directory")
    for source in [args.archive, args.sources, args.release, *args.historical]:
        require(not output.is_relative_to(source.resolve()), "output overlaps inputs")
    docs = copyright_files(args, report)
    with tempfile.TemporaryDirectory(dir=parent) as work:
        candidate = Path(work) / "sources"
        candidate.mkdir(mode=0o700)
        sums = {}
        for entry in report["files"]:
            path = pool(entry["path"])
            dest = candidate / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as target:
                check(args.sources / path, (entry["sha256"], entry["size"]), target)
            sums[path] = entry["sha256"]
        for name, data in {**docs, "inventory.json": encode(report)}.items():
            path = candidate / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as f:
                f.write(data)
            sums[name] = sha(data)
        (candidate / "SHA256SUMS").write_text("".join(f"{sums[n]}  {n}\n" for n in sorted(sums)))
        require(not os.path.lexists(output), "destination exists")
        candidate.rename(output)


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["plan", "export"])
    for name in ["release", "archive", "sources", "keyring"]:
        p.add_argument("--" + name, required=True, type=Path)
    for name in ["release-sha256", "keyring-sha256"]:
        p.add_argument("--" + name, required=True)
    p.add_argument("--historical", action="append", default=[], type=Path)
    p.add_argument("--plan-sha256")
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    report = plan(args)
    if args.action == "plan":
        sys.stdout.buffer.write(encode(report))
        require(not report["missing"], "missing source metadata")
    else:
        require(args.plan_sha256 and args.output, "export needs approved plan digest and output")
        export(args, report)


if __name__ == "__main__":
    try:
        main()
    except Rejected as err:
        sys.exit("Distro source preparation failed: " + str(err))
    except (ValueError, KeyError, OSError, TypeError, EOFError, subprocess.SubprocessError,
            lzma.LZMAError, tarfile.TarError) as err:
        sys.exit("Distro source preparation failed: " + type(err).__name__)
