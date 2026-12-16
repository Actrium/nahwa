#!/usr/bin/env python3
"""Export a compact prerelease after independently verifying its reconstructed disk."""

import argparse
import gzip
import os
import re
import shutil
import stat
import tarfile
import tempfile
from pathlib import Path

import prerelease as preview
from stage import EPOCH, digest, require
from verify import FILES, IMAGE, QCOW, canonical, init_entries
from verify import verify as readback

ARCHIVE = "verification.tar.gz"
METADATA = (FILES - {IMAGE, QCOW, "dev.pub"}) | {
    preview.PUBLIC, "release.json", "release.sig", "SHA256SUMS"
}


SSH = re.compile(
    rb"(?:sk-)?(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp\d+)"
    rb"(?:-cert-v01)?(?:@openssh\.com)?\s+[A-Za-z0-9+/]{40,}"
)
EARLY_LIB = re.compile(r"(?:usr/)?(?:lib|lib64)(?:/x86_64-linux-gnu)?/[A-Za-z0-9_.+-]+\.so(?:\.[A-Za-z0-9_.+-]+)?")
EARLY_FILES = {
    "init", "parameters", "bin/busybox", "bin/veritysetup",
    "modules.list", "manifest.json", "manifest.sig",
}
OS_COMPONENTS = {
    "actr-oci-supervisor": "opt/actr/bin/actr-oci-supervisor",
    "nahwa-asp-agent": "usr/local/bin/nahwa-asp-agent",
    "nahwa-collector": "usr/local/libexec/nahwa-collector",
    "jit-guard": "usr/local/libexec/jit-guard",
    "libseccomp.so.2": "opt/actr/lib/libseccomp.so.2",
}
COMPONENTS = set(OS_COMPONENTS) | {"actr", "syd-oci"}


def check_metadata(value):
    """Signed metadata is still unsuitable for publication if it identifies the builder."""
    if isinstance(value, dict):
        for name, child in value.items():
            require(name.lower() not in {
                "token", "password", "secret", "private_key", "endpoint", "authorization",
                "client_id", "device_id", "machine_id", "service_id", "pool_id",
            }, "unexpected site-specific field")
            check_metadata(name)
            check_metadata(child)
    elif isinstance(value, list):
        for child in value:
            check_metadata(child)
    elif isinstance(value, str):
        require(
            not value.startswith(("/", "~")) and "\\" not in value and "://" not in value
            and ".." not in value.split("/") and value.isprintable()
            and not re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", value)
            and not SSH.search(value.encode()),
            "unsafe publication metadata",
        )


def check_early(entries, needles):
    """The compressed initramfs must receive the same exclusions as the OS."""
    for name, (mode, payload) in entries.items():
        require(not preview.contains(name.encode(), needles), "excluded initramfs path")
        if stat.S_ISDIR(mode):
            require(not payload, "unexpected directory data")
            continue
        require(
            stat.S_ISREG(mode)
            and (name in EARLY_FILES or re.fullmatch(r"modules/\d+\.ko", name)
                 or EARLY_LIB.fullmatch(name)),
            "unlisted early boot input",
        )
        require(
            not preview.PRIVATE.search(payload) and not SSH.search(payload)
            and not preview.contains(payload, needles),
            "sensitive content in initramfs",
        )


def verify(source, key, cert, work, **kwargs):
    """Independently reconstruct the signed disk before checking the export boundary."""
    readback(source, key, cert, work, **kwargs)
    for name in ("inputs.json", "release.json", "runtime/manifest.json"):
        check_metadata(canonical(source / name))
    inputs = canonical(source / "inputs.json")
    pins = inputs["source_pins"]
    require(
        set(pins) == COMPONENTS
        and all(re.fullmatch("[a-f0-9]{64}", value) for value in pins.values()),
        "incomplete prerelease program inventory",
    )
    for name, path in OS_COMPONENTS.items():
        require(inputs["os"].get(path) == pins[name],
                "prerelease program differs from reviewed executable")
    # Staging rewrites the Syd search path. Readback verifies that final digest.
    require("opt/actr/bin/syd-oci" in inputs["os"], "missing staged sandbox")
    require(pins["actr"] == inputs["runtime"], "unexpected Runtime pin")
    with gzip.open(source / "boot/initramfs.cpio.gz", "rb") as stream:
        raw = stream.read((64 << 20) + 1)
    require(len(raw) <= 64 << 20, "oversized early userspace")
    check_early(init_entries(raw), kwargs["needles"])
    # Credentials can otherwise be hidden in text unrelated to the file name.
    for root in (source, work / "root", work / "runtime"):
        for file in root.rglob("*"):
            if file.is_symlink() or not file.is_file():
                continue
            if file.parent == source and file.name in {preview.IMAGE, preview.QCOW}:
                continue
            for block in preview.blocks(file):
                if b"ssh-" in block or b"ecdsa-" in block:
                    require(not SSH.search(block), "unexpected SSH credential")
    preview.inspect([source / preview.QCOW], kwargs["needles"])


def snapshot(path, target):
    """Copy from one stable descriptor without following a replaced leaf."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as src, target.open("xb") as out:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                "untrusted publication input")
        shutil.copyfileobj(src, out, length=1 << 20)
        after = os.fstat(fd)
        require(before.st_ctime_ns == after.st_ctime_ns and before.st_size == out.tell()
                and os.path.samestat(after, path.lstat()), "source changed during export")


def pack(source, output):
    """Write only named signed assets. Never archive the staging directory."""
    with (
        (output / ARCHIVE).open("xb") as raw,
        gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=EPOCH) as stream,
        tarfile.open(fileobj=stream, mode="w|", format=tarfile.USTAR_FORMAT) as tar,
    ):
        for name in sorted(METADATA):
            file = source / name
            entry = tarfile.TarInfo(name)
            entry.mode = 0o644
            entry.mtime = EPOCH
            entry.size = file.stat().st_size
            with file.open("rb") as data:
                tar.addfile(entry, data)
    (source / preview.QCOW).rename(output / preview.QCOW)
    with (output / "SHA256SUMS").open("x") as sums:
        for name in (preview.QCOW, ARCHIVE):
            sums.write(f"{digest(output / name)}  {name}\n")


def export(release, output, key, cert, pin, needles):
    require(not os.path.lexists(output), "expected fresh publication directory")
    require(not release.is_symlink() and release.is_dir(), "invalid source")
    require(not output.resolve().is_relative_to(release.resolve()),
            "output must be outside the release")
    files = METADATA | {preview.QCOW}
    actual = set()
    for path in release.rglob("*"):
        rel = path.relative_to(release).as_posix()
        require(not path.is_symlink(), "symlink in source")
        if path.is_dir():
            require(rel in {"boot", "runtime"}, "unlisted directory")
        else:
            require(path.is_file() and path.stat().st_nlink == 1, "unexpected alias or special file")
            actual.add(rel)
    require(actual - {preview.IMAGE} == files, "unexpected source inventory")
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".export-") as tmp:
        work = Path(tmp)
        source = work / "delivery"
        for name in sorted(files):
            target = source / name
            target.parent.mkdir(exist_ok=True, parents=True)
            snapshot(release / name, target)
        verify(
            source, key, cert, work / "verified", qcow_only=True,
            expected_release=pin, prerelease=True, needles=needles,
        )
        assets = work / "assets"
        assets.mkdir(mode=0o700)
        pack(source, assets)
        require(not os.path.lexists(output), "publication directory appeared")
        assets.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("release", "output", "key", "cert"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--release-sha256", required=True)
    parser.add_argument("--exclude-markers", type=Path)
    args = parser.parse_args()
    export(
        args.release, args.output, args.key, args.cert,
        args.release_sha256, preview.markers(args.exclude_markers),
    )
