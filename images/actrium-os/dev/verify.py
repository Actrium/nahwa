#!/usr/bin/env python3
"""Read back a signed disk release using external trust anchors."""

import argparse
import gzip
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

import prerelease as preview
from disk_integrity import layout_digest
from prerelease import init_entries
from build import (
    GIB, IMAGE, MAX_CAPACITY, MIB, MIN_CAPACITY, QCOW, command_line, disk_capacity,
    parameters, verity_options,
)
from stage import (
    BASE,
    BUILD,
    DRIVER,
    ELF_INPUTS,
    FRESH_ASP_PROFILE,
    KERNEL,
    MOUNT_INPUTS,
    OS_RELEASE,
    PROVISION_TRUST,
    PROVISION_TRUST_FORMAT,
    RUNTIME_ABI,
    SYD_SECCOMP,
    check_components,
    check_provision_trust,
    digest,
    launcher_inputs,
    provision_inputs,
    output,
    read_provision_trust,
    require,
    run,
)

FILES = {
    IMAGE,
    QCOW,
    "boot/BOOTX64.EFI",
    "boot/cmdline.txt",
    "boot/initramfs.cpio.gz",
    "boot/os-release",
    "boot/vmlinuz",
    "dev.pub",
    "guest.packages",
    "tools.packages",
    "inputs.json",
    "runtime/manifest.json",
    "runtime/manifest.sig",
    "runtime/runtime.squashfs",
    "runtime/runtime.verity",
}
LABELS = ("ACTRIUM-ESP", "actrium-runtime", "actrium-rt-hash", "actrium-rootfs", "actrium-state")


def signature(key, path):
    run(
        "openssl",
        "pkeyutl",
        "-verify",
        "-pubin",
        "-inkey",
        key,
        "-rawin",
        "-in",
        path,
        "-sigfile",
        path.with_suffix(".sig"),
        stdout=subprocess.PIPE,
    )


def canonical(path):
    raw = path.read_bytes()
    value = json.loads(raw)
    require(
        raw
        == (
            json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
            + "\n"
        ).encode(),
        f"noncanonical or ambiguous manifest {path.name}",
    )
    return value


def signed_capacity(desc):
    """Validate the bounded, signed layout before invoking any image utility."""
    items = desc.get("partitions")
    require(isinstance(items, list) and len(items) == len(LABELS), "invalid partition count")
    start = MIB
    lengths = []
    for item, label in zip(items, LABELS, strict=True):
        require(
            isinstance(item, dict)
            and item.get("label") == label
            and all(type(item.get(k)) is int for k in ("start", "length", "end"))
            and item["start"] == start
            and start < item["end"] <= MAX_CAPACITY - MIB
            and item["length"] == item["end"] - start
            and isinstance(item.get("sha256"), str)
            and re.fullmatch("[a-f0-9]{64}", item["sha256"]),
            "invalid signed partition",
        )
        start = item["end"]
        lengths.append(item["length"])
    capacity = disk_capacity(lengths)
    require(
        type(desc.get("capacity")) is int and desc["capacity"] == capacity,
        "capacity differs from signed partitions",
    )
    return capacity


def verify_provision_trust(rootfs, runtime, desc, inputs):
    """Bind readback contents to both independently signed release records."""
    trust_digest = check_provision_trust(rootfs, runtime)
    manifest = read_provision_trust(rootfs)
    require(
        desc.get("provision_trust_sha256") == trust_digest
        and inputs["os"].get(PROVISION_TRUST) == trust_digest
        and manifest["format"] == PROVISION_TRUST_FORMAT
        and inputs["os"].get(FRESH_ASP_PROFILE) == manifest["asp_profile_sha256"],
        "provisioning trust differs from the signed release",
    )


def standalone_header(path, capacity):
    # The builder uses qcow2 v3 without snapshots, backing files, encryption,
    # external data files or other incompatible features.
    with path.open("rb") as stream:
        header = stream.read(104)
    require(
        len(header) == 104
        and header[:8] == b"QFI\xfb\x00\x00\x00\x03"
        and header[8:20] == bytes(12)
        and type(capacity) is int and MIN_CAPACITY <= capacity <= MAX_CAPACITY
        and capacity % GIB == 0
        and int.from_bytes(header[24:32], "big") == capacity
        and header[32:36] == bytes(4)
        and header[60:96] == bytes(36),
        "expected a self-contained QCOW2 development disk",
    )


def verify_files(
    out, key, *, qcow_only=False, expected_release=None,
    prerelease=False, needles=(),
):
    image, qcow, public = IMAGE, QCOW, "dev.pub"
    if prerelease:
        image, qcow, public = preview.IMAGE, preview.QCOW, preview.PUBLIC
    file_set = (FILES - {IMAGE, QCOW, "dev.pub"}) | {image, qcow, public}
    require(out.is_dir() and not out.is_symlink(), "expected a release directory")
    for path in out.rglob("*"):
        require(not path.is_symlink(), f"unexpected symlink {path}")
        if path.is_dir():
            require(
                str(path.relative_to(out)) in {"boot", "runtime"},
                "unexpected release directory",
            )
    payloads = file_set - ({image} if qcow_only else set())
    actual = {str(p.relative_to(out)) for p in out.rglob("*") if not p.is_dir()}
    require(
        actual == payloads | {"release.json", "release.sig", "SHA256SUMS"},
        "missing or extra artifacts",
    )
    require(all((out / name).is_file() for name in actual), "non-regular artifact")
    require(
        digest(out / public) == digest(key),
        "trust anchor mismatch",
    )
    release = out / "release.json"
    if expected_release is not None:
        require(digest(release) == expected_release, "unexpected release digest")
    signature(key, release)
    desc = canonical(release)
    require(
        desc["format"] == (preview.FORMAT if prerelease else "nahwa.uefi.dev/3")
        and desc.get("os_version") == preview.OS_VERSION
        and desc.get("runtime_version") == preview.RUNTIME_VERSION
        and all(desc.get(key) == value for key, value in RUNTIME_ABI.items())
        and desc.get("base") == BASE
        and desc["platform"] == "tdx"
        and desc["profile"] == ("oci_gpu" if prerelease else "oci_h20")
        and desc["image"] == image
        and desc["qcow2"] == qcow
        and desc["admission"] == "none"
        and desc["private_release"] is False,
        "unexpected release class",
    )
    capacity = signed_capacity(desc)
    require(
        (qcow_only or (out / image).stat().st_size == capacity)
        and desc["partitions"][1]["length"] == (out / "runtime/runtime.squashfs").stat().st_size
        and desc["partitions"][2]["length"] == (out / "runtime/runtime.verity").stat().st_size,
        "signed geometry differs from delivered size",
    )
    sums = out / "SHA256SUMS"
    require(digest(sums) == desc["checksums"], "untrusted checksum list")
    lines = sums.read_bytes().decode("ascii").splitlines(keepends=True)
    expected = {}
    for name, line in zip(sorted(file_set - {image}), lines, strict=True):
        checksum = line[:64]
        require(
            re.fullmatch(r"[0-9a-f]{64}", checksum) and line == f"{checksum}  {name}\n",
            "artifact checksums or names differ",
        )
        if name in payloads:
            require(
                digest(out / name) == checksum, f"artifact checksum mismatch: {name}"
            )
        expected[name] = checksum
    require(desc.get("qcow2_sha256") == expected[qcow]
            and re.fullmatch("[0-9a-f]{64}", desc.get("gpt_sha256", "")),
            "missing or invalid signed disk commitments")
    standalone_header(out / qcow, capacity)
    if not qcow_only:
        require(layout_digest(out / image, capacity, desc["partitions"]) == desc["gpt_sha256"],
                "original GPT differs from signed disk")
        run("qemu-img", "compare", "-q", "-f", "raw", "-F", "qcow2", out / image, out / qcow)
    signature(key, out / "runtime/manifest.json")
    os_release = preview.OS_RELEASE if prerelease else OS_RELEASE
    inputs = canonical(out / "inputs.json")
    require(
        inputs.get("mkosi") == BUILD
        and inputs.get("kernel") == KERNEL
        and inputs.get("driver") == DRIVER
        and all(inputs.get(key) == value for key, value in RUNTIME_ABI.items())
        and (out / "boot/os-release").read_bytes() == os_release.encode(),
        "unexpected Ubuntu build inputs",
    )
    if prerelease:
        preview.inspect([out / name for name in actual - {image, qcow}], needles)
    manifest = canonical(out / "runtime/manifest.json")
    require(
        manifest["format"] == (preview.RUNTIME if prerelease else "nahwa.runtime.dev/1")
        and manifest.get("version") == desc["runtime_version"]
        and manifest["admission"] == "none"
        and manifest["rootfs"] == desc["rootfs"]["hash"]
        and manifest["entry"] == "bin/actr"
        and manifest["verity"] == desc["runtime"],
        "Runtime pairing mismatch",
    )
    return desc


def partitions(image, desc, work):
    capacity = signed_capacity(desc)
    require(image.stat().st_size == capacity, "unexpected disk size")
    items = desc["partitions"]
    require("No problems found" in output("sgdisk", "--verify", image), "invalid GPT")
    table = json.loads(output("sfdisk", "--json", image))["partitiontable"]
    require(
        table["sectorsize"] == 512 and table["label"] == "gpt", "unexpected disk format"
    )
    with image.open("rb") as stream:
        for part, item, name in zip(table["partitions"], items, LABELS, strict=True):
            kind = (
                "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
                if name == LABELS[0]
                else "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
            )
            require(
                name == part["name"] == item["label"]
                and part["type"].upper() == kind
                and part["start"] * 512 == item["start"]
                and (part["start"] + part["size"]) * 512 == item["end"]
                and item["length"] == part["size"] * 512,
                "partition mismatch",
            )
            stream.seek(item["start"])
            remain = item["length"]
            with (work / name).open("xb") as dst:
                while remain:
                    chunk = stream.read(min(1024 * 1024, remain))
                    require(chunk, "truncated partition")
                    dst.write(chunk)
                    remain -= len(chunk)
            require(digest(work / name) == item["sha256"], f"damaged partition {name}")


def check_empty_state(path):
    """Only a factory image must have an empty, clean state filesystem."""
    require(path.stat().st_size == GIB, "wrong state partition size")
    with path.open("rb") as src:
        src.seek(1024)
        sb = src.read(256)
    require(sb[56:60] == b"\x53\xef\x01\x00" and sb[120:136].rstrip(b"\0") == b"actrium-state",
            "invalid state filesystem")
    run("e2fsck", "-fn", path, stdout=subprocess.DEVNULL)

    def entries(directory):
        names = []
        for line in output("debugfs", "-R", "ls -p " + directory, path).splitlines():
            if not line:
                continue
            fields = line.split("/")
            require(len(fields) >= 7 and fields[0] == "" and fields[1].isdigit(),
                    "invalid state directory entry")
            if fields[1] != "0":
                names.append(fields[5])
        require(names[:2] == [".", ".."], "unreadable state directory")
        return names[2:]

    require(entries("/") == ["lost+found"] and not entries("/lost+found"),
            "pre-populated state filesystem")


def check_initrd(path, out, desc, *, needles=None):
    limit = 64 * 1024 * 1024
    with gzip.open(path, "rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "oversized initramfs")
    entries = init_entries(data)
    if needles is not None:
        preview.check_early(entries, needles)
    for name in (
        "init",
        "bin/busybox",
        "bin/veritysetup",
        "lib64/ld-linux-x86-64.so.2",
    ):
        mode, payload = entries[name]
        require(
            stat.S_ISREG(mode) and mode & 0o111 and payload, "missing early executable"
        )
    for name in ("manifest.json", "manifest.sig"):
        require(
            entries[name][1] == (out / "runtime" / name).read_bytes(),
            "embedded Runtime manifest mismatch",
        )
    expected = parameters(
        desc["rootfs"], desc["runtime"], digest(out / "runtime/manifest.json")
    )
    require(
        entries["parameters"][1] == expected.encode(),
        "initrd verity parameters mismatch",
    )
    modules = entries["modules.list"][1].decode().splitlines()
    require(
        modules
        and len(modules) == len(set(modules))
        and all(
            re.fullmatch(r"/modules/[0-9]+\.ko", m) and entries[m[1:]][1]
            for m in modules
        ),
        "invalid early module list",
    )


def check_boot(out, work, desc, *, needles=None):
    boot = out / "boot"
    efi = work / "BOOTX64.EFI"
    run("mcopy", "-i", work / LABELS[0], "::/EFI/BOOT/BOOTX64.EFI", efi)
    require(
        digest(efi) == digest(boot / "BOOTX64.EFI"), "different EFI fallback loader"
    )
    from build import boot_reference
    require(boot_reference(boot) == desc["boot_reference"], "wrong boot reference")
    for section, file in (
        (".linux", "vmlinuz"),
        (".initrd", "initramfs.cpio.gz"),
        (".cmdline", "cmdline.txt"),
        (".osrel", "os-release"),
    ):
        extracted = work / file
        run(
            "objcopy",
            "--dump-section",
            f"{section}={extracted}",
            efi,
            work / "scratch.efi",
        )
        data = extracted.read_bytes()
        if section in (".cmdline", ".osrel"):
            data = data.rstrip(b"\0")
        require(data == (boot / file).read_bytes(), f"unexpected UKI section {section}")
    require(
        (boot / "cmdline.txt").read_bytes()
        == command_line(desc["rootfs"], desc["runtime"]).encode(),
        "unexpected effective boot parameters",
    )
    check_initrd(boot / "initramfs.cpio.gz", out, desc, needles=needles)


def check_verity(data, hashes, info):
    require(
        type(info["size"]) is int
        and type(info["offset"]) is int
        and 0 < info["size"] <= data.stat().st_size
        and info["size"] % 4096 == 0
        and info["offset"] == (info["size"] if data == hashes else 0)
        and re.fullmatch("[a-f0-9]{64}", info["hash"])
        and re.fullmatch("[a-f0-9]{64}", info["salt"]),
        "invalid verity geometry",
    )
    blocks = info["size"] // 4096
    tree_bytes = 0
    while blocks > 1:
        blocks = (blocks + 127) // 128
        tree_bytes += blocks * 4096
    require(hashes.stat().st_size == info["offset"] + tree_bytes
            and (data == hashes or data.stat().st_size == info["size"]),
            "unexpected partition padding")
    cmd = ["veritysetup", "verify", data, hashes]
    run(*cmd, info["hash"], *verity_options(info))
    bad = ("1" if info["hash"][0] == "0" else "0") + info["hash"][1:]
    result = subprocess.run(
        [*cmd, bad, *verity_options(info)], capture_output=True, check=False
    )
    require(result.returncode != 0, "accepted the wrong root digest")


def verify(
    out, key, work, *, qcow_only=False, expected_release=None,
    prerelease=False, needles=(),
):
    os.environ["LC_ALL"] = "C"
    require(not os.path.lexists(work), "use a fresh verification directory")
    desc = verify_files(
        out, key,
        qcow_only=qcow_only,
        expected_release=expected_release,
        prerelease=prerelease,
        needles=needles,

    )
    with tempfile.TemporaryDirectory(dir=work.parent, prefix=".readback-") as tmp:
        staging = Path(tmp) / "verified"
        staging.mkdir(mode=0o700)
        _readback(
            out, key, staging, desc, qcow_only, prerelease, needles
        )
        require(not os.path.lexists(work), "verification destination appeared")
        staging.rename(work)
    print(
        f"Verified RAW, QCOW2, UKI, GPT, both verity trees and Runtime. QCOW2 SHA256: {digest(out / desc['qcow2'])}"
    )


def _readback(out, key, work, desc, qcow_only, prerelease, needles):
    run("qemu-img", "check", "-q", "-f", "qcow2", out / desc["qcow2"])
    image = out / desc["image"]
    if qcow_only:
        image = work / desc["image"]
        run("qemu-img", "convert", "-f", "qcow2", "-O", "raw", out / desc["qcow2"], image)
        require(layout_digest(image, desc["capacity"], desc["partitions"]) == desc["gpt_sha256"],
                "reconstructed GPT differs from signed disk")
        run("qemu-img", "compare", "-q", "-f", "raw", "-F", "qcow2", image, out / desc["qcow2"])
    partitions(image, desc, work)
    check_boot(out, work, desc, needles=needles if prerelease else None)
    rt, tree, root, state = [work / label for label in LABELS[1:]]
    check_empty_state(state)
    check_verity(root, root, desc["rootfs"])
    check_verity(rt, tree, desc["runtime"])
    require(
        digest(rt) == digest(out / "runtime/runtime.squashfs")
        and digest(tree) == digest(out / "runtime/runtime.verity"),
        "Runtime payload mismatch",
    )
    for src, name in ((root, "root"), (rt, "runtime")):
        run(
            "unsquashfs",
            "-no-progress",
            "-quiet",
            "-processors",
            "4",
            "-d",
            work / name,
            src,
        )
    rootfs = work / "root"
    os_release = preview.OS_RELEASE if prerelease else OS_RELEASE
    inputs = canonical(out / "inputs.json")
    require(
        digest(rootfs / "etc/actrium/runtime.pub") == digest(key)
        and (rootfs / "usr/lib/os-release").read_bytes() == os_release.encode()
        and inputs["kernel"] == KERNEL
        and digest(rootfs / SYD_SECCOMP[1:]) == inputs["source_pins"]["libseccomp.so.2"]
        and digest(work / "runtime/bin/actr")
        == inputs["runtime"]
        == canonical(out / "runtime/manifest.json")["sha256"],
        "unmatched Runtime or trust key",
    )
    if prerelease:
        preview.verify_catalog(rootfs)
        preview.check_tree(rootfs, work / "runtime", needles)
    check_components(inputs)
    verify_provision_trust(rootfs, work / "runtime", desc, inputs)
    if not prerelease:
        preview.check_host_roles(rootfs)
    launcher_inputs(rootfs)
    assets = provision_inputs(rootfs)
    require(
        {*MOUNT_INPUTS, *ELF_INPUTS, *assets} == inputs["os"].keys(),
        "incomplete launcher input commitments",
    )
    for rel, expected in inputs["os"].items():
        file = (rootfs / rel).resolve(strict=True)
        require(
            file.is_relative_to(rootfs.resolve()) and digest(file) == expected,
            "mismatched OS input",
        )
    require(
        not list((rootfs / "etc/ssh").glob("ssh_host_*"))
        and not list((rootfs / "opt/actr/runtime").iterdir()),
        "unexpected secrets or Runtime",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--prerelease", action="store_true", help="require an unenrolled prerelease"
    )
    parser.add_argument(
        "--exclude-markers", type=Path, help="external publication exclusions"
    )
    for name in ("release", "key"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument(
        "--qcow2-only",
        action="store_true",
        help="reconstruct and verify the omitted RAW from a compact delivery",
    )
    parser.add_argument(
        "--release-sha256", help="expected digest of the exact signed release manifest"
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--work", type=Path, help="fresh working directory for full Linux readback"
    )
    mode.add_argument(
        "--files-only",
        action="store_true",
        help="authenticate delivered files only, without extracting or booting them",
    )
    args = parser.parse_args()
    require(not args.exclude_markers or args.prerelease, "private exclusions require --prerelease")
    needles=preview.markers(args.exclude_markers)
    options = dict(
        qcow_only=args.qcow2_only,
        expected_release=args.release_sha256,
        prerelease=args.prerelease,
        needles=needles,
    )
    if args.files_only:
        verify_files(args.release, args.key, **options)
        print(
            "Release signatures, inventory and delivered file hashes verified. No boot or disk readback performed."
        )
        raise SystemExit(0)
    verify(args.release, args.key, args.work, **options)
