#!/usr/bin/env python3
"""Assemble a UEFI development disk or an unenrolled prerelease offline."""

import argparse
import gzip
import hashlib
import json
import os
import re
import subprocess
import uuid
from pathlib import Path

import prerelease as preview
from disk_integrity import layout_digest
from stage import (
    BASE,
    EPOCH,
    FRESH_ASP_PROFILE,
    KERNEL,
    PROVISION_TRUST,
    RUNTIME_ABI,
    SPEC,
    digest,
    document,
    install,
    output,
    require,
    run,
    save,
    stage,
)

MIB = 1024 * 1024
IMAGE = "actrium-os-tdx-h20-dev.raw"
QCOW = IMAGE.removesuffix(".raw") + ".qcow2"
GIB = 1024 * MIB
ESP_BYTES = 128 * MIB
MIN_CAPACITY = 64 * GIB
# A safety budget for this builder and its independent disk reader.
MAX_CAPACITY = 512 * GIB


def disk_capacity(lengths):
    """Reserve both GPT ends and round the five exact extents to a whole GiB."""
    require(len(lengths) == 5 and lengths[0] == ESP_BYTES and lengths[-1] == GIB, "unexpected partition set")
    needed = 2 * MIB
    for size in lengths:
        require(
            type(size) is int and 0 < size <= MAX_CAPACITY - needed and size % 4096 == 0,
            "invalid or oversized partition",
        )
        needed += size
    return max(MIN_CAPACITY, ((needed + GIB - 1) // GIB) * GIB)


def verity_options(info):
    return [
        "--no-superblock",
        "--format=1",
        "--hash=sha256",
        "--data-block-size=4096",
        "--hash-block-size=4096",
        f"--data-blocks={info['size'] // 4096}",
        f"--salt={info['salt']}",
        f"--hash-offset={info['offset']}",
    ]


def volume(source, file, hashes, jobs):
    # The early boot ABI uses a headerless tree, an explicit digest-derived
    # salt and a colocated root hash area. repart 255's Verity= cannot express
    # this geometry. CopyBlocks= imports both verified images unchanged.
    # The OS mounts a fresh tmpfs at /var. Package logs and ldconfig's
    # inode cache are builder-specific, never part of the boot contract.
    skip = [rel for rel in ("var/log", "var/cache") if (source / rel).exists()]
    exclude = ["-e", *skip] if file == hashes and skip else []
    run(
        "mksquashfs",
        source,
        file,
        "-noappend",
        "-no-progress",
        "-quiet",
        "-comp",
        "zstd",
        "-b",
        "256K",
        "-processors",
        str(jobs),
        "-mkfs-time",
        str(EPOCH),
        "-all-time",
        str(EPOCH),
        *exclude,
    )
    size = file.stat().st_size
    require(size > 4096 and size % 4096 == 0, "SquashFS must be 4 KiB aligned")
    if hashes != file:
        hashes.touch(exist_ok=False)
    info = {"size": size, "offset": size if hashes == file else 0, "salt": digest(file)}
    result = output("veritysetup", "format", file, hashes, *verity_options(info))
    roots = re.findall(r"^Root hash:\s+([0-9a-f]{64})$", result, flags=re.MULTILINE)
    require(len(roots) == 1, "invalid verity result")
    info["hash"] = roots[0]
    run("veritysetup", "verify", file, hashes, info["hash"], *verity_options(info))
    return info


def archive(tree, dest, *, needles=None):
    names = sorted(path.relative_to(tree).as_posix() for path in tree.rglob("*"))
    for name in names:
        os.utime(tree / name, (EPOCH, EPOCH), follow_symlinks=False)
    data = run(
        "cpio",
        "--quiet",
        "--null",
        "--create",
        "--format=newc",
        "--owner=0:0",
        "--reproducible",
        input=("\0".join(names) + "\0").encode(),
        cwd=tree,
        stdout=subprocess.PIPE,
    ).stdout
    if needles is not None:
        # Check the bytes produced by cpio before signing the UKI.
        preview.check_early(preview.init_entries(data), needles)
    dest.write_bytes(gzip.compress(data, compresslevel=6, mtime=0))


def sign(keys, path):
    run(
        "openssl",
        "pkeyutl",
        "-sign",
        "-rawin",
        "-inkey",
        keys / "dev.pem",
        "-in",
        path,
        "-out",
        path.with_suffix(".sig"),
    )


def in_tools(tools, directory, *command, readonly=()):
    bindings = [
        value
        for source, target in readonly
        for value in ("--ro-bind", source, target)
    ]
    run(
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--ro-bind",
        tools,
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--setenv",
        "TMPDIR",
        "/tmp",
        "--bind",
        directory,
        "/tmp/image",
        *bindings,
        "--chdir",
        "/tmp/image",
        "--setenv",
        "PATH",
        "/usr/bin:/usr/sbin",
        "--setenv",
        "SOURCE_DATE_EPOCH",
        str(EPOCH),
        "--",
        *command,
    )


def command_line(root, runtime):
    return (
        "rdinit=/init ro net.ifnames=0 console=tty0 console=ttyS0,115200n8 panic=0 "
        "systemd.gpt_auto=0 systemd.import_credentials=no systemd.firstboot=no "
        "systemd.show_status=yes "
        "nvme_core.io_timeout=4294967295 nvme_core.admin_timeout=4294967295 "
        "iommu=pt swiotlb=524288 "
        f"actrium.rootfs_hash={root['hash']} actrium.rootfs_size={root['size']} "
        f"actrium.runtime_hash={runtime['hash']} actrium.runtime_size={runtime['size']}"
    )


def parameters(root, runtime, manifest_digest):
    values = {
        f"{name}_{key}": info[key]
        for name, info in (("root", root), ("runtime", runtime))
        for key in ("hash", "size", "salt")
    }
    values["expected_cmdline"] = "'" + command_line(root, runtime) + "'"
    values["manifest_sha"] = manifest_digest
    return "".join(f"{key}={value}\n" for key, value in values.items())


def boot_reference(boot):
    """SHA384 PE image hash for an unsigned, contiguous x86-64 UKI."""
    import hashlib
    import struct
    data = (boot / "BOOTX64.EFI").read_bytes()
    def read(at, fmt="I"):
        return struct.unpack_from("<" + fmt, data, at)[0]
    pe = read(60)
    opt = pe + 24
    require(data[:2] == b"MZ" and data[pe:pe+4] == b"PE\0\0"
            and read(pe+4, "H") == 0x8664 and read(opt, "H") == 523
            and read(opt+108) >= 5 and read(opt+144, "Q") == 0,
            "expected unsigned PE32+ UKI")
    off = opt + read(pe+20, "H")
    count = read(pe+6, "H")
    end = read(opt+60)
    require(opt+152 <= off and 0 < count <= 96 and off+count*40 <= end <= len(data),
            "invalid PE header")
    sections = {}
    for i in range(count):
        pos = off + 40*i
        name = data[pos:pos+8].rstrip(b"\0").decode("ascii")
        size, start = read(pos+16), read(pos+20)
        if not size:
            continue
        require(start == end and start+size <= len(data) and name not in sections,
                "noncanonical PE section layout")
        end += size
        sections[name] = (start, size)
    require(end == len(data), "unexpected PE overlay")
    h = hashlib.sha384()
    for block in (data[:opt+64], data[opt+68:opt+144], data[opt+152:]):
        h.update(block)
    ref = {"pe_sha384": h.hexdigest(), "uki_sha256": digest(boot / "BOOTX64.EFI")}
    for name, file in ((".linux","vmlinuz"), (".initrd","initramfs.cpio.gz"), (".cmdline","cmdline.txt")):
        start, size = sections[name]
        src = (boot / file).read_bytes()
        require(len(src) <= size and data[start:start+size] == src.ljust(size, b"\0"),
                "unexpected UKI payload")
        ref[name[1:] + "_sha256"] = hashlib.sha256(src).hexdigest()
    kernel = (boot / "vmlinuz").read_bytes()
    hdr = int.from_bytes(kernel[60:64], "little")
    base = hdr + 24
    require(kernel[:2] == b"MZ" and kernel[hdr:hdr+4] == b"PE\0\0"
            and struct.unpack_from("<H", kernel, base)[0] == 523,
            "unexpected EFI kernel")
    cert, size = struct.unpack_from("<II", kernel, base+144)
    require(size and cert+size == len(kernel) and cert >= base+152,
            "unexpected kernel certificate layout")
    end = struct.unpack_from("<I", kernel, base+60)[0]
    table = base + struct.unpack_from("<H", kernel, hdr+20)[0]
    count = struct.unpack_from("<H", kernel, hdr+6)[0]
    require(0 < count <= 96 and base+152 <= table and table+40*count <= end,
            "invalid kernel headers")
    for i in range(count):
        length, offset = struct.unpack_from("<II", kernel, table+i*40+16)
        require(offset == end and length > 0, "noncontiguous kernel section")
        end += length
    require(end == cert, "unexpected kernel overlay")
    ref["kernel_pe_sha384"] = hashlib.sha384(
        kernel[:base+64] + kernel[base+68:base+144] + kernel[base+152:cert]).hexdigest()
    cmdline = (boot / "cmdline.txt").read_bytes().decode("ascii")
    ref["load_options_sha384"] = hashlib.sha384((cmdline+"\0").encode("utf-16le")).hexdigest()
    ref["initrd_sha384"] = hashlib.sha384((boot / "initramfs.cpio.gz").read_bytes()).hexdigest()
    return ref


def firmware(tools, keys, work, out, root, runtime, public, *, needles=None):
    boot = out / "boot"
    boot.mkdir()
    init = work / "init"
    install(tools / f"boot/vmlinuz-{KERNEL}", boot / "vmlinuz")
    install(work / "root/usr/lib/os-release", boot / "os-release")
    install(work / "root/etc/actrium/runtime.pub", out / public)
    for filename in ("manifest.json", "manifest.sig"):
        install(out / "runtime" / filename, init / filename)
    save(init / "parameters", parameters(root, runtime, digest(init / "manifest.json")))
    archive(init, boot / "initramfs.cpio.gz", needles=needles)
    save(boot / "cmdline.txt", command_line(root, runtime))
    in_tools(
        tools,
        boot,
        "ukify",
        "build",
        "--linux=vmlinuz",
        "--initrd=initramfs.cpio.gz",
        "--cmdline=@cmdline.txt",
        "--os-release=@os-release",
        f"--uname={KERNEL}",
        "--stub=/usr/lib/systemd/boot/efi/linuxx64.efi.stub",
        "--no-sign-kernel",
        "--output=BOOTX64.EFI",
    )
    boot_reference(boot)


def state_image(target, seed):
    """Initialize only a new regular image on the builder, never a guest device."""
    with target.open("xb") as stream:
        stream.truncate(GIB)
    run("mkfs.ext4", "-q", "-F", "-L", "actrium-state", "-U", str(seed), "-E",
        f"root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0,hash_seed={seed}", target,
        env={**os.environ, "E2FSPROGS_FAKE_TIME": str(EPOCH)})


def disk(tools, work, out, image_name, qcow_name):
    """Create a regular-file disk in an isolated tools tree with no host devices."""
    image = out / image_name
    definitions = Path(__file__).resolve().parent.parent / "mkosi/repart.d"
    sources = [
        ("ACTRIUM-ESP", None),
        ("actrium-runtime", out / "runtime/runtime.squashfs"),
        ("actrium-rt-hash", out / "runtime/runtime.verity"),
        ("actrium-rootfs", work / "root.img"),
        ("actrium-state", work / "state.img"),
    ]
    require(
        image_name == image.name and image_name.endswith(".raw")
        and qcow_name == Path(qcow_name).name and qcow_name.endswith(".qcow2")
        and not os.path.lexists(image) and not os.path.lexists(out / qcow_name),
        "expected two fresh image files",
    )
    seed = uuid.uuid5(uuid.NAMESPACE_URL, image_name + "/" + digest(work / "root.img"))
    state_image(work / "state.img", uuid.uuid5(seed, "actrium-state"))
    lengths = [ESP_BYTES if source is None else source.stat().st_size for _, source in sources]
    capacity = disk_capacity(lengths)
    in_tools(
        tools,
        out,
        "systemd-repart",
        "--empty=create",
        "--dry-run=no",
        "--offline=yes",
        # --empty=create only targets a fresh regular file. In that mode
        # repart punches holes instead of zero-writing the remaining capacity.
        "--discard=yes",
        "--pretty=no",
        "--sector-size=512",
        f"--size={capacity}",
        f"--seed={seed}",
        "--definitions=/tmp/repart.d",
        f"/tmp/image/{image_name}",
        readonly=((definitions, "/tmp/repart.d"), (work / "root.img", "/tmp/root.img"),
                  (work / "state.img", "/tmp/state.img")),
    )
    # Authenticate the generated ESP, but retain the original, independent
    # source digests for the data partitions. verify.py rechecks them on disk.
    table = json.loads(output("sfdisk", "--json", image))["partitiontable"]
    require(
        image.is_file() and not image.is_symlink()
        and image.stat().st_size == capacity
        # Bound allocation by the actual payload and GPT budget. A disk
        # larger than the platform minimum may legitimately be nearly full.
        and image.stat().st_blocks * 512 <= sum(lengths) + 2 * MIB
        and table["label"] == "gpt"
        and table["sectorsize"] == 512,
        "expected a sparse regular GPT disk",
    )
    partitions = []
    with image.open("rb") as stream:
        for part, (name, source), length in zip(
            table["partitions"], sources, lengths, strict=True
        ):
            start, size = part["start"] * 512, part["size"] * 512
            expected = (
                "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
                if source is None
                else "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
            )
            require(
                part["name"] == name
                and part["type"].upper() == expected
                and length == size
                and start == (partitions[-1]["end"] if partitions else MIB)
                and start + size <= capacity - MIB,
                "unexpected generated partition",
            )
            if source is None:
                stream.seek(start)
                esp = hashlib.sha256()
                for _ in range(length // MIB):
                    block = stream.read(MIB)
                    require(len(block) == MIB, "truncated ESP")
                    esp.update(block)
                checksum = esp.hexdigest()
            else:
                require(source.stat().st_size == length, "partition input changed size")
                checksum = digest(source)
            partitions.append(
                {
                    "label": name,
                    "start": start,
                    "length": length,
                    "end": start + size,
                    "sha256": checksum,
                }
            )
    run(
        "qemu-img",
        "convert",
        "-f",
        "raw",
        "-O",
        "qcow2",
        "-o",
        "compat=1.1",
        image,
        out / qcow_name,
    )
    return partitions


def build(args):
    require(os.geteuid() == 0, "run on an isolated Linux builder as root")
    os.environ["LC_ALL"] = "C"
    os.environ.pop("SOURCE_DATE_EPOCH", None)
    os.umask(0o022)
    image, qcow, public = IMAGE, QCOW, "dev.pub"
    require(
        args.prerelease or not args.exclude_markers,
        "private exclusions require --prerelease",
    )
    if args.prerelease:
        preview.check_keys(args.keys)
        args.needles = preview.markers(args.exclude_markers)
        image, qcow, public = preview.IMAGE, preview.QCOW, preview.PUBLIC
    base = args.output.absolute()
    base.mkdir(mode=0o700)
    work, out = base / "work", base / "release"
    work.mkdir()
    out.mkdir()
    (out / "runtime").mkdir()
    inputs = stage(args, work, in_tools)
    tools = args.seed / "config/mkosi.tools"
    inputs["mkosi"] = SPEC["build"]
    inputs["stub"] = digest(tools / "usr/lib/systemd/boot/efi/linuxx64.efi.stub")
    document(out / "inputs.json", inputs)
    # mkosi records packages before CleanPackageMetadata removes the guest database.
    manifest = json.loads(
        (args.seed / "out/actrium-os-oci-h20-seed.manifest").read_text()
    )
    packages = {p["name"]: p for p in manifest["packages"]}
    require(
        manifest["config"]["release"] == BASE["release"]
        and manifest["config"]["distribution"] == BASE["distribution"]
        and "libseccomp2" in packages
        and packages["umoci"]["version"].startswith("0.4.7")
        and packages["systemd"]["version"].startswith("255.")
        and {"bubblewrap", "openssl", "openssh-server", "libstdc++6"}
        <= packages.keys(),
        "incomplete or incompatible guest package set",
    )
    save(
        out / "guest.packages",
        "".join(
            f"{p['name']} {p['version']} {p['architecture']}\n"
            for p in sorted(manifest["packages"], key=lambda p: p["name"])
        ),
    )
    tools_pkgs = output(
        "dpkg-query",
        f"--admindir={tools}/var/lib/dpkg",
        "-W",
        "-f=${db:Status-Abbrev} ${binary:Package} ${Version} ${Architecture}\\n",
    )
    save(
        out / "tools.packages",
        "\n".join(
            sorted(
                line[4:] for line in tools_pkgs.splitlines() if line.startswith("ii ")
            )
        )
        + "\n",
    )
    root = volume(work / "root", work / "root.img", work / "root.img", args.jobs)
    rt = out / "runtime"
    runtime = volume(
        work / "runtime", rt / "runtime.squashfs", rt / "runtime.verity", args.jobs
    )
    document(
        rt / "manifest.json",
        {
            "format": preview.RUNTIME if args.prerelease else "nahwa.runtime.dev/1",
            "version": preview.RUNTIME_VERSION,
            "verity": runtime,
            "entry": "bin/actr",
            "sha256": inputs["runtime"],
            "rootfs": root["hash"],
            "admission": "none",
        },
    )
    sign(args.keys, rt / "manifest.json")
    firmware(
        tools, args.keys, work, out, root, runtime, public,
        needles=args.needles if args.prerelease else None,
    )
    partitions = disk(tools, work, out, image, qcow)
    files = sorted(path for path in out.rglob("*") if path.is_file())
    sums = {str(p.relative_to(out)): digest(p) for p in files if p != out / image}
    save(
        out / "SHA256SUMS",
        "".join(f"{value}  {name}\n" for name, value in sums.items()),
    )
    document(
        out / "release.json",
        {
            "format": preview.FORMAT if args.prerelease else "nahwa.uefi.dev/3",
            "os_version": preview.OS_VERSION,
            "runtime_version": preview.RUNTIME_VERSION,
            **RUNTIME_ABI,
            "base": BASE,
            "platform": "tdx",
            "profile": "oci_gpu" if args.prerelease else "oci_h20",
            "image": image,
            "qcow2": qcow,
            "qcow2_sha256": sums[qcow],
            "gpt_sha256": layout_digest(out / image, (out / image).stat().st_size, partitions),
            "capacity": disk_capacity([part["length"] for part in partitions]),
            "admission": "none",
            "boot_reference": boot_reference(out / "boot"),
            "private_release": False,
            "checksums": digest(out / "SHA256SUMS"),
            "partitions": partitions,
            "rootfs": root,
            "runtime": runtime,
            "provision_trust_sha256": inputs["os"][PROVISION_TRUST],
        },
    )
    if args.prerelease:
        metadata = [file for file in files if file.suffix not in (".raw", ".qcow2")]
        preview.inspect([out / "release.json", *metadata], args.needles)
    sign(args.keys, out / "release.json")
    print(f"Disk: {out / image}")
    print(f"QCOW2 SHA256: {sums[qcow]}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("seed", "tools", "actrium", "modules", "nvidia", "pins", "keys"):
        parser.add_argument(
            "--" + name, required=True, type=lambda arg: Path(arg).resolve(strict=True)
        )
    parser.add_argument(
        "--prerelease", action="store_true", help="unenrolled, serial-only disk"
    )
    parser.add_argument(
        "--exclude-markers", type=Path, help="external publication exclusions"
    )
    parser.add_argument("--jobs", type=int, choices=range(1, 33), default=4)
    parser.add_argument("--output", required=True, type=Path)
    build(parser.parse_args())
