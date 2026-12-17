#!/usr/bin/env python3
"""Exercise a verified release in disposable QEMU TCG. Never attach host devices."""

import argparse
import gzip
import json
import os
import re
import shutil
import socket
import subprocess
import time
import uuid
from pathlib import Path

import prerelease as preview
from build import IMAGE, QCOW
from stage import require


def powerdown(path):
    # This is a QEMU ACPI event on a private Unix socket, never a host power action.
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(str(path))
        with sock.makefile("rwb", buffering=0) as stream:
            require("QMP" in json.loads(stream.readline()), "not a QMP monitor")
            for cmd in ("qmp_capabilities", "system_powerdown"):
                stream.write(json.dumps({"execute": cmd}).encode() + b"\n")
                while True:
                    result = json.loads(stream.readline())
                    if "return" in result:
                        break
                    require("event" in result, "failed QMP request")


def corrupt_payload(case, secure, release, image, parts):
    with image.open("r+b") as stream:
        if case in ("bad-digest", "bad-offset", "duplicate", "bad-runtime-signature"):
            # Direct -kernel boot appends an unrelated initrd argument. Mutate
            # the embedded section on a disposable disk instead.
            pe = (release / "boot/BOOTX64.EFI").read_bytes()
            esp = stream.read(parts[0]["end"])
            require(esp.count(pe) == 1, "ambiguous EFI application")
            if case == "bad-runtime-signature":
                original = (release / "boot/initramfs.cpio.gz").read_bytes()
                data = gzip.decompress(original)
                sig = (release / "runtime/manifest.sig").read_bytes()
                require(len(sig) == 64 and data.count(sig) == 1, "ambiguous signature")
                changed = gzip.compress(data.replace(sig, bytes(64)), compresslevel=9, mtime=0)
            else:
                original = (release / "boot/cmdline.txt").read_bytes()
                if case == "duplicate":
                    changed = original.replace(b"actrium.runtime_size=", b"actrium.rootfs_size=")
                else:
                    key = b"actrium.rootfs_hash=" if case == "bad-digest" else b"actrium.rootfs_size="
                    pos = original.index(key) + len(key)
                    changed = original[:pos] + (b"1" if original[pos:pos+1] != b"1" else b"2") + original[pos+1:]
            require(pe.count(original) == 1 and len(changed) <= len(original)
                    and changed != original, "invalid mutation")
            stream.seek(esp.index(pe) + pe.index(original))
            stream.write(changed.ljust(len(original), bytes(1)))
            return
        if case == "bad-uki":
            require(secure, "the firmware rejection check needs enrolled test keys")
            pe = (release / "boot/BOOTX64.EFI").read_bytes()
            offset = stream.read(parts[0]["end"]).index(pe) + len(pe) // 2
        else:
            name = {
                "bad-root": "actrium-rootfs",
                "bad-runtime": "actrium-runtime",
                "bad-tree": "actrium-rt-hash",
            }[case]
            offset = next(p["start"] for p in parts if p["label"] == name)
        stream.seek(offset)
        byte = stream.read(1)
        stream.seek(offset)
        stream.write(bytes([byte[0] ^ 1]))


def prepare(args, work):
    release = args.release.resolve(strict=True)
    firmware = args.ovmf.resolve(strict=True)
    if args.prerelease:
        source = release / (preview.QCOW if args.qcow2 else preview.IMAGE)
    else:
        source = release / (QCOW if args.qcow2 else IMAGE)
    image_format = "qcow2" if args.qcow2 else "raw"
    require(
        not args.qcow2 or args.case in ("nvme", "virtio"),
        "use RAW to inject test faults",
    )
    require(
        source.is_file() and not source.is_symlink(), "expected an ordinary image file"
    )
    secure = args.secure_vars is not None
    code = firmware / ("OVMF_CODE_4M.secboot.fd" if secure else "OVMF_CODE_4M.fd")
    variables = args.secure_vars if secure else firmware / "OVMF_VARS_4M.fd"
    shutil.copyfile(variables, work / "vars.fd")
    cmd = [
        "qemu-system-x86_64",
        "-nodefaults",
        "-display",
        "none",
        "-no-reboot",
        "-machine",
        "q35,smm=on",
        "-accel",
        "tcg,thread=single,tb-size=512"
        if args.cpus == 1
        else "tcg,thread=multi,tb-size=512",
        "-cpu",
        "max",
        "-m",
        "3584",
        "-smp",
        str(args.cpus),
        "-uuid",
        str(uuid.uuid4()),
        "-serial",
        "file:serial.log",
        "-qmp",
        "unix:qmp.sock,server=on,wait=off",
        "-drive",
        f"if=pflash,unit=0,readonly=on,format=raw,file={code}",
        "-drive",
        "if=pflash,unit=1,format=raw,file=vars.fd",
        "-device",
        "virtio-rng-pci",
    ]
    if secure:
        cmd += [
            "-global",
            "driver=cfi.pflash01,property=secure,value=on",
            "-global",
            "ICH9-LPC.disable_s3=1",
        ]
    if args.data_dir:
        cmd += ["-L", str(args.data_dir.resolve(strict=True))]
    if args.case in (
        "bad-root",
        "bad-runtime",
        "bad-tree",
        "bad-uki",
        "bad-digest", "bad-offset", "duplicate", "bad-runtime-signature",
        "missing-runtime",
    ):
        # Change only a fresh copy. Corrupt the first authenticated block or signed PE payload.
        parts = json.loads((release / "release.json").read_text())["partitions"]
        image = work / "corrupted.raw"
        subprocess.run(
            ["cp", "--sparse=always", "--reflink=auto", "--", source, image], check=True
        )
        # Only this new private copy may be modified, including when the
        # approved input was supplied read-only by the download verifier.
        image.chmod(0o600)
        if args.case == "missing-runtime":
            subprocess.run(
                ["sgdisk", "--change-name=2:unused-test-slot", image],
                check=True,
                capture_output=True,
            )
        else:
            corrupt_payload(args.case, secure, release, image, parts)
        source = image
    if args.case == "duplicate-root":
        extra = work / "extra.raw"
        with extra.open("xb") as stream:
            stream.truncate(8 * 1024 * 1024)
        subprocess.run(
            [
                "sgdisk",
                "--clear",
                "--new=1:2048:+1M",
                "--change-name=1:actrium-rootfs",
                extra,
            ],
            check=True,
            capture_output=True,
        )
        cmd += [
            "-drive",
            "if=none,id=duplicate,format=raw,file=extra.raw,readonly=on",
            "-device",
            "virtio-blk-pci,drive=duplicate",
        ]
    drive = (
        "virtio-blk-pci,drive=os"
        if args.case == "virtio"
        else "nvme,drive=os,serial=ActriumDev"
    )
    cmd += [
        "-drive",
        f"if=none,id=os,file={source},format={image_format},snapshot=on",
        "-device",
        drive,
    ]
    return cmd + ["-nic", "none"]


def check(serial, case, secure, prerelease=False):
    channel = "prerelease" if prerelease else "dev"
    ready = f"ACTRIUM_OS_READY {channel} admission=none" in serial
    for observed in re.findall(r"ACTRIUM_OS_READY (\S+) admission=none", serial):
        require(observed == channel, "wrong image class")
    states = re.findall(r"ACTRIUM_PROVISIONED ([^\r\n]*)[\r\n]", serial)
    if case in ("nvme", "virtio"):
        require(all(status == "state=unenrolled network=off" for status in states),
                "unexpected guest provisioning")
        require(
            "ACTRIUM_BOOT_REJECTED" not in serial and "Kernel panic" not in serial,
            "guest failed to boot",
        )
        if ready and states and "multi-user.target" in serial:
            require(
                "ACTRIUM_VERITY_OK" in serial and "ACTRIUM_NO_TDX" in serial,
                "missing boot evidence",
            )
            if secure:
                require(
                    "secureboot: Secure boot enabled" in serial,
                    "Secure Boot not enforced",
                )
            return True
        return False
    require(not ready and "ACTRIUM_PROVISIONED" not in serial
            and "ACTRIUM_VERITY_OK" not in serial, "accepted corrupted input")
    if case == "bad-uki":
        return (
            secure
            and "EFI stub:" not in serial
            and bool(
                re.search(
                    r"BdsDxe: failed to load .*NVMe.*(?:Security Violation|Access Denied)",
                    serial,
                )
            )
        )
    if secure and "secureboot: Secure boot enabled" not in serial:
        return False
    if case == "bad-runtime-signature":
        return "ACTRIUM_BOOT_REJECTED runtime-signature" in serial
    if case in ("missing-runtime", "duplicate-root"):
        return "ACTRIUM_BOOT_REJECTED partitions" in serial
    if case in ("bad-root", "bad-runtime", "bad-tree"):
        return "verity:" in serial and (
            "is corrupted" in serial or "data block 0 is corrupt" in serial
        )
    return "ACTRIUM_BOOT_REJECTED parameters" in serial


def test(args):
    require(os.getuid() != 0, "run QEMU as an unprivileged user")
    work = args.work.absolute()
    work.mkdir(mode=0o700)
    cmd = prepare(args, work)
    require(
        all("," not in str(p) for p in (work, args.release, args.ovmf)),
        "commas in QEMU paths are not supported",
    )
    log = work / "serial.log"
    log.touch()
    with (work / "qemu.log").open("wb") as stdout:
        proc = subprocess.Popen(
            cmd,
            cwd=work,
            env={**os.environ, "TMPDIR": str(work)},
            stdout=stdout,
            stderr=subprocess.STDOUT,
        )
    try:
        limit = time.monotonic() + 180
        while time.monotonic() < limit and proc.poll() is None:
            if check(
                log.read_text(errors="replace"),
                args.case,
                args.secure_vars is not None,
                args.prerelease,
            ):
                print(
                    f"PASS {args.case} secure_boot={bool(args.secure_vars)}", flush=True
                )
                if args.case in ("nvme", "virtio"):
                    powerdown(work / "qmp.sock")
                    require(proc.wait(timeout=60) == 0, "unclean guest shutdown")
                return
            time.sleep(1)
        raise RuntimeError(f"missing the expected boot verdict in {work}")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if args.prerelease:
            # Keep diagnostics, but never retain disposable copies of the disk.
            (work / "corrupted.raw").unlink(missing_ok=True)
            (work / "extra.raw").unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("release", "ovmf", "work"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--cpus", type=int, choices=(1, 2, 4), default=2)
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--secure-vars", type=Path)
    parser.add_argument("--qcow2", action="store_true")
    parser.add_argument("--prerelease", action="store_true")
    parser.add_argument(
        "--case",
        choices=(
            "nvme",
            "virtio",
            "bad-root",
            "bad-runtime",
            "bad-digest",
            "bad-offset",
            "duplicate",
            "bad-uki",
            "bad-tree",
            "bad-runtime-signature",
            "missing-runtime",
            "duplicate-root",
        ),
        default="nvme",
    )
    test(parser.parse_args())
