#!/usr/bin/env python3
"""Offline fixtures and an unprivileged, networkless Secure Boot provisioning probe."""

import argparse
import hashlib
import json
import mmap
import os
import re
import secrets
import socket
import stat
import struct
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import boot
import prerelease as preview
from stage import digest

MIB = 1 << 20
PARTITION_BYTES = 1024 * MIB
DISK_BYTES = PARTITION_BYTES + 2 * MIB
# ext4 reserves 10% for root. This valid floor exceeds non-root capacity
# even before filesystem overhead, with both signed identifiers unchanged.
LOW_SPACE_BYTES = PARTITION_BYTES * 91 // 100
OFFLINE = "prepared-storage-offline"
TOOLS = {
    "actr": "runtime/bin/actr",
    "agent/actr": "root/opt/actr/agent/actr",
    "launcher/actr": "root/opt/actr/launcher/actr",
    "actr-oci-supervisor": "root/opt/actr/bin/actr-oci-supervisor",
    "bwrap": "root/usr/bin/bwrap",
    "syd-oci": "root/opt/actr/bin/syd-oci",
    "jit-guard": "root/usr/local/libexec/jit-guard",
    "nahwa-collector": "root/usr/local/libexec/nahwa-collector",
    "seccomp/lib/libseccomp.so.2": "root/opt/actr/lib/libseccomp.so.2",
    "nvat/usr/bin/nvattest": "root/usr/bin/nvattest",
    "nvat/usr/lib/x86_64-linux-gnu/libnvat.so.2": "root/usr/lib/x86_64-linux-gnu/libnvat.so.2",
}
# Case names select fixed images, never QEMU options or user-supplied devices.
CASES = {
    "resume": ("valid", "empty"),
    "bad-signature": ("bad-signature", "empty"),
    "expired": ("expired", "empty"),
    "replaced": ("valid", "replaced"),
    "occupied": ("valid", "occupied"),
    "missing": ("valid", None),
    "no-volume": ("no-volume", None),
    "unformatted": ("valid", "unformatted"),
    "low-space": ("low-space", "empty"),
    "wrong-authority": ("wrong-authority", "empty"),
    "wrong-root": ("wrong-root", "empty"),
    "wrong-operator": ("wrong-operator", "empty"),
    "wrong-tools": ("wrong-tools", "empty"),
}
STORAGE_CASES = {"occupied", "replaced", "missing", "no-volume", "unformatted", "low-space"}


class ProbeError(ValueError):
    """Fixed classifications only. Guest output and key paths are never diagnostics."""


def require(ok, reason):
    if not ok:
        raise ProbeError(reason)


def run(*cmd):
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=120, check=True).stdout


def tool_pins(readback, inputs):
    pins = {}
    total = 0
    for name, rel in TOOLS.items():
        file = readback / rel
        md = file.lstat()
        require(stat.S_ISREG(md.st_mode) and md.st_nlink == 1 and md.st_size
                and file.resolve(strict=True) == file.absolute(), "invalid measured executable")
        total += md.st_size
        expected = inputs["runtime"] if name == "actr" else inputs["os"][rel.removeprefix("root/")]
        pins[name] = digest(file)
        require(pins[name] == expected, "executable changed after readback")
    require(len(set(pins.values())) == len(TOOLS) and total <= PARTITION_BYTES * 3 // 4,
            "unexpected component inventory or size")
    return pins


def reviewed_inputs(readback, release, key, operator_key):
    # The caller has completed verify.py's full readback. Bind that exact
    # extracted inventory to the signer before issuing a short-lived test seed.
    from verify import canonical

    anchor = readback / "root/etc/actrium/runtime.pub"
    require(run("openssl", "pkey", "-in", key, "-pubout") == anchor.read_bytes(),
            "wrong fixture signer")
    run("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", anchor, "-rawin",
        "-in", release / "release.json", "-sigfile", release / "release.sig")
    desc = canonical(release / "release.json")
    sums = (release / "SHA256SUMS").read_bytes()
    entries = [line for line in sums.splitlines() if line.endswith(b"  inputs.json")]
    inputs = release / "inputs.json"
    require(desc["format"] == preview.FORMAT and desc["admission"] == "none"
            and hashlib.sha256(sums).hexdigest() == desc["checksums"]
            and entries == [digest(inputs).encode() + b"  inputs.json"],
            "unexpected fixture source")
    inputs = canonical(inputs)
    pins = tool_pins(readback, inputs)
    trust = readback / "root/etc/actrium/provision-trust.json"
    md = trust.lstat()
    require(stat.S_ISREG(md.st_mode) and md.st_nlink == 1
            and 0 < md.st_size <= 65536 and not md.st_mode & 0o022
            and trust.resolve(strict=True) == trust.absolute(), "invalid provision trust")
    trust_digest = digest(trust)
    require(desc.get("provision_trust_sha256") == trust_digest
            and inputs["os"].get("etc/actrium/provision-trust.json") == trust_digest,
            "provision trust does not match the signed release")
    manifest = canonical(trust)
    require(isinstance(manifest, dict) and set(manifest) == {"format", "operator", "tools"}
            and manifest["format"] == "nahwa.provision-trust/1" and manifest["tools"] == pins,
            "provision trust does not match the readback tools")
    from provision_media import public_hex

    require(public_hex(operator_key) == manifest["operator"], "fixture operator does not match image")
    return desc["rootfs"]["hash"], pins


def new_key(path):
    run("openssl", "genpkey", "-algorithm", "ED25519", "-out", path)
    path.chmod(0o600)
    return path


def seed(rootfs, operator, ca, pins, now):
    return {
        "format": "nahwa.provision/1", "rootfs": rootfs, "mode": "prepare", "network": None,
        "generation": 1, "issued_ms": now - 300_000, "expires_ms": now + 43_200_000,
        "volume": {
            "filesystem_uuid": str(uuid.uuid4()), "partition_uuid": str(uuid.uuid4()),
            "minimum_bytes": 256 * MIB, "free_bytes": 32 * MIB,
        },
        "enrollment": {
            "service": str(uuid.uuid4()), "operator": operator, "invitation": secrets.token_hex(32),
            "provider": "pool.invalid", "port": 18443, "ca_pem": ca, "agent_ca_pem": None,
            "cpu_millis": 500, "memory_bytes": 128 * MIB, "storage_bytes": 16 * MIB,
            "tools": pins,
        },
    }


def corrupt_signature(raw):
    # Change only an operator signature byte, preserving both GPT CRCs,
    # the signed payload, the delegation and the framing.
    require(len(raw) == 4 * MIB and raw[MIB:MIB + 16] == b"ACTRIUM-CONFIG1\0",
            "unexpected fixture framing")
    delegate, payload = struct.unpack_from("<II", raw, MIB + 16)
    offset = MIB + 24 + delegate + 64 + payload
    require(delegate and payload and offset + 64 <= 2 * MIB, "invalid signature offset")
    mutated = bytearray(raw)
    mutated[offset] ^= 1
    return mutated


def config_images(private, output, key, rootfs, pins, operator):
    # Neither the media writer nor any signing inputs enter the QEMU sandbox.
    from provision_media import build_media, public_hex

    ca_key = new_key(private / "ca.pem")
    ca = run("openssl", "req", "-new", "-x509", "-key", ca_key, "-days", "2",
             "-subj", "/CN=Ephemeral Provisioning CA", "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign").decode("ascii")
    now = time.time_ns() // 1_000_000
    valid = seed(rootfs, public_hex(operator), ca, pins, now)
    build_media(valid, key, operator, output / "valid.raw", now_ms=now)
    build_media(dict(valid, volume=None), key, operator, output / "no-volume.raw", now_ms=now)
    limited = dict(valid["volume"], minimum_bytes=LOW_SPACE_BYTES, free_bytes=LOW_SPACE_BYTES)
    build_media(dict(valid, volume=limited), key, operator, output / "low-space.raw", now_ms=now)
    (output / "bad-signature.raw").write_bytes(corrupt_signature((output / "valid.raw").read_bytes()))
    yesterday = now - 86_400_000
    expired = dict(valid, issued_ms=yesterday, expires_ms=yesterday + 3_600_000)
    build_media(expired, key, operator, output / "expired.raw", now_ms=yesterday)
    build_media(valid, new_key(private / "other.pem"), operator, output / "wrong-authority.raw",
                now_ms=now)
    other = dict(valid, rootfs=hashlib.sha256(bytes.fromhex(rootfs)).hexdigest())
    build_media(other, key, operator, output / "wrong-root.raw", now_ms=now)
    other_operator = new_key(private / "other-operator.pem")
    changed = dict(valid, enrollment=dict(valid["enrollment"], operator=public_hex(other_operator)))
    build_media(changed, key, other_operator, output / "wrong-operator.raw", now_ms=now)
    changed_pins = dict(pins, actr=hashlib.sha256(b"unapproved fixture executable").hexdigest())
    require(changed_pins["actr"] not in pins.values(), "invalid altered fixture")
    changed = dict(valid, enrollment=dict(valid["enrollment"], tools=changed_pins))
    build_media(changed, key, operator, output / "wrong-tools.raw", now_ms=now)
    return valid["volume"]


def data_image(path, volume, occupied=None, *, formatted=True):
    # A newly created ordinary file is the only writable target. Never
    # attach a loop device or mount a guest filesystem on the host.
    require(formatted or occupied is None, "unformatted fixture cannot contain files")
    with path.open("xb") as out:
        out.truncate(DISK_BYTES)
    fs = uuid.UUID(volume["filesystem_uuid"])
    part = uuid.UUID(volume["partition_uuid"])
    opts = []
    if occupied is not None:
        occupied.mkdir(mode=0o700)
        token = secrets.token_bytes(32)
        (occupied / "unclaimed").write_bytes(token)
        opts = ["-d", occupied]
    if formatted:
        run("mkfs.ext4", "-q", "-F", "-b", "4096", "-m", "10", "-U", str(fs), "-E",
            f"offset={MIB},root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0",
            *opts, path, str(PARTITION_BYTES // 4096))
    # Write the partition table last, preserving the backup GPT even on
    # versions of mke2fs that truncate the image at the filesystem end.
    with path.open("r+b") as stream:
        stream.truncate(DISK_BYTES)
    run("sgdisk", "--clear", f"--new=1:2048:+{PARTITION_BYTES // MIB}M",
        "--typecode=1:8300", f"--partition-guid=1:{part}", path)
    run("sgdisk", "--verify", path)
    with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as raw:
        require(len(raw) == DISK_BYTES and raw[512:520] == b"EFI PART"
                and raw[1040:1056] == part.bytes_le
                and struct.unpack_from("<QQ", raw, 1056) == (2048, 2047 + PARTITION_BYTES // 512)
                and not any(raw[1152:17408]) and raw[-512:-504] == b"EFI PART",
                "invalid data partition table")
        if not formatted:
            zero = bytes(MIB)
            require(all(raw[pos:pos + MIB] == zero for pos in range(MIB, MIB + PARTITION_BYTES, MIB)),
                    "unformatted partition contains data")
            return
        reserved = struct.unpack_from("<I", raw, MIB + 1024 + 8)[0] * 4096
        require(raw[MIB + 1080:MIB + 1082] == b"\x53\xef"
                and raw[MIB + 1128:MIB + 1144] == fs.bytes
                and PARTITION_BYTES - reserved < LOW_SPACE_BYTES < PARTITION_BYTES,
                "invalid data filesystem")
        if occupied is not None:
            require(raw.find(token) != -1, "occupied fixture is empty")


def fixtures(args):
    output = args.output.absolute()
    # The caller's isolated staging directory contains inputs/ and sdk/.
    # Only the final media below inputs/ may be exposed to the emulator.
    parent = output.parent.parent
    require(os.geteuid() == 0 and parent.resolve(strict=True) == parent
            and stat.S_IMODE(parent.stat().st_mode) == 0o700 and parent.stat().st_uid == 0
            and output.parent.resolve(strict=True) == output.parent
            and output.parent.stat().st_uid == 0 and not output.parent.stat().st_mode & 0o022
            and not any(p.resolve(strict=True).is_relative_to(parent)
                        for p in (args.readback, args.release, args.key, args.operator_key))
            and not os.path.lexists(output), "unsafe fixture workspace")
    rootfs, pins = reviewed_inputs(args.readback, args.release, args.key, args.operator_key)
    with tempfile.TemporaryDirectory(dir=parent, prefix=".provision-") as tmp:
        private = Path(tmp)
        images = private / "images"
        images.mkdir(mode=0o700)
        volume = config_images(private, images, args.key, rootfs, pins, args.operator_key)
        data_image(images / "empty.raw", volume)
        data_image(images / "occupied.raw", volume, private / "content")
        data_image(images / "replaced.raw", dict(volume, filesystem_uuid=str(uuid.uuid4())))
        data_image(images / "unformatted.raw", volume, formatted=False)
        expected = {f"{name}.raw" for pair in CASES.values() for name in pair if name is not None}
        require({p.name for p in images.iterdir()} == expected, "extra fixture input")
        for path in images.iterdir():
            md = path.lstat()
            require(stat.S_ISREG(md.st_mode) and md.st_nlink == 1, "invalid fixture input")
            path.chmod(0o444)
        images.chmod(0o555)
        images.rename(output)


def check(serial, expected):
    require(expected in {"prepared", "resumed", "denied", OFFLINE}, "unknown provisioning state")
    require(not any(marker in serial for marker in (
        "ACTRIUM_BOOT_REJECTED", "Kernel panic", "ACTRIUM_TDX_INTERFACE_PRESENT",
    )), "unexpected boot failure or hardware")
    for ready in re.findall(r"ACTRIUM_OS_READY ([^\r\n]*)[\r\n]", serial):
        require(ready == "prerelease admission=none", "unexpected boot class")
    states = re.findall(r"ACTRIUM_PROVISIONED ([^\r\n]*)[\r\n]", serial)
    require(all(value == f"state={expected} network=off" for value in states),
            "unexpected provisioning state")
    if not states or "multi-user.target" not in serial:
        return False
    require(all(marker in serial for marker in (
        "ACTRIUM_VERITY_OK", "ACTRIUM_NO_TDX",
        "ACTRIUM_OS_READY prerelease admission=none",
    )), "missing boot evidence")
    return True


def check_writes(stats, expected, *, attached=True):
    if not attached:
        require(expected == OFFLINE and not any(row.get("device") == "data" for row in stats),
                "unexpected data volume")
    backend = "data" if attached else "config"
    rows = [row["stats"] for row in stats if row.get("device") == backend]
    require(len(rows) == 1, "missing or duplicate block statistics")
    row = rows[0]
    if expected in {"denied", OFFLINE}:
        require(row["wr_bytes"] == row["wr_operations"] == 0
                and not any(row.get(key, 0) for key in (
                    "unmap_bytes", "unmap_operations", "failed_wr_operations",
                    "invalid_wr_operations", "failed_unmap_operations", "invalid_unmap_operations",
                )), "data write observed without storage authorization")
    if expected == "prepared":
        require(row["wr_bytes"] > 0 and row["wr_operations"] > 0, "no preparation writes")


def shutdown(path, expected, *, attached):
    # Sample the actual virtual block backend before ACPI poweroff. The
    # complete on-disk comparison follows clean QEMU exit, including shutdown.
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect(str(path))
        with sock.makefile("rwb", buffering=0) as stream:
            def query(name):
                stream.write(json.dumps({"execute": name}).encode() + b"\n")
                while True:
                    reply = json.loads(stream.readline(MIB))
                    if "return" in reply:
                        return reply["return"]
                    require("event" in reply, "failed QMP request")

            require("QMP" in json.loads(stream.readline(MIB)), "missing QMP greeting")
            query("qmp_capabilities")
            check_writes(query("query-blockstats"), expected, attached=attached)
            query("system_powerdown")


def command(work, config, disk):
    args = SimpleNamespace(
        release=Path("/inputs"), ovmf=Path("/tools/usr/share/OVMF"),
        secure_vars=None, data_dir=Path("/tools/usr/share/qemu"),
        case="nvme", prerelease=True, qcow2=True, cpus=2,
    )
    base = boot.prepare(args, work)
    require(base[-2:] == ["-nic", "none"] and all("," not in str(p) for p in (config, disk)),
            "unexpected QEMU environment")
    devices = [
        "-drive", f"if=none,id=config,format=raw,readonly=on,file={config}",
        "-device", "virtio-blk-pci,drive=config",
    ]
    if disk is not None:
        devices += [
            "-drive", f"if=none,id=data,format=raw,readonly=off,file={disk}",
            "-device", "virtio-blk-pci,drive=data",
        ]
    return base[:-2] + devices + ["-nic", "none"]


def boot_once(work, config, disk, expected):
    require(os.getuid() != 0 and os.geteuid() != 0 and os.getegid() != 0,
            "QEMU requires an unprivileged account")
    work.mkdir(mode=0o700)
    cmd = command(work, config, disk)
    serial = work / "serial.log"
    serial.touch(mode=0o600)
    with (work / "qemu.log").open("xb") as output:
        proc = subprocess.Popen(cmd, cwd=work, stdin=subprocess.DEVNULL, stdout=output,
                                stderr=subprocess.STDOUT, env={**os.environ, "TMPDIR": str(work)})
    try:
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline and proc.poll() is None:
            require(serial.stat().st_size <= 16 * MIB, "unexpected serial size")
            if check(serial.read_text(errors="replace"), expected):
                shutdown(work / "qmp.sock", expected, attached=disk is not None)
                require(proc.wait(timeout=60) == 0, "unclean guest shutdown")
                require(check(serial.read_text(errors="replace"), expected), "lost boot evidence")
                return
            time.sleep(1)
        raise ProbeError("missing boot verdict")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def fingerprint(disk):
    md = disk.lstat()
    require(stat.S_ISREG(md.st_mode) and md.st_nlink == 1 and md.st_size == DISK_BYTES,
            "invalid data disk")
    return md.st_dev, md.st_ino, md.st_mtime_ns, md.st_ctime_ns, digest(disk)


def exercise(case, work, images):
    config_name, data_name = CASES[case]
    config = images / (config_name + ".raw")
    template = images / (data_name + ".raw") if data_name is not None else None
    sources = [(config, 4 * MIB)]
    if template is not None:
        sources.append((template, DISK_BYTES))
    for file, size in sources:
        md = file.lstat()
        require(stat.S_ISREG(md.st_mode) and not md.st_mode & 0o222 and md.st_size == size
                and file.resolve(strict=True) == file.absolute(), "invalid fixture source")
    disk = work / "data.raw"
    require(not os.path.lexists(disk), "occupied fixture destination")
    expected = OFFLINE if case in STORAGE_CASES else "denied"
    if template is None:
        boot_once(work / "absent", config, None, expected)
        require(not os.path.lexists(disk), "unexpected data disk created")
        return
    run("cp", "--reflink=auto", "--sparse=always", "--", template, disk)
    disk.chmod(0o600)
    try:
        before = fingerprint(disk)
        require(before[-1] == digest(template), "changed data fixture")
        if case == "resume":
            boot_once(work / "first", config, disk, "prepared")
            after = fingerprint(disk)
            require(before[:2] == after[:2] and before[-1] != after[-1], "missing persistent state")
            boot_once(work / "second", config, disk, "resumed")
        else:
            boot_once(work / "negative", config, disk, expected)
            require(before == fingerprint(disk), "rejected input modified the volume")
    finally:
        disk.unlink(missing_ok=True)


def probe(args):
    status = Path("/proc/self/status").read_text()
    require(os.getuid() != 0 and os.geteuid() != 0 and os.getegid() != 0
            and Path.cwd() == Path("/state") and not os.getgroups()
            and re.search(r"^NoNewPrivs:\s*1$", status, re.M)
            and re.search(r"^CapEff:\s*0+$", status, re.M)
            and {name for _, name in socket.if_nameindex()} == {"lo"},
            "expected an isolated unprivileged sandbox")
    exercise(args.case, Path("/state"), Path("/inputs/provision"))


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise SystemExit("Invalid provisioning probe arguments")


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    builder = actions.add_parser("fixtures")
    for name in ("readback", "release", "key", "operator-key", "output"):
        builder.add_argument("--" + name, required=True, type=Path)
    runner = actions.add_parser("probe")
    runner.add_argument("--case", required=True, choices=tuple(CASES))
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.action == "fixtures":
            fixtures(args)
        else:
            probe(args)
    except ProbeError as exc:
        raise SystemExit(f"Provisioning {args.action} failed ({exc})") from None
    except Exception:
        # Neither exception strings nor subprocess diagnostics are public.
        raise SystemExit(f"Provisioning {args.action} failed") from None
    if args.action == "probe":
        print(f"PASS provisioning {args.case} secure_boot=False")


if __name__ == "__main__":
    main()
