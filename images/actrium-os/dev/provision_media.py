#!/usr/bin/env python3
"""Delegate, issue and independently verify private media or compact User Data.

Inputs are single-link owner-only files. Sign the canonical delegation request
offline, then give the operator only that signed delegation and the independently
trusted release public key. The invitation and all keys stay out of argv and logs.
"""

import argparse
import base64
import ipaddress
import json
import os
import re
import stat
import struct
import subprocess
import tempfile
import time
import uuid
import zlib
from pathlib import Path

MAGIC = b"ACTRIUM-CONFIG1\0"
OFFSET = 1 << 20
SIZE = 4 << 20
USER_DATA_LIMIT = 32768
BOOTSTRAP = "actrium.bootstrap/1"
DELEGATION = "nahwa.provision.delegation/1"
SEED = "nahwa.provision/1"
SPKI = bytes.fromhex("302a300506032b6570032100")
TOOLS = {
    "actr", "agent/actr", "launcher/actr", "actr-oci-supervisor", "bwrap", "syd-oci",
    "jit-guard", "nahwa-collector", "seccomp/lib/libseccomp.so.2", "nvat/usr/bin/nvattest",
    "nvat/usr/lib/x86_64-linux-gnu/libnvat.so.2",
}


def require(ok):
    if not ok:
        raise ValueError("provisioning input rejected")


def directory(path, *, private=False):
    md = path.lstat()
    require(path.resolve(strict=True) == path.absolute() and stat.S_ISDIR(md.st_mode)
            and md.st_uid in (0, os.geteuid()) and not md.st_mode & (0o077 if private else 0o022))


def read(path, maximum):
    path = Path(path)
    directory(path.parent)
    require(stat.S_ISREG(path.lstat().st_mode))
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        before = os.fstat(src.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid in (0, os.geteuid()) and stat.S_IMODE(before.st_mode) in (0o400, 0o600)
                and 0 < before.st_size <= maximum)
        data = src.read(maximum + 1)
        after = os.fstat(src.fileno())
        require(len(data) == before.st_size and before.st_ctime_ns == after.st_ctime_ns
                and os.path.samestat(after, path.lstat()))
        return data


def publish(path, data):
    path = Path(path)
    directory(path.parent, private=True)
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        # link(2) publishes only a complete file and cannot replace an existing name.
        os.link(tmp.name, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def openssl(*args, data, fds=()):
    result = subprocess.run(
        ["openssl", *args], input=data, pass_fds=fds, timeout=15,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    require(result.returncode == 0)
    return result.stdout


def public(pem, *, private=False):
    kind = b"PRIVATE" if private else b"PUBLIC"
    require(pem.startswith(b"-----BEGIN " + kind + b" KEY-----")
            and pem.rstrip().endswith(b"-----END " + kind + b" KEY-----")
            and pem.count(b"-----BEGIN ") == 1)
    options = ["-passin", "pass:"] if private else ["-pubin"]
    der = openssl("pkey", *options, "-pubout", "-outform", "DER", data=pem)
    require(der.startswith(SPKI) and len(der) == len(SPKI) + 32)
    return der[len(SPKI):]


def public_hex(key_path):
    return public(read(key_path, 16384), private=True).hex()


def proof(data, key, signature=None):
    # Ed25519 one-shot signing needs a seekable message. An anonymous file
    # supplies a bounded descriptor, while the key travels through stdin.
    with tempfile.TemporaryFile() as doc, tempfile.TemporaryFile() as sig:
        doc.write(data)
        doc.seek(0)
        options = ["-inkey", "/dev/stdin", "-rawin", "-in", f"/dev/fd/{doc.fileno()}"]
        if signature is None:
            signed = openssl("pkeyutl", "-sign", "-passin", "pass:", *options,
                             data=key, fds=(doc.fileno(),))
            require(len(signed) == 64)
            return signed
        require(len(signature) == 64 and len(key) == 32)
        sig.write(signature)
        sig.seek(0)
        openssl("pkeyutl", "-verify", "-pubin", "-keyform", "DER", *options,
                "-sigfile", f"/dev/fd/{sig.fileno()}", data=SPKI + key,
                fds=(doc.fileno(), sig.fileno()))


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False,
                       ensure_ascii=True) + "\n").encode("ascii")


def reject(_):
    raise ValueError("invalid configuration number")


def parse(raw, maximum):
    require(0 < len(raw) <= maximum and raw.isascii())
    obj = json.loads(raw, parse_float=reject, parse_constant=reject)
    # Canonical round-trip also rejects duplicate keys at any depth.
    require(type(obj) is dict and canonical(obj) == raw)
    return obj


def fields(obj, required, optional=""):
    require(type(obj) is dict and set(required.split()) <= set(obj)
            <= set(required.split()) | set(optional.split()))


def number(value, maximum=(1 << 64) - 1, *, minimum=1):
    require(type(value) is int and minimum <= value <= maximum)


def pin(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) and int(value, 16))


def identity(value):
    require(isinstance(value, str))
    parsed = uuid.UUID(value)
    require(str(parsed) == value and 0 < parsed.int < (1 << 128) - 1)


def delegation(obj, release, now):
    fields(obj, "format operator rootfs service mode expires_ms")
    pin(obj["rootfs"])
    pin(obj["operator"])
    identity(obj["service"])
    number(obj["expires_ms"])
    require(obj["format"] == DELEGATION and obj["mode"] in ("prepare", "enroll")
            and obj["operator"] != release.hex() and now < obj["expires_ms"])


def dns(domain):
    require(isinstance(domain, str) and len(domain) <= 253 and "." in domain
            and re.match("[a-z]", domain.rsplit(".", 1)[1])
            and all(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in domain.split(".")))


def enrollment(obj, permit):
    fields(obj, "service operator provider port ca_pem cpu_millis memory_bytes storage_bytes tools",
           "agent_ca_pem invitation package_origin package_ca_pem")
    require(obj["service"] == permit["service"] and obj["operator"] == permit["operator"])
    if permit["mode"] == "prepare" or obj.get("invitation") is not None:
        pin(obj.get("invitation"))
    dns(obj["provider"])
    require(obj["port"] in (8443, 18443))
    require(("package_origin" in obj) == ("package_ca_pem" in obj))
    if "package_origin" in obj:
        # Sign the exact authority. Never normalize an ambiguous URL into a valid one.
        origin = obj["package_origin"]
        require(isinstance(origin, str) and origin.startswith("https://"))
        host, colon, port = origin.removeprefix("https://").partition(":")
        dns(host)
        if colon:
            require(re.fullmatch("[1-9][0-9]{0,4}", port) and int(port) <= 65535 and port != "443")
    for k in ("cpu_millis", "memory_bytes"):
        number(obj[k], (1 << 63) - 1)
    number(obj["storage_bytes"], (1 << 63) - 1, minimum=0)
    pins = obj["tools"]
    require(type(pins) is dict and set(pins) == TOOLS)
    for value in pins.values():
        pin(value)
    require(len(set(pins.values())) == len(TOOLS))
    for name in ("ca_pem", "agent_ca_pem", "package_ca_pem"):
        pem = obj.get(name)
        if name not in obj or (name == "agent_ca_pem" and pem is None):
            continue
        require(isinstance(pem, str) and len(pem) <= 16384 and re.fullmatch(
            r"-----BEGIN CERTIFICATE-----\r?\n(?:[a-zA-Z0-9+/=]{1,128}\r?\n)+"
            r"-----END CERTIFICATE-----(?:\r?\n)?", pem))
        openssl("x509", "-noout", "-checkend", "0", data=pem.encode("ascii"))
        if name == "package_ca_pem":
            # OpenSSL otherwise accepts extra DER objects inside a single PEM block.
            der = openssl("x509", "-outform", "DER", data=pem.encode("ascii"))
            require(base64.b64encode(der).decode("ascii") == "".join(pem.splitlines()[1:-1]))


def volume_policy(volume):
    if isinstance(volume, dict) and "kind" in volume:
        fields(volume, "kind filesystem_uuid volume_uuid wwid_sha256 minimum_bytes free_bytes")
        require(volume["kind"] == "whole-disk-ext4-nvme-wwid-v1")
        pin(volume["wwid_sha256"])
        device_uuid = volume["volume_uuid"]
    else:
        fields(volume, "filesystem_uuid partition_uuid minimum_bytes free_bytes")
        device_uuid = volume["partition_uuid"]
    identity(volume["filesystem_uuid"])
    identity(device_uuid)
    number(volume["minimum_bytes"])
    number(volume["free_bytes"], volume["minimum_bytes"])
    require(volume["filesystem_uuid"] != device_uuid)


def seed_policy(obj, permit, now):
    fields(obj, "format rootfs issued_ms expires_ms generation mode enrollment network", "volume")
    for name in ("generation", "issued_ms", "expires_ms"):
        number(obj[name])
    require(obj["format"] == SEED and obj["rootfs"] == permit["rootfs"]
            and obj["mode"] == permit["mode"]
            and obj["issued_ms"] <= now < obj["expires_ms"] <= permit["expires_ms"]
            and obj["expires_ms"] - obj["issued_ms"] <= 86400000)
    # Registration and data-volume eligibility are separate decisions.
    volume = obj.get("volume")
    if volume is not None:
        volume_policy(volume)
    net = obj["network"]
    if obj["mode"] == "prepare":
        require(net is None)
    else:
        fields(net, "mac dns ntp")
        mac = net["mac"]
        # Only the boot program can resolve "auto" to a unique trusted NIC.
        if mac != "auto":
            require(isinstance(mac, str) and re.fullmatch("[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac)
                    and not int(mac[:2], 16) & 1 and int(mac.replace(":", ""), 16) != 0)
        for name in ("dns", "ntp"):
            require(isinstance(net[name], str))
            ip = ipaddress.IPv4Address(net[name])
            require(str(ip) == net[name] and 1 <= ip.packed[0] < 224
                    and not ip.is_loopback and not ip.is_link_local)
    enrollment(obj["enrollment"], permit)


def disk(payload, disk_id, part_id):
    require(disk_id != part_id and disk_id.version == part_id.version == 4
            and 0 < len(payload) <= OFFSET)
    image = bytearray(SIZE)
    last = SIZE // 512 - 1
    struct.pack_into("<B3sB3sII", image, 446, 0, b"\x00\x02\x00", 0xee, b"\xff" * 3, 1, last)
    image[510:512] = b"\x55\xaa"
    entries = bytearray(128 * 128)
    linux = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4")
    struct.pack_into("<16s16sQQQ72s", entries, 0, linux.bytes_le, part_id.bytes_le,
                     2048, 4095, 1 << 60, "actrium-config".encode("utf-16le"))
    for lba, backup, table in ((1, last, 2), (last, 1, last - 32)):
        header = bytearray(struct.pack(
            "<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, lba, backup, 34,
            last - 33, disk_id.bytes_le, table, 128, 128, zlib.crc32(entries),
        ))
        struct.pack_into("<I", header, 16, zlib.crc32(header))
        image[512 * lba:512 * lba + 92] = header
        image[512 * table:512 * table + len(entries)] = entries
    image[OFFSET:OFFSET + len(payload)] = payload
    return image


def check_permit(signed, release, now):
    require(64 < len(signed) <= 4096 + 64)
    proof(signed[:-64], release, signed[-64:])
    permit = parse(signed[:-64], 4096)
    delegation(permit, release, now)
    return permit


def verify_frame(raw, release, now, *, padded, rootfs, mode, service):
    require(len(raw) >= 24 and raw[:16] == MAGIC)
    a, b = struct.unpack_from("<II", raw, 16)
    require(1 <= a <= 4096 and 1 <= b <= 65536)
    entry = 24 + a + 64
    end = entry + b + 64
    if padded:
        require(len(raw) == OFFSET and not any(raw[end:]))
    else:
        require(len(raw) == end)
    permit = check_permit(raw[24:entry], release, now)
    require(all(expected is None or permit[key] == expected
                for key, expected in (("rootfs", rootfs), ("mode", mode), ("service", service))))
    proof(raw[entry:end - 64], bytes.fromhex(permit["operator"]), raw[end - 64:end])
    seed_policy(parse(raw[entry:end - 64], 65536), permit, now)


def verify(raw, release, now, *, rootfs=None, mode=None, service=None):
    require(len(raw) == SIZE)
    partition = raw[OFFSET:2 * OFFSET]
    # Rebuild the two GPT copies, CRCs, protective MBR and unused sectors.
    require(raw == disk(partition, uuid.UUID(bytes_le=bytes(raw[568:584])),
                        uuid.UUID(bytes_le=bytes(raw[1040:1056]))))
    verify_frame(partition, release, now, padded=True, rootfs=rootfs, mode=mode, service=service)


def user_data(frame):
    payload = base64.b64encode(frame).decode("ascii")
    raw = canonical({"format": BOOTSTRAP, "payload": payload}).removesuffix(b"\n")
    # Leave room for providers that also encode the complete JSON document.
    require(len(raw) <= USER_DATA_LIMIT and len(base64.b64encode(raw)) <= USER_DATA_LIMIT)
    return raw


def verify_json(raw, release, now, *, rootfs=None, mode=None, service=None):
    require(0 < len(raw) <= USER_DATA_LIMIT and raw.isascii())
    obj = json.loads(raw.decode("ascii"), parse_float=reject, parse_constant=reject)
    fields(obj, "format payload")
    require(obj["format"] == BOOTSTRAP and isinstance(obj["payload"], str))
    frame = base64.b64decode(obj["payload"], validate=True)
    # Verify both encodings, including absent LF, key order and Base64 pad bits.
    require(user_data(frame) == raw)
    verify_frame(frame, release, now, padded=False, rootfs=rootfs, mode=mode, service=service)


def delegate(request, release_key, now):
    private = read(release_key, 16384)
    release = public(private, private=True)
    delegation(parse(request, 4096), release, now)
    signed = request + proof(request, private)
    check_permit(signed, release, now)
    return signed


def issue(signed, body, release, operator_key, output, now, *, compact=False):
    permit = check_permit(signed, release, now)
    key = read(operator_key, 16384)
    require(public(key, private=True).hex() == permit["operator"])
    seed_policy(parse(body, 65536), permit, now)
    header = MAGIC + struct.pack("<II", len(signed) - 64, len(body))
    frame = header + signed + body + proof(body, key)
    if compact:
        data = user_data(frame)
        verify_json(data, release, now)
    else:
        data = disk(frame, uuid.uuid4(), uuid.uuid4())
        verify(data, release, now)
    publish(output, data)


def build_media(seed_dict, release_private_key_path, operator_private_key_path, output_path, *, now_ms=None):
    """Generate a prepare-only probe in a private qualification directory."""
    now = time.time_ns() // 1_000_000 if now_ms is None else now_ms
    require(seed_dict["mode"] == "prepare")
    owner = seed_dict["enrollment"]
    request = canonical(dict(format=DELEGATION, service=owner["service"], operator=owner["operator"],
                             rootfs=seed_dict["rootfs"], mode="prepare", expires_ms=seed_dict["expires_ms"]))
    signed = delegate(request, release_private_key_path, now)
    release = bytes.fromhex(public_hex(release_private_key_path))
    issue(signed, canonical(seed_dict), release, operator_private_key_path, output_path, now)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid provisioning options")


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    subs = parser.add_subparsers(dest="command", required=True)
    issue_args = ("delegation", "seed", "release-public", "operator-key", "output")
    for cmd, args in {
        "delegate": ("request", "release-key", "output"),
        "issue": issue_args,
        "issue-json": issue_args,
        "verify": ("media", "release-public"),
        "verify-json": ("media", "release-public"),
    }.items():
        sub = subs.add_parser(cmd, allow_abbrev=False)
        for option in args:
            sub.add_argument("--" + option, type=Path, required=True)
        if cmd in ("verify", "verify-json"):
            sub.add_argument("--rootfs", required=True)
            sub.add_argument("--mode", choices=("prepare", "enroll"))
            sub.add_argument("--service")
    args = parser.parse_args()
    now = time.time_ns() // 1_000_000
    if args.command == "delegate":
        publish(args.output, delegate(read(args.request, 4096), args.release_key, now))
        print("Delegation signed.")
    else:
        release = public(read(args.release_public, 16384))
        compact = args.command.endswith("-json")
        if args.command in ("issue", "issue-json"):
            issue(read(args.delegation, 4160), read(args.seed, 65536), release,
                  args.operator_key, args.output, now, compact=compact)
            print("Provisioning media issued.")
        else:
            check, limit = (verify_json, USER_DATA_LIMIT) if compact else (verify, SIZE)
            check(read(args.media, limit), release, now, rootfs=args.rootfs,
                  mode=args.mode, service=args.service)
            print("Provisioning media verified.")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Do not print even parser or cryptography diagnostics for private inputs.
        raise SystemExit("Provisioning refused.") from None
