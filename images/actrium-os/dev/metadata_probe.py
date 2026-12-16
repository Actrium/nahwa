#!/usr/bin/env python3
"""Exercise first-boot metadata over an isolated QEMU user-mode network."""

import base64
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

SOCKET = "/state/metadata.sock"
SCRIPT = "/sdk/dev/metadata_probe.py"
REQUEST_LIMIT = 8192
DATA_LIMIT = 32768


def isolated():
    status = Path("/proc/self/status").read_text()
    return (os.getuid() != 0 and os.geteuid() != 0 and os.getegid() != 0 and not os.getgroups()
            and re.search(r"^NoNewPrivs:\s*1$", status, re.M)
            and re.search(r"^CapEff:\s*0+$", status, re.M)
            and {name for _, name in socket.if_nameindex()} == {"lo"}
            and Path(__file__).resolve(strict=True) == Path(SCRIPT)
            and all(os.statvfs(p).f_flag & os.ST_RDONLY for p in ("/sdk", "/inputs", "/tools")))


def relay():
    # QEMU starts this fixed command once per guest TCP connection. No
    # arguments, host ports, host DNS lookups or configurable destinations.
    if not isolated():
        return 1
    signal.alarm(10)
    with socket.socket(socket.AF_UNIX) as link:
        link.connect(SOCKET)
        total = 0
        tail = b""
        while b"\r\n\r\n" not in tail:
            data = os.read(0, 1024)
            total += len(data)
            if not data or total > REQUEST_LIMIT:
                return 1
            link.sendall(data)
            tail = tail[-3:] + data
        link.shutdown(socket.SHUT_WR)
        with link.makefile("rb") as stream:
            response = stream.read(DATA_LIMIT + 1024)
        if not response or len(response) >= DATA_LIMIT + 1024:
            return 1
        sys.stdout.buffer.write(response)
        sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__" and sys.argv[1:] == ["relay"]:
    try:
        result = relay()
    except Exception:
        result = 1
    raise SystemExit(result)


import provision_probe as probe
from provision_probe import MIB, OFFLINE, ProbeError, require

# The HTTP fixture never needs a private signing key. It strips only GPT
# and the fixed zero padding from an already signed synthetic frame.
CASES = {
    "prepare": ("valid", "prepared", None),
    "no-volume": ("no-volume", OFFLINE, None),
    "conflict": ("valid", "denied", "media"),
    "no-token": ("valid", "denied", "media"),
    "expired": ("expired", "denied", "authority"),
}


def compact(raw):
    require(len(raw) == 4 * MIB and raw[MIB:MIB + 16] == b"ACTRIUM-CONFIG1\0",
            "invalid metadata fixture")
    delegation, seed = struct.unpack_from("<II", raw, MIB + 16)
    end = MIB + 24 + delegation + 64 + seed + 64
    require(1 <= delegation <= 4096 and 1 <= seed <= 65536 and not any(raw[end:2 * MIB]),
            "invalid metadata frame")
    payload = base64.b64encode(raw[MIB:end]).decode("ascii")
    body = json.dumps({"format": "actrium.bootstrap/1", "payload": payload},
                      separators=(",", ":")).encode("ascii")
    require(len(base64.b64encode(body)) <= DATA_LIMIT, "metadata payload too large")
    return body


def network(ip):
    host = ipaddress.IPv4Address(ip)
    subnet = ipaddress.IPv4Network((host, 24), strict=False)
    last = host.packed[-1]
    require(str(host) == ip and 1 <= host.packed[0] < 224 and not host.is_loopback
            and last not in (0, 2, 3, 255) and not 15 <= last <= 30,
            "invalid isolated metadata IP")
    return (f"user,id=metadata,restrict=on,ipv6=off,net={subnet},"
            f"guestfwd=tcp:{host}:80-cmd:/usr/bin/python3 -IB {SCRIPT} relay")


class Endpoint:
    def __init__(self, args, body):
        self.case = args.case
        network(args.ip)
        headers = args.ttl_header, args.token_header
        require(headers[0].lower() != headers[1].lower()
                and all(len(h) <= 96 and re.fullmatch(r"[Xx](?:-[a-zA-Z0-9]+)+", h)
                        for h in headers), "invalid metadata header policy")
        self.token = secrets.token_hex(24).encode()
        self.body = body
        self.put = (f"PUT /latest/api/token HTTP/1.1\r\nHost: {args.ip}\r\n"
                    f"{headers[0]}: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").encode()
        self.get = (f"GET /latest/user-data HTTP/1.1\r\nHost: {args.ip}\r\n"
                    f"{headers[1]}: ").encode() + self.token + b"\r\nConnection: close\r\n\r\n"
        self.count = 0

    def reply(self, request):
        code = b"200 OK"
        if not self.count:
            require(request == self.put, "expected token request")
            data = self.token
            if self.case == "no-token":
                code, data = b"401 Unauthorized", b""
        else:
            require(self.count == 1 and self.case != "no-token" and request == self.get,
                    "unexpected or unauthenticated user-data request")
            data = self.body
        self.count += 1
        return (b"HTTP/1.1 " + code + b"\r\nConnection: close\r\nContent-Length: "
                + str(len(data)).encode() + b"\r\n\r\n" + data)

    def service(self, listener):
        try:
            stream, _ = listener.accept()
        except TimeoutError:
            return
        with stream:
            stream.settimeout(2)
            with stream.makefile("rb") as src:
                request = src.read(REQUEST_LIMIT + 1)
            stream.sendall(self.reply(request))

    def complete(self):
        require(self.count == (1 if self.case == "no-token" else 2), "incomplete metadata exchange")


def command(case, work, ip):
    args = SimpleNamespace(
        release=Path("/inputs"), ovmf=Path("/tools/usr/share/OVMF"),
        secure_vars=Path("/inputs/enrolled.fd"), data_dir=Path("/tools/usr/share/qemu"),
        case="nvme", prerelease=True, qcow2=True, cpus=2,
    )
    base = probe.boot.prepare(args, work)
    require(case in CASES and base[-2:] == ["-nic", "none"]
            and not set(base[:-2]).intersection({"-nic", "-netdev", "-net"}),
            "unexpected QEMU network")
    devices = ["-netdev", network(ip), "-device", "virtio-net-pci,netdev=metadata,romfile="]
    if case == "prepare":
        devices += ["-drive", "if=none,id=data,format=raw,readonly=off,file=data.raw",
                    "-device", "virtio-blk-pci,drive=data"]
    if case == "conflict":
        devices += ["-drive", "if=none,id=config,format=raw,readonly=on,file=/inputs/provision/valid.raw",
                    "-device", "virtio-blk-pci,drive=config"]
    return base[:-2] + devices


def verdict(serial, case, endpoint):
    _, state, phase = CASES[case]
    if not probe.check(serial, state):
        return False
    rejected = re.findall(r"ACTRIUM_PROVISION_REJECTED step=([^\r\n ]+)", serial)
    require(rejected == ([phase] if phase else []), "unexpected rejection phase")
    endpoint.complete()
    return True


def exercise(args):
    require(Path.cwd() == Path("/state") and isolated(), "expected unprivileged QA sandbox")
    images, work = Path("/inputs/provision"), Path("/state/run")
    config = images / (CASES[args.case][0] + ".raw")
    md = config.lstat()
    require(stat.S_ISREG(md.st_mode) and md.st_nlink == 1 and not md.st_mode & 0o222
            and md.st_size == 4 * MIB and config.resolve(strict=True) == config,
            "invalid provisioning media")
    endpoint = Endpoint(args, compact(config.read_bytes()))
    work.mkdir(mode=0o700)
    cmd = command(args.case, work, args.ip)
    disk = work / "data.raw"
    if args.case == "prepare":
        template = images / "empty.raw"
        before = probe.fingerprint(template)
        require(template.resolve(strict=True) == template and not template.stat().st_mode & 0o222,
                "invalid data template")
        probe.run("cp", "--reflink=auto", "--sparse=always", "--", template, disk)
        disk.chmod(0o600)
        require(probe.fingerprint(disk)[-1] == before[-1], "changed data template")
    serial = work / "serial.log"
    serial.touch(mode=0o600, exist_ok=False)
    try:
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(SOCKET)
            listener.listen(1)
            listener.settimeout(0.1)
            proc = subprocess.Popen(cmd, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, env={**os.environ, "TMPDIR": str(work)})
            try:
                deadline = time.monotonic() + 240
                while proc.poll() is None and time.monotonic() < deadline:
                    endpoint.service(listener)
                    require(serial.stat().st_size <= 16 * MIB, "unexpected serial size")
                    if verdict(serial.read_text(errors="replace"), args.case, endpoint):
                        break
                else:
                    raise ProbeError("missing metadata boot verdict")
                qmp = work / "qmp.sock"
                if args.case == "prepare":
                    probe.shutdown(qmp, "prepared", attached=True)
                elif args.case == "conflict":
                    probe.shutdown(qmp, OFFLINE, attached=False)
                else:
                    probe.boot.powerdown(qmp)
                require(proc.wait(timeout=60) == 0, "unclean metadata guest shutdown")
                endpoint.service(listener)
                require(verdict(serial.read_text(errors="replace"), args.case, endpoint),
                        "missing final metadata evidence")
                if args.case == "prepare":
                    require(probe.fingerprint(disk)[-1] != before[-1], "missing preparation writes")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
    finally:
        disk.unlink(missing_ok=True)


def main():
    parser = probe.Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("probe",))
    parser.add_argument("--case", choices=tuple(CASES), required=True)
    for name in ("ip", "ttl-header", "token-header"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        exercise(args)
    except ProbeError as exc:
        raise SystemExit(f"Metadata probe failed ({exc})") from None
    except Exception:
        raise SystemExit("Metadata probe failed") from None
    print(f"PASS metadata {args.case} secure_boot=True")


if __name__ == "__main__":
    main()
