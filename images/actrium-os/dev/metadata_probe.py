#!/usr/bin/env python3
"""Exercise first-boot metadata over an isolated QEMU user-mode network."""

import argparse
import ipaddress
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

SOCKET = "/state/metadata.sock"
SCRIPT = "/sdk/dev/metadata_probe.py"
REQUEST_LIMIT = 8192
DATA_LIMIT = 32768
MIB = 1 << 20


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


import boot


class ProbeError(ValueError):
    """Fixed classifications only. Guest output and key paths are never diagnostics."""


def require(ok, reason):
    if not ok:
        raise ProbeError(reason)


def check(serial, expected):
    require(expected in {"unenrolled", "denied"}, "unknown provisioning state")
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


# Never contact a real ASP or inject a usable invitation into a QA guest.
CASES = {
    "missing": (b"", "unenrolled", None),
    "empty": (b"", "unenrolled", None),
    "legacy": (b'{"format":"actrium.bootstrap/1","payload":"AA=="}',
               "denied", "fresh-registration"),
    "invalid-fresh": (b'{"format":"actrium.fresh-asp-bootstrap/3","invitation":"invalid",'
                      b'"asp_url":"https://asp.example","ca_pem":"invalid"}',
                      "denied", "fresh-registration"),
    "no-token": (b"", "denied", "metadata"),
}


# Independent expectations for the measured guest. No endpoint, header
# name or SMBIOS string comes from a release or a caller-provided profile.
PROVIDERS = {
    "alibaba": ("Alibaba Cloud", "Alibaba Cloud ECS", "100.100.100.200", "X-aliyun-ecs-metadata-token"),
    "aws": ("Amazon EC2", "c7i.large", "169.254.169.254", "X-aws-ec2-metadata-token"),
}
OFFLINE = {
    "unknown": ("QEMU", "KVM", "unenrolled", None),
    "conflict": ("Amazon EC2", "Alibaba Cloud ECS", "denied", "metadata"),
}
MATRIX = [(provider, case) for provider in PROVIDERS for case in CASES]
MATRIX += [(provider, "offline") for provider in OFFLINE]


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
        require((args.provider, args.case) in MATRIX, "invalid metadata case")
        self.provider = args.provider
        self.case = args.case
        # A trap on an isolated NIC detects any unexpected traffic.
        _, _, ip, header = PROVIDERS.get(args.provider, PROVIDERS["alibaba"])
        self.token = secrets.token_hex(24).encode()
        self.body = body
        self.put = (f"PUT /latest/api/token HTTP/1.1\r\nHost: {ip}\r\n"
                    f"{header}-ttl-seconds: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").encode()
        self.get = (f"GET /latest/user-data HTTP/1.1\r\nHost: {ip}\r\n"
                    f"{header}: ").encode() + self.token + b"\r\nConnection: close\r\n\r\n"
        self.count = 0

    def reply(self, request):
        require(self.provider in PROVIDERS, "unexpected metadata traffic")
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
            if self.case == "missing":
                code, data = b"404 Not Found", b""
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
        expected = 0 if self.provider in OFFLINE else 1 if self.case == "no-token" else 2
        require(self.count == expected, "incomplete metadata exchange")


def command(case, work, provider):
    require((provider, case) in MATRIX, "unknown cloud probe")
    if provider in PROVIDERS:
        vendor, product, ip, _ = PROVIDERS[provider]
    else:
        vendor, product, _, _ = OFFLINE[provider]
        ip = PROVIDERS["alibaba"][2]
    args = SimpleNamespace(
        release=Path("/inputs"), ovmf=Path("/tools/usr/share/OVMF"),
        secure_vars=None, data_dir=Path("/tools/usr/share/qemu"),
        case="nvme", prerelease=True, qcow2=True, cpus=2,
    )
    base = boot.prepare(args, work)
    require(base[-2:] == ["-nic", "none"]
            and not set(base[:-2]).intersection({"-nic", "-netdev", "-net", "-smbios"}),
            "unexpected QEMU network")
    devices = ["-smbios", f"type=1,manufacturer={vendor},product={product}", "-netdev", network(ip), "-device", "virtio-net-pci,netdev=metadata,romfile="]
    return base[:-2] + devices


def verdict(serial, case, endpoint):
    if endpoint.provider in OFFLINE:
        _, _, state, phase = OFFLINE[endpoint.provider]
    else:
        _, state, phase = CASES[case]
    if not check(serial, state):
        return False
    if endpoint.provider in OFFLINE:
        require(f"ACTRIUM_USER_DATA stage=dmi result={endpoint.provider}" in serial
                and not re.search(r"ACTRIUM_USER_DATA stage=(interface|token|fetch)", serial),
                "unknown or conflicting DMI must stay offline")
    rejected = re.findall(r"ACTRIUM_PROVISION_REJECTED step=([^\r\n ]+)", serial)
    require(rejected == ([phase] if phase else []), "unexpected rejection phase")
    endpoint.complete()
    return True


def exercise(args):
    require(Path.cwd() == Path("/state") and isolated(), "expected unprivileged QA sandbox")
    work = Path("/state/run")
    endpoint = Endpoint(args, CASES[args.case][0] if args.case in CASES else b"")
    work.mkdir(mode=0o700)
    cmd = command(args.case, work, args.provider)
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
                boot.powerdown(qmp)
                require(proc.wait(timeout=60) == 0, "unclean metadata guest shutdown")
                endpoint.service(listener)
                require(verdict(serial.read_text(errors="replace"), args.case, endpoint),
                        "missing final metadata evidence")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
    finally:
        Path(SOCKET).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("probe",))
    parser.add_argument("--provider", choices=(*PROVIDERS, *OFFLINE), required=True)
    parser.add_argument("--case", choices=(*CASES, "offline"), required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        exercise(args)
    except ProbeError as exc:
        raise SystemExit(f"Metadata probe failed ({exc})") from None
    except Exception:
        raise SystemExit("Metadata probe failed") from None
    print(f"PASS metadata {args.provider} {args.case} secure_boot=False")


if __name__ == "__main__":
    main()
