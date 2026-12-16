#!/usr/bin/python3 -I
"""Prepare offline distribution material from approved accelerator inputs and a verified root."""
import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from stage import (DRIVER, DRIVER_MOUNTS, DRIVER_NAMES, KERNEL, LIB,
                   driver_file, driver_payloads, require)

# Public release files. Review all three sources again on a driver or toolkit change.
VERSION = "580.178.04"
INSTALLER = "5975a86ee45bffcb626f51ae33d1169b108186a2ea47ad651e72f13fa4b6d6f9"
COMMIT = "c8e699821c23e4335bf23330a54a23d15cfb95e9"
# The toolkit copyright in the binary package omits its linked Go modules.
SUPPLEMENTAL = {
    "toolkit-THIRD_PARTY_NOTICES.md": "87851faa2eda40d1388684382957e3f798208782d222d34f5e0292c397084159",
    "go-LICENSE": "911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad",
    "go-PATENTS": "96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc",
}
OPEN = f"open-gpu-kernel-modules-{VERSION}.tar.gz"
PROBE = f"nvidia-modprobe-{VERSION}.tar.bz2"
SOURCES = {
    OPEN: ("6aef3721780e35ddfe222f11eef854baf5c706544f5d9d14c6dc5a5be73401b9",
           f"open-gpu-kernel-modules-{COMMIT}",
           {"COPYING", "src/common/softfloat/COPYING.txt", "version.mk", "Makefile",
            "kernel-open/Makefile", "src/nvidia/Makefile", "kernel-open/nvidia/nv.c"}),
    PROBE: ("c117765f94d44704a3dd5378a4a304fe548d959ee95840ffeca28b3c793d3136",
            f"nvidia-modprobe-{VERSION}",
            {"COPYING", "version.mk", "Makefile", "nvidia-modprobe.c"}),
}
DEBS = {
    "nvattest": ("2.1.0.1795211591-1",
                 "91d8ecd105e2c29535f20a66404cacc7b7acf0f43c3b1de8b17852f9c2783d7b",
                 {"usr/bin/nvattest": "usr/bin/nvattest"}),
    "libnvat": ("2.1.0.1795211591-1",
                "610b0919e8192fc8e02da56dfa617403a83051807b868d8444f4adfd8a9de409",
                {f"{LIB}/libnvat.so.2.1.0": f"{LIB}/libnvat.so.2"}),
    "nvidia-container-toolkit-base": (
        "1.20.3-1", "b3c4552d19e257c5c99318a89d8b9cc427a89fe2f14a7bc29d8adf529bd1e599",
        {f"usr/bin/{n}": f"usr/bin/{n}" for n in ("nvidia-ctk", "nvidia-cdi-hook")}),
}
MODULES = ("nvidia-uvm.ko", "nvidia.ko")
MAGIC = b"~Module signature appended~" + b"\n"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
MIB = 1 << 20


def sha(data):
    return hashlib.sha256(data).hexdigest()


@contextmanager
def verified(path, expected=None, limit=512 * MIB):
    """Read an immutable, canonical input. Never follow a link from the image."""
    require(path.absolute() == path.resolve(strict=True), "ambiguous component path")
    # Decoder subprocesses inherit the descriptor at its exact byte offset.
    flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY
    with os.fdopen(os.open(path, flags), "rb", buffering=0) as f:
        before = os.fstat(f.fileno())
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit
                and before.st_nlink == 1 and not before.st_mode & 0o6022,
                "invalid component type, mode, links or size")
        if expected is not None:
            require(hashlib.file_digest(f, "sha256").hexdigest() == expected, "source pin mismatch")
            f.seek(0)
        yield f
        for meta in (os.fstat(f.fileno()), path.lstat()):
            require(os.path.samestat(before, meta) and meta.st_ctime_ns == before.st_ctime_ns,
                    "component changed during inspection")


def driver_map():
    require(DRIVER == VERSION and len(DRIVER_MOUNTS) == 8, "unreviewed driver release")
    return {
        "LICENSE": None,
        "nvidia-smi": "usr/bin/nvidia-smi",
        "nvidia-modprobe": "usr/bin/nvidia-modprobe",
        **{name: f"{LIB}/{name}" for name in driver_payloads()},
        **{f"firmware/{name}": f"usr/lib/firmware/nvidia/{VERSION}/{name}"
           for name in ("gsp_ga10x.bin", "gsp_tu10x.bin")},
    }


def aliases(root):
    library = root / LIB
    require(library.absolute() == library.resolve(strict=True), "unexpected library directory")
    for name in DRIVER_NAMES:
        real = driver_file(name)
        link = library / name
        if name != real:
            require(link.is_symlink() and os.readlink(link) == real, "wrong driver alias")


def match(stream, member, path, records, label):
    require(member.isfile() and 0 < member.size <= 128 * MIB, "invalid payload")
    with verified(path) as installed:
        digest = hashlib.file_digest(installed, "sha256").hexdigest()
        require(digest == hashlib.file_digest(stream.extractfile(member), "sha256").hexdigest(),
                "vendor byte mismatch: " + label)
    if records is not None:
        require(label not in records, "duplicate payload")
        records[label] = digest


def compare(file, root, expected, records, modules=None):
    """Select exact relative paths, never extract arbitrary members or follow archive links."""
    pending = expected.copy()
    notice = None
    compared = set()
    with tarfile.open(fileobj=file, mode="r|", bufsize=MIB) as tar:
        for item in tar:
            key = item.name.removeprefix("./")
            if key in expected:
                require(key in pending and item.isfile(), "duplicate or linked component")
                dest = pending.pop(key)
                if dest is None:
                    require(0 < item.size <= MIB and notice is None, "invalid notice")
                    notice = tar.extractfile(item).read()
                else:
                    match(tar, item, root / dest, records, dest)
            elif modules is not None and key.startswith("kernel-open/") and not item.isdir():
                name = key.removeprefix("kernel-open/")
                path = PurePosixPath(name)
                require(not path.is_absolute() and ".." not in path.parts
                        and path.as_posix() == name and name not in compared and item.isfile(),
                        "invalid kernel input")
                # The installer substitutes DKMS placeholders. This image never
                # invokes DKMS. The direct make targets use the remaining files.
                if name != "dkms.conf":
                    match(tar, item, modules / path, None, name)
                    compared.add(name)
    require(not pending and notice, "missing original files or terms")
    if modules is not None:
        require({"nvidia/nv-kernel.o_binary", "Makefile", "nvidia-uvm/uvm.c"} <= compared,
                "missing module inputs")
    return notice


def decode(path, pin, command, root, expected, records, modules=None):
    with verified(path, pin) as f:
        if modules is not None:
            # Raw offset of the zstd payload in the SHA-256 pinned .run file.
            # Never invoke its installer, embedded decoder or maintainer scripts.
            f.seek(160395)
            require(f.read(4) == b"\x28\xb5\x2f\xfd", "unexpected driver wrapper")
            f.seek(160395)
        with subprocess.Popen(command, stdin=f, env=ENV, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as proc:
            try:
                notice = compare(proc.stdout, root, expected, records, modules)
                while proc.stdout.read(MIB):
                    pass
                require(proc.wait(timeout=30) == 0, "package decoding failed")
            finally:
                if proc.poll() is None:
                    proc.kill()
    return notice


def source_members(file, prefix, required):
    files = {}
    seen = set()
    with tarfile.open(fileobj=file, mode="r|*", bufsize=MIB) as tar:
        for item in tar:
            path = PurePosixPath(item.name)
            require(path.parts and path.parts[0] == prefix and ".." not in path.parts
                    and str(path) == item.name and item.name not in seen
                    and (item.isdir() or item.isfile()), "unsafe source entry")
            seen.add(item.name)
            rel = path.relative_to(prefix).as_posix()
            if rel in required:
                require(item.isfile() and 0 < item.size <= MIB, "invalid source member")
                files[rel] = tar.extractfile(item).read()
    require(set(files) == required, "missing source or license")
    return files


def sources(directory, dest):
    for name, pin in SUPPLEMENTAL.items():
        with verified(directory / name, pin, limit=MIB) as f:
            (dest / name).write_bytes(f.read())
    for name, (pin, prefix, required) in SOURCES.items():
        with verified(directory / name, pin, limit=64 * MIB) as f:
            selected = source_members(f, prefix, required)
            require(f"NVIDIA_VERSION = {VERSION}".encode() in selected["version.mk"].splitlines(),
                    "wrong source version")
            (dest / f"{prefix}-COPYING").write_bytes(selected["COPYING"])
            if name == OPEN:
                (dest / "softfloat-COPYING.txt").write_bytes(selected["src/common/softfloat/COPYING.txt"])
            f.seek(0)
            with (dest / name).open("xb") as copy:
                shutil.copyfileobj(f, copy, MIB)
        with verified(dest / name, pin):
            pass


def module_parts(data):
    require(data.endswith(MAGIC) and len(data) > len(MAGIC) + 12, "unsigned module")
    body = data[:-len(MAGIC)]
    length = int.from_bytes(body[-4:], "big")
    require(body[-12:-4] == b"\x00\x00\x02" + bytes(5) and 0 < length < len(body) - 12,
            "invalid kernel signature frame")
    return body[:-12-length], body[-12-length:-12]


def checked(cmd, **kwargs):
    subprocess.run(cmd, check=True, timeout=60, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, env=ENV, **kwargs)


def modules(args, records):
    # Reconstruct the same relative-path/mode/hash commitment as actrium-os inspect.
    before = hashlib.sha256()
    with ExitStack() as stack:
        cert = stack.enter_context(verified(args.cert, args.cert_sha256, MIB))
        require(cert.read().count(b"-----BEGIN CERTIFICATE-----") == 1, "invalid signing anchor")
        cert.seek(0)
        originals = {name: stack.enter_context(verified(args.modules / name, limit=128 * MIB))
                     for name in MODULES}
        for name, original in originals.items():
            pin = hashlib.file_digest(original, "sha256").hexdigest()
            original.seek(0)
            before.update(json.dumps([name, os.fstat(original.fileno()).st_mode, pin],
                                     separators=(",", ":")).encode() + b"\n")
        require(before.hexdigest() == args.modules_sha256, "unapproved module inputs")
        for name, original in originals.items():
            rel = f"usr/lib/modules/{KERNEL}/updates/{name}"
            with verified(args.root / rel, limit=128 * MIB) as module:
                raw = module.read()
            payload, signature = module_parts(raw)
            with os.fdopen(os.memfd_create("stripped"), "w+b") as output:
                target = f"/proc/self/fd/{output.fileno()}"
                checked(["/usr/bin/strip", "--strip-debug", "-o", target,
                         f"/proc/self/fd/{original.fileno()}"],
                        pass_fds=(output.fileno(), original.fileno()))
                output.seek(0)
                require(output.read() == payload, "module does not match approved build")
                output.seek(0)
                # The reviewed public certificate itself is the trust anchor.
                # -nointern excludes every signer supplied by the CMS object.
                checked(["/usr/bin/openssl", "cms", "-verify", "-binary", "-inform", "DER",
                         "-content", target, "-certfile", f"/proc/self/fd/{cert.fileno()}",
                         "-nointern", "-noverify"],
                        input=signature, pass_fds=(output.fileno(), cert.fileno()))
            records[rel] = sha(raw)


def prepare(args, dest):
    aliases(args.root)
    records = {}
    notice = decode(args.installer, INSTALLER, ["/usr/bin/zstd", "-dc"],
                    args.root, driver_map(), records, args.modules)
    (dest / "DRIVER-AGREEMENT.txt").write_bytes(notice)
    for name, (version, pin, mapping) in DEBS.items():
        filename = f"{name}_{version}_amd64.deb"
        expected = {**mapping, f"usr/share/doc/{name}/copyright": None}
        notice = decode(args.debs / filename, pin, ["/usr/bin/dpkg-deb", "--fsys-tarfile", "-"],
                        args.root, expected, records)
        (dest / f"{name}-copyright").write_bytes(notice)
    modules(args, records)
    sources(args.sources, dest)
    require(len(records) == 18, "incomplete inventory")
    for name in ("dev/build-modules.sh", "dev/stage.py", "runtime.toml", "VENDOR-MATERIALS.md"):
        path = HERE.parent / name
        with verified(path) as f:
            target = dest / name
            target.parent.mkdir(exist_ok=True)
            target.write_bytes(f.read())
            target.chmod(0o755 if name.endswith(".sh") else 0o644)
    (dest / "components.json").write_text(json.dumps(
        {"driver": VERSION, "kernel": KERNEL, "module_source": COMMIT,
         "files": records}, indent=2, sort_keys=True) + "\n")
    rows = []
    for file in sorted(dest.rglob("*")):
        if file.is_dir():
            continue
        with verified(file) as src:
            rows.append(hashlib.file_digest(src, "sha256").hexdigest()
                        + "  " + file.relative_to(dest).as_posix())
    (dest / "SHA256SUMS").write_text("\n".join(rows) + "\n")


def export(args, output):
    require(not os.path.lexists(output), "destination already exists")
    require(output.parent.resolve(strict=True) == output.parent.absolute(), "invalid output parent")
    parent = output.parent.stat()
    require(parent.st_uid == os.geteuid() and not parent.st_mode & 0o022,
            "untrusted output parent")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "payload"
        stage.mkdir(mode=0o700)
        prepare(args, stage)
        stage.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("root", "installer", "debs", "sources", "modules", "cert", "output"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--cert-sha256", required=True)
    parser.add_argument("--modules-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    for source in (HERE.parent, args.root, args.modules, args.debs, args.sources):
        require(not args.output.absolute().is_relative_to(source.resolve(strict=True)),
                "output must be outside the inputs")
    export(args, args.output)
    print("Prepared private accelerator material for independent review.")


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        sys.exit(f"Preparation refused: {exc}")
    except (OSError, tarfile.TarError, subprocess.SubprocessError):
        sys.exit("Preparation refused: verification or extraction failed")
