#!/usr/bin/env python3
"""Tag-driven Actrium OS release on a disposable GitHub-hosted Linux runner."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib

REPO = "Actrium/nahwa"
OS = Path("images/actrium-os")
NUMBER = r"(?:0|[1-9][0-9]*)"
VERSION = rf"v{NUMBER}\.{NUMBER}\.{NUMBER}(?:-(?:alpha|rc)\.[1-9][0-9]*)?"
SOURCE = ("actr", "actr-agent", "actr-launcher", "actr-oci-supervisor",
          "jit-guard", "nahwa-provision", "nahwa-collector", "syd-oci", "libseccomp.so.2")


class ReleaseError(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise ReleaseError(reason)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def command(*args, **kwargs):
    return subprocess.run(args, check=True, stderr=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, **kwargs).stdout


def version(tag, root=Path(".")):
    require(re.fullmatch(VERSION, tag), "invalid tag")
    target = tag[1:]
    spec = tomllib.loads((root / OS / "runtime.toml").read_text())
    versions = [spec["os_version"], spec["runtime_bundle"]["version"]]
    for folder in ("bins/actr", "crates/nahwa-provision"):
        versions.append(tomllib.loads((root / folder / "Cargo.toml").read_text())["package"]["version"])
    require(all(value == target for value in versions), "tag and component versions differ")
    return target


def check():
    tag = os.environ["GITHUB_REF_NAME"]
    version(tag)
    require(os.environ["GITHUB_REPOSITORY"] == REPO
            and os.environ["GITHUB_REF"] == "refs/tags/" + tag, "unexpected target")
    sha = command("git", "rev-parse", "HEAD").decode().strip()
    require(sha == os.environ["GITHUB_SHA"]
            and sha == command("git", "rev-parse", f"refs/tags/{tag}^{{commit}}").decode().strip(),
            "tag does not select the checked-out commit")
    command("git", "merge-base", "--is-ancestor", sha, "refs/remotes/origin/main")
    command("git", "diff", "--exit-code", "HEAD", "--")
    return tag, sha


def secret(name):
    data = base64.b64decode(os.environ.pop(name), validate=True)
    require(data.strip() and len(data) <= 65536, "missing or oversized signing input")
    return data


def prepare_keys(keys, anchors):
    """Derive stable, public trust anchors from dedicated signing keys."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as enc
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
    from datetime import datetime, timezone

    anchors.mkdir(mode=0o700)
    release = enc.load_pem_private_key(secret("RELEASE_KEY"), password=None)
    uki = enc.load_pem_private_key(secret("UKI_KEY"), password=None)
    require(isinstance(release, ed25519.Ed25519PrivateKey)
            and isinstance(uki, rsa.RSAPrivateKey) and uki.key_size >= 2048, "wrong signing key type")
    public = release.public_key().public_bytes(enc.Encoding.PEM, enc.PublicFormat.SubjectPublicKeyInfo)
    (anchors / "release.pub").write_bytes(public)
    # Stable certificate parameters keep the firmware trust anchor unchanged
    # between releases using the same key. A key rotation changes the serial.
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Actrium OS Secure Boot")])
    der = uki.public_key().public_bytes(enc.Encoding.DER, enc.PublicFormat.SubjectPublicKeyInfo)
    serial = int.from_bytes(hashlib.sha256(der).digest()[:19], "big")
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .public_key(uki.public_key()).serial_number(serial)
                   .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
                   .not_valid_after(datetime(2046, 1, 1, tzinfo=timezone.utc))
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
                   .sign(uki, hashes.SHA256()).public_bytes(enc.Encoding.PEM))
    (anchors / "uki.crt").write_bytes(certificate)
    (keys / "uki.crt").write_bytes(certificate)
    # Production enrollment and test credentials are never CI inputs.
    forbidden = [b"/home/runner/", b"/github/workspace/", b"/workspace/source/",
                 b"/run/secrets/", b"/run/credentials/actrium-"]
    for key, file in ((release, "dev.pem"), (uki, "uki.key")):
        pem = key.private_bytes(enc.Encoding.PEM, enc.PrivateFormat.PKCS8, enc.NoEncryption())
        path = keys / file
        path.write_bytes(pem)
        path.chmod(0o600)
        forbidden.extend(line for line in pem.splitlines()[1:-1] if len(line) >= 40)
    (keys / "exclude").write_bytes(b"\n".join(forbidden) + b"\n")


def sign_and_build(work):
    data = work / "inputs"
    components = work / "components"
    require({p.name for p in components.iterdir()} == set(SOURCE), "unexpected build output")
    sysusers = data / "sdk/crates/asp-agent/deploy/systemd/asp.sysusers"
    require(sysusers.resolve(strict=True) == sysusers and sysusers.is_file(), "invalid SDK input")
    pins = {}
    for name in SOURCE:
        exe = components / name
        require(stat.S_ISREG(exe.lstat().st_mode) and exe.stat().st_size > 0,
                "missing compiled component")
        pins[name] = digest(exe)
    for name in ("nvat", "cdi"):
        shutil.copytree(data / name, components / name, symlinks=True)
    manifest = work / "pins.json"
    manifest.write_text(json.dumps(pins, sort_keys=True))
    with tempfile.TemporaryDirectory(dir="/dev/shm", prefix="os-keys-") as tmp:
        keys = Path(tmp)
        anchors = data / "anchors"
        prepare_keys(keys, anchors)
        run = dict(work=work / "build", key=anchors / "release.pub", cert=anchors / "uki.crt",
                   qemu_tools=data / "emulator", qemu_user="nobody", exclude_markers=keys / "exclude")
        build = dict(seed=data / "seed", tools=components, modules=data / "modules",
                     actrium=data / "sdk", driver_root=data / "driver", pins=manifest,
                     mkosi=data / "mkosi/bin/mkosi", keys=keys, output=work / "delivery", jobs=3)
        if (data / "metadata.toml").is_file():
            build["metadata_profile"] = data / "metadata.toml"
        config = work / "build.toml"
        config.write_text("".join(
            f"[{group}]\n" + "".join(f"{k}={json.dumps(v, default=str)}\n" for k, v in obj.items())
            for group, obj in (("run", run), ("build", build))))
        # The root-owned tools namespace also needs the repart definitions.
        # Use the same reviewed sources outside the runner's private home.
        cli = work / "assembler/actrium-os"
        shutil.copytree(OS, cli.parent)
        with config.open("ab") as stream:
            stream.write(command("sudo", cli, "inspect", "--config", config))
        # build performs the signed disk readback and the complete QEMU suite
        # before the independent compact export. Do not publish partial trees.
        with (work / "qualification.log").open("xb") as log:
            # Bubblewrap runs as root without DAC override. Keep keys private
            # and give the signing UID ownership for the duration of the build.
            owner = f"{os.getuid()}:{os.getgid()}"
            try:
                command("sudo", "chown", "-R", "0:0", keys)
                subprocess.run(["sudo", cli, "build", "--config", config], check=True,
                               stdout=log, stderr=subprocess.STDOUT)
            finally:
                command("sudo", "chown", "-R", owner, keys)
    command("sudo", "chown", "-R", f"{os.getuid()}:{os.getgid()}", work / "delivery")


def asset_set(folder, tag):
    require(re.fullmatch(VERSION, tag), "invalid release tag")
    image = f"actrium-os-{tag[1:]}-x86_64.qcow2"
    names = [image, "verification.tar.gz", "SHA256SUMS"]
    require({p.name for p in folder.iterdir()} == set(names), "unexpected delivery contents")
    for name in names:
        md = (folder / name).lstat()
        require(stat.S_ISREG(md.st_mode) and md.st_nlink == 1 and 0 < md.st_size < 2**31,
                "invalid release file")
    hashes = {name: digest(folder / name) for name in names}
    expected = "".join(f"{hashes[n]}  {n}\n" for n in names[:2]).encode()
    require((folder / names[2]).read_bytes() == expected, "invalid export checksums")
    return hashes


def authenticate(work, tag, hashes):
    """Recheck the signed metadata against the external anchors at handoff."""
    assets = work / "delivery"
    anchors = work / "inputs/anchors"
    image = f"actrium-os-{tag[1:]}-x86_64.qcow2"
    names = {"boot/BOOTX64.EFI", "boot/cmdline.txt", "boot/initramfs.cpio.gz",
             "boot/os-release", "boot/vmlinuz", "guest.packages", "inputs.json",
             "release.pub", "runtime/manifest.json", "runtime/manifest.sig",
             "runtime/runtime.squashfs", "runtime/runtime.verity", "tools.packages", "uki.crt"}
    expected = names | {"release.json", "release.sig", "SHA256SUMS"}
    actual = {}
    with tempfile.TemporaryDirectory(dir=work) as tmp, tarfile.open(assets / "verification.tar.gz", "r:gz") as tar:
        for entry in tar:
            require(entry.name in expected and entry.name not in actual and entry.isfile()
                    and 0 < entry.size <= 256 << 20, "unexpected verification member")
            with tar.extractfile(entry) as f:
                actual[entry.name] = hashlib.file_digest(f, "sha256").hexdigest()
        require(actual.keys() == expected, "incomplete verification package")
        for name in ("release.pub", "uki.crt"):
            require(actual[name] == digest(anchors / name), "wrong signing anchor")
        for stem in ("release", "runtime/manifest"):
            for ext in (".json", ".sig"):
                member = tar.getmember(stem + ext)
                require(member.size <= 65536, "oversized signed metadata")
                (Path(tmp) / ("doc" + ext)).write_bytes(tar.extractfile(member).read())
            command("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", anchors / "release.pub",
                    "-rawin", "-in", Path(tmp) / "doc.json", "-sigfile", Path(tmp) / "doc.sig")
        release = json.load(tar.extractfile("release.json"))
        runtime = json.load(tar.extractfile("runtime/manifest.json"))
        require(release["os_version"] == release["runtime_version"] == runtime["version"] == tag[1:]
                and release["qcow2"] == image and release["image"] == image[:-6] + ".raw"
                and release["checksums"] == actual["SHA256SUMS"]
                and release["rootfs"]["hash"] == runtime["rootfs"]
                and release["admission"] == runtime["admission"] == "none",
                "incorrect signed release or Runtime pairing")
        require(tar.getmember("SHA256SUMS").size <= 8192, "oversized inventory")
        lines = tar.extractfile("SHA256SUMS").read().decode("ascii").splitlines()
        checks = {}
        for line in lines:
            pin, name = line.split("  ", 1)
            require(re.fullmatch("[a-f0-9]{64}", pin) and name not in checks, "invalid signed inventory")
            checks[name] = pin
        require(checks.keys() == names | {image, release["image"]} and checks[image] == hashes[image]
                and all(actual[name] == checks[name] for name in names), "signed contents do not match")


def tag_unchanged(tag, sha):
    lines = command("git", "ls-remote", "origin", f"refs/tags/{tag}",
                    f"refs/tags/{tag}^{{}}").decode().splitlines()
    refs = {k: v for v, k in (line.split() for line in lines)}
    ref = "refs/tags/" + tag
    require(ref in refs and refs.get(ref + "^{}", refs[ref]) == sha, "tag changed during build")


def gh(*args):
    return command("gh", "release", *args, "--repo", REPO)


def outstanding(release, hashes, tag, notes):
    require(release["tagName"] == tag and release["isDraft"] and release["isPrerelease"] == ("-" in tag)
            and release["body"].strip() == notes.strip(), "refusing to change an unrelated or published release")
    missing = hashes.copy()
    for asset in release["assets"]:
        name = asset["name"]
        require(name in missing and asset["state"] == "uploaded"
                and asset["digest"] == "sha256:" + missing.pop(name),
                "unexpected or mismatched draft asset")
    return list(missing)


def publish(work, tag, sha):
    folder = work / "delivery"
    hashes = asset_set(folder, tag)
    authenticate(work, tag, hashes)
    notes = (f"Actrium OS {tag[1:]} for x86-64 UEFI systems. Built from {sha}.\n\n"
             "Download the QCOW2 disk and verification.tar.gz. Check both with "
             "`sha256sum -c SHA256SUMS` and verify the signatures with independent trust anchors.\n\n"
             f"[Provisioning](https://github.com/{REPO}/blob/{tag}/images/actrium-os/PROVISIONING.md) · "
             f"[Third-party notices](https://github.com/{REPO}/blob/{tag}/THIRD_PARTY.md)\n")
    title = "Actrium OS " + tag[1:]
    tag_unchanged(tag, sha)
    def view():
        return json.loads(gh("view", tag, "--json", "tagName,isDraft,isPrerelease,body,assets"))
    try:
        draft = view()
    except subprocess.CalledProcessError:
        gh("create", tag, "--verify-tag", "--target", sha, "--draft", "--title", title,
           "--notes", notes, *(["--prerelease"] if "-" in tag else []))
        draft = view()
    for name in outstanding(draft, hashes, tag, notes):
        gh("upload", tag, folder / name)
    require(not outstanding(view(), hashes, tag, notes), "missing uploaded assets")
    tag_unchanged(tag, sha)
    gh("edit", tag, "--draft=false", "--verify-tag")
    result = view()
    require(not result["isDraft"] and not outstanding(dict(result, isDraft=True), hashes, tag, notes),
            "release publication incomplete")
    print(f"https://github.com/{REPO}/releases/tag/{tag}")


def main():
    os.umask(0o077)
    tag, sha = check()
    action = sys.argv[1]
    if action in ("qualify", "publish"):
        work = Path(os.environ["OS_WORK"]).resolve(strict=True)
    if action == "qualify":
        sign_and_build(work)
    elif action == "publish":
        publish(work, tag, sha)
    else:
        require(action == "check", "unknown step")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Never print an exception carrying private URLs, credentials or logs.
        reason = str(error) if isinstance(error, ReleaseError) else type(error).__name__
        sys.exit(f"Release step failed ({reason}). Check the tag, protected inputs and build prerequisites.")
