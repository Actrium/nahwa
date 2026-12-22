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
    require(spec["os_version"] == target, "wrong OS tag")
    runtime = spec["runtime_bundle"]["version"]
    versions = []
    for folder in ("bins/actr", "crates/nahwa-provision"):
        versions.append(tomllib.loads((root / folder / "Cargo.toml").read_text())["package"]["version"])
    require(all(value == runtime for value in versions), "tag and component versions differ")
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


def load_release_key():
    """Consume the PKCS#8 PEM body before starting any subprocess."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization as enc
    from cryptography.hazmat.primitives.asymmetric import ed25519

    value = os.environ.pop("OS_RELEASE_KEY_B64", "")
    require(0 < len(value) <= 65536, "missing or oversized OS_RELEASE_KEY_B64")
    body = value.strip().replace("\r", "").replace("\n", "")
    try:
        der = base64.b64decode(body, validate=True)
        key = enc.load_der_private_key(der, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise ReleaseError("OS_RELEASE_KEY_B64 requires the Base64 body of an unencrypted Ed25519 PKCS#8 key") from None
    require(isinstance(key, ed25519.Ed25519PrivateKey), "expected an Ed25519 signing key")
    require(der == key.private_bytes(enc.Encoding.DER, enc.PrivateFormat.PKCS8, enc.NoEncryption()),
            "expected a single canonical PKCS#8 key")
    return key


def prepare_keys(keys, anchors, release):
    """Derive the external Ed25519 verification anchor."""
    from cryptography.hazmat.primitives import serialization as enc

    anchors.mkdir(mode=0o700)
    public = release.public_key().public_bytes(enc.Encoding.PEM, enc.PublicFormat.SubjectPublicKeyInfo)
    (anchors / "release.pub").write_bytes(public)
    # Production enrollment and test credentials are never CI inputs.
    forbidden = [b"/home/runner/", b"/github/workspace/", b"/workspace/source/",
                 b"/run/secrets/", b"/run/credentials/actrium-"]
    pem = release.private_bytes(enc.Encoding.PEM, enc.PrivateFormat.PKCS8, enc.NoEncryption())
    path = keys / "dev.pem"
    path.write_bytes(pem)
    path.chmod(0o600)
    forbidden.extend(line for line in pem.splitlines()[1:-1] if len(line) >= 40)
    (keys / "exclude").write_bytes(b"\n".join(forbidden) + b"\n")


def sign_and_build(work, release, tag):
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
        prepare_keys(keys, anchors, release)
        run = dict(work=work / "build", key=anchors / "release.pub",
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
    create_attestation(work, tag, release)


def asset_set(folder, tag, *, compact=True):
    require(re.fullmatch(VERSION, tag), "invalid release tag")
    image = f"actrium-os-{tag[1:]}-x86_64.qcow2"
    payloads = [image, "verification.tar.gz"]
    if compact:
        payloads += ["attestation.json", "attestation.sig"]
    names = payloads + ["SHA256SUMS"]
    require({p.name for p in folder.iterdir()} == set(names), "unexpected delivery contents")
    for name in names:
        md = (folder / name).lstat()
        limit = 65536 if name == "attestation.json" else 2**31 - 1
        require(stat.S_ISREG(md.st_mode) and md.st_nlink == 1 and 0 < md.st_size <= limit
                and (name != "attestation.sig" or md.st_size == 64),
                "invalid release file")
    hashes = {name: digest(folder / name) for name in names}
    expected = "".join(f"{hashes[n]}  {n}\n" for n in payloads).encode()
    require((folder / "SHA256SUMS").read_bytes() == expected, "invalid export checksums")
    return hashes


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def valid_hash(value, bits):
    return (isinstance(value, str) and re.fullmatch(r"[a-f0-9]{%d}" % (bits // 4), value)
            and value != "0" * (bits // 4))


def authenticate(work, tag, hashes):
    """Recheck the signed metadata against the external anchors at handoff."""
    assets = work / "delivery"
    anchors = work / "inputs/anchors"
    image = f"actrium-os-{tag[1:]}-x86_64.qcow2"
    names = {"boot/BOOTX64.EFI", "boot/cmdline.txt", "boot/initramfs.cpio.gz",
             "boot/os-release", "boot/vmlinuz", "guest.packages", "inputs.json",
             "release.pub", "runtime/manifest.json", "runtime/manifest.sig",
             "runtime/runtime.squashfs", "runtime/runtime.verity", "tools.packages"}
    expected = names | {"release.json", "release.sig", "SHA256SUMS"}
    actual = {}
    with tempfile.TemporaryDirectory(dir=work) as tmp, tarfile.open(assets / "verification.tar.gz", "r:gz") as tar:
        for entry in tar:
            require(entry.name in expected and entry.name not in actual and entry.isfile()
                    and 0 < entry.size <= 256 << 20, "unexpected verification member")
            with tar.extractfile(entry) as f:
                actual[entry.name] = hashlib.file_digest(f, "sha256").hexdigest()
        require(actual.keys() == expected, "incomplete verification package")
        require(actual["release.pub"] == digest(anchors / "release.pub"), "wrong signing anchor")
        for stem in ("release", "runtime/manifest"):
            for ext in (".json", ".sig"):
                member = tar.getmember(stem + ext)
                require(member.size <= 65536, "oversized signed metadata")
                (Path(tmp) / ("doc" + ext)).write_bytes(tar.extractfile(member).read())
            command("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", anchors / "release.pub",
                    "-rawin", "-in", Path(tmp) / "doc.json", "-sigfile", Path(tmp) / "doc.sig")
        release_bytes = tar.extractfile("release.json").read()
        runtime_bytes = tar.extractfile("runtime/manifest.json").read()
        release = json.loads(release_bytes)
        runtime = json.loads(runtime_bytes)
        require(release_bytes == canonical(release) and runtime_bytes == canonical(runtime),
                "noncanonical signed metadata")
        spec = tomllib.loads((OS / "runtime.toml").read_text())
        require(release["format"] == "nahwa.uefi.preview/2"
                and release["private_release"] is False and release["platform"] == "tdx"
                and release["profile"] == "oci_gpu" and release["base"]["architecture"] == "x86-64"
                and runtime["format"] == "nahwa.runtime.preview/1" and runtime["entry"] == "bin/actr"
                and release["os_version"] == tag[1:]
                and release["runtime_version"] == runtime["version"] == spec["runtime_bundle"]["version"]
                and re.fullmatch(VERSION, "v" + runtime["version"])
                and release["qcow2"] == image and release["image"] == image[:-6] + ".raw"
                and release["checksums"] == actual["SHA256SUMS"]
                and release["rootfs"]["hash"] == runtime["rootfs"]
                and release["runtime"] == runtime["verity"]
                and release["admission"] == runtime["admission"] == "none",
                "incorrect signed release or Runtime pairing")
        require(tar.getmember("SHA256SUMS").size <= 8192, "oversized inventory")
        lines = tar.extractfile("SHA256SUMS").read().decode("ascii").splitlines()
        checks = {}
        for line in lines:
            pin, name = line.split("  ", 1)
            require(re.fullmatch("[a-f0-9]{64}", pin) and name not in checks, "invalid signed inventory")
            checks[name] = pin
        require(checks.keys() == names | {image} and checks[image] == hashes[image]
                and release["qcow2_sha256"] == hashes[image] and valid_hash(release["gpt_sha256"], 256)
                and all(actual[name] == checks[name] for name in names), "signed contents do not match")
        input_bytes = tar.extractfile("inputs.json").read()
        try:
            inputs = json.loads(input_bytes)
            input_is_canonical = input_bytes == canonical(inputs)
        except (ValueError, UnicodeDecodeError):
            raise ReleaseError("invalid signed input inventory") from None
        require(isinstance(inputs, dict) and isinstance(inputs.get("os"), dict) and input_is_canonical,
                "invalid signed input inventory")
        trust_field = "provision_trust_sha256"
        trust_path = "etc/actrium/provision-trust.json"
        release_has_trust = trust_field in release
        require(release_has_trust == (trust_path in inputs["os"]), "incomplete provision trust commitment")
        if release_has_trust:
            trust = release[trust_field]
            require(valid_hash(trust, 256) and inputs["os"][trust_path] == trust,
                    "invalid provision trust commitment")
        for field, name in (("uki_sha256", "boot/BOOTX64.EFI"),
                            ("cmdline_sha256", "boot/cmdline.txt"),
                            ("initrd_sha256", "boot/initramfs.cpio.gz"),
                            ("linux_sha256", "boot/vmlinuz")):
            require(release["boot_reference"][field] == checks[name], "boot payload mismatch")
        boot = {field: release["boot_reference"][field] for field in (
            "pe_sha384", "kernel_pe_sha384", "load_options_sha384", "initrd_sha384")}
        require(all(valid_hash(v, 384) for v in boot.values()), "invalid boot measurements")
        data = {
            "format": "nahwa.os-attestation/1", "os_version": tag[1:],
            "architecture": "x86-64", "platform": "tdx", "profile": "oci_gpu",
            "admission": "none", "os_release_sha256": actual["release.json"],
            "image_sha256": checks[image], "rootfs_verity_sha256": runtime["rootfs"],
            "runtime_version": runtime["version"],
            "runtime_manifest_sha256": actual["runtime/manifest.json"],
            "runtime_binary_sha256": runtime["sha256"],
            "runtime_squashfs_sha256": checks["runtime/runtime.squashfs"],
            "runtime_verity_tree_sha256": checks["runtime/runtime.verity"],
            "runtime_verity_sha256": runtime["verity"]["hash"],
            "boot_reference": boot,
        }
        fresh_profile_path = "etc/actrium/fresh-asp-profile.json"
        has_fresh_profile = fresh_profile_path in inputs["os"]
        if has_fresh_profile:
            require(release_has_trust and valid_hash(inputs["os"][fresh_profile_path], 256),
                    "invalid fresh ASP profile commitment")
        if "debug_enabled" in release:
            require(release["debug_enabled"] is has_fresh_profile,
                    "unexpected signed release mode")
            data["debug_enabled"] = release["debug_enabled"]
        if release_has_trust:
            data[trust_field] = trust
        require(all(valid_hash(data[n], 256) for n in (
            "os_release_sha256", "image_sha256", "rootfs_verity_sha256", "runtime_manifest_sha256",
            "runtime_binary_sha256", "runtime_squashfs_sha256", "runtime_verity_tree_sha256",
            "runtime_verity_sha256")), "invalid signed digest")
        return data


def create_attestation(work, tag, key):
    """Sign only the allowlisted facts from the authenticated, fully qualified export."""
    folder = work / "delivery"
    hashes = asset_set(folder, tag, compact=False)
    body = canonical(authenticate(work, tag, hashes))
    require(len(body) <= 65536, "oversized attestation")
    with (folder / "attestation.json").open("xb") as stream:
        stream.write(body)
    with (folder / "attestation.sig").open("xb") as stream:
        stream.write(key.sign(body))
    names = [f"actrium-os-{tag[1:]}-x86_64.qcow2", "verification.tar.gz",
             "attestation.json", "attestation.sig"]
    sums = "".join(f"{digest(folder / name)}  {name}\n" for name in names)
    (folder / "SHA256SUMS").write_text(sums, encoding="ascii")
    hashes = asset_set(folder, tag)
    verify_attestation(work, tag, hashes)


def verify_attestation(work, tag, hashes):
    folder = work / "delivery"
    require((folder / "attestation.json").read_bytes() == canonical(authenticate(work, tag, hashes)),
            "attestation differs from authenticated release")
    command("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", work / "inputs/anchors/release.pub",
            "-rawin", "-in", folder / "attestation.json", "-sigfile", folder / "attestation.sig")


def readback_attestation(tag, hashes):
    with tempfile.TemporaryDirectory(prefix="os-release-readback-") as tmp:
        gh("download", tag, "--pattern", "attestation.json", "--pattern", "attestation.sig", "--dir", tmp)
        files = Path(tmp)
        require({p.name for p in files.iterdir()} == {"attestation.json", "attestation.sig"},
                "unexpected readback contents")
        for name in ("attestation.json", "attestation.sig"):
            path = files / name
            md = path.lstat()
            require(stat.S_ISREG(md.st_mode) and md.st_nlink == 1
                    and md.st_size <= 65536 and digest(path) == hashes[name],
                    "attestation readback mismatch")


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
    verify_attestation(work, tag, hashes)
    notes = (f"Actrium OS {tag[1:]} for x86-64 UEFI systems. Built from {sha}.\n\n"
             "This unenrolled image has no SSH access. The UKI is unsigned. Native CVM qualification remains open.\n\n"
             "Download the QCOW2 disk, verification.tar.gz and the attestation files. Check them with "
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
    readback_attestation(tag, hashes)
    tag_unchanged(tag, sha)
    gh("edit", tag, "--draft=false", "--verify-tag")
    result = view()
    require(not result["isDraft"] and not outstanding(dict(result, isDraft=True), hashes, tag, notes),
            "release publication incomplete")
    print(f"https://github.com/{REPO}/releases/tag/{tag}")


def main():
    os.umask(0o077)
    action = sys.argv[1]
    if action == "qualify":
        release = load_release_key()
    tag, sha = check()
    if action in ("qualify", "publish"):
        work = Path(os.environ["OS_WORK"]).resolve(strict=True)
    if action == "qualify":
        sign_and_build(work, release, tag)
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
