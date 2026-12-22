"""Stage the trusted, public-only development inputs in a fresh Ubuntu 24.04 tree."""

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tomllib
from pathlib import Path

import prerelease as preview

HERE = Path(__file__).resolve().parent
SPEC = tomllib.loads((HERE.parent / "runtime.toml").read_text())
RUNTIME_ABI = {
    "hyper_version": SPEC["runtime_bundle"]["hyper_version"],
    "actrium_revision": SPEC["actrium_revision"],
}
BUILD = SPEC["build"]
KERNEL = BUILD["kernel"]
DRIVER = SPEC["nvidia"]["driver"]
EPOCH = BUILD["source_date_epoch"]
BASE = {
    key: BUILD[key]
    for key in ("distribution", "release", "version", "architecture", "kernel")
}
OS_RELEASE = (
    'NAME="Actrium OS"\nPRETTY_NAME="Actrium OS (Ubuntu 24.04 LTS, H20 development)"\n'
    "ID=actrium-os\nID_LIKE=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n"
    "UBUNTU_CODENAME=noble\nIMAGE_ID=actrium-os\nVARIANT_ID=oci_h20_dev\n"
)
SYD_SECCOMP = SPEC["sandbox"]["syd_libseccomp"]
LIB = "usr/lib/x86_64-linux-gnu"
LOADER = SPEC["base"]["elf_interpreter"]
MOUNTS = SPEC["base"]["mounts"]
MODULES = f"usr/lib/modules/{KERNEL}"
MOUNT_INPUTS = (f"{MODULES}/config", f"{MODULES}/{MOUNTS['module']}")
COMMANDS = tuple(path.removeprefix("/") for path in MOUNTS["commands"])
NVAT = f"{LIB}/libnvat.so.2"
DRIVER_NAMES = tuple(SPEC["nvidia"]["driver_sonames"])
DRIVER_MOUNTS = ("usr/bin/nvidia-smi", *(f"{LIB}/{name}" for name in DRIVER_NAMES))
EARLY = "virtio_pci virtio_blk virtio_scsi sd_mod nvme dm_verity squashfs virtio_rng"
LATE = (
    "evdev autofs4 binfmt_misc virtio_net virtio_balloon button efivarfs configfs tdx_guest tsm "
    "vmw_vsock_virtio_transport drm ecdh_generic ecdsa_generic sha384 sha512_generic "
    "aesni_intel gcm cmac ext4 vfat nls_cp437 nls_iso8859_1 nls_utf8 loop overlay"
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def output(*args):
    return run(*args, stdout=subprocess.PIPE, text=True).stdout.strip()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def save(path, text, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    require(not path.is_symlink(), f"unexpected link at {path}")
    path.write_text(text)
    path.chmod(mode)


def document(path, obj):
    save(path, json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n")


def install(src, dst, mode=0o644):
    require(src.is_file() and src.stat().st_size, f"missing input {src}")
    require(not os.path.lexists(dst), f"component collision at {dst}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    dst.chmod(mode)


def loader_files(root, binary):
    """Ask the target loader, in its own root. Never use the builder's ldd."""
    result = output("chroot", root, LOADER, "--list", binary)
    require("not found" not in result, f"missing ELF dependency of {binary}")
    return set(re.findall(r"(?:=> |^\s*)(/[^ ]+) \(", result, flags=re.MULTILINE))


def module_paths(tools, names):
    seen = set()
    for name in names.split():
        result = output(
            "modprobe",
            "-C",
            "/dev/null",
            "-d",
            tools,
            "-S",
            KERNEL,
            "--show-depends",
            name,
        )
        for line in result.splitlines():
            if line.startswith("builtin "):
                continue
            op, raw, *_ = line.split()
            path = Path(raw)
            require(
                op == "insmod" and path.is_relative_to(tools / "lib/modules" / KERNEL),
                f"unexpected dependency {line}",
            )
            if path not in seen:
                seen.add(path)
                yield path


def check_mount_config(config):
    for flag in MOUNTS["kernel_config"]:
        require(flag in config, f"unexpected mount configuration, expected {flag}")


def kernel(tree, tools, drivers, keys):
    config = (tools / f"boot/config-{KERNEL}").read_text().splitlines()
    check_mount_config(config)
    for key in (
        "INTEL_TDX_GUEST",
        "TDX_GUEST_DRIVER",
        "TSM_REPORTS",
        "EFI_STUB",
        "SECURITY_LANDLOCK",
        "SECCOMP_FILTER",
        "USER_NS",
        "CGROUPS",
        "CGROUP_PIDS",
        "MEMCG",
        "DM_VERITY",
        "SQUASHFS",
        "SQUASHFS_ZSTD",
        "BLK_DEV_NVME",
    ):
        require(
            any(f"CONFIG_{key}={v}" in config for v in "ym"), f"missing CONFIG_{key}"
        )
    dest = tree / "usr/lib/modules" / KERNEL
    for name in ("modules.order", "modules.builtin", "modules.builtin.modinfo"):
        install(tools / "lib/modules" / KERNEL / name, dest / name)
    modules = EARLY + " " + LATE
    if any((tools / f"lib/modules/{KERNEL}/kernel/drivers/net").glob("ethernet/*/ena/ena.ko.zst")):
        modules += " ena"
    for file in module_paths(tools, modules):
        install(file, dest / file.relative_to(tools / "lib/modules" / KERNEL))
    for name in ("nvidia", "nvidia-uvm"):
        src = drivers / f"{name}.ko"
        require(
            output("modinfo", "-F", "version", src) == DRIVER
            and output("modinfo", "-F", "license", src) == "Dual MIT/GPL"
            and output("modinfo", "-F", "vermagic", src).split()[0] == KERNEL,
            f"unmatched {name} module",
        )
        mod = dest / "updates" / src.name
        install(src, mod)
        run("strip", "--strip-debug", mod)
        require(output("modinfo", "-F", "vermagic", mod).split()[0] == KERNEL,
                "wrong staged module ABI")
    install(tools / f"boot/config-{KERNEL}", dest / "config")


def driver_file(name):
    stem, suffix = name.split(".so.")
    require(
        re.fullmatch(r"lib[a-z0-9-]+", stem) and suffix in {"1", "4", DRIVER},
        "invalid driver library",
    )
    return f"{stem}.so.{DRIVER}"


def driver_payloads():
    # The management tools additionally require the configuration library.
    payloads = [driver_file(name) for name in DRIVER_NAMES]
    require(len(set(payloads)) == len(payloads) == 7, "expected seven driver libraries")
    return [*payloads, f"libnvidia-cfg.so.{DRIVER}"]


def nvidia(tree, system, tools):
    for name in ("gsp_ga10x.bin", "gsp_tu10x.bin"):
        rel = Path("usr/lib/firmware/nvidia") / DRIVER / name
        install(system / rel, tree / rel)
    for name in ("nvidia-smi", "nvidia-modprobe", "nvidia-persistenced"):
        install(system / "usr/bin" / name, tree / "usr/bin" / name, 0o755)
    for file in driver_payloads():
        install(system / LIB / file, tree / LIB / file)
    # ldconfig creates the runtime SONAME links.
    install(tools / "nvat" / LIB / "libnvat.so.2", tree / LIB / "libnvat.so.2")
    install(tools / "nvat/usr/bin/nvattest", tree / "usr/bin/nvattest", 0o755)
    for name in ("nvidia-ctk", "nvidia-cdi-hook"):
        install(tools / "cdi/usr/bin" / name, tree / "usr/bin" / name, 0o755)
    save(
        tree / "etc/modprobe.d/actrium-h20.conf",
        "softdep nvidia pre: ecdsa_generic ecdh_generic\n"
        'options nvidia NVreg_RegistryDwords="RmEnableProtectedPcie=0x1" NVreg_DeviceFileMode=0600\n',
    )


def normalize_account_dates(tree):
    preview.normalize_accounts(tree, EPOCH)


OS_COMPONENTS = {
    **preview.HOST_ROLES,
    "nahwa-provision": preview.PROVISION,
    "actr-oci-supervisor": "opt/actr/bin/actr-oci-supervisor",
    "nahwa-collector": "usr/local/libexec/nahwa-collector",
    "jit-guard": "usr/local/libexec/jit-guard",
    "libseccomp.so.2": SYD_SECCOMP[1:],
}
OS_PROGRAMS = {**OS_COMPONENTS, "syd-oci": "opt/actr/bin/syd-oci"}
COMPONENTS = set(OS_PROGRAMS) | {"actr"}
ELF_INPUTS = (
    *OS_PROGRAMS.values(),
    *COMMANDS,
    *DRIVER_MOUNTS,
    "usr/bin/nvidia-modprobe",
    "usr/bin/nvidia-persistenced",
    "usr/lib/actrium/cc-check",
    "usr/bin/nvattest",
    "usr/bin/nvidia-ctk",
    "usr/bin/nvidia-cdi-hook",
    NVAT,
)
PROBE = "usr/local/libexec/actrium-profiles"

PROVISION_TRUST = "etc/actrium/provision-trust.json"
FRESH_ASP_PROFILE = "etc/actrium/fresh-asp-profile.json"
FRESH_ASP_PROFILE_INPUT = "fresh-asp-profile.json"
FRESH_ASP_PROFILE_FORMAT = "actrium.fresh-asp-profile/1"
PROVISION_TOOLS = {
    "actr": ("runtime", "bin/actr"),
    "agent/actr": ("root", "opt/actr/agent/actr"),
    "launcher/actr": ("root", "opt/actr/launcher/actr"),
    "actr-oci-supervisor": ("root", "opt/actr/bin/actr-oci-supervisor"),
    "bwrap": ("root", "usr/bin/bwrap"),
    "syd-oci": ("root", "opt/actr/bin/syd-oci"),
    "jit-guard": ("root", "usr/local/libexec/jit-guard"),
    "nahwa-collector": ("root", "usr/local/libexec/nahwa-collector"),
    "seccomp/lib/libseccomp.so.2": ("root", "opt/actr/lib/libseccomp.so.2"),
    "nvat/usr/bin/nvattest": ("root", "usr/bin/nvattest"),
    "nvat/usr/lib/x86_64-linux-gnu/libnvat.so.2": ("root", NVAT),
}
PROVISION_TRUST_FORMAT = "nahwa.provision-trust/1"
PROVISION_TRUST_FORMAT_V2 = "nahwa.provision-trust/2"


def check_pins(pins):
    require(
        set(pins) == COMPONENTS and all(re.fullmatch("[a-f0-9]{64}", v) for v in pins.values()),
        "incomplete prerelease program inventory",
    )
    roles = ("actr", *preview.HOST_ROLES, "nahwa-provision")
    require(len({pins[k] for k in roles}) == len(roles),
            "host roles must have distinct executable pins")


def check_components(inputs):
    pins = inputs["source_pins"]
    check_pins(pins)
    for name, path in OS_COMPONENTS.items():
        require(inputs["os"].get(path) == pins[name],
                "prerelease program differs from reviewed executable")
    # RPATH rewriting changes the digest of the installed Syd binary.
    require("opt/actr/bin/syd-oci" in inputs["os"], "missing staged sandbox")
    require(pins["actr"] == inputs["runtime"], "unexpected Runtime pin")


def application(tree, runtime, args):
    pins = json.loads(args.pins.read_text())
    check_pins(pins)
    for name in pins:
        require(digest(args.tools / name) == pins[name], f"unapproved {name} binary")
    for name, dest in OS_PROGRAMS.items():
        mode = {"libseccomp.so.2": 0o644, "actr-agent": 0o750, "actr-launcher": 0o700,
                "nahwa-provision": 0o700}.get(name, 0o755)
        install(args.tools / name, tree / dest, mode)
    # Keep Noble's system libseccomp intact. Syd needs the approved 2.6 ABI.
    run(
        "patchelf",
        "--set-rpath",
        str(Path(SYD_SECCOMP).parent),
        tree / OS_PROGRAMS["syd-oci"],
    )
    # Service enrollment and authorization policies are external provisioning inputs.
    install(
        args.actrium / SPEC["asp"]["source_dir"] / "asp.sysusers",
        tree / "etc/sysusers.d/asp.conf",
    )
    (tree / "opt/actr/runtime").mkdir()
    (tree / "usr/local/bin").mkdir(parents=True, exist_ok=True)
    (tree / "usr/local/bin/actr").symlink_to("/opt/actr/runtime/bin/actr")
    install(args.tools / "actr", runtime / "bin/actr", 0o755)
    return ELF_INPUTS


def role_probe():
    """Pin the service ABI in the verified OS independently of the Runtime filesystem."""
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", RUNTIME_ABI["hyper_version"])
            and re.fullmatch("[0-9a-f]{40}", RUNTIME_ABI["actrium_revision"]),
            "invalid Hyper identity")
    return ((HERE / "guest/actrium-profiles").read_text()
            .replace("@OS_VERSION@", preview.OS_VERSION)
            .replace("@RUNTIME_VERSION@", preview.RUNTIME_VERSION)
            .replace("@HYPER_VERSION@", RUNTIME_ABI["hyper_version"])
            .replace("@REVISION@", RUNTIME_ABI["actrium_revision"]))


def guest_assets():
    guest = HERE / "guest"
    assets = {PROBE: (role_probe(), 0o755)}
    for script in ("actrium-check", "actrium-h20", "actrium-nodes", "gpu-health"):
        assets[f"usr/local/libexec/{script}"] = ((guest / script).read_text(), 0o755)
    for name in ("actrium-check.service", "actrium-h20.service", "actrium-gpu-nodes.service", preview.PROVISION_UNIT,
                 "actrium-storage-authorize.service", "actrium-storage-authorize.timer"):
        assets[f"etc/systemd/system/{name}"] = ((guest / name).read_text(), 0o644)
    for name in preview.TEMPLATES:
        assets[f"usr/lib/actrium/{name}"] = ((guest / name).read_text(), 0o644)
    return assets


def _read_canonical_json(path, *, limit, description, allowed_uids, required_mode=None):
    parent = path.parent.lstat()
    md = path.lstat()
    require(path.parent.resolve(strict=True) == path.parent.absolute()
            and stat.S_ISDIR(parent.st_mode) and parent.st_uid in allowed_uids
            and not parent.st_mode & 0o022
            and path.resolve(strict=True) == path.absolute()
            and stat.S_ISREG(md.st_mode)
            and (required_mode is None or stat.S_IMODE(md.st_mode) == required_mode)
            and not md.st_mode & 0o022
            and md.st_nlink == 1 and md.st_uid in allowed_uids
            and 0 < md.st_size <= limit, f"invalid {description}")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        opened = os.fstat(src.fileno())
        require(os.path.samestat(md, opened), f"changed {description}")
        raw = src.read(limit + 1)
        after = os.fstat(src.fileno())
        require(len(raw) == opened.st_size and opened.st_ctime_ns == after.st_ctime_ns
                and os.path.samestat(after, path.lstat()),
                f"changed {description}")
    try:
        value = json.loads(raw)
        canonical = (json.dumps(value, sort_keys=True, separators=(",", ":"),
                                allow_nan=False, ensure_ascii=True) + "\n").encode("ascii")
    except (ValueError, UnicodeError, TypeError) as error:
        raise ValueError(f"invalid {description}") from error
    require(raw == canonical and isinstance(value, dict), f"invalid {description}")
    return raw, value


def _check_provision_tool_map(tools, description):
    require(isinstance(tools, dict)
            and set(tools) == set(PROVISION_TOOLS)
            and all(isinstance(pin, str) and re.fullmatch("[a-f0-9]{64}", pin)
                    and pin != "0" * 64 for pin in tools.values())
            and len(set(tools.values())) == len(PROVISION_TOOLS),
            f"invalid {description}")


def read_fresh_asp_profile(path, *, allowed_uids=None, required_mode=None):
    """Parse a canonical fresh ASP profile without modifying it."""
    if not os.path.lexists(path):
        return None
    uids = (os.geteuid(),) if allowed_uids is None else allowed_uids
    raw, value = _read_canonical_json(
        path,
        limit=16384,
        description="fresh ASP profile",
        allowed_uids=uids,
        required_mode=required_mode,
    )
    require(value.get("format") == FRESH_ASP_PROFILE_FORMAT
            and "provider" not in value, "invalid fresh ASP profile")
    _check_provision_tool_map(value.get("tools"), "fresh ASP profile")
    return raw, value


def read_provision_trust(tree):
    """Parse the exact optional manifest stored in the verified OS root."""
    path = tree / PROVISION_TRUST
    if not os.path.lexists(path):
        return None
    _, value = _read_canonical_json(
        path,
        limit=16384,
        description="provisioning trust manifest",
        allowed_uids=(os.geteuid(),),
        required_mode=0o644,
    )
    fmt = value.get("format")
    if fmt == PROVISION_TRUST_FORMAT:
        require(set(value) == {"format", "operator", "tools"}
                and isinstance(value["operator"], str)
                and re.fullmatch("[a-f0-9]{64}", value["operator"])
                and value["operator"] != "0" * 64,
                "invalid provisioning trust manifest")
    elif fmt == PROVISION_TRUST_FORMAT_V2:
        require(set(value) == {"format", "asp_profile_sha256", "tools"}
                and isinstance(value["asp_profile_sha256"], str)
                and re.fullmatch("[a-f0-9]{64}", value["asp_profile_sha256"])
                and value["asp_profile_sha256"] != "0" * 64,
                "invalid provisioning trust manifest")
    else:
        raise ValueError("invalid provisioning trust manifest")
    _check_provision_tool_map(value.get("tools"), "provisioning trust manifest")
    return value


def installed_provision_tools(tree, runtime):
    """Hash the final, regular installed files under each verified filesystem."""
    roots = {"root": tree.resolve(strict=True), "runtime": runtime.resolve(strict=True)}
    pins = {}
    for role, (partition, relative) in PROVISION_TOOLS.items():
        path = roots[partition] / relative
        md = path.lstat()
        require(path.resolve(strict=True) == path and stat.S_ISREG(md.st_mode)
                and md.st_nlink == 1 and md.st_uid == os.geteuid()
                and not md.st_mode & 0o022 and md.st_size > 0,
                "unsafe installed provisioning tool")
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
            opened = os.fstat(src.fileno())
            require(os.path.samestat(md, opened), "changed installed provisioning tool")
            pin = hashlib.file_digest(src, "sha256").hexdigest()
            after = os.fstat(src.fileno())
            require(opened.st_size == after.st_size and opened.st_ctime_ns == after.st_ctime_ns
                    and os.path.samestat(after, path.lstat()) and path.resolve(strict=True) == path,
                    "changed installed provisioning tool")
            pins[role] = pin
    return pins


def stage_provision_trust(tree, runtime, keys):
    """Commit the reviewed trust input and installed tool bytes into the OS root."""
    from provision_media import public

    target = tree / PROVISION_TRUST
    fresh_target = tree / FRESH_ASP_PROFILE
    key = keys / "provision-operator.pub"
    fresh_input = keys / FRESH_ASP_PROFILE_INPUT
    require(not os.path.lexists(target) and not os.path.lexists(fresh_target),
            "unexpected provisioning trust manifest")
    has_operator = os.path.lexists(key)
    has_fresh = os.path.lexists(fresh_input)
    require(not (has_operator and has_fresh),
            "cannot combine operator key and fresh ASP profile")
    if has_fresh:
        raw_profile, profile = read_fresh_asp_profile(
            fresh_input, allowed_uids=(0, os.geteuid())
        )
        parent = target.parent.lstat()
        require(target.parent.resolve(strict=True) == target.parent.absolute()
                and stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid()
                and not parent.st_mode & 0o022,
                "unsafe provisioning trust directory")
        tools = installed_provision_tools(tree, runtime)
        require(profile["tools"] == tools,
                "fresh ASP profile does not match installed tools")
        save(fresh_target, raw_profile.decode("ascii"), 0o644)
        document(target, {
            "asp_profile_sha256": hashlib.sha256(raw_profile).hexdigest(),
            "format": PROVISION_TRUST_FORMAT_V2,
            "tools": tools,
        })
        return check_provision_trust(tree, runtime)
    if not has_operator:
        return None
    md = key.lstat()
    require(key.resolve(strict=True) == key.absolute() and stat.S_ISREG(md.st_mode)
            and md.st_nlink == 1 and md.st_uid in (0, os.geteuid())
            and not md.st_mode & 0o022 and 0 < md.st_size <= 16384,
            "invalid provisioning operator public key")
    with os.fdopen(os.open(key, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        opened = os.fstat(src.fileno())
        require(os.path.samestat(md, opened), "changed provisioning operator public key")
        pem = src.read(16385)
        after = os.fstat(src.fileno())
        require(len(pem) == opened.st_size and opened.st_ctime_ns == after.st_ctime_ns
                and os.path.samestat(after, key.lstat()),
                "changed provisioning operator public key")
    operator = public(pem)
    parent = target.parent.lstat()
    require(target.parent.resolve(strict=True) == target.parent.absolute()
            and stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid()
            and not parent.st_mode & 0o022,
            "unsafe provisioning trust directory")
    release_key = tree / "etc/actrium/runtime.pub"
    require(release_key.resolve(strict=True) == release_key.absolute()
            and release_key.is_file() and not release_key.is_symlink(),
            "invalid release public key")
    require(any(operator) and operator != public(release_key.read_bytes()),
            "invalid or reused provisioning operator public key")
    document(target, {
        "format": PROVISION_TRUST_FORMAT,
        "operator": operator.hex(),
        "tools": installed_provision_tools(tree, runtime),
    })
    return check_provision_trust(tree, runtime)


def check_provision_trust(tree, runtime):
    """Recompute all installed digests from independently read filesystem trees."""
    manifest = read_provision_trust(tree)
    fresh_path = tree / FRESH_ASP_PROFILE
    if manifest is None:
        require(not os.path.lexists(fresh_path), "unexpected fresh ASP profile")
        return None
    if manifest["format"] == PROVISION_TRUST_FORMAT_V2:
        fresh = read_fresh_asp_profile(fresh_path, required_mode=0o644)
        require(fresh is not None, "missing fresh ASP profile")
        raw_profile, profile = fresh
        require(hashlib.sha256(raw_profile).hexdigest() == manifest["asp_profile_sha256"],
                "fresh ASP profile digest mismatch")
        tools = installed_provision_tools(tree, runtime)
        require(manifest["tools"] == tools and profile["tools"] == tools,
                "provisioning trust does not match installed tools")
        return digest(tree / PROVISION_TRUST)
    require(not os.path.lexists(fresh_path), "unexpected fresh ASP profile")
    from provision_media import public

    release_key = tree / "etc/actrium/runtime.pub"
    require(release_key.resolve(strict=True) == release_key.absolute()
            and release_key.is_file() and not release_key.is_symlink()
            and manifest["operator"] != public(release_key.read_bytes()).hex(),
            "invalid or reused provisioning operator public key")
    require(manifest["tools"] == installed_provision_tools(tree, runtime),
            "provisioning trust does not match installed tools")
    return digest(tree / PROVISION_TRUST)


def provision_inputs(tree):
    """Require approved templates, offline defaults and immutable service dependencies."""
    preview.check_network_policy(tree)
    assets = guest_assets()
    trust = read_provision_trust(tree)
    if trust is not None:
        assets[PROVISION_TRUST] = ((tree / PROVISION_TRUST).read_text(encoding="ascii"), 0o644)
        if trust["format"] == PROVISION_TRUST_FORMAT_V2:
            assets[FRESH_ASP_PROFILE] = ((tree / FRESH_ASP_PROFILE).read_text(encoding="ascii"), 0o644)
    extra = HERE.parent / "mkosi/assembly/mkosi.extra"
    for rel in ("etc/tmpfiles.d/actrium.conf", "etc/fstab"):
        assets[rel] = ((extra / rel).read_text(), 0o644)
    for unit in preview.NETWORK_UNITS:
        assets[f"etc/systemd/system/{unit}.d/{preview.GATE_FILE}"] = (preview.NETWORK_GATE, 0o644)
    for rel, (text, mode) in assets.items():
        path = tree / rel
        md = path.lstat()
        require(path.resolve(strict=True) == path.absolute() and stat.S_ISREG(md.st_mode)
                and stat.S_IMODE(md.st_mode) == mode and md.st_nlink == 1
                and md.st_uid == os.geteuid() and md.st_gid == os.getegid()
                and path.read_bytes() == text.encode(), "unexpected guest provisioning asset")
    units = tree / "etc/systemd/system"
    for unit in ("actrium-check.service", "actrium-h20.service", preview.PROVISION_UNIT):
        link = units / "multi-user.target.wants" / unit
        require(not os.path.lexists(units / (unit + ".d"))
                and link.is_symlink() and link.readlink() == Path("..") / unit,
                "missing guest boot dependency")
    require(not any(os.path.lexists(tree / rel) for rel in preview.FORBIDDEN),
            "preinstalled deployment state")
    return set(assets) | {f"usr/lib/systemd/system/{unit}" for unit in preview.NETWORK_UNITS}


def provision(tree, keys, *, prerelease):
    """Stage approved public components for mkosi's ExtraTrees processing."""
    require(not os.path.lexists(keys / "operator.pub"), "unexpected operator key")
    (tree / "etc/actrium").mkdir(exist_ok=True)
    for rel, (text, mode) in guest_assets().items():
        save(tree / rel, text, mode)
    run(
        "openssl",
        "pkey",
        "-in",
        keys / "dev.pem",
        "-pubout",
        "-out",
        tree / "etc/actrium/runtime.pub",
    )


def launcher_inputs(tree):
    """Verify the same host contract before signing and on independent readback."""
    data = tree / "data"
    require(
        data.is_dir() and not data.is_symlink() and not any(data.iterdir())
        and stat.S_IMODE(data.stat().st_mode) == 0o711
        and data.stat().st_uid == os.geteuid(),
        "expected a private, empty data mountpoint",
    )
    # Never resolve the image's absolute /bin/ip link against the builder.
    ip = tree / "usr/sbin/ip"
    alias = tree / "bin"
    require(
        ip.is_symlink() and ip.readlink() == Path("/bin/ip")
        and alias.is_symlink() and alias.readlink() in (Path("usr/bin"), Path("/usr/bin")),
        "unexpected iproute2 link in target root",
    )
    files = [*MOUNT_INPUTS, *COMMANDS, DRIVER_MOUNTS[0], NVAT]
    for name in DRIVER_NAMES:
        file = driver_file(name)
        if name != file:
            link = tree / LIB / name
            require(
                link.is_symlink() and link.readlink() == Path(file),
                f"unapproved driver link: {name}",
            )
        files.append(f"{LIB}/{file}")
    for rel in files:
        path = tree / rel
        md = path.lstat()
        require(
            stat.S_ISREG(md.st_mode) and md.st_size > 0
            and path.parent.resolve(strict=True) == tree.resolve(strict=True) / Path(rel).parent
            and md.st_mode & 0o022 == 0,
            f"unexpected launcher component: {rel}",
        )
        if rel in COMMANDS or rel == DRIVER_MOUNTS[0]:
            require(md.st_mode & 0o111, f"non-executable host tool: {rel}")
        if rel == DRIVER_MOUNTS[0] or rel.startswith(f"{LIB}/"):
            require(md.st_nlink == 1 and md.st_mode & 0o6000 == 0, f"unsafe driver: {rel}")
    check_mount_config((tree / MOUNT_INPUTS[0]).read_text().splitlines())


def verify_system(tree, prerelease):
    expected = preview.OS_RELEASE if prerelease else OS_RELEASE
    require(
        (tree / "usr/lib/os-release").read_text() == expected,
        "mkosi finalize did not set the image identity",
    )
    list(module_paths(tree, "nvidia nvidia_uvm"))
    run("chroot", tree, "/usr/sbin/ldconfig")
    launcher_inputs(tree)
    preview.check_host_roles(tree)
    require(
        SYD_SECCOMP in loader_files(tree, "/opt/actr/bin/syd-oci"),
        "wrong Syd libseccomp",
    )
    run("chroot", tree, "/usr/sbin/visudo", "-c")
    for path in SPEC["asp"]["helper_executables"]:
        require((tree / path[1:]).is_file(), f"missing ASP helper {path}")
    require(not list((tree / "root/.ssh").glob("*")), "seed contains SSH credentials")
    require(
        not any(
            (tree / path).exists()
            for path in (
                "usr/bin/docker",
                "usr/bin/gcc",
                "usr/bin/containerd",
                "etc/asp/agent.toml",
                "opt/actr/runtime/bin/actr",
            )
        ),
        "unexpected root input",
    )


def initramfs(root, tools, init):
    for directory in ("bin", "dev", "sys", "proc", "run", "newroot", "modules", "tmp"):
        (init / directory).mkdir(parents=True)
    install(root / "usr/bin/busybox", init / "bin/busybox", 0o755)
    install(HERE / "init", init / "init", 0o755)
    program = "/usr/sbin/veritysetup"
    install(root / program[1:], init / "bin/veritysetup", 0o755)
    for path in sorted(loader_files(root, program) | {LOADER}):
        src = (root / path[1:]).resolve(strict=True)
        require(src.is_relative_to(root), "ELF dependency outside root")
        install(src, init / path[1:], 0o755)
    loader_files(init, "/bin/veritysetup")
    modules = []
    for idx, src in enumerate(module_paths(tools, EARLY)):
        dest = f"/modules/{idx:02}.ko"
        require(src.name.endswith(".ko.zst"), f"unsupported early module format {src}")
        with (init / dest[1:]).open("xb") as fd:
            run("zstd", "-qdc", src, stdout=fd)
        modules.append(dest)
    save(init / "modules.list", "\n".join(modules) + "\n")


def check_runtime(tree, runtime):
    """Verify the selected command surface with the actual target loader before signing."""
    sandbox = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--ro-bind",
        tree,
        "/",
        "--ro-bind",
        runtime,
        "/opt/actr/runtime",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "PATH",
        "/usr/bin:/usr/sbin",
        "--cap-drop",
        "ALL",
    ]
    agent = preview.agent_identity(tree)
    for role, (uid, gid) in (("agent", agent), ("launcher", (0, 0)),
                            ("runtime", (65534, 65534))):
        # Each probe first runs its own version and allowed commands. A loader
        # error or an unmapped UID must not count as a command rejection.
        run(*sandbox, "--uid", str(uid), "--gid", str(gid), "--",
            "/" + PROBE, role)


def check_seed(seed, tools):
    """Check the package inventory before any seed tool or module is executed."""
    manifest = json.loads(seed.with_suffix(".manifest").read_text())
    config = manifest["config"]
    require(
        config["name"] == SPEC["id"]
        and config["output_format"] == "tar"
        and {"systemd", "umoci", "libseccomp2", "bubblewrap"}.issubset(
            {pkg["name"] for pkg in manifest["packages"]}
        )
        and all(pkg["architecture"] in {"amd64", "all"} for pkg in manifest["packages"]),
        "unexpected guest seed or package architecture",
    )
    builder = json.loads(tools.with_name("mkosi.tools.manifest").read_text())
    for record in (config, builder):
        for field in ("distribution", "architecture", "release"):
            require(record[field] == BUILD[field], f"unexpected seed {field}")
    require(
        builder["snapshot"] == BUILD["snapshot"]
        and (tools / f"boot/vmlinuz-{KERNEL}").is_file(),
        "mismatched tools tree",
    )


def assemble(args, work, project, seed, tools):
    """Let mkosi own the root, package-free layering and system configuration."""
    version = output("mkosi", "--version").split()
    require(version[:2] == ["mkosi", BUILD["mkosi_version"]], "wrong mkosi version")
    for name in ("out", "workspace", "cache", "packages", "tmp"):
        (work / name).mkdir(mode=0o700)
    profile = "prerelease" if args.prerelease else "development"
    run(
        "mkosi",
        "--directory", project,
        "--profile", profile,
        "--base-tree", seed,
        "--tools-tree", tools,
        "--source-date-epoch", str(EPOCH),
        "--output-directory", work / "out",
        "--workspace-directory", work / "workspace",
        "--cache-directory", work / "cache",
        "--package-cache-directory", work / "packages",
        "build",
        cwd=project,
        env={**os.environ, "TMPDIR": str(work / "tmp"), "PYTHONDONTWRITEBYTECODE": "1"},
    )
    root = work / "out/root"
    require(root.is_dir() and not root.is_symlink(), "missing mkosi root")
    root.rename(work / "root")


def stage(args, work, in_tools):
    tree = work / "root"
    runtime = work / "runtime"
    tools = args.seed / "config/mkosi.tools"
    seed = args.seed / "out/actrium-os-oci-h20-seed.tar"
    check_seed(seed, tools)
    # mkosi mounts only this fresh project as its source. Neither the host
    # credentials nor the private signing directory are visible to hooks.
    project = work / "project"
    shutil.copytree(HERE.parent / "mkosi/assembly", project)
    install(HERE / "prerelease.py", project / "prerelease.py")
    install(HERE.parent / "runtime.toml", project / "runtime.toml")
    save(project / "os-release", preview.OS_RELEASE if args.prerelease else OS_RELEASE)
    extra = project / "mkosi.extra"
    kernel(extra, tools, args.modules, args.keys)
    nvidia(extra, args.nvidia, args.tools)
    # Compile against the same pinned driver that will be installed in the guest.
    probe = work / "nvml"
    probe.mkdir()
    install(HERE / "cc-check.c", probe / "cc-check.c")
    in_tools(tools, probe, "gcc", "-Werror", "-Wall", "-O2", "-fPIE", "-pie",
             "-Wl,-z,relro,-z,now", "-o", "cc-check", "cc-check.c", "/tmp/libnvidia-ml.so.1",
             readonly=((extra / LIB / f"libnvidia-ml.so.{DRIVER}", "/tmp/libnvidia-ml.so.1"),))
    install(probe / "cc-check", extra / "usr/lib/actrium/cc-check", 0o755)
    binaries = application(extra, runtime, args)
    provision(extra, args.keys, prerelease=args.prerelease)
    assemble(args, work, project, seed, tools)
    verify_system(tree, args.prerelease)
    stage_provision_trust(tree, runtime, args.keys)
    assets = provision_inputs(tree)
    for binary in binaries:
        loader_files(tree, "/" + binary)
    check_runtime(tree, runtime)
    if args.prerelease:
        preview.verify_catalog(tree)
        preview.check_tree(tree, runtime, args.needles)
    initramfs(tree, tools, work / "init")
    return {
        **RUNTIME_ABI,
        "seed": digest(seed),
        "kernel": KERNEL,
        "driver": DRIVER,
        "os": {path: digest(tree / path) for path in [*binaries, *MOUNT_INPUTS, *assets]},
        "runtime": digest(runtime / "bin/actr"),
        "source_pins": json.loads(args.pins.read_text()),
    }
