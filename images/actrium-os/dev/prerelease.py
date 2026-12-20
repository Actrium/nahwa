"""Checks specific to the unenrolled image. All destructive work is on a new staging tree."""

import hashlib
import os
import re
import shutil
import stat
import tomllib
from pathlib import Path

def versions():
    here = Path(__file__).resolve().parent
    source = here / "runtime.toml" if (here / "runtime.toml").is_file() else here.parent / "runtime.toml"
    spec = tomllib.loads(source.read_text())
    values = spec["os_version"], spec["runtime_bundle"]["version"]
    for value in values:
        if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:-(?:alpha|rc)\.[1-9][0-9]*)?", value):
            raise ValueError("invalid release version")
    return values


OS_VERSION, RUNTIME_VERSION = versions()
IMAGE = f"actrium-os-{OS_VERSION}-x86_64.raw"
QCOW = IMAGE.removesuffix(".raw") + ".qcow2"
PUBLIC = "release.pub"
FORMAT = "nahwa.uefi.preview/2"
RUNTIME = "nahwa.runtime.preview/1"
OS_RELEASE = (
    'NAME="Actrium OS"\nPRETTY_NAME="Actrium OS (Ubuntu 24.04 LTS, prerelease)"\n'
    "ID=actrium-os\nID_LIKE=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n"
    f"UBUNTU_CODENAME=noble\nIMAGE_ID=actrium-os\nIMAGE_VERSION={OS_VERSION}\nVARIANT_ID=oci_gpu_preview\n"
)
MASKED = (
    "actrium-dev-ssh.service",
    "asp-agent.service",
    "debug-shell.service",
    "emergency.service",
    "rescue.service",
    "ssh@.service",
    "sshd.service",
    "sshd.socket",
)
NETWORK_UNITS = (
    "systemd-networkd.service",
    "systemd-networkd.socket",
    "systemd-resolved.service",
    "systemd-timesyncd.service",
)
NETWORK_ALIASES = tuple(f"dbus-org.freedesktop.{name}1.service"
                        for name in ("network", "resolve", "timesync"))
NETWORK_GATE = "[Unit]\nConditionPathExists=/run/actrium/network-authorized\n"
GATE_FILE = "90-actrium-authorization.conf"
PROVISION = "usr/local/libexec/nahwa-provision"
PROVISION_UNIT = "actrium-provision.service"
TEMPLATES = ("actr-enroll.service.in", "actr-asp-agent.service.in", "actr-confidential-broker.service.in")
OMIT = (
    "etc/ssh",
    "etc/shadow-",
    "etc/gshadow-",
    "usr/lib/credstore",
    "usr/lib/systemd/system/ssh.socket",
    "usr/lib/systemd/system/ssh.service",
    "usr/lib/systemd/system/ssh@.service",
    "usr/lib/systemd/system-generators/sshd-socket-generator",
    "usr/lib/systemd/system-preset/80-mkosi-ssh.preset",
    "etc/systemd/system/ssh.service.requires",
    "etc/apt/sources.list",
    "etc/apt/sources.list.d",
    "etc/apt/auth.conf",
    "etc/apt/auth.conf.d",
    "usr/sbin/sshd",
    "usr/lib/openssh",
    "var/lib/apt/lists",
    "var/cache",
    "var/log",
    "var/lib/systemd/random-seed",
    "var/lib/systemd/credential.secret",
    "var/lib/dbus/machine-id",
)
# The enrolled agent and broker use separately provisioned units. Static
# workload templates would conflict with the broker's transient units.
HOST_ROLES = {
    "actr-agent": "opt/actr/agent/actr",
    "actr-launcher": "opt/actr/launcher/actr",
}
FORBIDDEN = (
    *(f"{prefix}/{unit}" for prefix in ("etc/systemd/system", "usr/lib/systemd/system")
      for unit in ("actr-asp-agent.service", "actr-confidential-broker.service", "asp-workload@.service")),
    "opt/actr/manager",
    "opt/actr/operator",
    *(f"{prefix}/actr-runtime-update.service" for prefix in ("etc/systemd/system", "usr/lib/systemd/system")),
    "run/actrium/network-authorized",
    "run/actrium/provision.state",
    "etc/actrium/operator.pub",
    "etc/actrium/sshd_config",
    "etc/asp/agent.toml",
    "etc/sudoers.d/asp-workload",
    "usr/local/bin/asp-agent",
    "usr/local/libexec/actrium-dev-ssh",
    "usr/local/libexec/asp-vm-workload-control",
    "var/lib/asp-agent",
    "var/lib/asp-oci",
)
PRIVATE = re.compile(rb"(?:^|\n)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----\r?\n")


SSH = re.compile(
    rb"(?:sk-)?(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp\d+)"
    rb"(?:-cert-v01)?(?:@openssh\.com)?\s+[A-Za-z0-9+/]{40,}"
)
EARLY_LIB = re.compile(r"(?:usr/)?(?:lib|lib64)(?:/x86_64-linux-gnu)?/[A-Za-z0-9_.+-]+\.so(?:\.[A-Za-z0-9_.+-]+)?")
EARLY_FILES = {
    "init", "parameters", "bin/busybox", "bin/veritysetup",
    "modules.list", "manifest.json", "manifest.sig",
}


def normalize_accounts(tree, epoch):
    # systemd-sysusers uses the wall-clock day for new locked accounts. Keep
    # the OS measurement independent of the date of a Runtime-only rebuild.
    def require(condition, message):
        if not condition:
            raise ValueError(message)

    shadow = tree / "etc/shadow"
    require(shadow.is_file() and not shadow.is_symlink(), "unexpected shadow file")
    pending = {"asp-agent", "asp-service", "asp-launcher", "asp-sandbox"}
    lines = []
    for line in shadow.read_text().splitlines():
        fields = line.split(":")
        if fields[0].startswith("asp-"):
            require(
                len(fields) == 9
                and fields[0] in pending
                and fields[1].startswith(("!", "*")),
                "unexpected or unlocked ASP account",
            )
            pending.remove(fields[0])
            fields[2] = str(epoch // 86400)
        lines.append(":".join(fields))
    require(not pending, "missing ASP account")
    shadow.write_text("\n".join(lines) + "\n")


def check_keys(keys):
    for name in ("dev.pem",):
        md = (keys / name).lstat()
        if not stat.S_ISREG(md.st_mode) or not md.st_size or md.st_nlink != 1:
            raise ValueError("expected independent regular signing inputs")
        if md.st_mode & 0o077:
            raise ValueError("unprotected signing key")
    if os.path.lexists(keys / "operator.pub"):
        raise ValueError("prerelease forbids an SSH operator key")


def network_links(tree):
    for prefix in ("etc/systemd/system", "usr/lib/systemd/system"):
        base = tree / prefix
        if not base.exists():
            continue
        if base.resolve(strict=True) != base.absolute():
            raise ValueError("unsafe systemd directory")
        for pattern in ("*.wants", "*.requires", "*.upholds"):
            for folder in base.glob(pattern):
                if folder.is_symlink() or not folder.is_dir():
                    raise ValueError("invalid unit dependency directory")
                for item in folder.iterdir():
                    names = {item.name}
                    if item.is_symlink():
                        names.add(item.readlink().name)
                    if names.intersection((*NETWORK_UNITS, *NETWORK_ALIASES)) or any(
                            name.startswith("systemd-networkd-wait-online") for name in names):
                        yield item


def network_policy(tree):
    """Keep network services available but require explicit, volatile authorization."""
    for item in network_links(tree):
        if not item.is_symlink():
            raise ValueError("unexpected network dependency")
        item.unlink()
    base = tree / "etc/systemd/system"
    for name in NETWORK_UNITS:
        path = base / name
        if path.is_symlink() and path.readlink() == Path("/dev/null"):
            path.unlink()
        if os.path.lexists(path):
            raise ValueError("unexpected network unit override")
        directory = base / (name + ".d")
        directory.mkdir(mode=0o755, exist_ok=True)
        if directory.resolve(strict=True) != directory.absolute():
            raise ValueError("unsafe authorization directory")
        with (directory / GATE_FILE).open("x") as f:
            f.write(NETWORK_GATE)
        (directory / GATE_FILE).chmod(0o644)
    resolver = tree / "etc/resolv.conf"
    if resolver.is_symlink() or resolver.is_file():
        resolver.unlink()
    resolver.symlink_to("../run/systemd/resolve/stub-resolv.conf")


def check_network_policy(tree):
    base = tree / "etc/systemd/system"
    if any(network_links(tree)) or any((tree / "etc/systemd/network").glob("*.network")):
        raise ValueError("network autostart forbidden")
    for name in NETWORK_UNITS:
        path = base / (name + ".d") / GATE_FILE
        unit = tree / "usr/lib/systemd/system" / name
        if (os.path.lexists(base / name) or not unit.is_file()
                or unit.resolve(strict=True) != unit.absolute()
                or path.resolve(strict=True) != path.absolute()
                or {entry.name for entry in path.parent.iterdir()} != {GATE_FILE}
                or not path.is_file() or path.stat().st_mode & 0o022
                or path.read_text() != NETWORK_GATE):
            raise ValueError("invalid network authorization gate")
    resolver = tree / "etc/resolv.conf"
    if not resolver.is_symlink() or resolver.readlink() != Path("../run/systemd/resolve/stub-resolv.conf"):
        raise ValueError("unexpected resolver link")


def masks(tree):
    for rel in OMIT:
        file = tree / rel
        if not file.parent.resolve().is_relative_to(tree.resolve()):
            raise ValueError("staging path leaves the image")
        if file.is_symlink() or file.is_file():
            file.unlink()
        elif file.is_dir():
            shutil.rmtree(file)
    for rel in ("run", "tmp", "root", "home"):
        path = tree / rel
        if path.is_symlink() or not path.is_dir():
            raise ValueError("invalid volatile directory")
        for entry in path.iterdir():
            if entry.is_symlink() or not entry.is_dir():
                entry.unlink()
            else:
                shutil.rmtree(entry)
    for name in MASKED:
        path = tree / "etc/systemd/system" / name
        if path.is_symlink():
            path.unlink()
        path.symlink_to("/dev/null")


# Exact Noble amd64 package payloads. Update together with the offline
# snapshot. These are distribution file checksums, never deployment records.
SYSTEM_FILES = {
    "usr/lib/x86_64-linux-gnu/libsystemd.so.0.38.0":
        "b5a4dfe246bfe8a13a465791369e754cd90e6e2bfcc86f69f874e884e2b1e64a",
    "usr/lib/systemd/systemd-logind":
        "aad1ff380ec85f55dd7e43ffd8a5c02ae89fe5dbfec714bcd8dea5cd6882cbc3",
    "usr/lib/x86_64-linux-gnu/systemd/libsystemd-shared-255.so":
        "ca3e4300337aae298c8f131abd04b8de4bd79b7efef0c13580ae8ac252220eb2",
    "usr/lib/x86_64-linux-gnu/libselinux.so.1":
        "0ec0843463f90e227b0e138e1f379774f50b5514bd7f5dbd4c8a87aca0aa6670",
}
# These optional display-name catalogs are excluded before generation.
TRIM = {
    "usr/share/misc/pci.ids":
        "eaa7099ae3cfc8a58cf5f8dcd1aafd323e2ad9263908051aa2d1fbd722a0800b",
    "usr/lib/udev/hwdb.d/20-OUI.hwdb":
        "4e2bd58ce14d8edf1b92402b211783fe785f72e9296fd461fc7feb044b9e8d33",
}
HWDB_TOOL = "0aa4a47b506dd9efe2e41306adc15cf25078b7058f4e28c2493d528aaee9f09a"
HWDB_INPUTS = "029df403453be6714481de11c4a1f71eec97fe3a739be198f8805d6ac14e9fb5"
HWDB_RESULT = "efec3d6513eae534e338c1458b79f69a103ddcafaf38be13afedafb0aea64f2d"
HOME_ROOT = b"/users/"


def trusted_payload(path, expected):
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or before.st_mode & 0o022 or not 0 < before.st_size <= 16 << 20):
        raise ValueError("distribution input type or size mismatch")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(before.st_size + 1)
        after = os.fstat(stream.fileno())
    if (not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns
            or not os.path.samestat(after, path.lstat())
            or len(raw) != before.st_size or hashlib.sha256(raw).hexdigest() != expected):
        raise ValueError("distribution content digest mismatch")
    return raw


def check_database_inputs(root):
    directory = root / "usr/lib/udev/hwdb.d"
    if directory.resolve(strict=True) != directory.absolute():
        raise ValueError("unexpected hardware input alias")
    digest = hashlib.sha256()
    for item in sorted(directory.iterdir()):
        md = item.lstat()
        if (not stat.S_ISREG(md.st_mode) or md.st_nlink != 1 or md.st_mode & 0o022
                or md.st_size > 8 << 20 or not item.name.endswith(".hwdb")):
            raise ValueError("unexpected hardware input type")
        digest.update(item.name.encode("utf-8") + b"\0" + hashlib.sha256(item.read_bytes()).digest())
    if digest.hexdigest() != HWDB_INPUTS:
        raise ValueError("unexpected hardware input inventory")


def rebuild_database(root, compiler):
    """Operate only on a private assembly. Never alter the seed or host OS."""
    if root != Path("/buildroot"):
        raise ValueError("unexpected assembly scope")
    trusted_payload(compiler, HWDB_TOOL)
    for name, expected in TRIM.items():
        path = root / name
        if path.resolve(strict=True) != path.absolute():
            raise ValueError("unexpected lookup table alias")
        trusted_payload(path, expected)
    for name in TRIM:
        (root / name).unlink()
    check_database_inputs(root)
    (root / "usr/lib/udev/hwdb.bin").unlink(missing_ok=True)
    import subprocess
    subprocess.run([compiler, "--usr", "--root=/buildroot", "update"], check=True)
    verify_catalog(root)


def verify_catalog(root):
    if any(os.path.lexists(root / name) for name in TRIM):
        raise ValueError("unapproved hardware display table")
    check_database_inputs(root)
    trusted_payload(root / "usr/lib/udev/hwdb.bin", HWDB_RESULT)
    trusted_payload(root / "usr/bin/systemd-hwdb", HWDB_TOOL)
    for name, expected in SYSTEM_FILES.items():
        path = root / name
        if path.resolve(strict=True) != path.absolute():
            raise ValueError("unexpected system library alias")
        trusted_payload(path, expected)


def user_root_in_system_file(raw, name):
    """Recognize only exact Linux constants, one occurrence at a time."""
    if name.endswith("libselinux.so.1"):
        contexts = (b"\0/contexts/users/\0", b"\0/users/\0/seusers\0")
    else:
        contexts = (b"\0/run/systemd/users/\0", b"\0/run/systemd/users/%u\0",
                    b" /run/systemd/users/%s as UID.\0")
    for match in re.finditer(HOME_ROOT, raw, flags=re.IGNORECASE):
        if not any(raw.startswith(token, match.start() - token.index(HOME_ROOT))
                   and match.start() >= token.index(HOME_ROOT) for token in contexts):
            return True
    return False


def markers(file):
    if file is None:
        return ()
    if not file.is_file() or file.stat().st_size > 65536:
        raise ValueError("invalid external exclusions")
    needles = tuple(s.lower() for s in file.read_bytes().splitlines() if s)
    if not needles or any(len(s) > 1024 or b"\0" in s for s in needles):
        raise ValueError("invalid external exclusions")
    return needles


def contains(chunk, needles):
    lower = chunk.lower()
    return HOME_ROOT in lower or any(s in lower for s in needles)


def _check_system_content(raw, name, needles):
    # The caller has already verified the exact source path and package digest.
    # Only recognized Linux constants may contain the user-root marker.
    lower = raw.lower()
    if (user_root_in_system_file(raw, name) or PRIVATE.search(raw) or SSH.search(raw)
            or any(s != HOME_ROOT and s in lower for s in needles)):
        raise ValueError("excluded content in verified distribution file")


def _require_early(condition, reason):
    if not condition:
        raise ValueError(reason)


def init_entries(data):
    """Read only regular files and directories from our bounded newc format."""
    _require_early(len(data) <= 64 << 20, "oversized initramfs")
    pos = 0
    entries = {}
    while True:
        header = data[pos : pos + 110]
        _require_early(
            len(header) == 110
            and header[:6] == b"070701"
            and re.fullmatch(rb"[0-9A-Fa-f]+", header[6:]),
            "invalid newc header",
        )
        fields = [int(header[i : i + 8], 16) for i in range(6, 110, 8)]
        mode, size, namesize = fields[1], fields[6], fields[11]
        start = pos + 110
        name = data[start : start + namesize]
        _require_early(
            2 <= namesize <= 4096
            and len(name) == namesize
            and name[-1:] == b"\0"
            and b"\0" not in name[:-1],
            "invalid initrd entry name",
        )
        name = name[:-1].decode("utf-8")
        offset = (start + namesize + 3) & ~3
        end = offset + size
        _require_early(end <= len(data), "truncated initrd")
        pos = (end + 3) & ~3
        if name == "TRAILER!!!":
            _require_early(size == 0 and not any(data[pos:]), "appended initrd data")
            return entries
        _require_early(
            len(entries) < 4096
            and name not in entries
            and all(component not in ("", ".", "..") for component in name.split("/"))
            and fields[2:4] == [0, 0]
            and (stat.S_ISDIR(mode) or (stat.S_ISREG(mode) and fields[4] == 1)),
            "invalid, repeated or untrusted initrd entry",
        )
        entries[name] = (mode, data[offset:end])


def check_early(entries, needles):
    """The compressed initramfs must receive the same exclusions as the OS."""
    for name, (mode, payload) in entries.items():
        _require_early(not contains(name.encode(), needles), "excluded initramfs path")
        if name == "lib/x86_64-linux-gnu/libselinux.so.1":
            # veritysetup resolves this one usr-merged library under /lib.
            # Never normalize other archive names or follow a link.
            source = "usr/" + name
            _require_early(
                mode == 0o100755 and hashlib.sha256(payload).hexdigest() == SYSTEM_FILES[source],
                "unexpected initramfs library mode or digest",
            )
            _check_system_content(payload, source, needles)
            continue
        if stat.S_ISDIR(mode):
            _require_early(not payload, "unexpected directory data")
            continue
        _require_early(
            stat.S_ISREG(mode)
            and (name in EARLY_FILES or re.fullmatch(r"modules/\d+\.ko", name)
                 or EARLY_LIB.fullmatch(name)),
            "unlisted early boot input",
        )
        _require_early(
            not PRIVATE.search(payload) and not SSH.search(payload)
            and not contains(payload, needles),
            "sensitive content in initramfs",
        )


def inspect(files, needles, *, system_root=None):
    """Scan both reconstructed payloads and plaintext delivery metadata, without logging matches."""
    for file in files:
        name = file.relative_to(system_root).as_posix() if system_root else None
        if name in SYSTEM_FILES:
            if file.resolve(strict=True) != file.absolute():
                raise ValueError("unexpected path for reviewed system library")
            raw = trusted_payload(file, SYSTEM_FILES[name])
            _check_system_content(raw, name, needles)
            continue
        if file.is_symlink():
            chunks = (os.fsencode(os.readlink(file)),)
        elif file.is_file():
            chunks = blocks(file)
        else:
            continue
        for chunk in chunks:
            if PRIVATE.search(chunk):
                raise ValueError("unexpected private key in publication")
            if contains(chunk, needles):
                raise ValueError("excluded content in publication")


def blocks(file):
    with file.open("rb") as stream:
        overlap = b""
        while chunk := stream.read(1024 * 1024):
            block = overlap + chunk
            yield block
            overlap = block[-1024:]


def agent_identity(tree):
    for path in (tree / "etc/passwd", tree / "etc/group"):
        md = path.lstat()
        if (path.resolve(strict=True) != path.absolute() or not stat.S_ISREG(md.st_mode)
                or md.st_mode & 0o022 or md.st_size > 1 << 20):
            raise ValueError("untrusted ASP account database")
    accounts = [row.split(":") for row in (tree / "etc/passwd").read_text().splitlines()
                if row.startswith("asp-agent:")]
    groups = [row.split(":") for row in (tree / "etc/group").read_text().splitlines()
              if row.startswith("asp-agent:")]
    if (len(accounts) != 1 or len(accounts[0]) != 7 or len(groups) != 1
            or len(groups[0]) != 4 or groups[0][2] != accounts[0][3]
            or not all(re.fullmatch("[1-9][0-9]{0,9}", i) for i in accounts[0][2:4])):
        raise ValueError("invalid ASP identity")
    uid, gid = map(int, accounts[0][2:4])
    if max(uid, gid) >= 2**32 - 1:
        raise ValueError("invalid ASP identity")
    return uid, gid


def check_host_roles(tree):
    provision = tree / PROVISION
    meta = provision.lstat()
    if (provision.absolute() != provision.resolve(strict=True)
            or not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or not meta.st_size
            or stat.S_IMODE(meta.st_mode) != 0o700 or meta.st_uid != os.geteuid()
            or meta.st_gid != os.getegid()):
        raise ValueError("unsafe provisioning executable")
    agent_gid = agent_identity(tree)[1]
    for name, path in HOST_ROLES.items():
        program = tree / path
        if (program.parent.resolve(strict=True) != tree.resolve() / Path(path).parent
                or program.parent.stat().st_mode & 0o022
                or {entry.name for entry in program.parent.iterdir()} != {"actr"}):
            raise ValueError("unexpected role directory")
        meta = program.lstat()
        mode, gid = (0o750, agent_gid) if name == "actr-agent" else (0o700, os.getegid())
        if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or not meta.st_size
                or stat.S_IMODE(meta.st_mode) != mode or meta.st_gid != gid
                or meta.st_uid != os.geteuid()):
            raise ValueError("unsafe host role executable")


def check_tree(tree, runtime, needles):
    for rel in (*OMIT, *FORBIDDEN):
        if os.path.lexists(tree / rel):
            raise ValueError(f"unexpected private or mutable input: {rel}")
    for name in (*MASKED, "ssh.service", "ssh.socket", "getty@.service", "serial-getty@.service"):
        path = tree / "etc/systemd/system" / name
        if not path.is_symlink() or path.readlink() != Path("/dev/null"):
            raise ValueError("missing mask on unprovisioned guest")
    hosts = tree / "etc/hosts"
    if hosts.is_symlink() or not hosts.is_file() or hosts.stat().st_nlink != 1 or hosts.stat().st_size:
        raise ValueError("unsafe hosts mount target")
    machine = tree / "etc/machine-id"
    if machine.is_symlink() or machine.read_bytes():
        raise ValueError("persistent machine identity")
    if (tree / "etc/hostname").read_text() != "actrium-os\n":
        raise ValueError("unexpected hostname")
    for field in ("shadow", "gshadow"):
        data = tree / "etc" / field
        if data.is_symlink() or not data.is_file():
            raise ValueError("expected locked accounts")
        users = set()
        for line in data.read_text().splitlines():
            name, password, *_ = line.split(":")
            if name in users or not re.fullmatch(r"[!*]+", password):
                raise ValueError("unexpected password or duplicate account")
            users.add(name)
        if "root" not in users:
            raise ValueError("missing root account")
    programs = tree / "usr/local/bin"
    if (
        programs.resolve(strict=True) != tree.resolve(strict=True) / "usr/local/bin"
        or {p.name for p in programs.iterdir()} != {"actr"}
    ):
        raise ValueError("unexpected OS launcher inventory")
    alias = programs / "actr"
    if not alias.is_symlink() or alias.readlink() != Path("/opt/actr/runtime/bin/actr"):
        raise ValueError("unexpected signed Runtime link")
    runtime_files = {p.relative_to(runtime).as_posix() for p in runtime.rglob("*")}
    if runtime_files != {"bin", "bin/actr"} or (runtime / "bin").is_symlink():
        raise ValueError("extra runtime content")
    check_host_roles(tree)
    md = (runtime / "bin/actr").lstat()
    if (not stat.S_ISREG(md.st_mode) or md.st_nlink != 1 or not md.st_size
            or stat.S_IMODE(md.st_mode) != 0o755 or md.st_uid != os.geteuid()):
        raise ValueError("unsafe trusted Runtime")
    for root in (tree, runtime):
        for entry in root.rglob("*"):
            rel = entry.relative_to(root)
            if contains(b"/" + os.fsencode(rel), needles):
                raise ValueError("excluded path in publication")
            if entry.name in {
                ".ssh", "authorized_keys", "authorized_keys2", "operator.pub", ".env",
                ".netrc", ".git", ".bash_history", ".cache", "realm-client.json",
                "deployment.json", "app-profile.json", "enrollment.json",
            } or entry.name.startswith("ssh_host_"):
                raise ValueError("unexpected credentials or state in publication")
            if rel.parts[0] in ("root", "home", "tmp", "run") and len(rel.parts) > 1:
                if entry.is_file() or entry.is_symlink():
                    raise ValueError("unexpected user or session data")
            if entry.is_symlink() or entry.is_file():
                inspect((entry,), needles, system_root=root if root == tree else None)
