"""Feed APT only signed snapshot indexes and packages named by their SHA-256 records."""
import contextlib
import http.server
import lzma
from pathlib import Path
import re
import subprocess
import tempfile
import threading
from urllib.parse import unquote

BASE = "https://snapshot.ubuntu.com/ubuntu"
KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
SUITES = ("noble", "noble-security", "noble-updates")
HOST = """build-essential pkg-config libssl-dev protobuf-compiler libprotobuf-dev libcap-dev clang cmake nasm gperf
libclang-dev bubblewrap cryptsetup-bin squashfs-tools gdisk e2fsprogs fdisk dosfstools
kmod cpio patchelf sbsigntool zstd acl libarchive-tools python3-cryptography python3-pkg-resources
qemu-system-x86 qemu-utils python3-virt-firmware ovmf mtools""".split()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*args):
    subprocess.run(args, stdin=subprocess.DEVNULL, check=True)


def index_digest(release, name):
    checks = release.split("\nSHA256:\n", 1)[1].split("\nSHA512:", 1)[0]
    matches = re.findall(r"^ ([a-f0-9]{64})\s+(\d+)\s+" + re.escape(name) + "$", checks, re.M)
    require(len(matches) == 1, "missing or ambiguous signed package index")
    return matches[0][0], int(matches[0][1])


def packages(index):
    with lzma.open(index, "rt", encoding="utf-8") as stream:
        row = {}
        for line in stream:
            if line == "\n":
                if row:
                    yield row
                row = {}
            elif line.startswith(("Package: ", "Version: ", "Filename: ", "SHA256: ", "Architecture: ")):
                field, value = line.rstrip().split(": ", 1)
                require(field not in row, "duplicate package field")
                row[field] = value
        if row:
            yield row


def indexes(cache, lock):
    ubuntu = lock["ubuntu"]
    base = f"{BASE}/{ubuntu['snapshot']}"
    fixed = {**lock["metadata"], **lock["emulator"]}
    files, selected = {}, {}
    for suite in SUITES:
        prefix = f"dists/{suite}/"
        release = cache.get(f"{base}/{prefix}InRelease", ubuntu[suite])
        run("gpgv", "--keyring", KEYRING, release)
        files[prefix + "InRelease"] = ubuntu[suite]
        for component in ("main", "universe"):
            name = f"{component}/binary-amd64/Packages.xz"
            checksum, length = index_digest(release.read_text(), name)
            index = cache.get(f"{base}/{prefix}{name}", checksum)
            require(index.stat().st_size == length, "wrong index length")
            files[prefix + name] = checksum
            for row in packages(index):
                path, pin = row["Filename"], row["SHA256"]
                require(re.fullmatch(r"pool/(main|universe)/[a-zA-Z0-9+._~/-]+\.deb", path)
                        and ".." not in path.split("/") and re.fullmatch("[a-f0-9]{64}", pin)
                        and files.setdefault(path, pin) == pin, "inconsistent package metadata")
                if fixed.get(row["Package"]) == row["Version"] and row["Architecture"] in ("all", "amd64"):
                    require(selected.setdefault(row["Package"], path) == path, "ambiguous package version")
    require(selected.keys() == fixed.keys(), "required snapshot package missing")
    return base, files, selected


@contextlib.contextmanager
def mirror(cache, base, files):
    # No directory traversal, proxy targets, arbitrary URLs or unsigned paths.
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            path = unquote(self.path.removeprefix("/"))
            if path not in files:
                self.send_error(404)
                return
            try:
                blob = cache.get(f"{base}/{path}", files[path])
            except (ValueError, OSError, subprocess.CalledProcessError):
                self.send_error(502)
                return
            self.send_response(200)
            self.send_header("Content-Length", str(blob.stat().st_size))
            self.end_headers()
            with blob.open("rb") as stream:
                while block := stream.read(1 << 20):
                    self.wfile.write(block)

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/"
        finally:
            server.shutdown()
            thread.join()


def apt_tree(folder, url):
    apt = folder / "etc/apt"
    (apt / "sources.list.d").mkdir(parents=True)
    (apt / "apt.conf.d").mkdir()
    sources = apt / "sources.list.d/mkosi.sources"
    sources.write_text(f"""Types: deb
URIs: {url}
Suites: {' '.join(SUITES)}
Components: main universe
Architectures: amd64
Targets: Packages
Signed-By: {KEYRING}
By-Hash: no
""")
    (apt / "apt.conf.d/99snapshot").write_text(
        'Acquire::Languages "none";\nAcquire::Retries "3";\nAcquire::http::Timeout "1200";\n'
        'Acquire::CompressionTypes::Order { "xz"; };\n')
    return sources


def build(cache, data, image, lock, metadata_constants):
    base, files, selected = indexes(cache, lock)
    for name, path in selected.items():
        deb = cache.get(f"{base}/{path}", files[path])
        if name in lock["metadata"]:
            with tempfile.TemporaryDirectory(dir=data) as tmp:
                run("dpkg-deb", "-x", deb, tmp)
                metadata_constants(Path(tmp), data / "metadata.toml")
        else:
            run("dpkg-deb", "-x", deb, data / "emulator")
    sandbox = data / "apt"
    with mirror(cache, base, files) as url:
        sources = apt_tree(sandbox, url)
        lists = data / "lists"
        lists.mkdir()
        apt = ["sudo", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get",
               "-o", f"Dir::Etc::sourcelist={sources}", "-o", "Dir::Etc::sourceparts=-",
               "-o", f"Dir::State::lists={lists}", "-o", "Acquire::Languages=none",
               "-o", "Acquire::Retries=3", "-o", "Acquire::http::Timeout=1200", "-o", "APT::Update::Error-Mode=any",
               "-o", "Acquire::CompressionTypes::Order::=xz"]
        run(*apt, "update")
        run(*apt, "install", "-y", "--no-install-recommends", *HOST)
        run("sudo", "env", f"PATH={data}/mkosi/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "bash", image / "dev/seed.sh", data / "seed", sandbox)
    run("sudo", "bash", image / "dev/build-modules.sh", data / "seed/config/mkosi.tools",
        data / "module-source", data / "modules")
