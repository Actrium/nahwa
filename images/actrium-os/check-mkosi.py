"""Check mkosi's resolved Ubuntu inputs without downloading or building an image."""

import json
import subprocess
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MANIFEST = tomllib.loads((ROOT / "runtime.toml").read_text())
BUILD = MANIFEST["build"]
GPU_PACKAGES = {
    "pciutils",
    "libxmlsec1t64",
    "libxmlsec1t64-openssl",
    "libcurl4t64",
    "libssl3t64",
}
BASE_PACKAGES = {
    "systemd",
    "sudo",
    "ca-certificates",
    "libseccomp2",
    "libcap2",
    "bubblewrap",
    "fdisk",
    "e2fsprogs",
    "umoci",
}
TOOLS = {"cpio", "cryptsetup-bin", "gdisk", "pax-utils", "squashfs-tools"}


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def summary(profile):
    output = subprocess.check_output(
        [
            "mkosi",
            "--directory",
            str(ROOT / "mkosi"),
            "--profile",
            profile,
            "--json",
            "summary",
        ],
        text=True,
    )
    configs = json.loads(output)
    (image,) = configs["Images"]
    tools = configs["Tools"]
    for role, config in (("seed", image), ("tools", tools)):
        for key in ("Distribution", "Release", "Architecture", "Snapshot"):
            require(
                config[key] == BUILD[key.lower()],
                f"{profile} {role}: unexpected {key}={config[key]}",
            )
    require(TOOLS <= set(tools["Packages"]), f"{profile}: incomplete assembly tools")
    require(image["ImageId"] == MANIFEST["id"], f"{profile}: unexpected image identity")
    require(image["Profiles"] == [profile], f"{profile}: unexpected profile selection")
    expected_name = f"{MANIFEST['id']}-{profile.replace('_', '-')}-seed"
    require(
        image["Output"] == expected_name, f"{profile}: expected output {expected_name}"
    )
    require(
        image["Format"] == "tar" and image["Bootable"] == "disabled",
        "Expected a userspace seed",
    )
    require(not image["WithNetwork"], f"{profile}: network enabled for build scripts")
    packages = set(image["Packages"])
    require(
        BASE_PACKAGES <= packages,
        f"{profile}: missing {sorted(BASE_PACKAGES - packages)}",
    )
    forbidden = packages & {
        "docker.io",
        "docker-cli",
        "docker-compose",
        "containerd",
        "openssh-server",
    }
    require(not forbidden, f"{profile}: unexpected packages {sorted(forbidden)}")
    return packages


def main():
    require(
        (BUILD["distribution"], BUILD["release"], BUILD["version"])
        == ("ubuntu", "noble", "24.04"),
        "Expected Ubuntu 24.04 LTS",
    )
    version = subprocess.check_output(["mkosi", "--version"], text=True).split()[1]
    require(
        version == BUILD["mkosi_version"],
        f"Expected mkosi {BUILD['mkosi_version']}, found {version}",
    )
    base = summary("oci")
    h20 = summary("oci_h20")
    require(not base & GPU_PACKAGES, "GPU additions leaked into the base package list")
    require(
        h20 == base | GPU_PACKAGES,
        f"Unexpected H20 package difference {sorted(h20 ^ (base | GPU_PACKAGES))}",
    )
    print(
        f"Ubuntu {BUILD['version']} {BUILD['release']} {BUILD['snapshot']} / mkosi {version}"
    )
    print(
        f"Explicit guest packages: oci={len(base)}, oci_h20={len(h20)}. Both seed configurations passed."
    )


if __name__ == "__main__":
    main()
