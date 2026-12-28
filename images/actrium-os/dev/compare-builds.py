#!/usr/bin/env python3
"""Compare two authenticated development builds before and after external signing."""

import argparse
import json
from pathlib import Path

from build import QCOW
from stage import digest, require
from verify import canonical, verify_files


def identify(build, key):
    release = build / "release"
    desc = verify_files(release, key)
    inputs = canonical(release / "inputs.json")
    inventory = {name: value for name, value in inputs.items() if name != "seed"}
    # Payloads and roots come from signed manifests. The standalone unsigned
    # UKI is an additional comparison of private builder output, not a boot reference.
    hashes = {
        name: digest(release / name)
        for name in (
            "boot/vmlinuz",
            "boot/cmdline.txt",
            "boot/initramfs.cpio.gz",
            "boot/os-release",
            "guest.packages",
            "tools.packages",
            "runtime/manifest.json",
            "runtime/runtime.squashfs",
            "runtime/runtime.verity",
        )
    }
    hashes["unsigned.efi"] = digest(release / "boot/BOOTX64.EFI")
    hashes["root.img"] = digest(build / "work/root.img")
    hashes["state.img"] = digest(build / "work/state.img")
    partitions = {item["label"]: item["sha256"] for item in desc["partitions"]}
    require(partitions.get("actrium-state") == hashes["state.img"], "state differs from signed partition")
    require(
        partitions.get("actrium-rootfs") == hashes["root.img"],
        "root differs from signed partition",
    )
    return {
        "payloads": hashes,
        "rootfs": desc["rootfs"],
        "runtime": desc["runtime"],
        "inventory": inventory,
        "seed": inputs["seed"],
        "measured_uki": digest(release / "boot/BOOTX64.EFI"),
        "qcow2": digest(release / QCOW),
        "layout": (desc["capacity"], desc["gpt_sha256"], desc["partitions"]),
    }


def compare(first, second):
    for name in ("rootfs", "runtime", "inventory"):
        require(first[name] == second[name], f"{name} differs")
    require(
        first["payloads"].keys() == second["payloads"].keys(),
        "different component sets",
    )
    for name, value in first["payloads"].items():
        require(second["payloads"][name] == value, f"payload differs: {name}")
    return {
        "format": "nahwa.build-comparison/2",
        "unsigned_payloads_equal": True,
        "payloads": first["payloads"],
        **{
            name + "_equal": first[name] == second[name]
            for name in ("seed", "measured_uki", "layout", "qcow2")
        },
        "production_qualified": False,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("first", "second", "key"):
        parser.add_argument(
            "--" + arg, required=True, type=lambda path: Path(path).resolve(strict=True)
        )
    args = parser.parse_args()
    require(not args.first.samefile(args.second), "use independent build directories")
    report = compare(
        identify(args.first, args.key),
        identify(args.second, args.key),
    )
    print(json.dumps(report, sort_keys=True, indent=2))
