#!/usr/bin/env python3
"""Inventory offline OS and workload ELF files without executing the inspected code."""
import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tomllib

LIB = "usr/lib/x86_64-linux-gnu/"
LOADER = "ld-linux-x86-64.so.2"
ABI = "ELF64-LE-62"
# A narrow list for further review. No entry grants a mount or authorizes deletion.
BASE = {"libz.so.1", "libbz2.so.1.0", "liblzma.so.5", "libzstd.so.1",
        "libffi.so.8", "libexpat.so.1"}
NAME = re.compile(r"[a-zA-Z0-9_+.~-]{1,255}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def metadata(lines):
    """Parse only GNU readelf's structural fields in the C locale."""
    soname = interp = current = None
    needs, versions, definitions = [], defaultdict(set), set()
    search = False
    part = None
    counts = {}
    for line in lines:
        tag = re.search(r"\((VERNEEDNUM|VERDEFNUM)\)\s+(\d+)\s*$", line)
        if tag:
            counts[tag[1]] = int(tag[2])
        if "Requesting program interpreter:" in line:
            m = re.search(r"Requesting program interpreter: (/[^]]+)\]", line)
            require(m and not interp, "invalid ELF interpreter")
            interp = m[1]
        if "(RPATH)" in line or "(RUNPATH)" in line:
            search = True
        if "(SONAME)" in line or "(NEEDED)" in line:
            m = re.search(r"\[([^]]+)\]\s*$", line)
            require(m and NAME.fullmatch(m[1]) and m[1] not in (".", ".."),
                    "unexpected ELF library path")
            if "(SONAME)" in line:
                require(soname is None, "duplicate ELF SONAME")
                soname = m[1]
            else:
                needs.append(m[1])
        if line.startswith("Version "):
            part = line.split()[1]
            current = None
        if part == "needs" and " File: " in line:
            current = line.split(" File: ", 1)[1].split()[0]
            require(current in needs, "unknown version provider")
        if part in ("needs", "definition") and " Name: " in line:
            version = line.split(" Name: ", 1)[1].split()[0]
            require(NAME.fullmatch(version), "unknown version label")
            if part == "needs":
                require(current, "missing version provider")
                versions[current].add(version)
            else:
                definitions.add(version)
    require(counts.get("VERNEEDNUM", len(versions)) == len(versions)
            and counts.get("VERDEFNUM", len(definitions)) == len(definitions),
            "incomplete symbol versions")
    return dict(soname=soname, interpreter=interp, needed=needs,
                requires={k: sorted(v) for k, v in versions.items()},
                provides=sorted(definitions), custom_search=search)


def inspect_elf(stream):
    header = stream.read(20)
    if header[:4] != b"\x7fELF":
        return None
    require(len(header) == 20 and header[4] in (1, 2) and header[5] in (1, 2),
            "truncated or invalid ELF")
    order = "little" if header[5] == 1 else "big"
    if int.from_bytes(header[16:18], order) not in (2, 3):
        return None  # Ignore relocatable kernel modules and debug data.
    machine = int.from_bytes(header[18:20], order)
    abi = f"ELF{header[4]*32}-{'LE' if order == 'little' else 'BE'}-{machine}"
    stream.seek(0)
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
    fd = stream.fileno()
    with subprocess.Popen(
        ["/usr/bin/readelf", "-W", "-l", "-d", "-V", f"/proc/self/fd/{fd}"],
        env={"LC_ALL": "C"}, pass_fds=(fd,), stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, text=True, errors="strict"
    ) as proc:
        fields = metadata(proc.stdout)
        require(proc.wait() == 0, "ELF inspection failed")
    return dict(abi=abi, sha256=digest, **fields)


def resolve(name, links):
    """Resolve image-relative links in memory, never through the builder filesystem."""
    pending, done = name.split("/"), []
    count = 0
    while pending:
        item = pending.pop(0)
        if item in ("", "."):
            continue
        if item == "..":
            require(done, "link escapes image root")
            done.pop()
            continue
        target = links.get("/".join([*done, item]))
        if target is None:
            done.append(item)
            continue
        count += 1
        require(count <= 40, "cyclic image link")
        if target.startswith("/"):
            done.clear()
        pending = target.split("/") + pending
    return "/".join(done)


def closure(entries, roots):
    pending, found = list(roots), set()
    while pending:
        path = pending.pop()
        if path not in found:
            found.add(path)
            pending.extend(entries[path]["resolved"].values())
    return found


def inventory(root, image=None):
    """Inspect a private, read-only extracted filesystem without following links."""
    root = root.absolute()
    require(root.is_dir() and root.resolve() == root, "noncanonical input tree")
    entries, links, seen = {}, {}, set()
    declared = defaultdict(set)
    paths = defaultdict(set)
    usage = dict(file_bytes=0, allocated_bytes=0, elf_bytes=0)

    def fail(exc):
        raise exc

    for parent, dirs, files in os.walk(root, onerror=fail, followlinks=False):
        for child in sorted(dirs + files):
            path = Path(parent, child)
            name = path.relative_to(root).as_posix()
            paths[child].add(name)
            md = path.lstat()
            if stat.S_ISLNK(md.st_mode):
                links[name] = os.readlink(path)
                continue
            if not stat.S_ISREG(md.st_mode):
                continue
            with open(path, "rb", opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW)) as f:
                require(os.path.samestat(os.fstat(f.fileno()), md), "replaced file")
                entry = inspect_elf(f)
                after = os.fstat(f.fileno())
                require((md.st_size, md.st_ctime_ns) == (after.st_size, after.st_ctime_ns),
                        "changed file")
            inode = (md.st_dev, md.st_ino)
            if inode not in seen:
                seen.add(inode)
                usage["file_bytes"] += md.st_size
                usage["allocated_bytes"] += md.st_blocks * 512
                if entry:
                    usage["elf_bytes"] += md.st_size
            if entry:
                entries[name] = dict(entry, size=md.st_size, mode=stat.S_IMODE(md.st_mode),
                                     multi_link=md.st_nlink != 1, resolved={}, issues=[])
                if entry["soname"]:
                    declared[entry["soname"]].add(name)
    require(entries, "no ELF executables or shared objects found")
    providers = {}
    for key in sorted(declared.keys() | {n for e in entries.values() for n in e["needed"]}):
        choices = {resolve(name, links) for name in paths[key]}
        # A DT_SONAME alone does not make a library discoverable by filename.
        providers[key] = sorted(choices | declared[key]) if choices else []
    for entry in entries.values():
        if entry["interpreter"]:
            target = resolve(entry["interpreter"], links)
            if (target in entries and entries[target]["abi"] == entry["abi"]
                    and entries[target]["soname"] == LOADER):
                entry["resolved"]["PT_INTERP"] = target
            else:
                entry["issues"].append("interpreter")
        for key in entry["needed"]:
            choices = providers[key]
            if len(choices) != 1 or choices[0] not in entries:
                reason = "ambiguous" if choices else "missing"
            else:
                target = entries[choices[0]]
                if target["abi"] != entry["abi"] or target["soname"] != key:
                    reason = "identity"
                elif not set(entry["requires"].get(key, [])).issubset(target["provides"]):
                    reason = "versions"
                else:
                    entry["resolved"][key] = choices[0]
                    continue
            entry["issues"].append(f"{reason}:{key}")
    base_links = {name: resolve(LIB + name, links) for name in providers
                  if LIB + name in paths[name]}
    tree = dict(entries=entries, providers=providers, base_links=base_links)
    usage.update(elf_count=len(entries), issues=sum(len(e["issues"]) for e in entries.values()))
    if image:
        require(stat.S_ISREG(image.lstat().st_mode), "expected regular image")
        with open(image, "rb", opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW)) as f:
            md = os.fstat(f.fileno())
            tree["image_sha256"] = hashlib.file_digest(f, "sha256").hexdigest()
            after = os.fstat(f.fileno())
            require((md.st_size, md.st_ctime_ns) == (after.st_size, after.st_ctime_ns),
                    "image changed during scan")
            usage["image_bytes"] = md.st_size
    return tree, usage


def drivers(tree, contract):
    config = tomllib.loads(contract.read_text())["nvidia"]
    exports = []
    for link in config["driver_sonames"]:
        require(NAME.fullmatch(link) and ".so." in link, "invalid driver link")
        path = LIB + link.split(".so.")[0] + ".so." + config["driver"]
        entry = tree["entries"].get(path)
        require(entry and entry["abi"] == ABI and entry["soname"] == link
                and tree["base_links"].get(link) == path
                and not entry["multi_link"] and entry["mode"] & 0o6022 == 0
                and tree["providers"].get(link) == [path], "missing or shadowed driver")
        exports.append(dict(source=path, link=link, soname=entry["soname"],
                            size=entry["size"], sha256=entry["sha256"]))
    require(len(exports) == len(set(e["source"] for e in exports)) == 7,
            "incomplete driver contract")
    return exports


def compare(host, guest, roots, retain):
    """Intersection for review. Never remove a library or select a host mount."""
    left, right = host["entries"], guest["entries"]
    hp, gp = host["providers"], guest["providers"]
    reach = closure(right, roots)
    keep = closure(right, retain)
    decisions = {}
    for key in sorted(hp.keys() & gp.keys()):
        a, b = hp[key], gp[key]
        if not a or not b:
            continue
        if len(a) != 1 or len(b) != 1 or a[0] not in left or b[0] not in right:
            decisions[key] = "ambiguous"
            continue
        x, y = left[a[0]], right[b[0]]
        if x["abi"] != ABI or y["abi"] != ABI or x["soname"] != key or y["soname"] != key:
            decisions[key] = "identity"
        elif x["sha256"] != y["sha256"]:
            decisions[key] = "different-bytes"
        elif (host["base_links"].get(key) != a[0] or guest["base_links"].get(key) != b[0]
              or any(e["custom_search"] or e["issues"] or e["multi_link"] or e["mode"] & 0o6022
                     for e in (x, y))):
            decisions[key] = "unverified"
        elif (key not in BASE or b[0] not in reach or b[0] in keep
              or any(str(Path(rel).parent) + "/" != LIB for rel in (a[0], b[0]))):
            decisions[key] = "retain"
        else:
            decisions[key] = "review"
    # A common object is not a candidate if any part of its loader pair,
    # transitive dependency closure, or consuming workload differs.
    safe = {k for k, v in decisions.items() if v in ("review", "retain")}
    for name, decision in decisions.items():
        if decision != "review":
            continue
        if (not {LOADER, "libc.so.6"} <= safe or gp[LOADER][0] not in reach or
                any(right[p]["issues"] or right[p]["custom_search"] for p in reach) or
                any(entries[p]["soname"] not in safe
                    for entries, providers in ((left, hp), (right, gp))
                    for p in closure(entries, [providers[name][0]]))):
            decisions[name] = "incomplete-closure"
    return decisions


def audit(args):
    host, report = inventory(args.os_root, args.os_image)
    manifest = dict(format="actrium.elf-audit/1", os=host)
    summary = dict(os=report)
    if args.contract:
        manifest["drivers"] = drivers(host, args.contract)
        summary["driver_count"] = len(manifest["drivers"])
    require(args.guest_root or not (args.guest_image or args.retain), "guest tree required")
    tree = host
    if args.guest_root:
        tree, summary["guest"] = inventory(args.guest_root, args.guest_image)
        manifest["guest"] = tree
    roots, keep = sorted(set(args.entry)), sorted(set(args.retain))
    require(all(path in tree["entries"] for path in roots + keep), "unknown entry or retained file")
    selected = closure(tree["entries"], roots + keep)
    manifest.update(entries=roots, retain=keep, closure=sorted(selected))
    summary["closure_count"] = len(selected)
    summary["closure_issues"] = sum(len(tree["entries"][path]["issues"]) for path in selected)
    if args.strict:
        require(roots and not summary["closure_issues"]
                and all(tree["entries"][path]["abi"] == ABI
                        and not tree["entries"][path]["custom_search"] for path in selected),
                "unverified dependency closure")
    if args.guest_root:
        decisions = compare(host, tree, roots, keep)
        manifest["comparison"] = decisions
        summary["common_names"] = len(decisions)
        summary["review_count"] = list(decisions.values()).count("review")
        summary["review_bytes"] = sum(
            tree["entries"][tree["providers"][k][0]]["size"]
            for k, reason in decisions.items() if reason == "review")
    raw = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
    summary["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
    if args.manifest:
        for source in [args.os_root, args.guest_root]:
            require(not source or not args.manifest.resolve().is_relative_to(source.resolve()),
                    "manifest must be outside input trees")
        with open(args.manifest, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as out:
            out.write(raw)
    return summary


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for switch in ("os-root", "guest-root", "os-image", "guest-image", "contract", "manifest"):
        p.add_argument("--" + switch, type=Path, required=switch == "os-root")
    p.add_argument("--entry", action="append", default=[], help="relative ELF entry path")
    p.add_argument("--retain", action="append", default=[], help="relative dlopen or JIT input")
    p.add_argument("--strict", action="store_true", help="reject incomplete static entry closure")
    try:
        print(json.dumps(audit(p.parse_args()), sort_keys=True))
    except (ValueError, OSError, KeyError, IndexError, TypeError, subprocess.SubprocessError):
        sys.exit("Library audit failed. Check the input trees, ELF metadata and toolchain.")


if __name__ == "__main__":
    main()
