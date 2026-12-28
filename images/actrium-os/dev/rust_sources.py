#!/usr/bin/env python3
"""Prepare a private, offline source review tree from independently approved inputs."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile
import tempfile
import tomllib
from urllib.parse import unquote

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?"
NAME = r"[A-Za-z0-9_][A-Za-z0-9_-]*"
NOTICE = re.compile(r"^(?:licen[cs]e|copying|copyright|notice|authors|unlicense|third[_-]party)(?:[_. -].*)?$", re.I)
MIB = 1 << 20
DSTACK_CRATES = {"tdx-attest", "cc-eventlog", "lspci", "nvattest", "dstack-types", "size-parser"}
DSTACK_NOTICES = {"LICENSE", "LICENSES/Apache-2.0.txt", "LICENSES/MIT.txt", "README.md"}
BINS = {
    "runtime": {"actr": "nahwa-runtime"},
    "agent": {"actr": "nahwa-runtime"},
    "provision": {"nahwa-provision": "nahwa-provision"},
    "launcher": {"actr": "nahwa-runtime", "jit-guard": "nahwa-runtime"},
    "collector": {"nahwa-collector": "nahwa-collector"},
    "supervisor": {"actr-oci-supervisor": "actr-hyper"},
    "syd": {"syd-oci": "syd"},
}


class Blocked(ValueError):
    """Only fixed, non-sensitive diagnostics may be shown."""


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(digest):
    require(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest), "invalid SHA-256")
    return digest


def raw(path, limit=4 * MIB):
    # Never traverse aliases to another cache or import machine-specific files.
    require(path.resolve() == path.absolute() and not path.is_symlink(), "input alias")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        info = os.fstat(file.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "invalid input type or size")
        data = file.read(limit + 1)
        require(len(data) == info.st_size, "changed input size")
    return data


def store(dest, subpath, data):
    if dest:
        path = dest / subpath
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as file:
            file.write(data)


def vendored_dstack(root, revision, dest=None):
    """Pin the exact local source subset, including the reduced workspace and notices."""
    base = root / "third_party/dstack"
    lock = tomllib.loads(raw(root / "images/actrium-os/sources.toml").decode())
    expected = pin(lock["vendored"]["dstack"]["sha256"])
    files = {}
    for directory, dirs, names in os.walk(base):
        folder = Path(directory)
        if folder == base:
            # Standalone library tests can generate these outside the Collector build.
            dirs[:] = [name for name in dirs if name != "target"]
            names = [name for name in names if name != "Cargo.lock"]
        require(not any((folder / name).is_symlink() for name in dirs), "vendored directory link")
        for name in names:
            path = folder / name
            files[path.relative_to(base).as_posix()] = raw(path)
    hashes = {name: sha(data) for name, data in files.items()}
    require(sha(canonical(hashes)) == expected, "vendored dstack source mismatch")
    workspace = tomllib.loads(files["Cargo.toml"].decode())["workspace"]
    upstream = workspace["metadata"]["upstream"]
    require(upstream["revision"] == revision and re.fullmatch("[0-9a-f]{40}", revision)
            and re.fullmatch("[0-9a-f]{40}", upstream["tree"])
            and set(workspace["members"]) == DSTACK_CRATES and DSTACK_NOTICES <= files.keys(),
            "unexpected dstack revision, members or notices")
    for name in DSTACK_CRATES:
        manifest = tomllib.loads(files[f"{name}/Cargo.toml"].decode())
        require(manifest["package"]["name"] == name and f"{name}/src/lib.rs" in files,
                "incomplete vendored crate")
    for path, data in files.items():
        store(dest, "projects/third_party/dstack/" + path, data)
        if path in DSTACK_NOTICES:
            store(dest, "notices/dstack/" + path, data)
    return {"version": workspace["package"]["version"], "tree": upstream["tree"],
            "sha256": expected, "files": hashes}


def locked(data, sdk_source=None):
    entries = {}
    for item in tomllib.loads(data.decode())["package"]:
        name, version = item["name"], item["version"]
        require(re.fullmatch(NAME, name) and re.fullmatch(VERSION, version), "invalid locked package")
        key = f"{name}-{version}"
        require(key not in entries, "duplicate lock entry")
        if "source" in item:
            source = item["source"]
            if source == sdk_source:
                require("checksum" not in item, "unexpected checksum for Git package")
                entries[key] = source
            else:
                require(source == REGISTRY, "unsupported registry or Git dependency")
                entries[key] = pin(item.get("checksum"))
        else:
            entries[key] = None
    require(entries, "empty dependency lock")
    return entries


def active(path, entries, binaries, role=None, sdk_source=None):
    """Only consume Cargo IDs and features. Do not echo diagnostics or use paths from messages."""
    selected = {}
    found = set()
    host = False
    profile = "launcher" if role == "guard" else role
    has_cli = "actr" in binaries
    done = False
    for line in raw(path, 64 * MIB).splitlines():
        row = json.loads(line)
        kind = row["reason"]
        require(not done, "multiple builds in one record")
        if kind == "build-finished":
            require(row["success"] is True, "build failed")
            done = True
            continue
        if kind in ("build-script-executed", "compiler-message"):
            continue
        require(kind == "compiler-artifact", "unknown Cargo message")
        source, identity = row["package_id"].rsplit("#", 1)
        if "@" in identity:
            name, version = identity.rsplit("@", 1)
        else:
            name = unquote(source.rsplit("/", 1)[-1])
            version = identity
        require(re.fullmatch(NAME, name) and re.fullmatch(VERSION, version), "invalid crate identifier")
        key = f"{name}-{version}"
        require(key in entries, "unlocked crate or unsupported source")
        locked_source = entries[key]
        if role == "collector" and name in DSTACK_CRATES:
            require(locked_source is None and unquote(source).endswith("/third_party/dstack/" + name),
                    "unexpected dstack artifact source")
        if sdk_source is not None and locked_source == sdk_source:
            require(source == sdk_source.rsplit("#", 1)[0], "unapproved Actrium Git artifact")
        elif locked_source is not None:
            require(source == REGISTRY, "unlocked crate or unsupported source")
        else:
            require(source.startswith("path+file:///"), "unlocked crate or unsupported source")
        features = row["features"]
        require(isinstance(features, list) and all(re.fullmatch(r"[a-zA-Z0-9_.+-]+", f)
                                                  for f in features), "invalid feature name")
        if name == "actr-cli":
            require(set(features) == {"host"}, "development CLI in image build")
            host = True
        if name == "nahwa-runtime":
            require(profile in ("runtime", "agent", "launcher") and features == [profile],
                    "unexpected service role")
        require(name not in ("nahwa-operator", "nahwa-appraiser"),
                "operator or appraisal dependency in image build")
        if name == "nahwa-provision":
            require(profile == "provision" and not features, "unexpected provisioning features")
        selected[key] = sorted(set(selected.get(key, ())).union(features))
        target = row["target"]
        binary = target["name"]
        if target["kind"] == ["bin"]:
            require(binary in binaries and row.get("executable")
                    and name == binaries[binary] and binary not in found,
                    "invalid binary in build record")
            required = {
                "actr": {profile},
                "jit-guard": {"launcher"},
                "actr-oci-supervisor": {"oci-engine"},
                "syd-oci": {"oci", "log"},
            }
            require(required.get(binary, set()).issubset(features)
                    and (binary != "syd-oci" or "default" not in features),
                    "wrong target features")
            found.add(binary)
    require(not has_cli or host, "missing host CLI dependency")
    require(done and found == binaries.keys()
            and any(entries[k] is not None and entries[k] != sdk_source for k in selected),
            "incomplete build record")
    return selected


def dep_info(folder, entries, syd):
    """Inventory only. Legacy dependency files cannot establish the actual link graph."""
    seen = set()
    for item in folder.glob("*.d"):
        data = raw(item, 16 * MIB).decode()
        seen.update(re.findall(r"/registry/src/[^/]+/([^/]+)/", data))
    require(syd in seen and len(seen) > 1 and seen <= set(entries), "incomplete Syd inventory")
    return {k: [] for k in sorted(seen)}


def crate_metadata(blob, key):
    # Parse only checked, bounded members. Never extract a tar, link, or device.
    keep = {}
    names = set()
    total = 0
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r|gz") as tar:
        for member in tar:
            path = PurePosixPath(member.name)
            total += member.size
            require(len(path.parts) > 1 and path.parts[0] == key and ".." not in path.parts
                    and "\\" not in member.name and member.name == str(path)
                    and member.name.isprintable() and member.isfile() and not member.sparse
                    and member.name not in names and len(names) < 100000 and 0 <= member.size
                    and total <= 768 * MIB, "unsafe crate member")
            names.add(member.name)
            subpath = str(path.relative_to(key))
            if subpath in ("Cargo.toml", "Cargo.lock") or NOTICE.fullmatch(path.name) or (
                path.parent.name.lower() == "licenses" and path.suffix.lower() in (".txt", ".md")
            ):
                require(member.size <= 8 * MIB, "oversized notice or manifest")
                data = tar.extractfile(member).read(member.size + 1)
                require(len(data) == member.size, "truncated crate member")
                keep[subpath] = data
    require("Cargo.toml" in keep, "missing crate manifest")
    return keep


def package(cache, key, digest, dest):
    require(re.fullmatch(NAME + "-" + VERSION, key), "invalid registry package")
    blob = raw(cache / (key + ".crate"), 128 * MIB)
    require(sha(blob) == pin(digest), "crate checksum mismatch")
    keep = crate_metadata(blob, key)
    pkg = tomllib.loads(keep.pop("Cargo.toml").decode())["package"]
    require(f"{pkg['name']}-{pkg['version']}" == key, "mismatched crate identity")
    keep.pop("Cargo.lock", None)
    if pkg.get("license-file") in keep and not pkg.get("license"):
        pkg["license"] = "LicenseRef-package-file"
    if pkg["name"] == "syd":
        require(pkg["license"] == "GPL-3.0-only" and keep.get("COPYING"), "incomplete Syd terms")
    license_id = pkg.get("license", "")
    require(re.fullmatch(r"[A-Za-z0-9()+./ -]{0,300}", license_id), "unsafe license expression")
    store(dest, f"registry/{key}.crate", blob)
    notices = {}
    for name, data in sorted(keep.items()):
        if data.strip():
            store(dest, f"notices/{key}/{name}", data)
            notices[name] = sha(data)
    return {"license": license_id, "sha256": digest, "notices": notices}


def inventory(args, dest=None):
    runtime = args.nahwa / "images/actrium-os/runtime.toml"
    config = tomllib.loads(raw(runtime).decode())
    for field in ("actrium_revision", "dstack_revision"):
        require(re.fullmatch("[a-f0-9]{40}", config[field]), "invalid public revision pin")
    require(config["target"] == "x86_64-unknown-linux-gnu", "unexpected build target")
    embedded = config["runtime_bundle"]
    require(embedded["delivery"] == "embedded" and embedded["upgrade"] == "replace-image"
            and embedded["version"] == config["os_version"]
            and embedded["features"] == ["runtime"] and embedded["default_features"] is False,
            "expected an image-bound Runtime")
    syd = "syd-" + config["sandbox"]["syd_version"]
    require(re.fullmatch("syd-" + VERSION, syd), "invalid sandbox version")
    blob = raw(args.cache / (syd + ".crate"), 128 * MIB)
    require(sha(blob) == pin(args.syd_sha256), "wrong Syd source")
    locks = {
        "nahwa": raw(args.nahwa / "Cargo.lock"),
        "actrium": raw(args.actrium / "Cargo.lock"),
        "collector": raw(args.nahwa / "crates/nahwa-collector/Cargo.lock"),
        "syd": crate_metadata(blob, syd)["Cargo.lock"],
    }
    dstack = vendored_dstack(args.nahwa, config["dstack_revision"], dest)
    jobs = {k: dict(v) for k, v in BINS.items()}
    if (args.records / "guard.jsonl").exists():
        jobs["guard"] = {"jit-guard": jobs["launcher"].pop("jit-guard")}
    registry = {syd: args.syd_sha256}
    builds = {}
    for job, bins in jobs.items():
        origin = {"syd": "syd", "collector": "collector", "supervisor": "actrium"}.get(job, "nahwa")
        sdk_source = (f"git+https://github.com/Actrium/actrium.git?rev={config['actrium_revision']}"
                      f"#{config['actrium_revision']}") if origin in ("nahwa", "collector") else None
        entries = locked(locks[origin], sdk_source)
        if job == "syd" and args.syd_deps:
            selected = dep_info(args.syd_deps, entries, syd)
        else:
            selected = active(args.records / (job + ".jsonl"), entries, bins, role=job,
                              sdk_source=sdk_source)
        if job == "collector":
            require(all(f"{name}-{dstack['version']}" in selected for name in DSTACK_CRATES),
                    "incomplete dstack build record")
            require(any(re.fullmatch("actr-protocol-" + VERSION, key) and entries[key] == sdk_source
                        for key in selected), "missing pinned Collector protocol")
        if "nahwa-runtime" in bins.values():
            require("nahwa-runtime-" + embedded["version"] in selected,
                    "Runtime build does not match image version")
        for key in selected:
            if entries[key] is not None and entries[key] != sdk_source:
                require(registry.setdefault(key, entries[key]) == entries[key],
                        "conflicting registry checksums")
        builds[job] = {"lock": origin, "targets": sorted(bins), "packages": selected}
    for key, data in locks.items():
        store(dest, "locks/" + key + "/Cargo.lock", data)
    packages = {}
    missing = []
    for key, digest in sorted(registry.items()):
        if not (args.cache / (key + ".crate")).exists():
            missing.append(key)
        else:
            packages[key] = package(args.cache, key, digest, dest)
    if missing:
        print(json.dumps({"missing_crates": missing}, sort_keys=True), file=sys.stderr)
        raise Blocked("missing locked crates")
    return {
        "format": "actrium-os.rust-sources/1",
        "redistribution_approved": False,
        "actrium": config["actrium_revision"], "dstack": config["dstack_revision"],
        "vendored_dstack": dstack,
        "target": config["target"], "syd_dep_info_only": bool(args.syd_deps),
        "locks": {k: sha(v) for k, v in locks.items()}, "builds": builds, "registry": packages,
        "needs_notices": [k for k, p in packages.items() if not p["notices"] or not p["license"]],
    }


def source_parts(dsc, version, materials):
    """Validate every source payload, including Debian/Ubuntu packaging against a pinned .dsc."""
    text = dsc.decode()
    require(re.findall(r"^Source: (.+)$", text, re.M) == ["libseccomp"]
            and re.findall(r"^Version: (.+)$", text, re.M) == [version], "wrong libseccomp source")
    chunks = re.findall(r"^Checksums-Sha256:\n((?: [^\n]+\n)+)", text + "\n", re.M)
    require(len(chunks) == 1, "missing or ambiguous source checksums")
    files = set()
    original = f"libseccomp_{version.rsplit('-', 1)[0]}.orig.tar."
    patch = f"libseccomp_{version}.debian.tar."
    for line in chunks[0].splitlines():
        digest, size, name = line.split()
        require(name.startswith((original, patch))
                and name in materials and name not in files
                and int(size) == len(materials[name]) and pin(digest) == sha(materials[name]),
                "missing or changed source part")
        files.add(name)
    require(len(files) in (2, 3) and sum(k.startswith(original) and not k.endswith(".asc")
                                     for k in files) == 1
            and sum(k.startswith(patch) for k in files) == 1
            and all(name[:-4] in files for name in files if name.endswith(".asc")),
            "expected complete quilt source")
    return files


def checked_text(text):
    """Local recipes are never allowed to carry credentials or machine paths."""
    # The verbatim GPL text describes "no special password or key for
    # unpacking". Only classify this prose in the exact license bytes.
    position = text.find(b"no special password or key for")
    if position >= 0:
        offset = text.rfind(b"                    GNU GENERAL PUBLIC LICENSE", 0, position)
        if offset >= 0 and sha(text[offset:offset + 35149]) == (
            "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"
        ):
            text = text[:position] + text[position + len(b"no special password or key for"):]
    decoded = text.decode("utf-8")
    require(decoded.strip() and all(c.isprintable() or c in "\n\t\r" for c in decoded)
            and not re.search(
                r"(?i)(?:-----BEGIN [A-Z ]*PRIVATE KEY|ssh-(?:rsa|ed25519)\s|"
                r"/(?:home|users|data|root|private|tmp|var/folders)/|://[^/\s]+@|"
                r"(?:password|bearer|token|api[_-]?key)[ :=]+\S+)", decoded
            ), "unreviewed local content")


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def approved(folder, name, expected, limit=4 * MIB):
    data = raw(folder / name, limit)
    require(sha(data) == pin(expected), "input differs from approved materials")
    return data


def project_source(data, project, summary):
    """Check identity markers in pre-reviewed public tarballs, without extracting them."""
    require(project == "actrium", "unexpected external project")
    needed = {"LICENSE", "Cargo.toml", "Cargo.lock", "THIRD_PARTY_NOTICES.md",
              "crates/actr-hyper/src/bin/actr_oci_supervisor.rs",
              "crates/actr-cli/src/host.rs", "crates/actr-cli/src/host/parser.rs",
              "crates/asp-agent/src/lib.rs"}
    notices = {}
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r|gz") as archive:
        # git archive --format=tar.gz emits a global commit identifier.
        require(archive.pax_headers.get("comment") == summary[project], "wrong public revision")
        seen = set()
        for member in archive:
            path = PurePosixPath(member.name)
            total += member.size
            require(path.parts and path.parts[0] == project and ".." not in path.parts
                    and str(path) == member.name and "\\" not in member.name
                    and member.name.isprintable() and member.name not in seen
                    and len(seen) < 100000 and 0 <= member.size and total <= 1024 * MIB
                    and not member.sparse and (member.isfile() or member.isdir())
                    and not {p.lower() for p in path.parts}.intersection(
                        {".git", ".local", ".env", ".ssh", "credentials.toml", "target"}),
                    "unsafe project archive")
            seen.add(member.name)
            sub = str(path.relative_to(project))
            if sub in needed:
                require(member.isfile() and 0 < member.size <= 4 * MIB, "invalid source record")
                content = archive.extractfile(member).read()
                if sub == "Cargo.lock":
                    require(sha(content) == summary["locks"]["actrium"], "wrong public lock")
                if NOTICE.fullmatch(sub):
                    notices[sub] = content
                needed.remove(sub)
    require(not needed, "incomplete project source")
    return notices


def supplement(summary, folder, approval, dest):
    """An independent reviewer pins the recipes, exact distro sources and extra notices."""
    parts = approval["materials"]
    require(set(approval) == {"inventory_sha256", "inputs_sha256", "nahwa_revision",
                              "runtime_version", "headers_version", "patches", "materials"}
            and re.fullmatch("[a-f0-9]{40}", approval["nahwa_revision"])
            and pin(approval["inventory_sha256"]) == sha(canonical(summary)),
            "unexpected approval format or source graph")
    files = {"BUILD.md", "build.sh", "actrium.tar.gz", "libseccomp.LGPL"}
    patches = approval["patches"]
    require(isinstance(patches, list) and len(set(patches)) == len(patches)
            and all(re.fullmatch(r"[0-9]{4}-[A-Za-z0-9_-]+\.patch", p) for p in patches),
            "unsafe patch series")
    files.update(patches)
    files.update(f"{k}.NOTICE" for k in summary["needs_notices"])
    versions = {approval["runtime_version"], approval["headers_version"]}
    for version in versions:
        require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+-[a-zA-Z0-9.+~]+", version),
                "invalid native package version")
        files.update({f"libseccomp_{version}.dsc", f"libseccomp_{version}.copyright"})
    require(files.issubset(parts) and len(parts) <= len(files) + 3 * len(versions),
            "missing or unreviewed notices, sources or recipes")
    native = {}
    for name in set(parts) - files:
        require(re.fullmatch(r"libseccomp_[a-zA-Z0-9.~+-]+\.(?:orig|debian)\.tar\.(?:xz|gz|bz2)(?:\.asc)?", name),
                "unapproved material")
        native[name] = approved(folder, name, parts[name], 32 * MIB)
    used = set()
    for version in versions:
        name = f"libseccomp_{version}.dsc"
        dsc = approved(folder, name, parts[name])
        used.update(source_parts(dsc, version, native))
        store(dest, "native/" + name, dsc)
        files.remove(name)
    require(set(native) == used, "unreferenced native source")
    for name, content in native.items():
        store(dest, "native/" + name, content)
    for name in sorted(files):
        if name == "actrium.tar.gz":
            data = approved(folder, name, parts[name], 128 * MIB)
            project = name.split(".")[0]
            for notice, text in project_source(data, project, summary).items():
                store(dest, f"notices/{project}/{notice}", text)
            store(dest, f"projects/{name}", data)
        else:
            data = approved(folder, name, parts[name])
            checked_text(data)
            target = "notices" if name.endswith((".NOTICE", ".copyright", ".LGPL")) else "recipes"
            store(dest, f"{target}/{name}", data)
    store(dest, "review.json", canonical(approval))


def verify_inputs(data):
    """Record both the input and the installed hash for the patched sandbox binary."""
    source = json.loads(data)
    pins = source["source_pins"]
    paths = {
        "actr-oci-supervisor": "opt/actr/bin/actr-oci-supervisor",
        "actr-agent": "opt/actr/agent/actr",
        "actr-launcher": "opt/actr/launcher/actr",
        "nahwa-provision": "usr/local/libexec/nahwa-provision",
        "jit-guard": "usr/local/libexec/jit-guard",
        "nahwa-collector": "usr/local/libexec/nahwa-collector",
        "libseccomp.so.2": "opt/actr/lib/libseccomp.so.2",
        "syd-oci": "opt/actr/bin/syd-oci",
    }
    require(set(pins) == set(paths) | {"actr"}, "unknown or missing binaries")
    require(all(path in paths.values() for path in source["os"] if path.startswith("opt/actr/")),
            "unexpected installed Runtime component")
    roles = ("actr", "actr-agent", "actr-launcher", "nahwa-provision")
    require(len({pins[k] for k in roles}) == len(roles),
            "expected distinct service role pins")
    final = {key: pin(source["os"][path]) for key, path in paths.items()}
    final["actr"] = pin(source["runtime"])
    for name, digest in pins.items():
        require(pin(digest) == final[name] or name == "syd-oci", "changed binary")
    return {"source_pins": pins, "installed": final}


def prepare(args):
    require(not args.syd_deps, "collect a fresh Syd build record before preparation")
    out = args.output
    require(not os.path.lexists(out) and out.parent.resolve() == out.parent.absolute()
            and out.parent.is_dir() and out.parent.stat().st_uid == os.getuid()
            and not out.parent.stat().st_mode & 0o077, "expected new private staging path")
    approval = tomllib.loads(approved(args.materials, "approval.toml", args.approval_sha256).decode())
    inputs = raw(args.inputs)
    require(sha(inputs) == pin(approval["inputs_sha256"]), "wrong validated image")
    binaries = verify_inputs(inputs)
    with tempfile.TemporaryDirectory(dir=out.parent) as scratch:
        dest = Path(scratch) / "review"
        dest.mkdir(mode=0o700)
        summary = inventory(args, dest)
        supplement(summary, args.materials, approval, dest)
        store(dest, "inventory.json", canonical(summary))
        store(dest, "programs.json", canonical(binaries))
        store(dest, "PRIVATE-REVIEW-ONLY", b"Redistribution requires independent review.\n")
        require(not os.path.lexists(out), "output appeared during preparation")
        dest.rename(out)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for command in ("inspect", "prepare"):
        sub = commands.add_parser(command)
        for name in ("nahwa", "actrium", "cache", "records"):
            sub.add_argument("--" + name, type=Path, required=True)
        sub.add_argument("--syd-sha256", required=True)
        sub.set_defaults(syd_deps=None)
        if command == "inspect":
            sub.add_argument("--syd-deps", type=Path)
        else:
            for name in ("inputs", "materials", "output"):
                sub.add_argument("--" + name, type=Path, required=True)
            sub.add_argument("--approval-sha256", required=True)
    args = parser.parse_args()
    if args.action == "inspect":
        sys.stdout.buffer.write(canonical(inventory(args)))
    else:
        prepare(args)
        print("Private materials prepared. Redistribution remains subject to review.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, AttributeError, tarfile.TarError, EOFError) as error:
        # Parser exceptions and OS errors can contain private values and paths.
        reason = str(error) if isinstance(error, Blocked) else type(error).__name__
        sys.exit("Source review blocked: " + reason)
