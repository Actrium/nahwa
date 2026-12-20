#!/usr/bin/env python3
"""Publish operator-approved version floors on the independent authority host."""
import argparse
import fcntl
import json
import os
import re
import stat
import tempfile
import uuid
from pathlib import Path

ROOT = Path("/var/lib/nahwa-verifier/authority")
FLOORS = ROOT.parent / "floors"
PARTS = ("storage", "workload", "release", "deployment")


def require(ok):
    if not ok:
        raise ValueError("invalid or stale authority update")


def identifier(value):
    require(type(value) is str)
    parsed = uuid.UUID(value)
    require(0 < parsed.int < (1 << 128) - 1 and str(parsed) == value)


def version(record):
    require(type(record) is dict and set(record) == {"generation", "sha256", "state"})
    require(type(record["generation"]) is int and 0 < record["generation"] < 1 << 53)
    require(type(record["sha256"]) is str and re.fullmatch("[0-9a-f]{64}", record["sha256"])
            and int(record["sha256"], 16) != 0 and record["state"] in ("active", "revoked"))


def validate(service, name, doc):
    if name == "baseline":
        version(doc)
        return
    require(name == "authority" and type(doc) is dict and set(doc) == {"service", "pool", *PARTS})
    require(doc["service"] == service and doc["storage"] is not None)
    identifier(doc["pool"])
    for key in PARTS:
        if doc[key] is not None:
            version(doc[key])


def advance(old, new):
    if old is None:
        return
    require(new is not None)
    if new["generation"] == old["generation"]:
        require(new["sha256"] == old["sha256"]
                and (old["state"] == "active" or new["state"] == "revoked"))
    else:
        require(new["generation"] > old["generation"])


def secure(path, directory):
    md = path.lstat()
    require(md.st_uid == os.geteuid() and not md.st_mode & 0o022)
    require(stat.S_ISDIR(md.st_mode) if directory else
            stat.S_ISREG(md.st_mode) and md.st_nlink == 1 and md.st_size <= 4096)


def canonical(document):
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()


def apply(root, service, name, document, *, initialize=False):
    identifier(service)
    validate(service, name, document)
    root = Path(root)
    folder = root / service
    require(root.is_absolute() and folder.resolve(strict=True) == folder)
    secure(root, True)
    secure(folder, True)
    target = folder / (name + ".json")
    marker = folder / ("." + name + ".initialized")
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if initialize:
            require(not os.path.lexists(target) and not os.path.lexists(marker))
            with marker.open("xb") as file:
                os.fchmod(file.fileno(), 0o600)
                os.fsync(file.fileno())
            os.fsync(fd)
        else:
            secure(marker, False)
            secure(target, False)
            raw = target.read_bytes()
            previous = json.loads(raw)
            validate(service, name, previous)
            require(raw == canonical(previous))
            if name == "baseline":
                advance(previous, document)
            else:
                require(previous["pool"] == document["pool"])
                for key in PARTS:
                    advance(previous[key], document[key])
            if previous == document:
                return
        with tempfile.NamedTemporaryFile(dir=folder, delete=False) as tmp:
            tmp.write(canonical(document))
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o644)
            os.fsync(tmp.fileno())
        os.replace(tmp.name, target)
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(root, floors, service, name, document, *, initialize=False):
    """Update the independent witness first. An interrupted update denies use."""
    identifier(service)
    validate(service, name, document)
    for base in (root, floors):
        secure(base, True)
        secure(base / service, True)
    require((root / service).stat().st_dev != (floors / service).stat().st_dev)
    lock = os.open(floors, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        paths = [base / service / (name + ".json") for base in (floors, root)]
        if initialize:
            require(all(not os.path.lexists(p) for p in paths))
        else:
            for p in paths:
                secure(p, False)
            # After interruption only the previously approved witness can finish publication.
            current, local = (p.read_bytes() for p in paths)
            require(current == local or current == canonical(document))
        for base in (floors, root):
            apply(base, service, name, document, initialize=initialize)
    finally:
        os.close(lock)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("service")
    parser.add_argument("name", choices=["authority", "baseline"])
    parser.add_argument("document", type=Path)
    parser.add_argument("--initialize", action="store_true")
    args = parser.parse_args()
    require(os.geteuid() == 0)
    for parent in ROOT.parents:
        secure(parent, True)
    raw = args.document.read_bytes()
    doc = json.loads(raw)
    require(raw == canonical(doc))
    publish(ROOT, FLOORS, args.service, args.name, doc, initialize=args.initialize)


if __name__ == "__main__":
    main()
