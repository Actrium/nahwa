"""Extract or verify the pinned upstream crate tree without initializing unrelated submodules."""

import argparse
import os
import subprocess
import tarfile
from pathlib import Path

COMMIT = "5c93a28b3ee73f0da5c74686d4d80425afcf78bf"
TREE = "9d03b83ea3c8cea23cf38b34899fd63bfb06ca5d"
URL = "https://github.com/Dstack-TEE/dstack.git"
ROOT = Path(__file__).resolve().parent / "upstream"


def prepare(source):
    ROOT.mkdir(exist_ok=True)
    if source is None:
        source = ROOT / "source.git"
        if not source.exists():
            subprocess.run(["git", "init", "--bare", source], check=True)
        if subprocess.run(
            ["git", "-C", source, "cat-file", "-e", COMMIT],
            check=False,
            stderr=subprocess.DEVNULL,
        ).returncode:
            subprocess.run(
                ["git", "-C", source, "fetch", "--no-tags", "--depth=1", URL, COMMIT],
                check=True,
            )
    git = ["git", "-C", str(source)]
    if (
        subprocess.check_output([*git, "rev-parse", COMMIT + ":dstack"])
        .decode()
        .strip()
        != TREE
    ):
        raise RuntimeError("Unexpected dstack source tree")
    exists = (ROOT / "dstack").exists()
    expected = set()
    with subprocess.Popen(
        [*git, "archive", "--format=tar", COMMIT, "dstack"], stdout=subprocess.PIPE
    ) as archive:
        with tarfile.open(mode="r|", fileobj=archive.stdout) as files:
            for entry in files:
                path = ROOT / entry.name
                if not path.is_relative_to(ROOT / "dstack") or ".." in path.parts:
                    raise ValueError("Unexpected archive path")
                if not exists:
                    files.extract(entry, ROOT, filter="data")
                if entry.isdir():
                    if not path.is_dir() or path.is_symlink():
                        raise ValueError("Unexpected directory " + entry.name)
                else:
                    expected.add(path)
                    if entry.issym():
                        if not path.is_symlink() or os.readlink(path) != entry.linkname:
                            raise ValueError("Altered link " + entry.name)
                    elif entry.isfile():
                        if path.is_symlink() or not path.is_file():
                            raise ValueError("Missing source " + entry.name)
                        if (
                            exists
                            and files.extractfile(entry).read() != path.read_bytes()
                        ):
                            raise ValueError("Altered source " + entry.name)
                    else:
                        raise ValueError("Unsupported archive entry")
        if archive.wait():
            raise RuntimeError("Cannot extract dstack")
    observed = {
        p for p in (ROOT / "dstack").rglob("*") if p.is_symlink() or not p.is_dir()
    }
    if expected != observed or not expected:
        raise ValueError("Unexpected files in the upstream directory")
    print(f"Verified dstack {COMMIT} ({len(expected)} files)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source", type=Path, help="existing repository with the pinned commit"
    )
    prepare(parser.parse_args().source)
