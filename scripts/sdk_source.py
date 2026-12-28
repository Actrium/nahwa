"""Check that Cargo and the image contract select the same Actrium SDK."""

from pathlib import Path
import re
import sys
import tomllib


SDK_URL = "https://github.com/Actrium/actrium.git"
SDK_ARCHIVE_URL = "https://codeload.github.com/Actrium/actrium/tar.gz/{version}"
SDK_DEPENDENCIES = {
    "actr-cli", "actr-config", "actr-hyper", "actr-framework", "actr-service-compat",
    "actr-protocol", "actr-pack", "asp-protocol", "asp-agent", "loran-asp",
    "loran-server", "loran-issuer", "loran-signer",
}


def checked_sdk(root):
    image = root / "images/actrium-os"
    runtime = tomllib.loads((image / "runtime.toml").read_text())
    archive = tomllib.loads((image / "sources.toml").read_text())["archives"]["sdk"]
    revision = runtime["actrium_revision"]
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Actrium must use a full Git commit")
    if archive["version"] != revision or archive["url"] != SDK_ARCHIVE_URL:
        raise ValueError("Actrium archive and runtime revisions disagree")
    if not re.fullmatch(r"[0-9a-f]{64}", archive["sha256"]):
        raise ValueError("Actrium archive needs a SHA-256 pin")

    manifest = tomllib.loads((root / "Cargo.toml").read_text())
    dependencies = manifest["workspace"]["dependencies"]
    required = set()
    for name, dependency in dependencies.items():
        if not isinstance(dependency, dict) or "git" not in dependency:
            continue
        if dependency["git"] != SDK_URL or dependency.get("rev") != revision:
            raise ValueError("unsupported workspace Git dependency")
        if {"path", "branch", "tag"} & dependency.keys():
            raise ValueError("ambiguous Actrium dependency")
        required.add(dependency.get("package", name))
    if not SDK_DEPENDENCIES <= required:
        raise ValueError("missing Git-pinned Actrium dependency")

    source = f"git+{SDK_URL}?rev={revision}#{revision}"
    packages = tomllib.loads((root / "Cargo.lock").read_text())["package"]
    found = set()
    for package in packages:
        locked = package.get("source", "")
        if package["name"] in required or locked.startswith("git+"):
            if locked != source:
                raise ValueError("unapproved locked Actrium dependency")
            found.add(package["name"])
        if package["name"] == "actr-hyper" and package["version"] != runtime["runtime_bundle"]["hyper_version"]:
            raise ValueError("Actrium Hyper version differs from runtime contract")
    if not required <= found:
        raise ValueError("missing locked Actrium dependency")
    # The Collector has its own lock but inherits actr-protocol via nahwa-evidence.
    collector = root / "crates/nahwa-collector/Cargo.lock"
    pinned = tomllib.loads(collector.read_text())["package"]
    protocol = [(p["version"], p.get("source")) for p in pinned if p["name"] == "actr-protocol"]
    expected = [(p["version"], source) for p in packages if p["name"] == "actr-protocol"]
    if protocol != expected or len(protocol) != 1 or any(
        p.get("source", "").startswith("git+") and p["name"] != "actr-protocol" for p in pinned
    ):
        raise ValueError("Collector lock must use the same pinned Actrium protocol")
    return revision, source


if __name__ == "__main__":
    try:
        commit, _ = checked_sdk(Path(__file__).resolve().parents[1])
    except (OSError, KeyError, TypeError, ValueError) as error:
        sys.exit(f"Actrium SDK pin check failed: {error}")
    print(f"Actrium SDK {commit}")
