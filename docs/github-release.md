# Actrium OS releases on GitHub Actions

[Actrium OS release](../.github/workflows/actrium-os-release.yml) runs on a fresh
GitHub-hosted Ubuntu 24.04 x86-64 VM when a new version tag is pushed to the
upstream repository. It never calls a deployment host or a cloud storage API.
Existing tags and ordinary branch pushes do not publish anything.

## Configure once

Restrict creation, updates and deletion of `v*` tags to trusted maintainers with
a GitHub ruleset. Protect main and review changes to the workflow, build scripts
and dependency pins. Create the **actrium-os-release** GitHub environment.
Restrict it to release tags and configure required reviewers if public distribution
needs sign-off. Environment approval pauses the release before the job can access
keys. Allow the repository workflow to use `contents: write` for its release job.

## Signing keys

The only required settings are two **environment secrets**. Use dedicated,
unencrypted PEM keys encoded as single-line Base64. Generate them once on a
trusted signing workstation. Retain the originals offline. Import the values
from a private directory outside the checkout. Never print the secret values
in logs.

| Secret | Key type | Use |
| --- | --- | --- |
| `OS_RELEASE_KEY_B64` | Ed25519 private key | Runtime and release signatures, provisioning delegation |
| `OS_UKI_KEY_B64` | RSA private key, at least 2048 bits | UKI and guest kernel module signatures |

```bash
set -euo pipefail
umask 077
openssl genpkey -algorithm Ed25519 -out release.pem
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out boot.pem
openssl base64 -A -in release.pem | gh secret set OS_RELEASE_KEY_B64 --repo Actrium/nahwa --env actrium-os-release
openssl base64 -A -in boot.pem | gh secret set OS_UKI_KEY_B64 --repo Actrium/nahwa --env actrium-os-release
```

Use fresh filenames if these files already exist. To preserve the same trust
anchor, import the existing approved keys instead of regenerating them. The
workflow derives the release public key and a stable self-signed code-signing
certificate from the RSA key. A different certificate for the same key may
require a new firmware enrollment. Verify and distribute the public anchors
independently of the release. The certificate expires in January 2046.

Signing inputs are only injected into the qualification step. The build uses
a temporary memory-backed directory and generates exclusions from the signing
inputs and known CI paths. The existing private-file, SSH, image and metadata
checks remain mandatory. Deployment credentials, user data, customer markers
and provisioning media are never inputs to the workflow. GitHub supplies the
short-lived publication token.

## Public dependency chain

[The source lock](../images/actrium-os/sources.toml) and
[the image contract](../images/actrium-os/runtime.toml) select the build.
[The accelerator lock](../images/actrium-os/dev/vendor_materials.py) holds
the original driver and package digests. No private download repository,
personal token or manually prepared seed is required.

| Input | Authentication and build |
| --- | --- |
| Actrium, dstack and mkosi | Official upstream source archives pinned by full revision and SHA-256 |
| Rust | Pinned channel manifest SHA-256, then the per-component SHA-256 for the native compiler, Cargo and standard library |
| Rust dependencies | Every registry package from the four Cargo lockfiles is fetched from crates.io and verified before vendoring. Git dependencies and checksum conflicts fail the build. |
| Ubuntu, kernel, host tools, QEMU and OVMF | [Ubuntu snapshot](https://snapshot.ubuntu.com/) with independent SHA-256 pins for the three signed InRelease files. The Ubuntu keyring verifies their signatures. They pin six Packages indexes, which in turn pin the version, path and SHA-256 of each package. |
| Driver and accelerator tooling | Original NVIDIA installer and three distribution packages. Extract only approved payloads. Compile the matching kernel interfaces against the pinned guest headers. |
| Syd and libseccomp | Compile the pinned crates.io source and upstream libseccomp release in a networkless build namespace. |
| Metadata provider | Extract only public protocol constants from a pinned Ubuntu package as text. No package code runs and the guest does not install cloud-init. |

The Ubuntu package resolver uses a temporary loopback mirror on the isolated
runner. It serves only the signed indexes and the exact package files selected
by them. APT also checks their signatures. mkosi builds the seed and tools
tree on the runner. The GitHub-hosted VM itself and its preinstalled system
utilities remain a runner trust assumption. Updating the snapshot requires
reviewing the distribution and kernel pins, early userspace and hardware
database digests together.

## Cache and permissions

Pushes to main affecting the workflow or build inputs warm the default-branch
[Actions cache](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching).
Only public, content-addressed download bytes are cached. A tag run restores
these files, recalculates their hashes and acquires any missing or corrupted
objects from the same locked sources. The compiler, executable outputs,
signatures, credentials, assembled disk and logs are never restored from
a previous build. Cache misses are supported. The main-branch warm-up has
read-only repository permissions and never signs or publishes.

## Publish a version

1. Change `os_version` and `runtime_bundle.version` in the image contract and
   the package versions in `bins/actr/Cargo.toml` and
   `crates/nahwa-provision/Cargo.toml` together. Refresh `Cargo.lock` with
   Cargo, review the changes and push the approved commit to main.
2. After the [publication checks](../CONTRIBUTING.md), push a new tag selecting
   that commit. For example, once the versions above are `0.1.0-alpha.3`:

```bash
git tag -a v0.1.0-alpha.3 -m "Actrium OS 0.1.0-alpha.3"
git push origin refs/tags/v0.1.0-alpha.3
```

3. Follow the run in Actions. Tags ending in `-alpha.N` or `-rc.N` create
   prereleases. Numeric `vX.Y.Z` tags create stable releases. Only use stable
   tags after native acceptance and [distribution review](../THIRD_PARTY.md).
   QEMU boot checks cannot establish native hardware admission.

The job validates tag ancestry and version, compiles the host, signs the UKI
and embedded Runtime, verifies the disk and runs the isolated boot suite.
Only after export and signature checks can it upload the named QCOW2,
`verification.tar.gz` and `SHA256SUMS` to a draft. GitHub generates source
archives automatically. Check both downloads with `sha256sum -c SHA256SUMS`.
No raw image, signing directory, builder logs or general-purpose Actions
artifact is published.

An existing public release is never overwritten. A retry may complete a matching
draft with missing files. A changed digest or unrelated draft stops publication.
Inspect that draft privately before retrying. Do not move a published tag.
