# Actrium OS releases on GitHub Actions

[Actrium OS release](../.github/workflows/actrium-os-release.yml) runs on a fresh
GitHub-hosted Ubuntu 24.04 x86-64 VM when a new version tag is pushed to the
upstream repository. It never calls a deployment host or a cloud storage API.
Ordinary branch pushes do not publish anything. A maintainer may retry an
unpublished alpha tag after a failed build. The replacement must descend
from the failed commit and pass the same checks on main. Check the old tag
object and the absence of any draft or public release before a lease-protected
update. Never move a tag with published assets.

## Configure once

Restrict creation, updates and deletion of `v*` tags to trusted maintainers with
a GitHub ruleset. Protect main and review changes to the workflow, build scripts
and dependency pins. Create the **actrium-os-release** GitHub environment.
Restrict it to release tags and configure required reviewers if public distribution
needs sign-off. Environment approval pauses the release before the job can access
keys. Allow the repository workflow to use `contents: write` for its release job.

## Signing keys

Set **one environment secret**, `OS_RELEASE_KEY_B64`, in `actrium-os-release`.
Use a dedicated Ed25519 signing key in unencrypted PKCS#8 PEM format. Paste
only the Base64 text between `-----BEGIN PRIVATE KEY-----` and
`-----END PRIVATE KEY-----`. Line breaks are accepted. Exclude both delimiters
and do not encode the text again. The workflow decodes the value once to
PKCS#8 DER. Treat the body as a private key and keep it out of logs.

If the secret previously held a Base64 encoding of the entire PEM file,
replace it with the body of the **same key** before pushing a new tag.
This preserves the verification anchor. The old format is rejected.
The release key authenticates the release and Runtime manifests. It does
not sign instance invitations or approve deployments. The builder
generates a generic [Fresh ASP profile](../images/actrium-os/PROVISIONING.md)
and binds it to the installed tool hashes. No ASP CA, Agent CA or instance
credential enters the build. No UKI signing secret is required.

Work in a private directory outside the checkout on a trusted workstation.
Only generate a key for a **new** signing identity. Keep an offline backup.

```bash
umask 077
test ! -e release.pem && openssl genpkey -algorithm Ed25519 -out release.pem
```

For an existing key, start here. Use a single PKCS#8 PEM file with the
delimiters on the first and last lines. This sends its body directly to GitHub.

```bash
set -euo pipefail
sed '1d;$d' release.pem | tr -d '\r\n' |
  gh secret set OS_RELEASE_KEY_B64 --repo Actrium/nahwa --env actrium-os-release
```

Distribute the release public key independently. The EFI application is
unsigned. The signed release binds its PE SHA-384 measurement, file SHA-256
and embedded kernel, initrd and command line hashes. The guest NVIDIA modules
are pinned by the verified root image and require a kernel permitting unsigned
modules. Do not enable protected admission without native TDX qualification.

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
| Actrium and mkosi | Official upstream source archives pinned by full revision and SHA-256 |
| dstack | Six crates in [third_party/dstack](../third_party/dstack/README.md) pinned by upstream revision and local file inventory SHA-256 |
| Rust | Pinned channel manifest SHA-256, then the per-component SHA-256 for the native compiler, Cargo and standard library |
| Rust dependencies | Every registry package from the four Cargo lockfiles is fetched from crates.io and verified before vendoring. The Nahwa and Collector locks share one approved Actrium Git revision. Other Git sources and checksum conflicts fail the build. |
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

Both branch and tag jobs probe Bubblewrap as the compiler user and the
unprivileged QEMU user. On hosted Ubuntu runners that restrict user
namespaces, the job can load a temporary AppArmor profile for
`/usr/bin/bwrap` alone. It leaves the system-wide restriction in place.
Both probes must confirm an isolated network with only loopback, no
effective capabilities and no privilege escalation before the job proceeds.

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

1. Set `os_version`, `runtime_bundle.version` and both Runtime package versions
   to the intended tag without the leading v.
2. After the [publication checks](../CONTRIBUTING.md), push a new tag selecting
   that commit. This example uses OS version `0.1.0-alpha.34` with its independently pinned Runtime.

```bash
git tag -a v0.1.0-alpha.34 -m "Actrium OS 0.1.0-alpha.34"
git push origin refs/tags/v0.1.0-alpha.34
```

3. Follow the run in Actions. Tags ending in `-alpha.N` or `-rc.N` create
   prereleases. Numeric `vX.Y.Z` tags create stable releases. Only use stable
   tags after native acceptance and [distribution review](../THIRD_PARTY.md).
   QEMU boot checks cannot establish native hardware admission.

The job validates tag ancestry and version, compiles the host, builds an unsigned UKI
and embedded Runtime, verifies the disk and runs the isolated boot suite.
After the disk and complete QEMU qualification, the job authenticates the
exported release and Runtime manifests against the independently prepared
release key and checks their signed inventories. It creates the allowlisted,
versioned `attestation.json` from those verified inputs and signs its exact
canonical bytes with the same Ed25519 key in a detached `attestation.sig`.
The document binds the OS and Runtime versions, release and image digests,
both verity roots, Runtime integrity and the four boot measurements. It does
not include guest evidence, deployment data or credentials.

Only after the new statement has been compared with the authenticated export
and its detached signature reverified can the job upload the named QCOW2,
`verification.tar.gz`, `attestation.json`, `attestation.sig` and `SHA256SUMS`
to a draft. Before publishing, it reads back both compact assets and compares
their digests with the locally verified copies. GitHub generates source
archives automatically. Download the four named payloads and check them with
`sha256sum -c SHA256SUMS`. Independently provision the release verification
key; the full verification bundle remains available for separate auditing.
No raw image, signing directory, builder logs or general-purpose Actions
artifact is published.

An existing public release is never overwritten. A retry may complete a matching
draft with missing files. A changed digest or unrelated draft stops publication.
Inspect that draft privately before retrying. Do not move a published tag.
