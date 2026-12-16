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

Configure these **environment secrets**. Keep all files and values outside the
checkout. Use base64 with no line breaks for the three file secrets.

| Secret | Value |
| --- | --- |
| `OS_INPUT_REPO` | A separate private GitHub repository in owner/repository form |
| `OS_INPUT_TOKEN` | Fine-grained token with read-only Contents access to that input repository |
| `OS_RELEASE_KEY_B64` | Base64 of the CI Ed25519 private PEM matching `anchors/release.pub` |
| `OS_UKI_KEY_B64` | Base64 of the dedicated CI Secure Boot private PEM matching `anchors/uki.crt` |
| `OS_EXCLUSIONS_B64` | Base64 of the nonempty private exclusions file used by the [image scanner](../images/actrium-os/dev/PRERELEASE.md) |

Set two **environment variables**. `OS_INPUT_TAG` selects a published input
release and `OS_INPUT_SHA256` is the independent lowercase SHA-256 of the
complete compressed archive before splitting. Review this digest independently.
It authorizes executable tooling and a privileged archive extraction. Keep
the key pairs separate, distribute the public trust anchors independently and
use keys dedicated to release signing. GitHub supplies the publication token.

## Prepare the dependency release

The CI compiles all first-party roles from the tag with Rust 1.99.0 and locked
Cargo dependencies. It fetches the exact Actrium and dstack commits in
[the image contract](../images/actrium-os/runtime.toml). Provide the following
reviewed third-party dependencies in the private archive. The OS assembler
builds the final disk from these inputs on every release.

| Archive path | Contents |
| --- | --- |
| `seed/` | Matching signed Noble package seed under `out/` and matching tools tree and manifest under `config/` |
| `mkosi/` | Approved mkosi 26 source tree with executable `bin/mkosi` |
| `modules/` | Matching `nvidia.ko` and `nvidia-uvm.ko` |
| `driver/` | Approved driver root with the original `usr/` hierarchy |
| `emulator/` | Reviewed QEMU, firmware, mtools, virt-fw-vars, Python modules and matching libraries under `usr/` |
| `syd-oci`, `libseccomp.so.2`, `nvat/`, `cdi/` | [Reviewed sandbox and accelerator prerequisites](../images/actrium-os/dev/README.md#prepared-components) |
| `anchors/` | Public `release.pub` and `uki.crt` only |
| `metadata.toml` | Optional protocol constants for the [hardened metadata provider](../images/actrium-os/PROVISIONING.md#signed-instance-user-data). Omit for configuration-drive-only builds. |

Use the exact [input layout](../images/actrium-os/dev/PRERELEASE.md#build-plan).
Preserve numeric owners, file modes and distribution symlinks. Make the top-level
directories traversable by the build account. Include no first-party executables,
credentials, configuration media, environment records, logs, test results or
workload packages. Set `INPUT_ROOT` to a dedicated reviewed directory with the
layout above. Run from an empty directory outside that tree.

```bash
set -euo pipefail
umask 077
tar --numeric-owner --sparse -C "$INPUT_ROOT" -cf - . | zstd -T0 -o inputs.tar.zst
sha256sum inputs.tar.zst
split -b 1800M -d -a 3 inputs.tar.zst inputs.tar.zst.
```

Attach the numbered files starting with `inputs.tar.zst.000` to the private
dependency release. The workflow checks the sequence and combined digest
before unpacking. Update the protected digest when rotating dependencies or
signing anchors. If the standard hosted runner lacks disk, memory or namespace
support, select a larger GitHub-hosted Ubuntu runner with the required features.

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
