# Ubuntu source and copyright materials

Use [distro_sources.py](dev/distro_sources.py) to prepare the distribution-package part of a release review. This offline step uses Python 3.11 or newer, GnuPG's `gpgv` and `dpkg-deb` on Linux. Run it as an unprivileged process with trusted host tools and immutable read-only inputs. Use a private, owner-controlled directory outside the checkout for all plans, downloads and export candidates.

## Scope and trust inputs

1. Complete the [independent disk and signature checks](dev/PRERELEASE.md) first. Set `RELEASE` to the verified release directory, which contains `release.json`, `SHA256SUMS`, `guest.packages`, `tools.packages` and `inputs.json`. Obtain `RELEASE_SHA256` from the separately approved release record. The source tool follows that digest through the release checksums to the inventory. It does not replace the signature check.
2. Supply the independently approved Ubuntu archive keyring and its SHA-256. An untrusted mirror must never provide its own trust anchor. Compare the signed archive identities and dates in the plan with the reviewed build inputs. Archived signatures establish provenance for a past build. They give no assurance that its packages are current or free of vulnerabilities.
3. Preserve the original Noble binary mirror layout under `ARCHIVE`. For each of `noble`, `noble-updates` and `noble-security`, keep `dists/SUITE/InRelease` and both `dists/SUITE/COMPONENT/binary-amd64/Packages.xz` indexes for `main` and `universe`. Keep the matching binary packages under `pool/`.
4. Populate `SOURCES/dists/SUITE/COMPONENT/source/Sources.xz` from the same [Ubuntu snapshot](https://snapshot.ubuntu.com/) as the pinned binary mirror. The same signed InRelease must authenticate both indexes. Each archived index must have its recorded length and SHA-256.
5. Some statically linked inputs and versioned kernel packages outlive their source index entry. Supply additional, dated source mirrors with `--historical DIRECTORY`, one per archived snapshot. Each must contain the appropriate signed `dists/SUITE/InRelease` and one or more matching `dists/SUITE/COMPONENT/source/Sources.xz` files. Historical indexes supplement exact source versions only. Do not substitute the latest kernel, libc or Go dependencies. Pin the reviewed plan again whenever the mirror set changes.

The plan includes every guest seed package, even if finalization drops files. It adds the kernel image, modules, extra modules, matching headers and EFI stub from the tools tree. The signing package and kernel implementation have independent source records. The tool resolves exact source versions and [Built-Using relationships](https://www.debian.org/doc/debian-policy/ch-relationships.html#additional-source-packages-used-to-build-the-binary-built-using), including `Static-Built-Using` when present. The entire tools tree is not shipped. Review any additional files copied from it whenever the build changes.

## Prepare the materials

From the Actrium OS source directory, with the environment variables above and an empty private work directory:

```bash
set -euo pipefail
umask 077
args=(
  --release "$RELEASE" --release-sha256 "$RELEASE_SHA256"
  --archive "$ARCHIVE" --sources "$SOURCES"
  --keyring "$KEYRING" --keyring-sha256 "$KEYRING_SHA256"
)
# Append each additional source mirror in a stable order if required.
# args+=(--historical "$EARLIER_MIRROR")
python3 -IB dev/distro_sources.py plan "${args[@]}" > "$WORK/plan.json"
sha256sum "$WORK/plan.json"
```

The plan reports the required binary packages, precise source versions, relative paths, sizes, SHA-256 values and total source bytes. A nonempty `missing` array makes the command fail. Only use an incomplete plan to identify missing indexes. Review the complete plan independently and store its approved digest in `PLAN_SHA256`. Use a separate trusted acquisition process to fetch each entry in `files` from the appropriate snapshot and place it at `SOURCES/<path>`. Preserve the complete `.dsc`, upstream and packaging file set. Do not unpack upstream archives into the checkout.

```bash
python3 -IB dev/distro_sources.py export "${args[@]}" \
  --plan-sha256 "$PLAN_SHA256" --output "$WORK/materials"
(cd "$WORK/materials" && sha256sum --check --strict SHA256SUMS)
```

Export recomputes the approved plan, verifies all selected binary packages, and reads the package tar streams without installing the packages or executing their maintainer scripts. It compares the kernel and EFI stub with the approved boot inputs. It extracts package copyright records and common license texts, replacing simple documented aliases with regular files. It copies the exact indexed source files after checking their hashes. A missing source, unresolved copyright file, conflicting record or checksum mismatch stops export. The tool publishes the local directory only on success and refuses an existing destination.

## Distribution decision

This directory is review material. Keep it private pending all of the following checks.

- Reconcile the inventory with the final disk, initramfs, UKI, Runtime and verification archive. Include any additional components, applicable notices, local build and installation scripts, configuration and patches. Inspect any nested archives for excluded data and review recipients' rights before distributing them. Preserve license-required source material and notices intact. If any publication constraint conflicts with this requirement, hold the affected binaries.
- Review the [Canonical intellectual property policy](https://canonical.com/legal/intellectual-property-policy) for the actual distribution and branding. For a modified Ubuntu distribution, the policy addresses approval for trademark use and an alternative involving removal and replacement of trademarks and rebuilding binaries from source. Consider the separate open source licenses of individual packages. Renaming a disk or adding an attribution file is insufficient to conclude that distribution is authorized.
- Apply each package's own terms. For a downloadable binary, plan equivalent access to complete corresponding source where required under [GPLv2 §3](https://spdx.org/licenses/GPL-2.0-only.html) and [GPLv3 §6](https://spdx.org/licenses/GPL-3.0-only.html). Check additional requirements such as installation information where applicable. A checksum list or a temporary mirror alone does not deliver source.
- Resolve [the remaining third-party requirements](../../THIRD_PARTY.md), including separately installed accelerator drivers, firmware, open GPU modules, Syd, vendor tools and Rust dependencies. This utility does not inspect those independent inputs. Obtain explicit release approval before distributing any image, verification archive or source set.
