# Rust and sandbox source review

Use [rust_sources.py](dev/rust_sources.py) to prepare private review materials
for the image and its verification archive. Keep both artifacts restricted
until the [third-party requirements](../../THIRD_PARTY.md) and the independent
privacy review are complete. The tool cannot authorize distribution.

## Capture the actual build

Use the commits in [runtime.toml](runtime.toml), the corresponding workspace
locks, an isolated builder and checksum-verified caches. Check each local
path dependency against its approved tree. Exclude local replacements,
unreviewed patches and machine configuration. Keep build messages under
a private directory outside Git. They may contain personal paths and
diagnostics. Supply absolute paths to real directories without symlinks.

Capture the [Cargo artifact stream](https://doc.rust-lang.org/cargo/reference/external-tools.html#json-messages)
for each release build. The jobs below illustrate the target selection.
Preserve the actual build flags, feature unification, tooling and profile.
If agent and Runtime are built together, use the joint message record for
both files. A separately built guard can have its own `guard.jsonl`.

```bash
set -euo pipefail
umask 077
mkdir -m 0700 "$RECORDS"
cd "$ACTRIUM"
cargo build --frozen --release --message-format=json -p actr-hyper \
  --no-default-features --features oci-engine --bin actr-oci-supervisor \
  >"$RECORDS/supervisor.jsonl"

cd "$NAHWA"
scripts/link-actrium.sh "$ACTRIUM"
python3 -B crates/nahwa-collector/prepare.py --source "$DSTACK"
cargo build --frozen --release --message-format=json \
  --manifest-path crates/nahwa-collector/Cargo.toml >"$RECORDS/collector.jsonl"
cargo build --frozen --release --message-format=json -p nahwa-asp-agent \
  --bins >"$RECORDS/agent.jsonl"
cargo build --frozen --release --message-format=json -p nahwa-runtime \
  --bin actr --no-default-features --features runtime >"$RECORDS/runtime.jsonl"

cd "$SYD"
cargo build --frozen --release --message-format=json --no-default-features \
  --features oci,log --bin syd-oci >"$RECORDS/syd.jsonl"
```

Build from the unmodified [Syd source package](https://docs.rs/crate/syd/3.60.0)
and its embedded lock. Verify its digest against a trusted crates.io index.
Record the private native include and link directories, pkg-config settings
and compiler path remapping in the build recipe. Record the RPATH change
made by [stage.py](dev/stage.py) using `patchelf --set-rpath /opt/actr/lib`,
the tool version, date and before and after digests. Confirm the effective
loader path inside the verified image. This library is separate from the
distribution's system copy of libseccomp.

## Inventory

Use Python 3.11 or newer. Set `CACHE` to the exact crates.io archive directory
containing the compressed `.crate` files. Keep `WORK` outside every checkout
and cache, owned by the invoking user and mode 0700.

```bash
common=(--nahwa "$NAHWA" --actrium "$ACTRIUM" --cache "$CACHE" \
        --records "$RECORDS" --syd-sha256 "$SYD_SHA256")
tool="$NAHWA/images/actrium-os/dev/rust_sources.py"
python3 -IB "$tool" inspect "${common[@]}" >"$WORK/inventory.json"
sha256sum "$WORK/inventory.json"
```

Inventory matches observed compiler artifacts and build dependencies to the
corresponding locks. Unsupported registries and Git dependencies fail closed.
Only selected package archives are read. The tool checks their SHA-256 and
examines bounded regular tar members without extraction. Cross-check actual
executables against the input pins and independently replay the recipe.
A compiler message stream is not a provenance attestation.

An older Syd build can use `inspect --syd-deps "$SYD_TARGET/release/deps"`
for a provisional inventory. This fallback cannot qualify a release.
Rebuild with complete Cargo messages before preparation.

## Independently approved supplements

Place the following materials in a private flat directory `MATERIALS`.

- Prepare audited public `actrium.tar.gz` and `dstack.tar.gz` from the
  pinned commits with `git archive --format=tar.gz` and the respective
  `actrium/` and `dstack/` prefixes. Preserve the appropriate root license
  files, notices, workspaces, dependencies and builder inputs. Include the
  Actrium top-level Cargo files, `THIRD_PARTY_NOTICES.md`, `crates`, `contracts`,
  `tools` and any other required inputs. Include dstack's
  [root license](https://github.com/Dstack-TEE/dstack/blob/5c93a28b3ee73f0da5c74686d4d80425afcf78bf/LICENSE)
  and its `dstack` workspace. Review differing workspace and file-level
  notices. Check coverage against approved Git trees. The tool checks
  commit markers and selected required members and rejects links.
- Provide `BUILD.md`, `build.sh` and each patch in order with names like
  `0001-link-settings.patch`. Specify exact compiler, linker, versions,
  flags, source origins, build, modification, relinking, packaging and
  installation instructions. Use portable paths. The tool never executes
  these files.
- Provide `<name>-<version>.NOTICE` for each item in `needs_notices`.
  Verify notices against source and the publisher's applicable terms.
  Check vendored code, assets, generated code, license exceptions and
  referenced license files independently. Automatic filename detection
  can miss required notices.
- Identify the private Syd runtime library and development headers
  separately. Verify both against authenticated binary packages or
  preserve their exact custom builds. Include `libseccomp.LGPL`, each
  `libseccomp_<version>.copyright`, the independently authenticated
  `libseccomp_<version>.dsc` and all checksummed parts. The helper supports
  quilt source packages with original and Debian tarballs and an optional
  original archive signature. It checks sizes and hashes inside the pinned
  descriptor. Verify archive trust and signatures separately. A different
  packaging format or unknown origin requires further review.

Create `approval.toml` outside Git. Pin every required supplemental filename
under `[materials]`. The abbreviated example omits actual package names
and hashes. Supply the final approval digest over an independent channel.

```toml
inventory_sha256 = "<digest of the exact inspect output>"
inputs_sha256 = "<digest of the verified release inputs.json>"
nahwa_revision = "<reviewed 40-character source revision>"
runtime_version = "<source version for the private runtime library>"
headers_version = "<source version for development headers>"
patches = []
[materials]
"BUILD.md" = "<digest>"
"build.sh" = "<digest>"
"actrium.tar.gz" = "<digest>"
"dstack.tar.gz" = "<digest>"
"libseccomp.LGPL" = "<digest>"
# Add native records, source parts, supplemental notices and patches.
```

```bash
python3 -IB "$tool" prepare "${common[@]}" --inputs "$RELEASE/inputs.json" \
  --materials "$MATERIALS" --approval-sha256 "$APPROVAL_SHA256" \
  --output "$WORK/private-review"
```

The result contains four locks, selected crate archives and notices,
approved public archives, recipes, source parts and binary digests. The
tool omits raw build reports, local checkouts, home directories and
registry configuration. Inspect all nested archives separately. Public
dependencies may contain test data, credentials used in fixtures and
other material outside publication policy. Never strip required notices
or source files to bypass restrictions. Resolve conflicts before release.

## Release decision

Review [GPLv3 sections 1, 5 and 6](https://spdx.org/licenses/GPL-3.0-only.html)
for Syd, including corresponding source, scripts, modification notices
and any applicable installation information. For a downloadable release
under section 6(d), provide equivalent access to corresponding source at
no additional charge and identify it alongside the binaries. Check
[libseccomp's own terms](https://github.com/seccomp/libseccomp/blob/v2.6.0/LICENSE)
and [LGPL 2.1](https://spdx.org/licenses/LGPL-2.1-only.html) against each package.
Review relinking and use of an interface-compatible modified shared library
on an immutable signed system. Never distribute production signing credentials.

Supply the reviewed matching Nahwa source and assembly scripts separately
once authorized for the intended audience. Review licenses for the Rust
standard library, additional native dependencies, OS packages, firmware
and drivers. Rebuild offline from the proposed materials and check all
release assets independently. No automatic approval or upload occurs.
