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

Capture a [Cargo artifact stream](https://doc.rust-lang.org/cargo/reference/external-tools.html#json-messages)
for each invocation. Build all three `actr` profiles, the guard, Provisioner
and Collector from the same approved Nahwa checkout for the selected release.
The Collector has a separate lockfile and uses the [vendored dstack workspace](../../third_party/dstack/README.md).
Fetch both sets of locked Cargo dependencies before entering the offline builder.
The OCI Supervisor comes from the public SDK commit in
[runtime.toml](runtime.toml). The embedded Hyper Runtime, Agent and
Launcher share the same executable name. Install each before the next
invocation. Combining profiles or enabling developer features fails review.

Use an unprivileged account on Ubuntu 24.04 x86-64 with a pinned Rust
toolchain, GCC, G++, pkg-config, protoc and matching development headers.
Use native builds without a default Cargo target override. Apply reviewed
path remapping to both Rust and native compilation. Retain the complete
toolchain and linker configuration privately.

| Variable | Input |
| --- | --- |
| `NAHWA`, `ACTRIUM` | Reviewed source directories for Nahwa and the pinned Actrium SDK. |
| `SYD` | Unpacked source for the pinned Syd crate with its Cargo lock. |
| `SYD_NATIVE` | Approved prefix with `include/`, `lib/pkgconfig/libseccomp.pc`, the linker name and matching shared library under `lib/`. |
| `CARGO_TARGET_DIR` | Absolute path to a private target cache for this architecture and toolchain. Serialize jobs that write the same executable. |
| `RECORDS`, `TOOLS` | Two new directories outside all source trees. Keep compiler records separate from executable inputs. |

Verify the [native library inputs](#independently-approved-supplements)
and the offline dependency caches first.

```bash
set -euo pipefail
umask 077
export LC_ALL=C CC=gcc CXX=g++
export CARGO_TARGET_DIR
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=gcc
test -n "$CARGO_TARGET_DIR"
test "$(uname -s)" = Linux
test "$(gcc -dumpmachine)" = x86_64-linux-gnu
rustc -Vv | grep -Fx 'host: x86_64-unknown-linux-gnu'
gcc -dumpfullversion
getconf GNU_LIBC_VERSION
mkdir -m 0700 "$RECORDS" "$TOOLS"
cd "$NAHWA"
python3 -IB scripts/sdk_source.py

cd "$ACTRIUM"
cargo build --frozen --release --message-format=json -p actr-hyper \
  --no-default-features --features oci-engine --bin actr-oci-supervisor \
  >"$RECORDS/supervisor.jsonl"
install -m 0755 "$CARGO_TARGET_DIR/release/actr-oci-supervisor" "$TOOLS/"

cd "$NAHWA"
cargo build --frozen --release --message-format=json \
  --manifest-path crates/nahwa-collector/Cargo.toml --bin nahwa-collector \
  >"$RECORDS/collector.jsonl"
install -m 0750 "$CARGO_TARGET_DIR/release/nahwa-collector" "$TOOLS/"
cargo build --frozen --release --message-format=json \
  -p nahwa-provision --bin nahwa-provision >"$RECORDS/provision.jsonl"
install -m 0700 "$CARGO_TARGET_DIR/release/nahwa-provision" "$TOOLS/"
"$TOOLS/nahwa-provision" version

for role in runtime agent launcher; do
  cargo build --frozen --release --message-format=json -p nahwa-runtime \
    --bin actr --no-default-features --features "$role" >"$RECORDS/$role.jsonl"
  case "$role" in
    runtime)  path=actr           mode=0755 ;;
    agent)    path=actr-agent     mode=0750 ;;
    launcher) path=actr-launcher  mode=0700 ;;
  esac
  install -m "$mode" "$CARGO_TARGET_DIR/release/actr" "$TOOLS/$path"
  "$TOOLS/$path" version
done
cargo build --frozen --release --message-format=json -p nahwa-runtime \
  --bin jit-guard --no-default-features --features launcher >"$RECORDS/guard.jsonl"
install -m 0755 "$CARGO_TARGET_DIR/release/jit-guard" "$TOOLS/"

(
  cd "$SYD"
  export PKG_CONFIG_PATH="$SYD_NATIVE/lib/pkgconfig"
  export LIBRARY_PATH="$SYD_NATIVE/lib" C_INCLUDE_PATH="$SYD_NATIVE/include"
  pkg-config --atleast-version=2.6.0 libseccomp
  test "$(pkg-config --variable=libdir libseccomp)" = "$SYD_NATIVE/lib"
  cargo build --frozen --release --message-format=json --no-default-features \
    --features oci,log --bin syd-oci >"$RECORDS/syd.jsonl"
  install -m 0755 "$CARGO_TARGET_DIR/release/syd-oci" "$TOOLS/"
  install -m 0644 "$SYD_NATIVE/lib/libseccomp.so.2" "$TOOLS/libseccomp.so.2"
)
```

A separate `guard.jsonl` records the guard in this recipe. Alternatively,
add `--bin jit-guard` to the launcher invocation only, retain both installed
outputs and omit the separate guard record. Keep the Provisioner in its
own `provision.jsonl` job. The workstation CLI and appraisal library stay
outside the image. Follow the [ABI checks](dev/README.md#prepared-components)
before approving the nine pins.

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

- Prepare the audited public `actrium.tar.gz` with `git archive --format=tar.gz`
  and an `actrium/` prefix at the pinned SDK commit. Include the root license,
  top-level Cargo files, `THIRD_PARTY_NOTICES.md`, `crates`, `contracts`, `tools`,
  the public `actr-cli` host parser and any other required inputs. The tool
  checks the commit marker and selected required members and rejects links.
- Review the six dstack crates in the Nahwa checkout. The inventory records
  the upstream revision, original subtree ID and local file hashes. Preparation
  copies the checked subset to `projects/third_party/dstack/` and its license
  and attribution records to `notices/dstack/`. The [source lock](sources.toml)
  covers the local workspace adjustments as well as the upstream library code.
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
"libseccomp.LGPL" = "<digest>"
# Add native records, source parts, supplemental notices and patches.
```

```bash
python3 -IB "$tool" prepare "${common[@]}" --inputs "$RELEASE/inputs.json" \
  --materials "$MATERIALS" --approval-sha256 "$APPROVAL_SHA256" \
  --output "$WORK/private-review"
```

The result contains four locks, selected crate archives and notices,
the approved SDK archive, vendored dstack sources, recipes, source parts
and binary digests. The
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
