# Actrium OS builder inputs and qualification

For routine operation use the [single build and verification entry point](PRERELEASE.md).
The instructions here prepare trusted inputs for Actrium OS
`0.1.0-rc.1` and describe the checks that still need hardware.
Never attach a development disk, shell
key, test fixture or enrollment token to a release.

## Boot contract

UEFI starts the signed UKI. [Early userspace](init) validates boot
parameters and partition selection, then mounts both read-only
dm-verity filesystems. It checks the detached Actrium Runtime signature
and its expected manifest digest before switching to systemd.
`ACTRIUM_VERITY_OK` identifies this transition. A second marker,
`ACTRIUM_OS_READY prerelease admission=none`, indicates the image's
local checks completed. Neither marker establishes workload admission.

## Build on a Linux worker

Use a dedicated Ubuntu 24.04 x86-64 worker with Python 3.11 or later,
APT, the Ubuntu archive keyring, systemd, user and mount namespaces,
Bubblewrap, binutils, patchelf, kmod, zstd, squashfs-tools, cryptsetup,
cpio, GPT and FAT inspection tools, util-linux, OpenSSL 3 and
sbsigntool. The pinned tools tree supplies matching kernel assets,
systemd-repart, filesystem formatters, ukify and its signing tools.
The isolated QEMU suite uses QEMU x86-64, qemu-img, virt-fw-vars and a
matching pair of 4 MiB OVMF firmware and variable templates.

Prepare binaries as a non-root build user and remap build paths.
Use a controlled privileged builder for namespaces, image assembly
and readback. No guest kernel installation, host boot change or
accelerator lease is part of this build.

### Acquire or reuse the seed

Check the [mkosi version and revision](../runtime.toml). Keep a clean,
read-only copy of that source tree. Set `MKOSI_SOURCE` to its root and
`NAHWA` to the corresponding source checkout. The seed and module
commands need new output directories. Skip either step when the
corresponding approved inputs are already available.

```bash
set -euo pipefail
umask 077
export PATH="$MKOSI_SOURCE/bin:$PATH" PYTHONDONTWRITEBYTECODE=1
dev="$NAHWA/images/actrium-os/dev"
python3 -B "$dev/../check-mkosi.py"
bash "$dev/seed.sh" "$SEED" "$SNAPSHOT_SANDBOX"
bash "$dev/build-modules.sh" "$SEED/config/mkosi.tools" \
  "$OPEN_MODULE_SOURCE" "$MODULES"
```

The optional sandbox argument points to a reviewed snapshot mirror
configuration and keyring. Keep signature verification enabled.
Use the signed Noble main and universe package sets for the guest and
tools. Acquire package archives in a separate preparation step. The
one-command assembly uses the seed tar, its matching package manifest
and `config/mkosi.tools` offline.

The kernel module build uses the matching open sources and their
reviewed binary objects. It runs in an isolated namespace, checks the
version, license and kernel ABI, and leaves the installed host modules
alone. The driver root supplies the approved user-mode libraries,
utilities and firmware for that version. Keep both the disk and
`verification.tar.gz` on the builder until the
[third-party requirements](../../../THIRD_PARTY.md#actrium-os-image-and-verification-bundle)
are satisfied and redistribution has explicit authorization.

### Prepared components

Select a reviewed public Actrium revision that contains the external
OCI host interfaces consumed by this Nahwa checkout. Check the Rust
workspace locks, authenticated collector source and Runtime features.
On an offline Linux builder with the reviewed dependency caches in
place, build and check the following Rust targets.

```bash
set -euo pipefail
cd "$ACTRIUM"
cargo build --frozen --release --no-default-features \
  -p actr-hyper --bin actr-oci-supervisor --features oci-engine
cd "$NAHWA"
scripts/link-actrium.sh "$ACTRIUM"
python3 -B crates/nahwa-collector/prepare.py --source "$DSTACK_SOURCE"
cargo build --frozen --release --manifest-path crates/nahwa-collector/Cargo.toml
cargo build --frozen --release -p nahwa-asp-agent
cargo build --frozen --release -p nahwa-runtime --bin actr \
  --no-default-features --features runtime
runtime="${CARGO_TARGET_DIR:-target}/release/actr"
"$runtime" version
"$runtime" oci managed-relay --help
```

The staging tools directory contains **seven pinned components** plus the
separate attestation and CDI tools listed below. The pins file maps
these seven basenames to lowercase SHA-256 values.
Verify digests against independent build records. Use the default launcher
feature of the private ASP agent. The image uses one slim Runtime binary
for the version and managed relay commands. Keep the full development
CLI and operator features out of the image.

```text
actr  actr-oci-supervisor  nahwa-asp-agent  nahwa-collector
jit-guard  syd-oci  libseccomp.so.2
```

```text
nvat/usr/bin/nvattest
nvat/usr/lib/x86_64-linux-gnu/libnvat.so.2
cdi/usr/bin/nvidia-ctk
cdi/usr/bin/nvidia-cdi-hook
```

The entire tools tree also has a separate digest. Stage the private Syd
library from a reviewed build compatible with the ABI in
[runtime.toml](../runtime.toml). The image assembler rewrites the
staged Syd search path. It records post-processing hashes separately
from the input pins and checks the target loader. No wheel, model,
compiler cache, home directory, SSH key or client configuration belongs
in this tree.

### Sign and verify

Follow [the prerelease guide](PRERELEASE.md) to prepare external keys,
approve the input digests and run the build. Each run writes to fresh
private directories. Local export uses a verified snapshot and an
allowlist of artifacts. A nonzero exit leaves the run unqualified.

### Compact delivery and rebuilds

[Independent compact verification](PRERELEASE.md#reverify-a-download)
reconstructs and checks the omitted RAW image. Compare two clean builds
with separate working directories before promotion. Review exact unsigned
payloads, module sources, roots, tool inventories, embedded sections and
partition bytes. Separate changes to external signatures and enrolled
firmware state from changes to the measured payload. A matching rebuild
alone has no effect on Loran policy.

## Disposable boots

The one-command path runs QEMU under a dedicated unprivileged identity.
Every boot uses `-nic none`. The harness has no port forwarding, operator
login or option to attach an arbitrary disk. The duplicate-label case
creates its own temporary image. All other cases use only the OS and
firmware drives. The harness reads the serial console and shuts down
successful boots through a private QMP socket. Temporary firmware
variables contain the independently pinned certificate and stay outside
the delivery.

The secure boot cases cover NVMe and VirtIO. The rejection suite corrupts
the UKI, root data, Runtime data and hash tree, hides a partition and
duplicates a root label. Direct-kernel cases separately exercise a bad
digest, offset, duplicate parameters and a broken Runtime signature.
The harness checks where the failure occurs. A generic timeout or
unrelated emulator error cannot satisfy the gate.

## Live userland test

Use the extracted root and Runtime only on a separately authorized host.
Check the target ABI, isolated OCI extraction and device access before
and after a grant. The signed workload supplies its interpreter, libraries,
toolchain and model files. Disable downloads and host environment mounts.
Confirm that the sandbox uses the authorized driver files and private
nodes. Revoke the admission, drain the cgroup and confirm that no
workload device node or worker survives.

A userspace check describes the running host kernel. The native image
still requires independent acceptance. Hardware tests must use the
authenticated launcher's device grant and the signed workload's own
userspace. Keep any local diagnostics separate from image assembly.

### Evidence

Keep diagnostics on the operator machine. Build `nahwa-runtime` with
`--no-default-features --features operator` in a separate Cargo target
directory so it cannot replace the image's `actr` binary.

| Operator command | Scope |
| --- | --- |
| `actr confidential evidence inspect` | Check framing and expected digests. |
| `actr confidential evidence verify` | Verify hardware evidence using the operator's trusted inputs. |
| `actr confidential evidence audit` | Check signed projections and their links. |

These diagnostics issue no authorization. Keep raw evidence and device
identifiers outside the release. Loran Verifier loads the appraisal
library and issues the sole live decision.

## Native cutover gate

1. Provision a new UEFI canary with the approved firmware, disk and
   public keys. Keep existing guests and data disks untouched.
2. Confirm Secure Boot, exact boot parameters, kernel, both integrity
   mappings and service checks on the console. The image has no
   management login. If an independent provisioning mechanism is
   available, it can run the [read-only local diagnostic](check-native.sh)
   inside the idle canary with four trusted arguments in order. Supply
   the signed OS root hash, signed Runtime root hash, expected device
   name and expected driver version. The script changes no service
   state and grants no access.
3. Establish trusted networking and time through a separately reviewed
   provisioning channel. Approve new CPU boot measurements. Re-enroll
   with fresh device and application identities.
4. Verify fresh CPU evidence, event-log replay and GPU evidence on the
   new host. Require the matching driver, protected device mode and
   exclusive lease. Record hardware observations and warnings exactly.
5. Repeat the full signed workload and Front lifecycle, including
   cancellation, renewal, revocation and cleanup. Follow the
   [qualification gates](../BUILD.md#5-implementation-milestones-and-stop-conditions).
