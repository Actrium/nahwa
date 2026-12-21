# Actrium OS builder inputs and qualification

For routine operation use the [single build and verification entry point](PRERELEASE.md).
The instructions here prepare trusted inputs for Actrium OS
`0.1.0-alpha.34` and describe the checks that still need hardware.
Never attach a development disk, shell
key, test fixture or enrollment token to a release.

## Boot contract

UEFI starts the unsigned UKI. [Early userspace](init) validates boot
parameters and partition selection, then mounts both read-only
dm-verity filesystems. It checks the detached Actrium Runtime signature
and its expected manifest digest before switching to systemd.
`ACTRIUM_VERITY_OK` identifies this transition. A second marker,
`ACTRIUM_OS_READY prerelease admission=none`, indicates the image's
local checks completed. The root-only `nahwa-provision boot` service
then examines read-only configuration media. With no media, expect
`ACTRIUM_PROVISIONED state=unenrolled network=off`. See the
[configuration disk procedure](../PROVISIONING.md) before first use.
None of the local markers establishes workload admission.

## Build on a Linux worker

Use a dedicated Ubuntu 24.04 x86-64 worker with Python 3.12 or later,
APT, the Ubuntu archive keyring, systemd, user and mount namespaces,
Bubblewrap, binutils, patchelf, kmod, zstd, squashfs-tools, cryptsetup,
cpio, GPT and FAT inspection tools, `sgdisk`, `mkfs.ext4`, util-linux
(including `setpriv`), OpenSSL 3. The pinned tools tree supplies matching kernel assets,
systemd-repart, filesystem formatters, ukify and GCC for the NVML probe.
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
bash "$dev/seed.sh" "$SEED" ${SNAPSHOT_SANDBOX:+"$SNAPSHOT_SANDBOX"}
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

Use the [complete Linux build and Cargo capture commands](../RUST-SOURCES.md#capture-the-actual-build)
to populate a fresh `TOOLS` directory from one reviewed Nahwa revision.
The embedded Hyper Runtime, Agent, Launcher and Provisioner in this release
are all `0.1.0-alpha.34`. Pin the Actrium SDK and dstack revisions in
[runtime.toml](../runtime.toml). Rebuild and requalify the entire OS to
upgrade any component.

| Pinned basename | Source and role | Location after assembly |
| --- | --- | --- |
| `actr` | `nahwa-runtime`, feature `runtime` | `/opt/actr/runtime/bin/actr` on the separately signed Runtime filesystem |
| `actr-agent` | `nahwa-runtime`, feature `agent` | `/opt/actr/agent/actr` |
| `actr-launcher` | `nahwa-runtime`, feature `launcher` | `/opt/actr/launcher/actr` |
| `nahwa-provision` | `nahwa-provision`, guest first boot | `/usr/local/libexec/nahwa-provision` |
| `actr-oci-supervisor` | Public `actr-hyper`, feature `oci-engine` | `/opt/actr/bin/actr-oci-supervisor` |
| `jit-guard` | `nahwa-runtime`, feature `launcher`, separate guard target | `/usr/local/libexec/jit-guard` |
| `nahwa-collector` | Collector workspace using unmodified dstack sources | `/usr/local/libexec/nahwa-collector` |
| `syd-oci` | Syd with `oci,log`, default features disabled | `/opt/actr/bin/syd-oci` |
| `libseccomp.so.2` | Approved private Syd library | `/opt/actr/lib/libseccomp.so.2` |

Use Ubuntu's native GCC linker and matching Noble headers. Check Linux
x86-64 and glibc symbol requirements against the approved seed before
assembling. Run this preflight with the same `SEED` and `TOOLS` as the
build. Preserve its output privately.

```bash
set -euo pipefail
export LC_ALL=C
python3 -B - "$SEED" "$TOOLS" <<'PY'
import hashlib, json, re, subprocess, sys
from pathlib import Path
seed, tools = map(Path, sys.argv[1:])
manifest = json.loads((seed / "out/actrium-os-oci-h20-seed.manifest").read_text())
libc, = [p["version"] for p in manifest["packages"]
         if p["name"] == "libc6" and p["architecture"] == "amd64"]
limit = tuple(map(int, re.match(r"(\d+)\.(\d+)", libc).groups()))
pins = {}
for name in ("actr", "actr-agent", "actr-launcher", "nahwa-provision",
             "actr-oci-supervisor", "jit-guard", "nahwa-collector", "syd-oci",
             "libseccomp.so.2"):
    path = tools / name
    if path.is_symlink() or not path.is_file():
        raise SystemExit("Missing regular input")
    info = subprocess.check_output(["readelf", "-WhV", path], text=True)
    versions = [tuple(map(int, v.split("."))) for v in re.findall(r"GLIBC_([0-9.]+)", info)]
    if ("X86-64" not in info or "ELF64" not in info or "GLIBC_PRIVATE" in info
            or any(v > limit for v in versions)):
        raise SystemExit("Incompatible target input")
    with path.open("rb") as stream:
        pins[name] = hashlib.file_digest(stream, "sha256").hexdigest()
print(json.dumps(pins, sort_keys=True, indent=2))
PY
```

Compare this proposed JSON mapping with independent provenance and
artifact records. Supply the nine approved lowercase SHA-256 values
as `pins`. Inspect the ELF interpreter, `NEEDED`, RPATH, GLIBCXX and
GCC symbol versions. Symbol floors alone cannot establish compatibility.
[stage.py](stage.py) resolves libraries with the target loader and runs
the role probes in an isolated namespace without capabilities. Each
role must accept its version and intended help commands, then reject
unregistered commands with the expected usage error. Guest startup
repeats the probes using the assigned identities.

Add these separately reviewed accelerator and CDI files to `TOOLS`.
Preserve their relative paths.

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

The one-command path drops the host identity with `setpriv` and runs
QEMU TCG in an isolated namespace with no capabilities, supplementary
groups or network access. Each boot uses `-nic none`, private firmware
variables and a disposable OS snapshot. The harness reads serial output
and uses a private QMP socket for ACPI shutdown. It has no login,
forwarded port or option for a host data disk.

| Path | Cases | Required result |
| --- | --- | --- |
| Build and verify | Two UEFI starts on NVMe and VirtIO | Confirm verity, local readiness and an unenrolled, offline boot. |
| Build and verify | Five UEFI rejection cases | Reject a damaged root, Runtime or Runtime hash tree, a missing Runtime partition and a duplicate root label. |
| Build and verify | Four embedded UKI fault cases | Reject an incorrect digest, offset, repeated parameter or invalid Runtime signature at the expected layer. |
| Build only | One restart scenario spanning two UEFI starts | `prepared` on a new synthetic volume, then `resumed` on the same data and configuration disks. |
| Build only | Four authorization failures | Reject a changed signature, expired grant, wrong signing authority or wrong OS root. Require `denied` and networking off. |
| Build only | Six storage cases | A missing disk, a null volume authorization, an unformatted disk, insufficient space, a changed volume identity and unrelated existing data must all yield `prepared-storage-offline`. |

Both paths run **11 baseline boots**. A new build adds **12 UEFI
starts across 11 scenarios** in [the provisioning suite](provision_probe.py).
For attached disks that
must remain untouched, check zero QMP writes and discards, unchanged
disk bytes and unchanged metadata. The fixture helper
uses the authenticated disk readback and signed inputs to derive 11 service
tool digests. On the builder it signs synthetic, offline `prepare` media
with an ephemeral delegated operator, generates a temporary CA and creates
single-partition ext4 test disks in ordinary sparse files. No private key
enters the sandbox. The probe sees read-only configuration media and,
when a data disk is required, a disposable writable copy of the selected
test volume. A verification
run needs no signing authority and skips the build-only cases.

Timeouts, missing markers and unrelated emulator failures cannot pass the
gate. These cases establish neither ASP registration nor hardware trust.
Keep logs, temporary media and all generated data private.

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
2. Confirm the [TDX boot evidence](../../../docs/measured-boot.md), exact boot parameters, kernel, both integrity
   mappings and service checks through captured boot output. The image
   has no interactive console or SSH login. An independently authorized
   diagnostic mechanism can run the [read-only local check](check-native.sh)
   inside the idle canary with four trusted arguments in order. Supply
   the signed OS root hash, signed Runtime root hash, expected device
   name and expected driver version. The script changes no service
   state and grants no access.
3. Follow the [signed media procedure](../PROVISIONING.md). Use separate
   authorizations for offline preparation and online enrollment, plus an
   independently trusted clock. Confirm registration with unavailable
   storage reports zero capacity and cannot schedule work. Use fresh
   credentials and a user-authorized volume for workload qualification.
   Check the pool identity and approve the new CPU boot measurements.
4. Verify fresh CPU evidence, event-log replay and GPU evidence on the
   new host. Require the matching driver, protected device mode and
   exclusive lease. Record hardware observations and warnings exactly.
5. Verify Service readiness before connecting a caller. Then establish an authorized session over Hyper. Check an ACTR
   Package cache miss, a verified cache hit and rejection of tampered
   bytes. Exercise cancellation, renewal, revocation and cleanup. Follow the
   [qualification gates](../BUILD.md#5-implementation-milestones-and-stop-conditions).
