# Building Actrium OS with Ubuntu and mkosi

The [operator guide](dev/PRERELEASE.md) describes the supported
`./actrium-os build --config "$BUILD_CONFIG"` and
`./actrium-os verify --config "$VERIFY_CONFIG"` commands.
Use [runtime.toml](runtime.toml) as the reviewed build contract.
The output is an unenrolled UEFI candidate for a separate canary.
Actrium OS `0.1.0-alpha.34` embeds Runtime `0.1.0-alpha.34`. The Runtime
has its own signed manifest and integrity mapping. The complete OS disk
is the only upgrade unit. Native acceptance remains open. Reviewed source
may be public. The executable artifacts remain private development inputs.

## 1. Select the build

### Choosing the base image

Use Ubuntu 24.04 LTS (Noble), x86-64, mkosi 26 and the matching systemd
255 tools. The first confidential configuration targets TDX with a
single directly assigned GPU. The standard Ubuntu guest is a useful
control for determining whether the platform supports the hardware.
A custom UKI, firmware trust, disk format and boot topology need their
own validation. Keep the existing guest and its disks intact.

[Phase 1](../../docs/qualification.md#phase-1-end-to-end-remote-attestation) exercises
the trusted service on an already booted system.
[Phase 2](../../docs/qualification.md#phase-2-actrium-os-migration) qualifies this image. A
standard guest boot, a custom UEFI disk and a direct kernel launch each
measure different inputs. Keep their reference sets separate.

### Upstream decisions

The [dstack OS implementation](https://github.com/Dstack-TEE/dstack/tree/v0.6.8/os)
informs the pinned tools tree, component isolation, reproducible payloads
and measured root contract. Actrium supplies its own Runtime, launcher,
enrollment and verifier. The image requires neither Compose nor a Docker
daemon. Future direct-boot or alternative TEE profiles need separate
firmware and measurement contracts. They are outside this UEFI release.

## 2. Inspect or build the Ubuntu seed

Use a trusted x86-64 Linux builder. Follow the
[preparation procedure](dev/README.md#build-on-a-linux-worker) to acquire
or reuse the reviewed inputs. The guest and tools profiles share the
Ubuntu snapshot in [mkosi.conf](mkosi/mkosi.conf) and
[mkosi.tools.conf](mkosi/mkosi.tools.conf). Keep APT signature checks
enabled and authenticate the package indexes before reuse. The seed tar
and tools tree are intermediate build inputs. They contain no approved
hardware reference.

### Reproducible inputs

Pin the following together in the private build record.

* The mkosi source revision, configuration, target architecture, Ubuntu
  snapshot, package manifests, source epoch, kernel and matching module
  sources, headers and build tools.
* The approved Actrium and Nahwa source revisions, dependency locks,
  toolchain, CPU target, linker inputs, Runtime features and remapping
  of build paths.
* Reviewed binaries and libraries, driver files and firmware, QEMU tools,
  OVMF firmware, public verification material and the security profile.

Reuse an existing cache only after checking these inputs. A fresh path
for each output prevents a stale image, key or success marker from
satisfying a new run. Keep caches, site configuration, signing keys and
packaging outputs disjoint. Never import a builder home or a whole
running system into the guest.

## 3. Image build pipeline

| Operation | Tool and contract |
| --- | --- |
| Base and tools | mkosi resolves the Ubuntu guest and tools package sets against the same snapshot and records the package inventories. |
| Guest customization | The [offline assembly project](mkosi/assembly/) selects the prerelease configuration, applies the reviewed guest tree and runs the mkosi finalization hook. Only target files belong in the output directory. |
| Launch inputs | The builder verifies [nine component pins](dev/README.md#prepared-components), module compatibility and target ELF resolution. The target loader checks the Runtime, Agent and Launcher profiles before sealing. |
| Sealing | The assembler creates two SquashFS payloads, computes independent verity roots, signs the Runtime manifest and places the two roots and Runtime commitment in early userspace. |
| UEFI | The matching tools tree runs `ukify build` without UKI signing. The signed release pins the PE measurement and the pinned kernel, initramfs, command line and OS identity. |
| Disk | `systemd-repart` consumes [declarative partition definitions](mkosi/repart.d/). It creates the GPT and EFI System Partition and copies the presealed data partitions. The only target is a new regular image file. |
| Delivery | `qemu-img` converts the sparse RAW to a stand-alone QCOW2. The builder signs the release manifest, independently reads the disk back, runs 11 baseline cases and 12 provisioning boots, then exports the approved files locally. |

### Kernel and firmware

Sign and validate the guest modules against the selected kernel ABI.
Check the early block drivers, device mapper, dm-verity, SHA-256,
SquashFS, Zstd and entropy sources before sealing the initramfs.
Check namespaces, cgroup v2 controllers, seccomp, Landlock, the TEE
report interface, event log and GPU driver on the native candidate.
Never install guest modules into the builder or change its boot order.

### Runtime and sandbox

The OS contains separate `actr` builds for the `agent` and `launcher`
profiles, the Provisioner, Collector, OCI Supervisor, JIT guard, Syd and
its private library. mkosi assigns the Agent binary to `root:asp-agent`
with mode `0750` and restricts the Launcher and Provisioner to `root:root`
with mode `0700`. The signed release binds executable digests, paths,
the role probe, network gates and unit templates via `inputs.json`.
The embedded Runtime contains
`bin/actr` built from `nahwa-runtime` with only the `runtime` feature.
The same executable supplies `actr version` and `actr oci managed-relay`.
Build the three profiles from the same approved checkout against the SDK
revision in [runtime.toml](runtime.toml). Check the Hyper version and
revision reported by the Runtime against the release and input manifests.
A change to the Runtime, Agent or Launcher requires a new complete image,
a new UKI and an approved measurement baseline. Never replace a
single executable on the service volume to perform an upgrade.

The image includes the x86-64 ELF interpreter and libraries for isolated
unpack. Syd uses a reviewed private libseccomp at
`/opt/actr/lib/libseccomp.so.2`. Retain the distribution library for the
rest of the system. Resolve both the target loader and the restricted
Bubblewrap view. Test capabilities, resource limits, lease expiry,
revocation and cleanup on an enrolled canary.

### GPU extension

The guest carries the reviewed kernel and user-mode driver pair, firmware,
CDI tools and attestation client. Generate device-specific CDI data after
boot. Reject unexpected devices, hooks and driver mappings. The signed
workload supplies its application runtime and models, including any
Python interpreter, CUDA user-space runtime and compilers. The OS image
contains no package-signing key, user credentials or inference service.

## 4. Assemble the measured release

### Filesystems and startup

The GPT disk uses 512-byte sectors. The builder adds 2 MiB to the sum
of four 4096-byte-aligned payload lengths for the GPT ends, rounds up
to a whole GiB and applies a 64 GiB floor. The current builder caps the
disk at 512 GiB. Workload delivery has separate [limits](../../docs/rust-migration.md#resource-contract)
of 128 GiB per archive and 256 GiB for expanded OCI layers. The verifier
recalculates the capacity from the signed partition lengths and compares
it with the RAW file and QCOW2 header.

The first partition is a 128 MiB EFI System Partition containing
`EFI/BOOT/BOOTX64.EFI`.
The following three partitions carry the separate Runtime filesystem,
its hash tree and the root filesystem with its appended hash tree.
The signed inventory records the actual starts, lengths, ends and source
digests. Verification reads these ranges from the final disk.

[Early userspace](dev/init) requires unique partition labels on the same
disk, checks sizes and offsets, and opens both dm-verity mappings. Both
use SHA-256, format 1, 4096-byte blocks and fixed public salts. The root
hash starts after the padded OS payload. The Runtime hash starts at
offset zero on its own partition. Both filesystems mount read-only.
Invalid parameters, duplicate labels, bad signatures or damaged data
stop the boot. The early boot path has no recovery shell.

### Authorized first boot

After the immutable OS and Runtime checks, `actrium-check.service` checks
role separation, device prerequisites and offline defaults.
`actrium-h20.service` is conditional on the TDX device.
`actrium-provision.service` requires the local check and runs after the
hardware probe. Without media, the guest stays offline. With external
authorization the Rust provisioner verifies the release authority's
delegation and the operator's signed seed before inspecting optional
storage. Only `enroll` can open the volatile network gate. Workload-capable
enrollment requires TDX and a successful accelerator check. Limited
registration conveys no hardware qualification. `prepare` runs offline,
including in QEMU. Neither mode grants application admission.

An absent, uninitialized, occupied or undersized volume cannot block
registration with valid credentials. The Agent then uses volatile state
under `/run/actrium/registration`, reports zero storage and cannot request
workload launches. The broker remains stopped. Deployment requires a
user-authorized volume. A missing service archive can be fetched from
ACTR Package. Both cached and downloaded bytes must match the approved
deployment digest and signature before use.

The OS includes ext4 and VirtIO networking support. Networkd, its socket,
resolved and timesyncd have no automatic activation links and require a
volatile authorization marker. A signed network policy selects a single
NIC and supplies DNS and NTP settings under `/run/systemd`. Operator login
services remain disabled. See [the provisioning contract](PROVISIONING.md)
for selection, failure behavior and the separately authenticated Agent.

### Boot contract

The assembler retains a small set of format-specific operations.

* **Independent Runtime and verity.** The current initramfs expects two
  explicit roots, a colocated OS hash area, a detached Runtime hash area
  and no mutable verity superblock. The systemd 255 native verity layout
  does not encode that exact pair. `veritysetup` and the Runtime manifest
  preserve this contract across updates.
* **Measured parameters.** The UKI includes each volume's digest and
  size. An exact copy of the Runtime manifest, its signature and the
  expected manifest digest travel inside the initramfs. The guest checks
  these bytes against its Runtime trust anchor before systemd starts.
* **Independent readback.** [verify.py](dev/verify.py) validates the
  release signature and checksums, extracts the fallback UKI directly
  from the ESP, checks its PE measurement and embedded sections, verifies
  both block trees and reconstructs the filesystems. The signed release
  binds the QCOW2 SHA-256, virtual size, GPT metadata and four complete
  partition digests. The verifier checks the protective MBR, both GPT
  headers and entry arrays, exact extents and zero-filled gaps. It skips
  sparse holes and reads every allocated extent in unused space. When
  the original RAW is present, the verifier compares it directly with
  the authenticated QCOW2. No whole-disk RAW hash is required.
* **Transport and faults.** The QCOW2 converter, publication checks and
  isolated QEMU fault cases exercise the delivered bytes. Native image
  assembly alone cannot establish a reproducible transport, absence of
  credentials or failure at each intended boot stage.

### Measurement and publication

Approve firmware and [boot measurements](../../docs/measured-boot.md) independently.
Authenticate the expected release digest and Ed25519 public key through a
separate trusted channel. A public key included in a download cannot establish
trust by itself.

[Export](dev/export.py) verifies a private snapshot of the named files.
It reconstructs the disk once from that QCOW2, checks the provision
operator against the extracted root, and checks the final QCOW2 and
each verification archive member against the snapshot before publication. It excludes RAW, logs, QEMU variable
stores, evidence, private marker lists, credentials, development
fixtures and build caches. The three [local candidate files](dev/PRERELEASE.md#release-assets)
remain on the builder.

Before any redistribution, obtain explicit approval and complete the
[third-party review](../../THIRD_PARTY.md#actrium-os-image-and-verification-bundle)
for the final contents, including driver terms, notices and corresponding
source obligations for GPL components. This gate applies to the disk
and to `verification.tar.gz` independently, including distribution via a
private repository. A new host collects fresh TDX and accelerator
evidence. Only Loran Verifier can make a live decision.

## 5. Implementation milestones and stop conditions

| Gate | Required evidence |
| --- | --- |
| G0 · Configuration | Pinned mkosi and Ubuntu snapshot, matching package and build-tool inventories, rejected input substitutions. |
| G1 · Staging | Reviewed binary digests, driver ABI, target loader checks, separate Runtime, locked identities and credential exclusions. |
| G2 · Isolated boot | Independent disk readback and the [QEMU matrix](dev/README.md#disposable-boots). Verify offline preparation, restart, unavailable storage and unchanged disks for rejected or unusable fixtures on new builds. No real enrollment or inference occurs. |
| G3 · Native CVM | A new candidate boot, externally approved firmware and measurements, fresh enrollment and authenticated CPU evidence. Reject earlier credentials and references. |
| G4 · Native accelerator | Verified device assignment, CUDA, lease fencing and a complete signed workload through ASP. Check readiness without a client, then verify encrypted inference from a separately authenticated caller. Repeat renewal, cancellation, revocation and teardown. |
| G5 · Promotion | Independent clean rebuild comparison, approved OS and Runtime pair, tested revocation and rollback, license review and explicit distribution approval. |

Run the release pipeline on a dedicated builder with the reviewed
inputs. Keep the image as a prerelease while native gates remain open.
A userspace test on an existing machine can qualify libraries and
confinement there. Its evidence still belongs to the original boot.
