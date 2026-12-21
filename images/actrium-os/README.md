# Actrium OS

Actrium OS **0.1.0-alpha.34** is an x86-64 Ubuntu 24.04 LTS guest for a confidential VM. Its
**unenrolled prerelease** boots through an unsigned Unified Kernel Image
(UKI) and verifies separate OS and Actrium Runtime filesystems. It has no
administrative login, service assignment, model, device lease or preloaded
enrollment. It carries the **0.1.0-alpha.34** Hyper Runtime on a separate
read-only partition. Replace the entire signed OS release to upgrade any
of these components. Native confidential boot still needs qualification on a
new canary.

**Source and binary scope.** Reviewed source can be public. The binary
candidate is for private development only. Keep both the disk and the executable
verification archive on the builder until their
[third-party requirements](../../THIRD_PARTY.md#actrium-os-image-and-verification-bundle)
have been satisfied and redistribution has explicit approval.

From this directory on a prepared Linux builder, run one command with
reviewed inputs and external signing material.

```sh
./actrium-os build --config "$BUILD_CONFIG"
```

For an existing signed release, use independently pinned public keys and
a separate verification plan. No signing keys are required.

```sh
./actrium-os verify --config "$VERIFY_CONFIG"
```

See [the configuration and download guide](dev/PRERELEASE.md),
[builder preparation](dev/README.md), [the build design](BUILD.md)
and [the image contract](runtime.toml). The [Simplified Chinese design](../../docs/actrium-os-build.zh-CN.md)
covers the wider rollout plan.

## What ships together

| Layer | Artifact and boundary |
| --- | --- |
| Boot | The EFI fallback loader carries the kernel, initramfs, OS identity and authenticated parameters for two dm-verity mappings. Pin the PE measurement from the authenticated release in the [TDX boot reference](../../docs/measured-boot.md). |
| OS | Ubuntu userspace, systemd, udev, base libraries, target kernel modules, matching accelerator driver libraries, device inventory tools and boot checks. |
| Trusted launch | A root-only provisioner, unprivileged Agent, privileged broker and workload supervisor, isolated Collector and sandbox tools. Only verified external media can initialize the service volume and request registration. |
| Actrium Runtime | An embedded read-only filesystem containing only the slim `bin/actr` with its managed Hyper relay. A separate signature binds the Runtime to this OS root. |
| Workload | Delivered separately as a signed `.actr` with its own service executable, application runtime, model index and model resources. Application Python, inference dependencies, JIT tools and weights stay outside the OS. |
| Remote trust | Loran Verifier loads the hardware appraisal library and makes the admission decision. The Realm Signer and its private keys stay outside the guest. |

## Release boundary

The repository builds an unenrolled image. No login key, administrator access,
preconfigured ASP endpoint or local package override is included. Provision
through [signed configuration](PROVISIONING.md). A separate development
environment with operator access has different measurements and must never
inherit a release approval. Rebuild the exact reviewed revision with the
external inputs in the [operator guide](dev/PRERELEASE.md).

The TDX guest starts the pinned persistence daemon only after checking the
driver and restricting device nodes. A read-only NVML probe checks the CPU
and GPU capabilities, production CC mode, readiness, disabled developer tools
and single-GPU mode. It retries initial readiness for a bounded period.
The service rechecks device ownership after initialization. Local readiness
does not issue a lease or replace Loran verification.

## Construct a complete runtime library set

Use the pinned [mkosi project](mkosi/) and reviewed program inventory.
Check each ELF interpreter, shared library, link and runtime-loaded module
against its final mount layout. The unpacker sees a narrower library
tree than the host. Syd resolves its separately pinned libseccomp.
The application receives only the device mappings and driver files
authorized for its signed workload. A library in the OS remains
unavailable in the sandbox until its mount policy exposes it.

## Service layout and startup

The boot path mounts the verified OS at `/` and the verified Runtime at
`/opt/actr/runtime`. It verifies the Runtime manifest before switching
to systemd. Three separate builds of `nahwa-runtime` use the public
`actr-cli` host parser. Each registers one role and `version`. The operator
and developer commands remain outside the guest.

| Input | Image path | Permitted service command | Process identity |
| --- | --- | --- | --- |
| `actr-agent` | `/opt/actr/agent/actr` | `actr asp-agent run` | `asp-agent` |
| `actr-launcher` | `/opt/actr/launcher/actr` | `actr confidential broker` and `actr confidential workload` in separate units | Root, with independent process lifecycles |
| `actr` | `/opt/actr/runtime/bin/actr` | `actr oci managed-relay` | `asp-service` |

The `/usr/local/bin/actr` link targets only the verified Runtime. The OCI
supervisor and Syd live in `/opt/actr/bin`, the Collector and JIT guard
in `/usr/local/libexec`. The nine [pinned components](dev/README.md#prepared-components)
include the root-only `/usr/local/libexec/nahwa-provision`. Systemd runs
its `boot` command after the local OS check. The disk carries measured
[service templates](PROVISIONING.md#service-units). Authorized enrollment
starts the Agent. The broker requires a usable, approved service volume.
There is no SSH server, interactive console login or preinstalled network
authorization.

| Attached authorization | Result |
| --- | --- |
| None | The guest stays offline and unenrolled. The service volume is untouched. |
| Signed `prepare` | The provisioner checks optional storage offline. It prepares an approved ext4 volume when available and leaves unrelated data untouched. |
| Signed `enroll` | Registration needs an approved NIC, synchronized time and valid credentials. The workload-capable path also requires an approved volume, TDX and accelerator readiness. |
| Rejected | Inspect the reported phase privately. Keep the canary isolated until the failure is resolved. |

See [provisioning a separate canary](PROVISIONING.md) for the two signatures,
the read-only configuration disk and safe volume handling. Without usable
storage the Agent uses volatile state, reports `storage_bytes=0` and
`profiles=[]` and cannot start workloads. A cold restart needs fresh
enrollment material.

Deployment requires a user-authorized volume, an approved boot reference,
authenticated networking, trusted time, release approval and a fresh
device grant. ASP supplies authenticated deployment metadata. The Agent
can fetch a missing `.actr` from [ACTR Package](PROVISIONING.md#deploy-a-signed-service)
on demand using the approved origin and CA. Every use,
including a cache hit, must match the deployment SHA-256 and pass package
signature checks. The [standalone Service integration](../../docs/serving-sessions.md) separates Service readiness from caller and session authentication. It requires a matching SDK and fresh qualification. See [Loran verification](../../docs/loran-verifier.md).

## Image acceptance

* **QEMU** covers boot mechanics, signatures, disk layout, both integrity
  mappings and damaged inputs in 11 baseline cases. A new build adds 12
  offline provisioning boots, including two on the same synthetic volume
  and six without usable storage. Public-key verification repeats the
  baseline only. QEMU never registers a pool or serves a workload.
* **Extracted userland** tests reuse the running host kernel and devices.
  Evidence collected there describes that existing boot.
* **Native qualification** requires a new confidential VM, new boot
  measurements, fresh enrollment, hardware evidence, direct device use
  and a complete workload lifecycle. Keep the release marked as a
  prerelease until these gates pass.

See [G0–G5](BUILD.md#5-implementation-milestones-and-stop-conditions)
and the [qualification checklist](../../docs/qualification.md).
