# Nahwa architecture

Nahwa uses selected Rust libraries from dstack and preserves Actrium's own workload and identity boundaries. The first hardware profile targets TDX and one exclusive confidential accelerator. A signed OCI Service defines the workload. The paired Realm integration requires a matching public SDK revision and separate qualification. Actrium OS packages the trusted execution environment for a separately booted native canary. [Attestation](loran-verifier.md) · [Qualification sequence](qualification.md#work-sequence)

## Execution and trust boundaries

```mermaid
flowchart TB
  ASP["Loran ASP · assignment and lease"]
  I["Realm Issuer"]
  C["Signed read-only configuration"]
  P["Approved ACTR Package origin"]
  subgraph V["Verifier trust domain"]
    L["Loran Verifier · default-v1 decision"]
    A["Injected Nahwa Rust appraiser"]
    S["Realm Signer"]
    L <-->|"typed provider call"| A
    L --> S
  end
  subgraph T["CVM · trusted launch domain"]
    B["Rust provisioner"]
    N["actr asp-agent run"]
    B -->|"enrollment scope and storage eligibility"| N
    W["Trusted launcher and collector"]
    O["Supervisor · rootless Syd OCI"]
    H["Measured actr Runtime · Hyper"]
    G["OCI Guest · bundled userspace"]
    M["Verified local ZIP64 archive"]
    N -->|"storage enabled and assignment authenticated"| W
    N -->|"verify cached or fetched archive"| M
    M --> W
    W -->|"read-only admitted model view"| G
    W --> O
    O --> G
    H <-->|"authenticated OCI IPC"| G
  end
  F["Browser · authenticated Front"]
  I -->|"signed application selection"| F
  D["Exclusive accelerator"]
  C --> B
  ASP --> N
  P -->|"authorized cache miss"| N
  W <-->|"signed challenges and evidence"| L
  H <--> I
  H -->|"current Actor proof"| W
  W -->|"runtime admission and revocation"| H
  H <-->|"signed RPC authorization"| L
  F <-->|"signed RPC authorization"| L
  F <-->|"encrypted peer RPC"| H
  G -->|"private devices and approved driver"| D
```

The measured Service Hyper is part of the trusted computing base and handles plaintext between the encrypted RPC transport and controlled local Guest IPC. Each endpoint holds its own Actr and transport keys. Relay uses Noise encryption; WebRTC uses SCTP over DTLS with an Actr authentication exchange bound to the DTLS fingerprints. Both endpoints obtain short-lived signed RPC grants from the Verifier, binding the actual channel to the authorized runtime. See [transport and authority](serving-sessions.md#transport-and-verifier-authority).

The platform may stop the VM, change presented devices or supply stale storage. The lease generation, revocations and minimum approved releases belong outside the guest rollback domain. A local device inventory selects the device and catches substitution. Its identity does not prove physical attachment. The appraiser validates the evidence under the verifier's provisioned references and trust roots. Loran alone decides admission and requests a Realm signature.

## Where changes land

| Responsibility | Nahwa composition | Public Actrium APIs |
| --- | --- | --- |
| Deployment | Signed first-boot authorization, broker, protected launcher, verified artifact cache and observed launch checks | `actr-cli`, `asp-agent`, `asp-protocol` and `loran-asp` provide a shared parser, enrollment, placement and lifecycle operations |
| Package and model | Approved workload manifest, bundled runtime, exact resource selection and read-only publication after admission | `actr-pack` for streaming ZIP64 verification, bounded OCI staging and verified resource ranges |
| Device | CDI normalization, GPU inventory, private device nodes, signed observation and host-wide lease guard | ASP slot state and fencing generation |
| Evidence | TDX and accelerator collection, reference checks and vendor-specific appraisal | `actr-protocol` for canonical binding, evidence framing, possession and signed receipts |
| Policy | Select the approved provider, roots, references and operating bounds in `nahwa-loran` | Loran's optional compute verifier owns `default-v1`, current state, single-use challenges and signing |
| Identity and transport | Measured Hyper, runtime admission and controlled Guest IPC | Realm Issuer, Hyper Actor identity and ACLs, authenticated Relay/WebRTC channels and Verifier RPC grants |

Nahwa builds the Agent, Launcher and slim Hyper Runtime as mutually exclusive profiles of `nahwa-runtime` using public Actrium APIs. Actrium OS `0.1.0-alpha.34` embeds Runtime `0.1.0-alpha.34` on its own read-only verity partition. The Runtime has a separate signature and follows the [whole-image upgrade procedure](runtime-update.md). The Agent, Collector and Loran retain separate permission boundaries. Public Actrium builds without a Nahwa checkout, private artifacts or credentials. One versioned public schema defines the verifier protocol. The [public integration map](loran-verifier.md#public-integration-points) shows the boundary.

## Rust workspace

| Unit | Responsibility |
| --- | --- |
| `crates/nahwa-evidence` and `crates/nahwa-collector` | Bounded framing, exact report bytes, CCEL replay and privileged collection in an isolated child |
| `crates/nahwa-appraiser` | Typed vendor checks inside Loran Verifier. Vendor executables run with bounded inputs, time and output. |
| `crates/nahwa-gpu` and `crates/nahwa-integrity` | Local device planning and fencing, model inventory and runtime checks |
| `crates/nahwa-provision` | Verify the release delegation and signed first-boot seed, authorize optional storage and prepare volatile service units. |
| `bins/actr` with `agent` | Run the unprivileged ASP Agent, verify placement and resolve the Service artifact by digest. |
| `crates/nahwa-launcher` and `bins/actr` with `launcher` | Run `actr confidential broker` and `actr confidential workload` in separate processes. Check admission, filesystem views, supervisor identity, lifecycle and cleanup. |
| `nahwa-loran` | Inject the Rust appraiser into the live verifier. Keep Realm signing and appraisal inside the verifier trust domain. |
| `bins/actr` with `runtime` | The managed Hyper host runs `actr oci managed-relay`. Hyper verifies admission and authorizes each physical RPC channel. |
| `bins/actr` with `operator` | Workstation-only evidence diagnostics, inventory, approval and recovery. |
| [Actrium OS](../images/actrium-os/README.md) | Ubuntu 24.04, declarative mkosi assembly, [unsigned measured UKI](measured-boot.md), separate OS and Runtime dm-verity, and release qualification |

## Upstream library boundary

The Collector uses six local libraries from [dstack v0.6.8](../third_party/dstack/README.md). The [upstream source record](rust-migration.md#upstream-source-boundary) identifies the APIs and lockfiles.

| Library | Use |
| --- | --- |
| `tdx-attest` and `cc-eventlog` | Collect quotes and check the CCEL format. Nahwa verifies event replay against quote-covered registers and approved references. |
| `lspci` and `nvattest` | Discover local inventory and collect challenged accelerator evidence while retaining the original bytes. |
| `dcap-qvl` | Verify TDX appraisal inputs with production trust roots, revocation and collateral checks. |
| `sev-snp-attest` and `sev-snp-qvl` | Candidates for a separately qualified SNP profile. |
| dstack orchestration and native stack policy | Scope remains with the existing CVM provider, Actrium lifecycle and Loran policy. |

The approved evidence profile selects infrastructure, CPU TEE and evidence format, accelerator kind, count and format before parsing. CPU and accelerator checks authenticate their own observations. Platform, format and reference substitution fail closed. Additional profiles require independently reviewed measurements, vendor validation and qualification. [Platform providers](rust-migration.md#platform-providers)

## Actrium OS and workload delivery boundary

| Artifact | Contents |
| --- | --- |
| Actrium OS | Linux, the embedded Actrium Runtime with Hyper, ASP Agent, Nahwa, sandbox and device support. The GPU image includes the matching kernel modules, firmware and user-mode driver libraries. |
| Signed `.actr` package | The application and its contracts. An inference Service also carries its complete inference environment, model weights, tokenizer, configuration and dependencies in the same signed archive. |

The embedded [Actrium Runtime](../images/actrium-os/runtime.toml) runs the
host. The workload runtime layer (for example, `resources/runtime.squashfs`)
belongs to the package. It supplies the interpreter, inference engine,
frameworks, CUDA application libraries and required JIT tools. For example,
the OS supplies `libcuda.so.1` and the package supplies `libcudart`. A
compatible host must be able to start the complete package offline without
a host Python environment, package installation or a separate model download.
Device access still requires authorization and an exclusive lease.

### Reducing duplicate OCI libraries

The current GPU path exposes approved drivers read-only. The launcher
checks the architecture and approved source of each driver and rejects
conflicting driver files, loader overrides and unexpected aliases in the
runtime image. Use the [offline ELF inventory](../images/actrium-os/dev/LIBRARY-INVENTORY.md)
to review the verified OS and workload trees. The inventory has no authority
to grant access. Keep ordinary base libraries in the workload until all of
the following conditions can be enforced.

- Inventory the files actually loaded, including transitive dependencies and
  dynamic loads. A matching filename or SONAME alone cannot establish compatibility.
- Omit a Guest copy only when the signed package declares the required host
  ABI and the approved OS inventory authenticates the exact implementation.
  Check architecture, symbol versions, loader compatibility and file digests.
  Keep the loader and libc together. Bundle incompatible or application-specific
  libraries in the package.
- Resolve only approved files from the verified OS into a read-only Guest view.
  Bind the selected inventory to the measured launch plan. Reject missing,
  changed or shadowed dependencies before execution. Never expose the host's
  entire library tree or accept package-selected host paths.
- Compare the compressed runtime and complete archive sizes before and after
  pruning. Verify offline cold start, JIT, inference and teardown in the actual
  sandbox. Test missing libraries, ABI mismatches and tampering explicitly.

## Direct GPU and artifact path

1. The Agent authenticates the assignment and looks up the complete archive SHA-256 in the service cache. On a miss it can fetch the Service from the approved ACTR Package origin with the enrolled CA. The assignment, Loran profile and independent approval must agree on the exact artifact link. Verify the full digest and signature for both paths. The launcher verifies the signed manifest, OCI descriptor, bundled runtime and model inventory. Actrium limits the complete archive to 128 GiB and expanded OCI layers to 256 GiB. The launcher also checks the approved file size and the tighter [resource budgets](rust-migration.md#resource-contract).
2. The launcher acquires the ASP slot and host-wide device lock. It checks the approved device selection, mode, driver and CDI plan. The supervisor validates effective confinement and exposes the selected private device nodes, cgroup access and authorized driver libraries. Secure ELF execution ignores loader environment overrides. The launcher constructs a read-only, lower-only view of the signed library directory and one root-owned link to the measured cryptographic helper in `/run/driver`. It rejects shadowing, extra entries, unknown layers and writable mounts. The signed image is left untouched. The JIT guard runs before the supervisor with no new privileges and restricts executable mappings. A write-then-execute transition remains possible for compiler output. This per-mapping restriction does not protect against writable aliases of the same storage.
3. The launcher stages the signed code and userspace, starts the measured Guest and keeps the model view hidden pending `runtime-admission`. FUSE serves only verified archive ranges in a read-only view. Normal publication avoids an extracted duplicate model tree.
4. Hyper proves possession of the live Service identity. Loran checks the registered state, exact evidence, lease and applicable policy. After admission and an independently checked model and engine, the launcher reports readiness. Each RPC requires current signed authorization bound to the actual channel and admission.
5. Revocation fences local reads and affected RPC work. The supervisor stops the Guest and the GPU context, then reclaims mounts and devices. Confirm idleness and persist the released state before reuse. Uncertain cleanup retains the quarantine.

## Bootstrap and steady state

The [configuration disk](../images/actrium-os/PROVISIONING.md) is distinct from the OS and optional writable data disk. Without an authorized seed the guest stays offline. `prepare` initializes the approved volume or records storage unavailability offline. `enroll` permits network setup and Agent registration with valid credentials. A missing or unusable volume leaves the Agent with transient state under `/run/actrium/registration`, `storage_bytes=0` and `profiles=[]`. No broker or workload may run. A cold restart needs fresh enrollment material. A user-authorized volume and hardware checks are prerequisites for workload-capable enrollment.

Provision independently approved boot and launch references, keys and artifact metadata for the current CVM. The signed deployment pins the archive, policy, references and workload specification. The trusted launcher measures the live execution before claiming readiness. A bootstrap or package check does not authorize RPC.

The launch path has no client placement mode. The Service can complete proof, startup-once admission, and readiness without an online caller. Use the [approval and RPC authorization protocol](serving-sessions.md). The signed AppProfile binds the package graph and explicitly marks the protected target with `measured_rpc: true`. Only the Service archive enters the VM. Hyper authenticates each caller over Noise-encrypted channels and enforces the same-Realm Actor type ACL, approved route, and Tab topology. After startup hardware admission succeeds, live communication and streams are decoupled from Verifier availability or report expiry; the Verifier continues collecting evidence and projecting Discovery assurance (`actr-state`, runtime admission, and baseline status). Standard FFI and RPC replace the separate gateway, peer key, and business-encryption layer. Run any client fixture outside the protected host composition. [Qualification status](qualification.md)

Actrium OS native enrollment requires a separate canary with new trust anchors and measurements. A QEMU boot or extracted-userspace check has its own qualification scope. [Actrium OS build gates](../images/actrium-os/BUILD.md#5-implementation-milestones-and-stop-conditions)
