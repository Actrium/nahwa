# Nahwa architecture

Nahwa uses selected Rust libraries from dstack and preserves Actrium's own workload and identity boundaries. The first hardware profile targets TDX and one exclusive confidential accelerator. A signed OCI Service and signed Front define the first workload. Actrium OS packages the trusted execution environment for a separately booted native canary. [Attestation](loran-verifier.md) · [Qualification sequence](qualification.md#work-sequence)

## Execution and trust boundaries

```mermaid
flowchart TB
  ASP["Loran ASP · assignment and lease"]
  I["Realm Issuer"]
  subgraph V["Verifier trust domain"]
    L["Loran Verifier · default-v1 decision"]
    A["Injected Nahwa Rust appraiser"]
    S["Realm Signer"]
    L <-->|"typed provider call"| A
    L --> S
  end
  subgraph T["CVM · trusted launch domain"]
    N["ASP Agent · management"]
    W["Trusted launcher and collector"]
    O["Supervisor · rootless Syd OCI"]
    H["Slim actr Runtime · managed relay"]
    G["OCI Guest · bundled userspace"]
    M["Verified local ZIP64 archive"]
    N -->|"authenticated assignment"| W
    M --> W
    W -->|"read-only admitted model view"| G
    W --> O
    O --> G
    H <-->|"authenticated OCI IPC"| G
  end
  F["Independently enrolled Viewer Front"]
  D["Exclusive accelerator"]
  ASP --> N
  W <-->|"signed challenges and evidence"| L
  H <--> I
  H -->|"current Actor proof"| W
  F <-->|"encrypted peer RPC"| H
  G -->|"private devices and approved driver"| D
```

The platform may stop the VM, change presented devices or supply stale storage. The lease generation, revocations and minimum approved releases belong outside the guest rollback domain. A local device inventory selects the device and catches substitution. Its identity does not prove physical attachment. The appraiser validates the evidence under the verifier's provisioned references and trust roots. Loran alone decides admission and requests a Realm signature.

## Where changes land

| Responsibility | Private Nahwa composition | Public Actrium APIs |
| --- | --- | --- |
| Deployment | Protected launcher, broker, immutable local spool and observed launch checks | `asp-protocol`, `loran-asp` and public Agent integration for signed local releases, assignment and lifecycle |
| Package and model | Approved workload manifest, bundled runtime, exact resource selection and read-only publication after admission | `actr-pack` for streaming ZIP64 verification, bounded OCI staging and verified resource ranges |
| Device | CDI normalization, GPU inventory, private device nodes, signed observation and host-wide lease guard | ASP slot state and fencing generation |
| Evidence | TDX and accelerator collection, reference checks and vendor-specific appraisal | `actr-protocol` for canonical binding, evidence framing, possession and signed receipts |
| Policy | Select the approved provider, roots, references and operating bounds in `nahwa-loran` | Loran's optional compute verifier owns `default-v1`, current state, single-use challenges and signing |
| Identity and transport | Confined relay and Guest session keys | Realm Issuer, Hyper Actor identity and ACLs, credential proof, peer routes and `ExternalGuest` OCI IPC |

Nahwa builds the slim `actr` Runtime in this separate workspace using public Hyper and protocol APIs. Runtime has its own version and approval scope. ASP Agent, Collector and Loran remain separate permission boundaries. Public Actrium builds without a Nahwa checkout, private artifacts or credentials. One versioned public schema defines the verifier protocol. The [public integration map](loran-verifier.md#public-integration-points) shows the boundary.

## Rust workspace

| Unit | Responsibility |
| --- | --- |
| `crates/nahwa-evidence` and `crates/nahwa-collector` | Bounded framing, exact report bytes, CCEL replay and privileged collection in an isolated child |
| `crates/nahwa-appraiser` | Typed vendor checks inside the private verifier composition. Vendor executables run with bounded inputs, time and output. |
| `crates/nahwa-gpu` and `crates/nahwa-integrity` | Local device planning and fencing, model inventory and runtime checks |
| `crates/nahwa-launcher` and `bins/nahwa-asp-agent` | Protected placement, admission, filesystem views, supervisor and process ownership, reconciliation |
| `nahwa-loran` | Inject the Rust appraiser into the live verifier. Keep Realm signing and appraisal inside the verifier trust domain. |
| Slim `actr` Runtime and `crates/nahwa-attestation` | The managed relay exposes `actr oci managed-relay`. Operator builds may enable `actr confidential` for independently scoped diagnostics and approved deployment operations. |
| [Actrium OS](../images/actrium-os/README.md) | Ubuntu 24.04, declarative mkosi assembly, signed UKI, separate OS and Runtime dm-verity, and release qualification |

## Upstream library boundary

The collector prepares an independently pinned, unmodified dstack v0.6.8 source snapshot. The [upstream source record](rust-migration.md#upstream-source-boundary) identifies the APIs and lockfiles.

| Library | Use |
| --- | --- |
| `tdx-attest` and `cc-eventlog` | Collect quotes and check the CCEL format. Nahwa verifies event replay against quote-covered registers and approved references. |
| `lspci` and `nvattest` | Discover local inventory and collect challenged accelerator evidence while retaining the original bytes. |
| `dcap-qvl` | Verify TDX appraisal inputs with production trust roots, revocation and collateral checks. |
| `sev-snp-attest` and `sev-snp-qvl` | Candidates for a separately qualified SNP profile. |
| dstack orchestration and native stack policy | Scope remains with the existing CVM provider, Actrium lifecycle and Loran policy. |

The approved evidence profile selects infrastructure, CPU TEE and evidence format, accelerator kind, count and format before parsing. CPU and accelerator checks authenticate their own observations. Platform, format and reference substitution fail closed. Additional profiles require independently reviewed measurements, vendor validation and qualification. [Platform providers](rust-migration.md#platform-providers)

## Direct GPU and artifact path

1. The Agent authenticates the assignment and resolves the archive by digest in the local spool. The launcher verifies the signed manifest, OCI descriptor, bundled runtime and model inventory. Actrium limits the complete archive to 128 GiB and expanded OCI layers to 256 GiB. The launcher also checks the approved file size and the tighter [resource budgets](rust-migration.md#resource-contract).
2. The launcher acquires the ASP slot and host-wide device lock. It checks the approved device selection, mode, driver and CDI plan. The supervisor validates effective confinement and exposes the selected private device nodes, cgroup access and authorized driver libraries. Secure ELF execution ignores loader environment overrides. The launcher constructs a read-only, lower-only view of the signed library directory and one root-owned link to the measured cryptographic helper in `/run/driver`. It rejects shadowing, extra entries, unknown layers and writable mounts. The signed image is left untouched. The JIT guard runs before the supervisor with no new privileges and restricts executable mappings. A write-then-execute transition remains possible for compiler output. This per-mapping restriction does not protect against writable aliases of the same storage.
3. The launcher stages the signed code and userspace, starts the measured Guest and keeps the model view hidden pending `runtime-admission`. FUSE serves only verified archive ranges in a read-only view. Normal publication avoids an extracted duplicate model tree.
4. Hyper proves possession of the live Service identity. Loran checks the registered state, exact evidence, lease and applicable policy. After admission and an independently checked model and engine, the launcher reports readiness. Each `serve-session` requires a current admission and its own endpoint binding.
5. Revocation fences local reads and encrypted sessions. The supervisor stops the Guest and the GPU context, then reclaims mounts and devices. Confirm idleness and persist the released state before reuse. Uncertain cleanup retains the quarantine.

## Bootstrap and steady state

Provision independently approved boot and launch references, keys and artifact metadata for the current CVM. The signed deployment pins the archive, policy, references, workload specification and participants. The trusted launcher measures the live execution before claiming readiness. A bootstrap or package check does not grant `serve-session`.

The co-located validation mode enrolls an independent Viewer Front and checks the real Hyper peer route. The external mode restricts inbound RPCs to authenticated same-Realm peers of the approved Actor type and disables the co-located RPC socket. External serving acceptance remains open. [Qualification status](qualification.md)

Actrium OS native enrollment requires a separate canary with new trust anchors and measurements. A QEMU boot or extracted-userspace check has its own qualification scope. [Actrium OS build gates](../images/actrium-os/BUILD.md#5-implementation-milestones-and-stop-conditions)
