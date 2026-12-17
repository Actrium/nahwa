# Rust migration of the Nahwa trusted runtime

The [two phases](qualification.md#work-sequence) cover the managed remote-attestation workflow on the existing Ubuntu CVM and qualification of a separately booted Actrium OS image. The delivery order below defines migration stages M0–M8.

## Scope and evidence

The first hardware profile uses a Linux x86-64 Ubuntu 24.04 LTS CVM with TDX and one exclusive confidential accelerator. The signed `actr.container/1` Service uses the device directly under rootless Syd. The first fixture is a self-contained public inference Service. Test client implementations live outside the trusted launch path. The paired Realm protocol needs a matching SDK and independent qualification. Workload types, paths, model inventory and allowed RPCs are checked against authenticated metadata and host approval. The trusted host and verifier run Rust. The workload can carry its own Python, vLLM and PyTorch in the signed runtime. Image assembly, offline inspection and external tests may use Python outside the trusted execution path.

## Packaging and entry points

The unprivileged `actr asp-agent run` process receives authenticated deployment metadata. It checks a cached Service archive or retrieves a cache miss from an approved ACTR Package endpoint. The protected launcher rechecks the signed bytes, stages the OCI userspace and serves model resources directly from that archive. Expose the read-only resource view only under an active admission.

The signed Runtime delivers the thin `actr` binary from `bins/actr` in the `nahwa-runtime` package. `actr oci managed-relay` reuses Actrium Hyper in an independent process. Hyper authenticates each caller and enforces the exact same-Realm ACL and channel authorization. Keep evidence inspection and audit in a separate tools build that enables the `operator` Cargo feature. `actr confidential evidence inspect` checks framing. `actr confidential evidence verify` checks a bounded vendor report. `actr confidential evidence audit` verifies saved signed receipts and their chain. These commands cannot authorize admission or establish current liveness.

Actrium OS `0.1.0-alpha.10` embeds Hyper Runtime `0.1.0-alpha.2`. Keep a separate signature, measurement and read-only partition for the Runtime. Upgrade the Agent, Launcher and Runtime through [complete OS replacement](runtime-update.md). Seal the exact pairing in release metadata. The [Actrium OS pre-release workflow](../images/actrium-os/dev/PRERELEASE.md) uses offline mkosi 26 assembly, signature checks, disk readback and isolated QEMU cases. Qualify native CVM boots separately.

## Protected architecture

```mermaid
flowchart TB
    subgraph Control["Loran trust domain"]
        P["Existing ASP, Issuer, profile and signed artifact index"]
        V["Public Loran Verifier, durable state and policy"]
        A["Injected Nahwa appraiser library"]
        S["Realm Signer"]
        P <-->|"current assignment and generation"| V
        V <-->|"typed observations"| A
        V -->|"scoped signing request"| S
    end
    subgraph TEE["Measured CVM"]
        B["Signed first-boot authorization"]
        M["actr asp-agent run"]
        L["Broker and Rust launcher"]
        B -->|"registration and storage eligibility"| M
        D["Evidence collectors, local GPU lease and integrity"]
        U["OS supervisor and Syd"]
        H["actr oci managed-relay · Hyper process"]
        W["Signed Guest, inner endpoint and CUDA"]
        Z["Verified local ZIP64 .actr"]
        F["Gated read-only model view"]
        M -->|"eligible placement"| L
        M -->|"verify archive digest and signature"| Z
        Z --> L
        L -->|"mount verified byte ranges"| F
        F --> W
        L <--> D
        L <-->|"private control and live proof"| U
        U --> W
        H <-->|"ciphertext only"| W
    end
    P -->|"authenticated deployment"| M
    R["ACTR Package"] -->|"approved HTTPS origin on cache miss"| M
    L <-->|"challenge, evidence and renewal"| V
    H <-->|"Actr proof"| V
    C["Authenticated caller"] <-->|"peer proof and signed grant via gateway"| L
    C <-->|"encrypted requests and responses"| H
```

### Ownership and reuse

Use one-way Cargo dependencies. A fresh public checkout must resolve its lockfile, build and run synthetic conformance tests without a Nahwa path, feature that fetches a private package, private credentials or hardware. The Nahwa build pins the accepted Actrium revision and enables real providers explicitly. A missing provider refuses protected operations. Keep ordinary workloads available. The following names describe responsibilities. Create a crate only where permissions, dependency isolation, deployment or independent testing require it.

| Boundary | Implementation source | Responsibility and authority |
| --- | --- | --- |
| Public formats and identity | `actr-protocol`, `app_profile::jcs`, `verifier::compute::Binding`, Issuer and Realm Signer | Own typed binding, result and error contracts, domain separation, challenge and proof vectors. Public SDKs verify signed results and endpoint possession. No vendor SDK in this layer. |
| Public packaging | `actr-config`, `actr-pack/src/oci/{archive,delta}.rs`, `actr-cli`, `loran-packages` | Share ZIP64 limits, streaming readers and writers, archive identity, metadata validation and artifact references. Package authors request `gpu.cuda` and never select a device. |
| Public Runtime libraries | `actr-hyper`, `actr-oci-supervisor` and Guest framework | Reuse registration, signing, routing and OCI framing. Expose a protected attach path that accepts only an authenticated launcher handle. The generic backend must reject an ungranted GPU request. Keep the Guest's existing Responses contract and inner encryption. |
| Public scheduling | `asp-protocol`, `loran-asp`, `asp-agent` | Keep enrollment, resource accounting, desired state, retries, reporting and the VM backend. Use the public Agent library, inject a protected workload lifecycle and bind the artifact selection to authenticated placement metadata. The server controls the exclusive slot and generation. |
| Public authorization | `loran-server/src/service/{manager.rs,http/authority.rs,http/verifier/}`, `loran-platform` | Own the public `AttestationProvider` interface, authentication, references, policy, durable challenges, current-state checks, assurance and revocation. Only Loran can request a verdict signature. |
| `nahwa-evidence` and `nahwa-collector` | `crates/nahwa-evidence/src/{lib,ccel}.rs` and `crates/nahwa-collector/src/{lib,main}.rs` | Keep byte-preserving vendor envelopes, strict parsers, CCEL replay and privileged collection. Share canonical protocol math with Actrium. Keep CPU and accelerator adapters internal until their dependencies diverge. |
| `nahwa-appraiser` | `crates/nahwa-appraiser` | Verify bounded DCAP, CCEL and accelerator inputs inside the verifier trust domain. Return typed observations. Expose diagnostics through the optional `actr confidential evidence` commands. |
| `nahwa-attestation` | Rust challenge client and channel helpers | Validate signed results and drive challenge exchange, renewal and revocation using public binding and state types. |
| `nahwa-gpu` and `nahwa-integrity` | Lease, inventory, CDI, private nodes, release and model checks | Run in the measured launcher. Produce an observed device plan, fenced local guard and authenticated read-only handles. Separate the local device lock from remote lease authority. |
| `nahwa-launcher` | Protected workload lifecycle | Manage one launch state machine, process handles, readiness, teardown and crash recovery. Delegate execution and observation to the OS supervisor and public lifecycle. |
| Guest provisioning | `crates/nahwa-provision` | Verify delegated first-boot authority, select optional storage and configure only the authorized units. Preserve existing disk contents on mismatches. |
| Command profiles | `bins/actr` and public `actr-cli` | Build `agent`, `launcher` and `runtime` separately. The Launcher provides `actr confidential broker` and `actr confidential workload` to independent processes. Build `operator` only for workstations. |
| Verifier entry | `bins/nahwa-loran` | Inject the hardware appraisal library into Loran. Keep signing and admission in the verifier trust domain. |

The ASP Agent, broker, workload supervisor and Hyper run as distinct processes with separate privileges. The pool credential, Hyper identity, launcher key and Guest endpoint key are separate. Hyper and the management agent may drop messages. Neither may choose trusted roots, mounts, device paths, observed identities or measurement values. Grant the collector devices only in the launcher's execution domain. The supervisor validates the effective cgroup, process handle, peer credentials, mounts and device mapping before returning a live record. Keep launcher, Actr and endpoint keys out of logs and host callbacks.

### Upstream source boundary

Use unmodified [dstack v0.6.8](https://github.com/Dstack-TEE/dstack/tree/v0.6.8/dstack). The collector build owns the reviewed source pins. Keep the collector's separate Cargo workspace while it isolates upstream workspace resolution. Verify the extracted tree and both lockfiles offline. Update pins only through reviewed source and fixture changes.

| Source | Use |
| --- | --- |
| `tdx-attest::get_quote`, `cc-eventlog::tdx::decode_ccel` | Collect a quote over the expected report data and cross-check CCEL parsing. Nahwa validates event order, measured preimages, register replay and approved boot references. |
| `lspci::sysfs::gpu_inventory`, `nvattest::check_status` | Count visible devices and check subprocess status. Nahwa retains raw evidence and controls deadlines, output limits and validation. Device enumeration is a local observation. |
| `dcap-qvl` 0.7.1 | Use the production verifier, vendor roots, fresh collateral and TDX report checks. This is a separate dependency. |
| `sev-snp-attest` and `sev-snp-qvl` | Evaluate only in a future SNP profile. No dependency or capability implied for the first release. |
| dstack orchestration, KMS, Gateway, Compose guest agent and stack-specific verifier | Exclude from the native path. The [reuse rationale](architecture.md#upstream-library-boundary) applies to library selection. This decision supersedes its earlier process layout. |

## Synthetic conformance

Generate ephemeral keys, identities, assignments, package contents, expected measurements and receipt chains during tests. Build and sign a minimal OCI package with generated files. Boot it with no caller present, then exercise a separately authenticated client. For archive-limit cases, generate bounded or sparse payloads that exercise ZIP64 size and offset boundaries. For binding cases, construct independent instances of the canonical transcript, compare the serialized bytes and mutate each field. Use simulated hardware observations to exercise all policy combinations and reject stale or contradictory evidence.

Run destructive archive, boot and lifecycle cases against disposable copies. Keep generated inputs, keys, logs and receipts in the test workspace. Qualified hardware runs use independently approved references and retain their records outside the repository and release artifacts.

## Binding, appraisal and policy

### One protocol and one identity

1. Resolve the signed Profile, issuer, managed Actr ID and credential fingerprint, application, revision, assignment, actual slot, approved releases, artifact and model from authenticated state. Validate profile rotation against the authoritative profile, including both package digests and URLs, the signed Front dependency on the primary Service, the exact RPC contract and invite-only membership. Reject a deployment that merely asserts a stronger membership mode. Require proof with the same Actr key used by the live Runtime. Use runtime identity and possession proofs for the approved launcher and peer.
2. Loran issues a single-use, expiring challenge scoped to the authenticated subject, purpose, audience, instance and generation. Freeze the expected policy, references, platform, format versions, launcher key and signed launch digest. Compare those facts again immediately before committing the result and on every read. Persist challenge consumption and replay protection across restarts.
3. Use `Binding::parse` and `Binding::report_data` in public `actr-protocol` as the common implementation for [v1](binding-v1.md). Generate the same synthetic context independently in both implementations and compare the encoded bytes. Preserve the canonical 24-field sequence and its signature domains. Include the approved provider combination, format identifiers, reference set, assignment, generation and live observations in the appropriate authenticated deployment, policy and launch digests. A change to the representation or derivation requires a distinct version and negative cross-version vectors.
4. For the current profile, derive the device nonce from the canonical context, collect the original NVIDIA array and hash its exact bytes, including whitespace. Derive the 64-byte TDX report data from the context and that digest using the [specified domains](binding-v1.md#binding-procedure). Never accept nonce equality or a parsed and reserialized report as a substitute. Independently reconstruct the expected bytes on the verifier.
5. Separate `runtime-admission`, addressed to the authenticated launcher, from `serve-session`, scoped to the peer–Guest transcript. Require launcher, Actr, Guest and peer possession as applicable. Keep private keys in their respective domains. Verify the signed result, purpose, recipient, session, model, generation and expiry before use. Reject stale or superseded keys, cross-purpose reuse and plaintext fallback.

### Loran integration decision

The optional public compute verifier accepts a typed `AttestationProvider`. The `nahwa-loran` composition injects the Rust appraisal library with reviewed roots, references, collateral sources and budgets. Provider statements are observations. Loran alone evaluates policy and requests signatures. A protected operation without an approved provider fails closed.

| Execution model | Isolation and failure mode | Decision |
| --- | --- | --- |
| Linked Rust library in Loran | Typed calls avoid an extra protocol, transport and rollout. A parser crash, resource exhaustion or memory safety failure can affect the whole verifier. The application and provider are upgraded together. | Default for bounded Rust verification. Apply quotas, cancellation, input limits and separate workers for expensive calls. Keep vendor executables outside the server process. |
| Supervised local provider process | Separate identity and cgroup can contain native faults and restrict filesystem and network access. Extra peer authentication, version negotiation, queueing and restart handling are required. | Optional explicit deployment for native or higher-risk adapters. Use a pinned executable, private authenticated Unix socket, bounded frames and a single deadline. Never fall back automatically. |

The request carries server-generated request ID, selected provider versions, trusted time, immutable evidence or read-only handles, lengths, digests, binding and the approved reference digest. Return matching IDs, authenticated observations, per-dimension coverage, collateral expiry and typed failures. Distinguish invalid evidence, missing coverage, unavailable collateral, timeout and internal failure. Preserve `unknown` distinctly from a contradiction. Reject malformed or mismatched responses, including a provider echoing an expected value without verification.

Loran authenticates the caller, resolves current state, evaluates purpose and data policy, and alone decides whether to sign. Keep signing behind the existing Realm Signer and verify the returned signature. Commit a result conditionally on unchanged challenge, policy, credential, lease and state. Bound validity by the earliest source expiry. Revocation or loss of supervision invalidates delegated, runtime and session authority. Protect raw reports in transient storage and retain only redacted digests, versions, scope, times, reasons and revocation history. Never include credentials, keys, prompts or raw GPU certificates in status output.

### Hardware and external tools

| Component | Input and authenticated output | Budget and failure handling |
| --- | --- | --- |
| Collector with `nvattest` 2.1.0 | `collect-evidence` for one GPU, fresh 32-byte nonce and JSON output. Preserve the original `evidences` array. The collector only checks shape and consistency. | Current 45 seconds and 128 KiB stdout, GPU array up to 32 KiB. Reject extra devices, malformed encoding, command failure, changed nonce or truncation. |
| TDX and CCEL | Quote over expected report data and raw CCEL. Replay approved event order and preimages into quote-covered RTMRs, check MRTD, debug state and any authorized nonzero service TD measurement exactly. | Current quote and CCEL up to 64 KiB each. The evidence envelope including base64 must fit 128 KiB. Its separately signed transport must fit within 256 KiB. Add a deadline for device I/O and block unknown layouts. |
| Intel DCAP | Verify the production chain, trusted time, revocations, collateral, TDX report type, report data and TCB including advisories. Select the collateral endpoint from verifier policy. | Current collateral fetch 45 seconds, parallel to GPU appraisal. Fail on missing, revoked, untrusted or expired inputs. Never accept a caller-supplied endpoint. |
| Verifier with `nvattest` 2.1.0, claims 4.0 | `attest --verifier local` over the supplied original GPU evidence file and expected nonce. Check single-device report signature, driver and VBIOS RIM versions and signatures, all three certificate chains and OCSP responses, measurements, secure boot and disabled debug. | Current 75 seconds and 1 MiB stdout. Restrict the temporary directory, kill the process group on cancellation, bound reads while streaming and reject missing required claims. |
| System tools | Current probes include `nvidia-smi`, CDI generation, systemd, Syd, unpack tools and kernel interfaces. Pin actual paths, hashes, versions, expected formats and permissions in the image inventory. | Bound the complete operation, including queueing, launch, pipes, cancellation and cleanup. Reject unexpected stderr protocols, hangs, changed provenance or dependency drift. |

Pin the binary and trust data, clear inherited environment overrides, deny unneeded network and device access, allow only reviewed collateral destinations and never accept a verification result from the worker. Inspect the actual executable and interpreter chain in both domains. If an approved vendor implementation needs Python, qualify a supported native implementation or hold M6. A Rust wrapper around a Python dependency cannot meet the gate.

### Platform providers

Select the tuple of infrastructure profile, CPU TEE kind and format, accelerator kind, count and format from signed policy before decoding evidence. The public envelope carries versioned, length-bounded opaque objects, authenticated digests, normalized coverage and typed reasons. Keep vendor registers and evidence structures inside their adapters. Model CPU and accelerator **collection** separately from **appraisal** so the verifier never needs guest device access. The CPU provider supplies the profile-specific binding and measured launch coverage. The accelerator provider checks challenged evidence, device identity, software and protection coverage. Attachment is a separate claim that requires its own authenticated evidence.

| Profile | Work and admission boundary |
| --- | --- |
| Confidential VM, TDX and one H20 | First target. Independent CPU and GPU verification plus a local device plan and a separate attachment finding. |
| Self-hosted Intel TDX and AMD SEV-SNP | Planned only. Qualify the host, VMM, firmware and guest references independently. Reuse TDX code where applicable. For SNP verify AMD endorsements, TCB, report data, guest policy and launch measurement. Authenticate additional boot inputs separately. |
| NVIDIA H100, H200 and B200 | Planned only. Separate architecture, driver, firmware, RIM, link, device mapping and attachment qualification per supported combination. Use independently approved reference values for each profile. |
| Other CPU and accelerator TEEs | Evaluate separately with format, binding, trust-root, revocation, isolation and attachment tests before enabling another profile. |

Reject changed provider tags, count, algorithm, missing evidence, cross-cloud references, substituted formats and silent downgrade to CPU-only. A CPU-only profile must be independently authorized and cannot enable a GPU. Do not infer support from a shared vendor or CPU architecture.

### `default-v1` admission

Loran evaluates the required evidence once per challenged request and produces one decision. The same policy applies across approved profiles. `ALLOW` requires the current identity and lease, verified CPU, boot and accelerator coverage, approved measurements and a valid scoped request. A failed required check or a contradiction yields `DENY`. Only a current, scoped `ALLOW` can yield a usable grant.

| Verified CPU TCB status | Physical attachment coverage | Decision after all other checks pass | Exact warnings in order |
| --- | --- | --- | --- |
| `UpToDate` | `Verified` | `ALLOW` | None |
| `UpToDate` | `Unknown` | `ALLOW` | `GPU_PHYSICAL_BINDING_UNKNOWN` |
| `OutOfDate` | `Verified` | `ALLOW` | `CPU_TCB_OUT_OF_DATE` |
| `OutOfDate` | `Unknown` | `ALLOW` | `CPU_TCB_OUT_OF_DATE`, `GPU_PHYSICAL_BINDING_UNKNOWN` |

- [x] Accept authenticated `OutOfDate` alongside `UpToDate`.
- [x] Accept `Unknown` physical attachment when all required evidence passes.
- [ ] Require the latest CPU TCB as an admission condition.
- [ ] Require independently verified physical attachment as an admission condition.

Preserve the original authenticated advisory IDs in the signed result. The verifier checks the list format and rejects duplicates. Newly observed, valid advisory IDs remain admissible. Vendor revocation, stale collateral, unsupported statuses, invalid signatures, missing required observations, changed references and contradicted attachment fail the relevant check. Challenge-bound GPU evidence can establish device identity and protection state. Physical attachment requires independent evidence. `Unknown` preserves that gap.

A missing GPU OCSP expiry requires a separate, explicitly approved exception tied to the exact deployment and approved development scope. The verifier still requires successful GPU OCSP status checks. The policy bounds grant lifetime by its verified inputs and records whether the missing-expiry exception applied. The exception does not change the two hardware warning rules or create a separate verdict.

The signed result binds `default-v1`, the observation values, warnings, purpose and current assignment. Older policy formats cannot authorize current sessions. `ALLOW` can admit the approved public model or public data under its exact scope. Private models, private prompts and key release remain outside the policy.

## Large artifacts and protected launch

### Resource contract

Actrium limits a complete file-backed `.actr` to **128 GiB** (137,438,953,472 bytes) and expanded OCI layers to **256 GiB** (274,877,906,944 bytes). The [launcher](../crates/nahwa-launcher/src/package.rs) uses `actr_pack::MAX_ARCHIVE_BYTES` and `OciLimits` from the pinned Actrium checkout. Use checked 64-bit arithmetic, ZIP64 offsets and sizes, and a bounded buffer per stream. Do not turn the limit into an allocation or raise unrelated HTTP, RPC, metadata or in-memory package limits. Enforce layers, file counts, total expanded bytes, scratch storage, free inodes, persistent spool space, VM capacity and RAM independently. A lower effective deployment quota still wins.

| Limit | Required behavior |
| --- | --- |
| Archive | Count every byte, including the central directory and signature. Reject the first byte over budget, zero-length invalid containers, integer overflow, inconsistent offsets, duplicate or ambiguous names and conflicting extra fields. Test offset and file sizes across 4 GiB plus limit minus one, exact limit and limit plus one with bounded fixtures. |
| Contents | Bound manifest and index to 1 MiB each for the initial profile. Keep the OCI directory preflight at 4 MiB and 4 KiB per metadata item. Apply the model-index and package-payload caps independently. Count the model index, code, contracts and runtime entries in the package-payload budget. Reject extras, missing files, links, path escapes and unsupported encodings before publication. |
| Unpack | The protected profile limits staged code and expanded OCI layers to 256 MiB each, the bundled runtime image to 32 GiB and model resources to 100 GiB. All resources must fit in the approved archive. Bound file count, depth, inode use and actual writes separately. The virtual model tree publishes only its full validated inventory. Count sparse or compressed entries by expanded usage where applicable. Abort interrupted writes into a private staging area. |
| Disk | Record the volume that holds each object, reserve scratch and headroom before launch and fail early on insufficient space. Do not count a hard link as another physical copy. Charge spool capacity separately from per-service scratch. |
| Memory | Stream hashing, signatures over the exact bounded manifest, verification and extraction. Measure peak RSS, cgroup memory including cache, CPU time, disk peak and bytes written. A small RSS alone cannot establish total memory use. |

The signed manifest commits to the OCI payload, runtime image, model index and every model file. The completed archive digest identifies the whole delivered object. The launcher uses verified offsets and file digests to assemble a read-only view from the local archive through FUSE. It avoids a second extracted model tree. The runtime image and OCI code still need bounded private staging. Reserve the spool and staging on an independently budgeted data volume. Include filesystem and page-cache use when measuring resources.

### From an operator-approved package to a running Service

Require storage eligibility before deployment. When the signed seed omits the optional volume or the disk is unusable, valid credentials still permit registration. The Agent reports `storage_bytes=0`, `profiles=[]` and uses volatile state. The broker remains stopped. Cold restart requires fresh credentials. Only a user-authorized volume, sufficient capacity and successful hardware checks permit workload-capable enrollment. See [first boot](../images/actrium-os/PROVISIONING.md).

1. Stream the OCI payload, RPC and privacy contracts, ordered model inventory, model files and runtime image into ZIP64. Sign names, lengths and hashes in the manifest. Verify the completed archive, OCI descriptor and every signed file before making the artifact available. Keep signing material off the worker.
2. Register a time-limited, authenticated artifact reference with ASP, containing the application, pool, target package reference, complete Profile digest and individual Service commitment, Profile sequence, publisher and operator keys, Service archive size, manifest, RPC contract, OCI and model digests, resource requirements and approved hardware policy. ASP adds the operation, revision, assignment and fencing generation. It distributes authenticated metadata and digests. The Agent checks the local cache by digest. On a miss, require the signed `enrollment.package_origin` and `enrollment.package_ca_pem` and the exact approved path `/actr/packages/artifact?sha256=<Service SHA-256>`. The task, Loran profile and independent approval must agree on the full URL. Reject alternate origins, changed links and unapproved fallbacks.
3. Recheck the complete archive SHA-256 and signature on both cache hits and newly downloaded bytes. Reject caller-selected paths and corrupt cache entries. The launcher revalidates the deployment, current profile, exact selection, immutable handle and all required permissions independently. Retain the same verified bytes for unpack and model publication. Check that the verified archive stays stable throughout launch. Bound every resource view to its signed range. Abort on loss of filesystem integrity.
4. Acquire the authoritative ASP reservation and local exclusive guard. Check idleness, GPU mode, driver, visible count and normalized CDI. Stage the OCI layout and signed runtime only. Mount the model view with its resources hidden until current admission. Allow bounded reads of the signed ranges through FUSE. Recheck validity and bind the observed root and permitted mounts to the live launch record.
5. Launch the selected Guest under isolated credentials, rootless Syd, a private device namespace and the exact per-device cgroup grant. Validate major and minor numbers, private inodes, ownership and permissions in the live namespace. Never chmod global device nodes. Keep provider and Agent credentials, the spool, proof devices and writable launcher state unreachable from the Guest and Hyper. Provide the bundled userspace through the approved read-only runtime. Keep host dependencies to the authorized driver and devices.
6. Register the actual managed Actr, bind its proof to the live launch, obtain runtime admission, make the verified model available, confirm the engine owns the granted GPU and report readiness while no clients are connected. Next, complete a protected session from an independently authenticated caller. Derive readiness from the matching operation and live checks. Submit once and reconcile an idempotent retry. Require an authenticated Guest endpoint for each session. Separate ASP readiness from permission to send data.
7. Renew before expiry, including slow cold starts. Stop admitting requests immediately on revocation, newer generation, stale identity, policy change or lost supervision. Close the stream, invalidate the endpoint, stop the cgroup, reclaim mounts and private nodes, verify an idle GPU and persist the fenced state before release. On uncertain cleanup, retain a durable quarantine across crashes. Only reconciliation with the authoritative assignment and a new observed clean state may clear it.

### Failure and recovery invariants

Track ASP desired revision, operation idempotency key, authoritative device generation, local lock identity, runtime instance, challenge ID, delegation, endpoint key and signed result as distinct records. They change at different times. Persist intent before side effects and reconcile observed state after a crash. Serialize each exclusive device across workspaces. A local monotonic record cannot defeat a whole-VM rollback. Use the ASP generation and Loran's durable revocation state to fence a restored guest.

| Failure injected | Required observable effect |
| --- | --- |
| Duplicate operation, changed input under the same ID, competing lease or restored disk | An identical authenticated retry observes the original state. Conflicts are rejected. No second GPU owner or stale ready signal. |
| Cache miss without an approved source, forged approval, changed final shard, ENOSPC or lease loss during extraction | No model mount and no readiness. Clean only owned temporary output. Preserve previously approved objects and original files. |
| Expired collateral, mismatched subject or endpoint, hung tool, signer outage or verifier reload | No new authorization. Reject stale results at their validity boundary. Immediate revocation on a confirmed contradiction. No fallback to a weaker provider. |
| Kill launcher, supervisor, Hyper, engine or Agent at each transition | Fence active grants and verify the process tree, mount namespace, device handles, engine and ASP slot independently. A stuck process or unknown state blocks reuse. |
| Roll back a release | Select an independently approved, unrevoked whole image and verify its embedded Runtime. Issue a new assignment, generation, challenge and keys. Preserve revocation state and audit history. Never reactivate an old receipt. |

## Delivery order and rollback

Estimates are engineering days for one qualified CPU and accelerator combination. They include negative tests and review, exclude provider changes, upstream release lead time and access to a separate native canary, and assume the versioned compute transport. M1–M8 total **58–97 engineering days** before external waits. Split work at provider, artifact, supervisor and test boundaries. Rejoin against one versioned contract at each gate. Keep repositories independently buildable and record exact paired revisions.

| Stage and effort | Files and deliverable | Dependencies and acceptance | Failure and rollback |
| --- | --- | --- | --- |
| M0 · audit and decisions, 1–2 days | [Architecture](architecture.md) and this document. Inventory, composition, gates and risk register. | Review the source map, trust model and estimates. Obtain explicit approval before M1. | Reconcile the architecture and qualification criteria. Leave all code and Python in place. |
| M1 · binding and cryptography, 6–10 days | Public `actr-protocol/src/verifier/compute.rs`, protocol fixtures, `crates/nahwa-evidence` and collector. Canonical bindings, provider envelopes, endpoint proofs and versioned vectors. | M0 accepted. Both repos produce identical bytes for positive vectors and reject malformed, replayed, swapped, reordered or cross-profile inputs. | Block the affected version. Keep the conformance generators and diagnostic tools. Never reinterpret an old digest. |
| M2 · model, GPU and lease, 8–13 days | New `crates/nahwa-{integrity,gpu}` and public lease types in `asp-protocol` and `loran-asp`. Verified file handles, local guard, remote generation and durable quarantine. | M1. Race two callers, inject torn writes and rollback, modify a shard, deny unauthorized devices and prove quarantine after failed teardown. | Refuse readiness, preserve verified objects, fence the generation and keep the slot quarantined until independently reconciled. |
| M3 · protected launch, 10–16 days | `crates/nahwa-launcher`, `bins/actr` Agent and Launcher profiles, public `asp-agent/src/{lib,main}.rs`, VM units, `actr-oci-supervisor` and Hyper attach path. | M1–M2. Real ASP start, stop, clean, duplicate and recovery operations with a signed small fixture. Isolate principals, validate observed facts and close on lost supervision without SSH. | Disable the protected backend, invalidate affected instances and reconcile all processes. Preserve normal non-protected operation. |
| M4 · large signed package, 8–13 days | `actr-config/src/oci.rs`, `actr-pack/src/oci/`, CLI packaging, `asp-protocol`, `loran-asp` and launcher store. Stream signed archives and check the authorized cache. | Interface from M1–M2. Writer work may overlap M3. Integrate with M3 before exit. Verify ZIP64 boundaries, the full signed fixture, a differently named signed OCI fixture, mount authorization, tampering and expiry. Exercise a verified cache hit and an approved ACTR Package miss. | Withdraw the placement and isolate the corrupt object. Retain the prior verified archive. No retry through an unverified path. |
| M5 · appraisal and Loran, 9–15 days | `crates/nahwa-appraiser`, `bins/nahwa-loran`, `bins/actr` operator profile, Loran manager, authority and `http/verifier/attestation/`. Injected provider and durable state. | Provider work can follow M1. Integrate M2–M4 before exit. Require all four `default-v1` combinations, exact warnings, real identity possession, independent audit and restart-safe replay rejection. Qualify the deployment and provider lifecycle separately. | Block affected profile and revoke active results. Restore the last approved server and provider pair with retained revocations. |
| M6 · trusted OS path, 6–10 days | `crates/nahwa-provision`, `images/actrium-os/{mkosi,runtime.toml,dev}`, unit and Runtime manifests, package and dependency inventories. | M3–M5. G0–G2, offline Ubuntu 24.04 LTS and mkosi 26 assembly, signature readback and extracted-userspace checks. Run cold start and teardown without a host or verifier Python interpreter. The Guest may carry its workload runtime. | Reject the candidate and retain the previous signed release and offline build records. No in-place change to the running CVM. |
| M7 · hardware and end-to-end, 8–15 days plus canary access | Match the managed workflow with a native Actrium OS launch. | M1–M6. Exercise admission, encrypted response, renewal, revocation and cleanup on approved real hardware. Record managed and native acceptance separately. | Revoke the run, drain or quarantine the GPU, stop only its deployment and preserve operator-controlled evidence. Mark unavailable native gates open. |
| M8 · retirement, 3–5 days | Review release dependencies and keep the supported builders, independent audit and diagnostics. | M7 signed evidence, negative parity and reviewed rollback. Search packaging, systemd, CI and docs for remaining dependencies. Repeat a clean install and failure recovery. | Defer deletion or restore tools from version control outside the trusted path. No automatic Python fallback. |

The longest dependencies are the public protected lifecycle, durable remote fencing, an independently approved hardware reference, disk capacity during real cold starts and access to a native canary. During implementation, different contributors can work independently on protocol vectors, GPU isolation, artifact I/O and provider integration after freezing the boundary. The integration owner verifies every exit condition before advancing.

## Qualification checklist

Use [G0–G5](../images/actrium-os/BUILD.md#5-implementation-milestones-and-stop-conditions) for OS qualification and M0–M8 for migration work. Record development-image, existing-host and native-image acceptance separately.

| Environment | Acceptable evidence | Still open |
| --- | --- | --- |
| G0 configuration and G1 staging | Pinned Ubuntu Noble package resolution, profile deltas, modules, users, units, loaders, permissions and clean unpack | Boot, attestation and physical GPU claims |
| G2 disposable QEMU | 11 baseline boots for both paths. A new build adds 12 offline first-boot checks for valid restart, invalid credentials and unavailable storage. | Actual ASP registration, native TDX and GPU qualification |
| Extracted Ubuntu userspace on the existing CVM | Real host kernel, driver, device denial and grant, dependency checks and public inference when exercised | The quote describes the running host. The extracted image has no native boot proof. |
| Existing Ubuntu CVM, Phase 1 | Real CPU and accelerator reports, one decision with signed warnings where applicable, and verified encrypted inference through an authenticated caller | Native OS references and deployment acceptance on a separately booted canary |
| G3 native Actrium OS | New canary, fresh enrollment, externally approved boot references, CPU appraisal, identity rotation and rejection of old credentials | H20 assignment and protected operation on this release |
| G4 native accelerator | G3 plus direct CUDA, rootless Syd, signed workload, accelerator protection checks, both attestation scopes, renewals, stream revocation and denial after cleanup | Retain observed attachment and TCB status in the scoped result. G5 release checks remain open. |
| G5 release | Two independent clean builds, signed readback, reference rotation, canary, rollback and operator recovery | Promotion requires all applicable gates and the intended policy. No escalation from public Test to private data. |

- [ ] Build public Actrium from a clean checkout with no private repository, network fetch of private code, Test credentials or hardware. Ordinary workloads work and absent providers refuse protected work.
- [ ] Build the three measured profiles, provisioner, provider, Loran, diagnostics, collector workspace and OS against pinned public revisions. Check lockfiles, SBOM, tool hashes and the complete executed dependency chain without Python outside the workload.
- [ ] Compare shared vectors, exact evidence bytes and signature domains. Reject a forged chain, stale collateral, replay after restart, changed reference, altered endpoint, substituted provider and malformed advisory lists. Preserve newly observed valid advisory IDs.
- [ ] Confirm all four `default-v1` allowed combinations, exact warning order and denial for invalid or missing evidence. Demonstrate that private authorization and model-key operations are unreachable.
- [ ] Verify storage-independent registration, rejection of workload placement at zero storage, unchanged unrelated volumes and fresh enrollment after cold restart.
- [ ] Deploy the signed public-model archive through the test ASP on authorized storage. Exercise a cache miss, a cache hit, altered bytes, and rejection of unapproved retrieval sources. Match pool, operation, revision, application, Actr key, live instance, generation, archive, OCI and model digests across Agent, supervisor and Loran. Observe ready only after fresh checks, with no Publisher upload.
- [ ] Validate encrypted Responses creation, polling, cancellation, known public answers, a stream interrupted by revocation, renewal, supersession and denial of old leases and replayed ciphertext. Include a client in a separate process and verify the live registered route independently of a local loopback probe.
- [ ] Inject service restarts, concurrent placements, storage pressure, lost supervision and failed cleanup. Prove device denial before grant and after release, empty process and mount state, preserved host permissions and quarantine when uncertain.
- [ ] Retain redacted run summaries and separate results for each OS gate. Keep exact release commitments and operation details with the operator’s acceptance evidence. Review the final release contents against the approved inputs.
