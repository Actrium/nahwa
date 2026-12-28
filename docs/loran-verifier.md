# Loran Verifier integration

Loran owns the one-use challenge, authenticated subject and lease, evaluation of hardware observations, current result and final Realm signature. The optional public compute verifier accepts a typed `AttestationProvider`. The `nahwa-loran` entry point supplies the Rust hardware appraiser and independently provisioned references, roots and budgets. A public Actrium build needs no Nahwa dependency. [Trust boundaries](architecture.md#execution-and-trust-boundaries)

## Trust and provider boundary

| Question | Authority and check |
| --- | --- |
| Is the Actor current? | Loran checks the AIdCredential, registered key, active Realm membership and accepted Profile. Hyper proves possession with its existing Actor key. |
| Is the launch assigned and approved? | Loran binds the current operation, deployment revision and exclusive GPU lease to the ASP direct approval, verified artifact and live launch identity. |
| Are the reports authentic? | The Rust provider validates original CPU and accelerator evidence, boot measurements, endorsements, trusted time and revocation. |
| Are the reports for this request? | Loran reconstructs the expected context from approved inputs, then checks the authenticated GPU nonce, CPU report data, evidence digests, measurements and role-specific proofs. |
| Can this peer send data? | Each Hyper endpoint needs a current signed RPC grant for the actual authenticated channel, route and invocation. A measured grant also requires the admitted Service and its current execution binding. |

Appraisal is an in-process library call in Loran Verifier. Vendor tools use separately bounded child processes where required. Select CPU and accelerator evidence formats, provider combination and reference digests from approved inputs before decoding. Honor request deadlines and cancel on provider failure. A provider returns observed facts or typed errors. It has no signing authority or alternate admission path. [Provider selection and limits](rust-migration.md#loran-integration-decision)

## Public integration points

| Public component | Integration |
| --- | --- |
| `actr-protocol/src/verifier/compute` | Canonical context, exact evidence framing, scoped transport, receipts, warnings and versioned possession proofs |
| `loran-server/src/service/http/verifier/attestation` | Optional router, protected configuration, provider integration, assignment and identity checks, single-use ledger and policy |
| `asp-protocol` and `loran-asp` | Signed release metadata, the live assignment and independent slot fencing |
| `actr-hyper` | Use the live Actor identity for possession proofs, authenticated peer routing and channel-pinned RPC authorization. The measured, independently signed `actr` Runtime composes the public OCI guest and policy interfaces through `actr oci managed-relay`. |
| Realm Signer | Sign exact versioned inputs. The verifier checks returned signatures before publishing. |

## Fresh ASP deployment inputs

For `nahwa-loran compute`, supply `--config`, `--vendor`, `--approval` and
the mandatory [baseline and ASP pins](measured-boot.md#provisioning-capable-release-baselines).
The approval directory contains `direct-approval.json`, the identical
embedded deployment as `deployment.json`, `profile.json`, `reference.json`
and `endorsements.json`. Use the existing ASP store for live authorization.
An offline snapshot cannot replace current ASP state. `compute-key` only
resolves the public Realm assurance key.

## Request and state model

The verifier composition exposes `POST /verifier/v1/compute/{op}`. Requests bind the operation, launcher, scope, nonce and deadline in a versioned signed envelope. The underlying evidence envelope has its own 128 KiB cap and per-object limits. The signed transport has a 256 KiB cap. [Wire and proof details](binding-v1.md)

| Operation group | State transition |
| --- | --- |
| `registration` | Authenticate the managed Service and approved live launch against current Realm state and assignment. |
| `challenge`, `evidence` | Issue and consume a single-use runtime-admission challenge. Require launcher, Actor and Guest proofs. Appraise once and recheck authoritative state before signing and publication. |
| `current`, `ready` | Read and verify the current scoped result, or mark readiness against a current runtime admission. |
| `invalidate` | Fence the affected instance and invalidate dependent authority. |
| `acquire`, `renew`, `status`, `revoke`, `release`, `quarantine` | Reconcile the authoritative GPU slot and independent generation. |

`runtime-admission` is the sole compute purpose. It is addressed to the launcher, verified once at startup, and gates read-only model publication and local `SessionGate` admission. After startup admission succeeds, live RPCs, reconnections, DataStreams, and MediaStreams are decoupled from online Verifier availability or report expiry; the Verifier continues collecting `actr-state` evidence and projecting Discovery assurance (`runtime_assurance`, `baseline_status`, and Debug markers). The `/rpc-authorization/query` HTTPS endpoint remains available for explicit inspection and binds startup admission without requiring live `controlled` state or capping grant TTL to five seconds.

The signed AppProfile must explicitly set `measured_rpc` to `true` on the protected target and pin the Realm Verifier. Startup admission binds the live Service identity, runtime instance, deployment, Guest, and GPU lease generation to the verified hardware evidence. Controlled Discovery assurance requires a signed non-Debug release with matching closed OCI network and baseline status; a Debug release remains explicitly marked and is not projected as controlled.

Preserve consumed challenges and the signed result projections needed for independent audit. Keep raw evidence and credentials out of durable receipts and status output. The audited projection authenticates history. A relying endpoint still checks current authoritative state.

## `default-v1` admission

The verifier evaluates required evidence once per challenge and applies one decision. A failed required check or a contradiction yields `DENY` and no usable grant. The matrix applies when the identity, lease, approved measurements, CPU, boot and accelerator checks all pass.

| Authenticated CPU TCB | Physical attachment | Decision | Warnings in order |
| --- | --- | --- | --- |
| `UpToDate` | `Verified` | `ALLOW` | None |
| `UpToDate` | `Unknown` | `ALLOW` | None |
| `OutOfDate` | `Verified` | `ALLOW` | None |
| `OutOfDate` | `Unknown` | `ALLOW` | None |

The authenticated CPU TCB status and advisory IDs remain in the signed result. The policy treats `UpToDate` and `OutOfDate` identically for decisions and warnings. Reject malformed or duplicate IDs. Missing attachment evidence preserves the signed `Unknown` finding without emitting a warning. Failed vendor status, stale collateral, unapproved measurements and contradicted attachment fail the associated check.

A missing GPU OCSP expiry requires an explicitly approved exception tied to the exact deployment and its authorized development scope. The GPU OCSP status must still verify successfully. Record use of the exception in the signed findings. Loran signs the result and the Guest-facing projection of the same admission. Receipts bind `default-v1`, measured facts, warnings, the specific request and current assignment. The policy only admits the approved public scope. Private prompts, private models and key release are outside it.
