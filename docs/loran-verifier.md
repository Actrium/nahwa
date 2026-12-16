# Loran Verifier integration

Loran owns the one-use challenge, authenticated subject and lease, evaluation of hardware observations, current result and final Realm signature. The optional public compute verifier accepts a typed `AttestationProvider`. The `nahwa-loran` entry point supplies the Rust hardware appraiser and independently provisioned references, roots and budgets. A public Actrium build needs no Nahwa dependency. [Trust boundaries](architecture.md#execution-and-trust-boundaries)

## Trust and provider boundary

| Question | Authority and check |
| --- | --- |
| Is the Actor current? | Loran checks the AIdCredential, registered key, active Realm membership and accepted Profile. Hyper proves possession with its existing Actor key. |
| Is the launch assigned and approved? | Loran binds the current operation, deployment revision and exclusive GPU lease to the signed approval, verified artifact and live launch identity. |
| Are the reports authentic? | The Rust provider validates original CPU and accelerator evidence, boot measurements, endorsements, trusted time and revocation. |
| Are the reports for this request? | Loran reconstructs the expected context from approved inputs, then checks the authenticated GPU nonce, CPU report data, evidence digests, measurements and role-specific proofs. |
| Can this peer send data? | The relying endpoint needs a current `serve-session` result, the admitted model and its exact peer–Guest transcript. |

Appraisal is an in-process library call in Loran Verifier. Vendor tools use separately bounded child processes where required. Select CPU and accelerator evidence formats, provider combination and reference digests from approved inputs before decoding. Honor request deadlines and cancel on provider failure. A provider returns observed facts or typed errors. It has no signing authority or alternate admission path. [Provider selection and limits](rust-migration.md#loran-integration-decision)

## Public integration points

| Public component | Integration |
| --- | --- |
| `actr-protocol/src/verifier/compute` | Canonical context, exact evidence framing, scoped transport, receipts, warnings and versioned possession proofs |
| `loran-server/src/service/http/verifier/attestation` | Optional router, protected configuration, provider integration, assignment and identity checks, single-use ledger and policy |
| `asp-protocol` and `loran-asp` | Signed release metadata, the live assignment and independent slot fencing |
| `actr-hyper` | Use the live Actor identity for possession proofs and authenticated peer routing. The embedded, independently signed `actr` Runtime composes the public OCI guest and policy interfaces through `actr oci managed-relay`. |
| Realm Signer | Sign exact versioned inputs. The verifier checks returned signatures before publishing. |

## Request and state model

The verifier composition exposes `POST /verifier/v1/compute/{op}`. Requests bind the operation, launcher, scope, nonce and deadline in a versioned signed envelope. The underlying evidence envelope has its own 128 KiB cap and per-object limits. The signed transport has a 256 KiB cap. [Wire and proof details](binding-v1.md)

| Operation group | State transition |
| --- | --- |
| `registration` | Authenticate the managed Service and approved live launch against current Realm state and assignment. |
| `challenge`, `evidence` | Issue and consume a single-use challenge. Require the appropriate launcher, Actor, Guest and peer proofs. Appraise once and recheck authoritative state before signing and publication. |
| `current`, `ready` | Read and verify the current scoped result, or mark readiness against a current runtime admission. |
| `revoke-session`, `invalidate` | Fence the affected channel or instance and invalidate dependent authority. |
| `acquire`, `renew`, `status`, `revoke`, `release`, `quarantine` | Reconcile the authoritative GPU slot and independent generation. |

`runtime-admission` is addressed to the launcher and gates read-only model publication. After the admitted model and engine are ready, `serve-session` binds the separate Guest and peer keys to the current parent admission. Readiness alone cannot authorize traffic. Bound signed grant expiry by current assignment, collateral and parent admission. Revoke dependent results on stale identity, generation change, expired parent or lost supervision.

Preserve consumed challenges and the signed result projections needed for independent audit. Keep raw evidence and credentials out of durable receipts and status output. The audited projection authenticates history. A relying endpoint still checks current authoritative state.

## `default-v1` admission

The verifier evaluates required evidence once per challenge and applies one decision. A failed required check or a contradiction yields `DENY` and no usable grant. The matrix applies when the identity, lease, approved measurements, CPU, boot and accelerator checks all pass.

| Authenticated CPU TCB | Physical attachment | Decision | Warnings in order |
| --- | --- | --- | --- |
| `UpToDate` | `Verified` | `ALLOW` | None |
| `UpToDate` | `Unknown` | `ALLOW` | `GPU_PHYSICAL_BINDING_UNKNOWN` |
| `OutOfDate` | `Verified` | `ALLOW` | `CPU_TCB_OUT_OF_DATE` |
| `OutOfDate` | `Unknown` | `ALLOW` | `CPU_TCB_OUT_OF_DATE`, `GPU_PHYSICAL_BINDING_UNKNOWN` |

Authenticated advisory IDs remain in the signed result. Reject malformed or duplicate IDs. New valid IDs do not by themselves change admission. Missing attachment evidence preserves `Unknown`. Failed vendor status, stale collateral, unapproved measurements and contradicted attachment fail the associated check.

A missing GPU OCSP expiry requires an explicitly approved exception tied to the exact deployment and its authorized development scope. The GPU OCSP status must still verify successfully. Record use of the exception separately from the two hardware warnings. Loran signs the result and the Guest-facing projection of the same admission. Receipts bind `default-v1`, measured facts, warnings, the specific request and current assignment. The policy only admits the approved public scope. Private prompts, private models and key release are outside it.
