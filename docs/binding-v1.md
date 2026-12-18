# Compute evidence binding v1

The public compute protocol specifies the exact byte binding for hardware evidence. The implemented evidence profile covers one accelerator. Conformance checks can generate a synthetic model digest and a `serve-session` challenge locally. Index 20 is the SHA-256 of the canonical array `[purpose, scope_inputs.model, scope_inputs.archive]`. Use authentic hardware reports and approved references for deployment qualification.

## Fixed context

Use RFC 8785 JSON Canonicalization Scheme (JCS) through the shared Actrium protocol. All input fields below are JSON strings. Use UTF-8 bytes without a BOM or trailing newline. Encode binary values as lowercase hexadecimal and counters as base-10 strings without leading zeros. Reject duplicate, missing, extra, empty or noncanonical fields. No implicit defaults.

The context is exactly this ordered array. The table identifies authoritative values and prevents the caller from choosing acceptance conditions.

| Index | Value | Source |
| --- | --- | --- |
| 0 | `actrium/compute-context/1` | Domain tag |
| 1–2 | Challenge ID (16 random bytes), nonce (32 random bytes) | Loran CSPRNG and challenge store |
| 3–5 | Realm, canonical ActrId, principal ID | Current authenticated registration |
| 6–7 | Actr state revision and state digest | Loran's cross-checked, versioned stable state |
| 8–9 | Actr public key SHA-256 and runtime instance ID | Current credential and fresh launch, checked against the assignment |
| 10–12 | Service ID, deployment revision, lease generation | Authenticated live ASP assignment |
| 13–14 | Profile sequence and policy digest | Accepted signed Realm Profile and verifier policy |
| 15–17 | Deployment digest, approved reference-set digest, launch facts digest | Approved assignment, verifier configuration and measured runtime |
| 18–20 | Audience, purpose, object scope digest | Verifier-authorized challenge purpose and signed deployment object |
| 21–22 | Recipient public key fingerprint and channel binding digest | Approved key protocol, proof of possession and current authenticated session |
| 23 | Challenge expiry in Unix milliseconds | Verifier clock |

Digests are 32 bytes before hex encoding. The versioned launch digest at index 17 commits to the live Actor, ASP operation, revision and generation, instance, signed deployment digest, inventory, Guest entry, applied configuration and Guest keys. The signed deployment and verifier policy separately bind approved releases and references. Use the typed, domain-separated public implementations in `actr-protocol`.

The trusted launcher assembles facts from its verified snapshot and the supervisor's live record. Loran reconstructs the context from its approved deployment and registered Actor. The launcher proves possession over the challenge and the original evidence frame. Hyper proves possession using the current Actor key. The Guest proves possession over the launch, challenge, purpose and model. The service session adds the approved peer proof for the negotiated endpoint. [Peer authorization and session protocol](serving-sessions.md)

For runtime admission, indices 21–22 select the launcher key and its control channel. For serving they select the Guest agreement key and inner channel transcript. The signed object scope binds the public model selection and complete archive. The verifier accepts `runtime-admission` and `serve-session` in their distinct audiences.

## Binding procedure

```text
context_digest = SHA256(JCS(context))
gpu_nonce = SHA256(JCS(["actrium/gpu-nonce/1", hex(context_digest)]))
gpu_bytes = collect_gpu_evidence(gpu_nonce)
gpu_digest = SHA256(gpu_bytes)
report_data = SHA512(JCS(["actrium/cpu-report/1", hex(context_digest), hex(gpu_digest)]))
cpu_evidence = collect_cpu_evidence(report_data)
```

Hash the exact byte sequence carried by the GPU evidence field. Do not parse and serialize the evidence again. For the dstack `nvattest::collect_evidence` wrapper this is the returned evidence byte array. Record the precise format ID in the authenticated launch profile. Never substitute a boot-time report for a live challenge.

The verifier selects the CPU and accelerator adapters from the approved profile before decoding. The injected Rust appraiser checks original signatures, endorsements, vendor status, collateral, boot replay and the requested binding. Loran independently checks the authenticated nonce, exact report data, measurements and the current assignment. A replay of a different live report fails the binding comparison.

**Claim limit.** The two report challenges associate evidence with the request. Physical attachment requires an independent authenticated observation. Keep that dimension `Unknown` when evidence does not establish it. Under `default-v1`, successful required checks can authorize the approved public scope without an attachment warning. [Admission matrix](loran-verifier.md#default-v1-admission)

## Evidence checks

Use the [shared evidence crate](../crates/nahwa-evidence/src/lib.rs) to check the synthetic byte sequences. The collector retains the original GPU array with `RawValue`. The [single-bank parser](../crates/nahwa-evidence/src/ccel.rs) accepts the supported EDK2 SHA-384 profile and rejects partial events, mixed trailing padding and unsupported layouts. The appraiser independently checks replay against all four quote-covered RTMRs and preserves the authenticated advisory IDs. Other firmware layouts need separate qualification.

The [accelerator adapter](../crates/nahwa-appraiser/src/nvidia.rs) verifies the nonce, report and reference integrity measurements, driver and firmware identity, and required certificate chains and OCSP status. Device certificate identifiers are hashed before returning observations to the verifier. An explicitly approved missing GPU OCSP expiry exception remains scoped to the exact approved development deployment. A failed OCSP status cannot use this exception.

The evidence envelope is capped at 128 KiB. Decoded CCEL and quote fields are each limited to 64 KiB, and GPU evidence is limited to 32 KiB. The signed compute transport is separately limited to 256 KiB. Reject unexpected fields, noncanonical encodings, absent mandatory reference inputs, stale challenges and conflicting evidence.

## Result and rejection tests

The public receipt signs a versioned result over the bound context, evidence and assessment digests, issuance, expiry, revocation generation and result ID. The accompanying signed Guest ticket projects the same decision and included observations. Verify both against the expected identity, scope, policy, warnings and current authority. The offline auditor checks historical signatures and linkage. Live admission still requires the authoritative current result.

| Mutation | Expected behavior |
| --- | --- |
| Change any context field without re-attestation | A different context digest, GPU nonce and CPU report data |
| Append one whitespace byte to the synthetic GPU input | The same GPU nonce, a different GPU digest and different CPU report data |
| Replace the Actr key, recipient or session after challenge creation | Reject the stale binding before release |
| Use the same valid submission after consuming the challenge | Reject the replay, including after restart. An authorized current lookup is a distinct operation. |
| Pass authentic CPU and GPU reports without attachment evidence | Keep attachment `Unknown`. After the other required checks pass, return scoped `ALLOW` without an attachment warning. |

For a locally generated ASCII-only fixture, compact UTF-8 JSON suffices to reconstruct the canonical array. Implementations use the shared canonicalization rules and enforce field semantics. Keep generated test inputs and outputs outside published materials.
