# Qualification and rollout

Phase 1 qualifies managed remote attestation and public-scope inference on an approved Linux CVM. Phase 2 builds and verifies Actrium OS and qualifies a separately booted native canary. Preserve separate evidence for each environment and each gate. [Implementation record](rust-progress.md)

## Work sequence

### Phase 1 End-to-end remote attestation

Qualify the signed local archive, protected launch, managed Service registration, direct accelerator assignment and signed `runtime-admission` together. Establish a separate Viewer identity and prove serving and lifecycle behavior before closing end-to-end acceptance.

| Check | Pass condition |
| --- | --- |
| Supply chain | Bind the current signed operator approval, whole archive, OCI and runtime layers, model index, approved workload and platform references. Reject any substitution. |
| Placement and isolation | Match ASP operation, deployment revision and slot. Verify the measured Guest, private device nodes, cgroup controls, filesystem views and allowed egress. |
| Registration and challenge | Check the registered Actor credential and the appropriate role-specific proofs. Consume a fresh challenge and verify the original bound reports. |
| `runtime-admission` | Verify the Realm signature and exact scope of a current `default-v1` grant. Keep model reads unavailable until admission, then check engine identity against the live placement. |
| `serve-session` | Establish a fresh peer–Guest transcript and confirm a known public inference reply over an authenticated encrypted route. The co-located mode uses a separately enrolled Viewer. Verify the external route independently before qualifying that mode. |
| Lifecycle | Renew the active grant, close an affected stream on revocation, restart with fresh instance keys and an authoritative generation, and reject stale references and replay. Verify process, mount and device cleanup and demonstrate quarantine on uncertain cleanup. |

### Phase 1 evidence record

Retain the approved profile, component versions, artifact and model commitments, signed assessment, issue and expiry times, rejection cases, cleanup and relying-party result in the operator-controlled record. Generate synthetic inputs locally for conformance tests. Keep test data, outputs and acceptance records outside published materials.

`default-v1` yields one scoped public decision. Preserve the observed TCB, advisory IDs, physical attachment and exact warnings in the signed result. Missing required evidence, invalid proof, revoked components or contradicted attachment yield no usable grant. Private model access and key release are outside Phase 1. [Admission matrix](loran-verifier.md#default-v1-admission)

### Phase 2 Actrium OS migration

The Actrium OS 0.1.0-rc.1 workflow uses Ubuntu 24.04 and mkosi 26 for offline assembly, signed UKI, separate integrity for the OS and independently versioned Runtime, independent readback and isolated QEMU. Qualify NVMe and virtio Secure Boot and negative boot cases against the exact image used for release. Native CVM support requires separate qualification.

| Gate | Scope and evidence |
| --- | --- |
| G0 · Inputs | Verify the pinned Ubuntu Noble packages, mkosi tools, build configuration, independently approved signing anchors and complete component inventory. |
| G1 · Assembly | Rebuild the root offline and verify users, units, libraries, policy, signed Runtime and release boundary. Inspect files and read back the signed disk independently. |
| G2 · QEMU | Exercise isolated UEFI and Secure Boot, UKI, both integrity roots, signed OCI smoke where applicable, and failure on damaged, missing or ambiguous inputs. |
| G3 · Native CVM | Boot the exact image on a fresh canary and verify trusted boot, quote references, fresh enrollment and rejection of prior keys and references. |
| G4 · Native accelerator | Qualify direct device grants, attributed inference, real evidence, encrypted RPC and cleanup on that natively booted image. |
| G5 · Release | Repeat approved clean builds, pin signed artifacts and references, check recovery and support rollback without reviving stale authority. |

An extracted-userspace check uses the running host kernel and driver. Its results apply to that environment. Verify native image measurements on a separately booted canary. [Build gates](../images/actrium-os/BUILD.md#5-implementation-milestones-and-stop-conditions) · [Image acceptance](../images/actrium-os/README.md#image-acceptance)

## Actrium OS release record

Use the image's independent public anchors and expected release digest. Verify `actrium-os-0.1.0-rc.1-x86_64.qcow2`, signed release and Runtime manifests, UKI, both integrity roots, staged components and effective boot components through disk readback. Record the two phase boundaries and attach the scoped public compatibility and qualification results. Require a new instance when changing measured Runtime or release inputs. [Operator build and verification instructions](../images/actrium-os/dev/PRERELEASE.md)

## Hardware record

Collect the exact product, memory and firmware versions, CPU TEE kind, kernel and driver, device count, protection mode and debug state. Match authenticated vendor evidence and approved measurement references independently. Treat kernel flags, local hardware status and test computations as supporting inventory. Do not publish device identifiers. Run the same functional probe before and after confinement. Check that access fails before the grant and after cleanup.

## Required negative cases

| Condition | Expected outcome |
| --- | --- |
| Wrong archive, publisher, package selection, OCI or runtime layer, model file or signed resource range | Reject launch or fence the active grant. |
| Missing permission, stale lease, unsupported CDI input or mismatched device | Expose no accelerator. |
| Good CPU quote with missing, stale or invalid GPU evidence | Deny admission. |
| Verified evidence with missing physical attachment proof | Preserve `Unknown`. After all other checks pass return the scoped public decision with the attachment warning. |
| Replayed nonce, old Actor key, changed launch, replaced channel or wrong recipient | Reject the new grant. |
| Policy, assignment or parent grant changes during appraisal or signing | Discard or invalidate the result. |
| Provider fails, required collateral is stale, accelerator resets or supervisor is lost | Close dependent authority and quarantine if safe cleanup is uncertain. |
| Hyper attempts to impersonate a Front or forwards a mismatched route | Reject the caller or route. |
| Boot image, UKI, integrity tree or expected digest is missing or altered | Reject verification or fail closed at boot. |
| Public build lacks private hardware dependencies | The public workspace builds independently and unavailable protected operations fail closed. |

## Operational follow-up

Reconcile durable GPU leases after node loss and confirm cleanup before releasing a slot. Candidate publication does not close native gates. Keep each signed release and reference set separately pinned. Stage promotion only after the complete qualification required for the deployment.
