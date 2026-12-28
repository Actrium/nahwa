# Qualification and rollout

Phase 1 qualifies managed remote attestation and public-scope inference on an approved Linux CVM. Phase 2 builds and verifies Actrium OS and qualifies a separately booted native canary. Preserve separate evidence for each environment and each gate. [Implementation record](rust-progress.md)

## Work sequence

### Phase 1 End-to-end remote attestation

Qualify signed Service delivery, protected launch, managed Service registration, direct accelerator assignment and signed `runtime-admission` together. First start the Service with no Front archive on the worker and no caller online. Then load the signed Front in the Actrium browser, join as an independent Viewer and qualify encrypted RPC over each supported transport. Use an authenticated Realm AppProfile with `measured_rpc: true` on the target, a matching approval and an `actrium/compute-deployment/4` deployment. A Debug image, writable diagnostic volume or client fixture cannot qualify the controlled deployment.

| Check | Pass condition |
| --- | --- |
| Supply chain | Bind the ASP direct approval, signed direct dependency, measured RPC declaration, complete Profile, target reference and archive digests, signed RPC file digest, OCI and runtime layers, model index, approved workload, caller ACL and platform references. Reject any substitution. |
| Artifact delivery | Verify the selected cached Service and reject altered metadata or signature. Refuse a miss without an independently approved source. |
| Placement and isolation | Match the reserved Service UUID across volume approval, release, ASP and deployment. Reject collisions. Verify the externally provisioned Service credential. Match ASP operation, deployment revision and slot. Verify the measured Guest, private device nodes, cgroup controls, filesystem views and allowed egress. |
| Registration and challenge | Check the registered Actor credential and the appropriate role-specific proofs. Consume a fresh challenge and verify the original bound reports. |
| `runtime-admission` | Verify the Realm signature and exact scope of a current `default-v1` grant. Keep model reads unavailable until admission, then check engine identity against the live placement. |
| Guest IPC | Check the socket peer and complete OCI initialization. Deny model access and application calls at this point. |
| Service readiness | With zero connected callers, require model admission, measured engine health, exclusive ownership and successful Loran readiness before ASP receives Ready. Reject a request with no serving grant. |
| RPC authorization | Enroll a separate caller in the same Realm. Require the exact Actor type ACL, approved route and signed grant independently checked at each Hyper endpoint. Exercise standard FFI over Relay Noise and WebRTC SCTP/DTLS, including the actual endpoint keys, transcript and channel generation. Exclude remote inference fallback. |
| Lifecycle | Renew the active admission and RPC grants, fence affected work on revocation, reconnect with fresh channel authorization, restart with fresh instance identity and an authoritative generation, and reject stale references and replay. Verify process, mount and device cleanup and demonstrate quarantine on uncertain cleanup. |

### Phase 1 evidence record

Retain the approved profile, component versions, artifact and model commitments, signed assessment, issue and expiry times, rejection cases, cleanup and relying-party result in the operator-controlled record. Generate synthetic inputs locally for conformance tests. Keep test data, outputs and acceptance records outside published materials.

`default-v1` yields one scoped public decision. Preserve the observed TCB, advisory IDs, physical attachment and exact warnings in the signed result. Missing required evidence, invalid proof, revoked components or contradicted attachment yield no usable grant. Private model access and key release are outside Phase 1. [Admission matrix](loran-verifier.md#default-v1-admission)

### Phase 2 Actrium OS migration

Actrium OS `0.1.0-alpha.34` uses Ubuntu 24.04 and mkosi 26 for offline assembly. An unsigned UKI embeds separate verity roots for the OS and its embedded, independently signed Runtime. Both ship as one [complete release](runtime-update.md). Qualify NVMe and VirtIO UEFI boot and negative boot cases against the exact candidate. Native CVM support requires separate qualification.

| Gate | Scope and evidence |
| --- | --- |
| G0 · Inputs | Verify the pinned Ubuntu Noble packages, mkosi tools, build configuration, independently approved signing anchors and complete component inventory. |
| G1 · Assembly | Rebuild the root offline and verify users, units, libraries, policy, signed Runtime and release boundary. Inspect files and read back the signed disk independently. |
| G2 · QEMU | Require 11 baseline boots. Builds with metadata constants exercise five additional absent, empty and rejected user-data cases. QEMU makes no registration or hardware claim. |
| G3 · Native CVM | Boot the exact image on a fresh canary. Verify trusted boot, quote references, the measured Fresh ASP profile, enrollment and explicit volume activation and rejection of prior keys and references. Check registration without storage separately from workload-capable enrollment. |
| G4 · Native accelerator | Qualify direct device grants, attributed inference, real evidence, encrypted RPC and cleanup on that natively booted image. |
| G5 · Release | Repeat approved clean builds, pin signed artifacts and references, check whole-image recovery and rollback without reviving stale authority. Complete privacy and redistribution reviews before distributing binaries. |

An extracted-userspace check uses the running host kernel and driver. Its results apply to that environment. Verify native image measurements on a separately booted canary. [Build gates](../images/actrium-os/BUILD.md#5-implementation-milestones-and-stop-conditions) · [Image acceptance](../images/actrium-os/README.md#image-acceptance)

## Actrium OS release record

Use the image's independent public anchors and expected release digest. Verify `actrium-os-0.1.0-alpha.34-x86_64.qcow2`, signed release and Runtime manifests, UKI, both integrity roots, staged components and effective boot components through disk readback. Keep both phases' acceptance records, generated inputs, logs and hardware observations in the operator-controlled environment. Only reviewed source and synthetic test logic may be public. Binary artifacts remain restricted to private development until independently approved. Require a new instance when changing measured Runtime or release inputs. [Operator build and verification instructions](../images/actrium-os/dev/PRERELEASE.md)

## Hardware record

Collect the exact product, memory and firmware versions, CPU TEE kind, kernel and driver, device count, protection mode and debug state. Match authenticated vendor evidence and approved measurement references independently. Treat kernel flags, local hardware status and test computations as supporting inventory. Do not publish device identifiers. Run the same functional probe before and after confinement. Check that access fails before the grant and after cleanup.

## Required negative cases

| Condition | Expected outcome |
| --- | --- |
| Obsolete configuration disk, legacy envelope, broken trust pair or invalid invitation | Deny provisioning before workload activation. Confirm no active Broker. |
| Missing, mismatched or retired ASP approval | Reject the launch and cold spool check. Permit cleanup only after the ASP accelerator authority confirms the exact operation and generation. |
| No storage authorization, missing, occupied, substituted, unformatted or undersized volume | Preserve existing data. With valid enrollment credentials, expect `registered-storage-offline`, zero storage, the detected guest architecture, `backend="vm"` and only `actr.container/1`. Reject placement and keep the broker stopped. A clean reboot may reuse the pool after independent boot reauthorization. |
| Active Service, unreleased GPU, stale boot or mismatched state and volume pins on reboot | Reject reactivation, retain the original evidence and keep workload capacity offline. |
| An authorized cache miss without a trusted source, changed link, wrong CA or corrupt cached object | Reject delivery. Never select another origin or serve unchecked bytes. |
| Wrong archive, publisher, package selection, OCI or runtime layer, model file or signed resource range | Reject launch or fence the active grant. |
| Missing permission, stale lease, unsupported CDI input or mismatched device | Expose no accelerator. |
| Good CPU quote with missing, stale or invalid GPU evidence | Deny admission. |
| Verified evidence with missing physical attachment proof | Preserve `Unknown`. After all other checks pass return the scoped public decision without an attachment warning. |
| Replayed nonce, old Actor key, changed launch, replaced channel or wrong recipient | Reject the new grant. |
| Policy, assignment or parent grant changes during appraisal or signing | Discard or invalidate the result. |
| Provider fails, required collateral is stale, accelerator resets or supervisor is lost | Close dependent authority and quarantine if safe cleanup is uncertain. |
| Old incompatible approval, Guest or client; missing or substituted Front; invalid direct dependency; altered RPC file; incorrect caller ACL; extra placement selector | Reject the incompatible approval or deployment, or deny the incompatible client before dispatch. |
| Missing, self, cross-Realm or forged caller, wrong Actor type or undeclared route | Deny dispatch even if a valid session exists. Never take a caller ID from a control frame. |
| Valid caller with a different instance, endpoint key, handshake, channel generation or route; expired or revoked admission or grant; replayed request | Deny dispatch, retire affected work and require fresh authorization. Never downgrade to ordinary RPC or plaintext. |
| Boot image, UKI, integrity tree or expected digest is missing or altered | Reject verification or fail closed at boot. |
| Public build lacks private hardware dependencies | The public workspace builds independently and unavailable protected operations fail closed. |

## Operational follow-up

Reconcile durable GPU leases after node loss and confirm cleanup before releasing a slot. Local image verification leaves native gates open. Keep each signed release and reference set separately pinned. Stage promotion only after the complete qualification required for the deployment.
