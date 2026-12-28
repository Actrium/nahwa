# Updating Actrium OS and its embedded Runtime

Actrium OS `0.1.0-alpha.34` and the embedded Hyper Runtime
`0.1.0-alpha.34` ship in one signed release with an unsigned UEFI application. To change the Runtime,
Agent, Launcher, Provisioner or another measured system component,
build and qualify a complete OS image. Keep the running instance and
its original disks intact during evaluation.

The fifth partition stores the unencrypted pool identity. A whole-disk
replacement also replaces this state. Treat an OS upgrade as a new
enrollment. Rebinding an existing pool requires an unchanged OS root,
Agent key and Service. Local storage must still match the disk pins. Never distribute a used state partition.

## What is measured

The UKI commits to the kernel, boot parameters, initramfs and integrity
roots. The guest mounts the OS and Runtime read-only through separate
dm-verity mappings. The signed Runtime manifest binds its filesystem,
executable and OS root. The boot path verifies the exact manifest digest
before invoking systemd. The four Runtime files in the verification
archive support independent readback of that boot selection.

The Agent, Launcher and Hyper use separate builds of the same `actr`
entry point. The first two live on the immutable OS. Only the managed
Hyper role comes from `/opt/actr/runtime/bin/actr`. Provisioning verifies
the approved installed digests on a local service volume. Replacing
`tools/actr` manually would break that inventory. Keep the workstation
operator build outside the guest.

A Service's signed ZIP64 `.actr` contains its own OCI layer, inference
dependencies and model resources. ASP can deploy a new approved Service
revision on a compatible qualified image. Stage the signed Service
independently. The [Service delivery path](../images/actrium-os/PROVISIONING.md#deploy-a-signed-service)
cannot change the measured host software.

## 1. Review and qualify the replacement

1. Pin the source and SDK revisions, nine component digests, Ubuntu
   inputs, toolchain, driver and signing anchors. Check the three role
   profiles, the actual Hyper version and revision, target library
   resolution and supervisor compatibility. Keep build and signing
   material outside all release directories.
2. Use the [OS builder](../images/actrium-os/dev/PRERELEASE.md). Verify
   the new QCOW2 against independent trust anchors and the expected
   `release.json` digest. Check the GPT, UKI measurement and Runtime manifest,
   both verity mappings, the executable digests and final installed paths.
   The embedded manifest has `admission=none`.
3. Require the [isolated boot checks](../images/actrium-os/dev/README.md#disposable-boots)
   and a fresh native canary. Check the new measured trust profile and
   use a new [Fresh ASP invitation](../images/actrium-os/PROVISIONING.md).
   Preserve the old machine's credentials and state in their original
   trust domain. Never clone them to the new host.
4. Verify the new firmware chain, event-log replay, CPU and accelerator
   evidence and independently approved reference set. Confirm that an
   Agent with unavailable storage reports zero bytes and only the
   `actr.container/1` profile. Workload qualification requires usable local service
   storage, the broker, active device grants and fresh Loran decisions.

## 2. Retire the previous placement

Before transferring a live assignment, stop new placements on the old
host. Revoke serving sessions and runtime grants in Loran. Drain the
managed workload through ASP and verify the final lease, owner and fencing
generation. Confirm empty cgroups, no private device grants or model mounts
and an idle accelerator. Keep unresolved leases quarantined. An expired
lease or a missing process alone cannot establish safe reclamation.

Preserve the signed release and deployment digests, authoritative retirement
and revocation records, final device state and ASP approval privately.
For a separately authorized retirement, stop the Agent and broker after
draining, request a graceful shutdown through the trusted control plane
and confirm poweroff before changing disks. Never interrupt a running
guest as part of a build or qualification check.

## 3. Establish fresh authority

Check the new pool identity, eligible profiles, hardware inventory, signed
Service selection, caller ACL and independently approved deployment. Start
through ASP with a fresh assignment, fencing generation, launch identity
and endpoint keys. Require a new `runtime-admission` before exposing the
model and fresh channel-pinned RPC authorization before handling user data. Verify renewal,
cancellation, revocation and reclamation on the candidate. Follow the
[qualification gates](qualification.md#phase-2-actrium-os-migration).

## Recovery

If a gate fails, withhold promotion. Retain the old image, disk and
private diagnostic records. A return to a previous release requires an
independently approved, unrevoked **whole image**, current reference and
version floors, a fresh assignment, new proofs and full verification.
Keep release floors and revocations outside the guest rollback domain.
A restored disk or earlier receipt cannot prove current authority.
