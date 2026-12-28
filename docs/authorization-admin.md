# Fresh ASP authorization and maintenance

## Establish authority

1. Use the [measured Fresh ASP profile](../images/actrium-os/PROVISIONING.md)
   for the fleet. Supply the endpoint, invitation and public ASP server CA
   through trusted per-instance User Data. ASP returns the Agent issuer.
2. Select [local storage](../images/actrium-os/PROVISIONING.md#local-data-storage)
   through User Data. Authenticate the registered pool and independently
   appraise the current boot. The Agent remains online during approval.
   Follow [boot reauthorization](../images/actrium-os/PROVISIONING.md#reboot-with-the-same-pool)
   when reusing the same system and workload disks.
3. Authorize the exact [Service assignment](serving-sessions.md#service-approval)
   through ASP. Each launch needs a matching current start or restart
   operation. Independently approve the [OS and Runtime baseline](measured-boot.md#provisioning-capable-release-baselines).
4. Run the compute verifier with the authenticated ASP inputs, measured
   profile digest, baseline directory and minimum generation. Retain
   revocation state and generation floors outside the guest rollback domain.
   Drain the old instance before replacing the assignment. Recheck the
   deployment and baseline when starting a new verifier.

## Maintain the independent OS baseline

On the verifier administration host, prepare root-owned Service UUID
directories on separate persistent devices under
`/var/lib/nahwa-verifier/authority` and `/var/lib/nahwa-verifier/floors`.
Use the [reviewed baseline record](measured-boot.md#provisioning-capable-release-baselines)
with `generation`, `sha256` and `state` in canonical JSON with a trailing LF.

```sh
scripts/authorization_admin.py "$SERVICE" baseline "$RECORD" --initialize
```

Initialize once. For updates, omit `--initialize`. The tool advances the
independent witness first and rejects rollback or reactivation of a
revoked generation. After an interrupted update, retry the same record.
It cannot publish storage, workload, release or deployment grants.

## Maintenance commands

Build the separate [operator executable](evidence-cli.md). Its commands
cannot issue deployments or compute grants. The Linux commands require an
authorized host environment with the protected service root available.

| Command under `actr confidential` | Scope |
| --- | --- |
| `profile REFERENCE` | Calculate the H20 hardware profile digest. |
| `evidence inspect`, `evidence verify`, `evidence audit` | Inspect framing, appraise evidence or verify historical signed receipts. |
| `inventory ROOT` | Measure the installed workload and host and check the launch plan. |
| `check-spool ROOT POLICY` | Check the selected archive and perform a rootless cold unpack. No launch or model publication. |
| `recover ROOT LEASE` | Reconcile a stopped, retired GPU operation with ASP. No enrollment or deployment. |

`check-spool` requires a current Broker snapshot and a matching online
direct approval. Actrium 0.16.0 does not supply this approval before a
current start or restart or after retirement. The command refuses those
cases. Keep the root-owned policy JSON private. It pins `pool`, `audience`,
`policy`, `hardware`, `guest`, `bwrap`, `umoci`, `uid` and `gid`.
A final online check must still confirm the same operation and revision.

## Revoke and recover

Retire the deployment through ASP. Stop the workload and Broker before
manual recovery. Preserve the original private lease file and root-owned
operation snapshot. The Launcher stores `cleanup-approval.json` beside
the snapshot before requesting a GPU. It identifies the original assignment
for cleanup only. A local file cannot grant access or confirm a release.

Recovery checks the operation, revision, boot binding, launcher key and lease.
ASP must confirm the generation fence over mTLS for that deployment,
device and owner. The host must independently establish drained cgroups,
removed private nodes and mounts, and an idle engine. ASP must acknowledge
release before the Broker records success. Missing state, stale credentials
or a refused transition leave recovery unconfirmed. Keep the device
quarantined. The automated Guest-exit path can reconcile only an already
recorded, locally released candidate. Neither path restores a prior boot.
