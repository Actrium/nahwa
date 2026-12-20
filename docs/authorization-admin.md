# Versioned authorization for a dedicated Service

Keep the control authority on storage independent of every Guest, application
database, deployment and baseline snapshot. Mount the same authority read-only
inside the ASP and Verifier namespaces at `/var/lib/nahwa-verifier/authority`.
Only the administrator on the control host may update it. Use a single writer,
a root-owned, non-symlink directory per canonical Service UUID and no group
or other write permission anywhere in the path. Protect this volume against
rollback using the control host's independent recovery policy. Restoring this
volume together with a Guest or deployment invalidates the rollback guarantee.

## Publish and rotate

1. Authenticate the exact Service and pool UUIDs, publisher identity, operator,
   signed release and deployment, storage identity, app selection and measurements.
   For each changed document allocate a strictly increasing `generation` between
   1 and 9007199254740991. Keep `issued_ms` on grants, releases and baseline
   approvals. It rejects future issuance. Omit `expires_ms` on these five inputs.
2. Use `provision_media.py issue-grant` for `actrium.storage-grant/2` and
   `actrium.workload-grant/2`. Bind storage to the SHA-256 of the exact profile
   bytes in `profile_sha256`, along with rootfs, original service_scope, service,
   pool, Agent public key, volume and quota. The workload binds the storage
   envelope, complete signed deployment document bytes and package digest.
   Use `bundle-grants` with a strictly increasing transport sequence.
3. Supply canonical ASCII JSON with lexicographically sorted keys, compact
   separators and one trailing LF. Every pin has fields `generation`, `sha256`
   and `state` (`active` or `revoked`). In `authority.json` provide `service`,
   `pool`, `storage`, `workload`, `release` and `deployment`. The last four
   fields are pins. For storage-only preparation set the last three to null.
   Use SHA-256 of the complete signed grant envelope bytes for each grant,
   and the operator commands' `approved_release` and `deployment_sha256` values
   for release and deployment. The latter are domain-separated signing input
   digests. The workload grant's `deployment_sha256` instead hashes the raw
   deployment file. Never derive approval from untrusted staged material.
4. In a separate `baseline.json` use one pin for the independently approved
   [baseline](measured-boot.md), including the final LF in the approval digest.
   Install the two decisions with `scripts/authorization_admin.py SERVICE authority
   approved-pins.json --initialize` and `scripts/authorization_admin.py SERVICE
   baseline approved-baseline-pin.json --initialize`. The first installation
   creates a durable marker. Omit `--initialize` on every update. A missing
   record is an incident. Recover from an independently verified current
   checkpoint before permitting any launch.
5. Stage the corresponding delivery through authenticated ASP management at
   `PUT /pools/{id}/authorizations`. The provisioning tool performs a new
   nonce-bound HTTPS check against the signed profile's ASP using only its CA
   before mounting storage, before activating it and before protected work.
   For a disk-preserving recovery pass `actrium.pool-resume/1` with
   `reset_data` false and base64 fields `profile` and `storage`. No invitation,
   client private key or old workload ticket belongs in that document.
6. Refresh a stopped, drained placement with a higher generation signed by the
   same operator. Stage the new baseline independently. Restart the Compute Verifier after replacing its pinned deployment or
   baseline generation. Its existing guard cannot authorize a replacement.
   Start only after
   checking that the controller, worker, application and verifier agree.

## Revoke and recover

Submit the full approved pins with the selected state changed to `revoked`.
Keep that generation and digest for immediate revocation. Restoring authority
requires a new generation. The control tool serializes changes with a directory
lock and durably replaces a complete record. The worker caches a successful
check for at most five seconds. A failed check, inaccessible authority or
mismatched generation stops new work and triggers teardown. Discovery checks
fresh authority before signing and limits signed status to 15 seconds.
GPU leases, challenges, session keys, runtime admission and vendor endorsements
retain independent expiry and revocation checks. Signed cleanup and reconciliation
remain available after an authorization is retired. If the device cannot be
proved idle, leave it quarantined until reconciliation succeeds.

### Independent version witness

Provision the Service UUID directory in both
`/var/lib/nahwa-verifier/authority` and `/var/lib/nahwa-verifier/floors`.
The administrator must place these directories on distinct persistent devices
in independent recovery domains. Bind both read-only into the ASP and Verifier
with root ownership, search permission on parent directories and readable
records. The publication tool locks the witness and advances it first.
A mismatch, missing record, shared device or interrupted update denies access.
After an interrupted rotation, rerun the same approved update. Never initialize
from a Guest or an ASP database. A simultaneous rollback of both devices is
outside the trust model and requires independent recovery evidence.
