# Updating the separately installed Actr Runtime

The optional operator build can replace the launcher’s measured `tools/actr`
on Linux x86-64. It never edits the UKI, GPT, OS filesystem, immutable
Runtime partition, supervisor or model archive. A successful switch changes
the executable for the **next** launch. It does not change what the current
boot measured. Hosts that execute only the Runtime embedded in the signed
disk need a new qualified image to change that boot-time selection.

The procedure below applies to an existing managed deployment with a
completed lease. It requires local root access and a writable launcher
state directory under `/data`. Keep the operator build separate from the
thin service executable.

```sh
cargo build --locked --release -p nahwa-runtime --no-default-features --features operator
```

## 1. Review the pairing and stage the executable

Use the [image builder](../images/actrium-os/dev/PRERELEASE.md) to produce
the signed Runtime manifest and a separate executable. Retain the reviewed
build output for `bin/actr` or extract it without privileges from the verified
Runtime image. Supply these files in an operator-controlled directory
outside the launcher’s live tools. Use absolute, canonical paths beneath
`/data`. Directories and files must belong to root and must not be writable
by other users. Do not use links, set-ID files, or a trust key delivered by
the candidate itself.

- `manifest.json` and its raw Ed25519 `manifest.sig`
- `runtime.squashfs` and its separate `runtime.verity`
- `bin/actr`, or a separate `ENTRY` argument pointing to that same executable

Provision `ROOT/control/runtime-policy.json` independently. Use exactly
these fields. All digests and raw Ed25519 public keys use 64 lowercase
hexadecimal characters. The activation signer already pinned in
`ROOT/control/accounts.json` as `operator` must differ from the release signer.

| Field | Trusted source |
| --- | --- |
| `runtime_public_key` | Approved Runtime release signing key |
| `rootfs` | Independently accepted OS verity root for this exact hardware and OS pairing |
| `supervisor_sha256` | Approved digest of the installed `tools/actr-oci-supervisor` |
| `current_sha256`, `current_version` | Previously approved service Runtime and version |
| `minimum_version`, `minimum_generation` | External release floor and minimum positive retired lease generation |
| `manifest_sha256` | SHA-256 of the approved candidate’s exact signed manifest bytes, including its final newline |

Use canonical numeric versions `MAJOR.MINOR.PATCH` or
`MAJOR.MINOR.PATCH-rc.N` with positive candidate number. Approve the
pairing only after testing its ABI and dependencies with the installed
supervisor. The operator checks the exact approved pairing and executable
digest. It cannot establish compatibility from a version number alone.

```sh
"$OPERATOR" confidential runtime stage "$ROOT" "$BUNDLE" "$ENTRY"
```

Staging can run while the old service is active. It requires a new
version and executable digest and accepts only the preview manifest with
`admission` set to `none`. It checks the original signature, the complete
SquashFS digest, the headerless verity tree, the verity root and the
signed x86-64 executable digest. It never executes the candidate.
The resulting directory `ROOT/control/runtime-<manifest_sha256>` is
private and cannot be silently replaced by another stage. The command
returns the manifest and policy digests. Compare both with independently
approved values before proceeding.

## 2. Drain the previous deployment and authorize activation

Stop new placements, revoke serving sessions and runtime grants in
Loran, stop the managed workload, and confirm the ASP lease was released.
Stop the local broker after it has retired the workload. Confirm the
cgroups are empty, private device grants and mounts are gone, and the
accelerator is idle. Resolve quarantined leases first. A failed stop,
an expired lease, or absence of a process alone cannot authorize an update.

The offline operator reviews the authoritative retirement and release
records, then signs a one-use activation document. Use compact, key-sorted
canonical JSON with one final LF and exactly these fields.

| Field | Value |
| --- | --- |
| `format` | `nahwa.runtime.activation/1` |
| `policy_sha256` | SHA-256 of the exact reviewed `runtime-policy.json` file |
| `retired_deployment` | Hex digest from `actr confidential sign-deployment` for the old deployment |
| `lease` | Complete final `asp_protocol::accelerator::Lease` object from that assignment, including the owner and fencing generation |
| `revoked`, `drained`, `released` | All three must be the JSON boolean `true` after verification |
| `issued_ms`, `expires_ms` | UTC Unix milliseconds, valid for at most five minutes and ending by the expiry of the old signed deployment |

Sign the exact bytes with the separately held deployment operator key.
Only the document and its detached 64-byte signature go to the host as
`ROOT/control/runtime-activation.json` and `runtime-activation.sig`.
Keep all signing seeds off the host. The offline document attests to the
operator’s review. It cannot substitute for a live Loran or ASP response.

```sh
"$OPERATOR" confidential runtime activate "$ROOT" "$MANIFEST_SHA256"
```

Activation verifies the signed retirement permit, old signed deployment
and staged executable. It acquires exclusive maintenance guards, rechecks
the retired inventory and device, retains the old executable as
`previous-actr` in the private stage, and atomically renames the verified
candidate over `ROOT/tools/actr`. The control and tools directories must
share a filesystem. If a crash interrupts activation, inspect the exact
installed digest before retrying. A failure after rename may leave the
new binary installed. Keep the service stopped until its state is resolved.

## 3. Require a fresh admission

An activation response has `admission=false` and `started=false`.
Recompute the inventory, review the changed Runtime with the matching
policy and measurements, and issue a new signed deployment. Update the
Verifier’s authorized input and retire the old deployment. Start through
ASP with a fresh generation, launch identity and endpoint keys. Loran
must verify fresh evidence before admission, and must authorize a new
serving session before any user data enters the workload.

Local disk state cannot prove permanent rollback protection. Keep release
floors, accepted deployment digests and revocations in independent
authoritative state. A restored disk must not regain admission with old
grants. The automatic path rejects same-version and downgrade requests.
An emergency rollback requires independent recovery approval, a newly
authorized deployment and fresh verification. Merely copying
`previous-actr` back is never a recovery authorization.
