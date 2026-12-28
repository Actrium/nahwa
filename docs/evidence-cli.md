# Evidence diagnostics

Build the operator feature in a separate working directory, following the
[build prerequisites](rust-progress.md#build-prerequisites). The service
Runtime does not need operator commands.

```sh
cargo build --locked --release -p nahwa-runtime --bin actr --no-default-features --features operator --target-dir target/operator
```

These commands never issue a ticket or authorize access. Only Loran can
consume a live challenge, check identity, policy and lease state, and
decide admission. Keep configurations, reports, output, and sensitive
arguments inside the approved diagnostic environment.

## Inspect and verify the same evidence

Supply the exact canonical evidence envelope on standard input, without
an added newline, encoding change or wrapper. The frame limit is 128 KiB.
Both commands require four independently authenticated expectations.
Each is a 32-byte value encoded as 64 lowercase hexadecimal characters.

| Argument | Trusted source |
| --- | --- |
| `CONTEXT` | Context digest of the signed challenge |
| `REFERENCE` | Reference digest from the approved deployment |
| `PROFILE` | Approved hardware profile digest for that reference |
| `FRAME_SHA256` | Commitment to the original envelope from the authenticated launcher proof |

Verify the sources of these expectations separately. Recomputing them
from a submitted frame would lose the independent binding.

```sh
actr confidential evidence inspect "$CONTEXT" "$REFERENCE" "$PROFILE" "$FRAME_SHA256" < "$FRAME"
actr confidential evidence verify "$CONTEXT" "$REFERENCE" "$PROFILE" "$FRAME_SHA256" "$CONFIG" < "$FRAME"
```

`inspect` checks framing, the profile, the accelerator challenge and the
boot-log replay. Its output has `vendor_signatures_checked=false`.
`verify` runs the same hardware appraiser as the live provider. It
checks the TDX quote, report data, boot measurements, collateral,
accelerator nonce, measurements, signatures and revocation responses.
A successful hardware diagnostic returns `observations` with
`vendor_signatures_checked=true`. A missing accelerator OCSP expiration
remains unknown. The diagnostic cannot enable an expiration exception.
Neither command establishes current challenge freshness, physical device
attachment or policy acceptance. Both return `live_status_checked=false`
and `admission=false`. Failures exit nonzero.

## Trusted verifier configuration

Set `CONFIG` to an absolute canonical path to a private JSON file of at
most 16 KiB. Use a regular file with one link and mode `0600`, owned by
the account running the tool. Keep it separate from the evidence and
obtain the digests from a reviewed software inventory. Duplicate keys
and unknown fields are rejected.

| JSON field | Required value |
| --- | --- |
| `nvattest` | Absolute path to the approved Linux x86-64 NVAT 2.1.0 executable |
| `libnvat` | Absolute path to its matching library file |
| `cli_sha256`, `lib_sha256` | Distinct nonzero SHA-256 digests in lowercase hex |
| `work_dir` | Canonical absolute directory owned by the operator, mode `0700`, on a filesystem supporting execution |
| `collateral_origin` | Approved HTTPS origin for DCAP collateral, with no credentials, path, query or fragment |
| `service_td` | Optional approved service TD measurement in 96 lowercase hex characters. Omitting it requires no nonzero service TD measurement. |

Both vendor files must be single-link regular ELF files, with no group
or other write access. Supply the actual library file instead of a
symlink. The appraiser stages private digest-checked copies, checks
the exact executable version, and runs local GPU verification with a
cleared environment. Allow approved collateral retrieval. The version
check has a five-second deadline, GPU verification has 75 seconds,
and the overall hardware appraisal budget is 95 seconds.

## Audit prior receipts

```sh
actr confidential evidence audit "$ASP_APPROVAL_DIGEST_HEX" "$DEPLOYMENT_DIR" < "$RECEIPTS"
```

Obtain the 32-byte `DirectDeploymentApproval::digest()` independently
from trusted ASP records and pass it as lowercase hex. It is a protocol
digest, distinct from the hash of a JSON file. Put the corresponding
`direct-approval.json` in the directory. The CLI validates the approval,
the signed authority digest, the embedded deployment and the ordered
receipt journal. An optional `endorsements.json` must scope a missing-expiry
exception to that deployment. A historical receipt cannot establish current
authorization.
