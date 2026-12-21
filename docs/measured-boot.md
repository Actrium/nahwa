# TDX direct boot qualification

Alpha.34 uses an experimental unsigned UEFI application. The release signature and
Runtime signature are mandatory. An unapproved guest can execute before a
remote decision. Never provision persistent secrets, assign a protected
workload or trust an Agent solely because its OS readiness marker appeared.
Do not promote the debug image or enroll its measurements as production pins.

## Authorizing a reference

1. Authenticate the release digest and Ed25519 key independently. Verify
   release and Runtime signatures, the signed inventory, the disk readback,
   both verity trees and the embedded kernel, initrd and command line.
2. Take `boot_reference.pe_sha384` from that verified release. The restricted
   PE32+ layout requires contiguous raw sections, no certificate and no
   overlay. The digest excludes the checksum and certificate directory.
   The complete file SHA-256 remains in the signed inventory.
3. Qualify the exact firmware, MRTD, service TD, all RTMRs and original CCEL
   digest on an isolated canary. Independently reproduce the expected boot
   chain. Reject alternate loaders, EFI argument overrides, injected initrd
   and companion payloads unless their effects are excluded or measured.
   Comparing the command line in PID 1 cannot prevent earlier overrides
   such as a replacement rdinit. A TPM PCR alone is not a TDX RTMR.
4. After native qualification, copy the four lowercase hex pins from the signed
   release into the reference. Map `pe_sha384` to `uki_pe_sha384` and keep
   `kernel_pe_sha384`, `load_options_sha384` and `initrd_sha384` unchanged. Generate a new
   deployment and approval for the resulting reference digest. Old references
   without the four fields fail closed. Never auto-enroll values from a guest.
5. Require two EFI application events in RTMR1, first the UKI and then
   its kernel. RTMR2 must contain the EFI LoadOptions (UTF-16LE with one
   terminating NUL) followed by the compressed Linux initrd. Check the
   event identifiers, order and SHA-384 values against the approved pins.
   Additional events require independent qualification. The complete log,
   quote, service TD, MRTD, accelerator and workload checks still apply.

### Provisioning-capable release baselines

The signed release and lightweight attestation bind the SHA-256 of
`/etc/actrium/provision-trust.json`. Its exact bytes include the authorized
operator key and the eleven tool pins. The approved OS boot reference
authenticates the root which contains the manifest. The manifest does
not contain its own root hash.

Import the exact manifest into the verifier from the independently verified
image or its verified readback and match the signed digest. Check the
operator against the deployment signer and the tool table against the full
inventory committed by the current deployment and launch. The fresh Quote
and CCEL must satisfy the approved reference for this release. Accepting an
unsigned inventory claim from an Agent does not establish a release baseline.

Evaluate release approval and revocation when issuing or renewing admission.
An enabled resource pool still needs valid storage and workload authorization.
During an outage the guest can use its local release manifest to check installed
tools, while new or expired remote admission remains unavailable.

The Nahwa Loran composition includes these checks. Pass
`--release-baseline DIR --minimum-baseline-generation GENERATION` to its
`compute` command. Keep `DIR` under the verifier administrator's control,
separate from the operator deployment directory. It contains the approved
`approval.json` policy, independently trusted `release.pub`, signed
`attestation.json` and `attestation.sig`, exact `provision-trust.json`, and
the approved full `inventory.json`. Obtain the manifest bytes from the
independently verified image readback. Approve the full inventory separately,
including the deployment-specific CDI digest.

The administrator must also provision the independent, root-owned file
`/var/lib/nahwa-verifier/authority/<service-uuid>/baseline.json`. Its JSON
object contains the current `generation`, the lowercase SHA-256 `sha256` of
the exact `approval.json` bytes including the trailing LF, and an independent
`state`. The verifier reads this file on every approval check. A missing,
unprotected, mismatched or revoked record denies approval. It never creates
or advances the record from deployment input.

The authority administrator must atomically maintain a strictly increasing
generation, approved digest and state in rollback-protected storage independent
of the Guest and deployment directory. Reject same-generation digest changes.
Revoke an active record by changing its state to `revoked` while retaining its
generation and digest. An active replacement or reactivation requires a higher
generation. The original approval file need not be changed to revoke it. If authority
storage itself can be restored to an older snapshot, enforce the latest floor
from an independent trusted source before resuming service. A regular file on a
rollbackable disk cannot provide that guarantee alone. Keep the command-line
minimum generation at or above that trusted floor. Any temporary mismatch during
an update denies approval.

In the corresponding Loran `[services.verifier.runtime_assurance]`
configuration, set `asp_store` to the existing ASP placement database and
`baseline_status_port = 29445`. The compute authority stores runtime
admissions in the same database so publication is serialized with GPU
fencing. Preserve the previous records for audit and start a new runtime
generation after draining the old deployment.

Keep the compute status
endpoint on loopback and outside the public reverse proxy. Discovery obtains
a fresh signed status for the current runtime grant on each query. A
replaced, unavailable or revoked approval suppresses the next result. A client
that already received a signed result may display it until its next query or
the result's short expiry. Each successful authority check supplies a separate
15-second status deadline. It does not impose an expiry on the static approval.

Use canonical JSON with a trailing LF for `approval.json`. The administrator
approves these values from independent inputs.

| Fields | Approved values |
| --- | --- |
| `format`, `state` | `nahwa.os-baseline-approval/2` and `active` or `revoked` |
| `generation`, `issued_ms` | An increasing approval generation and the issuance time in Unix milliseconds |
| `os_version`, `os_release_sha256`, `attestation_sha256` | The approved release version, release manifest digest, and exact signed attestation byte digest |
| `reference_sha256`, `inventory_sha256` | SHA-256 commitments of the canonical boot reference and full runtime inventory |
| `release_key_sha256` | SHA-256 of the 32 raw Ed25519 public-key bytes. `release.pub` stores those bytes as lowercase hex followed by LF. |

## Required negative cases

Change the kernel, initramfs, verity root and EFI invocation inputs one at
a time on disposable disks. Each must fail before protected execution or
produce evidence rejected by Loran. Independently corrupt OS and Runtime
data and hash blocks. Reject stale challenges, invalid DCAP collateral,
tampered logs, a different service TD and absent or repeated EFI application
events. A local hash mutation or QEMU boot cannot establish native firmware
coverage. NVIDIA modules in this preview rely on the verified root and a
kernel accepting unsigned modules. Qualify driver loading and device access
on the canary before enabling any deployment.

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
