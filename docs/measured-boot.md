# TDX direct boot qualification

RC.1 uses an experimental unsigned UEFI application. The release signature and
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
including the deployment-specific CDI digest. Keep the minimum generation in external
trusted state and advance it across restarts and storage recovery. Rebuilding
or rolling back a guest cannot reset that floor.
When revoking an approval, advance the durable floor past the revoked
generation before restoring verifier service from a backup.

In the corresponding Loran `[services.verifier.runtime_assurance]`
configuration, set `baseline_status_port = 29445`. Keep the compute status
endpoint on loopback and outside the public reverse proxy. Discovery obtains
a fresh signed status for the current runtime grant on each query. An
expired, replaced or revoked approval suppresses the next result. A client
that already received a signed result may display it until its next query or
the result's short expiry.

Use canonical JSON with a trailing LF for `approval.json`. The administrator
approves these values from independent inputs.

| Fields | Approved values |
| --- | --- |
| `format`, `state` | `nahwa.os-baseline-approval/1` and `active` or `revoked` |
| `generation`, `issued_ms`, `expires_ms` | An increasing approval generation and the applicable Unix millisecond window |
| `os_version`, `os_release_sha256`, `attestation_sha256` | The approved release version, release manifest digest, and exact signed attestation byte digest |
| `reference_sha256`, `inventory_sha256` | SHA-256 commitments of the canonical boot reference and full runtime inventory |
| `release_key_sha256` | SHA-256 of the 32 raw Ed25519 public-key bytes. `release.pub` stores those bytes as lowercase hex followed by LF. |

## Offline diagnostic boundary

Use a fresh verifier-generated 32-byte random challenge, represented as
64 lowercase hexadecimal characters. An independently authorized collector
must hash the ASCII prefix `actrium.boot.diagnostic.v1:` followed by this
challenge with SHA-512 and place the result in REPORTDATA. Supply a JSON
object with `nonce`, Base64 `quote` and Base64 `ccel` on standard input.
Keep all records and diagnostic output outside the checkout and CI logs.

```sh
actr confidential evidence verify-boot "$NONCE" "$AUTHENTICATED_RELEASE_JSON" "$SERVICE_TD" "$PCCS_ORIGIN" < "$REPORT"
```

Authenticate the release manifest and its key independently **before**
invoking this diagnostic. It uses the manifest as a trusted input. The
observer supplies an approved service TD pin and HTTPS collateral origin.
Compare returned measurements with approved firmware and launch values.
The caller must guarantee challenge freshness and one-time use. This
CPU-only check cannot issue a grant or authenticate the GPU.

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
