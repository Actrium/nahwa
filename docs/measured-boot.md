# TDX direct boot qualification

Alpha.10 uses an experimental unsigned UEFI application. The release signature and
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
