# Actrium OS

Actrium OS **0.1.0-rc.1** is an x86-64 Ubuntu 24.04 LTS guest for a confidential VM. Its
**unenrolled prerelease** boots through a signed Unified Kernel Image
(UKI) and verifies separate OS and Actrium Runtime filesystems. It has no
administrative login, service assignment, model, device lease or preloaded
enrollment. A native boot has yet to be qualified. Use a new canary
for that purpose.

**Internal candidate only.** Keep both the disk and the executable
verification archive on the builder until their
[third-party requirements](../../THIRD_PARTY.md#actrium-os-image-and-verification-bundle)
have been satisfied and redistribution has explicit approval.

From this directory on a prepared Linux builder, run one command with
reviewed inputs and external signing material.

```sh
./actrium-os build --config "$BUILD_CONFIG"
```

For an existing signed release, use independently pinned public keys and
a separate verification plan. No signing keys are required.

```sh
./actrium-os verify --config "$VERIFY_CONFIG"
```

See [the configuration and download guide](dev/PRERELEASE.md),
[builder preparation](dev/README.md), [the build design](BUILD.md)
and [the image contract](runtime.toml). The [Simplified Chinese design](../../docs/actrium-os-build.zh-CN.md)
covers the wider rollout plan.

## What ships together

| Layer | Artifact and boundary |
| --- | --- |
| Boot | The EFI fallback loader carries the kernel, initramfs, OS identity and authenticated parameters for two dm-verity mappings. Trust the signing certificate independently in firmware. |
| OS | Ubuntu userspace, systemd, udev, base libraries, target kernel modules, matching accelerator driver libraries, device inventory tools and boot checks. |
| Trusted launch | The Rust agent, supervised OCI launcher, hardware collector and sandbox tools. Credentials and application policy are injected separately after qualification. |
| Actrium Runtime | A separate read-only filesystem containing the slim `bin/actr` with its managed Hyper relay. A signed manifest binds this Runtime to the OS root. |
| Workload | Delivered separately as a signed `.actr` with its own service executable, application runtime, model index and model resources. Application Python, inference dependencies, JIT tools and weights stay outside the OS. |
| Remote trust | Loran Verifier loads the hardware appraisal library and makes the admission decision. The Realm Signer and its private keys stay outside the guest. |

## Construct a complete runtime library set

Use the pinned [mkosi project](mkosi/) and reviewed program inventory.
Check each ELF interpreter, shared library, link and runtime-loaded module
against its final mount layout. The unpacker sees a narrower library
tree than the host. Syd resolves its separately pinned libseccomp.
The application receives only the device mappings and driver files
authorized for its signed workload. A library in the OS remains
unavailable in the sandbox until its mount policy exposes it.

## Service layout and startup

The boot path mounts the verified OS at `/` and the verified Runtime at
`/opt/actr/runtime`. It verifies the Runtime manifest before switching
to systemd. The agent lives in `/usr/local/bin`, the supervisor and OCI
sandbox tools in `/opt/actr/bin`, and privileged helpers in
`/usr/local/libexec`. The `/usr/local/bin/actr` symlink targets the
verified Runtime. Use `actr oci managed-relay` for the Hyper bridge.
The guest omits operator diagnostics and the full development CLI.
Account separation and a bootable disk do not
enroll a resource pool. The prerelease keeps management and automatic
deployment disabled.

An enrolled deployment needs an independently approved boot reference,
trusted time, authenticated networking, site credentials, release policy
and a fresh device grant. ASP delivers authenticated deployment metadata.
The agent checks the pre-positioned archive before the launcher exposes
resources. A separate Front and Service authenticate using their own
identities. See [Loran verification](../../docs/loran-verifier.md).

## Image acceptance

* **QEMU** covers boot mechanics, signatures, disk layout, the two
  integrity mappings and explicit rejection of damaged inputs.
* **Extracted userland** tests reuse the running host kernel and devices.
  Evidence collected there describes that existing boot.
* **Native qualification** requires a new confidential VM, new boot
  measurements, fresh enrollment, hardware evidence, direct device use
  and a complete workload lifecycle. Keep the release marked as a
  prerelease until these gates pass.

See [G0–G5](BUILD.md#5-implementation-milestones-and-stop-conditions)
and the [qualification checklist](../../docs/qualification.md).
