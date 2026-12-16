# Build or verify an unenrolled prerelease

Actrium OS and its embedded slim Runtime are both `0.1.0-alpha.2`.
Upgrade by replacing the signed OS disk. The separate Runtime signature
and dm-verity mapping remain mandatory. Native qualification is pending.
Reviewed source may be public. Binary artifacts are for private development.
**Keep the QCOW2 and `verification.tar.gz` on the builder** until the
[third-party review](../../../THIRD_PARTY.md#actrium-os-image-and-verification-bundle)
is complete and redistribution has explicit authorization.

Start in `images/actrium-os` on a [prepared Linux x86-64 builder](README.md#build-on-a-linux-worker).
Use an independently reviewed source revision and private TOML files
outside the checkout. The build and verification commands require root
for private namespaces and disk readback. They run QEMU unprivileged.
No command reboots a host, acquires a device or publishes to GitHub.

## One-command build

```sh
./actrium-os build --config "$BUILD_CONFIG"
```

With the approved inputs below, the command checks hashes, invokes
mkosi 26 offline, seals both filesystems, signs the Runtime manifest and
UKI, assembles the GPT and produces a signed candidate. It then verifies
the candidate, runs the [isolated QEMU matrix](README.md#disposable-boots)
and creates three local candidate files after independent compact readback.
The 12 baseline cases use public anchors. A new build also signs
synthetic `prepare` media for 11 scenarios across 12 additional boots.
They cover restart, unavailable storage and rejected authorization.
Keep disposable drives and private keys outside the export. A failed
step returns nonzero. Leave failed work directories private. Never
upload files obtained from a partially completed run.

### Distribution review

Prepare materials separately from the disk and signature bundle. The
[distribution package inventory](../DISTRO-SOURCES.md) covers signed
source and binary indexes, package copyrights and exact source artifacts.
The [GPU materials](../VENDOR-MATERIALS.md) cover driver bytes, firmware,
modules and vendor terms. The [Rust and sandbox workflow](../RUST-SOURCES.md)
covers Cargo build records, notices, Syd and the native seccomp library.
Keep all inputs and outputs private during review. A complete manifest
alone does not establish redistribution rights.

### Signing material

Keep all signing keys in a dedicated external directory. Use distinct
keys for Ed25519 release signing and Secure Boot. The builder also uses
the UKI key pair to sign the guest modules. Keep a trusted copy of the
public anchors outside the image and build output. The private keys
must be regular, unaliased files accessible only to the operator.
Never put an SSH operator key in this directory.

For a fresh, private test signing set use new paths with existing parents.

```bash
set -euo pipefail
umask 077
mkdir -m 700 "$KEYS" "$ANCHORS"
openssl genpkey -algorithm Ed25519 -out "$KEYS/dev.pem"
openssl pkey -in "$KEYS/dev.pem" -pubout -out "$ANCHORS/release.pub"
openssl req -newkey rsa:3072 -nodes -x509 -sha256 -days 365 \
  -subj '/CN=Actrium OS prerelease boot' \
  -keyout "$KEYS/uki.key" -out "$KEYS/uki.crt"
cp "$KEYS/uki.crt" "$ANCHORS/uki.crt"
sha256sum "$ANCHORS/release.pub" "$ANCHORS/uki.crt"
```

Use a separate trust store for the disposable firmware variables. Never
enroll these keys in the running builder or an existing confidential VM.

### Build plan

Use absolute canonical paths. Replace every example path and the
dedicated QEMU user with local values. The parents of `work` and
`output` must already exist. Both leaf directories must be absent
and disjoint from signing, source and cache inputs. Keep the whole
plan private.

```toml
[run]
work = "/work/build-01"
key = "/inputs/anchors/release.pub"
cert = "/inputs/anchors/uki.crt"
qemu_tools = "/inputs/emulator"
qemu_user = "image-test"
exclude_markers = "/inputs/exclusions"

[build]
seed = "/inputs/seed"
tools = "/inputs/components"
modules = "/inputs/modules"
actrium = "/inputs/actrium"
driver_root = "/inputs/driver"
pins = "/inputs/component-pins.json"
mkosi = "/inputs/mkosi/bin/mkosi"
keys = "/inputs/signing"
output = "/delivery/candidate-01"
jobs = 4
```

* `seed` holds the reviewed Noble package archive and its manifest
  under `out/`, plus the matching tools directory at
  `config/mkosi.tools` and its `mkosi.tools.manifest`. Keep APT
  acquisition separate from offline assembly.
* `tools` and `pins` follow the [component list](README.md#prepared-components).
  Nine pins cover three mutually exclusive builds of `actr`, the Provisioner,
  OCI Supervisor, JIT guard, Collector, Syd and the native seccomp library.
  Only the Hyper relay enters the embedded Runtime filesystem.
  `actrium` supplies the approved system account definitions. The image
  includes a first-boot service and inactive unit templates. Only
  authenticated enrollment can start the Agent. Without an approved,
  usable data volume the guest keeps the broker stopped and reports
  zero storage.
* `modules` and `driver_root` supply kernel-matched modules and the
  reviewed driver tree. Pin those inputs independently. No device
  identity, CDI report or model belongs in the image.
* `qemu_tools` is an unpacked, reviewed tool root with QEMU x86-64,
  qemu-img, mcopy, virt-fw-vars, matching dynamic libraries and Python
  modules, QEMU data and 4 MiB OVMF templates under `usr/`.
  `qemu_user` must have nonzero UID and GID.
* `exclude_markers` is an optional local file of private identifiers
  to reject. Include site-specific endpoints, addresses, credential
  fragments, build paths and device identifiers where applicable.
  Use one literal per line, at most 1024 bytes per marker and 64 KiB
  total. The file and its contents stay on the builder.

### Review and pin inputs

Before first use or after an approved input change, generate a candidate
digest table without launching an image build.

```sh
./actrium-os inspect --config "$BUILD_CONFIG"
```

Check the result against independent source, package, artifact and tool
records. Add the exact approved `[digests]` table to the private plan.
Never treat a digest computed from an untrusted directory as independent
approval. The required entries include `key`, `cert`, `qemu_tools`, `seed`,
`tools_tree`, `tools_manifest`, `tools`, `modules`, `driver`, `sysusers`, `pins` and `mkosi`.
The table also covers `exclude_markers` whenever the file is configured.
Use the build command above only after review.

## Release assets

After a successful build, `output` contains only the following files.

| Asset | Purpose |
| --- | --- |
| `actrium-os-0.1.0-alpha.2-x86_64.qcow2` | A stand-alone UEFI disk. No external backing image. |
| `verification.tar.gz` | The signed release and Runtime manifests, inner checksums, program inventories, package lists, public verification material, boot sections and separately verified Runtime data. |
| `SHA256SUMS` | Transport checksums for the QCOW2 and verification archive. |

The builder retains the full candidate under `work/candidate/release`.
Record its `release.json` SHA-256, the external public key and certificate
fingerprints, transport checksums, exact source revision and the scope
of actual tests through an authenticated release channel. The metadata
archive has an internal checksum list that includes the omitted sparse
RAW disk. The signed release manifest commits to that list.

The export is an internal candidate. The disk includes driver and GPL
components. The verification archive also contains executables, including
the kernel, UKI, initramfs and Runtime. Before distributing either file,
review the exact contents and supply applicable agreements, notices and
corresponding source under the
[redistribution requirements](../../../THIRD_PARTY.md#actrium-os-image-and-verification-bundle).
An access-controlled repository or a prerelease label cannot replace
explicit approval. Keep QA drives, console logs, raw evidence, OVMF
variables, credentials, build caches, signing keys, plans and exclusion
files outside the release.

## Reverify a download

Use a local export or an independently authorized transfer. Obtain the
expected release digest and trusted public anchors separately.
Use the verifier from the approved source tag. Compare the transport
checksums with the authenticated release record **before** extraction.
Start with exactly the three downloaded files in a fresh directory.

```sh
sha256sum -c SHA256SUMS
mkdir -m 700 verified-input
tar --no-same-owner --no-same-permissions -xzf verification.tar.gz -C verified-input
cp actrium-os-0.1.0-alpha.2-x86_64.qcow2 verified-input/
```

Create a second private TOML file with `[run]` from the build example,
a fresh `work` path and the following section **instead of** `[build]`.
Use the directory containing the unpacked metadata and QCOW2.
A complete original release directory with both disk formats is also
accepted. Replace the placeholder with the 64 lowercase hexadecimal
characters from the approved release record.

```toml
[verify]
release = "/downloads/verified-input"
release_sha256 = "<approved release.json digest>"
```

Use `./actrium-os inspect --config "$VERIFY_CONFIG"` for a candidate
table containing only the verification inputs. Compare it with the
trusted key, certificate, emulator and optional exclusion-file records
and add the approved `[digests]` to the verification plan. Then run

```sh
./actrium-os verify --config "$VERIFY_CONFIG"
```

This command needs no signing keys or build inputs. It authenticates
the signed manifests and inventories, reconstructs the sparse RAW
disk when omitted, verifies the GPT, UKI and both dm-verity trees,
extracts and checks both payloads offline, and repeats the 12
[baseline boot checks](README.md#disposable-boots). It does not issue new
delegations or repeat the build-only provisioning boots. Reserve enough
free space for the extracted trees, the sparse virtual disk and temporary
QEMU data. The GPT capacity is at least 20 GiB and rounds up to a whole
GiB when larger partition payloads require it. Check the signed
`capacity` before allocating storage. A transport checksum alone cannot establish
authenticity, successful boot, native attestation or authorization.

## Native handoff

The guest has no operator console login, SSH server, default network
authorization or application assignment. Match firmware trust to the
actual certificate. Follow the [signed provisioning procedure](../PROVISIONING.md)
and [native canary checks](README.md#native-cutover-gate) on a new machine.
External provisioning media has its own authorization lifetime and must
remain outside release assets. Fresh hardware evidence must cover that boot. Reusing
the extracted OS libraries under another kernel establishes only
userland compatibility. Promotion also requires the [release gates](../BUILD.md#5-implementation-milestones-and-stop-conditions).
