# Provisioning a separate Actrium OS canary

Use a new, independently authorized test VM. Leave the running guest,
its boot disk, workload volumes and models untouched. The guest has no
interactive console login, SSH service or preinstalled enrollment. The
serial port carries status output only. Keep all provisioning inputs,
data volumes and diagnostics private. A signed configuration disk can
contain a live invitation in plaintext.

## Signed instance user data

A deployment can select the metadata provider at build time. Keep the
provider's public protocol constants in a separate reviewed TOML file with
three string fields, `address`, `ttl_header` and `token_header`. Map those
values to `ACTRIUM_IMDS_IPV4`, `ACTRIUM_IMDS_TTL_HEADER` and
`ACTRIUM_IMDS_TOKEN_HEADER` when compiling `nahwa-provision`. Pin that
executable and specify the same file as `build.metadata_profile` in the
private image recipe. This runs the extra isolated metadata boot cases.
Without these build constants, only the signed configuration drive is supported.

On an image with a single eligible uplink, a short-lived DHCP configuration
permits a direct connection to the fixed metadata endpoint. A token request
precedes user-data retrieval. The provisioner closes this route before
applying the signed network policy. HTTP redirects, anonymous retrieval,
unsigned scripts, conflicting boot sources and malformed replies are denied.
Authenticated absence (404) and an explicit zero-length 200 response mean no
user data. Whitespace-only metadata leaves a machine unenrolled. A malformed
response still fails closed, as do competing disk and metadata sources.
The release profile rejects unsigned registration requests. A VM with no physical
interface can still verify its configuration disk. The OCI Guest receives
only its own isolated loopback interface.

Use the same delegation and operator signature described below. For a
machine with one physical interface, the signed network field `mac` can
be `auto`. Set `volume` to null for registration without workload storage.
Use `issue-json` in place of `issue`, then `verify-json` in place of
`verify` with the identical trust parameters. Paste the exact emitted
single line as plain text. Do not encode it again. The tool bounds both
the document and its transport Base64 representation to 32 KiB.
It never runs user data as a script. Treat the whole file as a credential.

Use one source per boot. Acquire an invitation immediately before boot
and remove the sensitive user data through the authorized administration
process after enrollment. A volatile registration needs new recovery
material on a later cold boot. ASP binds its one-use invitation to the
first accepted CSR. A locally restored disk cannot grant workload access.

## Boot disk, read-only configuration and optional service storage

1. Independently [verify the OS release](dev/PRERELEASE.md#reverify-a-download)
   and qualify its [measured boot chain](../../docs/measured-boot.md) on the canary. Use the complete
   Actrium OS `0.1.0-alpha.34` disk with its own embedded and separately
   signed Runtime. It boots offline without provisioning media.
2. Issue a **separate read-only configuration disk** as described below.
   The control plane must present both the entire device and its partition
   read-only. The tool creates a 4 MiB RAW GPT image with 512-byte sectors.
   Its single `actrium-config` partition starts at sector 2048 and spans
   2048 sectors. The guest reads that bounded frame directly. An ordinary
   file on the data disk cannot supply this authorization. Duplicate
   configuration partitions or a writable configuration disk fail authorization.
3. **Only for deployments**, arrange an approved dedicated data disk with
   a single preformatted ext4 partition on GPT. Use separate, random,
   nonzero filesystem and partition UUIDs obtained independently from
   the trusted volume preparation process. Size it for the installed
   tools, cached signed archive, expanded layers, scratch space and
   persistent state. The guest never formats an arbitrary disk or clears
   unrelated data.

**Registration can proceed without service storage.** A missing,
uninitialized, occupied, mismatched or undersized volume, or a zero
storage budget, keeps the broker stopped. With valid credentials, the
Agent can still register using volatile state under
`/run/actrium/registration`. It advertises `storage_bytes=0` and
`profiles=[]`. It cannot serve workloads. A cold restart loses this
state and requires fresh one-time enrollment material. Do not repurpose
an existing volume or reuse an invitation to bypass these checks.

Use `prepare` for offline initialization. It requires a signed invitation
field and `network=null`. The private QEMU suite generates synthetic inputs
for that purpose. It never contacts ASP. Use `enroll` to request registration
on an authorized native canary. This requires approved networking and
synchronized time. A fresh enrollment needs a valid, unconsumed ASP invitation.
An existing pool can resume without an invitation only with its bound
volume, issued credentials and matching protected pool pin.

The two modes have separate signed delegations. To proceed from preparation
to enrollment, shut down the canary cleanly, retain any approved volume,
replace the configuration disk with a new `enroll` authorization and
advance the generation. Keep the service, operator, provider, port,
approved tools and installed configuration consistent. Do not attach
two configuration disks or swap the data disk on a running guest.

## Sign and verify the configuration disk

Run [provision_media.py](dev/provision_media.py) from `images/actrium-os`
on trusted private workstations with Python 3.12 and OpenSSL 3.
Keep the release private key offline. The operator uses a different Ed25519 key. The guest trusts
the public release anchor already in `/etc/actrium/runtime.pub`. It verifies
the delegation before accepting the operator's signature over the seed.
The configuration medium contains neither private key.

### Release-owned provisioning trust

A provisioning-capable image takes the authorized Ed25519 public key from
`build.keys/provision-operator.pub`. During image assembly the builder
hashes the 11 installed tool roles, including the separately verified Runtime
executable, and writes the exact role mapping and public key to
`/etc/actrium/provision-trust.json` in the verified root. The release signs
the root and the trust document digest. Independent disk readback checks
the document and the actual tool bytes against that signed release.

The provisioner accepts a signed enrollment only when its operator and
tool pins match the embedded document. It checks this before opening a
workload volume or materializing the tool set. Existing pins on installed
copies remain effective when the workload uses writable storage. Release-only
images built without a provisioning public key can boot without enrollment.
Such images reject signed provisioning inputs until replaced with a
provisioning-capable image.

Supply the public key as PEM and retain its private signing key on the
operator's signing system. Keep the operator key separate from the OS release
key and from the storage grant issuer. To authorize a different operator or
change an embedded tool, build and approve a new signed image. Local file
integrity depends on the authenticated verity root and boot chain. A verifier
can reject runtime admission for an unapproved or revoked release while the
OS remains available for local diagnostics.

Verifier operators import the approved release signing anchor independently.
Keep the exact trust document with the signed release metadata, approved
boot reference, and expected runtime inventory. A current endorsement of
the release is required before combining it with fresh hardware and launch
evidence. The release approval does not authorize storage access or a
specific workload deployment.

Use absolute, canonical paths without symlinks. Inputs must be regular
single-link files owned by root or the invoking account, mode `0400` or
`0600`, including the trusted public key copy. Use private `0700` output
directories and new output filenames. Disable command tracing. Keep
secrets out of shell arguments, environment variables and logs.

Both JSON documents use compact ASCII, recursively sorted object keys,
no duplicate keys or floating-point numbers and exactly one final LF.
Use the [canonical encoder](dev/provision_media.py) when preparing
the private inputs. Use positive integer UTC Unix milliseconds for time,
canonical lowercase hyphenated UUIDs for identities and 64 lowercase hex
characters for SHA-256 values and raw Ed25519 public keys. Reject all-zero
pins. Obtain the target OS root from the independently verified
`release.json` field `rootfs.hash`.

### 1. Delegate one service and one mode

The operator supplies its authenticated public key to the release
authority. For a new operator key only, use a fresh private directory
and filename. Retain the key securely for the bound service.

```bash
set -euo pipefail
umask 077
test ! -e "$OPERATOR_KEY" && test ! -L "$OPERATOR_KEY" || exit 1
openssl genpkey -algorithm Ed25519 -out "$OPERATOR_KEY"
python3 -B - "$OPERATOR_KEY" "$OPERATOR_PUBLIC_HEX" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, str(Path("dev").resolve()))
from provision_media import public_hex
with Path(sys.argv[2]).open("x") as output:
    output.write(public_hex(Path(sys.argv[1])) + "\n")
PY
```

The authority independently reviews the canonical request, at most
4096 bytes, with exactly these fields.

| Field | Required value |
| --- | --- |
| `format` | `nahwa.provision.delegation/1` |
| `operator` | Operator's raw public key in lowercase hex, distinct from the release key |
| `rootfs`, `service` | Target OS root hash and approved nonzero service UUID |
| `mode`, `expires_ms` | `prepare` or `enroll`, and an explicit future expiry |

On the offline authority use the private release signing key associated
with the approved guest anchor.

```bash
umask 077
python3 -IB dev/provision_media.py delegate --request "$REQUEST" \
  --release-key "$RELEASE_KEY" --output "$DELEGATION"
```

Return only the signed delegation through the private provisioning
channel. The operator obtains the trusted release public PEM independently.

### 2. Issue the seed

Prepare the following canonical seed, at most 65536 bytes. The operator
signs the entire document, including all volume and network parameters.

| Field | Required value |
| --- | --- |
| `format`, `rootfs`, `mode` | `nahwa.provision/1` and the exact root and mode from the delegation |
| `issued_ms`, `expires_ms` | Issue time at or before the current time, future expiry within 24 hours of issuance and no later than the delegation expiry |
| `generation` | Positive integer. Increase for any changed signed frame. |
| `volume` | Optional. Omit it or use JSON null for registration only. For workloads supply distinct `filesystem_uuid` and `partition_uuid`, plus positive `minimum_bytes` and `free_bytes`. Required free space cannot exceed the minimum capacity. |
| `enrollment` | The service, issuer, budget and tool fields below |
| `network` | JSON null for `prepare`. For `enroll`, an object containing `mac`, `dns` and `ntp`. |

The `enrollment` object contains the following fields.

* `service` and `operator` must match the delegation. The first invitation
  is a nonzero 64-character lowercase hex string in `invitation`. Omit
  it or set it to null only for authorized recovery with existing credentials.
* `provider` is the approved lowercase ASP DNS name without scheme or path.
  `port` is the approved integer port, either `8443` or `18443`. Supply the
  trusted endpoint CA certificate in `ca_pem` and the Agent issuer in
  `agent_ca_pem` if different. Encode PEM newlines as JSON escapes.
* `cpu_millis` and `memory_bytes` are positive integers. `storage_bytes`
  is a nonnegative integer. Use zero to authorize registration alone.
  Keep all budgets within the authorized VM capacity.
* For on-demand retrieval set both `package_origin` and `package_ca_pem`.
  Use `https://` and a lowercase DNS name with at least two labels.
  Its final label starts with a letter. Omit the default port. Express a
  nondefault port as a decimal integer from 1 to 65535 without leading
  zeros. IP literals, explicit `:443`, a trailing slash, credentials,
  paths, queries and fragments are invalid. Supply one trusted PEM
  certificate of at most 16 KiB. Omit both fields entirely if there is
  no authorized download source. Null values are invalid.
* `tools` maps exactly the following 11 relative names to distinct digests.
  Use installed bytes from verified `inputs.json`. Nine build input pins
  and these eleven installed service files have different scopes. In
  particular, Syd's installed digest reflects its private library search path.

| Tool key | Digest source in signed inputs |
| --- | --- |
| `actr` | Top-level `runtime` |
| `agent/actr` | `os["opt/actr/agent/actr"]` |
| `launcher/actr` | `os["opt/actr/launcher/actr"]` |
| `actr-oci-supervisor` | `os["opt/actr/bin/actr-oci-supervisor"]` |
| `bwrap` | `os["usr/bin/bwrap"]` |
| `syd-oci` | `os["opt/actr/bin/syd-oci"]` |
| `jit-guard` | `os["usr/local/libexec/jit-guard"]` |
| `nahwa-collector` | `os["usr/local/libexec/nahwa-collector"]` |
| `seccomp/lib/libseccomp.so.2` | `os["opt/actr/lib/libseccomp.so.2"]` |
| `nvat/usr/bin/nvattest` | `os["usr/bin/nvattest"]` |
| `nvat/usr/lib/x86_64-linux-gnu/libnvat.so.2` | `os["usr/lib/x86_64-linux-gnu/libnvat.so.2"]` |

Issue and independently verify the media. Supply `OS_ROOT`, `MODE` and
`SERVICE_UUID` from the reviewed assignment. The latter two command
options narrow verification to this deployment. Keep output private.

```bash
set -euo pipefail
umask 077
python3 -IB dev/provision_media.py issue --delegation "$DELEGATION" \
  --seed "$SEED_JSON" --release-public "$RELEASE_PUBLIC" \
  --operator-key "$OPERATOR_KEY" --output "$CONFIG_DISK"
python3 -IB dev/provision_media.py verify --media "$CONFIG_DISK" \
  --release-public "$RELEASE_PUBLIC" --rootfs "$OS_ROOT" \
  --mode "$MODE" --service "$SERVICE_UUID"
```

This checks the signed scope, time, framing, both GPT copies and padding.
Protect the disk throughout transport. Never publish it or append it to
the OS image. Arrange a valid configuration disk for each boot that needs
the service. On an approved persistent volume, an unchanged, unexpired
frame can resume the same generation. The persisted watermark rejects
older generations and changed frames at the same generation. Local markers
cannot detect a full volume rollback. ASP must enforce invitation consumption
and Loran must enforce fresh grants.

## Volume protection

The guest starts with an empty root-owned `/data` mountpoint. When the
verified authorization specifies a workload volume, the
[volume code](../../crates/nahwa-provision/src/volume.rs) matches both
UUIDs and checks the dedicated partition, capacity, ownership and mount state. It probes ext4 read-only with journal loading disabled.
A fresh volume must be clean and empty apart from an optional empty,
protected `lost+found`. Existing content needs a matching volume seal,
service identity and expected layout. Unrelated content, missing storage
and insufficient capacity leave the service offline. An invalid signature
or malformed volume authorization still rejects the seed itself. Never
reuse a disk from a different machine to bypass enrollment. UUIDs and local markers protect against
accidental selection. Provide storage integrity and rollback protection
through the trusted infrastructure.

An existing whole-device ext4 NVMe volume can use the explicitly signed
`whole-disk-ext4-nvme-wwid-v1` layout. It binds the filesystem UUID, a
distinct volume UUID and the SHA-256 of the canonical device WWID without
the trailing newline. The guest probes the device read-only and exposes
the authorized service area and lease directory through the workload mount.
Sibling data stays in place. A missing identity or an inconsistent layout
fails closed without formatting or repartitioning the disk.

The writable mount permits execution with `nosuid`, `noatime`, and `nodev`.
Each GPU task uses its own bounded device tmpfs under `/run`.
The provisioner binds a service directory named
`/data/nahwa-<32 lowercase UUID digits>`, preserves the host-wide
`/data/nahwa-device-leases` directory and checks the installed inventory.
For the Collector, the copied library has the fixed name
`libnvat.so.2.1.0` and a relative `libnvat.so.2` link. No other entry is
permitted in that private library directory.

Malformed signatures and unapproved volumes must fail before writable
use. A later failure during installation, time synchronization or ASP
registration may leave state on an authorized disk. Preserve that disk,
inspect the reported phase privately and resolve the failed check.
Never erase old credentials, change UUIDs or clear lease generations to
force a retry.

## Service units

`actrium-provision.service` runs after `actrium-check.service` and the
conditional accelerator probe. Offline preparation never enables the
uplink. Enrollment with usable storage requires the TDX device and
an active `actrium-h20.service`. Limited registration alone does not
qualify any hardware. The signed MAC must match one physical interface
and use lowercase colon-separated unicast notation. DNS and NTP must
be approved IPv4 addresses. The guest configures DHCPv4 without accepting
DNS, NTP or hostname overrides from DHCP. It writes the selected network
and clock settings under `/run/systemd` and opens the volatile
`/run/actrium/network-authorized` gate for networkd, resolved and timesyncd.
Provide a trustworthy initial clock and approved network time source.
The guest checks validity before network setup and again after time sync.

For enrollment with usable storage, the provisioner renders the measured
broker and Agent templates in `/usr/lib/actrium/` into
`/run/systemd/system`. It verifies the units with `systemd-analyze`,
rejects overrides and checks running identities, cgroups and executable
inodes.

Without usable storage the [limited unit](dev/guest/actr-enroll.service.in)
runs `/opt/actr/agent/actr` directly from the verified OS. Its registration
state lives on tmpfs and is bound into the unit at `/var/lib/asp-agent`.
It has no service-volume dependency, broker, OCI template or package
source. The following units apply only to workload-capable enrollment.

* The [broker](dev/guest/actr-confidential-broker.service.in) starts first
  as root with `tools/launcher/actr confidential broker --root ROOT --service UUID`.
  Approved workloads use a separate transient unit and
  `tools/launcher/actr confidential workload --root ROOT --deployment SNAPSHOT`.
  Keep the broker, workload, Hyper and sandbox identities separate.
* The [Agent](dev/guest/actr-asp-agent.service.in) runs
  `tools/agent/actr asp-agent run --root ROOT --config ROOT/agent/config.toml`
  as `asp-agent`. The unit binds `ROOT/agent/state` into its private mount
  namespace at `/var/lib/asp-agent`. The Agent owns its private key.
  A needed invitation is made available briefly under `/run/actrium/agent`.
  The provisioner verifies the issued client certificate, pool identity
  and matching key before persisting the protected pool pin.

## Deploy a signed service

Confirm positive storage capacity and the workload profile in ASP before
assigning work. If the Agent registered without storage, obtain explicit
user authorization for an eligible volume and issue an updated signed
configuration. Requalify the canary with that volume, fresh credentials
and the deployment controls before enabling any workload.

Reserve a unique nonzero Service UUID before signing first-boot media.
Use it for `enrollment.service`, the local release’s `service_id`, ASP placement
and the deployment’s `service`. Reject mismatched assignments. When ASP Agent
supplies a managed Service credential, the broker validates its Realm, provider
and issuer and stages a private copy for that exact operation. The launcher
passes the copy to Hyper via systemd credentials. A deployment without an
Agent-issued credential can use the externally provisioned, root-owned
`control/service-client/identity.json`. The broker removes its operation copy
after the workload stops.

The broker serializes changes for the pinned Service. A repeated start of the
same running operation returns its existing readiness. A readiness retry after
the Agent reconnects uses the broker's current operation, even when the Agent
has staged another deployment. A failed launch still requires a new operation.
Before attempting a GPU acquisition, the launcher records its invocation.
If the attempt was recorded, stopping and starting a replacement both require
release confirmation for that invocation, even if the old unit exited before
reporting readiness. Failed confirmation leaves the workload blocked until the
release is confirmed or reconciled through the authorized recovery procedure.

Follow the [independent authorization procedure](../../docs/authorization-admin.md)
for startup, recovery, rotation and revocation.

The [Service approval path](../../docs/serving-sessions.md) requires a matching
SDK and verified image measurements. Sign each Service approval under
`actrium/asp-local-release/5`. Bind the exact contract bytes, Service identity,
package reference and approved pool. Sign the complete Profile commitment,
sequence, reference and measured host assignment under
`actrium/compute-deployment/4`. The Realm can select multiple Services; the
signed AppProfile must explicitly require `measured_rpc: true` on each
protected target and contain the trusted Realm Verifier. The worker never
runs the Front. A browser call additionally requires the signed direct
dependency, authenticated caller, approved route and a fresh Verifier grant
for the actual channel. Machine registration is insufficient.

Pre-positioning a service `.actr` is optional. Use the complete Service
archive SHA-256 from the authenticated assignment as the cache key. A hit
must still pass the deployment digest, package signature, identity and
resource checks. A miss requires the signed package origin and CA above.
The only authorized location is the exact approved HTTPS origin followed
by `/actr/packages/artifact?sha256=<Service SHA-256>`. The task, Loran
profile and independently approved artifact link must agree. Missing
trust material, a mismatched link or verification failure stops delivery.
Never fall back to a different URL or an unverified local archive.

## Observe and retire the canary

Inspect `ACTRIUM_PROVISIONED` on captured serial output, or the state file
`/run/actrium/provision.state` through a separately approved diagnostic
channel. Distinguish network status, registration and workload eligibility.

| Reported state | Meaning |
| --- | --- |
| `unenrolled` | No configuration medium. Networking stays off. |
| `prepared`, `resumed` | Offline initialization or recovery of an approved volume. No ASP connection. |
| `prepared-storage-offline` | Authorized preparation without usable storage. No ASP connection. |
| `registered-storage-offline` | Agent registered with zero storage and no profiles. No broker or workloads. |
| `registered` | Agent registration verified with usable storage. Workload admission remains separate. |

Confirm the pool's current connection independently in ASP. For
`denied`, inspect the sanitized `ACTRIUM_PROVISION_REJECTED` phase.
A missing result or `network=unknown` requires isolation and investigation. The network status
reports the provisioner's control state only.

Registration supplies no application assignment or hardware admission.
Complete [native qualification](dev/README.md#native-cutover-gate) with
approved measurements, authenticated CDI and deployment inputs, a
verified signed archive and fresh Loran challenges. Verify Service readiness
without any caller, then check authorized RPC over the encrypted peer channel.
Before shutdown, drain work through ASP, confirm revocation, device
reclamation and clean unmounts, then use the trusted control plane for
a graceful poweroff. Confirm the VM has stopped before detaching disks.
Preserve any bound volume and retire spent invitation media securely.
Upgrade only by qualifying a new signed OS image on a new canary.
