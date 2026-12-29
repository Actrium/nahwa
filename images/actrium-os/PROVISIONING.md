# Fresh ASP enrollment on Actrium OS

A single measured image can register CVMs with different ASPs. The
instance owner must authenticate and protect the User Data delivery
channel. Anyone who can replace that data could choose a different ASP
and HTTPS trust root. A metadata access token alone cannot establish the
owner's intent.

## Build the reusable image

The [builder](dev/PRERELEASE.md) includes both IMDSv2 protocols in
`nahwa-provision`. During assembly it generates
`/etc/actrium/fresh-asp-profile.json` from installed components.
The default `actrium.fresh-asp-profile/2` uses one automatically selected
NIC, DHCPv4 DNS and NTP, guest CPU parallelism and Linux `MemTotal`.
Registration requires a synchronized clock. If the network does not
supply DNS or NTP, specify reviewed unicast IPv4 addresses in the
measured network policy.

An optional `fresh-asp-profile.json` in the build key directory overrides
these shared settings. Use canonical sorted ASCII JSON with a trailing LF
and at most 16 KiB. The [staging code](dev/stage.py) requires exactly
`format`, `cpu_millis`, `memory_bytes`, `network` and `tools`. A null
resource limit selects guest discovery. Positive integers set explicit
budgets. The `network` object has `mac`, `dns` and `ntp`. Use `auto`
for a single NIC and null for each DHCP-provided address. All eleven
`PROVISION_TOOLS` digests must match the installed OS and Runtime.

The signed release commits to `/etc/actrium/provision-trust.json`, which
binds the shared profile digest and tool pins. Check both files against
the verified readback and the [independent verifier baseline](../../docs/measured-boot.md#provisioning-capable-release-baselines).
Neither CA, the provider, invitations, pool credentials, deployment
approvals nor disk identities belong in the image.

## Select the metadata service

Before opening the temporary network, the provisioner reads the local
`product_name` and `sys_vendor` files in `/sys/class/dmi/id/`. Only the
following exact identifiers select a protocol.

| Cloud | DMI field and value | Fixed IPv4 endpoint | Token header |
| --- | --- | --- | --- |
| [Alibaba Cloud ECS](https://www.alibabacloud.com/help/en/ecs/user-guide/view-instance-metadata) | `product_name` equals `Alibaba Cloud ECS` | `100.100.100.200` | `X-aliyun-ecs-metadata-token` |
| [AWS EC2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html) | `sys_vendor` equals `Amazon EC2` | `169.254.169.254` | `X-aws-ec2-metadata-token` |

These identifiers follow the platform markers in [cloud-init](https://github.com/canonical/cloud-init/blob/main/tools/ds-identify)
and [systemd](https://github.com/systemd/systemd/blob/main/src/basic/virt.c).
DMI selects the transport only. It supplies no proof of identity. A generic
hypervisor name or UUID prefix is insufficient. Unknown DMI leaves the VM
unenrolled. Conflicting markers or unreadable fields deny provisioning.
Neither path contacts an endpoint. Inspect the fixed `ACTRIUM_USER_DATA`
and `ACTRIUM_PROVISION_REJECTED` diagnostics without logging metadata.

On a recognized platform the provisioner requires one NIC and a temporary
route to the selected address. It sends `PUT /latest/api/token` with the
corresponding `-ttl-seconds` header set to 60, then uses the returned token
for `GET /latest/user-data`. Only an authenticated GET returning 404 or
explicitly empty or blank data means no input. No redirects, anonymous
retry, alternative provider or caller-selected endpoint are allowed.
Protocol and transport failures deny registration. Verify real DMI, network,
TDX and GPU support on each target instance family independently.

## Supply instance metadata

Deliver a JSON object of at most 32 KiB through the trusted metadata
service. Replace the placeholders privately. The invitation must be
64 lowercase hexadecimal characters and nonzero. Supply exactly one
public ASP HTTPS CA certificate as a PEM string with escaped line breaks.

```json
{
  "format": "actrium.fresh-asp-bootstrap/3",
  "asp_url": "https://asp.example:18453/",
  "invitation": "<one-time invitation>",
  "ca_pem": "-----BEGIN CERTIFICATE-----\n<base64 public certificate>\n-----END CERTIFICATE-----\n"
}
```

Optionally add `capacity` to the same object to limit what this instance
offers to the ASP scheduler. This example offers up to 16 vCPUs, 64 GiB
of memory and 500 GiB of storage.

```json
{
  "capacity": {
    "cpu_millis": 16000,
    "memory_bytes": 68719476736,
    "storage_bytes": 536870912000
  }
}
```

Each field is optional. For example, `"capacity": {"cpu_millis": 4000}`
limits only CPU. Omitting `capacity` or sending `{}` for it selects
automatic discovery for all three fields. The lowest of the detected
amount, any signed image limit and any instance limit wins. Storage
follows the current writable space on `/data` up to the instance limit,
even after cleanup. The limits affect scheduling and do not create
cgroups or filesystem quotas.

Supply positive integers up to 9223372036854775807. Explicit nulls,
duplicates, unknown keys and overrides for `backend`, `architecture` or
`profiles` are rejected. Supply the desired limits on every boot.
Changing only these limits preserves the pool identity.

Omitting `data_volume` selects system-disk storage and authorizes local
creation of partition 6 in the unused tail of a verified factory disk.
For a separate data disk, include this member in the same object. Replace
both example IDs with the values for the same ext4 partition.

```json
{
  "data_volume": {
    "partition_uuid": "d814cee9-5879-42de-91d5-5a8778d215ae",
    "filesystem_uuid": "2db5725e-623c-4299-8829-49b2074aa219"
  }
}
```

Use `lsblk -o NAME,FSTYPE,PARTUUID,UUID` to identify the two values.
A null, incomplete, ambiguous or malformed selector is rejected. Neither
device paths nor mount directories are accepted. The guest never falls
back from a specified external volume to the system disk.

The invitation is required on first enrollment. A returning CVM may omit
it only when the state partition contains the complete identity and the
trusted endpoint, CA and measured profile still match. A valid existing
identity never resends an invitation. Missing User Data still leaves the
machine offline.

`asp_url` must use HTTPS and a DNS domain with an optional port and
trailing slash. The default port is 443. Versions 1 and 2, `provider`, an
injected `agent_ca_pem`, duplicate or unknown fields and legacy
configuration disks are rejected. Keep invitations out of logs, command
lines, images and release exports. Never transmit either CA private key.

A missing NIC, a user-data 404, empty response or blank content leaves
the guest `unenrolled`. Token, transport or validation errors deny
provisioning. The Agent validates the HTTPS server chain and domain
against only `ca_pem` before sending the invitation and its CSR.
The same server CA and endpoint remain pinned for mTLS after activation.

## Agent identity and rotation

The Agent creates its private key inside the CVM. ASP returns `pool_id`,
`certificate` and `agent_ca_pem` together on enrollment and renewal.
The Agent validates and atomically saves the record. The provisioner
checks the client chain, validity, pool common name and local key.
Before accepting an initial or changed issuer from Agent-owned state,
it confirms the matching client certificate over mTLS with
`GET /v1/agent/{id}/identity`. The issuer and public key digest are
pinned under the root-owned control directory.

For rotation the ASP listener must trust the old and new Agent CAs during
the transition. Renewal must preserve the pool and Agent key. Failed
confirmation leaves the previous issuer pin intact. Replacing the ASP
HTTPS root requires trusted new User Data and a fresh enrollment.

## Persistent system state

The builder formats a 1 GiB ext4 partition named `actrium-state` at GPT
index 5. The measured initramfs checks the device, size and placement
on the root disk. With valid User Data, the provisioner mounts it at
`/var/lib/actrium` with `nodev,nosuid,noexec`. It never formats an
attached device. Deploy only the signed empty factory image.

| Location | Lifetime and purpose |
| --- | --- |
| `/var/lib/actrium/pool/agent/state` | Persistent Agent identity, service membership, operation journal and deployment metadata. The Agent sees it at `/var/lib/asp-agent`. |
| `/var/lib/actrium/pool/control` | Root-owned pool, public key, issuer and placement pins. |
| `/run/actrium/agent` | Short-lived invitation and boot-local activation record and OCI configuration. |
| `/data/nahwa-<service>/agent/work/packages` | Large download staging on the local business volume. |
| `/data/nahwa-<service>/spool` | Independent root-owned package cache on the business volume. |

The state partition is **unencrypted**. It can contain Agent and Service
private keys. Protect access to disks, snapshots and backups accordingly.
File permissions and `noexec` do not protect those keys from someone
who can read the underlying storage. Do not clone an enrolled disk.
Replacing the entire system disk requires separate identity handling.

## Local data storage

With valid User Data, the provisioner verifies the persistent pool state
and prepares `/data` before connecting to ASP or starting the Agent.
No ASP operation selects a device, approves a mount or formats a disk.

- **Separate disk.** Use one clean, preformatted ext4 partition on a
  dedicated GPT disk. Both identifiers must match exactly once. The
  first mount accepts an empty filesystem with at most an empty
  `lost+found`. Unknown existing contents are left untouched.
- **System disk.** On a 512-byte logical-sector disk, the provisioner
  checks the protective MBR, both GPT copies, checksums, five factory
  partitions, kernel extents and the mounted P5 device. It can move
  the backup GPT to the end of an expanded disk. It appends one aligned
  `actrium-data` partition when at least 64 MiB is available. Only a newly
  created and independently rechecked P6 without detected signatures can
  be formatted. Existing partitions are never reformatted. Growing an
  existing P6 or repairing an interrupted layout is outside this flow.

On first use the system saves the selected UUID pair and a local volume
marker. A reboot checks both before mounting existing data. These checks
help prevent accidental reuse. Keep matching state and workload storage
together, and protect both against replacement or rollback. Missing or
unusable storage leaves the Agent online with zero capacity. Inspect
`ACTRIUM_DATA_UNAVAILABLE` locally, correct the storage issue and reboot.

## Service units

`actrium-provision.service` runs `nahwa-provision boot` after the local OS
check. The result is recorded in `/run/actrium/provision.state`.

| State | Meaning |
| --- | --- |
| `unenrolled` | No input. The guest stays offline with no Agent or Broker. |
| `denied` | The guest rejected the input or could not establish trust. Inspect the rejection phase and confirm network shutdown. |
| `registered-storage-offline` | The Agent reports `actr.container/1` with zero available storage. The Broker is stopped. |
| `registered-awaiting-boot` | The Agent reports mounted capacity. ASP has not yet confirmed the boot and Service, or the Broker is starting. |
| `registered` | The Broker is ready. Each launch still needs direct deployment approval. |

The system starts `/opt/actr/agent/actr asp-agent run` once per boot.
An existing pool is verified over the pinned mTLS connection. The Agent
checks the following capacity settings before registration.

| Setting | Source |
| --- | --- |
| `architecture` | Guest kernel machine name from `uname`, normalized to the ASP spelling, such as `x86_64` or `aarch64`. The current OS image still targets Linux x86-64. |
| `backend` | Fixed to `vm`. |
| `profiles` | Exactly `["actr.container/1"]` on registration and every poll. |
| `cpu_millis` | Guest parallelism times 1000, bounded by image and instance CPU limits. |
| `memory_bytes` | Linux `MemTotal` in bytes, bounded by image and instance memory limits. |
| `storage_bytes` | Writable space on `/data`, bounded by the instance storage limit. Zero when missing or unusable. |

The boot-specific Agent configuration lives in `/run/actrium/agent/config.toml`.
The Agent observes free space on every poll, including increases after
cleanup. The system state partition never contributes to workload capacity.
While waiting for the Broker, the Agent sends heartbeats without claiming
tasks. The Agent reports the current boot digest and Service only when
the local activation, data mount, Broker process and socket match. ASP
checks that observation against the independently approved binding before
accepting an existing Service start or restart. The guest enables the OCI
workload path only after verifying the boot binding and starting the Broker.

ASP uses the reported CPU, memory, storage and profile for new placements.
Start, Restart and boot reauthorization keep the existing Service's approved
resource limits even when a later boot reports less capacity. Every boot
still requires independent approval. Stop and Delete have no budget gate.

Cache reuse is local to the guest. On a miss the Broker checks space for
the approved download, and import checks space again if it must copy the
archive. After authenticating the spooled package, the launcher checks the
original deployment limit against the archive, runtime and 512 MiB unpack
reserve. Only the runtime and unpack reserve need additional free space on
the selected volume. Insufficient local space prevents launch.

## Confirm a boot

Use `/usr/local/libexec/nahwa-provision pool-identity` to obtain the
pool ID, public key digest, OS root and boot identity. Independently
appraise these facts. The administrator can stage a `FreshBootBinding`
through `Store::register_fresh_test_pool` when the Service inventory
must be prepared before deployment. Otherwise the trusted deployment
approval registers the appraised boot in the same transaction.

`actrium-asp-sync.service` starts after registration on a TDX guest with
local storage. It checks the nonce-bound `POST /v1/agent/{id}/boot-binding`
response over mTLS and retries while waiting for approval. It then checks
local hardware, prepares the Service directory and starts the Broker
without restarting the Agent. There is no manual volume activation step.

One Fresh VM can hold one Service at a time. Stop keeps its assignment.
The provisioner polls the mTLS boot-binding endpoint every 15 seconds
with a fresh nonce and the local Service ID from the root-only P5
`control/assignment.json`. The response must echo the complete query.
`waiting` preserves local state. `bound` must match this boot and any
existing assignment. Only `released` for that exact Service after deletion
and GPU cleanup permits local cleanup. A timeout, a missing approval or
another Service's binding cannot clear the assignment.

The provisioner confirms the workload is stopped, removes the Broker,
workload link and boot record, then clears the assignment last. A returning
VM clears a released Service before querying for its replacement. The pool
identity, disk selection, logs, caches and device fences survive.

### Interrupted workload installation

The provisioner creates an empty `.installing` directory on the selected
volume before atomically pinning the Service ID and placement digest on P5.
Only that assignment may complete the private tree. A retry verifies existing
files, completes missing unsealed files, checks the seal and boot record,
then publishes the directory with a non-replacing rename. A published tree
must pass all checks without repair. Missing device fences, conflicting
identities and ambiguous trees stop installation. The retry does not
repartition a disk or automatically restart a Service.

### Reboot with the same pool

1. Stop the Service, confirm GPU release and retain the original disks.
2. Supply matching User Data. The guest mounts local storage and confirms
   the saved identity. Obtain and appraise the new boot identity.
3. Approve a newer deployment generation using the new `boot` binding
   under `actrium/asp-direct-deployment/2`. ASP checks the unchanged
   pool key, OS and Service and retires the prior boot atomically.
   An explicit `Store::rebind_fresh_test_pool` call is optional when
   staging the boot first. The guest never approves itself.
4. Check the same Agent PID before and after Broker startup and submit
   a new operation. An old deployment or lease cannot resume by itself.

Legacy volume-bound pool IDs require fresh enrollment. Keep the original
state for independent review. Do not use an unverified disk snapshot to
restore authority.

## Deploy a signed Service

Provide the trusted launcher key, workload policy, required Service
credentials and signed `.actr` through a separately authorized process.
This path does not populate them automatically. The Fresh ASP profile
does not supply a package download origin. A cache miss without a trusted
source fails. Never provide authority through an Agent-selected local path.

ASP must confirm the [direct deployment](../../docs/serving-sessions.md#service-approval)
for this service, operation and revision. The Launcher checks the selected
Realm profile, publisher signature, package metadata and measured inventory.
It requires a fresh GPU lease and Loran runtime admission before exposing
the model. See [maintenance and recovery](../../docs/authorization-admin.md).
