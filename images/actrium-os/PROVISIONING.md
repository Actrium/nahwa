# Fresh ASP enrollment on Actrium OS

A single measured image can register CVMs with different ASPs. The
instance owner must authenticate and protect the User Data delivery
channel. Anyone who can replace that data could choose a different ASP
and HTTPS trust root. A metadata access token alone cannot establish the
owner's intent.

## Build the reusable image

The [builder](dev/PRERELEASE.md) compiles the metadata protocol constants
into `nahwa-provision`. During assembly it generates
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

## Supply instance metadata

Deliver a JSON object of at most 32 KiB through the trusted metadata
service. Replace the placeholders privately. The invitation must be
64 lowercase hexadecimal characters and nonzero. Supply exactly one
public ASP HTTPS CA certificate as a PEM string with escaped line breaks.

```json
{
  "format": "actrium.fresh-asp-bootstrap/2",
  "asp_url": "https://asp.example:18453/",
  "invitation": "<one-time invitation>",
  "ca_pem": "-----BEGIN CERTIFICATE-----\n<base64 public certificate>\n-----END CERTIFICATE-----\n"
}
```

The invitation is required on first enrollment. A returning CVM may omit
it only when the state partition contains the complete identity and the
trusted endpoint, CA and measured profile still match. A valid existing
identity never resends an invitation. Missing User Data still leaves the
machine offline.

`asp_url` must use HTTPS and a DNS domain with an optional port and
trailing slash. The default port is 443. Version 1, `provider`, an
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
| `/data/nahwa-<service>/agent/work/packages` | Large download staging on the approved business volume. |
| `/data/nahwa-<service>/spool` | Independent root-owned package cache on the business volume. |

The state partition is **unencrypted**. It can contain Agent and Service
private keys. Protect access to disks, snapshots and backups accordingly.
File permissions and `noexec` do not protect those keys from someone
who can read the underlying storage. Do not clone an enrolled disk.
Replacing the entire system disk requires separate identity handling.

## Service units

`actrium-provision.service` runs `nahwa-provision boot` after the local OS
check. The result is recorded in `/run/actrium/provision.state`.

| State | Meaning |
| --- | --- |
| `unenrolled` | No input. The guest stays offline with no Agent or Broker. |
| `denied` | The guest rejected the input or could not establish trust. Inspect the rejection phase and confirm network shutdown. |
| `registered-storage-offline` | The Agent reports `actr.container/1` with zero available storage. The Broker is stopped. |
| `registered` | The same Agent now reports the approved, available storage. Deployment still needs direct approval. |

The system starts `/opt/actr/agent/actr asp-agent run` once per boot.
An existing pool is verified over the pinned mTLS connection. The Agent
checks the following capacity settings before registration.

| Setting | Source |
| --- | --- |
| `architecture` | Guest kernel machine name from `uname`, normalized to the ASP spelling, such as `x86_64` or `aarch64`. The current OS image still targets Linux x86-64. |
| `backend` | Fixed to `vm`. |
| `profiles` | Exactly `["actr.container/1"]` on registration and every poll. |
| `storage_bytes` | Zero before activation. Afterwards, the lesser of the ASP-approved budget and available bytes on `/data`. |

The profile identifies the supported workload type. Placement still
requires a live volume and Broker. The SDK treats the configuration's
storage value as a ceiling, so the provisioner uses the maximum exact
integer allowed by the ASP volume protocol. The VM controller always
supplies the live limit, including zero if the volume is unavailable.
The system state partition never contributes to workload capacity.

The provisioner supplies the OCI template before the Agent starts.
Only after volume authorization and Broker readiness does it bind
`/run/actrium/agent/workload` to the approved Service directory and
publish the activation record. The Agent stays running throughout.

## Activate a volume

From an authorized, privileged maintenance environment on that CVM, use
`/usr/local/libexec/nahwa-provision pool-identity` to obtain the pool ID,
Agent public key digest, OS root digest and current boot identity digest.
Use the existing ASP administration channel to approve a specific service
and dedicated GPT ext4 partition for that identity. Bind the filesystem
and partition UUIDs, capacity and free-space budget independently.

Explicitly run `/usr/local/libexec/nahwa-provision activate-fresh-volume`
after approval. No timer performs this step. The first mount requires a
clean, empty partition with at most an empty `lost+found`. The provisioner
records the stable placement on both disks. The current boot approval
remains separate and is checked again before launch.

### Reboot with the same pool

1. Stop the old Service and confirm GPU release. Preserve the two disks.
2. Supply matching trusted User Data. The Agent confirms the existing
   certificate and pool. Obtain the new boot identity with `pool-identity`.
3. Independently appraise the new boot. The ASP administrator calls
   `Store::rebind_fresh_test_pool(previous_boot, &binding)` with the
   current boot digest and the newly approved binding. The key, OS root,
   Service, partition IDs and size must match. Recheck the free-space
   budget against the occupied volume. ASP retires the previous boot
   and revokes its deployment approval.
4. Explicitly activate the volume. The provisioner checks the local pins,
   service layout, tools and current ASP approval before starting the
   Broker. Require a higher deployment generation and a new operation.
   Reboot does not automatically resume a running Service.

An expired identity, changed enrollment, occupied unrelated disk, unclean
workload filesystem, missing seal or unconfirmed GPU drain requires
operator attention. Never discard the original state to force activation.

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
