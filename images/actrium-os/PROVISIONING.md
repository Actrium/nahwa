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

## Service units

`actrium-provision.service` runs `nahwa-provision boot` after the local OS
check. The result is recorded in `/run/actrium/provision.state`.

| State | Meaning |
| --- | --- |
| `unenrolled` | No input. The guest stays offline with no Agent or Broker. |
| `denied` | The guest rejected the input or could not establish trust. Inspect the rejection phase and confirm network shutdown. |
| `registered-storage-offline` | The Agent runs from `/run/actrium/registration` with zero storage, no workload profiles and no Broker. |
| `registered` | ASP approved the volume, the identity migrated and the full Agent and Broker started. Deployment still needs separate approval. |

The registration template and full Agent template both run `actr asp-agent run`.
The guest checks the issued certificate, pool ID and Agent key. It uses the
Agent's mTLS identity and fresh nonces for ASP queries. A new boot requires
new enrollment. Existing disk contents cannot reinstate a pool.

## Activate a volume

From an authorized, privileged maintenance environment on that CVM, use
`/usr/local/libexec/nahwa-provision pool-identity` to obtain the pool ID,
Agent public key digest, OS root digest and current boot identity digest.
Use the existing ASP administration channel to approve a specific service
and dedicated GPT ext4 partition for that identity. Bind the filesystem
and partition UUIDs, capacity and free-space budget independently.

Explicitly run `/usr/local/libexec/nahwa-provision activate-fresh-volume`
after approval. No timer performs this step. The provisioner checks the
ASP response, boot identity, local hardware checks and disk. It accepts a
clean, empty partition with at most an empty `lost+found`. It does not
format disks, replay a journal or resume a previous installation. It stops
the temporary Agent, verifies and migrates its credentials, then installs
the workload units under `/run/systemd/system`.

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
