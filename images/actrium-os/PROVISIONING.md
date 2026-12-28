# Fresh ASP enrollment on Actrium OS

Use the same measured OS and Runtime for CVMs that share a trust profile.
The image carries the public trust anchors and tool pins. Each new CVM
registers its own Agent with ASP. ASP approves a volume separately and
checks the current operation before a workload can start.

## Build the reusable image

Follow the [builder procedure](dev/PRERELEASE.md). For enrollment, compile
`nahwa-provision` with the approved metadata protocol constants and supply
`fresh-asp-profile.json` in the build key directory. Review its SHA-256 in
the inspection output. Use canonical, sorted ASCII JSON with one trailing
LF, up to 16 KiB. The [staging code](dev/stage.py) checks these fields.

| Field | Purpose |
| --- | --- |
| `format` | `actrium.fresh-asp-profile/1` |
| `port` | Default ASP port for a bare provider domain |
| `ca_pem`, `agent_ca_pem` | Single public certificates for the ASP server and issued Agent identities |
| `cpu_millis`, `memory_bytes` | Positive resource limits for the pool |
| `network` | `mac`, `dns` and `ntp`. Use `auto` for the MAC on a reusable single-NIC image and IPv4 addresses for DNS and NTP. |
| `tools` | SHA-256 pins for all eleven `PROVISION_TOOLS` entries across the installed root and Runtime |

The verified root contains the profile and `/etc/actrium/provision-trust.json`.
The latter binds the profile digest and installed tools. The signed release
commits to the trust manifest. Cross-check the [independent verifier baseline](../../docs/measured-boot.md#provisioning-capable-release-baselines).
An image without this pair supports offline, unenrolled boots only. Never
embed an invitation, ASP URL, pool, deployment, private key or disk identity.

## Supply instance metadata

Supply the exact user-data bytes through the configured metadata service.
The guest obtains a short-lived token before requesting user data. A 404
for user data, an empty response or blank content leaves the guest
`unenrolled`. Token, transport and validation failures deny provisioning.
The obsolete `actrium-config` partition and legacy envelopes are rejected.

Use compact JSON, at most 32 KiB, in the field order below with no trailing
newline. Replace the placeholder privately with a nonzero, 64-character
lowercase hexadecimal invitation issued by ASP for this registration.

```json
{"asp_url":"https://asp.example:8443/","format":"actrium.fresh-asp-bootstrap/1","invitation":"<invitation>"}
```

Alternatively use `format`, `invitation` and `provider` in that order.
A bare provider domain uses the measured port. An HTTPS URL defaults to
443 and must have only a domain, optional port and optional trailing slash.
Exactly one of `asp_url` and `provider` is required. Keep the invitation
out of images, command lines, logs and release exports.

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
