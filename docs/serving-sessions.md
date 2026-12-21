# Authorizing Service RPC

Use matching Actrium and Nahwa revisions with the measured RPC protocol. The
signed assignment uses `actrium/asp-local-release/5` and
`actrium/compute-deployment/4`; its Guest-facing admission projection uses
`actrium/compute-ticket/2`. Earlier deployments, Guests and clients using the
separate protected session protocol do not interoperate with this path.

## Service approval

The signed AppProfile selects a Front and one or more Services. Each protected
target must be a non-Front package entry that explicitly sets
`measured_rpc` to `true`. The Profile must include the Realm Verifier's HTTPS
configuration, including its public signing key and policy digest. The
deployment's Verifier key must match. Authenticate the Profile and its trust
root independently; a placement record cannot establish its own trust root.

Reserve a unique nonzero Service UUID before provisioning the host. Bind it
to first-boot `enrollment.service`, the operator-signed release's
`service_id`, ASP placement and the signed deployment's `service`. The
broker reads its fixed identity from `control/service.id`. Reject a UUID
collision or any mismatch. Each operation has a fresh operation ID and launch
instance while retaining the approved Service UUID.

1. Approve one Service. Set `package_ref` to its exact selection key. Include
   its publisher key and ID, type, version and digest in `package.service`.
   Omit `package.front`. Bind the Service ID, pool, resources and hardware
   policy. The ASP audience comes from the trusted ASP endpoint.
2. Sign the canonical approval under `actrium/asp-local-release/5`. Bind the
   signed manifest, archive, size, OCI image, model index and RPC file digest.
   Keep the full archive on the worker when using local delivery.
3. Submit the approval, manifest, detached signature and any signed
   `manifest.lock.toml` through the restricted ASP management channel.
   Publish an active invite-only Realm and verify its current signed
   AppProfile with the trusted Realm authority.
4. Sign the deployment under `actrium/compute-deployment/4`. Include the same
   `package_ref`, exact Profile digest and sequence, Service and pool IDs,
   launch inventory, model and boot references. The launcher checks the
   operator commitment; Hyper and Loran verify the Realm independently. Run
   `nahwa-loran compute` with `--asp-audience` from trusted local configuration.

Runtime admission and Service readiness do not require a connected caller.
An RPC also requires an authenticated same-Realm caller, a signed direct
dependency, the exact ACL and approved route, and current authorization for
the actual channel. Guests cannot open unapproved outbound connections.

### Reissue an assignment

Use the operator build of `actr` and fresh private directories. Put the
signed Service's `manifest.toml` and raw `manifest.sig` in `$RELEASE`. Include
its exact `manifest.lock.toml` if signed. Keep the operator's 32-byte seed in
a protected file outside these directories.

```sh
actr confidential approve "$RELEASE_DOCUMENT" "$OPERATOR_KEY" "$RELEASE"
```

Submit `$RELEASE/prepare.json` through the authorized ASP management route and
retain `approval.json` and `operator.pub`. Authenticate and save the exact
signed Profile as `$RELEASE/profile.json`. Update the deployment's release
digest, Profile digest and sequence, Service and pool IDs, inventory, hardware
reference and expiration before signing.

```sh
actr confidential sign-deployment "$DEPLOYMENT_DOCUMENT" "$OPERATOR_KEY" "$RELEASE" "$OUTPUT"
```

Provision the matching signed deployment, approval and Profile together.
Keep prior authorizations separate. The broker authorizes the assignment
before reporting a cache hit, and the launcher still checks the complete
archive, signature, runtime and model resources. A browser retrieves the
approved Front separately; do not upload a model archive to serve a Front.

CUDA, Triton, TorchInductor and vLLM compilation caches are volatile in both
Debug and production. The Launcher directs their cache locations to the
Guest's fresh `/tmp` tmpfs. The read-only root and bind mounts, Syd policy and
runtime mount checks enforce the boundary; environment settings alone do not
authenticate cached contents. These caches do not survive a restart. The
signed `.actr` spool is a separate cache and is reauthenticated at every
launch. Do not promote Guest-written compilation artifacts to persistent
storage: some formats contain executable code or inference data. Cross-restart
reuse requires independently verified trusted provenance and authenticated
artifacts, compatibility checks for the Service, runtime, GPU architecture,
driver and compilation settings, and exclusion of inputs, outputs and KV cache.
Ownership or a hash of a Guest-produced file does not establish provenance.

Rebuild and re-sign an older Guest package against the matching standard Guest
protocol. Rebuild older clients against the matching standard FFI and RPC
path, re-sign any signed client packages, then reissue the affected signed
Profile and deployment together. A new launcher cannot make an old signed
Guest or protected client compatible.
There is no manual peer signing key, `session.sock`, authorization gateway,
or `ACTRIUM_PROTECTED_FRONT_DIR` material in this protocol.

### Managed Service credential

The operation requires the enrolled Service's own Realm credential. The
broker validates and stages an Agent-supplied credential for the operation;
an externally provisioned, private root-owned regular file at
`control/service-client/identity.json` is the fallback. Bind the credential
to the actual Realm, issuer, provider, Service and managed registration key.
The launcher presents it to unprivileged Hyper through a read-only systemd
credential named `realm-client.json`. It must never reach the OCI Guest. The
Agent's writable deployment directory cannot supply trust by itself. If the
credential is absent or mismatched, stop before claiming readiness.

## Readiness and traffic

| State | Evidence and effect |
| --- | --- |
| Guest IPC ready | The authenticated local peer completed the OCI handshake. The launcher can obtain identity proofs. Model access and business RPCs remain closed. |
| Service ready | Loran issued a current `runtime-admission`, the model view was authorized, and the launcher checked engine health, device ownership and Loran readiness. ASP can observe this state without connected callers. |
| RPC authorized | Each endpoint obtained a signed, current Verifier grant for the actual channel and invocation. Hyper checks the caller, same-Realm ACL and route before delivering the request over controlled Guest IPC. |

The measured Service Hyper is part of the trusted computing base. It handles
the plaintext RPC and passes it to the Guest over controlled local IPC. The
ordinary FFI and RPC are used; there is no additional business encryption
between the client and Guest. The launcher control channel accepts identity,
proof, runtime authorization and revocation operations, not application RPCs
or caller overrides. IPC readiness and Discovery status do not authorize
traffic.

## Transport and Verifier authority

Relay uses end-to-end `Noise_XX_25519_ChaChaPoly_SHA256` for RPC payloads.
WebRTC uses SCTP over DTLS for RPC payloads and performs an Actr Noise
authentication exchange bound to both DTLS certificate fingerprints. Each
endpoint Hyper holds its own Actr Ed25519 private signing key and separate
Noise X25519 private key; the WebRTC endpoint holds its DTLS private key.
The Issuer certifies the corresponding Actr and Noise public keys. Relay and
signaling services do not possess these endpoint private keys.

The caller and Service independently query the trusted Realm Verifier over
HTTPS before sending and dispatching. Each request binds the caller and
Service identities and public keys, their Noise public keys, runtime IDs,
transport, channel ID and generation, handshake hash, transcript and
transport binding, plus the route and invocation. The signed grant binds
that request to the current Profile and, for measured RPC, the admitted
Service instance, deployment, Guest, lease generation and runtime admission.
Each grant lasts at most five seconds and can be shorter than that limit.
Each endpoint verifies the signature against the trusted Profile and pins
the grant to the actual channel through delivery and reply.

The Verifier rechecks current identity, policy and assignment before issuing
a grant. Renewal, revocation, stale evidence, expiration, channel loss,
reconnection or instance replacement cannot reuse the old authorization.
Failed or unavailable verification fences the affected calls; there is no
downgrade to an unverified or plaintext path. A send interrupted after
delivery may have an uncertain outcome and must not be retried as a new
operation without reconciliation. When the Verifier-backed gate is configured,
the current implementation denies DataChunk sends and adding or sending media
tracks, including to ordinary peers. Do not assume general streaming support
from the RPC grant.

An ordinary Realm Verifier configuration can authorize ordinary RPC without
measured claims. In a Realm configured for measured runtime assurance, the
target must explicitly require measured RPC in the signed Profile and match
the configured measured Service; otherwise authorization is denied. Current
controlled authorization requires a non-Debug signed release. Debug remains
explicitly marked and cannot receive that controlled authorization.

## Closed OCI and Discovery assurance

The protected launcher verifies the applied Syd configuration and checks the
live Guest network namespace for a single loopback interface. It repeats the
network check while validating the running sandbox. The signed admission
transcript commits to the checked Syd policy, launched package and current
instance. The managed relay rejects HTTP grants, dependency calls and workload
configuration for this closed OCI path.

Guest logging is disabled for the managed protected workload. The launcher
rejects a Guest log grant and checks stdout and stderr against the Linux null
device (character device 1:3) at admission and on later liveness checks. No
Guest logging pipe is created.

The managed Hyper verifies the Realm Profile and reports its state in the
background. The launcher briefly waits for a verified report before binding
hardware evidence. If reporting is unavailable, the separately verified
runtime may continue under its fallback binding but remains unverified in
Discovery. A missing current controlled result cannot authorize measured RPC.
Discovery checks the state against the current signed runtime admission and
independently revalidates the local release, manifest, dependency lock and
Publisher key. Configure `operator_public_key` from an independent trust
anchor; the ASP record cannot supply its own trust key.

Loran can project this admission as `CONTROLLED` when the placement and GPU
lease are current, the independently signed OS baseline remains valid, and
the authenticated Realm selection and ASP deployment grant no egress.
Configure the exact audited OS release statement and Syd policy under
`services.verifier.runtime_assurance.controlled_oci` using
`release_attestation_sha256` and `syd_policy_sha256`. Both pins must describe
the reviewed closed OCI boundary. Approve only release images whose signed
release statement declares non-Debug mode. A debug image with privileged SSH
cannot provide this assurance.

Admissions without the signed networking observation remain `UNVERIFIED`. A
different release or policy, an egress grant or a warning also prevents a
controlled result. A stale execution, retired instance, revoked baseline or
expired lease cannot be projected as current. The Front retains its own
assurance; Discovery evaluates the application using both member results.
