# Authorizing Service RPC

Use matching Actrium and Nahwa revisions. The ASP direct approval binds
the volume, release and deployment under `actrium/asp-direct-deployment/1`.
The Guest-facing admission projection uses `actrium/compute-ticket/2`.

## Service approval

The signed AppProfile selects a Front and one or more Services. Each protected
target must be a non-Front package entry that explicitly sets
`measured_rpc` to `true`. The Profile must include the Realm Verifier's HTTPS
configuration, including its public signing key and policy digest. The
deployment's Verifier key must match. Authenticate the Profile and its trust
root independently; a placement record cannot establish its own trust root.

Register the Agent first. Reserve a unique nonzero Service UUID for the
[approved volume](../images/actrium-os/PROVISIONING.md#activate-a-volume).
Bind that UUID and pool to the release and deployment. A replacement
instance must have a new operation and lease.

1. Select the non-Front package by its exact `package_ref`. Bind the
   Publisher identity, type, archive size and digest, signed manifest,
   OCI layer, model, RPC contract, resources and hardware policy.
2. Authenticate the current signed Realm AppProfile. Commit its exact
   bytes and sequence, the launcher and verifier keys, inventory, device
   and boot references in the ASP deployment.
3. Use the existing restricted ASP management route to authorize the
   direct Test deployment. The Agent accepts direct tasks only after
   activation. The Broker checks the current operation and revision
   through ASP before launch. The Launcher checks the approval against
   the selected volume, Realm profile and actual package.
4. Configure [Loran](loran-verifier.md) independently. Hyper and Loran
   authenticate the Realm. A browser receives the Front separately.

### Reissue an assignment

Drain the original operation and confirm GPU release. Use ASP to authorize
the replacement with an updated generation. Replace the verifier's pinned
inputs and restart the verifier as needed. A cached package, saved
approval or old operation cannot authorize a restart. Each caller still
needs the correct direct dependency, ACL, route and channel authorization.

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

After startup hardware admission establishes local `SessionGate` admission,
live RPCs, reconnections, DataStreams, and MediaStreams rely on the
authenticated identities, Noise-encrypted channels, Realm ACLs, approved
routes, and Tab topology without per-RPC Verifier gating. A Verifier outage,
report expiry, or Discovery verdict change does not interrupt in-flight calls,
subsequent calls on the same Guest socket, or streams. Explicit fencing or
actual transport failure closes the Guest session.

The Realm Verifier continues collecting `actr-state` reports and projecting
Discovery assurance for both ordinary and confidential Actrs. In a Realm
configured for measured runtime assurance, controlled Discovery status
requires a non-Debug signed release with matching closed OCI network and
baseline status; Debug remains explicitly marked and is not projected as
controlled.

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
Discovery checks the state against current signed runtime admission.
The Fresh ASP compute verifier requires an active direct approval and
an independent measured release baseline. A successful placement alone
does not establish a controlled Discovery result.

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
