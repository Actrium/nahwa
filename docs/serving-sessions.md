# Authorizing a serving session

Use a matching SDK, a v4 Service approval and a v2 compute deployment. An older approval or deployment cannot authorize these workloads.

## Service approval

The signed application selection keeps the existing Realm Profile format. The smallest selection has a Front and one Service. A larger application can use several Services and place them on separate pools. A protected target can be any non-Front package reference. The worker requires no browser process or Viewer private key.

Reserve a unique nonzero Service UUID before provisioning the host. Bind the same value to first-boot `enrollment.service`, the operator-signed release’s `service_id`, ASP placement, and the signed deployment’s `service`. The broker reads its fixed identity from `control/service.id`. Reject a UUID collision or any mismatch. A new operation gets a fresh operation ID and launch instance while keeping the approved Service UUID.

1. Approve one Service. Set `package_ref` to its exact selection key. Include the publisher key and ID, type, version and digest in `package.service`. Omit `package.front`. Bind the target Service ID, pool, resources and hardware policy. The ASP audience is the domain of the trusted ASP endpoint.
2. Sign the canonical approval under `actrium/asp-local-release/5`. Bind the exact signed manifest, archive, size, OCI image, model index and RPC file digest. Keep the full archive on the worker when using local delivery.
3. Submit the approval, raw manifest, detached manifest signature and any signed `manifest.lock.toml` through the restricted ASP management channel. The Front is distributed separately. Publish an active invite-only Realm and verify its current signed Profile with the trusted Realm authority.
4. Sign the deployment under `actrium/compute-deployment/3`. Include the same `package_ref`, exact Profile digest and sequence, service and pool IDs, launch inventory, model and boot references. The launcher checks the operator commitment. Hyper and Loran independently verify the Realm before granting service. Run `nahwa-loran compute` with `--asp-audience` set from trusted local configuration.
5. Provision only the approved Ed25519 public key as `Deployment.peer`. Its private key stays with the party proving possession for a serving session. Realm membership keys and this session signing key are independent. Never place a peer signing key or a caller's Realm credential on the launcher.

A runtime admission can succeed without a direct client. A browser session requires the exact signed Front, an authorized direct dependency, the same Realm, an authenticated caller, a current channel grant and proof of possession. Guests cannot open unapproved outbound connections. A protected Service acting as a client of another Service still requires independent identity and channel binding. This path is currently denied.

### Reissue an assignment

Use the operator build of `actr` and fresh private directories. Put the signed Service's unchanged `manifest.toml` and raw `manifest.sig` in `$RELEASE`. Include its exact `manifest.lock.toml` if signed. Keep the operator's 32-byte seed in a protected file outside these directories.

```sh
actr confidential approve "$RELEASE_DOCUMENT" "$OPERATOR_KEY" "$RELEASE"
```

Submit `$RELEASE/prepare.json` through the authorized ASP management route and retain `approval.json` and `operator.pub`. After the Realm is issued, authenticate and save its exact signed bytes as `$RELEASE/profile.json`. Update the deployment's release digest, Profile digest and sequence, service and pool IDs, peer key, inventory, hardware reference and expiration before signing.

```sh
actr confidential sign-deployment "$DEPLOYMENT_DOCUMENT" "$OPERATOR_KEY" "$RELEASE" "$OUTPUT"
```

Provision the matching signed deployment, approval and Profile together. Keep the previous authorization separate. An unchanged Service may reuse its complete, signed ZIP64 archive under the private `spool/<service-sha256>.actr` path. The broker authorizes the assignment before reporting a cache hit. The Agent skips transfer on a hit and the launcher still checks the entire archive, signature, runtime and model resources. A browser retrieves only the approved Front. Never upload a model archive to serve a Front.

### Managed Service credential

The operation requires the enrolled Service's own Realm credential. An external, trusted provisioning step must install it as a private root-owned regular file at `control/service-client/identity.json` under the approved Service root. Bind it to the actual Realm, issuer, provider, Service and managed registration key. The launcher presents it to unprivileged Hyper through a read-only systemd credential named `realm-client.json`. It must never reach the OCI Guest. The Agent's writable deployment directory cannot supply trust by itself. Automatic credential handoff from that directory is outside this integration. If the credential is absent or does not match, stop before claiming readiness.

## Readiness and traffic

| State | Evidence and effect |
| --- | --- |
| Guest IPC ready | The authenticated local peer completed the OCI handshake. The launcher can obtain identity proofs. Model access and business RPCs remain closed. |
| Service ready | Loran issued a current `runtime-admission`, the model view was authorized, and the launcher checked engine health, device ownership and Loran readiness. ASP can observe this state with zero connected callers. |
| Session authorized | Hyper authenticates the actual Actor and enforces the same-Realm type ACL and approved route. The serving grant must match the active admission, exact channel and operation. The Guest independently checks its signed ticket, authenticated ciphertext and replay state. |

The root-only Hyper control channel accepts identity, challenge proof, verified authorization and revocation operations. It has no local business RPC or caller override. The managed runtime checks the signed result against a single outstanding challenge for its launch. A consumed challenge cannot authorize a second grant. Guest IPC readiness does not open the Hyper session gate.

## Transport and authority

The launcher creates `session.sock` with mode `0600` in the operation directory. It accepts only Unix peers with UID zero. A dedicated operator-controlled gateway can forward this authorization stream over an authenticated confidential connection to the approved peer. Authorize only this operation's socket. Never grant remote shell access or expose a public listener. Maintain one connection per session, propagate EOF in both directions and configure transport liveness timeouts. The gateway and its authentication are deployment responsibilities.

The gateway carries authorization only. The caller sends encrypted RPCs to the Service over Hyper. Neither a successful peer proof nor a session identifier establishes an Actor identity. Hyper derives it from the request context. No caller ID, business RPC, destination or plaintext prompt is accepted on the authorization socket.

Pin the operator public key, deployment, active Service, expected policy, hardware profile and artifact digests independently. Never accept a trust root from the authorization stream.

## Wire exchange

Each frame is one UTF-8 JSON object followed by LF. Submit at most 512 bytes including LF within three seconds of connection or challenge delivery. Server responses are bounded to 128 KiB. Do not pipeline messages. Reject duplicate members and unknown fields. Use lowercase hexadecimal without a prefix for the explicit hex strings below. Embedded protocol objects use native Serde representations, including byte arrays.

1. Generate a new `ClientHandshake` on the client. Send `{"op":"open","peer_dh":"<64 hex characters>"}` with its X25519 public key. Keep the ephemeral private key local.
2. Read `op=challenge` with `deployment`, `deployment_signature` (hex), `launch`, `registration`, `parent` (full runtime Grant), `challenge`, `signature` (Loran challenge signature in hex) and `previous` (null at first, then the previous grant ID in hex). Verify the bindings below before signing.
3. Send exactly `{"op":"proof","signature":"<128 hex characters>"}`. The launcher verifies the proof against the pinned peer key, X25519 public key and fresh Loran challenge before requesting Guest, Actor or hardware evidence. Loran independently verifies the proof and consumes the single-use challenge.
4. Read `op=grant` with the same deployment, operator signature, launch, registration and parent plus the complete serving `grant`. Match the grant to the outstanding challenge. Retain the detached challenge signature from step 2 with the result. No raw vendor evidence, Actor credentials or private keys are transmitted.
5. Keep the stream open and silent. For each renewal the launcher initiates a new challenge. Repeat steps 2–4 with the same X25519 public key and a new signature. Close the connection to retire the channel.

## Independent client checks

- Verify `Deployment::verify` using the trusted operator, detached signature and current time. Compare the complete deployment digest with the approved value. Resolve the verifier key from that deployment. Check `Launch::digest`, identity, revision, lease generation, hardware profile, model and archive. Reconstruct the parent context with `parent.challenge.context(&deployment, &launch, &registration)` and check the parent receipt through `verify_default`.
- Reconstruct the serving context from the challenge and the same three objects. Require `serve-session`, audience `session-peer`, the exact local public key, the expected Guest, an unexpired challenge and an unseen ID and nonce. Use `proofs::verify_challenge` on JCS-encoded context fields and the verifier signature. Call `VerifiedChallenge::sign(Possession::Peer { agreement_key }, &client_signer, now_ms)` with the local ephemeral public key. Never sign arbitrary server-provided bytes.
- Require the returned challenge and result ID to match exactly. Verify both receipts with `nahwa_attestation::authorization::Trust::verify_session` using the trusted verifier, approved hardware profile and audiences `runtime-verifier` and `session-peer`. Bind `SessionScope` to the expected instance, subject, generation, state, policy, model, archive, Guest signing and agreement keys and client signing public key. Check the signed parent and predecessor against the runtime and prior channel. Require the signed `default-v1` decision and matching warning projection.
- The launcher checks live result pointers over its authenticated Loran channel. Forwarded `current` fields are snapshots. Offline verification establishes only the decision at issuance. Retain the protected live connection and enforce all expiry and revocation boundaries.
- Use `MultiplexChannel::bind` with the verified session and one-use handshake. Call `seal` with the complete route, send the ciphertext via Hyper and authenticate each reply with `open` and the matching request ID. Use `renew` on the existing channel to preserve counters and replay state.

## Failure handling

The launcher checks for disconnects every 250 ms between serialized operations. This is not a hard latency bound. A disconnect, unexpected input, failed renewal proof or failed delivery retires the corresponding session. The launcher fences dispatch in Hyper before requesting Loran revocation and removing the Guest channel. Loss of an already granted session in Loran also fences the channel in Hyper and the Guest. Trusted runtime failures still fail closed for the workload.

On socket loss, deadline, failed verification or unexpected reply, revoke the local channel and abandon pending calls. A replacement runtime admission requires a fresh connection and handshake. Public-model admission never releases model keys.

### Discovery assurance for closed OCI networking

The protected launcher verifies the applied Syd configuration and checks the
live Guest network namespace for a single loopback interface. It repeats the
network check when it validates the running sandbox. The signed admission
transcript commits to the checked Syd policy, the launched package, and the
current instance. The managed relay rejects HTTP grants, dependency calls,
and workload configuration for this closed OCI path.

Guest log output requires both the publisher-signed `host:oci.guest-log`
capability and the operator-signed local release's `guest_log` grant.
Without this authorization stdout and stderr discard writes to the Linux
null device (character device 1:3). The launcher checks both descriptors
at admission and on subsequent liveness checks. No logging pipe is created. Authorized capture uses a bounded local sink and remains a separate
egress capability.

The managed Hyper verifies the Realm Profile and reports its state in the
background. The launcher briefly waits for a verified report before it binds
hardware evidence. If the reporting endpoint is unavailable, the separately
verified runtime can continue under its fallback binding and remains
unverified in Discovery. Discovery checks
that exact state against the current signed runtime admission and
independently revalidates the local release, manifest, dependency lock, and
Publisher key. Configure `operator_public_key` from an independent trust
anchor for the deployment. The ASP record cannot supply its own trust key.

Loran can project this admission as `CONTROLLED` for the Service when the
running placement and GPU lease are current, the independently signed OS
baseline remains valid, and the authenticated Realm selection and ASP
deployment grant no egress. Configure the exact audited OS release statement
and Syd policy under `services.verifier.runtime_assurance.controlled_oci`
using `release_attestation_sha256` and `syd_policy_sha256`. Both pins must
describe the configuration reviewed for the closed OCI boundary. Approve
only release images whose signed release statement explicitly declares
non-Debug mode. A debug image with privileged SSH cannot provide this assurance.

Existing admissions without the new signed networking observation remain
`UNVERIFIED`. A different release, a different policy, an egress grant, or a
warning also prevents a controlled result. A stale execution, retired
instance, revoked baseline, or expired lease cannot be projected as current.
The Front retains its own assurance. Discovery evaluates the application
using both member results.
