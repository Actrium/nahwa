# Authorizing a serving session

**Integration status.** Alpha.10 includes the standalone Service path. Replace Alpha.9 approvals and deployment signatures with v2 approvals and matching signatures before deployment. Qualify this path with fresh operator approvals and an independently authenticated client on a non-debug installation.

## Service approval

The launcher requires only the signed Service archive. Its operation does not depend on a particular client package, a deployment mode or a connected caller.

Reserve a unique nonzero Service UUID before provisioning the host. Bind the same value to first-boot `enrollment.service`, the operator-signed release’s `service_id`, ASP placement, and the signed deployment’s `service`. The broker reads its fixed identity from `control/service.id`. Reject a UUID collision or any mismatch. A new operation gets a fresh operation ID and launch instance while keeping the approved Service UUID.

1. Authorize an active, invite-only Realm with a signed Profile. Its `primary_package` names the only entry in `packages`. Omit `front_package`. Set `service_caller` to the exact allowed same-Realm Actor type including publisher and version. Pin the canonical Service type, approved artifact URL and whole archive digest. The Service must be self-contained.
2. Have the operator sign the canonical local release under `actrium/asp-local-release/2`. Use the SDK serializer for the package with a Service and no companion artifact. Set `rpc_sha256` to the SHA-256 of the exact bytes of the Service RPC contract file named by the signed manifest. Do not hash a normalized schema or use the manifest digest in its place. The archive, manifest, model index, OCI image and hardware profile have separate commitments.
3. Send only `approval`, `manifest` and `manifest_signature` to the ASP preparation endpoint. Sign the deployment against the new release digest, exact Profile, measured host inventory, authorized pool, model and platform. Earlier signatures and approvals for paired artifacts cannot be reused.
4. Require an exact match among the Profile’s `service_caller`, the release’s `caller_type` and the reviewed `workload.json` field `caller_type`. Reject a missing value, a wildcard, the Service’s own type or a disagreement before launch. Limit `routes` to declared Service RPCs. The inventory commits to this document. A caller ACL or route change requires new signed authorization. The Profile limits the permitted type. Hyper must still authenticate the actual calling Actor.
5. Provision only the approved Ed25519 public key as `Deployment.peer`. Its private key stays with the party proving possession for a serving session. Realm membership keys and this session signing key are independent. Never place a peer signing key or a caller's Realm credential on the launcher.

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
