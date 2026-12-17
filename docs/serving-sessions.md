# Authorizing a serving session

**Integration status.** This source tree requires a matching SDK and v3 local release approvals. Reissue the approval and deployment authorization for the new two-package Realm. Older images and existing single-package approvals do not qualify this combination.

## Service approval

The Realm binds two signed archives. The worker launches only the Service. The browser verifies and runs the Front as an independent Viewer. A Service can become ready while the browser is offline. The worker never needs the Front archive or Viewer private key.

Reserve a unique nonzero Service UUID before provisioning the host. Bind the same value to first-boot `enrollment.service`, the operator-signed release’s `service_id`, ASP placement, and the signed deployment’s `service`. The broker reads its fixed identity from `control/service.id`. Reject a UUID collision or any mismatch. A new operation gets a fresh operation ID and launch instance while keeping the approved Service UUID.

1. Have the operator review the two artifacts. The release document uses `package.service` and `package.front`, each with `actor_type`, `sha256`, `public_key` and `key_id`. Each type includes the publisher and exact version. The approval has no top-level caller override. The Service must be self-contained. The Front must directly depend on that Service through its signed `service` dependency.
2. Sign the canonical local release under `actrium/asp-local-release/3`. The size, manifest, model index, OCI image and RPC file commitments describe the Service. Set `rpc_sha256` to the SHA-256 of the exact bytes of the Service RPC contract file named by its signed manifest.
3. Send only `approval`, `manifest` and `manifest_signature` to ASP. Make the signed Front available to the authorized package catalog. ASP and Issuer must verify the Front and its dependency before binding the Service. Require an active, invite-only Realm and a current signed Profile. Its `primary_package` and `front_package` select the only two entries in `packages`. Both pin a digest-addressed HTTPS URL, whole archive digest and Actor type. The Front's sole dependency mapping must bind `service` to the value of `primary_package`. Reject local paths, rebuildable packages and additional dependencies.
4. Sign the deployment against the new release digest, exact Profile bytes, measured host inventory, authorized pool, model and platform. The reviewed `workload.json` field `caller_type` limits the host ACL to the exact Front type. Reject any disagreement with the approved Front. Hyper resolves the type from the verified Profile, authenticates the real caller in that Realm and permits only the reviewed Service routes. A changed package, Profile, ACL or route requires a new signed deployment.
5. Provision only the approved Ed25519 public key as `Deployment.peer`. Its private key stays with the party proving possession for a serving session. Realm membership keys and this session signing key are independent. Never place a peer signing key or a caller's Realm credential on the launcher.

### Reissue an assignment

Use the operator build of `actr` and fresh private directories. Put the signed Service's unchanged `manifest.toml` and raw `manifest.sig` in `$RELEASE`. Keep the operator's 32-byte seed in a protected file outside these directories.

```sh
actr confidential approve "$RELEASE_DOCUMENT" "$OPERATOR_KEY" "$RELEASE"
```

Submit `$RELEASE/prepare.json` through the authorized ASP management route and retain `approval.json` and `operator.pub`. After the paired Realm is issued, authenticate and save its exact signed bytes as `$RELEASE/profile.json`. Update the deployment's release digest, Profile digest and sequence, service and pool IDs, peer key, inventory, hardware reference and expiration before signing.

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
