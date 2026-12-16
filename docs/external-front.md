# External Front authorization

The reviewed workload document selects one Front mode. Its digest participates in the operator-approved inventory. Changing modes requires a new approval and launch.

| Mode | Signing key holder | Launcher socket input |
| --- | --- | --- |
| `external` | Independent Front | A public X25519 key and a fresh Ed25519 proof per challenge |
| `co-located` | Isolated validation host | Local fixture calls forwarded through an independent Viewer |

In external mode provision only the Front's Ed25519 **public** key as `Deployment.peer`. Keep the signing key separate from the Front's Realm membership key. Do not install `peer.key`, a Front membership credential or an X25519 secret on the launcher. The external path never opens the local peer signer.

## Transport and authority

The launcher creates `front.sock` with mode `0600` in the operation directory. It accepts only Unix peers with UID zero. A dedicated operator-controlled gateway can forward this stream over an authenticated confidential connection to the approved Front. Authorize only this operation's socket. Never grant remote shell access or expose a public listener. Maintain one connection per session, propagate EOF in both directions and configure transport liveness timeouts. The gateway and its authentication are deployment responsibilities.

The gateway carries authorization only. An independently enrolled Front uses `Dest::Peer` to send encrypted RPCs directly to the registered Service. Hyper enforces the same-Realm Front type ACL. The relay limits calls to the approved subset of fully qualified contract routes. No caller ID, business RPC, destination or plaintext prompt is accepted on the external socket.

Pin the operator public key, deployment, active Service, expected policy, hardware profile and artifact digests independently. Never accept a trust root from the authorization stream.

## Wire exchange

Each frame is one UTF-8 JSON object followed by LF. Submit at most 512 bytes including LF within three seconds of connection or challenge delivery. Server responses are bounded to 128 KiB. Do not pipeline messages. Reject duplicate members and unknown fields. Use lowercase hexadecimal without a prefix for the explicit hex strings below. Embedded protocol objects use native Serde representations, including byte arrays.

1. Generate a new `ClientHandshake` on the Front. Send `{"op":"open","peer_dh":"<64 hex characters>"}` with its X25519 public key. Keep the ephemeral private key local.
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

The launcher checks for disconnects every 250 ms between serialized operations. This is not a hard latency bound. A disconnect, unexpected input, failed renewal proof or failed delivery retires the corresponding session. The launcher requests Loran revocation and removes the Guest channel. Trusted runtime failures still fail closed for the workload.

On socket loss, deadline, failed verification or unexpected reply, revoke the local channel and abandon pending calls. A replacement runtime admission requires a fresh connection and handshake. Public-model admission never releases model keys.
