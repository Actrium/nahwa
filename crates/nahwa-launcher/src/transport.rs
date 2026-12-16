//! Encrypted OCI RPCs on the local managed Hyper control protocol.
//! The supervisor verifies Loran's current admission and per-session grants,
//! applies renewals after Guest acceptance and revokes on loss of authority.
//! Each RPC uses one authenticated socket. The relay has no outer request ID.

use crate::rpc::{Failure, Transport};
use actr_protocol::verifier::now_ms;
use anyhow::{Context, Result, ensure};
use nahwa_attestation::{channel::VerifiedSession, multiplex::MultiplexChannel};
use serde::Deserialize;
use serde_json::json;
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::watch,
    time::timeout,
};

const LIMIT: usize = 1 << 20;
const RELAY_LIMIT: u64 = 2_200_000;
const TIMEOUT: Duration = Duration::from_secs(29);

type Connection = Pin<Box<dyn Future<Output = Result<UnixStream>> + Send>>;
type Connect = Box<dyn Fn() -> Connection + Send + Sync>;

pub(crate) struct RelayTransport {
    connect: Connect,
    slots: Vec<Slot>,
}

struct Slot {
    channel: Mutex<MultiplexChannel>,
    closed: watch::Sender<bool>,
}

impl Slot {
    fn revoke(&self) {
        // Never release keys or pending nonces back to a subsequent session.
        let mut channel = self.channel.lock().unwrap_or_else(|e| e.into_inner());
        let already_closed = *self.closed.borrow();
        if !already_closed {
            self.closed.send_replace(true);
            channel.revoke();
        }
    }
}

/// Dropping an I/O future (including via timeout or task abort) cannot leave
/// an unaccounted sequence behind. Only a verified, correlated reply disarms it.
struct InFlight<'a>(Option<&'a Slot>);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.0 {
            slot.revoke();
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Reply {
    Data { data: String },
    Rejection { denied: u8 },
}

async fn exchange(
    mut socket: UnixStream,
    method: &str,
    frame: Vec<u8>,
) -> Result<Vec<u8>, Failure> {
    let mut request = serde_json::to_vec(&json!({
        "op": "rpc", "method": method, "data": hex::encode(frame),
    }))
    .map_err(|_| Failure::Failed)?;
    request.push(b'\n');
    if request.len() as u64 > RELAY_LIMIT {
        return Err(Failure::Failed);
    }
    socket
        .write_all(&request)
        .await
        .map_err(|_| Failure::Failed)?;
    let mut line = Vec::new();
    BufReader::new(socket)
        .take(RELAY_LIMIT)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|_| Failure::Failed)?;
    if line.last() != Some(&b'\n') {
        return Err(Failure::Failed);
    }
    match serde_json::from_slice(&line).map_err(|_| Failure::Failed)? {
        Reply::Data { data }
            if !data.is_empty() && !data.bytes().any(|b| b.is_ascii_uppercase()) =>
        {
            hex::decode(data).map_err(|_| Failure::Failed)
        }
        Reply::Rejection { denied: 5 } => Err(Failure::Denied),
        _ => Err(Failure::Failed),
    }
}

impl RelayTransport {
    #[cfg(target_os = "linux")]
    pub(crate) fn new(
        relay: Arc<crate::relay::Relay>,
        channels: Vec<MultiplexChannel>,
    ) -> Result<Self> {
        relay.live()?;
        Self::build(
            Box::new(move || {
                let relay = relay.clone();
                Box::pin(async move { relay.connect().await })
            }),
            channels,
        )
    }

    fn build(connect: Connect, channels: Vec<MultiplexChannel>) -> Result<Self> {
        ensure!(
            (1..=128).contains(&channels.len()) && channels.iter().all(|ch| ch.pending() == 0),
            "expected idle verified channels"
        );
        let slots = channels
            .into_iter()
            .map(|channel| Slot {
                channel: Mutex::new(channel),
                closed: watch::channel(false).0,
            })
            .collect();
        Ok(Self { connect, slots })
    }

    /// Renew in place under the same lock as seal/open. Pending RPCs keep
    /// their AAD and keys. A failed transition never reactivates the old grant.
    pub(crate) fn renew(&self, slot: usize, grant: &VerifiedSession) -> Result<()> {
        let slot = self.slots.get(slot).context("unknown session")?;
        let mut channel = slot.channel.lock().ok().context("channel unavailable")?;
        ensure!(!*slot.closed.borrow(), "revoked session");
        if let Err(error) = channel.renew(grant, now_ms()) {
            slot.closed.send_replace(true);
            channel.revoke();
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn revoke(&self, slot: usize) -> Result<()> {
        self.slots.get(slot).context("unknown session")?.revoke();
        Ok(())
    }

    pub(crate) fn revoke_all(&self) {
        for slot in &self.slots {
            slot.revoke();
        }
    }

    /// Report fenced exchanges to the supervisor. Grant expiry is additionally
    /// enforced by MultiplexChannel at seal, open and renewal under its lock.
    pub(crate) fn check(&self) -> Result<()> {
        ensure!(
            self.slots
                .iter()
                .all(|s| !*s.closed.borrow() && !s.channel.is_poisoned()),
            "inactive relay session"
        );
        Ok(())
    }

    async fn invoke(
        &self,
        session: usize,
        method: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, Failure> {
        let slot = self.slots.get(session).ok_or(Failure::Denied)?;
        if !method.contains('.') || method.len() > 512 || payload.len() > LIMIT {
            return Err(Failure::Denied);
        }
        let mut closed = slot.closed.subscribe();
        if *closed.borrow() {
            return Err(Failure::Denied);
        }
        let mut guard = InFlight(Some(slot));
        let request = async {
            let socket = (self.connect)().await.map_err(|_| Failure::Failed)?;
            let route = method;
            let (expected, frame) = {
                let mut ch = slot.channel.lock().map_err(|_| Failure::Denied)?;
                ch.seal(route, &payload, now_ms())
                    .map_err(|_| Failure::Denied)?
            };
            let reply = exchange(socket, method, frame).await?;
            let mut ch = slot.channel.lock().map_err(|_| Failure::Denied)?;
            let (actual, plain) = ch.open(&reply, now_ms()).map_err(|_| Failure::Denied)?;
            if actual != expected || plain.len() > LIMIT {
                return Err(Failure::Denied);
            }
            guard.0 = None;
            Ok(plain)
        };
        tokio::select! {
            biased;
            _ = closed.changed() => Err(Failure::Denied),
            response = timeout(TIMEOUT, request) => response.unwrap_or(Err(Failure::Failed)),
        }
    }
}

impl Transport for RelayTransport {
    fn call<'a>(
        &'a self,
        session: usize,
        method: &'a str,
        payload: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, Failure>> + Send + 'a>> {
        Box::pin(self.invoke(session, method, payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actr_protocol::verifier::{
        ActrStateRef,
        compute::{
            POLICY_VERSION,
            context::{Context, Purpose},
            evidence::{Coverage, EvidenceCoverage},
            proofs::{CurrentResult, ResultClaims},
            receipt::{Assessment, Permission, Receipt, Tcb},
        },
        hash_bytes, principal_id,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use nahwa_attestation::{
        authorization::{LiveGrant, Trust},
        channel::{ClientHandshake, SessionScope},
    };
    use ring::{aead, agreement, hkdf, rand::SystemRandom};
    use serde_json::Value;
    use tokio::sync::mpsc;

    // Exercise the real Trust/handshake path. Independently derive the Guest's
    // response key, so a reflected request cannot satisfy the client's checks.
    fn fixture() -> (MultiplexChannel, VerifiedSession, aead::LessSafeKey) {
        fixture_at(now_ms())
    }

    fn fixture_at(now: u64) -> (MultiplexChannel, VerifiedSession, aead::LessSafeKey) {
        let key =
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
                .unwrap();
        let signer = SigningKey::from_bytes(&[18; 32]);
        let verifier = signer.verifying_key();
        let trust = Trust {
            verifier: &verifier,
            approved_profile: [11; 32],
            admission_audience: "runtime-verifier",
            session_audience: "session-peer",
        };
        let h = ClientHandshake::new().unwrap();
        let client_dh = h.public_key();
        let scope = SessionScope {
            instance: uuid::Uuid::from_u128(1).to_string(),
            subject: "1.testapp1@example.invalid".into(),
            generation: 14,
            state: [1; 32],
            policy: [2; 32],
            model: [3; 32],
            archive: [4; 32],
            guest_sign: [5; 32],
            guest_dh: key
                .compute_public_key()
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap(),
            client_sign: [7; 32],
        };
        let realm = "testapp1@example.invalid";
        let parent = Context {
            challenge_id: [9; 16],
            nonce: [10; 32],
            realm: realm.into(),
            subject: ActrStateRef {
                actr_id: scope.subject.clone(),
                principal_id: principal_id(realm, "alice"),
                revision: 19,
                actr_state_digest: scope.state.to_vec().into(),
            },
            actr_key_digest: [15; 32],
            instance_id: scope.instance.parse().unwrap(),
            service_id: uuid::Uuid::from_u128(2),
            deployment_revision: 4,
            lease_generation: scope.generation,
            profile_sequence: 2,
            policy_digest: scope.policy,
            deployment_digest: [12; 32],
            reference_digest: [13; 32],
            launch_digest: [14; 32],
            audience: trust.admission_audience.into(),
            purpose: Purpose::RuntimeAdmission,
            model_digest: scope.model,
            archive_digest: scope.archive,
            recipient_key_digest: [8; 32],
            channel_digest: [9; 32],
            expires_at_ms: now + 10_000,
        };
        let child = Context {
            challenge_id: [16; 16],
            nonce: [17; 32],
            recipient_key_digest: hash_bytes(&scope.guest_dh),
            channel_digest: h.transcript(&scope),
            audience: trust.session_audience.into(),
            purpose: Purpose::ServeSession,
            ..parent.clone()
        };
        let sign = |ctx: &Context, from: Option<[u8; 16]>, previous, issued, expires| {
            let a = Assessment {
                permission: Permission::Allow,
                policy_version: POLICY_VERSION.into(),
                tcb: Tcb::UpToDate,
                advisories: vec![],
                warnings: vec!["GPU_PHYSICAL_BINDING_UNKNOWN".into()],
                coverage: EvidenceCoverage {
                    cpu: Coverage::Verified,
                    boot: Coverage::Verified,
                    accelerator: Coverage::Verified,
                    attachment: Coverage::Unknown,
                },
                profile_digest: trust.approved_profile,
                findings_digest: [13; 32],
                previous,
                admission: from,
            };
            let c = ResultClaims {
                id: ctx.challenge_id,
                revocation_generation: 5,
                issued_at_ms: issued,
                not_after_ms: expires,
                evidence_digest: ctx.nonce,
                assessment_digest: a.digest().unwrap(),
            };
            let signature = signer.sign(&c.signing_input(ctx).unwrap()).to_bytes();
            let current = CurrentResult {
                id: c.id,
                revocation_generation: 5,
                deadline_ms: expires,
            };
            (a, c, signature, current)
        };

        let (pa, pc, ps, status) = sign(&parent, None, None, now - 300, now + 180_000);
        let session = |ctx: &Context, previous, issued, expires| {
            let (a, c, s, current) = sign(ctx, Some(pc.id), previous, issued, expires);
            trust
                .verify_session(
                    &scope,
                    client_dh,
                    &LiveGrant {
                        context: &parent,
                        current: &status,
                        receipt: Receipt {
                            claims: &pc,
                            assessment: &pa,
                            signature: &ps,
                        },
                    },
                    &LiveGrant {
                        context: ctx,
                        current: &current,
                        receipt: Receipt {
                            claims: &c,
                            assessment: &a,
                            signature: &s,
                        },
                    },
                    now,
                )
                .unwrap()
        };
        let first = session(&child, None, now - 200, now + 60_000);
        let renewal = session(
            &Context {
                challenge_id: [21; 16],
                nonce: [22; 32],
                ..child.clone()
            },
            Some(child.challenge_id),
            now - 100,
            now + 90_000,
        );
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, client_dh);
        let response = agreement::agree_ephemeral(key, &peer, |secret| {
            let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &child.channel_digest).extract(secret);
            let okm = prk
                .expand(&[b"actrium/response/1"], &aead::CHACHA20_POLY1305)
                .unwrap();
            aead::LessSafeKey::new(okm.into())
        })
        .unwrap();
        (
            MultiplexChannel::bind(h, scope, &first, now).unwrap(),
            renewal,
            response,
        )
    }

    fn link(
        channels: Vec<MultiplexChannel>,
    ) -> (Arc<RelayTransport>, mpsc::UnboundedReceiver<UnixStream>) {
        let (writer, reader) = mpsc::unbounded_channel();
        let link = RelayTransport::build(
            Box::new(move || {
                let (local, remote) = UnixStream::pair().unwrap();
                writer.send(remote).unwrap();
                Box::pin(async move { Ok(local) })
            }),
            channels,
        )
        .unwrap();
        (Arc::new(link), reader)
    }

    fn call(
        link: &Arc<RelayTransport>,
        slot: usize,
    ) -> tokio::task::JoinHandle<Result<Vec<u8>, Failure>> {
        let link = link.clone();
        tokio::spawn(async move {
            link.call(slot, "example.Files.Read", vec![10, 1, b'a'])
                .await
        })
    }

    async fn read(rx: &mut mpsc::UnboundedReceiver<UnixStream>) -> (UnixStream, Vec<u8>) {
        let mut s = BufReader::new(
            timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .unwrap(),
        );
        let mut line = String::new();
        s.read_line(&mut line).await.unwrap();
        let req: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(req["op"], "rpc");
        assert_eq!(req["method"], "example.Files.Read");
        let bytes = hex::decode(req["data"].as_str().unwrap()).unwrap();
        assert_eq!(bytes.len(), 56 + 3 + 16);
        (s.into_inner(), bytes)
    }

    fn answer(key: &aead::LessSafeKey, request: &[u8], value: u8) -> Vec<u8> {
        let header = &request[..56];
        let aad = [b"example.Files.Read".as_slice(), header].concat();
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&header[32..40]);
        let mut body = vec![value];
        key.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(aad),
            &mut body,
        )
        .unwrap();
        let reply = json!({"data": hex::encode([header, &body].concat())});
        format!("{reply}\n").into_bytes()
    }

    #[tokio::test]
    async fn renewal_allows_same_channel_overlap_and_replay_fences_only_one_channel() {
        let (a, renewed, first) = fixture();
        let (b, other, second) = fixture();
        let (rpc, mut rx) = link(vec![a, b]);
        let slow = call(&rpc, 0);
        let (mut socket, request) = read(&mut rx).await;
        let fast = call(&rpc, 0);
        let (mut socket2, request2) = read(&mut rx).await;
        let parallel = call(&rpc, 1);
        let (mut socket3, request3) = read(&mut rx).await;
        assert_eq!(request[..32], request2[..32]);
        assert_ne!(request[..32], request3[..32]);
        assert_eq!(request[32..40], 1_u64.to_be_bytes());
        assert_eq!(request2[32..40], 2_u64.to_be_bytes());
        assert_ne!(request[40..56], request2[40..56]);
        rpc.renew(0, &renewed).unwrap();
        socket2
            .write_all(&answer(&first, &request2, 2))
            .await
            .unwrap();
        assert_eq!(fast.await.unwrap().ok(), Some(vec![2]));
        let old = answer(&first, &request, 1);
        socket.write_all(&old).await.unwrap();
        assert_eq!(slow.await.unwrap().ok(), Some(vec![1]));
        rpc.check().unwrap();
        let replay = call(&rpc, 0);
        let (mut socket, next) = read(&mut rx).await;
        assert_eq!(next[32..40], 3_u64.to_be_bytes());
        socket.write_all(&old).await.unwrap();
        assert!(matches!(replay.await.unwrap(), Err(Failure::Denied)));
        assert!(rpc.check().is_err());
        assert!(matches!(call(&rpc, 0).await.unwrap(), Err(Failure::Denied)));
        socket3
            .write_all(&answer(&second, &request3, 3))
            .await
            .unwrap();
        assert_eq!(parallel.await.unwrap().ok(), Some(vec![3]));
        assert!(rpc.renew(1, &renewed).is_err());
        assert!(rpc.renew(1, &other).is_err());
    }

    #[tokio::test]
    async fn valid_response_for_a_different_pending_rpc_is_never_forwarded() {
        let (a, _, key) = fixture();
        let (rpc, mut rx) = link(vec![a]);
        let left = call(&rpc, 0);
        let (mut socket, _) = read(&mut rx).await;
        let right = call(&rpc, 0);
        let (_socket, req) = read(&mut rx).await;
        socket.write_all(&answer(&key, &req, 6)).await.unwrap();
        assert!(matches!(left.await.unwrap(), Err(Failure::Denied)));
        assert!(matches!(right.await.unwrap(), Err(Failure::Denied)));
        assert!(rpc.check().is_err());
    }

    #[tokio::test]
    async fn revocation_interrupts_reads_and_dropped_calls_retire_the_exchange() {
        let (a, _, _) = fixture();
        let (b, _, _) = fixture();
        let (rpc, mut rx) = link(vec![a, b]);
        assert!(matches!(
            rpc.call(0, "Health", vec![]).await,
            Err(Failure::Denied)
        ));
        assert!(matches!(call(&rpc, 2).await.unwrap(), Err(Failure::Denied)));
        assert!(rx.try_recv().is_err());
        let pending = call(&rpc, 0);
        let (_socket, _) = read(&mut rx).await;
        rpc.revoke(0).unwrap();
        let denied = timeout(Duration::from_secs(1), pending)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(denied, Err(Failure::Denied)));
        let aborted = call(&rpc, 1);
        let (_socket2, _) = read(&mut rx).await;
        aborted.abort();
        assert!(aborted.await.is_err());
        assert!(matches!(call(&rpc, 1).await.unwrap(), Err(Failure::Denied)));
        rpc.revoke_all();
        assert!(rpc.check().is_err());
    }

    #[tokio::test]
    async fn stale_grant_cannot_send_or_be_resurrected_by_a_late_renewal() {
        let (expired, renewal, _) = fixture_at(now_ms() - 61_000);
        let (rpc, mut rx) = link(vec![expired]);
        assert!(matches!(call(&rpc, 0).await.unwrap(), Err(Failure::Denied)));
        assert!(rpc.renew(0, &renewal).is_err());
        assert!(rpc.check().is_err());
        let mut socket = rx.try_recv().unwrap();
        let mut byte = [0];
        assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn ambiguous_or_failed_operations_are_never_accepted() {
        for (wire, denied) in [
            ("{\"denied\":5}\n", true),
            ("{\"denied\":6}\n", false),
            ("{\"denied\":5,\"data\":\"ab\"}\n", false),
            ("{\"data\":\"01\",\"data\":\"02\"}\n", false),
            ("{\"data\":\"AB\"}\n", false),
            ("{\"data\":\"ab\"}", false),
        ] {
            let (mut server, client) = UnixStream::pair().unwrap();
            server.write_all(wire.as_bytes()).await.unwrap();
            server.shutdown().await.unwrap();
            match exchange(client, "example.Files.Read", vec![0; 73]).await {
                Err(Failure::Denied) if denied => (),
                Err(Failure::Failed) if !denied => (),
                _ => panic!("unrecognized relay error"),
            }
        }
    }
}
