//! Concurrent RPCs over one verified Guest channel (multiplex v2).
//! Send and receive under a short lock. Release the lock during transport I/O.
//! After uncertain delivery, revoke the exchange instead of recycling a slot.

use crate::channel::{ClientChannel, ClientHandshake, SessionScope, VerifiedSession, nonce};
use actr_protocol::oci::MAX_FRAME_BYTES;
use anyhow::{Context, Result, anyhow, ensure};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use std::collections::{BTreeMap, VecDeque};

const WINDOW: usize = 256;
const HEADER: usize = 32 + 8 + 16;

pub type RequestId = [u8; 16];

/// One client, one Guest and one nonce space. The handshake is consumed on
/// bind, so a v1 channel cannot be upgraded after sending a request.
pub struct MultiplexChannel {
    session: ClientChannel,
    transcript: [u8; 32],
    sequence: u64,
    // The stored route and header are the exact AAD for both directions.
    pending: BTreeMap<u64, (RequestId, Vec<u8>)>,
    recent: VecDeque<RequestId>,
}

impl MultiplexChannel {
    pub fn bind(
        handshake: ClientHandshake,
        scope: SessionScope,
        grant: &VerifiedSession,
        now_ms: u64,
    ) -> Result<Self> {
        ensure!(grant.id != [0; 16], "missing session grant ID");
        Ok(Self {
            session: handshake.bind(scope, grant, now_ms)?,
            transcript: grant.channel,
            sequence: 0,
            pending: BTreeMap::new(),
            recent: VecDeque::with_capacity(WINDOW),
        })
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    fn check_time(&mut self, now_ms: u64) -> Result<()> {
        self.session.check_time(now_ms).inspect_err(|_| {
            self.pending.clear();
            self.recent.clear();
        })
    }

    /// Renewal preserves outstanding RPCs, the transcript and the sequence.
    pub fn renew(&mut self, grant: &VerifiedSession, now_ms: u64) -> Result<()> {
        self.check_time(now_ms)?;
        ensure!(grant.id != [0; 16], "missing session grant ID");
        self.session.renew(grant, now_ms)
    }

    pub fn revoke(&mut self) {
        self.session.revoke();
        self.pending.clear();
        self.recent.clear();
    }

    /// Retain the returned ID alongside the transport request. Correlate
    /// replies only using the authenticated ID returned by [Self::open].
    pub fn seal(
        &mut self,
        route: &str,
        plaintext: &[u8],
        now_ms: u64,
    ) -> Result<(RequestId, Vec<u8>)> {
        self.check_time(now_ms)?;
        let mut id = [0; 16];
        SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| anyhow!("request ID generation failed"))?;
        self.seal_with_id(route, plaintext, id)
    }

    fn seal_with_id(
        &mut self,
        route: &str,
        plaintext: &[u8],
        id: RequestId,
    ) -> Result<(RequestId, Vec<u8>)> {
        ensure!(
            id != [0; 16] && !self.recent.contains(&id),
            "invalid or repeated request ID"
        );
        let seq = self.sequence.checked_add(1).context("sequence exhausted")?;
        // Limiting the count alone would let a backlog of one old RPC fall
        // outside the Guest replay window as newer replies arrive.
        if let Some((&oldest, _)) = self.pending.first_key_value() {
            ensure!(seq - oldest < WINDOW as u64, "Guest replay window full");
        }
        let tag_len = aead::CHACHA20_POLY1305.tag_len();
        // Keep aggregate pending AAD within one frame of memory.
        ensure!(
            !route.is_empty()
                && route.len() <= MAX_FRAME_BYTES / WINDOW - HEADER
                && plaintext.len() <= MAX_FRAME_BYTES - HEADER - tag_len,
            "invalid route or payload length"
        );
        let mut frame = Vec::with_capacity(HEADER + plaintext.len() + tag_len);
        frame.extend_from_slice(&self.transcript);
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&id);
        let aad = [route.as_bytes(), &frame].concat();
        frame.extend_from_slice(plaintext);
        let keys = self.session.keys.as_ref().context("inactive channel")?;
        let tag = keys
            .request
            .seal_in_place_separate_tag(nonce(seq), aead::Aad::from(&aad), &mut frame[HEADER..])
            .map_err(|_| {
                self.revoke();
                anyhow!("request encryption failed")
            })?;
        frame.extend_from_slice(tag.as_ref());
        self.sequence = seq;
        if self.recent.len() == WINDOW {
            self.recent.pop_front();
        }
        self.recent.push_back(id);
        self.pending.insert(seq, (id, aad));
        Ok((id, frame))
    }

    /// Out-of-order replies are valid. Ignore unrelated frames. An AEAD
    /// failure for an exact pending header permanently fences this exchange.
    pub fn open(&mut self, frame: &[u8], now_ms: u64) -> Result<(RequestId, Vec<u8>)> {
        self.check_time(now_ms)?;
        ensure!(
            (HEADER + aead::CHACHA20_POLY1305.tag_len()..=MAX_FRAME_BYTES).contains(&frame.len()),
            "invalid response length"
        );
        let seq = u64::from_be_bytes(frame[32..40].try_into()?);
        let (id, aad) = self
            .pending
            .get(&seq)
            .context("unexpected response sequence")?;
        ensure!(aad.ends_with(&frame[..HEADER]), "wrong response header");
        let id = *id;
        let keys = self.session.keys.as_ref().context("inactive channel")?;
        let mut body = frame[HEADER..].to_vec();
        let len = keys
            .response
            .open_in_place(nonce(seq), aead::Aad::from(aad), &mut body)
            .map_err(|_| {
                self.revoke();
                anyhow!("response authentication failed")
            })?
            .len();
        body.truncate(len);
        self.pending.remove(&seq);
        Ok((id, body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actr_protocol::verifier::hash_bytes;
    use ring::{agreement, hkdf};

    const ROUTE: &str = "example.Files.Open";
    const POLL: &str = "example.Files.Read";

    struct Guest {
        receive: aead::LessSafeKey,
        send: aead::LessSafeKey,
    }

    impl Guest {
        // Derive the Guest keys independently of the client implementation.
        fn new(secret: &[u8], transcript: &[u8; 32]) -> Self {
            let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, transcript).extract(secret);
            let key = |direction: &[u8]| {
                let mut raw = [0; 32];
                prk.expand(&[direction], hkdf::HKDF_SHA256)
                    .unwrap()
                    .fill(&mut raw)
                    .unwrap();
                aead::LessSafeKey::new(
                    aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &raw).unwrap(),
                )
            };
            Self {
                receive: key(b"actrium/request/1"),
                send: key(b"actrium/response/1"),
            }
        }

        fn echo(&self, frame: &[u8], route: &str) -> Vec<u8> {
            let (header, payload) = frame.split_at(56);
            let aad = [route.as_bytes(), header].concat();
            let mut iv = [0; 12];
            iv[4..].copy_from_slice(&header[32..40]);
            let mut body = payload.to_vec();
            let plain = self
                .receive
                .open_in_place(
                    aead::Nonce::assume_unique_for_key(iv),
                    aead::Aad::from(&aad),
                    &mut body,
                )
                .unwrap();
            let mut response = plain.to_vec();
            self.send
                .seal_in_place_append_tag(
                    aead::Nonce::assume_unique_for_key(iv),
                    aead::Aad::from(&aad),
                    &mut response,
                )
                .unwrap();
            [header, &response].concat()
        }
    }

    fn fixture() -> (MultiplexChannel, Guest, VerifiedSession) {
        let handshake = ClientHandshake::new().unwrap();
        let guest_key =
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
                .unwrap();
        let scope = SessionScope {
            instance: format!("00000000-0000-0000-0000-{:012x}", 1),
            subject: "1.fixture@example.test".into(),
            generation: 7,
            state: [8; 32],
            policy: [9; 32],
            model: [10; 32],
            archive: [11; 32],
            guest_sign: [1; 32],
            guest_dh: guest_key
                .compute_public_key()
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap(),
            client_sign: [4; 32],
        };
        let grant = VerifiedSession {
            scope: scope.clone(),
            client_dh: handshake.public_key(),
            channel: handshake.transcript(&scope),
            recipient: hash_bytes(&scope.guest_dh),
            id: [1; 16],
            previous: None,
            issued_ms: 100,
            expires_ms: 200,
            admission_expires_ms: 500,
        };
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, grant.client_dh);
        let guest = agreement::agree_ephemeral(guest_key, &peer, |shared| {
            Guest::new(shared, &grant.channel)
        })
        .unwrap();
        (
            MultiplexChannel::bind(handshake, scope, &grant, 100).unwrap(),
            guest,
            grant,
        )
    }

    #[test]
    fn both_directions_authenticate_the_complete_generated_header() {
        let (mut channel, guest, _) = fixture();
        let (id, request) = channel.seal(ROUTE, b"generated", 101).unwrap();
        let reply = guest.echo(&request, ROUTE);
        assert_eq!(&reply[..56], &request[..56]);
        assert_ne!(&reply[56..], &request[56..]);
        assert_eq!(
            channel.open(&reply, 102).unwrap(),
            (id, b"generated".to_vec())
        );
    }

    #[test]
    fn out_of_order_replies_cannot_evict_the_oldest_pending_request() {
        let (mut client, guest, grant) = fixture();
        let mut requests = Vec::new();
        for seq in 1..=256_u64 {
            let route = if seq % 2 == 0 { POLL } else { ROUTE };
            let (id, frame) = client.seal(route, &seq.to_be_bytes(), 101).unwrap();
            assert_eq!(frame[..32], grant.channel);
            assert_eq!(frame[32..40], seq.to_be_bytes());
            assert_eq!(frame[40..56], id);
            assert_ne!(id, [0; 16]);
            requests.push((seq, id, guest.echo(&frame, route)));
        }
        assert_eq!(client.pending(), 256);
        assert!(client.seal(ROUTE, b"full", 101).is_err());
        while let Some((seq, id, response)) = requests.pop() {
            if seq == 1 {
                assert_eq!(client.pending(), 1);
                assert!(client.seal(ROUTE, b"would evict", 102).is_err());
            }
            assert_eq!(
                client.open(&response, 102).unwrap(),
                (id, seq.to_be_bytes().to_vec())
            );
            assert!(client.open(&response, 102).is_err());
        }
        assert_eq!(client.pending(), 0);
        let (_, frame) = client.seal(POLL, b"resumed", 102).unwrap();
        assert_eq!(frame[32..40], 257_u64.to_be_bytes());
    }

    #[test]
    fn wrong_header_or_duplicate_id_cannot_consume_another_rpc() {
        let (mut client, guest, _) = fixture();
        let (id, request) = client.seal(ROUTE, b"live", 101).unwrap();
        let frame = guest.echo(&request, ROUTE);
        for index in [0, 31, 32, 39, 40, 55] {
            let mut wrong = frame.clone();
            wrong[index] ^= 1;
            assert!(client.open(&wrong, 101).is_err());
        }
        assert!(client.open(&frame[..55], 101).is_err());
        assert!(client.seal_with_id(POLL, &[], [0; 16]).is_err());
        assert!(client.seal_with_id(POLL, &[], id).is_err());
        assert_eq!(client.pending(), 1);
        assert_eq!(client.open(&frame, 101).unwrap(), (id, b"live".to_vec()));
        assert!(client.seal_with_id(ROUTE, b"replay", id).is_err());
        assert_eq!(client.sequence, 1);
    }

    #[test]
    fn forged_response_only_fences_the_target_channel() {
        let (mut other, guest, _) = fixture();
        let (id, request) = other.seal(POLL, b"other", 101).unwrap();
        let valid = guest.echo(&request, POLL);
        for reflection in [true, false] {
            let (mut client, guest, _) = fixture();
            let (_, frame) = client.seal(ROUTE, b"first", 101).unwrap();
            client.seal(POLL, b"second", 101).unwrap();
            assert!(client.open(&valid, 101).is_err());
            assert_eq!(client.pending(), 2);
            let mut bad = frame;
            if !reflection {
                bad = guest.echo(&bad, ROUTE);
                bad[56] ^= 1;
            }
            assert!(client.open(&bad, 101).is_err());
            assert_eq!(client.pending(), 0);
            assert!(client.seal(ROUTE, &[], 102).is_err());
        }
        assert_eq!(other.open(&valid, 103).unwrap(), (id, b"other".to_vec()));
    }

    #[test]
    fn renewal_retains_inflight_requests_and_revoke_closes_them() {
        let (mut client, guest, grant) = fixture();
        let (_, request) = client.seal(ROUTE, b"first", 101).unwrap();
        let mut next = VerifiedSession {
            id: [2; 16],
            previous: Some(grant.id),
            issued_ms: 150,
            expires_ms: 260,
            ..grant
        };
        next.scope.model[0] ^= 1;
        assert!(client.renew(&next, 152).is_err());
        next.scope.model[0] ^= 1;
        client.renew(&next, 152).unwrap();
        assert!(client.renew(&next, 152).is_err());
        let (_, second) = client.seal(POLL, &[], 201).unwrap();
        assert_eq!(second[32..40], 2_u64.to_be_bytes());
        assert_eq!(
            client.open(&guest.echo(&request, ROUTE), 201).unwrap().1,
            b"first"
        );
        client.revoke();
        assert_eq!(client.pending(), 0);
        assert!(client.open(&guest.echo(&second, POLL), 202).is_err());
        assert!(client.renew(&next, 203).is_err());
    }

    #[test]
    fn limits_and_expiry_are_checked_before_decryption() {
        let (mut client, guest, _) = fixture();
        assert!(client.seal("", &[], 100).is_err());
        assert!(client.seal(ROUTE, &vec![0; MAX_FRAME_BYTES], 100).is_err());
        let (_, request) = client.seal(ROUTE, b"payload", 101).unwrap();
        assert!(client.open(&guest.echo(&request, ROUTE), 200).is_err());
        assert_eq!(client.pending(), 0);
        assert!(client.seal(ROUTE, b"expired", 101).is_err());
        let (mut exhausted, _, _) = fixture();
        exhausted.sequence = u64::MAX;
        assert!(exhausted.seal(ROUTE, b"never wrap", 100).is_err());
    }
}
