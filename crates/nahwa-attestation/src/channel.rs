//! Client half of the Guest's single-flight, end-to-end RPC channel.
//! The receipt verifier authenticates the peer, launch and current grant first.
//! All times are Unix milliseconds supplied by the trusted local clock.

use actr_protocol::{
    app_profile::jcs,
    oci::MAX_FRAME_BYTES,
    verifier::{canonical_actr_id, hash_bytes},
};
use anyhow::{Context, Result, anyhow, ensure};
use ring::{aead, agreement, hkdf, rand::SystemRandom};
use serde_json::json;

/// Pin these values from the expected launch and the client's own identity.
#[derive(Clone, Eq, PartialEq)]
pub struct SessionScope {
    pub instance: String,
    pub subject: String,
    pub generation: u64,
    pub state: [u8; 32],
    pub policy: [u8; 32],
    pub model: [u8; 32],
    pub archive: [u8; 32],
    pub guest_sign: [u8; 32],
    pub guest_dh: [u8; 32],
    pub client_sign: [u8; 32],
}

impl SessionScope {
    // The Guest's v1 KDF uses exactly these six fields. The signed receipt
    // commits separately to the subject, generation, state, policy and model.
    pub(crate) fn transcript(&self, client_dh: &[u8; 32]) -> [u8; 32] {
        let fields = json!([
            "actrium/session/1",
            self.instance,
            hex::encode(self.guest_sign),
            hex::encode(self.guest_dh),
            hex::encode(client_dh),
            hex::encode(self.client_sign),
        ]);
        hash_bytes(jcs(&fields).as_bytes())
    }
}

/// Constructed inside the crate only after signature, purpose, audience,
/// challenge, admission and revocation checks. Never deserialize wire data here.
#[derive(Clone)]
pub struct VerifiedSession {
    pub(crate) scope: SessionScope,
    pub(crate) client_dh: [u8; 32],
    pub(crate) channel: [u8; 32],
    pub(crate) recipient: [u8; 32],
    pub(crate) id: [u8; 16],
    pub(crate) previous: Option<[u8; 16]>,
    pub(crate) issued_ms: u64,
    pub(crate) expires_ms: u64,
    pub(crate) admission_expires_ms: u64,
}

impl VerifiedSession {
    fn check(&self, expected: &SessionScope, client_dh: &[u8; 32], now_ms: u64) -> Result<()> {
        ensure!(
            &self.scope == expected
                && &self.client_dh == client_dh
                && self.channel == expected.transcript(client_dh)
                && self.recipient == hash_bytes(&expected.guest_dh),
            "session binding mismatch"
        );
        ensure!(
            self.issued_ms > 0
                && self.issued_ms <= now_ms
                && now_ms < self.expires_ms
                && self.expires_ms - self.issued_ms <= 120_000
                && self.expires_ms <= self.admission_expires_ms,
            "invalid session lifetime"
        );
        Ok(())
    }
}

/// A one-use exchange. Only the public key and transcript leave this object.
pub struct ClientHandshake {
    private: agreement::EphemeralPrivateKey,
    public: [u8; 32],
}

impl ClientHandshake {
    pub fn new() -> Result<Self> {
        let private =
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
                .map_err(|_| anyhow!("X25519 key generation failed"))?;
        let public = private
            .compute_public_key()
            .map_err(|_| anyhow!("X25519 public key unavailable"))?
            .as_ref()
            .try_into()?;
        Ok(Self { private, public })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    pub fn transcript(&self, scope: &SessionScope) -> [u8; 32] {
        scope.transcript(&self.public)
    }

    pub fn bind(
        self,
        scope: SessionScope,
        grant: &VerifiedSession,
        now_ms: u64,
    ) -> Result<ClientChannel> {
        grant.check(&scope, &self.public, now_ms)?;
        ensure!(
            grant.previous.is_none()
                && !scope.instance.is_empty()
                && scope.generation != 0
                && canonical_actr_id(&scope.subject).is_ok()
                && scope.guest_dh != self.public,
            "invalid initial session"
        );
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, scope.guest_dh);
        let keys = agreement::agree_ephemeral(self.private, &peer, |shared| {
            Keys::derive(shared, &grant.channel)
        })
        .map_err(|_| anyhow!("X25519 key agreement failed"))??;
        Ok(ClientChannel {
            keys: Some(keys),
            grant: grant.clone(),
            last_ms: now_ms,
            sequence: 0,
            pending_route: None,
        })
    }
}

pub(crate) struct Keys {
    pub(crate) request: aead::LessSafeKey,
    pub(crate) response: aead::LessSafeKey,
}

impl Keys {
    fn derive(shared: &[u8], transcript: &[u8; 32]) -> Result<Self> {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, transcript).extract(shared);
        let key = |direction: &[u8]| -> Result<aead::LessSafeKey> {
            let info = [direction];
            let okm = prk
                .expand(&info, &aead::CHACHA20_POLY1305)
                .map_err(|_| anyhow!("channel key derivation failed"))?;
            Ok(aead::LessSafeKey::new(okm.into()))
        };
        Ok(Self {
            request: key(b"actrium/request/1")?,
            response: key(b"actrium/response/1")?,
        })
    }
}

pub(crate) fn nonce(sequence: u64) -> aead::Nonce {
    let mut bytes = [0; 12];
    bytes[4..].copy_from_slice(&sequence.to_be_bytes());
    aead::Nonce::assume_unique_for_key(bytes)
}

/// One encrypted request may be outstanding. On an uncertain transport
/// outcome, revoke and start a new exchange. Never retry by resetting a counter.
pub struct ClientChannel {
    pub(crate) keys: Option<Keys>,
    grant: VerifiedSession,
    last_ms: u64,
    sequence: u64,
    pending_route: Option<String>,
}

impl ClientChannel {
    pub(crate) fn check_time(&mut self, now_ms: u64) -> Result<()> {
        if now_ms < self.last_ms || now_ms >= self.grant.expires_ms {
            self.revoke();
        }
        ensure!(self.keys.is_some(), "inactive channel");
        self.last_ms = now_ms;
        Ok(())
    }

    /// A renewal extends authorization on the same keys and sequence space.
    pub fn renew(&mut self, next: &VerifiedSession, now_ms: u64) -> Result<()> {
        self.check_time(now_ms)?;
        ensure!(self.pending_route.is_none(), "RPC in progress");
        next.check(&self.grant.scope, &self.grant.client_dh, now_ms)?;
        ensure!(
            next.previous == Some(self.grant.id)
                && next.id != self.grant.id
                && next.issued_ms > self.grant.issued_ms
                && next.expires_ms > self.grant.expires_ms,
            "stale or unrelated session renewal"
        );
        self.grant = next.clone();
        Ok(())
    }

    pub fn revoke(&mut self) {
        self.keys = None;
        self.pending_route = None;
    }

    /// Encrypt using the complete RPC route as authenticated associated data.
    pub fn seal(&mut self, route: &str, plaintext: &[u8], now_ms: u64) -> Result<Vec<u8>> {
        self.check_time(now_ms)?;
        ensure!(self.pending_route.is_none(), "RPC in progress");
        ensure!(
            !route.is_empty()
                && route.len() <= MAX_FRAME_BYTES
                && plaintext.len() <= MAX_FRAME_BYTES - 8 - aead::CHACHA20_POLY1305.tag_len(),
            "invalid RPC route or payload length"
        );
        let sequence = self.sequence.checked_add(1).context("sequence exhausted")?;
        let mut frame = Vec::with_capacity(8 + plaintext.len() + aead::CHACHA20_POLY1305.tag_len());
        frame.extend_from_slice(&sequence.to_be_bytes());
        frame.extend_from_slice(plaintext);
        // Discard the keys on a crypto error, including an uncertain seal.
        let keys = self.keys.take().context("inactive channel")?;
        let tag = keys
            .request
            .seal_in_place_separate_tag(
                nonce(sequence),
                aead::Aad::from(route.as_bytes()),
                &mut frame[8..],
            )
            .map_err(|_| anyhow!("request encryption failed"))?;
        frame.extend_from_slice(tag.as_ref());
        self.sequence = sequence;
        self.pending_route = Some(route.to_owned());
        self.keys = Some(keys);
        Ok(frame)
    }

    /// Authenticate the reply against the exact pending request. A malformed,
    /// out-of-order or forged reply closes the channel before returning.
    pub fn open(&mut self, frame: &[u8], now_ms: u64) -> Result<Vec<u8>> {
        self.check_time(now_ms)?;
        let route = self.pending_route.take().context("no pending request")?;
        let keys = self.keys.take().context("inactive channel")?;
        ensure!(
            (8 + aead::CHACHA20_POLY1305.tag_len()..=MAX_FRAME_BYTES).contains(&frame.len())
                && frame[..8] == self.sequence.to_be_bytes(),
            "invalid response sequence or length"
        );
        let mut body = frame[8..].to_vec();
        let plain = keys
            .response
            .open_in_place(
                nonce(self.sequence),
                aead::Aad::from(route.as_bytes()),
                &mut body,
            )
            .map_err(|_| anyhow!("response authentication failed"))?;
        let length = plain.len();
        body.truncate(length);
        self.keys = Some(keys);
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTE: &str = "example.Files.Open";

    fn scope(guest_dh: [u8; 32]) -> SessionScope {
        SessionScope {
            instance: format!("00000000-0000-0000-0000-{:012x}", 1),
            subject: "1.fixture@example.test".into(),
            generation: 7,
            state: [8; 32],
            policy: [9; 32],
            model: [10; 32],
            archive: [11; 32],
            guest_sign: [1; 32],
            guest_dh,
            client_sign: [4; 32],
        }
    }

    fn receipt(client: &ClientHandshake, scope: &SessionScope) -> VerifiedSession {
        VerifiedSession {
            scope: scope.clone(),
            client_dh: client.public_key(),
            channel: client.transcript(scope),
            recipient: hash_bytes(&scope.guest_dh),
            id: [1; 16],
            previous: None,
            issued_ms: 100,
            expires_ms: 200,
            admission_expires_ms: 500,
        }
    }

    fn session() -> (ClientChannel, Keys) {
        let client = ClientHandshake::new().unwrap();
        let guest =
            agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
                .unwrap();
        let scope = scope(
            guest
                .compute_public_key()
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap(),
        );
        let grant = receipt(&client, &scope);
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, client.public_key());
        let guest_keys = agreement::agree_ephemeral(guest, &peer, |secret| {
            Keys::derive(secret, &grant.channel).unwrap()
        })
        .unwrap();
        (client.bind(scope, &grant, 100).unwrap(), guest_keys)
    }

    fn reply(key: &aead::LessSafeKey, route: &str, seq: u64) -> Vec<u8> {
        let mut payload = b"reply".to_vec();
        key.seal_in_place_append_tag(nonce(seq), aead::Aad::from(route.as_bytes()), &mut payload)
            .unwrap();
        let mut frame = seq.to_be_bytes().to_vec();
        frame.extend(payload);
        frame
    }

    #[test]
    fn both_directions_match_an_independent_hkdf_expansion() {
        let digest = scope([2; 32]).transcript(&[3; 32]);
        let shared = [5; 32];
        let keys = Keys::derive(&shared, &digest).unwrap();
        let root = hkdf::Salt::new(hkdf::HKDF_SHA256, &digest).extract(&shared);
        for (key, direction) in [
            (keys.request, "actrium/request/1"),
            (keys.response, "actrium/response/1"),
        ] {
            let mut material = [0u8; 32];
            root.expand(&[direction.as_bytes()], hkdf::HKDF_SHA256)
                .unwrap()
                .fill(&mut material)
                .unwrap();
            let independent = aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &material).unwrap(),
            );
            let mut body = b"generated".to_vec();
            independent
                .seal_in_place_append_tag(nonce(9), aead::Aad::from(ROUTE), &mut body)
                .unwrap();
            assert_eq!(
                key.open_in_place(nonce(9), aead::Aad::from(ROUTE), &mut body)
                    .unwrap(),
                b"generated"
            );
        }
    }

    #[test]
    fn rejects_substitution_before_key_agreement() {
        for i in 0..16 {
            let client = ClientHandshake::new().unwrap();
            let scope = scope([2; 32]);
            let mut grant = receipt(&client, &scope);
            match i {
                0 => grant.scope.instance.push('1'),
                1 => grant.scope.subject.push('1'),
                2 => grant.scope.generation += 1,
                3 => grant.scope.state[0] ^= 1,
                4 => grant.scope.model[0] ^= 1,
                5 => grant.scope.archive[0] ^= 1,
                6 => grant.scope.policy[0] ^= 1,
                7 => grant.scope.guest_sign[0] ^= 1,
                8 => grant.scope.guest_dh[0] ^= 1,
                9 => grant.scope.client_sign[0] ^= 1,
                10 => grant.client_dh[0] ^= 1,
                11 => grant.channel[0] ^= 1,
                12 => grant.recipient[0] ^= 1,
                13 => grant.previous = Some([2; 16]),
                14 => grant.issued_ms = 101,
                _ => grant.admission_expires_ms = 199,
            }
            assert!(client.bind(scope, &grant, 100).is_err(), "case {i}");
        }
        let client = ClientHandshake::new().unwrap();
        let zero = scope([0; 32]);
        let grant = receipt(&client, &zero);
        assert!(client.bind(zero, &grant, 100).is_err());
    }

    #[test]
    fn authenticated_renewal_preserves_sequence_and_rejects_old_replies() {
        let (mut client, guest) = session();
        let mut request = client.seal(ROUTE, b"hello", 101).unwrap();
        assert_eq!(&request[..8], &1_u64.to_be_bytes());
        assert!(client.seal(ROUTE, b"second", 101).is_err());
        assert_eq!(
            guest
                .request
                .open_in_place(nonce(1), aead::Aad::from(ROUTE), &mut request[8..])
                .unwrap(),
            b"hello"
        );
        let frame = reply(&guest.response, ROUTE, 1);
        assert_eq!(client.open(&frame, 105).unwrap(), b"reply");
        assert!(client.open(&frame, 105).is_err());
        let renewal = VerifiedSession {
            id: [2; 16],
            previous: Some(client.grant.id),
            issued_ms: 110,
            expires_ms: 250,
            ..client.grant.clone()
        };
        for i in 0..6 {
            let mut wrong = renewal.clone();
            match i {
                0 => wrong.previous = None,
                1 => wrong.id = client.grant.id,
                2 => wrong.scope.model[0] ^= 1,
                3 => wrong.scope.state[0] ^= 1,
                4 => wrong.expires_ms = 199,
                _ => wrong.expires_ms = 501,
            }
            assert!(client.renew(&wrong, 110).is_err());
        }
        client.renew(&renewal, 110).unwrap();
        assert!(client.renew(&renewal, 110).is_err());
        assert_eq!(
            &client.seal(ROUTE, b"after", 201).unwrap()[..8],
            &2_u64.to_be_bytes()
        );
        assert!(client.open(&frame, 202).is_err());
        assert!(client.seal(ROUTE, b"closed", 203).is_err());
    }

    #[test]
    fn bad_reply_is_terminal_and_never_releases_plaintext() {
        for i in 0..6 {
            let (mut client, guest) = session();
            let request = client.seal(ROUTE, b"test", 101).unwrap();
            let mut bad = match i {
                0 => reply(&guest.response, "wrong route", 1),
                1 => reply(&guest.response, ROUTE, 2),
                2 => request,
                _ => reply(&guest.response, ROUTE, 1),
            };
            match i {
                3 => bad.truncate(7),
                4 => bad.truncate(23),
                5 => bad[8] ^= 1,
                _ => {}
            }
            assert!(client.open(&bad, 102).is_err());
            assert!(client.seal(ROUTE, b"closed", 103).is_err());
        }
    }

    #[test]
    fn expiry_revocation_and_rollback_close_pending_calls() {
        for now in [100, 150, 200] {
            let (mut client, guest) = session();
            client.seal(ROUTE, b"hello", 101).unwrap();
            if now == 150 {
                client.revoke();
                client.revoke();
            }
            assert!(client.open(&reply(&guest.response, ROUTE, 1), now).is_err());
            assert!(client.seal(ROUTE, b"stale", 160).is_err());
            assert!(client.keys.is_none());
        }
    }

    #[test]
    fn stale_or_overlong_session_cannot_start_or_be_revived() {
        for (now, expiry) in [(201, 201), (99, 200), (100, 120_101), (100, 50)] {
            let client = ClientHandshake::new().unwrap();
            let scope = scope([2; 32]);
            let mut grant = receipt(&client, &scope);
            grant.expires_ms = expiry;
            grant.admission_expires_ms = 200_000;
            assert!(client.bind(scope, &grant, now).is_err());
        }
        let (mut client, _) = session();
        let next = VerifiedSession {
            id: [2; 16],
            previous: Some(client.grant.id),
            issued_ms: 150,
            expires_ms: 350,
            ..client.grant.clone()
        };
        assert!(client.renew(&next, 200).is_err());
        assert!(client.renew(&next, 170).is_err());
    }

    #[test]
    fn oversized_frames_are_rejected_before_copy_or_nonce_use() {
        let (mut client, _) = session();
        let oversized = vec![0; MAX_FRAME_BYTES + 1];
        assert!(client.seal(ROUTE, &oversized, 100).is_err());
        assert!(client.seal("", b"test", 100).is_err());
        let request = client.seal(ROUTE, b"test", 100).unwrap();
        assert_eq!(&request[..8], &1_u64.to_be_bytes());
        assert!(client.open(&oversized, 100).is_err());
        assert!(client.keys.is_none());
    }

    #[test]
    fn sequence_exhaustion_never_wraps_to_zero() {
        let (mut client, _) = session();
        client.sequence = u64::MAX;
        assert!(client.seal(ROUTE, b"test", 100).is_err());
        assert_eq!(client.sequence, u64::MAX);
    }
}
