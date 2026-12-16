//! One authenticated admission assessment. Loran owns challenge consumption,
//! hardware appraisal and the live authorization ledger.
use crate::authority::Client;
use actr_protocol::{
    AIdCredential, IdentityClaims, MemberRole,
    app_profile::jcs,
    prost::Message,
    verifier::{
        compute::{
            TICKET_DOMAIN,
            context::Context as ComputeContext,
            execution::{Challenge, Deployment, Grant, Launch, Registration},
            proofs::{CurrentResult, Possession, VerifiedChallenge, verify_challenge},
        },
        now_ms, principal_id,
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use nahwa_evidence::{MAX_INPUT, hex_bytes};
use serde::Deserialize;
use serde_json::json;
use std::{path::Path, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::timeout,
};

mod collector;
pub use collector::Pins;

/// The launcher supplies the operator-approved deployment, measured launch,
/// authenticated registration and independent local tool pins.
pub struct Inputs<'a> {
    pub client: &'a Client,
    pub deployment: &'a Deployment,
    pub launch: &'a Launch,
    pub registration: &'a Registration,
    pub root: &'a Path,
    pub pins: Pins,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Issued {
    pub(crate) challenge: Challenge,
    pub(crate) signature: String,
}

impl Issued {
    fn verify<'a>(
        &self,
        ctx: &'a ComputeContext,
        verifier: &VerifyingKey,
        peer_dh: Option<[u8; 32]>,
        now: u64,
    ) -> Result<VerifiedChallenge<'a>> {
        ensure!(
            self.challenge.peer_dh == peer_dh
                && self.challenge.expires_ms <= now.saturating_add(120_000),
            "wrong endpoint or excessive challenge lifetime"
        );
        let fields = ctx.fields().map_err(anyhow::Error::msg)?;
        verify_challenge(
            ctx,
            jcs(&json!(fields)).as_bytes(),
            verifier,
            &hex_bytes::<64>(&self.signature)?,
            now,
        )
        .map_err(anyhow::Error::msg)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActorProof {
    signature: String,
    credential: String,
}

impl ActorProof {
    /// The registered public key authenticates the possession proof here.
    /// Loran independently verifies the issuer signature and live membership.
    fn verify(&self, proof: &VerifiedChallenge<'_>, actor: &[u8; 32], now: u64) -> Result<()> {
        let key = VerifyingKey::from_bytes(actor)?;
        proof
            .verify(
                Possession::Actr,
                &key,
                &hex_bytes::<64>(&self.signature)?,
                now,
            )
            .map_err(anyhow::Error::msg)?;
        let raw = hex::decode(&self.credential).map_err(|_| anyhow!("invalid Actr credential"))?;
        let aid =
            AIdCredential::decode(raw.as_slice()).map_err(|_| anyhow!("invalid credential"))?;
        let claims =
            IdentityClaims::decode(aid.claims.clone()).map_err(|_| anyhow!("invalid identity"))?;
        let ctx = proof.context();
        ensure!(
            hex::encode(&raw) == self.credential
                && aid.encode_to_vec() == raw
                && aid.signature.len() == 64
                && claims.encode_to_vec() == aid.claims.as_ref()
                && claims.protocol_version == 1
                && claims.realm == ctx.realm
                && claims.issuer == ctx.realm
                && claims.audience == "actr.signaling"
                && claims.actr_id == ctx.subject.actr_id
                && claims.role == MemberRole::Viewer as i32
                && !claims.member.is_empty()
                && principal_id(&claims.realm, &claims.member) == ctx.subject.principal_id
                && claims.actr_public_key.as_deref() == Some(actor.as_slice())
                && claims
                    .expires_at
                    .checked_mul(1000)
                    .is_some_and(|t| t >= ctx.expires_at_ms),
            "Actr credential does not match the live registration"
        );
        Ok(())
    }
}

async fn actor_proof(
    mut stream: UnixStream,
    issued: &Issued,
    proof: &VerifiedChallenge<'_>,
    registration: &Registration,
) -> Result<ActorProof> {
    let fields = proof.context().fields().map_err(anyhow::Error::msg)?;
    let mut request =
        jcs(&json!({"op":"prove","context":fields,"signature":issued.signature})).into_bytes();
    request.push(b'\n');
    let mut reply = Vec::new();
    timeout(Duration::from_secs(10), async {
        stream.write_all(&request).await?;
        BufReader::new(stream)
            .take(MAX_INPUT as u64)
            .read_until(b'\n', &mut reply)
            .await
    })
    .await
    .context("Actr proof timed out")??;
    ensure!(reply.last() == Some(&b'\n'), "incomplete Actr proof");
    let result: ActorProof =
        serde_json::from_slice(&reply).map_err(|_| anyhow!("invalid Actr proof"))?;
    result.verify(proof, &registration.actor_key, now_ms())?;
    Ok(result)
}

impl Inputs<'_> {
    fn verify_receipt(
        &self,
        grant: &Grant,
        ctx: &ComputeContext,
        current: &CurrentResult,
        now: u64,
    ) -> Result<()> {
        let signature = grant.signature_bytes().map_err(anyhow::Error::msg)?;
        let verifier = VerifyingKey::from_bytes(&self.deployment.verifier)?;
        grant
            .receipt(&signature)
            .verify_default(
                ctx,
                current,
                self.deployment.hardware_profile,
                &verifier,
                now,
            )
            .map_err(anyhow::Error::msg)
    }

    fn verify_grant(
        &self,
        grant: &Grant,
        issued: &Issued,
        proof: &VerifiedChallenge<'_>,
        digest: [u8; 32],
        now: u64,
    ) -> Result<()> {
        let ctx = proof.context();
        let c = grant.claims;
        let a = &grant.assessment;
        let d = self.deployment;
        ensure!(
            grant.challenge == issued.challenge
                && c.id == ctx.challenge_id
                && c.evidence_digest == digest
                && now < ctx.expires_at_ms
                && c.not_after_ms <= d.expires_ms
                && (a.admission.is_none() || a.admission != a.previous),
            "mismatched public result or stale challenge"
        );
        self.verify_receipt(grant, ctx, &grant.current, now)?;

        // The Guest consumes a second signed projection. Reconstruct every
        // authorization field, including explicit nulls on initial grants.
        let ticket = &grant.ticket;
        let claims = &ticket["claims"];
        let raw = jcs(claims);
        ensure!(raw.len() < 16_384, "oversized Guest ticket");
        let signature = hex_bytes(
            ticket["signature"]
                .as_str()
                .context("missing Guest signature")?,
        )?;
        VerifyingKey::from_bytes(&d.verifier)?
            .verify_strict(raw.as_bytes(), &Signature::from_bytes(&signature))?;
        let id = hex::encode(c.id);
        let required = json!({
            "domain":TICKET_DOMAIN, "id":id, "lease":id, "instance":ctx.instance_id,
            "context":hex::encode(proof.binding().context), "epoch":ctx.lease_generation,
            "purpose":ctx.purpose.as_str(), "audience":ctx.audience,
            "subject":ctx.subject.actr_id, "principal":ctx.subject.principal_id,
            "state":hex::encode(&ctx.subject.actr_state_digest), "policy":hex::encode(ctx.policy_digest),
            "deployment":hex::encode(ctx.deployment_digest), "launch":hex::encode(ctx.launch_digest),
            "reference":hex::encode(ctx.reference_digest), "profile":hex::encode(d.profile),
            "model_digest":hex::encode(ctx.model_digest), "archive_digest":hex::encode(ctx.archive_digest),
            "scope":hex::encode(ctx.scope_digest()), "findings":hex::encode(a.findings_digest),
            "recipient":hex::encode(ctx.recipient_key_digest), "channel":hex::encode(ctx.channel_digest),
            "guest_sign":hex::encode(self.launch.guest_sign), "guest_dh":hex::encode(self.launch.guest_dh),
            "client_sign":hex::encode(d.peer), "client_dh":issued.challenge.peer_dh.map(hex::encode),
            "issued":c.issued_at_ms, "expires":c.not_after_ms, "evidence":hex::encode(digest),
            "previous":a.previous.map(hex::encode), "admission":a.admission.map(hex::encode),
            "decision":a.permission, "model_visibility":"public", "private_release":false,
            "gpu":"success", "gpu_ocsp_verified":true
        });
        let observations = json!({
            "policy_version":a.policy_version, "attachment":a.coverage.attachment,
            "tcb":a.tcb, "advisories":a.advisories, "warnings":a.warnings
        });
        ensure!(
            claims.get("strict").is_none()
                && claims["cpu_collateral_expires"]
                    .as_u64()
                    .is_some_and(|t| t >= c.not_after_ms)
                && claims.get("gpu_collateral_expires").is_some_and(|expiry| {
                    claims["gpu_expiry_exception"] == expiry.is_null()
                        && (expiry.is_null()
                            || expiry.as_u64().is_some_and(|t| t >= c.not_after_ms))
                })
                && [required, observations].iter().all(|projection| {
                    projection.as_object().is_some_and(|fields| {
                        fields
                            .iter()
                            .all(|(name, value)| claims.get(name) == Some(value))
                    })
                }),
            "Guest ticket does not match the public result"
        );
        Ok(())
    }
}

/// Session proof material, checked before touching the Guest or starting
/// vendor tools. It is consumed by a single assessment round.
pub(crate) struct PeerProof {
    issued: Issued,
    signature: [u8; 64],
    agreement_key: [u8; 32],
}

impl Inputs<'_> {
    fn transcript(&self, issued: &Issued) -> Result<ComputeContext> {
        issued
            .challenge
            .context(self.deployment, self.launch, self.registration)
            .map_err(anyhow::Error::msg)
    }
    #[cfg(target_os = "linux")]
    pub(crate) async fn issue(&self, peer_dh: Option<[u8; 32]>) -> Result<Issued> {
        let issued: Issued = serde_json::from_value(
            self.client
                .call(
                    "challenge",
                    json!({"instance":self.launch.instance,"peer_dh":peer_dh}),
                )
                .await?,
        )
        .map_err(|_| anyhow!("invalid challenge response"))?;
        let ctx = self.transcript(&issued)?;
        issued.verify(
            &ctx,
            &VerifyingKey::from_bytes(&self.deployment.verifier)?,
            peer_dh,
            now_ms(),
        )?;
        Ok(issued)
    }
    pub(crate) fn peer_proof(
        &self,
        issued: Issued,
        agreement_key: [u8; 32],
        signature: [u8; 64],
    ) -> Result<PeerProof> {
        let ctx = self.transcript(&issued)?;
        let proof = issued.verify(
            &ctx,
            &VerifyingKey::from_bytes(&self.deployment.verifier)?,
            Some(agreement_key),
            now_ms(),
        )?;
        proof
            .verify(
                Possession::Peer { agreement_key },
                &VerifyingKey::from_bytes(&self.deployment.peer)?,
                &signature,
                now_ms(),
            )
            .map_err(anyhow::Error::msg)?;
        Ok(PeerProof {
            issued,
            signature,
            agreement_key,
        })
    }
}

#[cfg(target_os = "linux")]
pub(crate) enum Origin<'a> {
    Runtime,
    Local([u8; 32], &'a ed25519_dalek::SigningKey),
    Remote(PeerProof),
}

/// Return a fresh grant only. The supervisor still checks the live admission
/// and predecessor before forwarding a ticket or opening a serving channel.
#[cfg(target_os = "linux")]
pub(crate) async fn request(
    input: Inputs<'_>,
    guest: &mut crate::guest::Guest,
    relay: &crate::relay::Relay,
    origin: Origin<'_>,
) -> Result<Grant> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let d = input.deployment;
    let l = input.launch;
    let client = input.client;
    ensure!(
        client.public_key().to_bytes() == d.launcher
            && relay.actor_id() == l.actor
            && guest.sign() == l.guest_sign
            && guest.dh() == l.guest_dh,
        "incorrect launch participants"
    );
    guest.check_live()?;
    relay.live()?;
    let (issued, peer_dh, peer_signature) = match origin {
        Origin::Runtime => (input.issue(None).await?, None, None),
        Origin::Local(agreement_key, peer) => {
            ensure!(
                peer.verifying_key().to_bytes() == d.peer,
                "wrong local signer"
            );
            let issued = input.issue(Some(agreement_key)).await?;
            let ctx = input.transcript(&issued)?;
            let proof = issued.verify(
                &ctx,
                &VerifyingKey::from_bytes(&d.verifier)?,
                Some(agreement_key),
                now_ms(),
            )?;
            let sig = proof
                .sign(Possession::Peer { agreement_key }, peer, now_ms())
                .map_err(anyhow::Error::msg)?;
            (issued, Some(agreement_key), Some(sig))
        }
        Origin::Remote(peer) => (peer.issued, Some(peer.agreement_key), Some(peer.signature)),
    };
    let challenge = &issued.challenge;
    let ctx = input.transcript(&issued)?;
    let verifier = VerifyingKey::from_bytes(&d.verifier)?;
    let proof = issued.verify(&ctx, &verifier, peer_dh, now_ms())?;
    if let (Some(agreement_key), Some(sig)) = (peer_dh, peer_signature) {
        proof
            .verify(
                Possession::Peer { agreement_key },
                &VerifyingKey::from_bytes(&d.peer)?,
                &sig,
                now_ms(),
            )
            .map_err(anyhow::Error::msg)?;
    }
    let peer_signature = peer_signature.map(hex::encode);
    let guest_signature = guest.prove(ctx.purpose, proof.binding().context).await?;
    let actor = actor_proof(relay.connect().await?, &issued, &proof, input.registration).await?;
    let frame = collector::collect(&input, proof.binding()).await?;
    guest.check_live()?;
    relay.live()?;
    let digest = frame.digest();
    let launcher_signature = client.sign_evidence(&proof, digest)?;
    let mut grant: Grant = serde_json::from_value(
        client.call("evidence", json!({
            "instance":l.instance, "challenge":challenge, "challenge_signature":issued.signature,
            "actor_signature":actor.signature, "credential":actor.credential,
            "guest_signature":hex::encode(guest_signature), "peer_signature":peer_signature,
            "launcher_signature":hex::encode(launcher_signature), "frame":STANDARD.encode(frame.encode())
        })).await?
    ).map_err(|_| anyhow!("invalid evidence response"))?;
    input.verify_grant(&grant, &issued, &proof, digest, now_ms())?;
    let current: CurrentResult = serde_json::from_value(
        client
            .call(
                "current",
                json!({"instance":l.instance, "challenge":challenge, "id":grant.claims.id}),
            )
            .await?,
    )
    .map_err(|_| anyhow!("invalid current response"))?;
    guest.check_live()?;
    relay.live()?;
    let now = now_ms();
    ensure!(now < ctx.expires_at_ms, "expired assessment round");
    input.verify_receipt(&grant, &ctx, &current, now)?;
    grant.current = current;
    Ok(grant)
}

#[cfg(test)]
mod tests;
