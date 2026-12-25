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
            context::{Context as ComputeContext, Purpose},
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
        now: u64,
    ) -> Result<VerifiedChallenge<'a>> {
        ensure!(
            ctx.purpose == Purpose::RuntimeAdmission
                && self.challenge.expires_ms <= now.saturating_add(120_000),
            "wrong purpose or excessive challenge lifetime"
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
                && a.admission.is_none(),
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
            "issued":c.issued_at_ms, "evidence":hex::encode(digest),
            "admission":a.admission.map(hex::encode),
            "decision":a.permission, "model_visibility":"public", "private_release":false,
            "gpu":"success", "gpu_ocsp_verified":true
        });
        let observations = json!({
            "policy_version":a.policy_version, "attachment":a.coverage.attachment,
            "tcb":a.tcb, "advisories":a.advisories, "warnings":a.warnings
        });
        let collateral_ok = |value: u64| value > c.issued_at_ms;
        ensure!(
            claims.get("strict").is_none()
                && claims.get("previous").is_none()
                && claims.get("expires").is_none()
                && claims.get("client_sign").is_none()
                && claims.get("client_dh").is_none()
                && claims["cpu_collateral_expires"]
                    .as_u64()
                    .is_some_and(collateral_ok)
                && claims.get("gpu_collateral_expires").is_some_and(|expiry| {
                    claims["gpu_expiry_exception"] == expiry.is_null()
                        && (expiry.is_null() || expiry.as_u64().is_some_and(collateral_ok))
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

#[cfg(target_os = "linux")]
impl Inputs<'_> {
    fn transcript(&self, issued: &Issued) -> Result<ComputeContext> {
        issued
            .challenge
            .context(self.deployment, self.launch, self.registration)
            .map_err(anyhow::Error::msg)
    }

    pub(crate) async fn issue(&self) -> Result<Issued> {
        let issued: Issued = serde_json::from_value(
            self.client
                .call("challenge", json!({"instance":self.launch.instance}))
                .await?,
        )
        .map_err(|_| anyhow!("invalid challenge response"))?;
        let ctx = self.transcript(&issued)?;
        issued.verify(
            &ctx,
            &VerifyingKey::from_bytes(&self.deployment.verifier)?,
            now_ms(),
        )?;
        Ok(issued)
    }
}

/// Return a fresh runtime grant after independently verifying its evidence.
#[cfg(target_os = "linux")]
pub(crate) async fn request(
    input: Inputs<'_>,
    guest: &mut crate::guest::Guest,
    relay: &crate::relay::Relay,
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
    let mut attempt = 0u32;
    let issued = loop {
        match input.issue().await {
            Ok(issued) => break issued,
            Err(err) if crate::authority::is_transient_verifier_error(&err) && attempt < 4 => {
                attempt += 1;
                tokio::time::sleep(Duration::from_secs(u64::from(attempt))).await;
                guest.check_live()?;
                relay.live()?;
            }
            Err(err) => return Err(err),
        }
    };
    let challenge = &issued.challenge;
    let ctx = input.transcript(&issued)?;
    let verifier = VerifyingKey::from_bytes(&d.verifier)?;
    let proof = issued.verify(&ctx, &verifier, now_ms())?;
    let guest_signature = guest.prove(ctx.purpose, proof.binding().context).await?;
    let actor = actor_proof(relay.connect().await?, &issued, &proof, input.registration).await?;
    let frame = collector::collect(&input, proof.binding()).await?;
    guest.check_live()?;
    relay.live()?;
    let digest = frame.digest();
    let launcher_signature = client.sign_evidence(&proof, digest)?;
    let response = client
        .call("evidence", json!({
            "instance":l.instance, "challenge":challenge, "challenge_signature":issued.signature,
            "actor_signature":actor.signature, "credential":actor.credential,
            "guest_signature":hex::encode(guest_signature),
            "launcher_signature":hex::encode(launcher_signature), "frame":STANDARD.encode(frame.encode())
        })).await;
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            let mut attempt = 0u32;
            loop {
                match client
                    .call(
                        "receipt",
                        json!({"instance":l.instance, "challenge":challenge, "id":challenge.id}),
                    )
                    .await
                {
                    Ok(reply) => break reply,
                    Err(err)
                        if crate::authority::is_transient_verifier_error(&err) && attempt < 3 =>
                    {
                        attempt += 1;
                        tokio::time::sleep(Duration::from_secs(u64::from(attempt))).await;
                        guest.check_live()?;
                        relay.live()?;
                    }
                    Err(err) => {
                        return Err(err)
                            .with_context(|| format!("evidence response unavailable ({error})"));
                    }
                }
            }
        }
    };
    let mut grant: Grant =
        serde_json::from_value(response).map_err(|_| anyhow!("invalid evidence response"))?;
    input.verify_grant(&grant, &issued, &proof, digest, now_ms())?;
    let mut attempt = 0u32;
    let current_reply = loop {
        match client
            .call(
                "current",
                json!({"instance":l.instance, "challenge":challenge, "id":grant.claims.id}),
            )
            .await
        {
            Ok(reply) => break reply,
            Err(err) if crate::authority::is_transient_verifier_error(&err) && attempt < 4 => {
                attempt += 1;
                tokio::time::sleep(Duration::from_secs(u64::from(attempt))).await;
                guest.check_live()?;
                relay.live()?;
            }
            Err(err) => return Err(err),
        }
    };
    let current: CurrentResult =
        serde_json::from_value(current_reply).map_err(|_| anyhow!("invalid current response"))?;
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
