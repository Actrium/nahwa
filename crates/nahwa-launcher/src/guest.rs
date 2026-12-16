//! Controller for one live, measured OCI Guest. Loran verifies the launch,
//! current assignment, hardware and data policy before a ticket reaches here.
#![cfg(any(target_os = "linux", test))]

#[cfg(target_os = "linux")]
mod transport;
#[cfg(target_os = "linux")]
pub use transport::{Guest, GuestListener};

use actr_protocol::{
    app_profile::jcs,
    signed_json,
    verifier::{
        compute::{POLICY_VERSION, TICKET_DOMAIN, context::Purpose, receipt::check_advisories},
        hash_bytes,
    },
};
use anyhow::{Context, Result, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Value, json};
use std::collections::HashMap;
use uuid::Uuid;

const MAX_FRAME: usize = 16_384;
const MAX_HELLO: usize = 2048;
const CHALLENGE_TTL: u64 = 120_000;

fn field<const N: usize>(value: &Value) -> Result<[u8; N]> {
    let text = value.as_str().context("missing control field")?;
    ensure!(
        text.len() == 2 * N
            && text
                .bytes()
                .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x)),
        "noncanonical control field"
    );
    let mut bytes = [0; N];
    hex::decode_to_slice(text, &mut bytes)?;
    ensure!(bytes != [0; N], "empty control field");
    Ok(bytes)
}

fn encode(value: &Value) -> Result<Vec<u8>> {
    let mut frame = jcs(value).into_bytes();
    ensure!(frame.len() < MAX_FRAME, "oversized Guest command");
    frame.push(b'\n');
    Ok(frame)
}

fn decode(frame: &[u8], hello: bool) -> Result<Value> {
    let limit = if hello { MAX_HELLO } else { MAX_FRAME };
    ensure!(
        frame.len() <= limit && frame.last() == Some(&b'\n'),
        "invalid Guest frame length"
    );
    let raw = &frame[..frame.len() - 1];
    let v = signed_json::parse(raw).context("invalid Guest frame")?;
    let obj = v.as_object().context("non-object Guest frame")?;
    ensure!(
        obj.len() == if hello { 2 } else { 1 },
        "unexpected Guest fields"
    );
    // serde_json with preserve_order retains the Guest's declaration order.
    // Only these fixed-size hex keys may also appear in that exact order.
    if raw != jcs(&v).as_bytes() {
        ensure!(hello, "noncanonical Guest frame");
        let sign = hex::encode(field::<32>(&v["sign"])?);
        let dh = hex::encode(field::<32>(&v["dh"])?);
        ensure!(
            raw == format!(r#"{{"sign":"{sign}","dh":"{dh}"}}"#).as_bytes(),
            "noncanonical Guest hello"
        );
    }
    Ok(v)
}

struct Peer {
    key: VerifyingKey,
    dh: [u8; 32],
    instance: Uuid,
    model: [u8; 32],
    epoch: u64,
}

impl Peer {
    fn hello(frame: &[u8], instance: Uuid, model: [u8; 32], epoch: u64) -> Result<Self> {
        let h = decode(frame, true)?;
        let key = VerifyingKey::from_bytes(&field(&h["sign"])?)?;
        let dh = field(&h["dh"])?;
        ensure!(
            !key.is_weak()
                && *key.as_bytes() != dh
                && !instance.is_nil()
                && model != [0; 32]
                && epoch != 0,
            "invalid Guest or launch identity"
        );
        Ok(Self {
            key,
            dh,
            instance,
            model,
            epoch,
        })
    }

    fn proof(&self, reply: &Value, purpose: Purpose, context: [u8; 32]) -> Result<[u8; 64]> {
        let proof = field::<64>(&reply["proof"])?;
        let data = json!([
            "actrium/guest-proof/2",
            self.instance,
            hex::encode(context),
            hex::encode(self.key.as_bytes()),
            hex::encode(self.dh),
            purpose.as_str(),
            hex::encode(self.model)
        ]);
        self.key
            .verify_strict(jcs(&data).as_bytes(), &Signature::from_bytes(&proof))?;
        Ok(proof)
    }
}

#[derive(Clone, Copy)]
struct Grant {
    id: [u8; 16],
    issued: u64,
    expires: u64,
}

struct Pending {
    purpose: Purpose,
    expires: u64,
}

#[derive(Default)]
struct Grants {
    pending: HashMap<[u8; 32], Pending>,
    consumed: HashMap<[u8; 32], u64>,
    admission: Option<Grant>,
    launch: Option<[u8; 32]>,
    sessions: HashMap<[u8; 32], Grant>,
}

struct Ticket {
    grant: Grant,
    channel: [u8; 32],
    launch: [u8; 32],
}

/// Reject inconsistent signed projections before sending them to the Guest.
/// This checks the encoding of Loran's decision, not the hardware evidence.
fn check_projection(c: &Value, expires: u64) -> Result<()> {
    ensure!(
        c["domain"] == TICKET_DOMAIN
            && c["policy_version"] == POLICY_VERSION
            && c["decision"] == "ALLOW"
            && c.get("strict").is_none()
            && c["private_release"] == false
            && c["model_visibility"] == "public"
            && c["gpu"] == "success"
            && c["gpu_ocsp_verified"] == true
            && c["cpu_collateral_expires"]
                .as_u64()
                .is_some_and(|v| v >= expires),
        "invalid admission decision or collateral"
    );
    match (
        c.get("gpu_collateral_expires"),
        c["gpu_expiry_exception"].as_bool(),
    ) {
        (Some(Value::Null), Some(true)) => {}
        (Some(v), Some(false)) if v.as_u64().is_some_and(|n| n >= expires) => {}
        _ => anyhow::bail!("inconsistent accelerator expiry"),
    }
    let ids: Vec<String> = serde_json::from_value(c["advisories"].clone())?;
    check_advisories(&ids).map_err(anyhow::Error::msg)?;
    let mut warnings = Vec::new();
    match c["tcb"].as_str() {
        Some("UpToDate") => {}
        Some("OutOfDate") => warnings.push("CPU_TCB_OUT_OF_DATE"),
        _ => anyhow::bail!("invalid TCB status"),
    }
    match c["attachment"].as_str() {
        Some("verified") => {}
        Some("unknown") => warnings.push("GPU_PHYSICAL_BINDING_UNKNOWN"),
        _ => anyhow::bail!("invalid attachment finding"),
    }
    ensure!(
        c["warnings"] == json!(warnings),
        "unexpected admission warnings"
    );
    Ok(())
}

impl Grants {
    fn check_admission(&self, now: u64) -> Result<Grant> {
        self.admission
            .filter(|g| now < g.expires)
            .context("missing or expired runtime admission")
    }

    fn challenge(&mut self, purpose: Purpose, context: [u8; 32], now: u64) -> Result<()> {
        if self.admission.is_some() || purpose == Purpose::ServeSession {
            self.check_admission(now)?;
        }
        self.pending.retain(|_, p| p.expires > now);
        self.consumed.retain(|_, expires| *expires > now);
        ensure!(
            context != [0; 32]
                && !self.pending.contains_key(&context)
                && !self.consumed.contains_key(&context)
                && self.consumed.len() + self.pending.len() < 65_536
                && self.pending.len() < 256,
            "invalid or outstanding Guest challenge"
        );
        self.pending.insert(
            context,
            Pending {
                purpose,
                expires: now
                    .checked_add(CHALLENGE_TTL)
                    .context("challenge expiry overflow")?,
            },
        );
        Ok(())
    }

    /// The launcher already verified the current Loran status and expected
    /// challenge. Independently bind the exact signed projection to this pipe.
    fn ticket(
        &mut self,
        peer: &Peer,
        verifier: &VerifyingKey,
        signed: &Value,
        purpose: Purpose,
        now: u64,
    ) -> Result<Ticket> {
        let c = &signed["claims"];
        let signature = Signature::from_bytes(&field(&signed["signature"])?);
        verifier.verify_strict(jcs(c).as_bytes(), &signature)?;
        let context = field(&c["context"])?;
        let pending = self
            .pending
            .remove(&context)
            .context("unproven Guest challenge")?;
        self.consumed.insert(context, pending.expires);
        let admission = purpose == Purpose::RuntimeAdmission;
        let (audience, ttl) = if admission {
            ("runtime-verifier", 600_000)
        } else {
            ("session-peer", CHALLENGE_TTL)
        };
        let grant = Grant {
            id: field(&c["id"])?,
            issued: c["issued"].as_u64().context("missing issue time")?,
            expires: c["expires"].as_u64().context("missing expiry")?,
        };
        check_projection(c, grant.expires)?;
        ensure!(
            pending.purpose == purpose
                && pending.expires > now
                && grant.issued > 0
                && grant.issued <= now
                && now < grant.expires
                && grant.expires - grant.issued <= ttl
                && c["audience"] == audience
                && c["purpose"] == purpose.as_str()
                && c["instance"] == peer.instance.to_string()
                && c["epoch"] == peer.epoch
                && field::<32>(&c["guest_sign"])? == *peer.key.as_bytes()
                && field::<32>(&c["guest_dh"])? == peer.dh
                && field::<32>(&c["model_digest"])? == peer.model,
            "receipt does not match the public Guest launch"
        );
        let subject = c["subject"].as_str().context("missing subject")?;
        actr_protocol::verifier::canonical_actr_id(subject).map_err(anyhow::Error::msg)?;
        for name in [
            "state",
            "policy",
            "launch",
            "reference",
            "deployment",
            "archive_digest",
            "findings",
        ] {
            field::<32>(&c[name])?;
        }
        let launch = hash_bytes(
            jcs(&json!([
                subject,
                c["state"],
                c["policy"],
                c["launch"],
                c["reference"],
                c["deployment"],
                c["archive_digest"]
            ]))
            .as_bytes(),
        );
        ensure!(
            self.launch.is_none_or(|s| s == launch),
            "changed Guest ticket scope"
        );
        let channel = field(&c["channel"])?;
        let previous = if admission {
            ensure!(
                c.get("admission") == Some(&Value::Null),
                "unexpected runtime parent"
            );
            self.admission
        } else {
            let parent = self.check_admission(now)?;
            let client_dh = field::<32>(&c["client_dh"])?;
            let client_key = VerifyingKey::from_bytes(&field(&c["client_sign"])?)?;
            let transcript = json!([
                "actrium/session/1",
                peer.instance,
                c["guest_sign"],
                c["guest_dh"],
                c["client_dh"],
                c["client_sign"]
            ]);
            ensure!(
                field::<16>(&c["admission"])? == parent.id
                    && grant.id != parent.id
                    && !client_key.is_weak()
                    && client_dh != peer.dh
                    && field::<32>(&c["recipient"])? == hash_bytes(&peer.dh)
                    && channel == hash_bytes(jcs(&transcript).as_bytes())
                    && grant.issued >= parent.issued
                    && grant.expires <= parent.expires,
                "wrong Guest session or lifetime"
            );
            self.sessions.retain(|_, g| g.expires > now);
            ensure!(
                self.sessions.contains_key(&channel) || self.sessions.len() < 128,
                "Guest session limit"
            );
            self.sessions.get(&channel).copied()
        };
        let predecessor = c.get("previous").context("missing grant predecessor")?;
        if let Some(last) = previous {
            ensure!(
                last.id != grant.id
                    && field::<16>(predecessor)? == last.id
                    && last.expires > now
                    && last.issued < grant.issued
                    && last.expires < grant.expires,
                "invalid Guest renewal"
            );
        } else {
            ensure!(predecessor.is_null(), "unexpected grant predecessor");
        }
        Ok(Ticket {
            grant,
            channel,
            launch,
        })
    }
}

#[cfg(test)]
mod tests;
