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
        compute::{
            NO_EXPIRY_MS, POLICY_VERSION, TICKET_DOMAIN, context::Purpose, is_expired,
            receipt::check_advisories,
        },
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
}

struct Ticket {
    grant: Grant,
    launch: [u8; 32],
}

/// Reject inconsistent signed projections before sending them to the Guest.
/// This checks the encoding of Loran's decision, not the hardware evidence.
fn check_projection(c: &Value, issued: u64, expires: u64) -> Result<()> {
    let collateral_ok = |value: u64| {
        if expires == NO_EXPIRY_MS {
            value > issued
        } else {
            value >= expires
        }
    };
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
                .is_some_and(collateral_ok),
        "invalid admission decision or collateral"
    );
    match (
        c.get("gpu_collateral_expires"),
        c["gpu_expiry_exception"].as_bool(),
    ) {
        (Some(Value::Null), Some(true)) => {}
        (Some(v), Some(false)) if v.as_u64().is_some_and(collateral_ok) => {}
        _ => anyhow::bail!("inconsistent accelerator expiry"),
    }
    let ids: Vec<String> = serde_json::from_value(c["advisories"].clone())?;
    check_advisories(&ids).map_err(anyhow::Error::msg)?;
    match c["tcb"].as_str() {
        Some("UpToDate" | "OutOfDate") => {}
        _ => anyhow::bail!("invalid TCB status"),
    }
    match c["attachment"].as_str() {
        Some("verified" | "unknown") => {}
        _ => anyhow::bail!("invalid attachment finding"),
    }
    ensure!(c["warnings"] == json!([]), "unexpected admission warnings");
    Ok(())
}

impl Grants {
    fn check_admission(&self, now: u64) -> Result<Grant> {
        self.admission
            .filter(|g| !is_expired(g.expires, now))
            .context("missing or expired runtime admission")
    }

    fn challenge(&mut self, purpose: Purpose, context: [u8; 32], now: u64) -> Result<()> {
        ensure!(
            purpose == Purpose::RuntimeAdmission,
            "unsupported Guest purpose"
        );
        if let Some(existing) = self.admission {
            ensure!(
                existing.expires != NO_EXPIRY_MS && now < existing.expires,
                "runtime admission already established or expired"
            );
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
        ensure!(
            purpose == Purpose::RuntimeAdmission,
            "unsupported Guest purpose"
        );
        let c = &signed["claims"];
        let signature = Signature::from_bytes(&field(&signed["signature"])?);
        verifier.verify_strict(jcs(c).as_bytes(), &signature)?;
        let context = field(&c["context"])?;
        let pending = self
            .pending
            .remove(&context)
            .context("unproven Guest challenge")?;
        self.consumed.insert(context, pending.expires);
        let grant = Grant {
            id: field(&c["id"])?,
            issued: c["issued"].as_u64().context("missing issue time")?,
            expires: c["expires"].as_u64().context("missing expiry")?,
        };
        check_projection(c, grant.issued, grant.expires)?;
        let valid_window = grant.expires == NO_EXPIRY_MS
            || (now < grant.expires && grant.expires - grant.issued <= 600_000);
        ensure!(
            pending.purpose == purpose
                && pending.expires > now
                && grant.issued > 0
                && grant.issued <= now
                && valid_window
                && c["audience"] == "runtime-verifier"
                && c["purpose"] == purpose.as_str()
                && c["instance"] == peer.instance.to_string()
                && c["epoch"] == peer.epoch
                && field::<32>(&c["guest_sign"])? == *peer.key.as_bytes()
                && field::<32>(&c["guest_dh"])? == peer.dh
                && field::<32>(&c["model_digest"])? == peer.model
                && c.get("client_sign").is_none()
                && c.get("client_dh").is_none(),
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
        field::<32>(&c["channel"])?;
        ensure!(
            c.get("admission") == Some(&Value::Null),
            "unexpected runtime parent"
        );
        let previous = self.admission;
        let predecessor = c.get("previous").context("missing grant predecessor")?;
        if let Some(last) = previous {
            ensure!(
                last.expires != NO_EXPIRY_MS
                    && grant.expires != NO_EXPIRY_MS
                    && last.id != grant.id
                    && field::<16>(predecessor)? == last.id
                    && last.expires > now
                    && last.issued < grant.issued
                    && last.expires < grant.expires,
                "invalid Guest renewal"
            );
        } else {
            ensure!(predecessor.is_null(), "unexpected grant predecessor");
        }
        Ok(Ticket { grant, launch })
    }
}

#[cfg(test)]
mod tests;
