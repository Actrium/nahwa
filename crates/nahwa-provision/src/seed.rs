//! Two signatures separate the OS release authority from the enrollment operator.
//! Verify the frame and both pins before parsing an invitation or touching a disk.
use crate::{enrollment::Enrollment, network::Network, volume::Volume};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const BYTES: usize = 1 << 20;
const MAGIC: &[u8; 16] = b"ACTRIUM-CONFIG1\0";
const DAY: u64 = 86_400_000;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Prepare,
    Enroll,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delegation {
    format: String,
    expires_ms: u64,
    operator: String,
    rootfs: String,
    service: String,
    mode: Mode,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seed {
    format: String,
    rootfs: String,
    issued_ms: u64,
    expires_ms: u64,
    pub generation: u64,
    pub mode: Mode,
    pub enrollment: Enrollment,
    pub volume: Option<Volume>,
    pub network: Option<Network>,
}

impl Seed {
    pub fn valid_at(&self, now: u64) -> Result<()> {
        ensure!(
            self.generation > 0
                && self.issued_ms > 0
                && (self.issued_ms..self.expires_ms).contains(&now)
                && self.expires_ms - self.issued_ms <= DAY,
            "expired or invalid provisioning window"
        );
        Ok(())
    }
}

pub fn anchor(bytes: &str) -> Result<VerifyingKey> {
    let der = STANDARD.decode(
        bytes
            .strip_prefix("-----BEGIN PUBLIC KEY-----\n")
            .and_then(|v| v.strip_suffix("\n-----END PUBLIC KEY-----\n"))
            .context("invalid boot anchor")?,
    )?;
    ensure!(
        der.len() == 44
            && der.starts_with(&[0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0]),
        "unexpected public key"
    );
    let vk = VerifyingKey::from_bytes(der[12..].try_into()?)?;
    ensure!(!vk.is_weak(), "weak boot anchor");
    Ok(vk)
}

fn pin(s: &str) -> Result<[u8; 32]> {
    let mut pin = [0; 32];
    hex::decode_to_slice(s, &mut pin)?;
    ensure!(
        pin != [0; 32] && hex::encode(pin) == s,
        "invalid approval pin"
    );
    Ok(pin)
}

fn signed<T: DeserializeOwned>(key: &VerifyingKey, raw: &[u8], sig: &[u8]) -> Result<T> {
    key.verify_strict(raw, &Signature::from_slice(sig)?)?;
    let body = raw.strip_suffix(b"\n").context("unsigned terminator")?;
    ensure!(body.is_ascii(), "non-ASCII statement");
    // A byte round trip rejects duplicate keys, floating point aliases,
    // noncanonical escaping and any trailing record.
    let mut value: serde_json::Value = serde_json::from_slice(body)?;
    value.sort_all_objects();
    ensure!(serde_json::to_vec(&value)? == body, "noncanonical approval");
    Ok(serde_json::from_value(value)?)
}

type Frame<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a [u8]);

fn parts(bytes: &[u8]) -> Result<Frame<'_>> {
    ensure!(
        bytes.len() == BYTES && &bytes[..16] == MAGIC,
        "unexpected provision media"
    );
    let n = u32::from_le_bytes(bytes[16..20].try_into()?) as usize;
    let m = u32::from_le_bytes(bytes[20..24].try_into()?) as usize;
    ensure!(
        (1..=4096).contains(&n) && (1..=65536).contains(&m),
        "invalid frame size"
    );
    let (a, bytes) = bytes[24..].split_at(n);
    let (sa, bytes) = bytes.split_at(64);
    let (b, bytes) = bytes.split_at(m);
    let (sb, padding) = bytes.split_at(64);
    ensure!(padding.iter().all(|b| *b == 0), "unexpected media trailer");
    Ok((a, sa, b, sb))
}

pub fn verify(
    input: &[u8],
    root: &str,
    authority: &VerifyingKey,
    now: u64,
) -> Result<(Seed, [u8; 32])> {
    let (a, sa, b, sb) = parts(input)?;
    let d: Delegation = signed(authority, a, sa)?;
    let operator = VerifyingKey::from_bytes(&pin(&d.operator)?)?;
    ensure!(
        !authority.is_weak()
            && !operator.is_weak()
            && authority != &operator
            && d.format == "nahwa.provision.delegation/1"
            && d.expires_ms > now
            && pin(&d.rootfs)? == pin(root)?,
        "unapproved delegation"
    );
    let seed: Seed = signed(&operator, b, sb)?;
    ensure!(
        seed.format == "nahwa.provision/1"
            && seed.mode == d.mode
            && seed.rootfs == d.rootfs
            && seed.expires_ms <= d.expires_ms
            && seed.enrollment.operator == d.operator
            && seed.enrollment.service.to_string() == d.service
            && seed.enrollment.service != Uuid::max(),
        "provisioning scope mismatch"
    );
    seed.valid_at(now)?;
    seed.enrollment.validate()?;
    if let Some(volume) = &seed.volume {
        volume.validate()?;
    }
    match (seed.mode, &seed.network) {
        (Mode::Prepare, None) => ensure!(
            seed.enrollment.invitation.is_some(),
            "missing preliminary credential"
        ),
        (Mode::Enroll, Some(net)) => net.validate()?,
        _ => anyhow::bail!("network policy mismatch"),
    }
    Ok((seed, Sha256::digest(input).into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn two_keys_bind_the_mode_volume_identity_and_expiration() -> Result<()> {
        let root = SigningKey::from_bytes(&[20; 32]);
        let authority = SigningKey::from_bytes(&[21; 32]);
        let key = hex::encode(authority.verifying_key().as_bytes());
        let der = [
            &[0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0][..],
            root.verifying_key().as_bytes(),
        ]
        .concat();
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            STANDARD.encode(der)
        );
        let pk = anchor(&pem)?;
        assert_eq!(pk, root.verifying_key());
        let service = Uuid::from_u128(7);
        let os = "ad".repeat(32);
        let tools: std::collections::BTreeMap<_, _> = crate::enrollment::TOOLS
            .iter()
            .enumerate()
            .map(|(i, (n, _))| (*n, format!("{:064x}", i + 1)))
            .collect();
        let sign = |v: &serde_json::Value, signer: &SigningKey| {
            let mut v = v.clone();
            v.sort_all_objects();
            let mut data = serde_json::to_vec(&v).unwrap();
            data.push(b'\n');
            (data.clone(), signer.sign(&data).to_bytes())
        };
        let (d, ds) = sign(
            &serde_json::json!({"format":"nahwa.provision.delegation/1","mode":"prepare","expires_ms":3000,"service":service,"operator":key,"rootfs":os}),
            &root,
        );
        let mut v = serde_json::json!({
           "format":"nahwa.provision/1", "mode":"prepare","rootfs":os,"issued_ms":10,"expires_ms":2000,"generation":2,
           "network":null,
           "volume":{"minimum_bytes":1024,"free_bytes":512,"filesystem_uuid":Uuid::from_u128(8),"partition_uuid":Uuid::from_u128(9)},
           "enrollment":{"provider":"pool.example","port":8443,"operator":key,"service":service,
            "invitation":"cd".repeat(32),"tools":tools,"memory_bytes":1024,"storage_bytes":1024,"cpu_millis":1000,
            "ca_pem":"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n"}
        });
        let frame = |v: &serde_json::Value| {
            let (payload, sig) = sign(v, &authority);
            let mut bytes = [
                MAGIC.as_slice(),
                &(d.len() as u32).to_le_bytes(),
                &(payload.len() as u32).to_le_bytes(),
                &d,
                &ds,
                &payload,
                &sig,
            ]
            .concat();
            bytes.resize(BYTES, 0);
            bytes
        };
        let mut raw = frame(&v);
        let (seed, _) = verify(&raw, &os, &pk, 100)?;
        assert_eq!(seed.volume.unwrap().free_bytes, 512);
        assert!(verify(&raw, &os, &pk, 2000).is_err());
        assert!(verify(&raw, &"bc".repeat(32), &pk, 100).is_err());
        assert!(verify(&raw, &os, &authority.verifying_key(), 100).is_err());
        raw[24 + d.len() + 65] ^= 1;
        assert!(verify(&raw, &os, &pk, 100).is_err());
        v["mode"] = "enroll".into();
        assert!(verify(&frame(&v), &os, &pk, 100).is_err());
        Ok(())
    }

    #[test]
    fn frame_is_exact_bounded_and_zero_padded() {
        let mut bytes = vec![0; BYTES];
        bytes[..16].copy_from_slice(MAGIC);
        for n in [0, 4097, u32::MAX] {
            bytes[16..20].copy_from_slice(&n.to_le_bytes());
            assert!(parts(&bytes).is_err());
        }
        bytes[16..20].copy_from_slice(&2u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        assert!(parts(&bytes).is_ok());
        bytes[BYTES - 1] = 1;
        assert!(parts(&bytes).is_err());
        assert!(parts(&bytes[..BYTES - 1]).is_err());
    }
    #[test]
    fn reject_signature_substitution_and_duplicate_members() {
        let key = SigningKey::from_bytes(&[42; 32]);
        let good = b"{\"a\":1}\n";
        let sig = key.sign(good);
        let verify = |raw: &[u8], s: &Signature| {
            signed::<serde_json::Value>(&key.verifying_key(), raw, &s.to_bytes())
        };
        assert!(verify(good, &sig).is_ok());
        assert!(verify(b"{\"a\":2}\n", &sig).is_err());
        let dup = b"{\"a\":1,\"a\":1}\n";
        assert!(verify(dup, &key.sign(dup)).is_err());
        assert!(verify(good, &SigningKey::from_bytes(&[13; 32]).sign(good)).is_err());
    }
}
