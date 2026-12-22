//! Pool enrollment against one profile embedded in the verified OS root.
use crate::{enrollment::Enrollment, network::Network, release_trust::ReleaseTrust};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(super) const FORMAT: &str = "actrium.pool-registration/1";
#[cfg(target_os = "linux")]
const PROFILE_FILE: &str = "registration-profile.json";
pub(super) const MAX_REGISTRATION_BYTES: usize = 32 * 1024;
const WINDOW_MS: u64 = 600_000;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: String,
    payload: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    signature: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    expires_ms: u64,
    format: String,
    generation: u64,
    invitation: String,
    issued_ms: u64,
    profile: String,
    rootfs: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    agent_ca_pem: String,
    ca_pem: String,
    cpu_millis: u64,
    format: String,
    memory_bytes: u64,
    network: Network,
    port: u16,
    provider: String,
}

#[cfg(target_os = "linux")]
pub(super) fn resume_network(raw: &[u8]) -> Result<Network> {
    let profile: Profile = serde_json::from_slice(raw)?;
    ensure!(
        profile.format == "actrium.pool-profile/1" && matches!(profile.port, 8443 | 18443),
        "invalid ASP profile"
    );
    profile.network.validate()?;
    Ok(profile.network)
}

pub(super) struct Registration {
    pub enrollment: Enrollment,
    pub network: Network,
    pub generation: u64,
    pub digest: [u8; 32],
    pub profile: Vec<u8>,
    expires_ms: u64,
}

impl Registration {
    pub fn check_window(&self, now: u64) -> Result<()> {
        ensure!(now < self.expires_ms, "pool registration expired");
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(super) fn verify(input: &[u8], rootfs: &str, now: u64) -> Result<Registration> {
    use crate::release_trust::read_protected;
    let root = std::fs::File::open("/")?;
    ensure!(
        input.len() <= MAX_REGISTRATION_BYTES,
        "oversized pool registration"
    );
    let embedded = std::path::Path::new("/etc/actrium").join(PROFILE_FILE);
    let profile = match embedded.symlink_metadata() {
        Ok(_) => read_protected(&root, 0, true, PROFILE_FILE)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let envelope: Envelope = canonical(input)?;
            STANDARD.decode(envelope.profile.context("missing registration profile")?)?
        }
        Err(error) => return Err(error.into()),
    };
    let trust = ReleaseTrust::load()?;
    authenticate(input, &profile, rootfs, now, &trust)
}

#[cfg(target_os = "linux")]
pub(super) fn storage_enrollment(service: Uuid, storage_bytes: u64) -> Result<Enrollment> {
    let profile: Profile = serde_json::from_slice(&crate::enrollment::read_active_profile()?)?;
    ensure!(
        profile.format == "actrium.pool-profile/1" && storage_bytes > 0,
        "invalid measured storage profile"
    );
    profile.network.validate()?;
    let trust = ReleaseTrust::load()?;
    let enrollment = Enrollment {
        service,
        registration_profile: None,
        fresh_asp: false,
        invitation: None,
        operator: trust.operator().into(),
        provider: profile.provider,
        port: profile.port,
        ca_pem: profile.ca_pem,
        agent_ca_pem: Some(profile.agent_ca_pem),
        package_origin: None,
        package_ca_pem: None,
        cpu_millis: profile.cpu_millis,
        memory_bytes: profile.memory_bytes,
        storage_bytes,
        tools: trust.tools().clone(),
    };
    enrollment.validate()?;
    Ok(enrollment)
}

fn canonical<T: for<'a> Deserialize<'a> + Serialize>(bytes: &[u8]) -> Result<T> {
    let value = serde_json::from_slice(bytes)?;
    ensure!(
        serde_json::to_vec(&value)? == bytes,
        "noncanonical registration"
    );
    Ok(value)
}

fn authenticate(
    input: &[u8],
    profile: &[u8],
    rootfs: &str,
    now: u64,
    trust: &ReleaseTrust,
) -> Result<Registration> {
    ensure!(
        input.len() <= MAX_REGISTRATION_BYTES && (1..=16 * 1024).contains(&profile.len()),
        "oversized pool registration"
    );
    let envelope: Envelope = canonical(input)?;
    ensure!(envelope.format == FORMAT, "invalid registration format");
    ensure!(
        envelope
            .profile
            .as_deref()
            .is_none_or(|encoded| STANDARD.encode(profile) == encoded),
        "inline profile differs from approved registration profile"
    );
    let payload = STANDARD.decode(&envelope.payload)?;
    ensure!(
        payload.len() <= 4096 && STANDARD.encode(&payload) == envelope.payload,
        "invalid registration payload"
    );
    let sig = hex::decode(&envelope.signature)?;
    ensure!(
        hex::encode(&sig) == envelope.signature,
        "invalid signature encoding"
    );
    let key = VerifyingKey::from_bytes(
        &hex::decode(trust.operator())?
            .try_into()
            .ok()
            .context("invalid operator")?,
    )?;
    key.verify_strict(&payload, &Signature::from_slice(&sig)?)?;
    let req: Request = canonical(&payload)?;
    let profile_digest: [u8; 32] = Sha256::digest(profile).into();
    ensure!(
        req.format == FORMAT
            && req.rootfs == rootfs
            && req.profile == hex::encode(profile_digest)
            && req.generation > 0
            && req.issued_ms > 0
            && (req.issued_ms..req.expires_ms).contains(&now)
            && req.expires_ms - req.issued_ms <= WINDOW_MS,
        "unapproved pool registration"
    );
    let profile_bytes = profile.to_vec();
    let profile: Profile = serde_json::from_slice(profile)?;
    ensure!(
        profile.format == "actrium.pool-profile/1",
        "unknown registration profile"
    );
    profile.network.validate()?;
    let enrollment = Enrollment {
        service: Uuid::nil(),
        registration_profile: Some(profile_digest),
        fresh_asp: false,
        invitation: Some(req.invitation),
        operator: trust.operator().to_owned(),
        provider: profile.provider,
        port: profile.port,
        ca_pem: profile.ca_pem,
        agent_ca_pem: Some(profile.agent_ca_pem),
        package_origin: None,
        package_ca_pem: None,
        cpu_millis: profile.cpu_millis,
        memory_bytes: profile.memory_bytes,
        storage_bytes: 0,
        tools: trust.tools().clone(),
    };
    enrollment.validate()?;
    Ok(Registration {
        enrollment,
        network: profile.network,
        generation: req.generation,
        digest: Sha256::digest(input).into(),
        profile: profile_bytes,
        expires_ms: req.expires_ms,
    })
}

/// The endpoint and CA bundle are committed by the operator's Storage Grant.
#[cfg(target_os = "linux")]
pub(super) fn status_endpoint(raw: &[u8]) -> Result<(String, String)> {
    let p: Profile = serde_json::from_slice(raw)?;
    ensure!(
        p.format == "actrium.pool-profile/1"
            && matches!(p.port, 8443 | 18443)
            && !p.provider.is_empty()
            && p.provider
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')),
        "invalid authority endpoint"
    );
    Ok((
        format!("https://{}:{}/v1/authority/check", p.provider, p.port),
        p.ca_pem,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::TOOLS;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn registration_cannot_request_storage_or_change_the_measured_profile() -> Result<()> {
        let key = SigningKey::from_bytes(&[7; 32]);
        let tools: BTreeMap<_, _> = TOOLS
            .iter()
            .enumerate()
            .map(|(index, (name, _))| (*name, hex::encode([index as u8 + 1; 32])))
            .collect();
        let trust = ReleaseTrust::parse(
            format!(
                "{}\n",
                json!({
                    "format":"nahwa.provision-trust/1",
                    "operator":hex::encode(key.verifying_key().as_bytes()),
                    "tools":tools,
                })
            )
            .as_bytes(),
        )?;
        let cert = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n";
        let profile = serde_json::to_vec(&json!({
            "format":"actrium.pool-profile/1", "provider":"pool.example.org", "port":8443,
            "ca_pem":cert, "agent_ca_pem":cert, "cpu_millis":500, "memory_bytes":8192,
            "network":{"mac":"auto","dns":"192.0.2.1","ntp":"192.0.2.2"},
        }))?;
        let pack = |body: &serde_json::Value| -> Result<Vec<u8>> {
            let body = serde_json::to_vec(body)?;
            Ok(serde_json::to_vec(&Envelope {
                format: FORMAT.into(),
                payload: STANDARD.encode(&body),
                profile: None,
                signature: hex::encode(key.sign(&body).to_bytes()),
            })?)
        };
        let rootfs = "01".repeat(32);
        let mut req = json!({
            "expires_ms":900, "format":FORMAT, "generation":1, "invitation":"02".repeat(32),
            "issued_ms":100, "profile":hex::encode(Sha256::digest(&profile)), "rootfs":rootfs,
        });
        let envelope = pack(&req)?;
        let valid = authenticate(&envelope, &profile, &rootfs, 100, &trust)?;
        assert!(valid.enrollment.service.is_nil());
        assert_eq!(valid.enrollment.storage_bytes, 0);
        valid.network.validate()?;
        assert_eq!(valid.generation, 1);
        assert_eq!(valid.digest, <[u8; 32]>::from(Sha256::digest(&envelope)));
        assert!(valid.check_window(900).is_err());
        let mut inline: Envelope = canonical(&envelope)?;
        inline.profile = Some(STANDARD.encode(&profile));
        let with_profile = serde_json::to_vec(&inline)?;
        assert_eq!(
            authenticate(&with_profile, &profile, &rootfs, 100, &trust)?.profile,
            profile
        );
        inline.profile = Some(STANDARD.encode(b"substituted profile"));
        assert!(
            authenticate(
                &serde_json::to_vec(&inline)?,
                &profile,
                &rootfs,
                100,
                &trust
            )
            .is_err()
        );
        assert!(authenticate(&envelope, &profile, &rootfs, 900, &trust).is_err());
        assert!(authenticate(&envelope, &profile, &"03".repeat(32), 100, &trust).is_err());
        let mut changed_profile = profile.clone();
        changed_profile.push(b'\n');
        assert!(authenticate(&envelope, &changed_profile, &rootfs, 100, &trust).is_err());
        req["storage_bytes"] = json!(8192);
        assert!(authenticate(&pack(&req)?, &profile, &rootfs, 100, &trust).is_err());
        Ok(())
    }
}
