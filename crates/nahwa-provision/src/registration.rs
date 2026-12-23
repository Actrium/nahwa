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
        profile.format == "actrium.pool-profile/1" && matches!(profile.port, 8443 | 18443 | 18453),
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
pub(super) fn storage_enrollment(_service: Uuid, _storage_bytes: u64) -> Result<Enrollment> {
    anyhow::bail!("legacy operator provisioning is no longer supported")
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
    _input: &[u8],
    _profile: &[u8],
    _rootfs: &str,
    _now: u64,
    _trust: &ReleaseTrust,
) -> Result<Registration> {
    anyhow::bail!("legacy operator provisioning is no longer supported")
}

/// The endpoint and CA bundle are committed by the operator's Storage Grant.
#[cfg(target_os = "linux")]
pub(super) fn status_endpoint(raw: &[u8]) -> Result<(String, String)> {
    let p: Profile = serde_json::from_slice(raw)?;
    ensure!(
        p.format == "actrium.pool-profile/1"
            && matches!(p.port, 8443 | 18443 | 18453)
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
    fn legacy_operator_registration_is_rejected() -> Result<()> {
        let tools: BTreeMap<_, _> = TOOLS
            .iter()
            .enumerate()
            .map(|(index, (name, _))| (*name, hex::encode([index as u8 + 1; 32])))
            .collect();
        let mut legacy = serde_json::json!({
            "format": "nahwa.provision-trust/1",
            "operator": hex::encode([7u8; 32]),
            "tools": tools,
        });
        legacy.sort_all_objects();
        let mut raw = serde_json::to_vec(&legacy)?;
        raw.push(b'\n');
        assert!(ReleaseTrust::parse(&raw).is_err());

        let mut fresh = serde_json::json!({
            "asp_profile_sha256": hex::encode([7u8; 32]),
            "format": "nahwa.provision-trust/1",
            "tools": tools,
        });
        fresh.sort_all_objects();
        let mut raw = serde_json::to_vec(&fresh)?;
        raw.push(b'\n');
        let trust = ReleaseTrust::parse(&raw)?;
        assert!(authenticate(b"{}", b"{}", &"01".repeat(32), 100, &trust).is_err());
        Ok(())
    }
}
