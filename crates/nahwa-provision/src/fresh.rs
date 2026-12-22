//! Fresh ASP registration is limited to tmpfs and carries no storage authority.
use crate::{enrollment::Enrollment, network::Network, release_trust::read_optional_protected};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs::File};
use uuid::Uuid;

#[cfg(target_os = "linux")]
mod control;
#[cfg(target_os = "linux")]
pub(super) use control::{
    accelerator_slot, activate_volume, deployment_approval, public_boot_identity,
};

pub(super) const INPUT_FORMAT: &str = "actrium.fresh-asp-bootstrap/1";
const PROFILE_FORMAT: &str = "actrium.fresh-asp-profile/1";
const PROFILE_FILE: &str = "fresh-asp-profile.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
    format: String,
    port: u16,
    ca_pem: String,
    agent_ca_pem: String,
    cpu_millis: u64,
    memory_bytes: u64,
    network: Network,
    #[serde(deserialize_with = "crate::enrollment::tool_pins")]
    tools: BTreeMap<String, String>,
    #[serde(skip)]
    digest: [u8; 32],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Input {
    format: String,
    invitation: String,
    provider: String,
}

pub(super) struct Registration {
    pub enrollment: Enrollment,
    pub network: Network,
}

pub(super) fn load() -> Result<Option<Profile>> {
    let root = File::open("/")?;
    let Some(raw) = read_optional_protected(&root, 0, true, PROFILE_FILE)? else {
        return Ok(None);
    };
    let body = raw
        .strip_suffix(b"\n")
        .ok_or_else(|| anyhow::anyhow!("missing fresh profile terminator"))?;
    ensure!(body.is_ascii(), "non-ASCII fresh profile");
    let mut value: serde_json::Value = serde_json::from_slice(body)?;
    value.sort_all_objects();
    ensure!(
        serde_json::to_vec(&value)? == body,
        "noncanonical fresh profile"
    );
    let mut profile: Profile = serde_json::from_value(value)?;
    ensure!(profile.format == PROFILE_FORMAT, "unknown fresh profile");
    profile.network.validate()?;
    profile.digest = Sha256::digest(&raw).into();
    #[cfg(target_os = "linux")]
    crate::release_trust::verify_fresh_profile(&root, profile.digest, &profile.tools)?;
    Ok(Some(profile))
}

// Legacy Grant entry points must not grant authority in fresh mode.
pub(super) fn require_legacy() -> Result<()> {
    ensure!(
        load()?.is_none(),
        "legacy authorization disabled in fresh mode"
    );
    Ok(())
}

impl Profile {
    pub(super) fn registration(self, raw: &[u8]) -> Result<Registration> {
        ensure!(
            !raw.is_empty() && raw.len() <= crate::registration::MAX_REGISTRATION_BYTES,
            "invalid fresh registration size"
        );
        let input: Input = serde_json::from_slice(raw)?;
        ensure!(
            input.format == INPUT_FORMAT && serde_json::to_vec(&input)? == raw,
            "invalid fresh registration"
        );
        let enrollment = Enrollment {
            service: Uuid::nil(),
            registration_profile: Some(self.digest),
            fresh_asp: true,
            operator: String::new(),
            invitation: Some(input.invitation),
            provider: input.provider,
            port: self.port,
            ca_pem: self.ca_pem,
            agent_ca_pem: Some(self.agent_ca_pem),
            package_origin: None,
            package_ca_pem: None,
            cpu_millis: self.cpu_millis,
            memory_bytes: self.memory_bytes,
            storage_bytes: 0,
            tools: self.tools,
        };
        enrollment.validate()?;
        Ok(Registration {
            enrollment,
            network: self.network,
        })
    }
}
