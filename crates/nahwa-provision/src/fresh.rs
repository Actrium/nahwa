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
    accelerator_slot, activate_volume, deployment_approval, is_transient_asp_error,
    public_boot_identity,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    asp_url: Option<String>,
    format: String,
    invitation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
}

pub(super) struct Registration {
    pub enrollment: Enrollment,
    pub network: Network,
}

pub(super) fn load() -> Result<Option<Profile>> {
    let root = File::open("/")?;
    let Some(raw) = read_optional_protected(&root, 0, true, PROFILE_FILE)? else {
        ensure!(
            read_optional_protected(&root, 0, true, crate::release_trust::MANIFEST_NAME)?.is_none(),
            "provisioning trust without a Fresh ASP profile"
        );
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

impl Profile {
    pub(super) fn registration(self, raw: &[u8]) -> Result<Registration> {
        ensure!(
            !raw.is_empty() && raw.len() <= 32 * 1024,
            "invalid fresh registration size"
        );
        let input: Input = serde_json::from_slice(raw)?;
        ensure!(
            input.format == INPUT_FORMAT && serde_json::to_vec(&input)? == raw,
            "invalid fresh registration"
        );
        let (provider, port) = match (input.asp_url, input.provider) {
            (Some(url), None) => {
                crate::asp_endpoint::parse_asp_url(&url).map_err(anyhow::Error::msg)?
            }
            (None, Some(raw_provider)) => {
                if raw_provider.starts_with("https://") {
                    crate::asp_endpoint::parse_asp_url(&raw_provider).map_err(anyhow::Error::msg)?
                } else {
                    ensure!(
                        crate::asp_endpoint::is_valid_domain(&raw_provider),
                        "invalid provider"
                    );
                    (raw_provider, self.port)
                }
            }
            _ => anyhow::bail!("fresh registration requires exactly one of asp_url or provider"),
        };
        let enrollment = Enrollment {
            service: Uuid::nil(),
            registration_profile: self.digest,
            invitation: Some(input.invitation),
            provider,
            port,
            ca_pem: self.ca_pem,
            agent_ca_pem: self.agent_ca_pem,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::TOOLS;

    fn test_profile() -> Profile {
        let tools = TOOLS
            .iter()
            .enumerate()
            .map(|(i, (k, _))| ((*k).to_owned(), hex::encode([i as u8 + 1; 32])))
            .collect();
        let pem = "-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n".to_owned();
        Profile {
            format: PROFILE_FORMAT.into(),
            port: 18453,
            ca_pem: pem.clone(),
            agent_ca_pem: pem,
            cpu_millis: 1000,
            memory_bytes: 1024,
            network: serde_json::from_value(serde_json::json!({
                "mac": "auto",
                "dns": "100.100.2.136",
                "ntp": "100.100.61.88"
            }))
            .unwrap(),
            tools,
            digest: [7; 32],
        }
    }

    #[test]
    fn reject_obsolete_inputs_and_malformed_invitations() {
        for format in [
            "actrium.bootstrap/1",
            "actrium.pool-registration/1",
            "actrium.pool-resume/1",
            "actrium.storage-grant/1",
            "actrium.storage-grant/2",
            "actrium.workload-grant/2",
        ] {
            let data = format!(
                r#"{{"asp_url":"https://asp.example.com","format":"{format}","invitation":"{}"}}"#,
                "ab".repeat(32)
            );
            assert!(crate::bootstrap::select(Some(test_profile()), Some(data.as_bytes())).is_err());
        }
        let data = format!(
            r#"{{"asp_url":"https://asp.example.com","format":"{INPUT_FORMAT}","invitation":"{}"}}"#,
            "00".repeat(32)
        );
        assert!(test_profile().registration(data.as_bytes()).is_err());
        assert!(
            crate::bootstrap::select(Some(test_profile()), None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn registration_accepts_single_asp_url_or_provider() -> Result<()> {
        let inv = "ab".repeat(32);
        for (raw, expected_host, expected_port) in [
            (
                format!(
                    r#"{{"asp_url":"https://asp.example.com:19443/","format":"{INPUT_FORMAT}","invitation":"{inv}"}}"#
                ),
                "asp.example.com",
                19443,
            ),
            (
                format!(
                    r#"{{"asp_url":"https://asp.example.com","format":"{INPUT_FORMAT}","invitation":"{inv}"}}"#
                ),
                "asp.example.com",
                443,
            ),
            (
                format!(
                    r#"{{"format":"{INPUT_FORMAT}","invitation":"{inv}","provider":"asp.example.com"}}"#
                ),
                "asp.example.com",
                18453,
            ),
            (
                format!(
                    r#"{{"format":"{INPUT_FORMAT}","invitation":"{inv}","provider":"https://asp.example.com:9443/"}}"#
                ),
                "asp.example.com",
                9443,
            ),
        ] {
            let reg = test_profile().registration(raw.as_bytes())?;
            assert_eq!(reg.enrollment.provider, expected_host);
            assert_eq!(reg.enrollment.port, expected_port);
        }

        for bad in [
            format!(r#"{{"format":"{INPUT_FORMAT}","invitation":"{inv}"}}"#),
            format!(
                r#"{{"asp_url":"https://asp.example.com:8443/","format":"{INPUT_FORMAT}","invitation":"{inv}","provider":"asp.example.com"}}"#
            ),
            format!(
                r#"{{"asp_url":"http://asp.example.com:8443/","format":"{INPUT_FORMAT}","invitation":"{inv}"}}"#
            ),
            format!(
                r#"{{"asp_url":"https://u:p@asp.example.com:8443/","format":"{INPUT_FORMAT}","invitation":"{inv}"}}"#
            ),
            format!(
                r#"{{"asp_url":"https://asp.example.com:8443/?x=1","format":"{INPUT_FORMAT}","invitation":"{inv}"}}"#
            ),
            format!(
                r#"{{"asp_url":"https://asp.example.com:8443/#x","format":"{INPUT_FORMAT}","invitation":"{inv}"}}"#
            ),
            format!(
                r#"{{"asp_url":"https://asp.example.com:8443/sub","format":"{INPUT_FORMAT}","invitation":"{inv}"}}"#
            ),
            format!(
                r#"{{"asp_url":"https://asp.example.com:0/","format":"{INPUT_FORMAT}","invitation":"{inv}"}}"#
            ),
            format!(r#"{{"format":"{INPUT_FORMAT}","invitation":"{inv}","provider":"127.0.0.1"}}"#),
        ] {
            assert!(
                test_profile().registration(bad.as_bytes()).is_err(),
                "expected error for {bad}"
            );
        }
        Ok(())
    }
}
