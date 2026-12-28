//! A persisted pool identity carries no workload storage authority.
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
    accelerator_slot, activate_volume, confirm_agent, deployment_approval, is_transient_asp_error,
    public_boot_identity,
};

pub(super) const INPUT_FORMAT: &str = "actrium.fresh-asp-bootstrap/2";
const PROFILE_FORMAT: &str = "actrium.fresh-asp-profile/2";
const PROFILE_FILE: &str = "fresh-asp-profile.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
    format: String,
    cpu_millis: Option<u64>,
    memory_bytes: Option<u64>,
    network: Network,
    #[serde(deserialize_with = "crate::enrollment::tool_pins")]
    tools: BTreeMap<String, String>,
    #[serde(skip)]
    digest: [u8; 32],
}

// The instance owner must authenticate the User Data delivery channel.
// Never derive Debug or serialize an invitation into persistent state.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    format: String,
    asp_url: String,
    #[serde(default, deserialize_with = "present_invitation")]
    invitation: Option<String>,
    ca_pem: String,
}

// A returning instance can omit the invitation. An explicit null or an
// invalid token is always a malformed request, even on a previously used OS.
fn present_invitation<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<String>, D::Error> {
    String::deserialize(de).map(Some)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    pool_id: Uuid,
    service_id: Uuid,
    agent_spki_sha256: [u8; 32],
    host_identity_sha256: [u8; 32],
    rootfs_sha256: [u8; 32],
    filesystem_uuid: Uuid,
    partition_uuid: Uuid,
    bytes: u64,
    free_bytes: u64,
}

// Retain only the placement across boots. Every live request separately
// checks the current boot nonce, measured host and ASP capacity approval.
pub(super) fn placement_digest(raw: &[u8]) -> Result<[u8; 32]> {
    let b: Binding = serde_json::from_slice(raw)?;
    Ok(Sha256::digest(serde_json::to_vec(&(
        "nahwa.placement/1",
        b.pool_id,
        b.service_id,
        b.agent_spki_sha256,
        b.rootfs_sha256,
        b.filesystem_uuid,
        b.partition_uuid,
        b.bytes,
    ))?)
    .into())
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
    // A generic image discovers the guest budget. A measured custom profile
    // may instead fix these limits explicitly.
    fn capacity(&self) -> Result<(u64, u64)> {
        let cpu = match self.cpu_millis {
            Some(value) => value,
            None => u64::try_from(std::thread::available_parallelism()?.get())?
                .checked_mul(1000)
                .ok_or_else(|| anyhow::anyhow!("invalid CPU capacity"))?,
        };
        let memory = match self.memory_bytes {
            Some(value) => value,
            None => memory_bytes(&std::fs::read_to_string("/proc/meminfo")?)?,
        };
        ensure!(
            [cpu, memory]
                .into_iter()
                .all(|n| (1..=i64::MAX as u64).contains(&n)),
            "invalid VM capacity"
        );
        Ok((cpu, memory))
    }

    pub(super) fn registration(self, raw: &[u8]) -> Result<Registration> {
        ensure!(
            !raw.is_empty() && raw.len() <= 32 * 1024,
            "invalid fresh registration size"
        );
        let input: Input = serde_json::from_slice(raw)
            .map_err(|_| anyhow::anyhow!("invalid Fresh ASP User Data"))?;
        ensure!(input.format == INPUT_FORMAT, "invalid fresh registration");
        let (provider, port) =
            crate::asp_endpoint::parse_asp_url(&input.asp_url).map_err(anyhow::Error::msg)?;
        let (cpu_millis, memory_bytes) = self.capacity()?;
        let enrollment = Enrollment {
            service: Uuid::nil(),
            registration_profile: self.digest,
            invitation: input.invitation,
            provider,
            port,
            ca_pem: input.ca_pem,
            cpu_millis,
            memory_bytes,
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

fn memory_bytes(info: &str) -> Result<u64> {
    let mut totals = info
        .lines()
        .filter_map(|line| line.strip_prefix("MemTotal:"));
    let mut fields = totals
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing guest memory"))?
        .split_ascii_whitespace();
    let kb: u64 = fields
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing guest memory"))?
        .parse()?;
    ensure!(
        kb != 0
            && fields.next() == Some("kB")
            && fields.next().is_none()
            && totals.next().is_none(),
        "invalid guest memory"
    );
    kb.checked_mul(1024)
        .ok_or_else(|| anyhow::anyhow!("invalid guest memory"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::TOOLS;
    use serde_json::{Value, json};

    #[test]
    fn placement_keeps_disk_and_principal_across_boot_and_free_space_changes() -> Result<()> {
        let prior = Binding {
            pool_id: Uuid::new_v4(),
            service_id: Uuid::new_v4(),
            agent_spki_sha256: [1; 32],
            host_identity_sha256: [2; 32],
            rootfs_sha256: [3; 32],
            filesystem_uuid: Uuid::new_v4(),
            partition_uuid: Uuid::new_v4(),
            bytes: 2048,
            free_bytes: 1024,
        };
        let digest = |b: &Binding| placement_digest(&serde_json::to_vec(b)?);
        let mut next = prior.clone();
        next.host_identity_sha256 = [4; 32];
        next.free_bytes = 512;
        assert_eq!(digest(&prior)?, digest(&next)?);
        for invalid in [
            Binding {
                pool_id: Uuid::new_v4(),
                ..next.clone()
            },
            Binding {
                service_id: Uuid::new_v4(),
                ..next.clone()
            },
            Binding {
                agent_spki_sha256: [5; 32],
                ..next.clone()
            },
            Binding {
                rootfs_sha256: [6; 32],
                ..next.clone()
            },
            Binding {
                partition_uuid: Uuid::new_v4(),
                ..next.clone()
            },
            Binding {
                filesystem_uuid: Uuid::new_v4(),
                ..next.clone()
            },
            Binding {
                bytes: 4096,
                ..next.clone()
            },
        ] {
            assert_ne!(digest(&prior)?, digest(&invalid)?);
        }
        Ok(())
    }

    fn test_profile() -> Profile {
        Profile {
            format: PROFILE_FORMAT.into(),
            cpu_millis: Some(1000),
            memory_bytes: Some(1024),
            network: serde_json::from_value(json!({"mac":"auto","dns":null,"ntp":null})).unwrap(),
            tools: TOOLS
                .iter()
                .enumerate()
                .map(|(i, (k, _))| ((*k).to_owned(), hex::encode([i as u8 + 1; 32])))
                .collect(),
            digest: [7; 32],
        }
    }

    fn input() -> Value {
        json!({"format":INPUT_FORMAT,"asp_url":"https://asp.example:18453/",
            "ca_pem":"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n",
            "invitation":"1".repeat(64)})
    }

    #[test]
    fn same_image_accepts_separate_asp_endpoints_and_server_roots() -> Result<()> {
        let mut second = input();
        second["asp_url"] = json!("https://other.example");
        second["ca_pem"] = json!("-----BEGIN CERTIFICATE-----\nYg==\n-----END CERTIFICATE-----\n");
        let a = test_profile()
            .registration(&serde_json::to_vec(&input())?)?
            .enrollment;
        let b = test_profile()
            .registration(&serde_json::to_vec_pretty(&second)?)?
            .enrollment;
        assert_eq!((a.provider.as_str(), a.port), ("asp.example", 18453));
        assert_eq!((b.provider.as_str(), b.port), ("other.example", 443));
        assert_eq!(a.registration_profile, b.registration_profile);
        assert_ne!(a.binding()?, b.binding()?);
        assert_ne!(a.ca_pem, b.ca_pem);
        assert_eq!(a.storage_bytes, 0);
        assert!(a.service.is_nil());
        Ok(())
    }

    #[test]
    fn resume_keeps_the_same_authenticated_endpoint_without_saving_an_invitation() -> Result<()> {
        let mut data = input();
        let original = test_profile().registration(&serde_json::to_vec(&data)?)?;
        data.as_object_mut().unwrap().remove("invitation");
        let restored = test_profile().registration(&serde_json::to_vec(&data)?)?;
        assert!(restored.enrollment.invitation.is_none());
        assert_eq!(
            restored.enrollment.binding()?,
            original.enrollment.binding()?
        );
        Ok(())
    }

    #[test]
    fn reject_obsolete_inputs_and_malformed_invitations() {
        for (key, value) in [
            ("format", json!("actrium.fresh-asp-bootstrap/1")),
            ("format", json!("actrium.bootstrap/1")),
            ("format", json!("actrium.pool-registration/1")),
            ("format", json!("actrium.pool-resume/1")),
            ("format", json!("actrium.storage-grant/2")),
            ("format", json!("actrium.workload-grant/2")),
            ("agent_ca_pem", input()["ca_pem"].clone()),
            ("provider", json!("other.example")),
            ("backend", json!("kubernetes")),
            ("architecture", json!("override")),
            ("profiles", json!(["actr.component/1"])),
            ("ca_pem", Value::Null),
            (
                "ca_pem",
                json!("-----BEGIN PRIVATE KEY-----\nYQ==\n-----END PRIVATE KEY-----\n"),
            ),
            ("invitation", Value::Null),
            ("invitation", json!("0".repeat(64))),
            ("invitation", json!("A".repeat(64))),
            ("asp_url", json!("http://asp.example")),
            ("asp_url", json!("https://user@asp.example")),
            ("asp_url", json!("https://asp.example/path")),
            ("asp_url", json!("https://asp.example:0")),
            ("asp_url", json!("https://127.0.0.1")),
            ("asp_url", json!("https://asp.example?q=1")),
            ("asp_url", json!("https://asp.example#x")),
        ] {
            let mut invalid = input();
            invalid[key] = value;
            assert!(
                test_profile()
                    .registration(&serde_json::to_vec(&invalid).unwrap())
                    .is_err(),
                "{key}"
            );
        }
        for key in ["format", "asp_url", "ca_pem"] {
            let mut invalid = input();
            invalid.as_object_mut().unwrap().remove(key);
            assert!(
                test_profile()
                    .registration(&serde_json::to_vec(&invalid).unwrap())
                    .is_err()
            );
        }
        let duplicate =
            input()
                .to_string()
                .replacen('{', r#"{"asp_url":"https://other.example","#, 1);
        assert!(test_profile().registration(duplicate.as_bytes()).is_err());
        assert!(
            crate::bootstrap::select(Some(test_profile()), None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn guest_memory_requires_one_bounded_total() {
        assert_eq!(
            memory_bytes("MemTotal:  1024 kB\nMemFree: 80 kB").unwrap(),
            1 << 20
        );
        for raw in [
            "",
            "MemTotal: 1 MB",
            "MemTotal: 0 kB",
            "MemTotal: 1 kB\nMemTotal: 2 kB",
            "MemTotal: 18446744073709551615 kB",
        ] {
            assert!(memory_bytes(raw).is_err());
        }
    }
}
