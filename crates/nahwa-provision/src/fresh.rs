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
    accelerator_slot, confirm_agent, deployment_approval, is_transient_asp_error,
    public_boot_identity, sync_boot,
};

pub(super) const INPUT_FORMAT: &str = "actrium.fresh-asp-bootstrap/3";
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
    #[serde(default, deserialize_with = "present_volume")]
    data_volume: Option<crate::volume::Volume>,
    #[serde(default)]
    capacity: CapacityLimits,
}

#[derive(Default)]
struct CapacityLimits {
    cpu_millis: Option<u64>,
    memory_bytes: Option<u64>,
    storage_bytes: Option<u64>,
}

// Accept only an object with unique, positive integer limits. In particular,
// an explicit null or a positional array must not enable automatic discovery.
impl<'de> Deserialize<'de> for CapacityLimits {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Limits;
        impl<'de> serde::de::Visitor<'de> for Limits {
            type Value = CapacityLimits;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a VM capacity object")
            }

            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut limits = CapacityLimits::default();
                while let Some((key, value)) = map.next_entry::<String, i64>()? {
                    let slot = match key.as_str() {
                        "cpu_millis" => &mut limits.cpu_millis,
                        "memory_bytes" => &mut limits.memory_bytes,
                        "storage_bytes" => &mut limits.storage_bytes,
                        _ => return Err(serde::de::Error::custom("unknown VM capacity field")),
                    };
                    if value <= 0 || slot.is_some() {
                        return Err(serde::de::Error::custom("invalid or duplicate VM limit"));
                    }
                    *slot = Some(value as u64);
                }
                Ok(limits)
            }
        }
        de.deserialize_map(Limits)
    }
}

// Only omission chooses system disk storage. Null or incomplete selectors
// must never accidentally request creation of a partition.
fn present_volume<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<crate::volume::Volume>, D::Error> {
    crate::volume::Volume::deserialize(de).map(Some)
}

// A returning instance can omit the invitation. An explicit null or an
// invalid token is always a malformed request, even on a previously used OS.
fn present_invitation<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<String>, D::Error> {
    String::deserialize(de).map(Some)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub(super) pool_id: Uuid,
    pub(super) service_id: Uuid,
    pub(super) agent_spki_sha256: [u8; 32],
    pub(super) host_identity_sha256: [u8; 32],
    rootfs_sha256: [u8; 32],
}

impl Binding {
    pub(super) fn placement_digest(&self) -> Result<[u8; 32]> {
        ensure!(
            !self.pool_id.is_nil()
                && !self.pool_id.is_max()
                && !self.service_id.is_nil()
                && !self.service_id.is_max()
                && ![
                    self.agent_spki_sha256,
                    self.rootfs_sha256,
                    self.host_identity_sha256
                ]
                .contains(&[0; 32]),
            "incomplete boot binding"
        );
        // A reboot changes the host digest, not the approved placement.
        Ok(Sha256::digest(serde_json::to_vec(&(
            "nahwa.placement/2",
            self.pool_id,
            self.service_id,
            self.agent_spki_sha256,
            self.rootfs_sha256,
        ))?)
        .into())
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum BootState {
    Waiting,
    Bound(Binding),
    Released(Uuid),
}

// The mTLS request helper verifies the entire echoed query, including the
// nonce, pool, Agent key and local Service. A different Service never releases it.
impl BootState {
    fn checked(
        value: &serde_json::Value,
        local: Option<Uuid>,
        pool: Uuid,
        agent: [u8; 32],
        rootfs: [u8; 32],
        host: [u8; 32],
    ) -> Result<Self> {
        let state: Self = serde_json::from_value(value["state"].clone())?;
        match &state {
            Self::Waiting => {}
            Self::Released(id) => ensure!(Some(*id) == local, "unrelated release"),
            Self::Bound(b) => ensure!(
                b.pool_id == pool
                    && b.agent_spki_sha256 == agent
                    && b.rootfs_sha256 == rootfs
                    && b.host_identity_sha256 == host
                    && local.is_none_or(|id| id == b.service_id),
                "ASP confirmation does not match this boot"
            ),
        }
        Ok(state)
    }
}

pub(super) struct Registration {
    pub enrollment: Enrollment,
    pub data_volume: Option<crate::volume::Volume>,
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
    // Measured profile values are ceilings, including on the first enrollment.
    fn capacity(&self) -> Result<(u64, u64)> {
        let cpus = u64::try_from(std::thread::available_parallelism()?.get())?;
        #[cfg(target_os = "linux")]
        let memory = memory_bytes(&std::fs::read_to_string("/proc/meminfo")?)?;
        #[cfg(not(target_os = "linux"))]
        let memory = self
            .memory_bytes
            .ok_or_else(|| anyhow::anyhow!("guest memory required"))?;
        self.budget(cpus, memory)
    }

    fn budget(&self, cpus: u64, memory: u64) -> Result<(u64, u64)> {
        let cpu = cpus
            .checked_mul(1000)
            .ok_or_else(|| anyhow::anyhow!("invalid CPU capacity"))?;
        let cpu = cpu.min(self.cpu_millis.unwrap_or(cpu));
        let memory = memory.min(self.memory_bytes.unwrap_or(memory));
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
        if let Some(volume) = &input.data_volume {
            volume.validate()?;
        }
        let (cpu_millis, memory_bytes) = self.capacity()?;
        let enrollment = Enrollment {
            service: Uuid::nil(),
            registration_profile: self.digest,
            invitation: input.invitation,
            provider,
            port,
            ca_pem: input.ca_pem,
            budget: crate::vm_capacity::Budget {
                cpu_millis: cpu_millis.min(input.capacity.cpu_millis.unwrap_or(cpu_millis)),
                memory_bytes: memory_bytes.min(input.capacity.memory_bytes.unwrap_or(memory_bytes)),
                storage_limit_bytes: input.capacity.storage_bytes,
            },
            storage_bytes: 0,
            tools: self.tools,
        };
        enrollment.validate()?;
        Ok(Registration {
            enrollment,
            data_volume: input.data_volume,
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
    fn only_an_explicit_matching_release_can_clear_a_local_assignment() -> Result<()> {
        let old = Uuid::new_v4();
        let b = Binding {
            pool_id: Uuid::new_v4(),
            service_id: Uuid::new_v4(),
            agent_spki_sha256: [1; 32],
            rootfs_sha256: [2; 32],
            host_identity_sha256: [3; 32],
        };
        let check = |state, local| {
            BootState::checked(
                &json!({"state":state}),
                local,
                b.pool_id,
                [1; 32],
                [2; 32],
                [3; 32],
            )
        };
        assert_eq!(check(json!("waiting"), Some(old))?, BootState::Waiting);
        assert!(check(json!({"bound":b}), Some(old)).is_err());
        assert!(check(json!({"released":b.service_id}), Some(old)).is_err());
        assert!(check(json!({"released":old}), None).is_err());
        assert!(check(json!(null), Some(old)).is_err());
        assert_eq!(
            check(json!({"released":old}), Some(old))?,
            BootState::Released(old)
        );
        assert_eq!(
            check(json!({"bound":b}), None)?,
            BootState::Bound(b.clone())
        );
        for invalid in [
            Binding {
                pool_id: old,
                ..b.clone()
            },
            Binding {
                host_identity_sha256: [9; 32],
                ..b.clone()
            },
            Binding {
                agent_spki_sha256: [9; 32],
                ..b.clone()
            },
            Binding {
                rootfs_sha256: [9; 32],
                ..b.clone()
            },
        ] {
            assert!(check(json!({"bound":invalid}), None).is_err());
        }
        Ok(())
    }

    #[test]
    fn placement_keeps_the_authenticated_principal_across_boot_changes() -> Result<()> {
        let prior = Binding {
            pool_id: Uuid::new_v4(),
            service_id: Uuid::new_v4(),
            agent_spki_sha256: [1; 32],
            host_identity_sha256: [2; 32],
            rootfs_sha256: [3; 32],
        };
        let digest = Binding::placement_digest;
        let mut next = prior.clone();
        next.host_identity_sha256 = [4; 32];
        assert_eq!(digest(&prior)?, digest(&next)?);
        assert!(
            Binding {
                host_identity_sha256: [0; 32],
                ..next.clone()
            }
            .placement_digest()
            .is_err()
        );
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
    fn instance_capacity_only_reduces_the_measured_budget() -> Result<()> {
        let mut data = input();
        let original = test_profile()
            .registration(&serde_json::to_vec(&data)?)?
            .enrollment;
        let default = original.budget;
        assert_eq!((default.cpu_millis, default.memory_bytes), (1000, 1024));
        assert_eq!(default.storage_limit_bytes, None);
        for (limits, cpu, memory, storage) in [
            (json!({}), 1000, 1024, None),
            (json!({"cpu_millis":500}), 500, 1024, None),
            (json!({"memory_bytes":512}), 1000, 512, None),
            (json!({"storage_bytes":8192}), 1000, 1024, Some(8192)),
            (
                json!({"cpu_millis":2000,"memory_bytes":2048}),
                1000,
                1024,
                None,
            ),
            (
                json!({"cpu_millis":250,"memory_bytes":768,"storage_bytes":2048}),
                250,
                768,
                Some(2048),
            ),
        ] {
            data["capacity"] = limits;
            let mut e = test_profile()
                .registration(&serde_json::to_vec(&data)?)?
                .enrollment;
            assert_eq!(e.binding()?, original.binding()?);
            e.storage_bytes = e.budget.storage_bytes(4096);
            let cfg: toml::Value = toml::from_str(&e.config()?)?;
            let budget = crate::vm_capacity::validate(&cfg)?;
            assert_eq!((budget.cpu_millis, budget.memory_bytes), (cpu, memory));
            assert_eq!(budget.storage_limit_bytes, storage);
            assert_eq!(e.storage_bytes, storage.unwrap_or(4096).min(4096));
            assert_eq!(budget.storage_bytes(0), 0);
            assert_eq!(budget.storage_bytes(1024), 1024);
            assert_eq!(budget.storage_bytes(16384), storage.unwrap_or(16384));
        }
        Ok(())
    }

    #[test]
    fn invalid_capacity_never_falls_back_to_discovery() -> Result<()> {
        let mut data = input();
        for invalid in [
            Value::Null,
            json!([]),
            json!([1000, 1024, 4096]),
            json!({"cpu_millis":0}),
            json!({"memory_bytes":-1}),
            json!({"storage_bytes":null}),
            json!({"storage_bytes":0}),
            json!({"storage_bytes":1_u64 << 63}),
            json!({"memory_bytes":"1024"}),
            json!({"cpu_millis":0.5}),
            json!({"backend":"vm"}),
            json!({"architecture":"x86_64"}),
            json!({"profiles":["actr.container/1"]}),
            json!({"storage_limit_bytes":1024}),
        ] {
            data["capacity"] = invalid;
            assert!(
                test_profile()
                    .registration(&serde_json::to_vec(&data)?)
                    .is_err()
            );
        }
        let duplicate =
            input()
                .to_string()
                .replacen('{', r#"{"capacity":{"cpu_millis":1,"cpu_millis":2},"#, 1);
        assert!(test_profile().registration(duplicate.as_bytes()).is_err());
        Ok(())
    }

    #[test]
    fn only_absent_volume_selects_the_system_disk() -> Result<()> {
        let parse = |data: &Value| test_profile().registration(&serde_json::to_vec(data)?);
        let mut data = input();
        assert!(parse(&data)?.data_volume.is_none());
        let partition = Uuid::new_v4();
        let filesystem = Uuid::new_v4();
        data["data_volume"] = json!({"filesystem_uuid":filesystem,"partition_uuid":partition});
        let selected = parse(&data)?.data_volume.unwrap();
        assert_eq!(
            (selected.filesystem_uuid, selected.partition_uuid),
            (filesystem, partition)
        );
        for invalid in [
            Value::Null,
            json!({}),
            json!({"filesystem_uuid":filesystem}),
            json!({"partition_uuid":partition}),
            json!({"filesystem_uuid":filesystem,"partition_uuid":filesystem}),
            json!({"filesystem_uuid":filesystem,"partition_uuid":Uuid::nil()}),
            json!({"filesystem_uuid":filesystem,"partition_uuid":partition,"path":"/tmp"}),
        ] {
            data["data_volume"] = invalid;
            assert!(parse(&data).is_err());
        }
        Ok(())
    }

    #[test]
    fn reject_obsolete_inputs_and_malformed_invitations() {
        for (key, value) in [
            ("format", json!("actrium.fresh-asp-bootstrap/1")),
            ("format", json!("actrium.fresh-asp-bootstrap/2")),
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
    fn enrollment_cannot_report_more_cpu_or_memory_than_the_guest() -> Result<()> {
        let mut profile = test_profile();
        profile.cpu_millis = Some(16_000);
        profile.memory_bytes = Some(32 << 30);
        assert_eq!(profile.budget(4, 8 << 30)?, (4_000, 8 << 30));
        assert_eq!(profile.budget(32, 64 << 30)?, (16_000, 32 << 30));
        profile.cpu_millis = None;
        profile.memory_bytes = None;
        assert_eq!(profile.budget(8, 12 << 30)?, (8_000, 12 << 30));
        assert!(profile.budget(0, 1024).is_err());
        assert!(profile.budget(u64::MAX, 1024).is_err());
        Ok(())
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
