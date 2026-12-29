//! Shared by the measured provisioner, VM Agent and launcher.
use anyhow::{Result, ensure};

pub(crate) const BACKEND: &str = "vm";
pub(crate) const PROFILE: &str = "actr.container/1";
pub(crate) const OCI_TEMPLATE: &str = "/run/actrium/agent/oci.toml";
pub(crate) const WORKLOAD: &str = "/run/actrium/agent/workload";

pub(crate) const CONFIG: &str = "/run/actrium/agent/config.toml";
pub(crate) const DATA_DEVICE: &str = "/run/actrium/data-device";

// CPU and RAM are bounded at boot. The storage ceiling must stay separate
// from the initial observation so that later polls can reclaim freed space.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize)]
pub(crate) struct Budget {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub storage_limit_bytes: Option<u64>,
}

impl Budget {
    pub(crate) fn storage_bytes(self, free: u64) -> u64 {
        free.min(self.storage_limit_bytes.unwrap_or(free))
    }

    pub(crate) fn validate(self, storage_bytes: u64) -> Result<()> {
        ensure!(
            [self.cpu_millis, self.memory_bytes]
                .into_iter()
                .chain(self.storage_limit_bytes)
                .all(|n| (1..=i64::MAX as u64).contains(&n))
                && storage_bytes <= i64::MAX as u64
                && self
                    .storage_limit_bytes
                    .is_none_or(|limit| storage_bytes <= limit),
            "invalid VM budget"
        );
        Ok(())
    }
}

fn capacity(blocks: u64, available: u64, unit: u64, writable: bool) -> Option<u64> {
    if !writable || available > blocks || unit == 0 {
        return None;
    }
    available.checked_mul(unit)
}

#[cfg(target_os = "linux")]
pub(crate) fn mounted_data() -> Result<(u64, u64)> {
    use rustix::fs::{Mode, OFlags, StatVfsMountFlags, fstatvfs, open};
    use std::{fs, os::unix::fs::MetadataExt};
    let md = fs::symlink_metadata(DATA_DEVICE)?;
    ensure!(
        md.is_file()
            && md.uid() == 0
            && md.nlink() == 1
            && md.mode() & 0o022 == 0
            && md.len() <= 32,
        "untrusted data mount record"
    );
    let device = fs::read_to_string(DATA_DEVICE)?.trim().parse::<u64>()?;
    let root = std::fs::File::from(open(
        "/data",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let meta = root.metadata()?;
    ensure!(
        meta.dev() == device
            && meta.uid() == 0
            && meta.mode() & 0o7777 == 0o711
            && device != fs::metadata("/")?.dev()
            && device != fs::metadata("/var/lib/actrium")?.dev(),
        "wrong data filesystem"
    );
    let space = fstatvfs(&root)?;
    let free = capacity(
        space.f_blocks,
        space.f_bavail,
        space.f_frsize,
        !space.f_flag.contains(StatVfsMountFlags::RDONLY),
    )
    .ok_or_else(|| anyhow::anyhow!("unavailable data storage"))?;
    Ok((device, free))
}

pub(crate) fn architecture() -> Result<String> {
    let system = rustix::system::uname();
    let machine = system.machine().to_str()?;
    ensure!(
        !machine.is_empty()
            && machine
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "invalid kernel architecture"
    );
    Ok(match machine {
        "amd64" => "x86_64",
        "arm64" => "aarch64",
        other => other,
    }
    .to_owned())
}

pub(crate) fn validate(config: &toml::Value) -> Result<Budget> {
    let capacity = config
        .get("capacity")
        .ok_or_else(|| anyhow::anyhow!("missing VM capacity"))?;
    let budget: Budget = capacity.clone().try_into()?;
    let storage = capacity
        .get("storage_bytes")
        .and_then(toml::Value::as_integer)
        .ok_or_else(|| anyhow::anyhow!("missing VM storage"))?;
    budget.validate(u64::try_from(storage)?)?;
    let profiles = capacity.get("profiles").and_then(toml::Value::as_array);
    ensure!(
        capacity.get("backend").and_then(toml::Value::as_str) == Some(BACKEND)
            && capacity.get("architecture").and_then(toml::Value::as_str)
                == Some(architecture()?.as_str())
            && profiles.is_some_and(
                |items| matches!(items.as_slice(), [item] if item.as_str() == Some(PROFILE))
            )
            && config.get("oci_template").and_then(toml::Value::as_str) == Some(OCI_TEMPLATE),
        "invalid confidential VM capacity or OCI template"
    );
    Ok(budget)
}

#[cfg(test)]
mod tests {
    use super::capacity;

    #[test]
    fn storage_uses_only_available_writable_blocks() {
        assert_eq!(capacity(12, 5, 4096, true), Some(20480));
        assert_eq!(capacity(12, 0, 4096, true), Some(0));
        assert_eq!(capacity(12, 13, 4096, true), None);
        assert_eq!(capacity(12, 5, 4096, false), None);
        assert_eq!(capacity(u64::MAX, u64::MAX, 4096, true), None);
    }
}
