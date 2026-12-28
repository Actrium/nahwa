//! Shared by the measured provisioner and the unprivileged VM Agent.
use anyhow::{Result, ensure};

pub(crate) const BACKEND: &str = "vm";
pub(crate) const PROFILE: &str = "actr.container/1";
pub(crate) const OCI_TEMPLATE: &str = "/run/actrium/agent/oci.toml";
pub(crate) const WORKLOAD: &str = "/run/actrium/agent/workload";

pub(crate) const CONFIG: &str = "/run/actrium/agent/config.toml";
pub(crate) const DATA_DEVICE: &str = "/run/actrium/data-device";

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
    ensure!(
        !space.f_flag.contains(StatVfsMountFlags::RDONLY)
            && space.f_bavail <= space.f_blocks
            && space.f_frsize > 0,
        "unavailable data storage"
    );
    let free = space
        .f_bavail
        .checked_mul(space.f_frsize)
        .ok_or_else(|| anyhow::anyhow!("invalid filesystem capacity"))?;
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

pub(crate) fn validate(config: &toml::Value) -> Result<()> {
    let capacity = config
        .get("capacity")
        .and_then(toml::Value::as_table)
        .ok_or_else(|| anyhow::anyhow!("missing VM capacity"))?;
    let profiles = capacity.get("profiles").and_then(toml::Value::as_array);
    ensure!(
        capacity.get("backend").and_then(toml::Value::as_str) == Some(BACKEND)
            && capacity.get("architecture").and_then(toml::Value::as_str)
                == Some(architecture()?.as_str())
            && profiles.is_some_and(
                |items| matches!(items.as_slice(), [item] if item.as_str() == Some(PROFILE))
            )
            && capacity
                .get("storage_bytes")
                .and_then(toml::Value::as_integer)
                .is_some_and(|n| n >= 0)
            && config.get("oci_template").and_then(toml::Value::as_str) == Some(OCI_TEMPLATE),
        "invalid confidential VM capacity or OCI template"
    );
    Ok(())
}
