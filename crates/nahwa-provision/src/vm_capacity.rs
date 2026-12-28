//! Shared by the measured provisioner and the unprivileged VM Agent.
use anyhow::{Result, ensure};

pub(crate) const BACKEND: &str = "vm";
pub(crate) const PROFILE: &str = "actr.container/1";
pub(crate) const OCI_TEMPLATE: &str = "/run/actrium/agent/oci.toml";
pub(crate) const WORKLOAD: &str = "/run/actrium/agent/workload";

// The SDK takes the minimum of this static ceiling and VmControl::storage_bytes.
// FreshVolumeBinding limits the approved budget to an exact JSON integer.
pub(crate) const STORAGE_CEILING: i64 = (1 << 53) - 1;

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
                == Some(STORAGE_CEILING)
            && config.get("oci_template").and_then(toml::Value::as_str) == Some(OCI_TEMPLATE),
        "invalid confidential VM capacity or OCI template"
    );
    Ok(())
}
