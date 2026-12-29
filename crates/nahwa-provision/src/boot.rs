//! Enroll only with the measured Fresh ASP profile and instance metadata.
use crate::{bootstrap, enrollment, fresh, network};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, ExitCode, Stdio},
};

const RUN: &str = "/run/actrium";
const GATE: &str = "/run/actrium/network-authorized";

// Detect obsolete configuration media without opening the device or parsing a seed.
fn reject_config_drive() -> Result<()> {
    let settled = Command::new("/usr/bin/udevadm")
        .args(["settle", "--timeout=20"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(settled.success(), "device discovery incomplete");
    for entry in fs::read_dir("/sys/class/block")? {
        let sys = entry?.path().canonicalize()?;
        if sys.starts_with("/sys/devices/virtual") || !sys.join("partition").try_exists()? {
            continue;
        }
        bootstrap::reject_legacy_partition(&fs::read_to_string(sys.join("uevent"))?)?;
    }
    Ok(())
}

pub(super) fn root_hash() -> Result<String> {
    let cmdline = fs::read_to_string("/proc/cmdline")?;
    let mut pins = cmdline
        .split_ascii_whitespace()
        .filter_map(|s| s.strip_prefix("actrium.rootfs_hash="));
    let root = pins.next().context("missing OS digest")?;
    ensure!(pins.next().is_none(), "ambiguous OS digest");
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read("/run/actrium/manifest.json")?)?;
    ensure!(manifest["rootfs"] == root, "boot manifest mismatch");
    Ok(root.into())
}

pub(super) fn store(dir: &Path, name: &str, data: &[u8], mode: u32) -> Result<()> {
    let mut f = tempfile::NamedTempFile::new_in(dir)?;
    f.write_all(data)?;
    f.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    f.as_file().sync_all()?;
    f.persist(dir.join(name))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn provision(phase: &mut &'static str) -> Result<&'static str> {
    *phase = "unsupported-config-drive";
    reject_config_drive()?;
    *phase = "fresh-profile";
    let profile = fresh::load()?;
    *phase = "metadata";
    let input = bootstrap::metadata()?;
    *phase = "fresh-registration";
    let Some(mut registration) = bootstrap::select(profile, input.as_deref())? else {
        return Ok("unenrolled");
    };
    *phase = "fresh-root";
    root_hash()?;
    *phase = "state";
    crate::state::mount()?;
    enrollment::prepare_pool(&registration.enrollment)?;
    *phase = "local-data";
    // Invalid selectors have already failed parsing. Storage failures keep
    // enrollment available without selecting another disk or starting work.
    let storage = crate::volume::prepare(registration.data_volume);
    registration.enrollment.storage_bytes = match storage {
        Ok(free) => registration.enrollment.budget.storage_bytes(free),
        Err(_) => {
            eprintln!("ACTRIUM_DATA_UNAVAILABLE");
            0
        }
    };
    *phase = "network";
    registration.network.connect()?;
    *phase = "fresh-enrollment";
    enrollment::start_pool(&registration.enrollment)?;
    Ok(if registration.enrollment.storage_bytes > 0 {
        "registered-awaiting-boot"
    } else {
        "registered-storage-offline"
    })
}

pub(super) fn report(state: &str, network: &str) -> Result<()> {
    store(
        Path::new(RUN),
        "provision.state",
        format!("{state}\n").as_bytes(),
        0o644,
    )?;
    println!("ACTRIUM_PROVISIONED state={state} network={network}");
    Ok(())
}

pub fn execute() -> ExitCode {
    let Ok(lock) = File::open(RUN) else {
        return ExitCode::FAILURE;
    };
    if lock.try_lock().is_err() || Path::new("/run/actrium/network-authorized.closing").exists() {
        return ExitCode::FAILURE;
    }
    if Path::new(GATE).exists() {
        // A successful repeat is only a liveness check. Never consume an
        // invitation twice or infer that a stopped service is authorized.
        let active = |unit: &str| {
            Command::new("/usr/bin/systemctl")
                .args(["is-active", "--quiet", unit])
                .env_clear()
                .status()
                .is_ok_and(|s| s.success())
        };
        if fs::read("/run/actrium/provision.state").is_ok_and(|s| {
            s == b"registered-storage-offline\n" || s == b"registered-awaiting-boot\n"
        }) {
            return if active("actr-asp-agent.service") && active("systemd-networkd.service") {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        if fs::read("/run/actrium/provision.state").is_ok_and(|s| s == b"registered\n") {
            return if [
                "actr-asp-agent.service",
                "actr-confidential-broker.service",
                "systemd-networkd.service",
            ]
            .iter()
            .all(|name| active(name))
            {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
        if network::close().is_err() {
            return ExitCode::FAILURE;
        }
    }
    let mut phase = "startup";
    match provision(&mut phase) {
        Ok(state) => {
            let network = if state.starts_with("registered") {
                "on"
            } else {
                "off"
            };
            if report(state, network).is_ok() {
                return ExitCode::SUCCESS;
            }
        }
        Err(_) => {
            // Do not log parser errors, certificate content or invitation bytes.
            eprintln!("ACTRIUM_PROVISION_REJECTED step={phase}");
            let network = if network::close().is_ok() {
                "off"
            } else {
                "unknown"
            };
            let _ = report("denied", network);
        }
    }
    ExitCode::FAILURE
}
