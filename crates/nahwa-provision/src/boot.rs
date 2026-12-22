//! Only an attached read-only partition can carry this boot's authorization.
//! The operator is delegated by the release anchor, never by the data volume.
use crate::{enrollment, network, release_trust::ReleaseTrust, seed, volume};
use anyhow::{Context, Result, ensure};
use rustix::fs::{major, minor};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Command, ExitCode, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const RUN: &str = "/run/actrium";
const GATE: &str = "/run/actrium/network-authorized";

pub(super) fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

pub(super) fn config() -> Result<Option<Vec<u8>>> {
    let settled = Command::new("/usr/bin/udevadm")
        .args(["settle", "--timeout=20"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(settled.success(), "device discovery incomplete");
    let mut selected = None;
    for entry in fs::read_dir("/sys/class/block")? {
        let sys = entry?.path().canonicalize()?;
        if sys.starts_with("/sys/devices/virtual") || !sys.join("partition").try_exists()? {
            continue;
        }
        let info = fs::read_to_string(sys.join("uevent"))?;
        if !info.lines().any(|s| s == "PARTNAME=actrium-config") {
            continue;
        }
        let disk = sys.parent().context("missing config device")?;
        ensure!(
            selected.is_none()
                && fs::read_to_string(disk.join("ro"))?.trim() == "1"
                && fs::read_to_string(sys.join("ro"))?.trim() == "1"
                && fs::read_to_string(sys.join("size"))?.trim() == "2048"
                && fs::read_to_string(sys.join("start"))?.trim() == "2048",
            "ambiguous or writable provisioning medium"
        );
        let path = Path::new("/dev").join(sys.file_name().context("missing configuration")?);
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_EXCL)
            .open(path)?;
        let md = file.metadata()?;
        ensure!(
            md.file_type().is_block_device()
                && md.uid() == 0
                && format!("{}:{}", major(md.rdev()), minor(md.rdev()))
                    == fs::read_to_string(sys.join("dev"))?.trim(),
            "configuration device changed"
        );
        let mut data = vec![0; seed::BYTES];
        file.read_exact(&mut data)?;
        selected = Some(data);
    }
    Ok(selected)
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

pub(super) fn freshness(dir: &Path, generation: u64, digest: &[u8; 32]) -> Result<()> {
    // This watermark detects local accidents. ASP independently consumes the
    // invitation and Loran enforces its own generation after a disk restore.
    let name = "provision-watermark";
    let path = dir.join(name);
    let md = dir.symlink_metadata()?;
    ensure!(
        dir.canonicalize()? == dir && md.is_dir() && md.uid() == 0 && md.mode() & 0o7777 == 0o700,
        "untrusted activation controls"
    );
    if path.try_exists()? {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        let m = f.metadata()?;
        ensure!(
            m.uid() == 0
                && m.mode() & 0o7777 == 0o600
                && m.nlink() == 1
                && m.len() == 40
                && m.is_file(),
            "untrusted activation watermark"
        );
        let mut buf = [0u8; 40];
        (&f).read_exact(&mut buf)?;
        let last = u64::from_le_bytes(buf[..8].try_into()?);
        ensure!(
            generation > last || (generation == last && &buf[8..] == digest),
            "expired boot generation"
        );
        if generation == last {
            return Ok(());
        }
    }
    store(
        dir,
        name,
        &[generation.to_le_bytes().as_slice(), digest].concat(),
        0o600,
    )
}

fn provision(phase: &mut &'static str) -> Result<&'static str> {
    *phase = "fresh-profile";
    let fresh = crate::fresh::load()?;
    *phase = "media";
    let Some(input) = crate::bootstrap::select(
        &crate::bootstrap::ConfigDriveProvider,
        &crate::bootstrap::MetadataProvider,
    )?
    else {
        return Ok("unenrolled");
    };
    if let Some(profile) = fresh {
        let crate::bootstrap::Input::Fresh(bytes) = input else {
            anyhow::bail!("fresh mode rejects legacy provisioning");
        };
        *phase = "fresh-root";
        root_hash()?;
        *phase = "fresh-registration";
        let registration = profile.registration(&bytes)?;
        enrollment::prepare_limited(&registration.enrollment)?;
        *phase = "network";
        registration.network.connect()?;
        *phase = "fresh-enrollment";
        enrollment::activate_limited(&registration.enrollment)?;
        // No storage timer or workload authorization exists in this mode.
        return Ok("registered-storage-offline");
    }
    let bytes = match input {
        crate::bootstrap::Input::Fresh(_) => anyhow::bail!("fresh mode is not enabled"),
        crate::bootstrap::Input::Registration(bytes) => {
            *phase = "registration-authority";
            let reg = crate::registration::verify(&bytes, &root_hash()?, now()?)?;
            *phase = "registration-identity";
            enrollment::prepare_limited(&reg.enrollment)?;
            freshness(
                Path::new("/run/actrium/registration/control"),
                reg.generation,
                &reg.digest,
            )?;
            *phase = "network";
            reg.network.connect()?;
            reg.check_window(now()?)?;
            store(
                Path::new(RUN),
                "registration-profile.json",
                &reg.profile,
                0o644,
            )?;
            *phase = "registration";
            enrollment::activate_limited(&reg.enrollment)?;
            return Ok("registered-storage-offline");
        }
        crate::bootstrap::Input::Recovery(bytes) => {
            *phase = "resume-storage";
            crate::grants::resume(&bytes)?;
            return Ok("registered");
        }
        crate::bootstrap::Input::Seed(bytes) => bytes,
    };
    *phase = "authority";
    let key = seed::anchor(&fs::read_to_string("/etc/actrium/runtime.pub")?)?;
    let (s, frame) = seed::verify(&bytes, &root_hash()?, &key, now()?)?;
    let e = &s.enrollment;
    *phase = "release-trust";
    e.authorize_release(&ReleaseTrust::load()?)?;
    let scope = format!("nahwa-{}", e.service.simple());
    let binding = e.binding()?;
    *phase = "volume";
    let available = if let Some(v) = s.volume.as_ref().filter(|_| e.storage_bytes > 0) {
        let result = if e.invitation.is_some() {
            volume::mount(v, &scope, &binding)
        } else {
            volume::resume(v, &scope, &binding)
        };
        match result {
            Ok(()) => Some(v),
            Err(error) => {
                if volume::cleanup_failed(&error) || (v.whole() && volume::unsafe_whole_mount(v)?) {
                    return Err(error.context("unresolved workload volume mount"));
                }
                None
            }
        }
    } else {
        None
    };
    let root = if available.is_some() {
        Path::new("/data").join(scope)
    } else {
        "/run/actrium/registration".into()
    };
    let second = root.join(".prepared").try_exists()?;
    *phase = "inventory";
    if let Some(volume) = available {
        enrollment::prepare(e, volume)?;
    } else {
        enrollment::prepare_limited(e)?;
    }
    *phase = "generation";
    freshness(&root.join("control"), s.generation, &frame)?;
    s.valid_at(now()?)?;
    if s.mode == seed::Mode::Prepare {
        return Ok(if available.is_none() {
            "prepared-storage-offline"
        } else if second {
            "resumed"
        } else {
            "prepared"
        });
    }
    *phase = "hardware";
    if available.is_some() {
        ensure!(
            Path::new("/dev/tdx_guest")
                .symlink_metadata()?
                .file_type()
                .is_char_device()
                && Command::new("/usr/bin/systemctl")
                    .args(["is-active", "--quiet", "actrium-h20.service"])
                    .env_clear()
                    .status()?
                    .success(),
            "hardware prerequisites unavailable"
        );
    }
    *phase = "network";
    s.network.as_ref().context("missing uplink")?.connect()?;
    *phase = "clock";
    s.valid_at(now()?)?;
    *phase = "enrollment";
    if let Some(volume) = available {
        enrollment::activate(e, volume)?;
        Ok("registered")
    } else {
        enrollment::activate_limited(e)?;
        Ok("registered-storage-offline")
    }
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
        if fs::read("/run/actrium/provision.state")
            .is_ok_and(|s| s == b"registered-storage-offline\n")
        {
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
                if state == "registered-storage-offline"
                    && Path::new("/run/actrium/registration-profile.json").exists()
                    && !Command::new("/usr/bin/systemctl")
                        .args(["start", "actrium-storage-authorize.timer"])
                        .env_clear()
                        .status()
                        .is_ok_and(|status| status.success())
                {
                    return ExitCode::FAILURE;
                }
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
