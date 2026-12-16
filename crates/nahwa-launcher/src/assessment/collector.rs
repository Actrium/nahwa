//! Collect one raw frame with pinned host tools. No ambient loader settings,
//! inherited descriptors for stdio, shell commands or vendor output in errors.
use super::Inputs;
use actr_protocol::verifier::{compute::Binding, hash_bytes};
use anyhow::{Context, Result, ensure};
use nahwa_evidence::{
    MAX_INPUT,
    profile::{EvidenceEnvelope, H20Evidence},
};
use nahwa_integrity::tree::trusted_file_digest;
use rustix::process::{Pid, Signal, kill_process_group};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};
use uuid::Uuid;

#[derive(Clone, Copy)]
pub struct Pins {
    pub collector: [u8; 32],
    pub nvattest: [u8; 32],
    pub libnvat: [u8; 32],
}

fn authenticate(path: &Path, pin: [u8; 32]) -> Result<()> {
    for dir in path.ancestors().skip(1) {
        let md = dir.symlink_metadata()?;
        ensure!(
            md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0,
            "untrusted collector directory"
        );
    }
    let md = path.symlink_metadata()?;
    ensure!(
        md.is_file()
            && md.mode() & 0o6000 == 0
            && (1..=256 * 1024 * 1024).contains(&md.len())
            && pin != [0; 32]
            && trusted_file_digest(path, 0)? == pin,
        "untrusted collector tool"
    );
    Ok(())
}

// The loader searches this directory for *every* dependency, including
// hardware-specific overrides. Admit only the pinned library and its SONAME.
fn loader_layout(libs: &Path) -> Result<()> {
    for entry in fs::read_dir(libs)? {
        ensure!(
            matches!(
                entry?.file_name().to_str(),
                Some("libnvat.so.2" | "libnvat.so.2.1.0")
            ),
            "unexpected entry in NVAT library directory"
        );
    }
    ensure!(
        libs.join("libnvat.so.2").read_link()?.as_os_str() == "libnvat.so.2.1.0",
        "unexpected NVAT library link"
    );
    Ok(())
}

fn command(root: &Path, pins: Pins, digests: [[u8; 32]; 3]) -> Result<Command> {
    let name = root.to_str().context("invalid collector root")?;
    ensure!(
        name.starts_with("/data/")
            && name[6..].split('/').all(|part| {
                !matches!(part, "" | "." | "..")
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            }),
        "unsafe collector root"
    );
    let tools = root.join("tools");
    let exe = tools.join("nahwa-collector");
    let nvat = tools.join("nvat/usr/bin/nvattest");
    let libs = tools.join("nvat/usr/lib/x86_64-linux-gnu");
    authenticate(&exe, pins.collector)?;
    authenticate(&nvat, pins.nvattest)?;
    authenticate(&libs.join("libnvat.so.2.1.0"), pins.libnvat)?;
    loader_layout(&libs)?;
    let mut cmd = Command::new(exe);
    cmd.current_dir(root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("NO_PROXY", "localhost,127.0.0.1,::1")
        .env("LD_LIBRARY_PATH", libs)
        .arg("--bound")
        .args(digests.map(hex::encode))
        .arg(nvat);
    Ok(cmd)
}

struct ReportDir(Option<PathBuf>);
impl ReportDir {
    fn create(base: &Path) -> Result<Self> {
        let path = base.join(format!("nahwa-{}", Uuid::new_v4()));
        fs::create_dir(&path)?;
        Ok(Self(Some(path)))
    }

    fn remove(&mut self) -> Result<()> {
        if let Some(path) = self.0.take() {
            fs::remove_dir(path)?;
        }
        Ok(())
    }
}

impl Drop for ReportDir {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

// Kill the collector and any nvattest child on cancellation, excessive output
// or timeout, even if a descendant still holds the stdout pipe.
struct Group(Option<Pid>);
impl Drop for Group {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            let _ = kill_process_group(pid, Signal::KILL);
        }
    }
}

async fn read_frame(mut cmd: Command) -> Result<Vec<u8>> {
    let mut child = cmd
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("start evidence collector")?;
    let mut group = Group(Some(
        child
            .id()
            .and_then(|v| Pid::from_raw(v as i32))
            .context("missing collector PID")?,
    ));
    let mut frame = Vec::new();
    child
        .stdout
        .take()
        .context("missing collector output")?
        .take(MAX_INPUT as u64 + 1)
        .read_to_end(&mut frame)
        .await?;
    ensure!(
        (1..=MAX_INPUT).contains(&frame.len()),
        "invalid collector output size"
    );
    let status = child.wait().await?;
    group.0 = None;
    ensure!(status.success(), "collector failed");
    Ok(frame)
}

pub(super) async fn collect(input: &Inputs<'_>, binding: &Binding) -> Result<EvidenceEnvelope> {
    let root = input.root.to_owned();
    let pins = input.pins;
    let d = input.deployment;
    let digests = [binding.context, d.reference, d.hardware_profile];
    timeout(Duration::from_secs(65), async {
        let mut cmd = tokio::task::spawn_blocking(move || command(&root, pins, digests)).await??;
        let mut report = ReportDir::create(Path::new("/sys/kernel/config/tsm/report"))?;
        cmd.env(
            "DCAP_TDX_QUOTE_CONFIGFS_PATH",
            report.0.as_ref().context("missing report slot")?,
        );
        let frame = read_frame(cmd).await?;
        report.remove()?;
        let evidence = H20Evidence::decode(
            &frame,
            binding,
            d.reference,
            d.hardware_profile,
            hash_bytes(&frame),
        )
        .map_err(|_| anyhow::anyhow!("invalid bound H20 evidence"))?;
        Ok(evidence.envelope)
    })
    .await
    .context("collector timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_loader_substitution_and_extra_dependencies() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let libs = tmp.path();
        let link = libs.join("libnvat.so.2");
        fs::write(libs.join("libnvat.so.2.1.0"), b"test").unwrap();
        symlink("../libnvat.so.2.1.0", &link).unwrap();
        assert!(loader_layout(libs).is_err());
        fs::remove_file(&link).unwrap();
        symlink("libnvat.so.2.1.0", &link).unwrap();
        loader_layout(libs).unwrap();
        fs::create_dir(libs.join("glibc-hwcaps")).unwrap();
        assert!(loader_layout(libs).is_err());
    }

    #[test]
    fn report_slot_is_unique_and_never_removes_siblings() {
        let tmp = tempfile::tempdir().unwrap();
        let keep = tmp.path().join("existing");
        fs::create_dir(&keep).unwrap();
        let a = ReportDir::create(tmp.path()).unwrap();
        let mut b = ReportDir::create(tmp.path()).unwrap();
        let path = a.0.clone().unwrap();
        drop(a);
        assert!(!path.exists());
        assert!(b.0.as_ref().unwrap().is_dir());
        b.remove().unwrap();
        assert!(keep.is_dir());
    }

    #[tokio::test]
    async fn subprocess_limits_are_applied_before_exit() {
        let emit = |n: usize| {
            let mut cmd = Command::new("/usr/bin/head");
            cmd.args(["-c", &n.to_string(), "/dev/zero"]);
            cmd
        };
        assert_eq!(read_frame(emit(MAX_INPUT)).await.unwrap().len(), MAX_INPUT);
        assert!(read_frame(emit(0)).await.is_err());
        assert!(read_frame(emit(MAX_INPUT + 1)).await.is_err());
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "echo private >&2; echo invalid; exit 1"]);
        assert_eq!(
            read_frame(cmd).await.unwrap_err().to_string(),
            "collector failed"
        );
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "sleep 5 & wait"]);
        assert!(
            timeout(Duration::from_millis(100), read_frame(cmd))
                .await
                .is_err()
        );
    }
}
