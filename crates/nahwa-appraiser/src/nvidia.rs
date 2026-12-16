//! Check the local verifier's single H20 result, including endorsement status.
use crate::{Config, PinnedFile};
use actr_protocol::signed_json;
use anyhow::{Context, Result, ensure};
use rustix::process::{Pid, Signal, kill_process_group};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tempfile::TempDir;
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

const CHECKS: &[&str] = &[
    "x-nvidia-gpu-arch-check",
    "x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
    "x-nvidia-gpu-attestation-report-nonce-match",
    "x-nvidia-gpu-attestation-report-parsed",
    "x-nvidia-gpu-attestation-report-signature-verified",
    "x-nvidia-gpu-driver-rim-measurements-available",
    "x-nvidia-gpu-driver-rim-signature-verified",
    "x-nvidia-gpu-driver-rim-version-match",
    "x-nvidia-gpu-vbios-index-no-conflict",
    "x-nvidia-gpu-vbios-rim-measurements-available",
    "x-nvidia-gpu-vbios-rim-signature-verified",
    "x-nvidia-gpu-vbios-rim-version-match",
];
const CHAINS: &[&str] = &[
    "x-nvidia-gpu-attestation-report-cert-chain",
    "x-nvidia-gpu-driver-rim-cert-chain",
    "x-nvidia-gpu-vbios-rim-cert-chain",
];

fn required<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value[field]
        .as_str()
        .filter(|s| !s.trim().is_empty() && s.len() <= 1024)
        .with_context(|| format!("missing NVIDIA claim {field}"))
}

#[derive(Debug, Serialize)]
pub struct GpuFacts {
    pub device_digest: String,
    pub gpu_nonce: String,
    pub model: String,
    pub driver: String,
    pub vbios: String,
    pub measres: &'static str,
    pub attachment: &'static str,
}

fn facts(verdict: &Value, nonce: &str) -> Result<GpuFacts> {
    ensure!(
        verdict["result_code"].as_u64() == Some(0)
            && verdict["claims"].as_array().is_some_and(|v| v.len() == 1),
        "invalid NVIDIA appraisal"
    );
    let c = &verdict["claims"][0];
    ensure!(
        c["x-nvidia-device-type"] == "gpu" && c["x-nvidia-gpu-claims-version"] == "4.0",
        "unsupported NVIDIA claims"
    );
    ensure!(
        c["dbgstat"] == "disabled"
            && c["secboot"] == true
            && c["measres"] == "success"
            && c["eat_nonce"] == nonce,
        "GPU security or nonce check failed"
    );
    for &attr in CHECKS {
        ensure!(c[attr] == true, "required NVIDIA check failed: {attr}");
    }
    for &name in CHAINS {
        let chain = &c[name];
        ensure!(
            chain["x-nvidia-cert-status"] == "valid"
                && chain["x-nvidia-cert-ocsp-status"] == "good"
                && chain["x-nvidia-cert-ocsp-response-valid"] == true
                && chain["x-nvidia-cert-ocsp-nonce-matches"] == true
                && chain["x-nvidia-cert-revocation-reason"].is_null(),
            "unverified NVIDIA certificate or revocation status: {name}"
        );
    }
    for name in [
        "x-nvidia-mismatch-measurement-records",
        "x-nvidia-mismatch-opaque-data-records",
    ] {
        ensure!(
            c[name].is_null() || c[name].as_array().is_some_and(Vec::is_empty),
            "conflicting GPU measurements"
        );
    }
    let id = required(c, "ueid")?;
    Ok(GpuFacts {
        device_digest: hex::encode(Sha256::digest(id.as_bytes())),
        gpu_nonce: nonce.into(),
        model: required(c, "hwmodel")?.into(),
        driver: required(c, "x-nvidia-gpu-driver-version")?.into(),
        vbios: required(c, "x-nvidia-gpu-vbios-version")?.into(),
        measres: "success",
        attachment: "unknown",
    })
}

impl PinnedFile {
    /// Authenticate the exact private snapshot that the dynamic loader will use.
    /// Merely hashing the current pathname would leave a launch-time race.
    fn install(&self, dest: &Path, mode: u32) -> Result<()> {
        use rustix::fs::{Mode, OFlags, open};
        ensure!(
            self.path.is_absolute() && self.sha256 != [0; 32],
            "invalid vendor pin"
        );
        let mut src = File::from(open(
            &self.path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )?);
        let md = src.metadata()?;
        ensure!(
            md.is_file()
                && md.nlink() == 1
                && md.mode() & 0o022 == 0
                && (6..=128 * 1024 * 1024).contains(&md.len()),
            "unsafe vendor source"
        );
        let mut out = File::create_new(dest)?;
        let mut digest = Sha256::new();
        let mut magic = [0; 6];
        src.read_exact(&mut magic)?;
        ensure!(
            &magic == b"\x7fELF\x02\x01",
            "expected 64-bit little-endian ELF"
        );
        digest.update(magic);
        out.write_all(&magic)?;
        let mut copied = magic.len() as u64;
        let mut buf = [0; 16384];
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            copied += n as u64;
            ensure!(copied <= md.len(), "vendor source grew during pin check");
            digest.update(&buf[..n]);
            out.write_all(&buf[..n])?;
        }
        ensure!(
            copied == md.len() && <[u8; 32]>::from(digest.finalize()) == self.sha256,
            "vendor digest mismatch"
        );
        out.set_permissions(fs::Permissions::from_mode(mode))?;
        Ok(())
    }
}

pub(super) struct Driver<'a>(pub(super) &'a Config);

struct Snapshot {
    _dir: TempDir,
    cli: PathBuf,
}

impl Snapshot {
    fn stage(config: &Config, raw: &[u8]) -> Result<Self> {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&config.work_dir)?;
        let cli = dir.path().join("nvattest");
        config.nvattest.install(&cli, 0o500)?;
        config
            .libnvat
            .install(&dir.path().join("libnvat.so.2"), 0o400)?;
        fs::write(dir.path().join("gpu.json"), raw)?;
        Ok(Self { _dir: dir, cli })
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.cli);
        let work = self._dir.path();
        cmd.env_clear()
            .env("HOME", work)
            .env("TMPDIR", work)
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("LD_LIBRARY_PATH", work)
            .env("LD_PRELOAD", work.join("libnvat.so.2"));
        cmd.current_dir(work);
        cmd
    }
}

// If a peer closes the request or the total deadline expires, terminate the
// whole vendor process group even when a descendant holds the output pipe.
struct RunningGroup(Option<Pid>);
impl Drop for RunningGroup {
    fn drop(&mut self) {
        if let Some(id) = self.0 {
            let _ = kill_process_group(id, Signal::KILL);
        }
    }
}

async fn read_pipe(stream: impl tokio::io::AsyncRead + Unpin, limit: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    stream
        .take((limit + 1) as u64)
        .read_to_end(&mut data)
        .await?;
    ensure!(data.len() <= limit, "oversized vendor response");
    Ok(data)
}

async fn bounded(
    mut cmd: Command,
    stdout_limit: usize,
    stderr_limit: usize,
    budget: Duration,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut child = cmd
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("start vendor tool")?;
    let mut group = RunningGroup(Some(
        child
            .id()
            .and_then(|v| Pid::from_raw(v as i32))
            .context("missing vendor PID")?,
    ));
    let stdout = child.stdout.take().context("missing tool output")?;
    let stderr = child.stderr.take().context("missing tool diagnostics")?;
    timeout(budget, async {
        let data = tokio::try_join!(
            read_pipe(stdout, stdout_limit),
            read_pipe(stderr, stderr_limit)
        )?;
        let status = child.wait().await?;
        group.0 = None;
        ensure!(status.success(), "vendor validation failed");
        Ok(data)
    })
    .await
    .context("vendor tool deadline exceeded")?
}

async fn check_version(check: Command) -> Result<()> {
    // This pinned build prints its version on stderr. Reject warnings from
    // the ELF loader or unexpected output on the data channel.
    let (_, version) = bounded(check, 0, 512, Duration::from_secs(5)).await?;
    ensure!(
        version == b"nvattest 2.1.0+1795211591 (Linux/x86_64)\n",
        "unapproved nvattest version"
    );
    Ok(())
}

pub(super) async fn appraise(raw: &[u8], nonce: &str, driver: Driver<'_>) -> Result<GpuFacts> {
    let config = driver.0.clone();
    let raw = raw.to_vec();
    let snapshot = tokio::task::spawn_blocking(move || Snapshot::stage(&config, &raw)).await??;
    let mut check = snapshot.command();
    check.arg("version");
    check_version(check).await?;
    let mut cmd = snapshot.command();
    cmd.args([
        "attest",
        "--device",
        "gpu",
        "--verifier",
        "local",
        "--gpu-evidence-source=file",
        "--gpu-evidence-file",
        "gpu.json",
        "--nonce",
        nonce,
        "--format",
        "json",
    ]);
    let (raw, _) = bounded(cmd, 1024 * 1024, 64 * 1024, Duration::from_secs(75)).await?;
    let verdict = signed_json::parse(&raw).context("invalid NVIDIA result")?;
    facts(&verdict, nonce)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn valid() -> Value {
        let mut c = json!({"x-nvidia-device-type":"gpu","x-nvidia-gpu-claims-version":"4.0",
            "dbgstat":"disabled","secboot":true,"measres":"success","eat_nonce":"fresh",
            "ueid":"fixture-device","hwmodel":"fixture","x-nvidia-gpu-driver-version":"test",
            "x-nvidia-gpu-vbios-version":"test"});
        for &attr in CHECKS {
            c[attr] = json!(true);
        }
        for &chain in CHAINS {
            c[chain] = json!({"x-nvidia-cert-status":"valid","x-nvidia-cert-ocsp-status":"good",
                "x-nvidia-cert-ocsp-response-valid":true,"x-nvidia-cert-ocsp-nonce-matches":true,
                "x-nvidia-cert-revocation-reason":null});
        }
        json!({"claims":[c],"result_code":0})
    }
    #[test]
    fn require_positive_claims_and_one_device() {
        let verified = serde_json::to_value(facts(&valid(), "fresh").unwrap()).unwrap();
        assert_eq!(verified["attachment"], "unknown");
        assert!(!verified.to_string().contains("fixture-device"));
        assert!(facts(&valid(), "other").is_err());
        for &key in CHECKS {
            for bad in [Value::Null, json!(false), json!("true")] {
                let mut v = valid();
                v["claims"][0][key] = bad;
                assert!(facts(&v, "fresh").is_err(), "{key}");
            }
        }
        for (key, bad) in [
            ("dbgstat", json!("enabled")),
            ("secboot", json!(false)),
            ("x-nvidia-gpu-claims-version", json!("5.0")),
            ("ueid", json!("")),
            ("x-nvidia-mismatch-measurement-records", json!(["mismatch"])),
            ("x-nvidia-device-type", json!("switch")),
            ("measres", json!("failed")),
        ] {
            let mut v = valid();
            v["claims"][0][key] = bad;
            assert!(facts(&v, "fresh").is_err(), "{key}");
        }
        let mut multiple = valid();
        multiple["claims"]
            .as_array_mut()
            .unwrap()
            .push(valid()["claims"][0].clone());
        assert!(facts(&multiple, "fresh").is_err());
    }

    #[test]
    fn require_each_endorsement_and_fresh_ocsp() {
        for &chain in CHAINS {
            for (attr, bad) in [
                ("x-nvidia-cert-status", json!("expired")),
                ("x-nvidia-cert-ocsp-status", json!("unknown")),
                ("x-nvidia-cert-ocsp-response-valid", json!(false)),
                ("x-nvidia-cert-ocsp-nonce-matches", json!(false)),
                ("x-nvidia-cert-revocation-reason", json!("key compromise")),
            ] {
                let mut v = valid();
                v["claims"][0][chain][attr] = bad;
                assert!(facts(&v, "fresh").is_err(), "{chain} {attr}");
            }
        }
    }

    #[test]
    fn digest_and_source_are_independent() {
        let parent = tempfile::tempdir().unwrap();
        let src = parent.path().join("nvattest");
        let output = parent.path().join("view");
        let data = b"\x7fELF\x02\x01test";
        fs::write(&src, data).unwrap();
        let pin = PinnedFile {
            path: src.clone(),
            sha256: Sha256::digest(data).into(),
        };
        pin.install(&output, 0o500).unwrap();
        fs::write(&src, b"changed").unwrap();
        assert_eq!(fs::read(&output).unwrap(), data);
        assert!(pin.install(&parent.path().join("bad"), 0o500).is_err());
        fs::remove_file(&src).unwrap();
        std::os::unix::fs::symlink(&output, &src).unwrap();
        assert!(pin.install(&parent.path().join("linked"), 0o500).is_err());
    }

    #[tokio::test]
    async fn reject_truncation_hangs_and_child_failure() {
        async fn run(script: &str, ms: u64) -> Result<Vec<u8>> {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", script]);
            bounded(cmd, 3, 3, Duration::from_millis(ms))
                .await
                .map(|(stdout, _)| stdout)
        }
        assert_eq!(run("printf abc", 2000).await.unwrap(), b"abc");
        assert!(run("printf abcd", 2000).await.is_err());
        assert!(run("printf abcd >&2", 2000).await.is_err());
        assert!(run("printf abc; exit 1", 2000).await.is_err());
        assert!(run("sleep 10 & wait", 70).await.is_err());
    }

    #[tokio::test]
    async fn require_the_exact_version_on_the_diagnostic_stream() {
        fn shell(script: &str) -> Command {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", script]);
            cmd
        }
        let print = "echo 'nvattest 2.1.0+1795211591 (Linux/x86_64)'";
        assert!(check_version(shell(&format!("{print} >&2"))).await.is_ok());
        assert!(check_version(shell(print)).await.is_err());
        assert!(check_version(shell("echo 'wrong' >&2")).await.is_err());
        assert!(
            check_version(shell(&format!("echo warning >&2; {print} >&2")))
                .await
                .is_err()
        );
    }
}
