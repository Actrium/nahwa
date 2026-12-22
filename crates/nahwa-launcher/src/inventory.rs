//! Root-owned, independently approved host inputs for the signed runtime.
use crate::bundle;
use actr_protocol::{app_profile::jcs, verifier::hash_bytes};
use anyhow::{Context, Result, ensure};
use nahwa_evidence::hex_bytes;
use nahwa_gpu::device::{DevicePlan, Engine, PrivateDevices};
use nahwa_integrity::tree::trusted_file_digest;
use rustix::{
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    process::{Pid, Signal, kill_process_group},
};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read},
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[derive(serde::Serialize)]
pub struct Inventory {
    pub tools: BTreeMap<String, String>,
    pub drivers: BTreeMap<String, String>,
    pub policy: String,
    pub workload: String,
    pub smi: String,
    pub nvat: String,
    pub nvat_library: String,
    pub kernel: String,
    pub device: String,
    pub driver: String,
    pub driver_version: String,
    pub umoci: String,
}

const SMI: &str = "/usr/bin/nvidia-smi";
const NVAT: &str = "nvat/usr/bin/nvattest";
const LIBRARY: &str = "nvat/usr/lib/x86_64-linux-gnu/libnvat.so.2";
const IDENTITY: [&str; 2] = [
    "--query-gpu=name,uuid,driver_version",
    "--format=csv,noheader",
];

fn digest_file(path: &Path) -> Result<String> {
    ensure!(path.is_absolute(), "absolute measurement path required");
    for dir in path.ancestors().skip(1) {
        let md = dir.symlink_metadata()?;
        ensure!(
            md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0,
            "untrusted host directory"
        );
    }
    let md = path.symlink_metadata()?;
    ensure!(
        md.is_file() && md.len() > 0 && md.mode() & 0o6000 == 0,
        "invalid host file"
    );
    Ok(hex::encode(trusted_file_digest(path, 0)?))
}

fn tool_file(path: &Path, name: &str) -> Result<String> {
    let source = path.join(name);
    if name == LIBRARY {
        let target = source.read_link()?;
        ensure!(
            target.as_os_str() == "libnvat.so.2.1.0" && source.symlink_metadata()?.uid() == 0,
            "unapproved attestation library link"
        );
        return digest_file(&source.with_file_name(target));
    }
    digest_file(&source)
}

// Work independently of the caller's executor. Never pipe the operator's
// credentials, loader settings, vendor diagnostics or raw UUID to a log.
fn bounded(command: &mut Command, limit: usize, timeout: Duration) -> Result<String> {
    let start = Instant::now();
    let mut child = command
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()?;
    let result = (|| -> Result<(Vec<u8>, std::process::ExitStatus)> {
        let mut out = child.stdout.take().context("missing query output")?;
        let mut err = child.stderr.take().context("missing query diagnostics")?;
        fcntl_setfl(&out, fcntl_getfl(&out)? | OFlags::NONBLOCK)?;
        fcntl_setfl(&err, fcntl_getfl(&err)? | OFlags::NONBLOCK)?;
        let mut data = Vec::new();
        let mut chunk = [0; 4096];
        loop {
            ensure!(start.elapsed() < timeout, "GPU query timed out");
            let quiet = match err.read(&mut [0]) {
                Ok(0) => true,
                Ok(_) => anyhow::bail!("GPU query reported diagnostics"),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
                Err(e) => return Err(e.into()),
            };
            match out.read(&mut chunk) {
                Ok(0) if quiet => {
                    if let Some(status) = child.try_wait()? {
                        return Ok((data, status));
                    }
                }
                Ok(0) => {}
                Ok(n) => {
                    ensure!(data.len() + n <= limit, "GPU query output limit");
                    data.extend_from_slice(&chunk[..n]);
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    })();
    if result.is_err() {
        // Only signal an unreaped process group. A child that exited after
        // forking a pipe holder keeps its PID reserved until we reap it.
        if let Some(pid) = Pid::from_raw(child.id() as i32) {
            let _ = kill_process_group(pid, Signal::KILL);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    let (data, status) = result?;
    ensure!(status.success(), "GPU query failed");
    String::from_utf8(data).map_err(|_| anyhow::anyhow!("invalid GPU query output"))
}

fn query(pin: &str, args: &[&str]) -> Result<String> {
    ensure!(digest_file(Path::new(SMI))? == pin, "device tool changed");
    let report = bounded(
        Command::new(SMI).args(args),
        64 * 1024,
        Duration::from_secs(5),
    )?;
    ensure!(digest_file(Path::new(SMI))? == pin, "device tool replaced");
    Ok(report)
}

fn identity(row: &str) -> Result<(String, String)> {
    let row = row.strip_suffix('\n').unwrap_or(row);
    ensure!(
        row.len() <= 4096 && !row.chars().any(char::is_control),
        "invalid device inventory"
    );
    let mut columns = row.split(',').map(str::trim);
    let (Some(name), Some(id), Some(driver), None) = (
        columns.next(),
        columns.next(),
        columns.next(),
        columns.next(),
    ) else {
        anyhow::bail!("expected one device");
    };
    let uuid = id
        .strip_prefix("GPU-")
        .context("unexpected device identifier")?;
    ensure!(
        !name.is_empty()
            && uuid.len() == 36
            && uuid::Uuid::try_parse(uuid).is_ok_and(|v| !v.is_nil())
            && driver.split('.').count() == 3
            && driver
                .split('.')
                .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())),
        "invalid device or driver identity"
    );
    Ok((hex::encode(hash_bytes(id.as_bytes())), driver.into()))
}

/// Bind both the exact operator document and the bytes dispatched to Syd.
/// No attribute of an untrusted task can extend this policy.
fn measure_policy(control: &Path) -> Result<(String, String)> {
    let file = |name: &str, limit: u64| -> Result<(Vec<u8>, String)> {
        let path = control.join(name);
        let md = path.symlink_metadata()?;
        ensure!(
            md.is_file() && (1..=limit).contains(&md.len()),
            "invalid policy file"
        );
        let digest = digest_file(&path)?;
        let mut bytes = Vec::new();
        File::from(rustix::fs::open(
            &path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?)
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == md.len() && hex::encode(hash_bytes(&bytes)) == digest,
            "policy input changed"
        );
        Ok((bytes, digest))
    };
    let (raw, workload) = file("workload.json", 65536)?;
    let config = policy_workload(&raw)?;
    let policy = bundle::policy(&config.entry, &config.runtime_dir)?;
    Ok((workload, hex::encode(hash_bytes(policy.as_bytes()))))
}

fn policy_workload(raw: &[u8]) -> Result<crate::spec::Workload> {
    let config: crate::spec::Workload =
        serde_json::from_value(actr_protocol::signed_json::parse(raw)?)?;
    config.validate()?;
    Ok(config)
}

/// Snapshot only host-owned dependencies. The signed package independently
/// commits to the entire userspace runtime, Guest and model.
pub fn measure(root: &Path) -> Result<Inventory> {
    ensure!(
        root.is_absolute() && root.canonicalize()? == root,
        "invalid inventory root"
    );
    let mut tools = BTreeMap::new();
    for name in [
        "actr",
        "actr-oci-supervisor",
        "bwrap",
        "cdi.json",
        "jit-guard",
        "nahwa-collector",
        NVAT,
        LIBRARY,
        "seccomp/lib/libseccomp.so.2",
        "syd-oci",
        "launcher/actr",
        "agent/actr",
    ] {
        let digest = tool_file(&root.join("tools"), name)
            .with_context(|| format!("untrusted host tool {name}"))?;
        tools.insert(name.to_owned(), digest);
    }
    let (workload, policy) = measure_policy(&root.join("control"))?;
    let mut drivers = BTreeMap::new();
    for (name, path) in bundle::driver_files()? {
        let digest = digest_file(&path)?;
        ensure!(
            drivers.insert(name.to_string(), digest).is_none(),
            "duplicate driver input"
        );
    }
    let smi = drivers
        .get("nvidia-smi")
        .context("missing device tool")?
        .clone();
    let driver = drivers
        .get("libcuda.so.1")
        .context("missing driver")?
        .clone();
    let (device, driver_version) = identity(&query(&smi, &IDENTITY)?)?;
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")?;
    let kernel = kernel.trim_end_matches('\n');
    ensure!(
        (1..=255).contains(&kernel.len()) && kernel.bytes().all(|b| b.is_ascii_graphic()),
        "invalid kernel version"
    );
    Ok(Inventory {
        nvat: tools[NVAT].clone(),
        nvat_library: tools[LIBRARY].clone(),
        tools,
        drivers,
        policy,
        workload,
        smi,
        kernel: kernel.into(),
        device,
        driver,
        driver_version,
        umoci: digest_file(Path::new("/usr/bin/umoci"))?,
    })
}

impl Inventory {
    pub fn digest(&self) -> [u8; 32] {
        hash_bytes(jcs(&serde_json::json!(self)).as_bytes())
    }
    pub fn tool(&self, name: &str) -> Result<[u8; 32]> {
        let pin = hex_bytes(self.tools.get(name).context("missing approved tool")?)?;
        ensure!(pin != [0; 32], "empty tool digest");
        Ok(pin)
    }
    pub fn plan(&self, root: &Path) -> Result<DevicePlan> {
        let path = root.join("tools/cdi.json");
        let digest = self.tool("cdi.json")?;
        ensure!(
            digest_file(&path)? == hex::encode(digest),
            "changed device configuration"
        );
        let mut cdi = Vec::new();
        File::open(&path)?
            .take(1024 * 1024 + 1)
            .read_to_end(&mut cdi)?;
        DevicePlan::inspect(
            &cdi,
            digest,
            hex_bytes(&self.device)?,
            &self.driver_version,
            &query(&self.smi, &IDENTITY)?,
            &query(&self.smi, &["conf-compute", "-q"])?,
            &query(&self.smi, &["conf-compute", "-d"])?,
        )
    }
    pub fn engine(&self, devices: &PrivateDevices, cgroup: &str, network: u64) -> Result<Engine> {
        devices.revalidate()?;
        let (device, driver) = identity(&query(&self.smi, &IDENTITY)?)?;
        ensure!(
            self.device == device && self.driver_version == driver,
            "assigned device changed"
        );
        let report = query(
            &self.smi,
            &[
                "--query-compute-apps=pid,process_name,used_gpu_memory",
                "--format=csv,noheader,nounits",
            ],
        )?;
        devices.check_engine(&report, cgroup, network)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn workload_fixture() -> Value {
        json!({
            "service": "example.org/caption-worker@3.2.1",
            "entry": "/app/caption",
            "runtime_dir": "/opt/engine",
            "oci": "bin/caption.oci.tar",
            "contract": "proto/caption.proto",
            "index": "assets/index.sha256",
            "model_prefix": "assets/model/",
            "runtime": "assets/engine.squashfs",
            "routes": ["demo.Caption.Generate"],
        })
    }

    #[test]
    fn inventory_requires_the_complete_canonical_policy_for_approved_inputs() -> Result<()> {
        let check = |raw: &[u8], actual: &[u8]| {
            let config = policy_workload(raw)?;
            crate::sandbox::approved_policy(&config.entry, &config.runtime_dir, hash_bytes(actual))
                .map(drop)
        };
        let workload = workload_fixture();
        let raw = serde_json::to_vec(&workload)?;
        let policy = bundle::policy("/app/caption", "/opt/engine")?;
        check(&raw, policy.as_bytes())?;
        assert_eq!(policy, bundle::policy("/app/caption", "/opt/engine")?);

        for addition in [
            "allow/net/connect+203.0.113.2/32!443\n",
            "allow/read,write+/data/**\n",
            "allow/lock/readdir,read,exec+/host\n",
            "passenv+SYD_LOG\n",
            "allow/write+/var/log/**\n",
            "lock:off\n",
        ] {
            let altered = format!("{policy}{addition}");
            assert!(check(&raw, altered.as_bytes()).is_err(), "{addition}");
        }
        assert!(check(&raw, policy.trim_end().as_bytes()).is_err());
        assert!(
            check(
                &raw,
                bundle::policy("/app/other", "/opt/engine")?.as_bytes()
            )
            .is_err()
        );
        assert!(
            check(
                &raw,
                bundle::policy("/app/caption", "/opt/other")?.as_bytes()
            )
            .is_err()
        );

        for (field, path) in [
            (
                "entry",
                "/app/caption\nallow/net/connect+203.0.113.2/32!443",
            ),
            ("entry", "/app/../other"),
            ("entry", "/app/*"),
            ("runtime_dir", "/opt/engine\nlock:off"),
            ("runtime_dir", "/opt/../host"),
            ("runtime_dir", "/opt/engine/**"),
        ] {
            let mut changed = workload.clone();
            changed[field] = json!(path);
            assert!(check(&serde_json::to_vec(&changed)?, policy.as_bytes()).is_err());
        }
        let mut changed = workload;
        changed["entry"] = json!("/app/other");
        assert!(check(&serde_json::to_vec(&changed)?, policy.as_bytes()).is_err());
        // A matching policy for another syntactically valid workload is not
        // proof of approval: its inventory must still match the Deployment.
        check(
            &serde_json::to_vec(&changed)?,
            bundle::policy("/app/other", "/opt/engine")?.as_bytes(),
        )?;
        Ok(())
    }

    #[test]
    fn snapshot_keeps_only_the_digest_of_one_device() -> Result<()> {
        let id = "GPU-12345678-1234-1234-1234-123456789abc";
        let row = format!("accelerator, {id}, 5.6.7\n");
        assert_eq!(
            identity(&row)?,
            (hex::encode(hash_bytes(id.as_bytes())), "5.6.7".to_owned())
        );
        for bad in [
            row.repeat(2),
            row.replace("GPU-", ""),
            row.replace("5.6.7", "5..7"),
            row.replace(id, "GPU-00000000-0000-0000-0000-000000000000"),
            row.replace("12345678-", "abc-"),
        ] {
            assert!(identity(&bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn bounded_query_rejects_diagnostics_nonzero_exit_overflow_and_timeout() -> Result<()> {
        let query = |script: &str| {
            bounded(
                Command::new("/bin/sh").args(["-c", script]),
                3,
                Duration::from_millis(300),
            )
        };
        assert_eq!(query("printf abc")?, "abc");
        for script in ["printf abc >&2", "exit 1", "printf abcd", "sleep 4"] {
            assert!(query(script).is_err());
        }
        Ok(())
    }

    #[test]
    fn digest_and_tool_selection_are_exact() -> Result<()> {
        let mut snapshot = Inventory {
            tools: BTreeMap::from([("tool".into(), hex::encode([1; 32]))]),
            drivers: BTreeMap::new(),
            policy: String::new(),
            workload: String::new(),
            smi: String::new(),
            nvat: String::new(),
            nvat_library: String::new(),
            kernel: String::new(),
            device: String::new(),
            driver: String::new(),
            driver_version: String::new(),
            umoci: String::new(),
        };
        let digest = snapshot.digest();
        snapshot.workload = hex::encode([3; 32]);
        assert_ne!(snapshot.digest(), digest);
        snapshot.workload.clear();
        assert_eq!(snapshot.tool("tool")?, [1; 32]);
        assert!(snapshot.tool("../tool").is_err());
        snapshot
            .drivers
            .insert("driver".into(), hex::encode([5; 32]));
        assert_ne!(snapshot.digest(), digest);
        snapshot.tools.insert("tool".into(), "AB".repeat(32));
        assert!(snapshot.tool("tool").is_err());
        snapshot.tools.insert("tool".into(), "00".repeat(32));
        assert!(snapshot.tool("tool").is_err());
        Ok(())
    }
}
