//! Lifecycle of a single OS-owned Syd supervisor. The caller retains the
//! private device guard and controls admission, the Guest socket and leases.

use serde_json::Value;
use std::path::PathBuf;

pub struct Pins {
    pub entry: [u8; 32],
    pub syd: [u8; 32],
    pub supervisor: [u8; 32],
    pub jit_guard: [u8; 32],
    pub policy: [u8; 32],
}

/// Paths, policy and digests come from the approved host deployment.
/// The bundle builder supplies the independent pre-Syd configuration.
pub struct Launch {
    pub entry: String,
    pub runtime_dir: String,
    pub run: PathBuf,
    pub tools: PathBuf,
    pub unit: String,
    pub uid: u32,
    pub gid: u32,
    pub approved: Value,
    pub guest_log: bool,
    pub pins: Pins,
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn approved_policy(
    entry: &str,
    runtime_dir: &str,
    digest: [u8; 32],
) -> anyhow::Result<String> {
    let policy = crate::bundle::policy(entry, runtime_dir)?;
    anyhow::ensure!(
        actr_protocol::verifier::hash_bytes(policy.as_bytes()) == digest,
        "unapproved sandbox policy"
    );
    Ok(policy)
}

#[cfg(target_os = "linux")]
pub use linux::Sandbox;
#[cfg(target_os = "linux")]
pub(crate) use linux::{GuestExitPending, UnexpectedGuestExit};

#[cfg(any(target_os = "linux", test))]
mod checks {
    use actr_protocol::signed_json;
    use anyhow::{Result, ensure};
    use serde_json::{Value, json};

    pub(super) fn cgroup(unit: &str) -> Result<String> {
        ensure!(
            unit.starts_with("nahwa-")
                && (7..=128).contains(&unit.len())
                && unit.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'),
            "invalid sandbox unit"
        );
        Ok(format!("/system.slice/{unit}.service/guest"))
    }

    pub(super) fn expected(
        config: &Value,
        group: &str,
        policy: &str,
        entry: &str,
        runtime_dir: &str,
    ) -> Result<Value> {
        ensure!(
            config.pointer("/linux/cgroupsPath") == Some(&Value::String(group.to_owned()))
                && config.pointer("/process/args") == Some(&json!([entry]))
                && config.pointer("/root/readonly") == Some(&Value::Bool(true))
                && config.get("annotations").is_none()
                && policy == crate::bundle::policy(entry, runtime_dir)?
                && config.pointer("/process/env")
                    == Some(&json!(crate::bundle::environment(runtime_dir)?)),
            "invalid pre-launch OCI configuration"
        );
        let mut expected = config.clone();
        expected["annotations"] = json!({"org.exherbo.syd.config":policy});
        Ok(expected)
    }

    pub(super) fn applied(raw: &[u8], expected: &Value) -> Result<()> {
        ensure!(
            signed_json::parse(raw)? == *expected,
            "Syd configuration differs from authorized inputs"
        );
        Ok(())
    }

    pub(super) fn loopback(raw: &[u8], require_up: bool) -> Result<()> {
        let links = signed_json::parse(raw)?;
        let Some([link]) = links.as_array().map(Vec::as_slice) else {
            anyhow::bail!("expected one isolated network interface")
        };
        let Some(flags) = link["flags"].as_array() else {
            anyhow::bail!("no interface flags")
        };
        ensure!(
            link["ifname"] == "lo"
                && flags.iter().any(|s| s == "LOOPBACK")
                && (!require_up || flags.iter().any(|s| s == "UP")),
            "unexpected Guest network"
        );
        Ok(())
    }

    pub(super) fn process(status: &str, uid: u32, gid: u32) -> Result<u32> {
        let mut parent = None;
        for (key, id) in [("Uid:", uid), ("Gid:", gid)] {
            let mut fields = status.lines().filter_map(|s| s.strip_prefix(key));
            ensure!(
                fields
                    .next()
                    .is_some_and(|v| v.split_whitespace().eq([id.to_string().as_str(); 4]))
                    && fields.next().is_none(),
                "sandbox process credentials changed"
            );
        }
        for line in status.lines() {
            if let Some(raw) = line.strip_prefix("PPid:") {
                ensure!(parent.is_none(), "duplicate process parent");
                parent = Some(raw.trim().parse::<u32>()?);
            }
        }
        parent.ok_or_else(|| anyhow::anyhow!("missing process parent"))
    }

    pub(super) fn stopped(raw: &[u8]) -> Result<()> {
        ensure!(
            signed_json::parse(raw)? == json!({"code":0,"signal":null,"oom_killed":false}),
            "unclean Guest exit"
        );
        Ok(())
    }

    pub(super) fn exit_status(code: Option<i32>, signal: Option<i32>) -> Result<()> {
        ensure!(
            (code.is_some() ^ signal.is_some())
                && code.is_none_or(|v| (0..=255).contains(&v))
                && signal.is_none_or(|v| (1..=64).contains(&v)),
            "invalid Guest exit status"
        );
        Ok(())
    }

    pub(super) fn unexpected_exit(
        raw: &[u8],
        code: Option<i32>,
        signal: Option<i32>,
        oom_killed: bool,
    ) -> Result<()> {
        exit_status(code, signal)?;
        ensure!(
            signed_json::parse(raw)?
                == json!({"code":code,"signal":signal,"oom_killed":oom_killed}),
            "Guest exit event differs from its receipt"
        );
        Ok(())
    }

    pub(super) fn isolated(status: &str) -> Result<()> {
        for (field, value) in [
            ("NoNewPrivs:", "1"),
            ("Seccomp:", "2"),
            ("CapEff:", "0000000000000000"),
        ] {
            let mut entries = status.lines().filter_map(|line| line.strip_prefix(field));
            ensure!(
                entries.next().map(str::trim) == Some(value) && entries.next().is_none(),
                "Guest privilege check failed: {field}"
            );
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{Launch, checks};
    use actr_protocol::{signed_json, verifier::hash_bytes};
    use anyhow::{Context, Result, bail, ensure};
    use nahwa_gpu::device::PrivateDevices;
    use nahwa_integrity::tree::trusted_file_digest;
    use rustix::{
        event::{PollFd, PollFlags, Timespec, poll},
        fs::{Mode, OFlags, fchmod, fchown, fcntl_getfl, major, minor, open},
        process::{Gid, Pid, PidfdFlags, PidfdGetfdFlags, Uid, pidfd_getfd, pidfd_open},
    };
    use serde::Deserialize;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::{
        fs::{self, File, OpenOptions, Permissions},
        io::{BufRead, BufReader, ErrorKind, Read, Write},
        os::{
            fd::{AsRawFd, OwnedFd},
            unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, chown},
        },
        path::{Path, PathBuf},
        process::{Child, Command, ExitStatus, Stdio},
        sync::mpsc::{self, Receiver, Sender, SyncSender, TryRecvError},
        thread,
        time::{Duration, Instant},
    };

    const CONFIG_LIMIT: u64 = 1024 * 1024;
    const POLICY_LIMIT: u64 = 128 * 1024;
    const EVENT_LIMIT: u64 = 16 * 1024;
    const GUEST_LOG_LIMIT: usize = 1024 * 1024;
    const GUEST_LOG_QUEUE: usize = 64;

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(rename_all = "snake_case")]
    enum LogStream {
        Stdout,
        Stderr,
    }

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(tag = "event", rename_all = "snake_case", deny_unknown_fields)]
    enum SupervisorEvent {
        Running {
            pid: i32,
        },
        Exited {
            code: Option<i32>,
            signal: Option<i32>,
            oom_killed: bool,
        },
        Log {
            stream: LogStream,
            message: String,
        },
        LogsDropped {
            count: u64,
        },
    }

    type EventResult = std::result::Result<SupervisorEvent, String>;

    /// A terminal event from the pinned supervisor, received before teardown.
    #[derive(Debug)]
    pub(crate) struct UnexpectedGuestExit;

    /// The pinned init has exited but its terminal event is not yet available.
    #[derive(Debug)]
    pub(crate) struct GuestExitPending;

    impl std::fmt::Display for UnexpectedGuestExit {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Guest exited before teardown")
        }
    }

    impl std::error::Error for UnexpectedGuestExit {}

    impl std::fmt::Display for GuestExitPending {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Guest exit event pending")
        }
    }

    impl std::error::Error for GuestExitPending {}

    // Log writes run independently from supervision and have both queue and
    // file limits. A blocked or full log destination cannot stall lease work.
    fn log_sink(path: &Path) -> Result<SyncSender<Vec<u8>>> {
        let mut file = new_file(path, b"", 0o600)?;
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(GUEST_LOG_QUEUE);
        thread::spawn(move || {
            let mut bytes = 0;
            for line in receiver {
                if line.len() > GUEST_LOG_LIMIT - bytes {
                    continue;
                }
                if file.write_all(&line).is_err() {
                    break;
                }
                bytes += line.len();
            }
        });
        Ok(sender)
    }

    fn read_supervisor_events(
        mut reader: impl BufRead,
        logs: Option<SyncSender<Vec<u8>>>,
        events: &Sender<EventResult>,
    ) -> Result<()> {
        let mut running = false;
        loop {
            let mut line = Vec::new();
            let count = Read::by_ref(&mut reader)
                .take(EVENT_LIMIT + 1)
                .read_until(b'\n', &mut line)?;
            ensure!(
                count > 0 && count as u64 <= EVENT_LIMIT && line.last() == Some(&b'\n'),
                "incomplete or oversized supervisor event"
            );
            let event: SupervisorEvent =
                serde_json::from_value(signed_json::parse(&line[..line.len() - 1])?)?;
            match event {
                SupervisorEvent::Running { pid } if !running && pid > 0 => {
                    running = true;
                    events
                        .send(Ok(SupervisorEvent::Running { pid }))
                        .map_err(|_| anyhow::anyhow!("supervisor listener closed"))?;
                }
                SupervisorEvent::Log { stream, message } if running => {
                    let _stream = stream;
                    ensure!(message.len() <= 3 * 1024, "invalid Guest log event");
                    let sink = logs.as_ref().context("unapproved Guest log event")?;
                    let _ = sink.try_send(line);
                }
                SupervisorEvent::LogsDropped { count } if running => {
                    ensure!(count > 0, "invalid dropped-log count");
                    let sink = logs.as_ref().context("unapproved Guest log event")?;
                    let _ = sink.try_send(line);
                }
                exit @ SupervisorEvent::Exited { .. } if running => {
                    events
                        .send(Ok(exit))
                        .map_err(|_| anyhow::anyhow!("supervisor listener closed"))?;
                    return Ok(());
                }
                _ => anyhow::bail!("unexpected supervisor event order"),
            }
        }
    }

    fn sealed_image(file: &File) -> bool {
        use rustix::fs::{SealFlags, fcntl_get_seals};
        let mandatory = SealFlags::SEAL | SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE;
        fcntl_get_seals(file).is_ok_and(|mask| mask.contains(mandatory))
    }
    #[cfg(test)]
    #[test]
    fn only_a_complete_seal_is_immutable() {
        use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
        let f = File::from(memfd_create("guest-test", MemfdFlags::ALLOW_SEALING).unwrap());
        assert!(!sealed_image(&f));
        fcntl_add_seals(&f, SealFlags::SHRINK | SealFlags::GROW).unwrap();
        assert!(!sealed_image(&f));
        fcntl_add_seals(&f, SealFlags::WRITE | SealFlags::SEAL).unwrap();
        assert!(sealed_image(&f));
        assert!(!sealed_image(&tempfile::tempfile().unwrap()));
    }

    fn bounded(file: &File, limit: u64) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= limit, "oversized sandbox metadata");
        Ok(bytes)
    }

    fn metadata_file(path: &Path) -> Result<File> {
        let file = File::from(open(
            path,
            OFlags::CLOEXEC | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )?);
        let md = file.metadata()?;
        ensure!(
            md.is_file() && md.nlink() == 1,
            "unexpected bundle metadata type"
        );
        Ok(file)
    }

    fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
        bounded(&metadata_file(path)?, limit)
    }

    fn new_file(path: &Path, bytes: &[u8], mode: u32) -> Result<File> {
        let mut f = OpenOptions::new()
            .create_new(true)
            .mode(0o600)
            .write(true)
            .open(path)?;
        f.write_all(bytes)?;
        f.set_permissions(Permissions::from_mode(mode))?;
        Ok(f)
    }

    fn change(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<()> {
        chown(path, Some(uid), Some(gid))?;
        fs::set_permissions(path, Permissions::from_mode(mode))?;
        Ok(())
    }

    fn directory(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<()> {
        let m = path.symlink_metadata()?;
        ensure!(
            m.is_dir() && m.uid() == uid && m.gid() == gid && m.mode() & 0o7777 == mode,
            "unexpected ownership or permissions on {}",
            path.display()
        );
        Ok(())
    }

    fn trusted_path(path: &Path) -> Result<()> {
        let text = path.to_str().context("invalid sandbox path")?;
        ensure!(
            text.starts_with("/data/")
                && text[6..]
                    .split('/')
                    .all(|part| !matches!(part, "" | "." | "..")
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))),
            "sandbox input outside a dedicated data directory"
        );
        for ancestor in path.ancestors() {
            let m = ancestor.symlink_metadata()?;
            ensure!(
                m.uid() == 0 && m.mode() & 0o022 == 0 && !m.is_symlink(),
                "untrusted sandbox input: {}",
                ancestor.display()
            );
        }
        Ok(())
    }

    fn proc_path(pid: u32, file: &str) -> PathBuf {
        PathBuf::from(format!("/proc/{pid}/{file}"))
    }
    fn cgroup_file(cg: &str, name: &str) -> PathBuf {
        PathBuf::from(format!("/sys/fs/cgroup{cg}/{name}"))
    }
    fn check_member(pid: u32, cg: &str) -> Result<()> {
        ensure!(
            fs::read_to_string(proc_path(pid, "cgroup"))? == format!("0::{cg}\n"),
            "unexpected cgroup membership"
        );
        Ok(())
    }

    fn read_pid(path: &Path) -> Result<u32> {
        let raw = read(path, 16)?;
        let pid = std::str::from_utf8(&raw)?.parse::<u32>()?;
        ensure!(
            pid > 1 && pid.to_string().as_bytes() == raw,
            "invalid init PID"
        );
        Ok(pid)
    }

    struct Process {
        pid: u32,
        fd: OwnedFd,
    }
    impl Process {
        fn pin(pid: u32) -> Result<Self> {
            ensure!(pid > 1, "invalid process ID");
            let raw = Pid::from_raw(i32::try_from(pid)?).context("invalid process ID")?;
            let process = Self {
                pid,
                fd: pidfd_open(raw, PidfdFlags::empty())?,
            };
            process.running()?;
            Ok(process)
        }
        fn exited(&self) -> Result<bool> {
            let mut pollfds = [PollFd::new(&self.fd, PollFlags::IN)];
            poll(
                &mut pollfds,
                Some(&Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                }),
            )?;
            let flags = pollfds[0].revents();
            ensure!(
                !flags.intersects(PollFlags::ERR | PollFlags::NVAL),
                "invalid process handle"
            );
            Ok(flags.intersects(PollFlags::IN | PollFlags::HUP))
        }
        fn running(&self) -> Result<()> {
            ensure!(!self.exited()?, "sandbox process terminated");
            Ok(())
        }
        fn executable(&self, digest: [u8; 32]) -> Result<()> {
            self.executable_for(digest, None)
        }
        fn executable_for(&self, digest: [u8; 32], sealed_owner: Option<u32>) -> Result<()> {
            self.running()?;
            let mut executable = File::open(proc_path(self.pid, "exe"))?;
            let m = executable.metadata()?;
            // Syd re-executes its exact image from a sealed anonymous file.
            // Reject ordinary files owned by the sandbox, or a partial seal.
            let immutable = m.uid() == 0 && m.mode() & 0o022 == 0 && m.nlink() == 1;
            let sealed = sealed_owner.is_some_and(|uid| uid == m.uid())
                && m.nlink() == 0
                && sealed_image(&executable);
            ensure!(
                m.is_file() && (immutable || sealed) && (1..=512 << 20).contains(&m.len()),
                "untrusted live executable"
            );
            let mut h = Sha256::new();
            let size = std::io::copy(&mut (&mut executable).take(m.len() + 1), &mut h)?;
            ensure!(
                size == m.len() && h.finalize()[..] == digest,
                "live executable changed"
            );
            self.running()
        }
    }

    fn output_snapshot(process: &Process, fd: i32) -> Result<File> {
        // Obtain the access mode and device identity from one open file
        // description. Separate /proc reads can observe different descriptors.
        let descriptor = File::from(pidfd_getfd(&process.fd, fd, PidfdGetfdFlags::empty())?);
        let access = fcntl_getfl(&descriptor)? & OFlags::ACCMODE;
        let metadata = descriptor.metadata()?;
        ensure!(
            (access == OFlags::WRONLY || access == OFlags::RDWR)
                && metadata.file_type().is_char_device()
                && major(metadata.rdev()) == 1
                && minor(metadata.rdev()) == 3,
            "Guest output descriptor is not a writable null device"
        );
        Ok(descriptor)
    }

    fn same_output(process: &Process, fd: i32, snapshot: &File) -> Result<()> {
        // KCMP_FILE compares the open file descriptions, not pathnames or
        // inode numbers. The pidfd is checked around this numeric PID lookup.
        process.running()?;
        let local = i32::try_from(std::process::id())?;
        let remote = i32::try_from(process.pid)?;
        // SAFETY: kcmp consumes only integer process and descriptor values.
        // The local snapshot remains owned, and any remote change fails closed.
        let result = unsafe {
            libc::syscall(
                libc::SYS_kcmp,
                local,
                remote,
                0_i32, // KCMP_FILE
                snapshot.as_raw_fd() as libc::c_ulong,
                fd as libc::c_ulong,
            )
        };
        if result == -1 {
            return Err(std::io::Error::last_os_error()).context("compare Guest output descriptor");
        }
        ensure!(result == 0, "Guest output descriptor changed");
        process.running()
    }

    fn closed_guest_output(process: &Process) -> Result<()> {
        // This observes the current descriptors. Sandbox::live repeats the
        // check while the supervisor keeps Guest log forwarding disabled.
        process.running()?;
        let stdout = output_snapshot(process, 1)?;
        let stderr = output_snapshot(process, 2)?;
        same_output(process, 1, &stdout)?;
        same_output(process, 2, &stderr)?;
        process.running()
    }

    impl Launch {
        fn supervisor_record(&self, group: &str) -> serde_json::Value {
            let bundle = self.run.join("bundle");
            json!({
                "runtime":self.tools.join("syd-oci"), "bundle":bundle, "instance":self.unit,
                "image_lock":self.run.join("bundle/owner.lock"),
                "cgroup":format!("/sys/fs/cgroup{group}"), "guest_log":self.guest_log,
            })
        }

        fn check_supervisor_record(&self, group: &str) -> Result<()> {
            let file = metadata_file(&self.run.join("bundle/launch.json"))?;
            let metadata = file.metadata()?;
            ensure!(
                metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
                "untrusted supervisor record"
            );
            ensure!(
                signed_json::parse(&bounded(&file, 4096)?)? == self.supervisor_record(group),
                "supervisor record changed"
            );
            Ok(())
        }

        fn validate_directories(&self) -> Result<()> {
            directory(&self.run.join("trusted"), 0, self.gid, 0o750)?;
            directory(&self.run.join("volume"), 0, self.gid, 0o750)?;
            directory(&self.run.join("rootless"), self.uid, self.gid, 0o700)
        }
        fn check_tools(&self) -> Result<()> {
            for (tool, digest) in [
                ("syd-oci", self.pins.syd),
                ("actr-oci-supervisor", self.pins.supervisor),
                ("jit-guard", self.pins.jit_guard),
            ] {
                let path = self.tools.join(tool);
                ensure!(trusted_file_digest(&path, 0)? == digest, "changed {tool}");
            }
            Ok(())
        }

        fn prepare(&self, group: &str) -> Result<serde_json::Value> {
            ensure!(
                (1..u32::MAX).contains(&self.uid) && (1..u32::MAX).contains(&self.gid),
                "a dedicated unprivileged identity is required"
            );
            trusted_path(&self.run)?;
            trusted_path(&self.tools)?;
            self.validate_directories()?;
            self.check_tools()?;
            let policy = super::approved_policy(&self.entry, &self.runtime_dir, self.pins.policy)?;
            let expected = checks::expected(
                &self.approved,
                group,
                &policy,
                &self.entry,
                &self.runtime_dir,
            )?;
            let bundle = self.run.join("bundle");
            let rootfs = bundle.join("rootfs");
            let entry = rootfs.join(
                self.entry
                    .strip_prefix('/')
                    .context("relative application path")?,
            );
            trusted_path(&entry)?;
            ensure!(
                self.approved["root"]["path"].as_str() == rootfs.to_str()
                    && trusted_file_digest(&entry, 0)? == self.pins.entry,
                "wrong approved Guest entry or rootfs"
            );
            let initial = metadata_file(&bundle.join("config.json"))?;
            let owner = initial.metadata()?.uid();
            ensure!(owner == 0 || owner == self.uid, "wrong OCI config owner");
            checks::applied(&bounded(&initial, CONFIG_LIMIT)?, &self.approved)?;
            let policy_dir = self.run.join("policy/syd/oci");
            trusted_path(&policy_dir)?;
            new_file(&policy_dir.join("default.syd-3"), policy.as_bytes(), 0o644)?;
            // Prepare the supervisor's private inputs before making the bundle
            // sticky and group writable. Do not reuse state from a prior run.
            for child in ["state", "run"] {
                let target = bundle.join(child);
                fs::create_dir(&target)?;
                change(&target, self.uid, self.gid, 0o700)?;
            }
            let owner_lock = bundle.join("owner.lock");
            new_file(&owner_lock, b"", 0o644)?;
            for part in ["config", "config/syd", "config/syd/oci"] {
                let target = bundle.join(part);
                fs::create_dir(&target)?;
                fs::set_permissions(&target, Permissions::from_mode(0o755))?;
            }
            new_file(
                &bundle.join("config/syd/oci/default.syd-3"),
                policy.as_bytes(),
                0o644,
            )?;
            new_file(
                &bundle.join("launch.json"),
                &serde_json::to_vec(&self.supervisor_record(group))?,
                0o644,
            )?;
            for item in [
                "stopped",
                "init-exit",
                "init.pid",
                "guest.stdout",
                "guest.stderr",
            ] {
                ensure!(
                    bundle
                        .join(item)
                        .symlink_metadata()
                        .is_err_and(|e| e.kind() == ErrorKind::NotFound),
                    "preexisting supervisor output"
                );
            }
            fchmod(&initial, Mode::RUSR | Mode::WUSR)?;
            fchown(
                &initial,
                Some(Uid::from_raw(self.uid)),
                Some(Gid::from_raw(self.gid)),
            )?;
            change(&bundle, 0, self.gid, 0o1770)?;
            Ok(expected)
        }
    }

    fn command(path: &str) -> Command {
        let mut command = Command::new(path);
        command
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .stdin(Stdio::null());
        command
    }

    fn spawn(spec: &Launch, marker: &str, devices: &PrivateDevices) -> Result<Child> {
        let mut cmd = command("/usr/bin/systemd-run");
        cmd.args([
            "--quiet",
            "--wait",
            "--pipe",
            "--collect",
            "--expand-environment=no",
        ])
        .arg(format!("--unit={}", spec.unit))
        .arg(format!("--description={marker}"))
        .arg(format!("--uid={}", spec.uid))
        .arg(format!("--gid={}", spec.gid))
        .arg(format!("--working-directory={}", spec.run.display()));
        for p in [
            "KillMode=control-group",
            "TimeoutStopSec=12s",
            "UMask=0027",
            "Delegate=cpu memory pids",
            "DelegateSubgroup=supervisor",
            "TasksMax=1400",
            "LimitMEMLOCK=8G",
            "LimitNOFILE=65536:65536",
            "PrivateNetwork=yes",
            "SystemCallFilter=~move_pages migrate_pages set_mempolicy set_mempolicy_home_node mbind",
            "SystemCallErrorNumber=EPERM",
            "RestrictRealtime=yes",
            "LimitCORE=0",
            "CoredumpFilter=0x0",
            "NoNewPrivileges=yes",
        ] {
            cmd.args(["-p", p]);
        }
        for p in devices.properties()? {
            cmd.arg("-p").arg(p);
        }
        for var in ["HOME", "XDG_RUNTIME_DIR", "TMPDIR"] {
            cmd.arg(format!("--setenv={var}={}/rootless", spec.run.display()));
        }
        cmd.arg(format!(
            "--setenv=XDG_CONFIG_HOME={}/policy",
            spec.run.display()
        ))
        .args(["--setenv=SYD_LOG=warn", "--setenv=SYD_LOG_FD=2"]);
        // DelegateSubgroup puts the helper below the unit cgroup. The script
        // is a fixed bootstrap with positional arguments, never task text.
        cmd.args([
            "--",
            "/bin/sh",
            "-ec",
            r#"echo "+cpu +memory +pids" > "$1/cgroup.subtree_control"; shift; exec "$@""#,
            "launch",
        ])
        .arg(format!("/sys/fs/cgroup/system.slice/{}.service", spec.unit))
        .arg(spec.tools.join("jit-guard"))
        .arg(spec.tools.join("actr-oci-supervisor"))
        .arg(spec.run.join("bundle/launch.json"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(new_file(&spec.run.join("supervisor.stderr"), b"", 0o600)?);
        cmd.spawn().context("spawn systemd supervisor")
    }

    fn network(init: &Process, supervisor: &Process, initialize: bool) -> Result<u64> {
        let ns = File::open(proc_path(init.pid, "ns/net"))?;
        let id = ns.metadata()?.ino();
        ensure!(
            id != fs::metadata("/proc/self/ns/net")?.ino()
                && id != fs::metadata(proc_path(supervisor.pid, "ns/net"))?.ino(),
            "refusing shared network namespace"
        );
        // Point at the launcher's still-open fd. The child does not inherit a
        // privileged namespace handle and no launcher thread calls setns.
        let target = format!("--net=/proc/{}/fd/{}", std::process::id(), ns.as_raw_fd());
        let ip = |args: &[&str]| -> Result<Vec<u8>> {
            init.running()?;
            supervisor.running()?;
            let out = command("/usr/bin/timeout")
                .args([
                    "-k",
                    "1",
                    "3",
                    "/usr/bin/nsenter",
                    &target,
                    "--",
                    "/usr/sbin/ip",
                ])
                .args(args)
                .output()?;
            ensure!(
                out.status.success() && out.stdout.len() <= 65536,
                "network namespace inspection failed"
            );
            Ok(out.stdout)
        };
        if initialize {
            checks::loopback(&ip(&["-j", "link", "show"])?, false)?;
            ip(&["link", "set", "dev", "lo", "up"])?;
        }
        checks::loopback(&ip(&["-j", "link", "show"])?, true)?;
        ensure!(
            id == fs::metadata(proc_path(init.pid, "ns/net"))?.ino(),
            "Guest changed network"
        );
        Ok(id)
    }

    fn member(pid: u32, spec: &Launch, group: &str) -> Result<u32> {
        check_member(pid, group)?;
        checks::process(
            &fs::read_to_string(proc_path(pid, "status"))?,
            spec.uid,
            spec.gid,
        )
    }

    struct Running {
        init: Process,
        supervisor: Process,
        network: u64,
    }
    struct Writer {
        process: Process,
        namespaces: [u64; 6],
        config: [u8; 32],
    }

    fn namespaces(writer: u32, supervisor: u32) -> Result<[u64; 6]> {
        let mut ids = [0; 6];
        for (id, ns) in ids
            .iter_mut()
            .zip(["user", "mnt", "net", "pid", "ipc", "uts"])
        {
            let path = format!("ns/{ns}");
            *id = fs::metadata(proc_path(writer, &path))?.ino();
            ensure!(
                *id != fs::metadata(proc_path(supervisor, &path))?.ino()
                    && *id != fs::metadata(proc_path(std::process::id(), &path))?.ino(),
                "shared Guest namespace: {ns}"
            );
        }
        Ok(ids)
    }

    /// Keep this guard, its IO pipe and the device guard until shutdown.
    /// Only a successful explicit shutdown can contribute to a clean lease.
    pub struct Sandbox {
        spec: Launch,
        group: String,
        expected: serde_json::Value,
        marker: String,
        client: Child,
        events: Receiver<EventResult>,
        terminal: Option<SupervisorEvent>,
        running: Option<Running>,
        writer: Option<Writer>,
        closed: bool,
    }

    impl Sandbox {
        fn event(&mut self) -> Result<()> {
            let event = match self.events.try_recv() {
                Ok(event) => Some(event),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => {
                    bail!("supervisor event stream closed")
                }
            };
            match event {
                Some(Ok(exit @ SupervisorEvent::Exited { code, signal, .. })) => {
                    checks::exit_status(code, signal)?;
                    self.terminal = Some(exit);
                    Err(UnexpectedGuestExit.into())
                }
                Some(Ok(_)) => bail!("unexpected supervisor lifecycle event"),
                Some(Err(error)) => bail!("invalid supervisor event: {error}"),
                None => Ok(()),
            }
        }

        /// Probe only the pinned init's terminal event. Pipe or health errors
        /// alone do not identify an unexpected Guest exit.
        pub(crate) fn probe_exit(&mut self) -> Result<()> {
            self.event()?;
            let active = self.running.as_ref().context("missing supervisor")?;
            let writer_exited = match &self.writer {
                Some(writer) => writer.process.exited()?,
                None => false,
            };
            if active.init.exited()? || writer_exited {
                return Err(GuestExitPending.into());
            }
            Ok(())
        }

        pub fn start(spec: Launch, devices: &PrivateDevices) -> Result<Self> {
            let group = checks::cgroup(&spec.unit)?;
            let expected = spec.prepare(&group)?;
            let mut nonce = [0; 16];
            File::open("/dev/urandom")?.read_exact(&mut nonce)?;
            let marker = format!("nahwa-{}", hex::encode(nonce));
            let logs = if spec.guest_log {
                Some(log_sink(&spec.run.join("guest.log"))?)
            } else {
                None
            };
            let mut client = spawn(&spec, &marker, devices)?;
            let output = client.stdout.take().context("missing supervisor output")?;
            let (sender, events) = mpsc::channel();
            thread::spawn(move || {
                if let Err(error) = read_supervisor_events(BufReader::new(output), logs, &sender) {
                    let _ = sender.send(Err(error.to_string()));
                }
            });
            let mut guard = Self {
                spec,
                group,
                expected,
                marker,
                client,
                events,
                terminal: None,
                running: None,
                writer: None,
                closed: false,
            };
            guard.bootstrap()?;
            Ok(guard)
        }

        fn bootstrap(&mut self) -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(20);
            loop {
                ensure!(
                    self.client.try_wait()?.is_none(),
                    "supervisor stopped during startup"
                );
                match self.events.recv_timeout(Duration::from_millis(25)) {
                    Ok(Ok(SupervisorEvent::Running { pid: reported })) => {
                        let pid = read_pid(&self.spec.run.join("bundle/init.pid"))?;
                        ensure!(
                            i32::try_from(pid)? == reported,
                            "mismatched supervisor startup"
                        );
                        let init = Process::pin(pid)?;
                        member(pid, &self.spec, &self.group)?;
                        let parent_group =
                            format!("/system.slice/{}.service/supervisor", self.spec.unit);
                        let pids = fs::read_to_string(cgroup_file(&parent_group, "cgroup.procs"))?;
                        let mut pids = pids.split_whitespace();
                        let supervisor =
                            Process::pin(pids.next().context("no live supervisor")?.parse()?)?;
                        ensure!(pids.next().is_none(), "multiple supervisors");
                        member(supervisor.pid, &self.spec, &parent_group)?;
                        supervisor.executable(self.spec.pins.supervisor)?;
                        let network = network(&init, &supervisor, true)?;
                        self.running = Some(Running {
                            init,
                            supervisor,
                            network,
                        });
                        return Ok(());
                    }
                    Ok(Ok(_)) => anyhow::bail!("unexpected supervisor startup event"),
                    Ok(Err(error)) => anyhow::bail!("invalid supervisor event: {error}"),
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        anyhow::bail!("supervisor event stream closed")
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
                ensure!(Instant::now() < deadline, "supervisor startup timed out");
            }
        }

        /// Attach only the authenticated writer of the Guest hello and its
        /// kernel-reported socket opener. Syd may proxy the initial connect.
        pub fn bind(&mut self, pid: u32, opener: u32, devices: &PrivateDevices) -> Result<()> {
            ensure!(
                !self.closed && self.writer.is_none(),
                "sandbox already bound or closed"
            );
            let running = self.running.as_ref().context("missing supervisor")?;
            ensure!(
                running.init.pid == opener,
                "socket opener differs from Syd init"
            );
            let process = Process::pin(pid)?;
            let path = self.spec.run.join("bundle/config.json");
            let file = metadata_file(&path)?;
            // Syd annotates config.json during create. Remove write access
            // before checking the applied bytes and pinning their digest.
            fchown(&file, Some(Uid::ROOT), Some(Gid::ROOT))?;
            fchmod(&file, Mode::RUSR)?;
            let raw = bounded(&file, CONFIG_LIMIT)?;
            checks::applied(&raw, &self.expected)?;
            self.writer = Some(Writer {
                process,
                namespaces: namespaces(pid, running.supervisor.pid)?,
                config: hash_bytes(&raw),
            });
            self.live(devices)
        }

        pub fn pid(&self) -> u32 {
            self.writer.as_ref().map_or(0, |w| w.process.pid)
        }
        pub fn network(&self) -> u64 {
            self.running.as_ref().map_or(0, |r| r.network)
        }
        /// Policy committed by the launcher after the exact profile and live
        /// namespace have both been checked.
        pub fn closed_network_policy(&self) -> Result<[u8; 32]> {
            let active = self.running.as_ref().context("missing supervisor")?;
            ensure!(
                network(&active.init, &active.supervisor, false)? == active.network,
                "Guest network namespace changed"
            );
            Ok(self.spec.pins.policy)
        }

        pub fn guest_log_capture(&self) -> Result<bool> {
            self.checked_guest_log_capture()
        }

        fn checked_guest_log_capture(&self) -> Result<bool> {
            ensure!(!self.closed, "sandbox already closed");
            let active = self.running.as_ref().context("missing supervisor")?;
            let writer = self.writer.as_ref().context("unauthenticated Guest")?;
            active.supervisor.running()?;
            active.init.running()?;
            self.spec.check_supervisor_record(&self.group)?;
            if !self.spec.guest_log {
                closed_guest_output(&writer.process)?;
            }
            active.supervisor.running()?;
            Ok(self.spec.guest_log)
        }

        pub fn cgroup(&self) -> &str {
            &self.group
        }

        pub fn live(&mut self, devices: &PrivateDevices) -> Result<()> {
            self.probe_exit()?;
            ensure!(
                !self.closed && self.client.try_wait()?.is_none(),
                "supervisor unavailable"
            );
            let writer = self.writer.as_ref().context("unauthenticated Guest")?;
            let active = self.running.as_ref().context("missing supervisor")?;
            let bundle = self.spec.run.join("bundle");
            let init = active.init.pid;
            ensure!(
                read_pid(&bundle.join("init.pid"))? == init,
                "Syd init changed"
            );
            active.supervisor.executable(self.spec.pins.supervisor)?;
            member(
                active.supervisor.pid,
                &self.spec,
                &format!("/system.slice/{}.service/supervisor", self.spec.unit),
            )?;
            active.init.running()?;
            if self.pid() != init {
                active
                    .init
                    .executable_for(self.spec.pins.syd, Some(self.spec.uid))
                    .context("verify sealed sandbox init")?;
            }
            let mut ancestor = self.pid();
            for _ in 0..64 {
                let parent = member(ancestor, &self.spec, &self.group)?;
                if ancestor == init {
                    break;
                }
                ensure!(
                    parent > 1 && parent != ancestor,
                    "Guest does not descend from container init"
                );
                ancestor = parent;
            }
            ensure!(ancestor == init, "invalid Guest ancestry");
            writer
                .process
                .executable(self.spec.pins.entry)
                .context("verify live Guest executable")?;
            self.checked_guest_log_capture()?;
            checks::isolated(&fs::read_to_string(proc_path(self.pid(), "status"))?)?;
            ensure!(
                writer.namespaces == namespaces(self.pid(), active.supervisor.pid)?,
                "Guest namespace identity changed"
            );
            devices.check_process(self.pid(), &self.group, active.network)?;
            self.closed_network_policy()?;
            self.spec.validate_directories()?;
            let config = metadata_file(&bundle.join("config.json"))?;
            ensure!(
                config.metadata()?.uid() == 0
                    && config.metadata()?.mode() & 0o7777 == 0o400
                    && hash_bytes(&bounded(&config, CONFIG_LIMIT)?) == writer.config,
                "applied OCI config changed"
            );
            for path in [
                self.spec.run.join("policy/syd/oci/default.syd-3"),
                bundle.join("config/syd/oci/default.syd-3"),
            ] {
                ensure!(
                    hash_bytes(&read(&path, POLICY_LIMIT)?) == self.spec.pins.policy,
                    "applied Syd policy changed"
                );
            }
            active.init.running()?;
            active.supervisor.running()?;
            writer.process.running()
        }

        fn wait(&mut self, seconds: u64) -> Result<Option<ExitStatus>> {
            let limit = Instant::now() + Duration::from_secs(seconds);
            while Instant::now() < limit {
                if let Some(status) = self.client.try_wait()? {
                    return Ok(Some(status));
                }
                thread::sleep(Duration::from_millis(50));
            }
            Ok(self.client.try_wait()?)
        }

        fn stop_owned(&self) -> Result<()> {
            // Never stop another launch that reused a collected unit name.
            let unit = format!("{}.service", self.spec.unit);
            let out = command("/usr/bin/timeout")
                .args([
                    "5",
                    "/usr/bin/systemctl",
                    "show",
                    "--value",
                    "--property=Description",
                    &unit,
                ])
                .output()?;
            ensure!(
                out.status.success() && out.stdout == format!("{}\n", self.marker).as_bytes(),
                "unverified supervisor unit"
            );
            let stop = command("/usr/bin/timeout")
                .args(["18", "/usr/bin/systemctl", "stop", &unit])
                .status()?;
            ensure!(stop.success(), "failed to stop supervisor unit");
            Ok(())
        }

        fn finish(&mut self, grace: bool) -> Result<()> {
            let early = if grace { self.wait(10)? } else { None };
            // EOF transfers teardown to the OS subreaper, including orphaned
            // Guest processes. The systemd unit is the last-resort fence.
            drop(self.client.stdin.take());
            let status = match early {
                Some(status) => status,
                None => match self.wait(18)? {
                    Some(status) => status,
                    None => {
                        let result = self.stop_owned();
                        if self.wait(3)?.is_none() {
                            let _ = self.client.kill();
                            let _ = self.client.wait();
                        }
                        result?;
                        bail!("supervisor cleanup timed out");
                    }
                },
            };
            ensure!(status.success(), "supervisor exit was unsuccessful");
            let active = self.running.as_ref().context("missing supervisor state")?;
            ensure!(
                active.supervisor.exited()? && active.init.exited()?,
                "sandbox process still alive"
            );
            if let Some(w) = &self.writer {
                ensure!(w.process.exited()?, "Guest still alive");
            }
            let group = format!("/system.slice/{}.service", self.spec.unit);
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match fs::read_to_string(cgroup_file(&group, "cgroup.events")) {
                    Err(e) if e.kind() == ErrorKind::NotFound => break,
                    Ok(s) if s.lines().any(|l| l == "populated 0") => break,
                    Ok(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
                    _ => bail!("cannot confirm drained supervisor cgroup"),
                }
            }
            let bundle = self.spec.run.join("bundle");
            ensure!(
                read(&bundle.join("stopped"), 1)?.is_empty(),
                "invalid supervisor stopped marker"
            );
            let raw = read(&bundle.join("init-exit"), 2048)?;
            let unexpected = self.terminal.is_some();
            let event = match self.terminal.take() {
                Some(event) => event,
                None => self
                    .events
                    .recv_timeout(Duration::from_secs(3))
                    .context("missing supervisor exit event")?
                    .map_err(|error| anyhow::anyhow!("invalid supervisor event: {error}"))?,
            };
            match event {
                SupervisorEvent::Exited {
                    code,
                    signal,
                    oom_killed,
                } if unexpected => {
                    checks::unexpected_exit(&raw, code, signal, oom_killed)?;
                }
                SupervisorEvent::Exited {
                    code: Some(0),
                    signal: None,
                    oom_killed: false,
                } => {
                    checks::stopped(&raw)?;
                }
                _ => bail!("missing verified supervisor exit"),
            }
            Ok(())
        }

        /// Call after revoking the Guest session and requesting a clean exit.
        pub fn shutdown(&mut self, graceful: bool) -> Result<()> {
            ensure!(!self.closed, "sandbox already closed");
            self.closed = true;
            self.finish(graceful)
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            if !self.closed {
                let _ = self.finish(false);
            }
        }
    }

    #[cfg(test)]
    mod supervisor_tests {
        use super::*;
        use std::io::Cursor;

        const START: &str = "{\"event\":\"running\",\"pid\":43}\n";
        const OUTPUT: &str =
            "{\"event\":\"log\",\"stream\":\"stdout\",\"message\":\"diagnostic\"}\n";
        const EXIT: &str =
            "{\"event\":\"exited\",\"code\":0,\"signal\":null,\"oom_killed\":false}\n";

        #[test]
        fn unauthorized_log_events_are_rejected() {
            let (send, receive) = mpsc::channel();
            let input = format!("{START}{OUTPUT}{EXIT}");
            assert!(read_supervisor_events(Cursor::new(input), None, &send).is_err());
            assert_eq!(
                receive.try_recv().unwrap().unwrap(),
                SupervisorEvent::Running { pid: 43 }
            );
            assert!(receive.try_recv().is_err());
        }

        #[test]
        fn authorized_logs_are_bounded_without_losing_lifecycle_events() -> Result<()> {
            let (send, receive) = mpsc::channel();
            let (log_send, log_receive) = mpsc::sync_channel(1);
            let input = format!("{START}{}{EXIT}", OUTPUT.repeat(5));
            read_supervisor_events(Cursor::new(input), Some(log_send), &send)?;
            assert_eq!(
                receive.try_recv().unwrap().unwrap(),
                SupervisorEvent::Running { pid: 43 }
            );
            assert_eq!(
                receive.try_recv().unwrap().unwrap(),
                SupervisorEvent::Exited {
                    code: Some(0),
                    signal: None,
                    oom_killed: false,
                }
            );
            assert_eq!(log_receive.try_recv().unwrap(), OUTPUT.as_bytes());
            assert!(log_receive.try_recv().is_err());
            Ok(())
        }

        #[test]
        fn malformed_or_oversized_supervisor_output_fails_closed() {
            for input in [
                format!("{OUTPUT}{EXIT}"),
                format!("{START}{{\"event\":\"running\",\"pid\":44}}\n"),
                format!("{START}{}\n", "x".repeat(EVENT_LIMIT as usize)),
                format!("{START}{{\"event\":\"exited\""),
            ] {
                let (send, _receive) = mpsc::channel();
                assert!(read_supervisor_events(Cursor::new(input), None, &send).is_err());
            }
        }

        fn writable_null() -> Result<File> {
            Ok(OpenOptions::new().write(true).open("/dev/null")?)
        }

        fn inspect_output(stdout: Stdio, stderr: Stdio) -> Result<()> {
            let mut child = Command::new("/bin/sleep")
                .arg("10")
                .stdout(stdout)
                .stderr(stderr)
                .spawn()?;
            let result = Process::pin(child.id()).and_then(|process| closed_guest_output(&process));
            child.kill()?;
            child.wait()?;
            result
        }

        #[test]
        fn guest_descriptors_require_writable_kernel_null_devices() -> Result<()> {
            let null = writable_null()?;
            let read_write_null = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/null")?;
            inspect_output(null.into(), read_write_null.into())?;

            for bad_fd in [1, 2] {
                let readonly = File::open("/dev/null")?;
                let good = writable_null()?;
                let result = if bad_fd == 1 {
                    inspect_output(readonly.into(), good.into())
                } else {
                    inspect_output(good.into(), readonly.into())
                };
                assert!(result.is_err());

                let other_device = OpenOptions::new().write(true).open("/dev/zero")?;
                let good = writable_null()?;
                let result = if bad_fd == 1 {
                    inspect_output(other_device.into(), good.into())
                } else {
                    inspect_output(good.into(), other_device.into())
                };
                assert!(result.is_err());

                let regular = tempfile::tempfile()?;
                let good = writable_null()?;
                let result = if bad_fd == 1 {
                    inspect_output(regular.into(), good.into())
                } else {
                    inspect_output(good.into(), regular.into())
                };
                assert!(result.is_err());

                let good = writable_null()?;
                let result = if bad_fd == 1 {
                    inspect_output(Stdio::piped(), good.into())
                } else {
                    inspect_output(good.into(), Stdio::piped())
                };
                assert!(result.is_err());

                let (socket, _peer) = std::os::unix::net::UnixStream::pair()?;
                let socket = Stdio::from(OwnedFd::from(socket));
                let good = writable_null()?;
                let result = if bad_fd == 1 {
                    inspect_output(socket, good.into())
                } else {
                    inspect_output(good.into(), socket)
                };
                assert!(result.is_err());
            }
            Ok(())
        }

        #[test]
        fn replaced_guest_output_is_detected_even_for_a_new_null_description() -> Result<()> {
            let temp = tempfile::tempdir()?;
            let marker = temp.path().join("replaced");
            let mut child = Command::new("/bin/sh")
                .args([
                    "-c",
                    r#"IFS= read -r _; exec 1>/dev/null; : > "$1"; IFS= read -r _"#,
                    "sh",
                ])
                .arg(&marker)
                .stdin(Stdio::piped())
                .stdout(writable_null()?)
                .stderr(writable_null()?)
                .spawn()?;
            let result = (|| -> Result<()> {
                let process = Process::pin(child.id())?;
                let original = output_snapshot(&process, 1)?;
                same_output(&process, 1, &original)?;
                writeln!(
                    child.stdin.as_mut().context("missing child input")?,
                    "replace"
                )?;
                let deadline = Instant::now() + Duration::from_secs(5);
                while !marker.exists() {
                    ensure!(
                        Instant::now() < deadline,
                        "descriptor replacement timed out"
                    );
                    process.running()?;
                    thread::sleep(Duration::from_millis(5));
                }
                assert!(same_output(&process, 1, &original).is_err());
                Ok(())
            })();
            child.kill()?;
            child.wait()?;
            result
        }

        #[test]
        fn terminated_guest_cannot_supply_output_evidence() -> Result<()> {
            let mut child = Command::new("/bin/sleep")
                .arg("10")
                .stdout(writable_null()?)
                .stderr(writable_null()?)
                .spawn()?;
            let process = Process::pin(child.id())?;
            child.kill()?;
            child.wait()?;
            assert!(closed_guest_output(&process).is_err());
            Ok(())
        }

        #[test]
        fn closed_output_descriptor_fails_closed() -> Result<()> {
            let temp = tempfile::tempdir()?;
            let marker = temp.path().join("closed");
            let mut child = Command::new("/bin/sh")
                .args(["-c", r#"exec 1>&-; : > "$1"; exec /bin/sleep 10"#, "sh"])
                .arg(&marker)
                .stdout(writable_null()?)
                .stderr(writable_null()?)
                .spawn()?;
            let result = (|| -> Result<()> {
                let process = Process::pin(child.id())?;
                let deadline = Instant::now() + Duration::from_secs(5);
                while !marker.exists() {
                    ensure!(Instant::now() < deadline, "descriptor close timed out");
                    process.running()?;
                    thread::sleep(Duration::from_millis(5));
                }
                assert!(closed_guest_output(&process).is_err());
                Ok(())
            })();
            child.kill()?;
            child.wait()?;
            result
        }
    }
}

#[cfg(test)]
mod tests {
    use super::checks::*;
    use serde_json::json;

    #[test]
    fn confine_unit_to_one_guest_cgroup() {
        assert_eq!(
            cgroup("nahwa-q4-123").unwrap(),
            "/system.slice/nahwa-q4-123.service/guest"
        );
        for s in [
            "systemd",
            "nahwa-",
            "nahwa-../../init",
            "nahwa-a.service",
            "nahwa-%i",
            "nahwa-\\x00",
            "nahwa-$$",
            "nahwa-x@a",
        ] {
            assert!(cgroup(s).is_err());
        }
    }

    #[test]
    fn only_exact_syd_annotation_is_added() {
        let cg = cgroup("nahwa-test").unwrap();
        let entry = "/app/service";
        let runtime = "/opt/engine";
        let policy = crate::bundle::policy(entry, runtime).unwrap();
        let config = json!({"root":{"readonly":true},"process":{"args":[entry],"env":crate::bundle::environment(runtime).unwrap()},"linux":{"cgroupsPath":cg}});
        let allowed = expected(&config, &cg, &policy, entry, runtime).unwrap();
        applied(&serde_json::to_vec(&allowed).unwrap(), &allowed).unwrap();
        assert!(expected(&allowed, &cg, &policy, entry, runtime).is_err());
        assert!(expected(&config, &cg, "lock:off\n", entry, runtime).is_err());
        assert!(expected(&config, "/other", &policy, entry, runtime).is_err());
        let alternate = crate::bundle::policy("/app/other", runtime).unwrap();
        assert!(expected(&config, &cg, &alternate, entry, runtime).is_err());
        assert!(expected(&config, &cg, &policy, "/app/other", runtime).is_err());
        assert!(
            expected(
                &config,
                &cg,
                &policy.replace("/app/service", "/app/*"),
                entry,
                runtime
            )
            .is_err()
        );
        assert!(expected(&config, &cg, &policy, entry, "/opt/different").is_err());
        let mut injected = config.clone();
        injected["process"]["env"] = json!(["LD_LIBRARY_PATH=/tmp"]);
        assert!(expected(&injected, &cg, &policy, entry, runtime).is_err());
        for injected in [
            "LD_PRELOAD=/tmp/payload.so",
            "LD_LIBRARY_PATH=relative:/run/driver",
            "LD_LIBRARY_PATH=/usr/lib:/run/driver",
        ] {
            let mut extra = config.clone();
            extra["process"]["env"]
                .as_array_mut()
                .unwrap()
                .push(json!(injected));
            assert!(expected(&extra, &cg, &policy, entry, runtime).is_err());
        }
        for name in [
            "XDG_CACHE_HOME",
            "CUDA_CACHE_PATH",
            "TRITON_CACHE_DIR",
            "TORCHINDUCTOR_CACHE_DIR",
            "VLLM_CACHE_ROOT",
        ] {
            for destination in ["/data/cache", "/run/cache", "/tmp/../data/cache"] {
                let mut changed = config.clone();
                let env = changed["process"]["env"].as_array_mut().unwrap();
                let assignment = env
                    .iter_mut()
                    .find(|item| {
                        item.as_str()
                            .is_some_and(|item| item.starts_with(&format!("{name}=")))
                    })
                    .unwrap();
                *assignment = json!(format!("{name}={destination}"));
                assert!(expected(&changed, &cg, &policy, entry, runtime).is_err());

                let mut duplicate = config.clone();
                duplicate["process"]["env"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(format!("{name}={destination}")));
                assert!(expected(&duplicate, &cg, &policy, entry, runtime).is_err());
            }
        }
        let mut changed = allowed.clone();
        changed["annotations"]["org.exherbo.syd.config"] = json!("lock:on");
        assert!(applied(&serde_json::to_vec(&changed).unwrap(), &allowed).is_err());
        changed = allowed.clone();
        changed["linux"]["devices"] = json!([]);
        assert!(applied(&serde_json::to_vec(&changed).unwrap(), &allowed).is_err());
        assert!(applied(br#"{"x":0,"x":1}"#, &json!({"x":1})).is_err());
    }

    #[test]
    fn applied_config_cannot_widen_network_mounts_or_logging_environment() {
        let group = cgroup("nahwa-test").unwrap();
        let entry = "/app/service";
        let runtime = "/opt/engine";
        let policy = crate::bundle::policy(entry, runtime).unwrap();
        let config = json!({
            "root": {"readonly": true},
            "process": {
                "args": [entry],
                "env": crate::bundle::environment(runtime).unwrap(),
                "terminal": false,
            },
            "linux": {
                "cgroupsPath": group,
                "namespaces": [{"type":"network"}, {"type":"mount"}],
            },
            "mounts": [{
                "type":"bind", "source":"/data/authorized/model", "destination":"/data",
                "options":["rbind", "ro", "nosuid", "nodev"],
            }],
        });
        let authorized = expected(&config, &group, &policy, entry, runtime).unwrap();
        applied(&serde_json::to_vec(&authorized).unwrap(), &authorized).unwrap();

        let mut changes = Vec::new();
        let mut changed = authorized.clone();
        changed["linux"]["namespaces"] = json!([{"type":"mount"}]);
        changes.push(changed);
        let mut changed = authorized.clone();
        changed["mounts"][0]["options"] = json!(["rbind", "rw"]);
        changes.push(changed);
        let mut changed = authorized.clone();
        changed["mounts"].as_array_mut().unwrap().push(json!({
            "type":"bind", "source":"/", "destination":"/host", "options":["rbind", "ro"]
        }));
        changes.push(changed);
        let mut changed = authorized.clone();
        changed["process"]["env"]
            .as_array_mut()
            .unwrap()
            .push(json!("SYD_LOG=trace"));
        changes.push(changed);
        let mut changed = authorized.clone();
        changed["process"]["terminal"] = json!(true);
        changes.push(changed);
        let mut changed = authorized.clone();
        changed["annotations"]["org.exherbo.syd.config"] =
            json!(format!("{policy}allow/net/connect+203.0.113.2/32!443\n"));
        changes.push(changed);

        for changed in changes {
            assert!(applied(&serde_json::to_vec(&changed).unwrap(), &authorized).is_err());
        }
    }

    #[test]
    fn only_loopback_and_no_other_link() {
        let lo = br#"[{"ifname":"lo","flags":["LOOPBACK","UP"]}]"#;
        let down = br#"[{"ifname":"lo","flags":["LOOPBACK"]}]"#;
        loopback(lo, true).unwrap();
        loopback(down, false).unwrap();
        assert!(loopback(down, true).is_err());
        for raw in [
            r#"[]"#,
            r#"[{"ifname":"eth0","flags":["LOOPBACK","UP"]}]"#,
            r#"[{"ifname":"lo","flags":["LOOPBACK","UP"]},{"ifname":"eth0"}]"#,
            r#"[{"ifname":"lo","flags":["UP"]}]"#,
            r#"[{"ifname":"eth0","ifname":"lo","flags":["LOOPBACK","UP"]}]"#,
        ] {
            assert!(loopback(raw.as_bytes(), false).is_err());
        }
    }

    #[test]
    fn require_all_process_credentials_and_unique_parent() {
        let status = "Uid:\t995 995 995 995\nGid:\t970 970 970 970\nPPid:\t777\n";
        assert_eq!(process(status, 995, 970).unwrap(), 777);
        assert!(process(&status.replace("995 995", "995 0"), 995, 970).is_err());
        assert!(process(status, 995, 971).is_err());
        assert!(process(&format!("{status}PPid: 1\n"), 995, 970).is_err());
    }

    #[test]
    fn guest_privileges_require_seccomp_and_empty_capabilities() {
        let status = "NoNewPrivs:\t1\nSeccomp:\t2\nCapEff:\t0000000000000000\n";
        isolated(status).unwrap();
        assert!(isolated(&status.replace("0000", "0001")).is_err());
        assert!(isolated(&status.replace("Seccomp:\t2", "Seccomp:\t0")).is_err());
        assert!(isolated(&format!("{status}NoNewPrivs:\t1\n")).is_err());
    }

    #[test]
    fn a_stop_marker_cannot_hide_a_failed_exit() {
        stopped(br#"{"signal":null,"code":0,"oom_killed":false}"#).unwrap();
        for raw in [
            r#"{"signal":null,"code":0,"oom_killed":true}"#,
            r#"{"signal":9,"code":null,"oom_killed":false}"#,
            r#"{"signal":null,"code":1,"oom_killed":false}"#,
            r#"{"signal":null,"code":0,"code":0,"oom_killed":false}"#,
        ] {
            assert!(stopped(raw.as_bytes()).is_err());
        }
    }

    #[test]
    fn unexpected_exit_requires_the_exact_supervisor_receipt() {
        let killed = br#"{"signal":9,"code":null,"oom_killed":false}"#;
        unexpected_exit(killed, None, Some(9), false).unwrap();
        assert!(unexpected_exit(killed, None, Some(15), false).is_err());
        assert!(unexpected_exit(killed, None, Some(9), true).is_err());
        assert!(unexpected_exit(killed, Some(0), Some(9), false).is_err());
        assert!(unexpected_exit(killed, None, None, false).is_err());
        assert!(
            unexpected_exit(
                br#"{"signal":9,"signal":9,"code":null,"oom_killed":false}"#,
                None,
                Some(9),
                false
            )
            .is_err()
        );
    }
}
