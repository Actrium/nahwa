//! The only programs the broker invokes are systemd tools and its own
//! root-owned executable. Never authorize based on systemctl state alone.
use super::{Ready, Ticket, files};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::Path,
    process::{ExitStatus, Stdio},
    time::Duration,
};
use tokio::{io::AsyncReadExt, process::Command, time::timeout};
use uuid::Uuid;

const AGENT: &str = "actr-asp-agent.service";
const SYSTEMCTL: &str = "/usr/bin/systemctl";

fn name(service: Uuid) -> String {
    format!("asp-workload@{service}.service")
}

async fn run(mut cmd: Command, seconds: u64) -> Result<(ExitStatus, String)> {
    timeout(Duration::from_secs(seconds), async {
        let mut child = cmd
            .env_clear()
            .env("PATH", "/usr/bin:/usr/sbin:/bin")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let mut out = String::new();
        child
            .stdout
            .take()
            .context("no systemd output")?
            .take(8193)
            .read_to_string(&mut out)
            .await?;
        ensure!(out.len() <= 8192, "oversized systemd output");
        Ok((child.wait().await?, out))
    })
    .await?
}

pub(super) struct Agent {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

fn same_binary(proc: &Path, path: &Path) -> Result<()> {
    files::check_executable(path)?;
    let running = fs::metadata(proc.join("exe"))?;
    let expected = fs::metadata(path)?;
    ensure!(
        running.dev() == expected.dev() && running.ino() == expected.ino(),
        "unexpected service executable"
    );
    Ok(())
}

pub(super) async fn agent(root: &Path) -> Result<Agent> {
    let mut cmd = Command::new(SYSTEMCTL);
    cmd.args(["--system", "show", AGENT, "--value", "--property=MainPID"]);
    let (status, raw) = run(cmd, 4).await?;
    let pid = raw.trim().parse::<u32>()?;
    ensure!(status.success() && pid > 1, "inactive Agent");
    let proc = Path::new("/proc").join(pid.to_string());
    same_binary(&proc, &root.join("tools/agent/actr"))?;
    let md = proc.metadata()?;
    ensure!(
        md.uid() > 0
            && md.gid() > 0
            && fs::read_to_string(proc.join("cgroup"))? == format!("0::/system.slice/{AGENT}\n"),
        "unexpected Agent identity"
    );
    Ok(Agent {
        pid,
        uid: md.uid(),
        gid: md.gid(),
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct State {
    pub pid: u32,
    active: String,
    sub: String,
    status: String,
    cgroup: String,
    invocation: String,
}

impl State {
    pub(super) fn parse(raw: &str, service: Uuid) -> Result<Self> {
        let mut entries = BTreeMap::new();
        for line in raw.lines().filter(|l| !l.is_empty()) {
            let (k, v) = line.split_once('=').context("invalid systemd property")?;
            ensure!(entries.insert(k, v).is_none(), "duplicate unit property");
        }
        let field = |k: &str| entries.get(k).copied().context("missing systemd property");
        ensure!(field("Id")? == name(service), "unrelated systemd unit");
        let active = field("ActiveState")?;
        let sub = field("SubState")?;
        ensure!(
            [active, sub].into_iter().all(|s| !s.is_empty()
                && s.len() <= 64
                && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')),
            "invalid unit state"
        );
        let pid = field("MainPID")?.parse::<u32>()?;
        let load = field("LoadState")?;
        ensure!(
            load == "loaded" || (load == "not-found" && pid == 0 && active == "inactive"),
            "unexpected systemd load state"
        );
        Ok(Self {
            active: active.to_owned(),
            sub: sub.to_owned(),
            pid,
            status: field("StatusText")?.to_owned(),
            cgroup: field("ControlGroup")?.to_owned(),
            invocation: field("InvocationID")?.to_owned(),
        })
    }

    pub(super) fn running(&self) -> bool {
        self.active == "active" && self.sub == "running" && self.pid > 1
    }

    pub(super) fn starting(&self) -> bool {
        self.active == "activating"
    }

    pub(super) fn live(&self) -> bool {
        self.pid > 0 || !matches!(self.active.as_str(), "inactive" | "failed")
    }

    pub(super) fn validate(&self, t: &Ticket, n: &Ready) -> Result<()> {
        check_notice(t, n)?;
        ensure!(
            self.running()
                && self.status == t.status()
                && self.pid == n.pid
                && self.invocation == n.invocation,
            "stale systemd readiness"
        );
        Ok(())
    }

    pub(super) fn display(&self, service: Uuid, list: bool, trusted: bool) -> String {
        if list && !self.live() {
            return String::new();
        }
        let id = if list {
            format!("Id={}\n", name(service))
        } else {
            String::new()
        };
        let active = &self.active;
        let sub = &self.sub;
        let status = if self.running() && trusted {
            self.status.as_str()
        } else {
            ""
        };
        format!(
            "{id}ActiveState={active}\nSubState={sub}\nMainPID={}\nStatusText={status}\n",
            self.pid
        )
    }
}

pub(super) fn check_notice(t: &Ticket, n: &Ready) -> Result<()> {
    ensure!(
        n.ticket == *t
            && n.pid > 1
            && n.invocation.len() == 32
            && n.invocation
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && n.invocation.bytes().any(|b| b != b'0'),
        "invalid VM invocation"
    );
    ensure!(
        n.id.len() <= 255
            && actr_protocol::verifier::canonical_actr_id(&n.id)
                .map_err(anyhow::Error::msg)?
                .realm
                == t.realm,
        "wrong managed Actr"
    );
    Ok(())
}

pub(super) fn check_workload(executable: &Path, t: &Ticket, state: &State) -> Result<()> {
    ensure!(
        state.pid > 1
            && state.cgroup.starts_with("/system.slice/")
            && state.cgroup.ends_with(&format!("/{}", name(t.service))),
        "unexpected VM cgroup"
    );
    let proc = Path::new("/proc").join(state.pid.to_string());
    ensure!(
        proc.metadata()?.uid() == 0
            && fs::read_to_string(proc.join("cgroup"))? == format!("0::{}\n", state.cgroup),
        "unexpected VM process"
    );
    same_binary(&proc, executable)
}

pub(super) async fn show(service: Uuid) -> Result<State> {
    const FIELDS: &str =
        "--property=Id,LoadState,MainPID,ActiveState,SubState,StatusText,ControlGroup,InvocationID";
    let mut cmd = Command::new(SYSTEMCTL);
    cmd.args([
        "--system",
        "show",
        "--all",
        "--no-pager",
        FIELDS,
        &name(service),
    ]);
    let (status, raw) = run(cmd, 4).await?;
    let state = State::parse(&raw, service)?;
    ensure!(
        status.success() || (status.code() == Some(4) && !state.live()),
        "systemd query failed"
    );
    Ok(state)
}

/// Stop the launcher first. Its supervised IPC child must keep its pipe open
/// until the Guest is fenced, the exit receipt is read and the lease is released.
/// A controller timeout still leaves systemd's cgroup kill as a final fence.
pub(super) async fn stop(executable: &Path, ticket: &Ticket, state: &State) -> Result<()> {
    use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
    use tokio::time::{Instant, sleep};
    let service = ticket.service;
    if state.pid > 1 {
        let pid = Pid::from_raw(i32::try_from(state.pid)?).context("invalid launcher process")?;
        let handle = pidfd_open(pid, PidfdFlags::empty())?;
        check_workload(executable, ticket, state)?;
        let live = show(service).await?;
        ensure!(
            live.pid == state.pid
                && live.invocation == state.invocation
                && live.cgroup == state.cgroup,
            "refusing to stop a different invocation"
        );
        pidfd_send_signal(&handle, Signal::TERM)?;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let next = show(service).await?;
            if !next.live() {
                return Ok(());
            }
            ensure!(
                next.invocation == state.invocation && (next.pid == state.pid || next.pid == 0),
                "launcher was replaced during stop"
            );
            if Instant::now() >= deadline {
                break;
            }
            sleep(Duration::from_millis(300)).await;
        }
    }
    let mut cmd = Command::new(SYSTEMCTL);
    cmd.args(["--system", "stop", &name(service)]);
    ensure!(run(cmd, 25).await?.0.success(), "VM stop failed");
    Ok(())
}

pub(super) async fn launch(root: &Path, exe: &Path, t: &Ticket, snapshot: &Path) -> Result<()> {
    files::check_executable(exe)?;
    ensure!(
        snapshot == files::snapshot_path(root, t),
        "invalid workload snapshot"
    );
    let mut cmd = Command::new("/usr/bin/systemd-run");
    // The operation directory is private. Do not place credentials or a
    // path obtained from the Agent in argv, environment or output.
    let log = root
        .join("logs")
        .join(format!("workload-{}", t.operation_id));
    if let Ok(md) = log.symlink_metadata() {
        ensure!(
            md.uid() == 0 && md.nlink() == 1 && md.is_file() && md.mode() & 0o077 == 0,
            "untrusted workload log"
        );
    }
    cmd.args([
        "--quiet",
        "--collect",
        "--no-block",
        "--service-type=notify",
        "--expand-environment=no",
    ])
    .arg(format!("--unit={}", name(t.service)))
    .arg(format!("--working-directory={}", root.display()));
    for prop in [
        "NotifyAccess=main",
        "TimeoutStartSec=2100s",
        "TimeoutStopSec=85s",
        "NoNewPrivileges=yes",
        "KillMode=mixed",
        "LimitCORE=0",
        "UMask=0077",
    ] {
        cmd.args(["-p", prop]);
    }
    for key in ["StandardOutput", "StandardError"] {
        cmd.arg("-p").arg(format!("{key}=append:{}", log.display()));
    }
    cmd.arg(format!("--setenv=HOME={}/home", root.display()))
        .arg(format!("--setenv=TMPDIR={}/server-tmp", root.display()))
        .arg("--")
        .arg(exe)
        .args(["confidential", "workload", "--root"])
        .arg(root)
        .arg("--deployment")
        .arg(snapshot);
    ensure!(
        run(cmd, 10).await?.0.success(),
        "systemd workload submission failed"
    );
    Ok(())
}
