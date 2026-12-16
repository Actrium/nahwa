//! Systemd confines the relay to its authenticated IPC and public metadata.
use super::{Launch, MAX_FRONT};
use actr_protocol::verifier::canonical_actr_id;
use anyhow::{Context, Result, ensure};
use nahwa_integrity::tree::trusted_file_digest;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal},
};
use std::{
    fs::{self, File, Metadata, OpenOptions, Permissions},
    io::{Read, Write},
    net::IpAddr,
    os::{
        fd::OwnedFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::UnixStream,
    process::Command,
    time::{sleep, timeout},
};

type Inode = (u64, u64);
fn inode(md: &Metadata) -> Inode {
    (md.dev(), md.ino())
}

fn trusted_dir(path: &Path) -> Result<()> {
    let name = path.to_str().context("invalid relay directory")?;
    ensure!(
        name.starts_with("/data/")
            && name[6..]
                .split('/')
                .all(|part| !matches!(part, "" | "." | "..")
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))),
        "unsafe relay directory"
    );
    for parent in path.ancestors() {
        let md = parent.symlink_metadata()?;
        ensure!(
            md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0,
            "untrusted relay path"
        );
    }
    Ok(())
}

fn private_dir(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<()> {
    let md = path.symlink_metadata()?;
    ensure!(
        md.is_dir() && md.uid() == uid && md.gid() == gid && md.mode() & 0o7777 == mode,
        "incorrect Hyper directory permissions"
    );
    Ok(())
}

fn file(path: &Path, uid: u32, limit: usize) -> Result<Vec<u8>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let md = f.metadata()?;
    ensure!(
        md.is_file()
            && md.uid() == uid
            && md.nlink() == 1
            && md.mode() & 0o022 == 0
            && md.len() <= limit as u64,
        "unsafe relay file"
    );
    let mut bytes = Vec::new();
    f.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == md.len() && inode(&path.symlink_metadata()?) == inode(&md),
        "relay file changed"
    );
    Ok(bytes)
}

fn endpoint(control: &Path, audience: &str) -> Result<IpAddr> {
    let address = String::from_utf8(file(&control.join("test.addr"), 0, 80)?)?;
    let address: IpAddr = address.trim().parse()?;
    ensure!(
        !address.is_unspecified() && !address.is_multicast() && !address.is_loopback(),
        "unexpected Test address"
    );
    let hosts = String::from_utf8(file(&control.join("test.hosts"), 0, 64 * 1024)?)?;
    let mut found = false;
    for line in hosts.lines() {
        let mut words = line
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace();
        let Some(ip) = words.next() else { continue };
        if words.any(|word| word.trim_end_matches('.').eq_ignore_ascii_case(audience)) {
            ensure!(ip.parse::<IpAddr>()? == address, "conflicting Test address");
            found = true;
        }
    }
    ensure!(found, "missing Test host record");
    Ok(address)
}

fn install(spec: &Launch<'_>) -> Result<IpAddr> {
    let Launch {
        root,
        run,
        uid,
        gid,
        guest_uid,
        guest_gid,
        unit,
        ..
    } = *spec;
    ensure!(
        run.parent() == Some(root)
            && root.parent() == Some(Path::new("/data"))
            && root
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("nahwa-"))
            && (1..u32::MAX).contains(&uid)
            && (1..u32::MAX).contains(&gid)
            && (1..u32::MAX).contains(&guest_uid)
            && (1..u32::MAX).contains(&guest_gid)
            && uid != guest_uid
            && gid != guest_gid
            && unit.starts_with("nahwa-")
            && unit.len() < 100
            && unit.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            && run.join("hyper/state/control.sock").as_os_str().len() < 108,
        "invalid relay setup"
    );
    let hyper = run.join("hyper");
    let control = root.join("control");
    let exe = root.join("tools/actr");
    for path in [
        &hyper,
        &root.join("tools"),
        &control.join("release"),
        &control.join("service-client"),
    ] {
        trusted_dir(path)?;
    }
    private_dir(&root.join("actor-state"), uid, gid, 0o700)?;
    let colocated = spec.spec.front_mode == "co-located";
    if colocated {
        private_dir(&root.join("actor-state/front"), uid, gid, 0o700)?;
    }
    for client in std::iter::once("identity.json").chain(colocated.then_some("front.json")) {
        let secret = control
            .join("service-client")
            .join(client)
            .symlink_metadata()?;
        ensure!(
            secret.is_file()
                && secret.uid() == 0
                && secret.nlink() == 1
                && secret.mode() & 0o077 == 0
                && (1..=8192).contains(&secret.len()),
            "untrusted credential file"
        );
    }
    let hosts = control.join("test.hosts").symlink_metadata()?;
    ensure!(
        hosts.mode() & 0o004 != 0 || (hosts.gid() == gid && hosts.mode() & 0o040 != 0),
        "the relay must be able to read its isolated resolver mapping"
    );
    let address = endpoint(
        &control,
        actr_protocol::uri::parse_realm_name(&spec.deployment.realm)?.domain(),
    )?;
    let md = exe.symlink_metadata()?;
    ensure!(
        md.mode() & 0o6000 == 0 && trusted_file_digest(&exe, 0)? == spec.relay_sha256,
        "unapproved Actr executable"
    );
    let front = file(&control.join("release/front.actr"), 0, MAX_FRONT)?;
    let metadata = spec.metadata(&front)?;
    let managed = run.join("managed");
    fs::create_dir(&managed)?;
    for (name, data) in metadata {
        let path = managed.join(name);
        let mut output = File::create_new(&path)?;
        output.write_all(&data)?;
        output.set_permissions(Permissions::from_mode(0o644))?;
        ensure!(
            file(&path, 0, data.len())? == data,
            "changed public metadata"
        );
    }
    fs::set_permissions(&managed, Permissions::from_mode(0o755))?;
    for (name, group, mode) in [("state", gid, 0o700), ("ipc", guest_gid, 0o2750)] {
        let path = hyper.join(name);
        fs::create_dir(&path)?;
        std::os::unix::fs::chown(&path, Some(uid), Some(group))?;
        fs::set_permissions(&path, Permissions::from_mode(mode))?;
        private_dir(&path, uid, group, mode)?;
    }
    Ok(address)
}

fn command(spec: &Launch<'_>, unit: &str, addr: IpAddr, parent: Option<&str>) -> Command {
    let root = spec.root.display();
    let run = spec.run.display();
    let state = format!("{run}/hyper/state");
    let ipc = format!("{run}/hyper/ipc");
    let managed = format!("{run}/managed");
    let exe = format!("{root}/tools/actr");
    let mut cmd = Command::new("/usr/bin/systemd-run");
    if let Some(name) = parent {
        cmd.arg("-p").arg(format!("BindsTo={name}"));
    }
    cmd.args(["--collect", "--quiet", "--service-type=exec"])
        .args([
            format!("--unit={unit}"),
            format!("--uid={}", spec.uid),
            format!("--gid={}", spec.gid),
            format!("--working-directory={state}"),
        ]);
    // Hide all other deployments, credentials and local archives on the data
    // volume. The persisted state and ephemeral IPC directories remain writable.
    for prop in [
        "KillMode=control-group",
        "TimeoutStartSec=15",
        "TimeoutStopSec=12",
        "RuntimeMaxSec=3600",
        "UMask=0027",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "PrivateDevices=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "ProtectProc=invisible",
        "LimitCORE=0",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
        "IPAddressDeny=any",
        "IPAddressAllow=localhost",
        "TemporaryFileSystem=/data:ro,nosuid,nodev,mode=0755",
    ] {
        cmd.args(["-p", prop]);
    }
    for prop in [
        format!("BindReadOnlyPaths={exe} {managed} {root}/control/test.hosts:/etc/hosts"),
        format!("BindPaths={state} {ipc} {root}/actor-state"),
        format!("ReadWritePaths={state} {ipc} {root}/actor-state"),
        format!("LoadCredential=realm-client.json:{root}/control/service-client/identity.json"),
        format!("IPAddressAllow={addr}"),
        format!("StandardOutput=append:{run}/relay.log"),
        format!("StandardError=append:{run}/relay.log"),
    ] {
        cmd.arg("-p").arg(prop);
    }
    if spec.spec.front_mode == "co-located" {
        cmd.args([
            "-p",
            &format!("LoadCredential=front-client.json:{root}/control/service-client/front.json"),
        ]);
    }
    cmd.args([
        format!("--setenv=HOME={state}"),
        format!("--setenv=TMPDIR={state}"),
    ])
    .args([
        "--setenv=RUST_LOG=warn",
        "--",
        &exe,
        "oci",
        "managed-relay",
        "--directory",
        &state,
        "--ipc",
        &ipc,
        "--guest-uid",
        &spec.guest_uid.to_string(),
        "--deployment",
        &managed,
    ]);
    cmd
}

async fn execute(mut cmd: Command, seconds: u64) -> Result<Vec<u8>> {
    timeout(Duration::from_secs(seconds), async {
        let mut process = cmd
            .env_clear()
            .env("PATH", "/usr/bin:/usr/sbin:/bin")
            .env("LC_ALL", "C")
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut output = Vec::new();
        process
            .stdout
            .take()
            .context("missing relay supervisor output")?
            .take(4097)
            .read_to_end(&mut output)
            .await?;
        ensure!(
            output.len() <= 4096 && process.wait().await?.success(),
            "relay unit operation failed"
        );
        Ok(output)
    })
    .await?
}

async fn main_pid(unit: &str) -> Result<i32> {
    let mut cmd = Command::new("/usr/bin/systemctl");
    cmd.args(["show", "--property=MainPID", "--value", unit]);
    Ok(std::str::from_utf8(&execute(cmd, 5).await?)?
        .trim()
        .parse()?)
}

fn socket(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<Inode> {
    let md = path.symlink_metadata()?;
    ensure!(
        md.file_type().is_socket()
            && md.uid() == uid
            && md.gid() == gid
            && md.mode() & 0o7777 == mode
            && md.nlink() == 1,
        "unsafe relay socket"
    );
    Ok(inode(&md))
}

pub struct Relay {
    unit: String,
    uid: u32,
    gid: u32,
    pid: i32,
    pidfd: OwnedFd,
    exe: Inode,
    state: PathBuf,
    ipc: PathBuf,
    guest_gid: u32,
    control: Inode,
    guest: Inode,
    actor: String,
    closed: bool,
}

impl Relay {
    /// A registered Actor and two IPC listeners do not imply a healthy Guest.
    pub async fn start(spec: Launch<'_>) -> Result<Self> {
        let addr = install(&spec)?;
        let unit = format!("{}-relay.service", spec.unit);
        let exe = inode(&spec.root.join("tools/actr").symlink_metadata()?);
        // A killed launcher cannot run its Rust destructors. Couple the
        // relay lifetime to the actual workload unit in this configuration.
        let cgroup = fs::read_to_string("/proc/self/cgroup")?;
        let owner = cgroup.trim_end().rsplit('/').next().unwrap_or_default();
        let parent = if let Some(service) = owner.strip_prefix("asp-workload@") {
            let id: uuid::Uuid = service
                .strip_suffix(".service")
                .context("invalid parent unit")?
                .parse()?;
            ensure!(
                owner == format!("asp-workload@{id}.service"),
                "ambiguous parent unit"
            );
            Some(owner)
        } else {
            None
        };
        execute(command(&spec, &unit, addr, parent), 20).await?;
        let pid = main_pid(&unit).await?;
        ensure!(pid > 1, "missing relay process");
        let pidfd = pidfd_open(
            Pid::from_raw(pid).context("invalid relay PID")?,
            PidfdFlags::empty(),
        )?;
        let mut relay = Self {
            unit,
            uid: spec.uid,
            gid: spec.gid,
            pid,
            pidfd,
            exe,
            state: spec.run.join("hyper/state"),
            ipc: spec.run.join("hyper/ipc"),
            guest_gid: spec.guest_gid,
            control: (0, 0),
            guest: (0, 0),
            actor: String::new(),
            closed: false,
        };
        let ready = timeout(
            Duration::from_secs(120),
            relay.registered(&spec.deployment.realm),
        )
        .await;
        if let Err(e) = ready
            .context("managed registration timeout")
            .and_then(|r| r)
        {
            relay
                .shutdown()
                .await
                .context("failed to stop an unregistered relay")?;
            return Err(e);
        }
        Ok(relay)
    }

    async fn registered(&mut self, realm: &str) -> Result<()> {
        let path = self.state.join("managed-id");
        loop {
            self.process()?;
            match path.symlink_metadata() {
                Ok(md) if md.len() != 0 => {
                    self.actor = String::from_utf8(file(&path, self.uid, 255)?)?;
                    ensure!(
                        canonical_actr_id(&self.actor)
                            .map_err(anyhow::Error::msg)?
                            .realm
                            == realm,
                        "registered a different Realm"
                    );
                    self.control =
                        socket(&self.state.join("control.sock"), self.uid, self.gid, 0o600)?;
                    self.guest = socket(
                        &self.ipc.join("guest.sock"),
                        self.uid,
                        self.guest_gid,
                        0o660,
                    )?;
                    return self.live();
                }
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => sleep(Duration::from_millis(100)).await,
            }
        }
    }

    fn process(&self) -> Result<()> {
        ensure!(!self.closed, "relay closed");
        let proc = PathBuf::from(format!("/proc/{}", self.pid));
        let md = proc.metadata()?;
        ensure!(
            md.uid() == self.uid
                && md.gid() == self.gid
                && inode(&proc.join("exe").metadata()?) == self.exe
                && fs::read_to_string(proc.join("cgroup"))?
                    == format!("0::/system.slice/{}\n", self.unit),
            "relay identity changed"
        );
        ensure!(
            poll(
                &mut [PollFd::new(&self.pidfd, PollFlags::IN)],
                Some(&Timespec {
                    tv_sec: 0,
                    tv_nsec: 0
                })
            )? == 0,
            "relay exited"
        );
        Ok(())
    }

    pub fn actor_id(&self) -> &str {
        &self.actor
    }

    pub fn live(&self) -> Result<()> {
        self.process()?;
        private_dir(&self.state, self.uid, self.gid, 0o700)?;
        private_dir(&self.ipc, self.uid, self.guest_gid, 0o2750)?;
        ensure!(
            file(&self.state.join("managed-id"), self.uid, 255)? == self.actor.as_bytes()
                && socket(&self.state.join("control.sock"), self.uid, self.gid, 0o600)?
                    == self.control
                && socket(
                    &self.ipc.join("guest.sock"),
                    self.uid,
                    self.guest_gid,
                    0o660
                )? == self.guest,
            "changed relay identity or socket"
        );
        Ok(())
    }

    pub async fn connect(&self) -> Result<UnixStream> {
        self.live()?;
        let stream = timeout(
            Duration::from_secs(5),
            UnixStream::connect(self.state.join("control.sock")),
        )
        .await??;
        let peer = stream.peer_cred()?;
        ensure!(
            peer.pid() == Some(self.pid) && peer.uid() == self.uid && peer.gid() == self.gid,
            "incorrect control peer"
        );
        self.live()?;
        Ok(stream)
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        let current = main_pid(&self.unit).await?;
        if current != 0 {
            ensure!(current == self.pid, "relay unit replaced");
            let mut cmd = Command::new("/usr/bin/systemctl");
            cmd.args(["stop", &self.unit]);
            execute(cmd, 25).await?;
        }
        ensure!(main_pid(&self.unit).await? == 0, "relay still running");
        self.closed = true;
        Ok(())
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if !self.closed {
            let _ = pidfd_send_signal(&self.pidfd, Signal::TERM);
        }
    }
}
