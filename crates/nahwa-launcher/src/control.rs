//! Privileged VM control for one pre-approved Service. Peer credentials
//! authenticate the Agent. Only the measured workload can publish readiness.
mod files;
pub(crate) use files::available_storage;
mod unit;

#[cfg(test)]
mod tests;

use anyhow::{Context, Result, bail, ensure};
use asp_protocol::accelerator::Lease;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::{Mutex, Semaphore},
    time::{Instant, sleep, timeout},
};
use uuid::Uuid;

const POOL: &str = "/var/lib/actrium/pool";
const MAX_REQUEST: u64 = 2048;
const START_WAIT: Duration = Duration::from_secs(2110);
const STATUS_UNIT_WAIT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum Action {
    PackageStatus,
    Start,
    Stop,
    Clean,
    ReadReady,
    Status,
    List,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    action: Action,
    service: Option<Uuid>,
    operation_id: Option<Uuid>,
    revision: Option<u64>,
}

impl Request {
    fn parse(bytes: &[u8], expected: Uuid) -> Result<Self> {
        ensure!(bytes.len() <= MAX_REQUEST as usize, "oversized VM command");
        let req: Self = serde_json::from_slice(bytes)?;
        ensure!(
            req.service == Some(expected) || (req.action == Action::List && req.service.is_none()),
            "unexpected Service"
        );
        match req.action {
            Action::Start | Action::ReadReady | Action::PackageStatus => {
                ensure!(
                    req.operation_id.is_some_and(|id| !id.is_nil())
                        && req.revision.is_some_and(|n| n > 0),
                    "missing operation identity"
                );
            }
            _ => ensure!(
                req.operation_id.is_none() && req.revision.is_none(),
                "unexpected command fields"
            ),
        }
        Ok(req)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ticket {
    service: Uuid,
    operation_id: Uuid,
    revision: u64,
    realm: String,
    digest: String,
}

impl Ticket {
    fn status(&self) -> String {
        format!("ASP_WORKLOAD_READY {} {}", self.revision, self.operation_id)
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    ticket: Ticket,
    retired: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    ticket: Ticket,
    id: String,
    pid: u32,
    invocation: String,
}

/// Local cleanup input, not evidence that admission stayed current across an
/// interrupted shutdown. Never forward this record as restart authorization.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryRecord {
    ticket: Ticket,
    invocation: String,
    reason: ExitReason,
    lease: Lease,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ExitReason {
    UnexpectedGuestExit,
}

fn check_recovery(ticket: &Ticket, ready: &Ready, record: &RecoveryRecord) -> Result<()> {
    let lease = &record.lease;
    unit::check_notice(ticket, ready)?;
    lease.validate()?;
    ensure!(
        record.ticket == *ticket
            && ready.ticket == *ticket
            && record.invocation == ready.invocation
            && lease.owner.service_id == ticket.service
            && lease.owner.operation_id == ticket.operation_id
            && lease.owner.revision == ticket.revision
            && record.reason == ExitReason::UnexpectedGuestExit,
        "unrelated recovery evidence"
    );
    Ok(())
}

fn stopped_status(state: &unit::State, cursor: &Cursor) -> Result<String> {
    ensure!(!state.live(), "workload is still active");
    let service = cursor.ticket.service;
    Ok(format!(
        "Id=asp-workload@{service}.service\n{}",
        state.display(service, false, false)
    ))
}

fn stable_snapshot(
    before: &unit::State,
    after: &unit::State,
    cursor: &Cursor,
    after_cursor: Option<&Cursor>,
) -> Result<()> {
    ensure!(before == after, "VM changed during recovery read");
    ensure!(
        Some(cursor) == after_cursor,
        "VM cursor changed during recovery read"
    );
    Ok(())
}

struct Broker {
    root: PathBuf,
    service: Uuid,
    executable: PathBuf,
    changes: Mutex<()>,
    starts: Semaphore,
}

struct ApprovedTask {
    ticket: Ticket,
    raw: Vec<u8>,
    archive: [u8; 32],
    size: u64,
}

impl Broker {
    async fn approved_task(&self, request: &Request, uid: u32) -> Result<ApprovedTask> {
        let raw = files::agent_deployment(Path::new(POOL), self.service, uid)?;
        let ticket = files::ticket(&raw, self.service, &files::asp_origin(Path::new(POOL))?)?;
        ensure!(
            Some(ticket.operation_id) == request.operation_id
                && Some(ticket.revision) == request.revision,
            "operation does not match the Agent deployment"
        );
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || {
            let (archive, size) = crate::workload::approved_artifact(
                &root,
                ticket.service,
                ticket.operation_id,
                ticket.revision,
                &raw,
            )?;
            Ok(ApprovedTask {
                ticket,
                raw,
                archive,
                size,
            })
        })
        .await?
    }

    async fn start(&self, request: &Request, uid: u32) -> Result<()> {
        // Keep room for status and stop even when the Agent retries a cold start.
        let _permit = self
            .starts
            .try_acquire()
            .context("too many pending starts")?;
        let ticket = {
            let _change = self.changes.lock().await;
            ensure!(
                files::service_id(&self.root)? == self.service,
                "Service pin changed"
            );
            let ApprovedTask { ticket, raw, .. } = self.approved_task(request, uid).await?;
            let previous = files::current(&self.root)?;
            let state = unit::show(self.service).await?;
            let start = should_start(previous.as_ref(), &ticket, state.live())?;
            if start && let Some(previous) = previous {
                files::confirm_gpu_release(&self.root, &previous.ticket)?;
            }
            let snapshot = files::snapshot(&self.root, &ticket, &raw)?;
            if start {
                files::snapshot_credential(&self.root, Path::new(POOL), &ticket, &raw, uid)?;
                // Persist the high-water mark before side effects. Never launch
                // twice on ambiguous completion. A failed attempt needs a new op.
                files::record(&self.root, &ticket, false)?;
                unit::launch(&self.root, &self.executable, &ticket, &snapshot).await?;
            }
            ticket
        };
        // Never hold the mutation lock while loading weights or warming kernels.
        let since = Instant::now();
        loop {
            files::require_current(&self.root, &ticket)?;
            let state = unit::show(self.service).await?;
            if state.running() {
                self.ready(&ticket, &state)?;
                files::require_current(&self.root, &ticket)?;
                return Ok(());
            }
            ensure!(since.elapsed() < START_WAIT, "VM readiness timed out");
            ensure!(
                state.starting() || (!state.live() && since.elapsed() < Duration::from_secs(5)),
                "VM startup failed"
            );
            sleep(Duration::from_millis(750)).await;
        }
    }

    fn ready(&self, ticket: &Ticket, state: &unit::State) -> Result<String> {
        files::require_current(&self.root, ticket)?;
        let notice = files::ready(&self.root, ticket)?;
        state.validate(ticket, &notice)?;
        unit::check_workload(&self.executable, ticket, state)?;
        Ok(notice.id)
    }

    async fn stop(&self, clean: bool) -> Result<()> {
        let _change = self.changes.lock().await;
        ensure!(
            files::service_id(&self.root)? == self.service,
            "Service pin changed"
        );
        let state = unit::show(self.service).await?;
        // A delayed cleanup must not stop a replacement instance.
        ensure!(!clean || !state.live(), "cannot clean an active VM");
        let Some(current) = files::current(&self.root)? else {
            ensure!(!state.live(), "unmanaged live unit");
            return Ok(());
        };
        ensure!(
            current.ticket.service == self.service,
            "unrelated VM cursor"
        );
        if state.running() {
            let notice = files::ready(&self.root, &current.ticket)?;
            state.validate(&current.ticket, &notice)?;
        }
        if state.live() && state.pid > 0 {
            unit::check_workload(&self.executable, &current.ticket, &state)?;
        }
        files::record(&self.root, &current.ticket, true)?;
        if state.live() {
            unit::stop(&self.executable, &current.ticket, &state).await?;
        }
        ensure!(!unit::show(self.service).await?.live(), "VM still running");
        files::confirm_gpu_release(&self.root, &current.ticket)?;
        files::remove_credential(&self.root, &current.ticket)?;
        if clean {
            files::clean(&self.root, &current.ticket)?;
        }
        Ok(())
    }

    async fn recovery_status(&self) -> Result<Option<String>> {
        let before = timeout(STATUS_UNIT_WAIT, unit::show(self.service)).await??;
        if before.live() {
            return Ok(None);
        }
        let Some(cursor) = files::current(&self.root)? else {
            return Ok(None);
        };
        if cursor.ticket.service != self.service {
            return Ok(None);
        }
        let after = timeout(STATUS_UNIT_WAIT, unit::show(self.service)).await??;
        let after_cursor = files::current(&self.root)?;
        stable_snapshot(&before, &after, &cursor, after_cursor.as_ref())?;
        // Guest exit, even with a clean GPU, does not prove that admission
        // remained unrevoked while cleanup was in progress.
        Ok(Some(stopped_status(&before, &cursor)?))
    }

    async fn reconcile_recovery(&self) -> Result<()> {
        let Ok(_change) = self.changes.try_lock() else {
            return Ok(());
        };
        if unit::show(self.service).await?.live() {
            return Ok(());
        }
        let Some(cursor) = files::current(&self.root)? else {
            return Ok(());
        };
        if cursor.ticket.service != self.service {
            return Ok(());
        }
        let Some(pending) = files::recovery(&self.root, &cursor.ticket)? else {
            return Ok(());
        };
        if files::confirm_gpu_release(&self.root, &cursor.ticket).is_err() {
            crate::recover::reconcile_automatic(&self.root, pending.lease).await?;
        }
        Ok(())
    }

    async fn dispatch(&self, req: Request, uid: u32) -> Result<Value> {
        match req.action {
            Action::PackageStatus => {
                let ApprovedTask {
                    ticket,
                    archive,
                    size,
                    ..
                } = self.approved_task(&req, uid).await?;
                let previous = files::current(&self.root)?;
                should_start(
                    previous.as_ref(),
                    &ticket,
                    unit::show(self.service).await?.live(),
                )?;
                // Presence is only a transfer hint. Launch still authenticates the archive.
                let cached = crate::package::incoming::present(&self.root, archive, size)?;
                // Only a miss needs a download. Import checks again if a
                // private copy is needed instead of a filesystem clone.
                if !cached {
                    ensure!(
                        available_storage(&self.root)? >= size,
                        "insufficient download space"
                    );
                }
                return Ok(json!({"ok":true,"cached":cached}));
            }
            Action::Start => self.start(&req, uid).await?,
            Action::Stop | Action::Clean => self.stop(req.action == Action::Clean).await?,
            Action::ReadReady => {
                let ticket = ready_ticket(files::current(&self.root)?, &req)?;
                let state = unit::show(self.service).await?;
                let id = self.ready(&ticket, &state)?;
                let after = unit::show(self.service).await?;
                ensure!(after == state, "VM changed during ready read");
                files::require_current(&self.root, &ticket)?;
                return Ok(json!({"ok": true, "id": id}));
            }
            Action::Status | Action::List => {
                if req.action == Action::List
                    && let Some(status) = self.recovery_status().await?
                {
                    return Ok(json!({"ok": true, "status": status}));
                }
                let state = unit::show(self.service).await?;
                // A status line by itself is not an authenticated readiness record.
                let trusted = state.running()
                    && files::current(&self.root)?
                        .filter(|c| c.ticket.service == self.service && !c.retired)
                        .is_some_and(|c| self.ready(&c.ticket, &state).is_ok());
                let status = state.display(self.service, req.action == Action::List, trusted);
                return Ok(json!({"ok": true, "status": status}));
            }
        }
        Ok(json!({"ok": true}))
    }

    async fn receive(&self, socket: &mut UnixStream) -> Result<Value> {
        let (request, uid) = timeout(Duration::from_secs(10), async {
            let creds = socket.peer_cred()?;
            let mut raw = Vec::new();
            socket.take(MAX_REQUEST + 1).read_to_end(&mut raw).await?;
            let req = Request::parse(&raw, self.service)?;
            let agent = unit::agent().await?;
            ensure!(
                creds.pid().and_then(|p| u32::try_from(p).ok()) == Some(agent.pid)
                    && creds.uid() == agent.uid
                    && creds.gid() == agent.gid,
                "unauthorized control peer"
            );
            ensure!(
                files::service_id(&self.root)? == self.service,
                "Service pin changed"
            );
            Ok::<_, anyhow::Error>((req, agent.uid))
        })
        .await??;
        let wait = match request.action {
            Action::Start => Duration::from_secs(2140),
            Action::Stop | Action::Clean => Duration::from_secs(110),
            _ => Duration::from_secs(12),
        };
        timeout(wait, self.dispatch(request, uid)).await?
    }
}

fn ready_ticket(cursor: Option<Cursor>, request: &Request) -> Result<Ticket> {
    let Cursor { ticket, retired } = cursor.context("no current VM operation")?;
    ensure!(
        !retired
            && request.service == Some(ticket.service)
            && request.operation_id == Some(ticket.operation_id)
            && request.revision == Some(ticket.revision),
        "unrelated readiness request"
    );
    Ok(ticket)
}

fn should_start(previous: Option<&Cursor>, next: &Ticket, live: bool) -> Result<bool> {
    if let Some(c) = previous {
        ensure!(c.ticket.service == next.service, "wrong Service cursor");
        if c.ticket.operation_id == next.operation_id {
            ensure!(
                c.ticket == *next && !c.retired && live,
                "retired or changed operation"
            );
            return Ok(false);
        }
        ensure!(next.revision > c.ticket.revision, "stale operation");
    }
    ensure!(!live, "another VM operation is active");
    Ok(true)
}

/// Run the systemd control broker as a dedicated root service. The executable
/// and authorized Service ID are local decisions, never supplied by the peer.
pub async fn serve(root: &Path, service: Uuid) -> Result<()> {
    files::check_root(root)?;
    ensure!(
        files::service_id(root)? == service && !service.is_nil(),
        "wrong Service pin"
    );
    let executable = std::env::current_exe()?;
    ensure!(
        executable == root.join("tools/launcher/actr"),
        "unexpected broker executable"
    );
    files::check_executable(&executable)?;
    let path = root.join("agent/control.sock");
    let _guard = files::singleton(root)?;
    if let Ok(md) = path.symlink_metadata() {
        ensure!(
            md.file_type().is_socket() && md.uid() == 0,
            "unsafe socket path"
        );
        match UnixStream::connect(&path).await {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => fs::remove_file(&path)?,
            _ => bail!("control endpoint in use"),
        }
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let mut group = None;
    let mut refresh = tokio::time::interval(Duration::from_secs(2));
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let broker = Arc::new(Broker {
        root: root.to_owned(),
        service,
        executable,
        changes: Mutex::new(()),
        starts: Semaphore::new(4),
    });
    let permits = Arc::new(Semaphore::new(24));
    let reconciler = broker.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            // Cleanup never supplies restart authorization.
            let _ = timeout(Duration::from_secs(90), reconciler.reconcile_recovery()).await;
        }
    });
    loop {
        tokio::select! {
            _ = refresh.tick() => {
                let next = unit::agent().await.ok().map(|agent| agent.gid);
                if group != next {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
                    std::os::unix::fs::chown(&path, Some(0), Some(next.unwrap_or(0)))?;
                    if next.is_some() {
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o660))?;
                    }
                    group = next;
                }
            }
            accepted = listener.accept() => {
                let (mut socket, _) = accepted?;
                let Ok(permit) = permits.clone().try_acquire_owned() else { continue };
                let broker = broker.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let reply = broker.receive(&mut socket).await.unwrap_or_else(|_| json!({"ok": false}));
                    if let Ok(bytes) = serde_json::to_vec(&reply) && bytes.len() <= 8192 {
                        let _ = timeout(Duration::from_secs(2), socket.write_all(&bytes)).await;
                    }
                });
            }
        }
    }
}

pub(crate) fn provider() -> Result<String> {
    let path = Path::new(POOL).join("agent/provider");
    let md = path.symlink_metadata()?;
    ensure!(
        md.is_file()
            && md.uid() == 0
            && md.nlink() == 1
            && md.mode() & 0o022 == 0
            && md.len() <= 256,
        "unsafe provider pin"
    );
    let domain = fs::read_to_string(path)?.trim().to_owned();
    ensure!(
        actr_protocol::uri::ActrUri::from_domain(&domain)?.domain() == domain,
        "invalid provider pin"
    );
    Ok(domain)
}

pub(crate) fn current_snapshot(root: &Path) -> Result<std::path::PathBuf> {
    files::check_root(root)?;
    let cursor = files::current(root)?.context("no deployment snapshot for ASP verification")?;
    ensure!(!cursor.retired, "deployment retired");
    Ok(files::snapshot_path(root, &cursor.ticket))
}

pub(crate) fn assignment(
    root: &Path,
    path: &Path,
) -> Result<(Uuid, Uuid, u64, asp_protocol::Deployment)> {
    files::check_root(root)?;
    let service = files::service_id(root)?;
    let bytes = files::read_snapshot(root, path)?;
    let t = files::ticket(&bytes, service, &files::asp_origin(Path::new(POOL))?)?;
    ensure!(
        path == files::snapshot_path(root, &t),
        "unapproved deployment"
    );
    files::require_current(root, &t)?;
    Ok((
        t.service,
        t.operation_id,
        t.revision,
        serde_json::from_slice(&bytes)?,
    ))
}

/// Publish readiness only after supervised launch, current admission, verified
/// model publication and engine placement. This does not issue a session grant.
pub fn notify_ready(root: &Path, deployment: &Path, actor_id: &str) -> Result<()> {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixDatagram},
    };
    files::check_root(root)?;
    let service = files::service_id(root)?;
    let ticket = files::ticket(
        &files::read_snapshot(root, deployment)?,
        service,
        &files::asp_origin(Path::new(POOL))?,
    )?;
    ensure!(
        deployment == files::snapshot_path(root, &ticket),
        "unexpected deployment path"
    );
    files::require_current(root, &ticket)?;
    let notice = Ready {
        ticket: ticket.clone(),
        id: actor_id.to_owned(),
        pid: std::process::id(),
        invocation: std::env::var("INVOCATION_ID")?,
    };
    unit::check_notice(&ticket, &notice)?;
    let sock = std::env::var_os("NOTIFY_SOCKET").context("missing notify socket")?;
    let addr = if let Some(abstract_name) = sock.as_encoded_bytes().strip_prefix(b"@") {
        SocketAddr::from_abstract_name(abstract_name)?
    } else {
        ensure!(Path::new(&sock).is_absolute(), "invalid notify socket");
        SocketAddr::from_pathname(&sock)?
    };
    files::save_ready(root, &notice)?;
    let frame = format!("READY=1\nSTATUS={}", ticket.status());
    let sent = UnixDatagram::unbound()?.send_to_addr(frame.as_bytes(), &addr)?;
    ensure!(sent == frame.len(), "truncated readiness notification");
    Ok(())
}

/// Persist the invocation before requesting exclusive GPU access.
pub(crate) fn gpu_attempt_notice(
    root: &Path,
    deployment: &Path,
    approval: &asp_protocol::authorization::DirectDeploymentApproval,
) -> Result<()> {
    let ticket = operation_ticket(root, deployment)?;
    files::require_current(root, &ticket)?;
    files::save_cleanup_input(root, &ticket, approval)?;
    files::save_gpu_attempt(root, &ticket, &std::env::var("INVOCATION_ID")?)
}

/// A retired operation can be cleaned up but cannot be started again.
/// This record identifies the lease for ASP and never authorizes a transition.
pub(crate) fn cleanup_input(
    root: &Path,
    owner: &asp_protocol::accelerator::Owner,
) -> Result<(
    asp_protocol::authorization::DirectDeploymentApproval,
    asp_protocol::Deployment,
)> {
    files::check_root(root)?;
    let ticket = files::current(root)?
        .context("missing recovery operation")?
        .ticket;
    let snapshot = files::snapshot_path(root, &ticket);
    let raw = files::read_snapshot(root, &snapshot)?;
    ensure!(
        ticket.service == owner.service_id
            && ticket.operation_id == owner.operation_id
            && ticket.revision == owner.revision
            && ticket
                == files::ticket(
                    &raw,
                    files::service_id(root)?,
                    &files::asp_origin(Path::new(POOL))?
                )?,
        "wrong cleanup operation"
    );
    let asp = serde_json::from_slice(&raw)?;
    let approval =
        files::cleanup_input(root, &ticket).context("missing or invalid ASP cleanup record")?;
    ensure!(
        approval.matches_assignment(&asp) && approval.release.audience == provider()?,
        "cleanup record differs from ASP assignment"
    );
    Ok((approval, asp))
}

/// Written only after the hardware authority confirms a complete drain.
pub(crate) fn release_notice(root: &Path, deployment: &Path) -> Result<()> {
    let ticket = operation_ticket(root, deployment)?;
    files::save_release(root, &ticket, &std::env::var("INVOCATION_ID")?)
}

/// Checkpoint an observed Guest exit only after integrity-checked drain and
/// local slot release, before requesting the remote release. This candidate
/// is not sufficient to authorize an automatic restart.
pub(crate) fn stage_recovery(root: &Path, deployment: &Path, lease: Lease) -> Result<()> {
    let ticket = operation_ticket(root, deployment)?;
    let record = RecoveryRecord {
        ticket: ticket.clone(),
        invocation: std::env::var("INVOCATION_ID")?,
        reason: ExitReason::UnexpectedGuestExit,
        lease,
    };
    files::save_pending(root, &ticket, &record)
}

pub(crate) fn require_pending_recovery(root: &Path, lease: &Lease) -> Result<()> {
    let cursor = files::current(root)?.context("missing recovery cursor")?;
    let pending = files::recovery(root, &cursor.ticket)?.context("missing recovery event")?;
    ensure!(pending.lease == *lease, "recovery lease changed");
    Ok(())
}

/// Called by broker reconciliation only after fresh authority confirmation.
pub(crate) fn reconciled_recovery(root: &Path, lease: &Lease) -> Result<()> {
    require_pending_recovery(root, lease)?;
    let cursor = files::current(root)?.context("missing recovery cursor")?;
    let pending = files::recovery(root, &cursor.ticket)?.context("missing recovery event")?;
    files::save_release(root, &cursor.ticket, &pending.invocation)
}

fn operation_ticket(root: &Path, deployment: &Path) -> Result<Ticket> {
    files::check_root(root)?;
    let ticket = files::ticket(
        &files::read_snapshot(root, deployment)?,
        files::service_id(root)?,
        &files::asp_origin(Path::new(POOL))?,
    )?;
    ensure!(
        deployment == files::snapshot_path(root, &ticket),
        "unrelated workload snapshot"
    );
    Ok(ticket)
}

/// Use only after ASP accelerator recovery has confirmed release.
pub(crate) fn recovered_release(
    root: &Path,
    owner: &asp_protocol::accelerator::Owner,
) -> Result<()> {
    let cursor = files::current(root)?.context("missing recovery cursor")?;
    let ticket = cursor.ticket;
    ensure!(
        cursor.retired
            && ticket.service == owner.service_id
            && ticket.operation_id == owner.operation_id
            && ticket.revision == owner.revision,
        "unrelated recovery operation"
    );
    if let Some(invocation) = files::gpu_invocation(root, &ticket)? {
        files::save_release(root, &ticket, &invocation)?;
    }
    Ok(())
}

pub(crate) async fn offline_service(root: &Path) -> Result<Uuid> {
    files::check_root(root)?;
    let service = files::service_id(root)?;
    ensure!(
        !unit::show(service).await?.live(),
        "stop the managed workload before reconciliation"
    );
    Ok(service)
}

pub(crate) async fn maintenance_lock(
    root: &Path,
    owner: &asp_protocol::accelerator::Owner,
) -> Result<fs::File> {
    files::check_root(root)?;
    let lock = files::singleton(root)?;
    let service = offline_service(root).await?;
    let cursor = files::current(root)?.context("missing last operation")?;
    ensure!(
        cursor.retired
            && service == owner.service_id
            && cursor.ticket.service == service
            && cursor.ticket.operation_id == owner.operation_id
            && cursor.ticket.revision == owner.revision,
        "maintenance requires the stopped operation"
    );
    Ok(lock)
}

pub(crate) async fn agent_uid() -> Result<u32> {
    Ok(unit::agent().await?.uid)
}
