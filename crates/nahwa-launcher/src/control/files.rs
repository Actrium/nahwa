//! Only fixed local paths cross the privilege boundary. Deployment bytes come
//! from the untrusted Agent and are independently authenticated by the launcher.
use super::{Cursor, Ready, RecoveryRecord, Ticket, check_recovery};
use anyhow::{Context, Result, ensure};
use asp_protocol::authorization::DirectDeploymentApproval;
use rustix::fs::{Mode, OFlags, openat};
use serde::Serialize;
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[allow(dead_code)]
#[path = "../../../nahwa-provision/src/asp_endpoint.rs"]
mod asp_endpoint;

#[allow(dead_code)]
#[path = "../../../nahwa-provision/src/vm_capacity.rs"]
mod vm_capacity;

const MAX_DEPLOYMENT: u64 = 4 * 1024 * 1024;
const MAX_CONTROL: u64 = 8192;
const CREDENTIAL_NAME: &str = "realm-client.json";

fn trusted_dir(path: &Path, private: bool) -> Result<()> {
    let md = path.symlink_metadata()?;
    let forbidden = if private { 0o077 } else { 0o022 };
    ensure!(
        md.is_dir() && md.uid() == 0 && md.mode() & forbidden == 0,
        "untrusted VM control directory"
    );
    Ok(())
}

pub(super) fn check_executable(path: &Path) -> Result<()> {
    let md = path.symlink_metadata()?;
    ensure!(
        path.is_absolute()
            && path.canonicalize()? == path
            && md.is_file()
            && md.uid() == 0
            && md.mode() & 0o022 == 0
            && md.mode() & 0o111 != 0,
        "untrusted VM executable"
    );
    // systemd opens the path later. An untrusted writer on an ancestor
    // must not be able to replace an otherwise trusted executable.
    for parent in path.ancestors().skip(1) {
        trusted_dir(parent, false)?;
    }
    Ok(())
}

pub(super) fn check_root(root: &Path) -> Result<()> {
    ensure!(
        rustix::process::geteuid().is_root(),
        "privileged VM controller required"
    );
    let name = root
        .file_name()
        .and_then(|n| n.to_str())
        .context("missing VM directory")?;
    ensure!(
        root.parent() == Some(Path::new("/data"))
            && name.starts_with("nahwa-")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            && root.canonicalize()? == root,
        "unexpected VM control root"
    );
    trusted_dir(Path::new("/data"), false)?;
    trusted_dir(root, false)?;
    trusted_dir(&root.join("agent"), false)?;
    for component in ["control", "home", "server-tmp", "logs"] {
        trusted_dir(&root.join(component), true)?;
    }
    Ok(())
}

pub(super) fn singleton(root: &Path) -> Result<File> {
    let guard = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join("control/broker.lock"))?;
    let md = guard.metadata()?;
    ensure!(
        md.is_file() && md.nlink() == 1 && md.uid() == 0 && md.mode() & 0o077 == 0,
        "untrusted lock"
    );
    guard.try_lock().context("VM broker already running")?;
    Ok(guard)
}

fn read_file(
    file: File,
    owner: u32,
    private: bool,
    size: std::ops::RangeInclusive<u64>,
) -> Result<Vec<u8>> {
    let md = file.metadata()?;
    let forbidden = if private { 0o077 } else { 0o022 };
    ensure!(
        md.is_file()
            && md.nlink() == 1
            && md.uid() == owner
            && md.mode() & forbidden == 0
            && size.contains(&md.len()),
        "invalid VM control input"
    );
    let mut bytes = Vec::new();
    (&file).take(size.end() + 1).read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    ensure!(
        bytes.len() as u64 == md.len()
            && md.len() == after.len()
            && after.nlink() == 1
            && (md.ctime(), md.ctime_nsec()) == (after.ctime(), after.ctime_nsec()),
        "VM control input changed"
    );
    Ok(bytes)
}

fn read_root(path: &Path, private: bool, limit: u64) -> Result<Vec<u8>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    read_file(f, 0, private, 1..=limit)
}

pub(super) fn service_id(root: &Path) -> Result<Uuid> {
    let id = read_root(&root.join("control/service.id"), false, 64)?;
    let raw = std::str::from_utf8(&id)?.trim_end_matches('\n');
    let service = Uuid::parse_str(raw)?;
    ensure!(
        !service.is_nil() && service.to_string() == raw,
        "invalid Service pin"
    );
    Ok(service)
}

fn agent_service_dir(root: &Path, service: Uuid, uid: u32) -> Result<(File, OFlags)> {
    // The dynamic user's state may change under us. Pin each ancestor and
    // never follow a symlink or a device supplied as deployment.json.
    let parent = root.join("agent");
    ensure!(parent.canonicalize()? == parent, "unexpected pool path");
    let mut dir = File::open(parent)?;
    let flags = OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::RDONLY | OFlags::NONBLOCK;
    for name in ["state", "services", &service.to_string()] {
        dir = File::from(openat(
            &dir,
            name,
            flags | OFlags::DIRECTORY,
            Mode::empty(),
        )?);
        let md = dir.metadata()?;
        ensure!(
            (md.uid() == uid || md.uid() == 0) && md.mode() & 0o022 == 0,
            "untrusted Agent state"
        );
    }
    Ok((dir, flags))
}

pub(super) fn agent_deployment(root: &Path, service: Uuid, uid: u32) -> Result<Vec<u8>> {
    let (dir, flags) = agent_service_dir(root, service, uid)?;
    let file = File::from(openat(&dir, "deployment.json", flags, Mode::empty())?);
    read_file(file, uid, true, 1..=MAX_DEPLOYMENT)
}

pub(super) fn snapshot_credential(
    root: &Path,
    pool: &Path,
    ticket: &Ticket,
    raw: &[u8],
    uid: u32,
) -> Result<()> {
    let (dir, flags) = agent_service_dir(pool, ticket.service, uid)?;
    let target = snapshot_path(root, ticket).with_file_name(CREDENTIAL_NAME);
    let parent = target.parent().context("missing credential directory")?;
    trusted_dir(parent, true)?;
    let credential = match openat(&dir, CREDENTIAL_NAME, flags, Mode::empty()) {
        Err(rustix::io::Errno::NOENT) => Vec::new(),
        Err(error) => return Err(error.into()),
        Ok(file) => read_file(File::from(file), uid, true, 0..=MAX_CONTROL)?,
    };
    if credential.is_empty() {
        ensure!(
            !target.try_exists()?,
            "Agent removed the staged Service credential"
        );
        return Ok(());
    }
    check_credential_scope(&credential, ticket, raw)?;
    ensure!(
        agent_deployment(pool, ticket.service, uid)? == raw,
        "Agent deployment changed during credential staging"
    );
    if !target.try_exists()? {
        let mut pending = tempfile::NamedTempFile::new_in(parent)?;
        pending.write_all(&credential)?;
        pending.as_file().sync_all()?;
        pending.persist_noclobber(&target)?;
        File::open(parent)?.sync_all()?;
    }
    ensure!(
        read_root(&target, true, MAX_CONTROL)? == credential,
        "Agent changed the staged Service credential"
    );
    Ok(())
}

pub(super) fn check_credential_scope(bytes: &[u8], ticket: &Ticket, raw: &[u8]) -> Result<()> {
    let source = std::str::from_utf8(bytes).context("invalid Service credential encoding")?;
    let (key, _) = actr_protocol::realm_membership::RealmClientKeyFile::parse(source)
        .map_err(|_| anyhow::anyhow!("invalid Service credential"))?;
    let deployment = actr_protocol::signed_json::parse(raw)?;
    let realm = actr_protocol::uri::parse_realm_name(&ticket.realm)?;
    ensure!(
        key.realm == ticket.realm
            && key.provider_id == realm.domain()
            && deployment["issuer"].as_str() == Some(key.issuer.as_str()),
        "Service credential differs from the deployment scope"
    );
    Ok(())
}

pub(super) fn remove_credential(root: &Path, ticket: &Ticket) -> Result<()> {
    let path = snapshot_path(root, ticket).with_file_name(CREDENTIAL_NAME);
    let parent = path.parent().context("missing credential directory")?;
    trusted_dir(parent, true)?;
    match fs::remove_file(&path) {
        Ok(()) => File::open(parent)?.sync_all()?,
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn agent_config() -> Result<toml::Value> {
    let config = read_root(Path::new(vm_capacity::CONFIG), false, 65536)?;
    Ok(toml::from_str(std::str::from_utf8(&config)?)?)
}

// Called only after Package::open and manifest verification. The archive is
// already on the selected filesystem, regardless of how it arrived.
pub(crate) fn check_budget(root: &Path, release: &asp_protocol::local::Release) -> Result<()> {
    let budget = vm_capacity::validate(&agent_config()?)?;
    let (device, free) = vm_capacity::mounted_data()?;
    ensure!(
        root.metadata()?.dev() == device && free > 0,
        "workload storage unavailable"
    );
    let needs = &release.resources;
    ensure!(
        (1..=budget.cpu_millis).contains(&needs.cpu_millis)
            && (1..=budget.memory_bytes).contains(&needs.memory_bytes)
            && (release.size..=budget.storage_bytes(free.saturating_add(release.size)))
                .contains(&needs.storage_bytes),
        "deployment exceeds current VM budget"
    );
    Ok(())
}

pub(super) fn asp_origin(root: &Path) -> Result<String> {
    let agent = root.join("agent");
    let config = agent_config()?;
    let url = config
        .get("asp_url")
        .and_then(|v| v.as_str())
        .context("missing ASP URL")?;
    let provider = read_root(&agent.join("provider"), false, 256)?;
    let domain = std::str::from_utf8(&provider)?.trim();
    let ca = agent.join("asp-ca.pem");
    ensure!(
        actr_protocol::uri::ActrUri::from_domain(domain)?.domain() == domain
            && asp_endpoint::validate_asp_url_for_domain(url, domain).is_ok()
            && config.get("ca_certificate").and_then(|v| v.as_str()) == ca.to_str()
            && !read_root(&ca, false, 16384)?.is_empty(),
        "unapproved ASP configuration"
    );
    Ok(url.trim_end_matches('/').to_owned())
}

fn realm_endpoint(value: &str, scheme: &str, domain: &str) -> bool {
    let Some(url) = value.strip_prefix(scheme) else {
        return false;
    };
    let host = url.split('/').next().unwrap_or_default();
    (host == domain || host == format!("{domain}:443"))
        && !url.contains(['?', '#', '\\', ' '])
        && !url.chars().any(char::is_control)
        && !url.split('/').any(|part| matches!(part, "." | ".."))
}

// The root-owned enrollment pins the ASP. The launcher separately checks the
// ASP-approved Realm and its selection before accessing the archive.
pub(super) fn ticket(bytes: &[u8], service: Uuid, origin: &str) -> Result<Ticket> {
    ensure!(
        !service.is_nil() && bytes.len() as u64 <= MAX_DEPLOYMENT,
        "invalid Agent input"
    );
    let data = actr_protocol::signed_json::parse(bytes)?;
    let name = data["realm"].as_str().context("missing Realm")?;
    let uri = actr_protocol::uri::parse_realm_name(name)?;
    let approved = uri.domain().to_owned();
    let operation = data["operation_id"].as_str().context("missing operation")?;
    let operation_id = Uuid::parse_str(operation)?;
    let revision = data["workload_revision"]
        .as_u64()
        .context("missing revision")?;
    ensure!(
        !operation_id.is_nil() && operation_id.to_string() == operation && revision > 0,
        "invalid operation"
    );
    // The original VM Agent uses the service directory as the service selector.
    if let Some(s) = data.get("service_id") {
        ensure!(*s == service.to_string(), "wrong Service in deployment");
    }
    ensure!(
        data["asp_url"].as_str() == Some(origin),
        "unexpected ASP origin"
    );
    let deployment: asp_protocol::Deployment = serde_json::from_value(data)?;
    let (app, domain) = deployment
        .realm
        .split_once('@')
        .context("missing Test Realm")?;
    ensure!(
        deployment.package.profile == "actr.container/1"
            && !app.is_empty()
            && app.len() <= 128
            && app
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            && domain == approved
            && realm_endpoint(&deployment.issuer, "https://", domain)
            && realm_endpoint(&deployment.signaling, "wss://", domain),
        "unexpected Test target"
    );
    Ok(Ticket {
        service,
        operation_id,
        revision,
        realm: deployment.realm,
        digest: hex::encode(actr_protocol::verifier::hash_bytes(bytes)),
    })
}

pub(super) fn snapshot_path(root: &Path, t: &Ticket) -> PathBuf {
    root.join("control")
        .join(t.operation_id.to_string())
        .join("deployment.json")
}

pub(super) fn read_snapshot(root: &Path, path: &Path) -> Result<Vec<u8>> {
    let case = path.parent().context("missing operation directory")?;
    ensure!(
        case.parent() == Some(root.join("control").as_path())
            && path.file_name().is_some_and(|n| n == "deployment.json")
            && case
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|s| Uuid::parse_str(s).ok())
                .is_some(),
        "unexpected VM snapshot path"
    );
    trusted_dir(case, true)?;
    read_root(path, true, MAX_DEPLOYMENT)
}

pub(super) fn snapshot(root: &Path, t: &Ticket, raw: &[u8]) -> Result<PathBuf> {
    let control = root.join("control");
    let case = control.join(t.operation_id.to_string());
    let path = snapshot_path(root, t);
    match fs::DirBuilder::new().mode(0o700).create(&case) {
        Ok(()) => File::open(&control)?.sync_all()?,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    trusted_dir(&case, true)?;
    if let Err(e) = path.symlink_metadata() {
        ensure!(e.kind() == ErrorKind::NotFound, "inaccessible snapshot");
        let mut tmp = tempfile::NamedTempFile::new_in(&case)?;
        tmp.write_all(raw)?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(&path)?;
        File::open(&case)?.sync_all()?;
    }
    ensure!(
        read_snapshot(root, &path)? == raw,
        "changed deployment under existing operation"
    );
    Ok(path)
}

fn save(path: &Path, record: &impl Serialize) -> Result<()> {
    let dir = path.parent().context("missing VM state directory")?;
    trusted_dir(dir, true)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(tmp.as_file_mut(), record)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub(super) fn save_cleanup_input(
    root: &Path,
    t: &Ticket,
    approval: &DirectDeploymentApproval,
) -> Result<()> {
    let path = snapshot_path(root, t).with_file_name("cleanup-approval.json");
    match path.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => save(&path, approval),
        Err(e) => Err(e.into()),
        Ok(_) => {
            ensure!(
                &cleanup_input(root, t)? == approval,
                "changed cleanup approval"
            );
            Ok(())
        }
    }
}

pub(super) fn cleanup_input(root: &Path, t: &Ticket) -> Result<DirectDeploymentApproval> {
    let path = snapshot_path(root, t).with_file_name("cleanup-approval.json");
    let approval: DirectDeploymentApproval = serde_json::from_value(
        actr_protocol::signed_json::parse(&read_root(&path, true, 144 * 1024)?)?,
    )?;
    let binding = actr_protocol::signed_json::parse(&read_root(
        &root.join("control/boot-binding.json"),
        true,
        8192,
    )?)?;
    ensure!(
        serde_json::to_value(&approval.boot)? == binding,
        "different Fresh ASP boot"
    );
    Ok(approval)
}

pub(super) fn current(root: &Path) -> Result<Option<Cursor>> {
    let path = root.join("control/current.json");
    match path.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(Some(serde_json::from_slice(&read_root(
            &path,
            true,
            MAX_CONTROL,
        )?)?)),
    }
}
pub(super) fn record(root: &Path, t: &Ticket, retired: bool) -> Result<()> {
    save(
        &root.join("control/current.json"),
        &Cursor {
            ticket: t.clone(),
            retired,
        },
    )
}

pub(super) fn require_current(root: &Path, t: &Ticket) -> Result<()> {
    ensure!(
        current(root)?.is_some_and(|c| !c.retired && c.ticket == *t),
        "inactive VM operation"
    );
    Ok(())
}

fn marker(root: &Path, t: &Ticket) -> PathBuf {
    snapshot_path(root, t).with_file_name("ready.json")
}

pub(super) fn save_ready(root: &Path, notice: &Ready) -> Result<()> {
    save(&marker(root, &notice.ticket), notice)
}
pub(super) fn ready(root: &Path, t: &Ticket) -> Result<Ready> {
    let path = marker(root, t);
    trusted_dir(path.parent().context("missing operation directory")?, true)?;
    Ok(serde_json::from_slice(&read_root(
        &path,
        true,
        MAX_CONTROL,
    )?)?)
}

fn release_marker(root: &Path, t: &Ticket) -> PathBuf {
    snapshot_path(root, t).with_file_name("released.json")
}

pub(super) fn save_gpu_attempt(root: &Path, t: &Ticket, invocation: &str) -> Result<()> {
    let path = snapshot_path(root, t).with_file_name("gpu-attempt.json");
    require_current(root, t)?;
    ensure!(
        !invocation.is_empty() && !path.try_exists()?,
        "unexpected GPU attempt"
    );
    save(&path, &(t, invocation))
}

pub(super) fn gpu_invocation(root: &Path, t: &Ticket) -> Result<Option<String>> {
    let path = snapshot_path(root, t).with_file_name("gpu-attempt.json");
    trusted_dir(path.parent().context("missing operation directory")?, true)?;
    match path.symlink_metadata() {
        Ok(_) => {
            let (saved, invocation): (Ticket, String) =
                serde_json::from_slice(&read_root(&path, true, MAX_CONTROL)?)?;
            ensure!(
                saved == *t && !invocation.is_empty(),
                "unrelated GPU attempt"
            );
            Ok(Some(invocation))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => match marker(root, t).symlink_metadata() {
            Ok(_) => {
                let notice = ready(root, t)?;
                ensure!(
                    notice.ticket == *t && !notice.invocation.is_empty(),
                    "unrelated ready record"
                );
                Ok(Some(notice.invocation))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        },
        Err(e) => Err(e.into()),
    }
}

pub(super) fn confirm_gpu_release(root: &Path, t: &Ticket) -> Result<()> {
    if let Some(invocation) = gpu_invocation(root, t)? {
        require_release(root, t, &invocation)?;
    }
    Ok(())
}

pub(super) fn save_release(root: &Path, t: &Ticket, invocation: &str) -> Result<()> {
    ensure!(
        !invocation.is_empty() && current(root)?.is_some_and(|c| c.ticket == *t),
        "unrelated release"
    );
    save(&release_marker(root, t), &(t, invocation))
}

pub(super) fn require_release(root: &Path, t: &Ticket, invocation: &str) -> Result<()> {
    let path = release_marker(root, t);
    trusted_dir(path.parent().context("missing operation directory")?, true)?;
    let (saved, run): (Ticket, String) =
        serde_json::from_slice(&read_root(&path, true, MAX_CONTROL)?)?;
    ensure!(
        saved == *t && run == invocation && !run.is_empty(),
        "missing confirmed release"
    );
    Ok(())
}

fn recovery_marker(root: &Path, t: &Ticket) -> PathBuf {
    // Earlier versions could save a candidate before integrity-checked drain.
    snapshot_path(root, t).with_file_name("remote-release-pending-v2.json")
}

pub(super) fn recovery(root: &Path, t: &Ticket) -> Result<Option<RecoveryRecord>> {
    let path = recovery_marker(root, t);
    trusted_dir(path.parent().context("missing operation directory")?, true)?;
    match path.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(_) => {
            let record: RecoveryRecord =
                serde_json::from_slice(&read_root(&path, true, MAX_CONTROL)?)?;
            check_recovery(t, &ready(root, t)?, &record)?;
            let attempt = snapshot_path(root, t).with_file_name("gpu-attempt.json");
            ensure!(
                attempt.try_exists()?
                    && gpu_invocation(root, t)?.as_deref() == Some(record.invocation.as_str()),
                "recovery does not match the accelerator invocation"
            );
            Ok(Some(record))
        }
    }
}

pub(super) fn save_pending(root: &Path, t: &Ticket, record: &RecoveryRecord) -> Result<()> {
    require_current(root, t)?;
    check_recovery(t, &ready(root, t)?, record)?;
    ensure!(
        gpu_invocation(root, t)?.as_deref() == Some(record.invocation.as_str())
            && snapshot_path(root, t)
                .with_file_name("gpu-attempt.json")
                .try_exists()?,
        "recovery does not match the accelerator attempt"
    );
    if let Some(old) = recovery(root, t)? {
        ensure!(
            old.invocation == record.invocation
                && old.reason == record.reason
                && old.lease.owner == record.lease.owner
                && old.lease.generation == record.lease.generation
                && old.lease.issued_at_ms <= record.lease.issued_at_ms,
            "recovery evidence changed"
        );
    }
    save(&recovery_marker(root, t), record)
}

pub(super) fn clean(root: &Path, t: &Ticket) -> Result<()> {
    // Retain immutable snapshots, the anti-replay cursor, signed packages and logs.
    let path = marker(root, t);
    if let Err(e) = path.symlink_metadata() {
        ensure!(e.kind() == ErrorKind::NotFound, "invalid ready record");
        return Ok(());
    }
    ensure!(ready(root, t)?.ticket == *t, "foreign readiness record");
    fs::remove_file(&path)?;
    File::open(path.parent().context("missing operation directory")?)?.sync_all()?;
    Ok(())
}
