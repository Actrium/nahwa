//! Agent-owned download staging. Only the broker can admit a verified package
//! to the root-owned cache or use a cached archive for a workload.
use super::{POOL, Workload};
use anyhow::{Result, ensure};
use asp_protocol::Deployment;
use rustix::{
    fs::{Mode, OFlags, StatVfsMountFlags, fstatvfs, open, openat},
    process::geteuid,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    fs::{self, File},
    io::{ErrorKind, Read},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;

const STATE: &str = "/var/lib/asp-agent";
const MAX_DEPLOYMENT: u64 = 4 << 20;

fn flags() -> OFlags {
    OFlags::CLOEXEC | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK
}

fn read(file: File, uid: u32, limit: u64, private: bool) -> Result<Vec<u8>> {
    let md = file.metadata()?;
    let forbidden = if private { 0o6077 } else { 0o6022 };
    ensure!(
        md.is_file()
            && md.uid() == uid
            && md.nlink() == 1
            && md.mode() & forbidden == 0
            && (1..=limit).contains(&md.len()),
        "untrusted Agent file"
    );
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 == md.len(), "Agent input changed");
    Ok(bytes)
}

pub(super) fn root_text(path: &Path, limit: u64) -> Result<String> {
    ensure!(
        path.canonicalize()?.as_os_str() == path.as_os_str(),
        "noncanonical enrollment input"
    );
    let file = File::from(open(path, flags(), Mode::empty())?);
    String::from_utf8(read(file, 0, limit, false)?)
        .map_err(|_| anyhow::anyhow!("invalid enrollment text"))
}

fn object(md: &fs::Metadata) -> (u64, u64) {
    (md.dev(), md.ino())
}

pub(super) fn state() -> Result<File> {
    let state = File::from(open(STATE, flags() | OFlags::DIRECTORY, Mode::empty())?);
    let md = state.metadata()?;
    let pool = Path::new(POOL);
    ensure!(
        md.dev() == pool.symlink_metadata()?.dev()
            && md.dev() != fs::metadata("/var/lib")?.dev()
            && object(&md) == object(&pool.join("agent/state").symlink_metadata()?)
            && md.uid() == geteuid().as_raw()
            && md.mode() & 0o7777 == 0o700,
        "unexpected persistent Agent state"
    );
    Ok(state)
}

fn download_root(root: &Path) -> Result<File> {
    let dir = root.join("agent/work");
    let state = File::from(open(&dir, flags() | OFlags::DIRECTORY, Mode::empty())?);
    let md = state.metadata()?;
    let volume = Path::new("/data").symlink_metadata()?;
    ensure!(
        dir.canonicalize()? == dir
            && volume.is_dir()
            && volume.dev() != fs::metadata("/")?.dev()
            && volume.dev() != fs::metadata(STATE)?.dev()
            && volume.dev() == md.dev()
            && root.symlink_metadata()?.dev() == md.dev()
            && md.uid() == geteuid().as_raw()
            && md.mode() & 0o7777 == 0o700,
        "download directory is not on the selected data volume"
    );
    Ok(state)
}

fn capacity(blocks: u64, available: u64, unit: u64, writable: bool) -> Option<u64> {
    if !writable || available > blocks || unit == 0 {
        return None;
    }
    available.checked_mul(unit)
}

pub(super) fn available(root: &Path) -> Option<u64> {
    let space = fstatvfs(download_root(root).ok()?).ok()?;
    capacity(
        space.f_blocks,
        space.f_bavail,
        space.f_frsize,
        !space.f_flag.contains(StatVfsMountFlags::RDONLY),
    )
}

fn deployment(state: &File, service: Uuid) -> Result<Vec<u8>> {
    let uid = geteuid().as_raw();
    let mut dir = state.try_clone()?;
    for name in ["services", &service.to_string()] {
        dir = File::from(openat(
            &dir,
            name,
            flags() | OFlags::DIRECTORY,
            Mode::empty(),
        )?);
        let md = dir.metadata()?;
        ensure!(
            md.uid() == uid && md.mode() & 0o022 == 0 && md.dev() == state.metadata()?.dev(),
            "invalid service directory"
        );
    }
    read(
        File::from(openat(&dir, "deployment.json", flags(), Mode::empty())?),
        uid,
        MAX_DEPLOYMENT,
        true,
    )
}

// The SDK serializes RuntimeDeployment as a flattened Deployment. The service
// selector is the canonical service directory, not a caller-provided path.
fn assigned(
    bytes: &[u8],
    service: Uuid,
    operation: Uuid,
    revision: u64,
    origin: &str,
) -> Result<Deployment> {
    let data = actr_protocol::signed_json::parse(bytes)?;
    ensure!(
        data["operation_id"] == operation.to_string()
            && data["workload_revision"] == revision
            && data["asp_url"] == origin
            && data
                .get("service_id")
                .is_none_or(|id| id == &service.to_string()),
        "unexpected deployment identity"
    );
    let task: Deployment = serde_json::from_value(data)?;
    ensure!(
        task.package.profile == super::vm_capacity::PROFILE && task.storage_bytes > 0,
        "invalid VM package assignment"
    );
    Ok(task)
}

pub(super) fn assigned_realm(
    control: &Workload<'_>,
    service: Uuid,
    operation: Uuid,
    revision: u64,
) -> Result<String> {
    let bytes = deployment(&state()?, service)?;
    Ok(assigned(&bytes, service, operation, revision, control.asp_origin)?.realm)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    ok: bool,
    cached: bool,
}

fn cached(bytes: &[u8]) -> Result<bool> {
    let reply: Status = serde_json::from_slice(bytes)?;
    ensure!(reply.ok, "broker refused package status");
    Ok(reply.cached)
}

fn staging(root: &Path) -> Result<PathBuf> {
    let state = download_root(root)?;
    let dir = root.join("agent/work/packages");
    match fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => state.sync_all()?,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e.into()),
    }
    let md = dir.symlink_metadata()?;
    ensure!(
        md.is_dir()
            && md.uid() == geteuid().as_raw()
            && md.mode() & 0o7777 == 0o700
            && md.dev() == state.metadata()?.dev(),
        "unsafe package staging directory"
    );
    Ok(dir)
}

// Keep the verified inode pinned until the broker confirms the Start. Never
// unlink by operation ID alone, including on cancellation or uncertain delivery.
pub(super) struct Download {
    path: PathBuf,
    file: File,
}

impl Download {
    fn pin(path: PathBuf) -> Result<Self> {
        let file = File::from(open(&path, flags(), Mode::empty())?);
        let md = file.metadata()?;
        ensure!(
            md.is_file()
                && md.uid() == geteuid().as_raw()
                && md.mode() & 0o7777 == 0o400
                && md.nlink() == 1
                && md.len() > 0,
            "unexpected staged package"
        );
        Ok(Self { path, file })
    }

    pub(super) fn complete(self) -> Result<()> {
        let md = self.path.symlink_metadata()?;
        ensure!(
            object(&md) == object(&self.file.metadata()?) && md.nlink() == 1,
            "package staging changed"
        );
        fs::remove_file(&self.path)?;
        Ok(())
    }
}

pub(super) async fn prepare(
    control: &Workload<'_>,
    service: Uuid,
    operation: Uuid,
    revision: u64,
) -> Result<Option<Download>> {
    ensure!(
        !service.is_nil() && !operation.is_nil() && revision > 0,
        "invalid VM operation"
    );
    let probe = serde_json::to_vec(
        &json!({"action":"package-status","service":service,"operation_id":operation,"revision":revision}),
    )?;
    if cached(&control.exchange(&probe).await?)? {
        return Ok(None);
    }
    let state = state()?;
    let bytes = deployment(&state, service)?;
    let task = assigned(&bytes, service, operation, revision, control.asp_origin)?;
    ensure!(
        available(&control.root).is_some_and(|space| space >= task.storage_bytes),
        "insufficient Agent storage"
    );
    let agent = control.root.join("agent");
    let origin = root_text(&agent.join("package-origin"), 1024)?;
    let ca = agent.join("package-ca.pem");
    root_text(&ca, 16384)?;
    let destination = staging(&control.root)?.join(format!("{operation}.actr"));
    asp_agent::fetch_vm_package(&task, &origin, &ca, &destination).await?;
    let download = Download::pin(destination)?;
    ensure!(
        deployment(&state, service)? == bytes,
        "VM assignment changed during package transfer"
    );
    Ok(Some(download))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn cleanup_never_removes_a_replacement_or_unconfirmed_download() -> Result<()> {
        let base = std::env::temp_dir().join(Uuid::new_v4().to_string());
        fs::DirBuilder::new().mode(0o700).create(&base)?;
        let path = base.join("pending.actr");
        let other = base.join("other");
        fs::write(&path, b"first")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400))?;
        drop(Download::pin(path.clone())?);
        let pending = Download::pin(path.clone())?;
        fs::rename(&path, &other)?;
        fs::write(&path, b"second")?;
        assert!(pending.complete().is_err());
        assert_eq!(fs::read(&path)?, b"second");
        fs::remove_file(&path)?;
        symlink(&other, &path)?;
        assert!(Download::pin(path.clone()).is_err());
        fs::remove_file(&path)?;
        fs::hard_link(&other, &path)?;
        assert!(Download::pin(path.clone()).is_err());
        fs::remove_file(&path)?;
        Download::pin(other)?.complete()?;
        fs::remove_dir(base)?;
        Ok(())
    }

    #[test]
    fn status_must_be_an_explicit_broker_decision() {
        assert_eq!(cached(br#"{"ok":true,"cached":true}"#).ok(), Some(true));
        assert_eq!(cached(br#"{"ok":true,"cached":false}"#).ok(), Some(false));
        for invalid in [
            br#"{"ok":false,"cached":true}"#.as_slice(),
            br#"{"ok":true}"#,
            br#"{"ok":true,"cached":true,"cached":false}"#,
            br#"{"ok":true,"cached":true,"status":"ready"}"#,
        ] {
            assert!(cached(invalid).is_err());
        }
    }

    #[test]
    fn storage_uses_only_available_writable_blocks() {
        assert_eq!(capacity(12, 5, 4096, true), Some(20480));
        assert_eq!(capacity(12, 0, 4096, true), Some(0));
        assert_eq!(capacity(12, 13, 4096, true), None);
        assert_eq!(capacity(12, 5, 4096, false), None);
        assert_eq!(capacity(u64::MAX, u64::MAX, 4096, true), None);
    }

    #[test]
    fn download_is_bound_to_the_current_operation_and_provider() {
        let service = Uuid::new_v4();
        let operation = Uuid::new_v4();
        let origin = "https://asp.example.invalid";
        let mut data = json!({
            "service_id":service, "operation_id":operation, "workload_revision":3, "asp_url":origin,
            "realm":"app@example.invalid","issuer":"","signaling":"","ice_urls":[],
            "open_join":false,"profile_sequence":1,"service_href":"","cpu_millis":1,
            "memory_bytes":1,"storage_bytes":1,
            "package":{"profile":"actr.container/1","name":"sample","service":{
                "sha256":"digest","actor_type":"type","public_key":"","key_id":""
            }}
        });
        let ok = |v: &serde_json::Value| {
            assigned(
                &serde_json::to_vec(v).unwrap(),
                service,
                operation,
                3,
                origin,
            )
            .is_ok()
        };
        assert!(ok(&data));
        for (key, replacement) in [
            ("service_id", json!(operation)),
            ("operation_id", json!(service)),
            ("workload_revision", json!(4)),
            ("asp_url", json!("other")),
        ] {
            let mut other = data.clone();
            other[key] = replacement;
            assert!(!ok(&other));
        }
        data.as_object_mut().unwrap().remove("service_id");
        assert!(ok(&data));
    }
}
