//! Unprivileged enrollment and authenticated VM control transport.
use anyhow::{Result, ensure};
use asp_agent::{VmControl, VmRequest};
use serde::Deserialize;
use std::{
    future::Future,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use uuid::Uuid;

mod packages;

#[allow(dead_code)]
#[path = "../../../crates/nahwa-provision/src/asp_endpoint.rs"]
mod asp_endpoint;

#[path = "../../../crates/nahwa-provision/src/vm_capacity.rs"]
mod vm_capacity;

const POOL: &str = "/var/lib/actrium/pool";
const ACTIVATION: &str = "/run/actrium/agent/active.json";
const FRESH_PROFILE: &str = "/etc/actrium/fresh-asp-profile.json";

struct Control {
    asp_origin: String,
    budget: vm_capacity::Budget,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Activation {
    service: Uuid,
    host_identity_sha256: [u8; 32],
    broker_pid: u32,
    device: u64,
}

struct Workload<'a> {
    root: PathBuf,
    asp_origin: &'a str,
}

impl Activation {
    fn root(&self) -> Result<PathBuf> {
        ensure!(
            !self.service.is_nil()
                && !self.service.is_max()
                && self.host_identity_sha256 != [0; 32],
            "invalid workload activation"
        );
        Ok(Path::new("/data").join(format!("nahwa-{}", self.service.simple())))
    }
}

// Read only the privileged provisioner's boot-local publication. Merely
// attaching a disk or finding an old service directory grants no deployment.
fn activation() -> Result<Activation> {
    use std::os::unix::fs::FileTypeExt;
    let current: Activation =
        serde_json::from_str(&packages::root_text(Path::new(ACTIVATION), 1024)?)?;
    let root = current.root()?;
    let (device, _) = vm_capacity::mounted_data()?;
    let socket = root.join("agent/control.sock").symlink_metadata()?;
    ensure!(
        current.broker_pid > 1
            && std::fs::read_to_string(format!("/proc/{}/cgroup", current.broker_pid))?
                == "0::/system.slice/actr-confidential-broker.service\n"
            && device == current.device
            && std::fs::read_link(vm_capacity::WORKLOAD)? == root
            && root.canonicalize()? == root
            && socket.file_type().is_socket()
            && socket.uid() == 0
            && socket.dev() == current.device
            && socket.mode() & 0o777 == 0o660,
        "workload volume or Broker unavailable"
    );
    Ok(current)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    ok: bool,
    id: Option<String>,
    status: Option<String>,
}

fn response(req: VmRequest, bytes: &[u8], expected_realm: Option<&str>) -> Result<Vec<u8>> {
    ensure!(bytes.len() <= 8192, "oversized broker response");
    let r: Reply = serde_json::from_slice(bytes)?;
    ensure!(r.ok, "protected workload request refused");
    match (req, r.id, r.status) {
        (VmRequest::Status { .. } | VmRequest::List, None, Some(status)) => Ok(status.into_bytes()),
        (VmRequest::ReadReady { .. }, Some(id), None) => {
            let actor =
                actr_protocol::verifier::canonical_actr_id(&id).map_err(anyhow::Error::msg)?;
            ensure!(
                Some(actor.realm.as_str()) == expected_realm,
                "unexpected service Realm"
            );
            Ok(id.into_bytes())
        }
        (
            VmRequest::Start { .. } | VmRequest::Stop { .. } | VmRequest::Clean { .. },
            None,
            None,
        ) => Ok(Vec::new()),
        _ => anyhow::bail!("unexpected VM broker reply"),
    }
}

impl Workload<'_> {
    async fn exchange(&self, request: &[u8]) -> Result<Vec<u8>> {
        ensure!(request.len() <= 2048, "oversized VM request");
        let mut socket = UnixStream::connect(self.root.join("agent/control.sock")).await?;
        ensure!(socket.peer_cred()?.uid() == 0, "unexpected VM broker owner");
        socket.write_all(request).await?;
        socket.shutdown().await?;
        let mut bytes = Vec::new();
        socket.take(8193).read_to_end(&mut bytes).await?;
        ensure!(bytes.len() <= 8192, "oversized broker response");
        Ok(bytes)
    }
}

impl VmControl for Control {
    fn accepts_direct_deployments(&self) -> bool {
        true
    }

    fn ready_for_tasks(&self) -> bool {
        activation().is_ok()
    }

    fn ready_boot(&self) -> Option<asp_protocol::ReadyBoot> {
        let active = activation().ok()?;
        Some(asp_protocol::ReadyBoot {
            service_id: active.service,
            host_identity_sha256: active.host_identity_sha256,
        })
    }

    fn cached_archive(&self) -> Option<asp_protocol::CachedArchive> {
        let data = packages::root_text(Path::new(vm_capacity::CACHE), 1024).ok()?;
        let mut hint: asp_protocol::CachedArchive = serde_json::from_str(&data).ok()?;
        // Always apply this boot's ceiling, including on a returning VM.
        hint.storage_limit_bytes = self.budget.storage_limit_bytes;
        Some(hint)
    }

    fn uses_live_storage(&self) -> bool {
        true
    }

    fn storage_bytes(&self) -> Option<u64> {
        Some(vm_capacity::mounted_data().map_or(0, |(_, free)| self.budget.storage_bytes(free)))
    }

    fn invoke(&self, req: VmRequest) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async move {
            let active = activation().map_err(|_| anyhow::anyhow!("registration only"))?;
            let workload = Workload {
                root: active.root()?,
                asp_origin: &self.asp_origin,
            };
            if let VmRequest::Start { service, .. }
            | VmRequest::ReadReady { service, .. }
            | VmRequest::Stop { service }
            | VmRequest::Clean { service }
            | VmRequest::Status { service } = req
            {
                ensure!(service == active.service, "task for another Service");
            }
            let local = match req {
                VmRequest::Start {
                    service,
                    operation_id,
                    revision,
                } => packages::prepare(&workload, service, operation_id, revision)
                    .await
                    .map_err(|_| anyhow::anyhow!("VM package preparation refused"))?,
                _ => None,
            };
            let bytes = workload.exchange(&serde_json::to_vec(&req)?).await?;
            let realm = match req {
                VmRequest::ReadReady {
                    service,
                    operation_id,
                    revision,
                } => Some(packages::assigned_realm(
                    &workload,
                    service,
                    operation_id,
                    revision,
                )?),
                _ => None,
            };
            let reply = response(req, &bytes, realm.as_deref())
                .map_err(|_| anyhow::anyhow!("VM broker rejected the request"))?;
            if let Some(package) = local {
                package.complete()?;
            }
            Ok(reply)
        })
    }
}

fn validate_root(root: &Path) -> Result<()> {
    ensure!(
        root == Path::new(POOL) && root.canonicalize()?.as_os_str() == root.as_os_str(),
        "untrusted service root"
    );
    for part in root.ancestors() {
        let md = part.symlink_metadata()?;
        ensure!(
            md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0,
            "untrusted service directory"
        );
    }
    Ok(())
}

pub(super) async fn run(root: PathBuf, config: PathBuf) -> Result<()> {
    use rustix::process::geteuid;
    validate_root(&root)?;
    ensure!(
        Path::new(FRESH_PROFILE).symlink_metadata()?.is_file(),
        "Fresh ASP profile required"
    );
    ensure!(
        !geteuid().is_root() && config == Path::new(vm_capacity::CONFIG),
        "invalid Agent principal or config"
    );
    let pin = root.join("agent/provider");
    let md = root.join("agent").symlink_metadata()?;
    ensure!(
        md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0,
        "untrusted enrollment directory"
    );
    let parsed: toml::Value = toml::from_str(&packages::root_text(&config, 65536)?)
        .map_err(|_| anyhow::anyhow!("invalid Agent configuration"))?;
    let budget = vm_capacity::validate(&parsed)?;
    ensure!(
        parsed.get("ca_certificate").and_then(toml::Value::as_str)
            == root.join("agent/asp-ca.pem").to_str(),
        "unapproved VM configuration"
    );
    packages::state()?;
    let domain = packages::root_text(&pin, 256)?.trim().to_owned();
    let asp_url = parsed
        .get("asp_url")
        .and_then(|p| p.as_str())
        .unwrap_or_default();
    ensure!(
        actr_protocol::uri::ActrUri::from_domain(&domain)?.domain() == domain
            && asp_endpoint::validate_asp_url_for_domain(asp_url, &domain).is_ok(),
        "unexpected ASP endpoint"
    );
    asp_agent::run_vm(
        &config,
        Arc::new(Control {
            asp_origin: asp_url.trim_end_matches('/').to_owned(),
            budget,
        }),
    )
    .await
    .map_err(|_| anyhow::anyhow!("VM Agent stopped"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn registration_cannot_schedule_or_probe_workloads() {
        let control = Control {
            asp_origin: String::new(),
            budget: vm_capacity::Budget {
                cpu_millis: 1000,
                memory_bytes: 1 << 30,
                storage_limit_bytes: Some(4096),
            },
        };
        assert_eq!(control.storage_bytes(), Some(0));
        assert!(control.accepts_direct_deployments());
        assert!(!control.ready_for_tasks());
        assert!(control.ready_boot().is_none());
        assert!(!control.accepts_authorizations());
        assert!(control.stage_authorizations(None).await.is_err());
        assert!(control.uses_live_storage());
        for req in [
            VmRequest::List,
            VmRequest::Start {
                service: Uuid::new_v4(),
                operation_id: Uuid::new_v4(),
                revision: 1,
            },
        ] {
            assert_eq!(
                control.invoke(req).await.unwrap_err().to_string(),
                "registration only"
            );
        }
    }
    #[test]
    fn activation_only_selects_a_service_below_data() {
        let mut activation = Activation {
            service: Uuid::from_u128(8),
            host_identity_sha256: [2; 32],
            broker_pid: 42,
            device: 4,
        };
        assert_eq!(
            activation.root().unwrap(),
            Path::new("/data/nahwa-00000000000000000000000000000008")
        );
        activation.host_identity_sha256 = [0; 32];
        assert!(activation.root().is_err());
        activation.host_identity_sha256 = [2; 32];
        activation.service = Uuid::nil();
        assert!(activation.root().is_err());
        activation.service = Uuid::max();
        assert!(activation.root().is_err());
    }

    #[test]
    fn action_and_ready_identity_cannot_be_substituted() {
        let ready = VmRequest::ReadReady {
            service: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            revision: 1,
        };
        let valid = br#"{"ok":true,"id":"2af01.k7m2q9xh@test.example"}"#;
        assert!(response(ready, valid, Some("k7m2q9xh@test.example")).is_ok());
        assert!(response(VmRequest::List, valid, Some("k7m2q9xh@test.example")).is_err());
        for invalid in [
            br#"{"ok":true,"id":"2af01.k7m2q9xh@example.invalid"}"#.as_slice(),
            br#"{"ok":false,"id":"2af01.k7m2q9xh@test.example"}"#,
            br#"{"ok":true,"ok":false}"#,
            br#"{"ok":true,"status":"ready"}"#,
            &vec![b' '; 8193],
        ] {
            assert!(response(ready, invalid, Some("k7m2q9xh@test.example")).is_err());
        }
    }
}
