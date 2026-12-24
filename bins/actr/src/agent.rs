//! Unprivileged enrollment and authenticated VM control transport.
use anyhow::{Result, ensure};
use asp_agent::{VmControl, VmRequest};
use asp_protocol::authorization::PoolAuthorization;
use serde::Deserialize;
use std::{
    fs::{self, OpenOptions},
    future::Future,
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
#[cfg(test)]
use uuid::Uuid;

mod packages;

#[allow(dead_code)]
#[path = "../../../crates/nahwa-provision/src/asp_endpoint.rs"]
mod asp_endpoint;

const LIMITED: &str = "/run/actrium/registration";
const SPLIT_PROFILE: &str = "/run/actrium/registration-profile.json";
const FRESH_PROFILE: &str = "/etc/actrium/fresh-asp-profile.json";

struct Control {
    root: PathBuf,
    asp_origin: String,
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

impl Control {
    async fn exchange(&self, request: &[u8]) -> Result<Vec<u8>> {
        ensure!(self.root != Path::new(LIMITED), "registration only");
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
    fn accepts_authorizations(&self) -> bool {
        !Path::new(FRESH_PROFILE).exists()
            && (self.root == Path::new(LIMITED) || Path::new(SPLIT_PROFILE).exists())
    }

    fn accepts_direct_deployments(&self) -> bool {
        self.root != Path::new(LIMITED) && Path::new(FRESH_PROFILE).exists()
    }

    fn stage_authorizations(
        &self,
        delivery: Option<PoolAuthorization>,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            ensure!(
                self.accepts_authorizations(),
                "unexpected pool authorization delivery"
            );
            // The systemd unit bind-mounts this private Agent state into the
            // volatile registration root. It is still untrusted to Provisioner.
            let state = Path::new("/var/lib/asp-agent");
            let target = state.join("pool-authorization.json");
            let Some(delivery) = delivery else {
                return match fs::remove_file(target) {
                    Ok(()) => Ok(()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(error) => Err(error.into()),
                };
            };
            ensure!(
                delivery.valid_transport(),
                "invalid pool authorization delivery"
            );
            let pending = state.join(format!(".authorization-{}", uuid::Uuid::new_v4()));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&pending)?;
            let result = (|| -> Result<()> {
                file.write_all(&serde_json::to_vec(&delivery)?)?;
                fs::rename(&pending, target)?;
                Ok(())
            })();
            if result.is_err() {
                let _ = fs::remove_file(&pending);
            }
            result
        })
    }

    fn storage_bytes(&self) -> Option<u64> {
        Some(if self.root == Path::new(LIMITED) {
            0
        } else {
            packages::available(&self.root).unwrap_or(0)
        })
    }

    fn invoke(&self, req: VmRequest) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async move {
            ensure!(self.root != Path::new(LIMITED), "registration only");
            let local = match req {
                VmRequest::Start {
                    service,
                    operation_id,
                    revision,
                } => packages::prepare(self, service, operation_id, revision)
                    .await
                    .map_err(|_| anyhow::anyhow!("VM package preparation refused"))?,
                _ => None,
            };
            let bytes = self.exchange(&serde_json::to_vec(&req)?).await?;
            let realm = match req {
                VmRequest::ReadReady {
                    service,
                    operation_id,
                    revision,
                } => Some(packages::assigned_realm(
                    self,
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
        (root == Path::new(LIMITED)
            || (root.parent() == Some(Path::new("/data"))
                && root.file_name().and_then(|v| v.to_str()).is_some_and(|s| s
                    .starts_with("nahwa-")
                    && s.len() > 6
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)))))
            && root.canonicalize()?.as_os_str() == root.as_os_str(),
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

fn registration_only(config: &toml::Value) -> Result<()> {
    let capacity = config.get("capacity");
    ensure!(
        capacity
            .and_then(|v| v.get("storage_bytes"))
            .and_then(|v| v.as_integer())
            == Some(0)
            && capacity
                .and_then(|v| v.get("profiles"))
                .and_then(|v| v.as_array())
                .is_some_and(Vec::is_empty)
            && config.get("oci_template").is_none(),
        "registration must not advertise workload capacity"
    );
    Ok(())
}

pub(super) async fn run(root: PathBuf, config: PathBuf) -> Result<()> {
    use rustix::process::geteuid;
    validate_root(&root)?;
    ensure!(
        !geteuid().is_root() && config.as_os_str() == root.join("agent/config.toml").as_os_str(),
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
    if root == Path::new(LIMITED) {
        registration_only(&parsed)?;
    }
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
            root,
            asp_origin: asp_url.trim_end_matches('/').to_owned(),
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
            root: LIMITED.into(),
            asp_origin: String::new(),
        };
        assert_eq!(control.storage_bytes(), Some(0));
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
        let mut cfg: toml::Value =
            toml::from_str("[capacity]\nprofiles=[]\nstorage_bytes=0").unwrap();
        registration_only(&cfg).unwrap();
        cfg["capacity"]["profiles"] = toml::Value::Array(vec!["actr.container/1".into()]);
        assert!(registration_only(&cfg).is_err());
        cfg["capacity"]["profiles"] = toml::Value::Array(vec![]);
        cfg["capacity"]["storage_bytes"] = toml::Value::Integer(1);
        assert!(registration_only(&cfg).is_err());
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
