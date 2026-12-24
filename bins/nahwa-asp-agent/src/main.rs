//! Private composition of the public VM Agent and a measured launcher.
use anyhow::{Result, ensure};
use asp_agent::{VmControl, VmRequest};
use clap::{Parser, Subcommand};
use serde::Deserialize;
use std::{
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
#[cfg(any(test, feature = "launcher"))]
use uuid::Uuid;

#[allow(dead_code)]
#[path = "../../../crates/nahwa-provision/src/asp_endpoint.rs"]
mod asp_endpoint;

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    mode: Mode,
}

#[derive(Subcommand)]
enum Mode {
    Run {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        config: PathBuf,
    },
    #[cfg(feature = "launcher")]
    Broker {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        service: Uuid,
    },
    #[cfg(feature = "launcher")]
    Workload {
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        deployment: PathBuf,
    },
}

struct Control(PathBuf, String);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    ok: bool,
    id: Option<String>,
    status: Option<String>,
}

fn response(req: VmRequest, bytes: &[u8], audience: &str) -> Result<Vec<u8>> {
    ensure!(bytes.len() <= 8192, "oversized broker response");
    let r: Reply = serde_json::from_slice(bytes)?;
    ensure!(r.ok, "protected workload request refused");
    match (req, r.id, r.status) {
        (VmRequest::Status { .. } | VmRequest::List, None, Some(status)) => Ok(status.into_bytes()),
        (VmRequest::ReadReady { .. }, Some(id), None) => {
            let actor =
                actr_protocol::verifier::canonical_actr_id(&id).map_err(anyhow::Error::msg)?;
            ensure!(
                actor
                    .realm
                    .split_once('@')
                    .is_some_and(|(_, d)| d == audience),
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

impl VmControl for Control {
    fn invoke(&self, req: VmRequest) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async move {
            let mut socket = UnixStream::connect(&self.0).await?;
            ensure!(socket.peer_cred()?.uid() == 0, "unexpected VM broker owner");
            let request = serde_json::to_vec(&req)?;
            ensure!(request.len() <= 2048, "oversized VM request");
            socket.write_all(&request).await?;
            socket.shutdown().await?;
            let mut bytes = Vec::new();
            socket.take(8193).read_to_end(&mut bytes).await?;
            response(req, &bytes, &self.1)
        })
    }
}

fn validate_root(root: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let md = root.symlink_metadata()?;
    ensure!(
        root.parent() == Some(Path::new("/data"))
            && root
                .file_name()
                .and_then(|v| v.to_str())
                .is_some_and(|s| s.starts_with("nahwa-")
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)))
            && root.canonicalize()? == root
            && md.is_dir()
            && md.uid() == 0
            && md.mode() & 0o022 == 0,
        "untrusted service root"
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    use rustix::process::geteuid;
    match Args::parse().mode {
        Mode::Run { root, config } => {
            validate_root(&root)?;
            ensure!(
                !geteuid().is_root() && config == root.join("agent/config.toml"),
                "invalid Agent principal or config"
            );
            let parsed: toml::Value = toml::from_str(&std::fs::read_to_string(&config)?)?;
            use std::os::unix::fs::MetadataExt;
            let pin = root.join("agent/provider");
            for path in [root.join("agent"), pin.clone(), config.clone()] {
                let m = path.symlink_metadata()?;
                ensure!(
                    !m.is_symlink() && m.uid() == 0 && m.mode() & 0o022 == 0,
                    "untrusted enrollment input"
                );
            }
            let domain = std::fs::read_to_string(pin)?.trim().to_owned();
            ensure!(
                actr_protocol::uri::ActrUri::from_domain(&domain)?.domain() == domain
                    && parsed
                        .get("asp_url")
                        .and_then(|p| p.as_str())
                        .is_some_and(|u| asp_endpoint::validate_asp_url_for_domain(u, &domain).is_ok()),
                "unexpected ASP endpoint"
            );
            asp_agent::run_vm(
                &config,
                Arc::new(Control(root.join("agent/control.sock"), domain)),
            )
            .await
        }
        #[cfg(all(target_os = "linux", feature = "launcher"))]
        Mode::Broker { root, service } => {
            validate_root(&root)?;
            ensure!(geteuid().is_root(), "broker identity required");
            nahwa_launcher::control::serve(&root, service).await
        }
        #[cfg(all(target_os = "linux", feature = "launcher"))]
        Mode::Workload { root, deployment } => {
            validate_root(&root)?;
            ensure!(geteuid().is_root(), "launcher identity required");
            nahwa_launcher::workload::run(&root, &deployment).await
        }
        #[cfg(all(not(target_os = "linux"), feature = "launcher"))]
        _ => anyhow::bail!("protected execution requires Linux"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn action_and_ready_identity_cannot_be_substituted() {
        let ready = VmRequest::ReadReady {
            service: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            revision: 1,
        };
        let valid = br#"{"ok":true,"id":"2af01.k7m2q9xh@test.example"}"#;
        assert!(response(ready, valid, "test.example").is_ok());
        assert!(response(VmRequest::List, valid, "test.example").is_err());
        for invalid in [
            br#"{"ok":true,"id":"2af01.k7m2q9xh@example.invalid"}"#.as_slice(),
            br#"{"ok":false,"id":"2af01.k7m2q9xh@test.example"}"#,
            br#"{"ok":true,"ok":false}"#,
            br#"{"ok":true,"status":"ready"}"#,
            &vec![b' '; 8193],
        ] {
            assert!(response(ready, invalid, "test.example").is_err());
        }
    }
}
