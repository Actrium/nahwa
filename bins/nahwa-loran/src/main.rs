//! Private composition entry points. The local release API has no TCP listener.
mod compute;
mod hardware;
mod release_baseline;
use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use ed25519_dalek::VerifyingKey;
use loran_asp::{
    local::{Policy, management_router},
    store::Store,
};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
    sync::Arc,
};
use tokio::net::UnixListener;
use uuid::Uuid;

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Mode,
}

#[derive(Subcommand)]
enum Mode {
    /// Authenticate one signed Test deployment using the colocated Signer.
    Compute {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        approval: PathBuf,
        #[arg(long)]
        vendor: PathBuf,
        #[arg(long, required_unless_present = "fresh_asp_profile_sha256", conflicts_with = "fresh_asp_profile_sha256")]
        operator: Option<String>,
        /// Independently approved, measured bootstrap profile for direct Test deployments.
        #[arg(long, requires = "release_baseline")]
        fresh_asp_profile_sha256: Option<String>,
        /// Locally trusted ASP domain for signed release approvals.
        #[arg(long)]
        asp_audience: String,
        /// Directory with the independently approved OS release baseline.
        #[arg(long, requires = "minimum_baseline_generation")]
        release_baseline: Option<PathBuf>,
        /// Rollback floor retained by the verifier administrator across restarts.
        #[arg(long, requires = "release_baseline", value_parser = clap::value_parser!(u64).range(1..))]
        minimum_baseline_generation: Option<u64>,
        /// Loopback gRPC endpoint of the colocated Signer.
        #[arg(long, default_value = "http://127.0.0.1:19450")]
        signer_endpoint: String,
        /// Optional ASP SQLite store path under the authority directory.
        #[arg(long)]
        asp_store: Option<PathBuf>,
        /// Loopback TCP port for the compute verifier HTTP listener.
        #[arg(long, default_value_t = 29445)]
        listen_port: u16,
    },
    /// Resolve the current public Realm assurance key from the local Test Signer.
    ComputeKey {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        realm: String,
        #[arg(long, default_value = "http://127.0.0.1:19450")]
        signer_endpoint: String,
    },
    /// Expose the signed metadata route only to the administrator of this host.
    LocalReleases {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        socket: PathBuf,
        #[arg(long)]
        pool: Uuid,
        #[arg(long)]
        operator: String,
        #[arg(long)]
        hardware_profile: String,
        #[arg(long)]
        audience: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Args::parse().command {
        Mode::Compute {
            config,
            approval,
            vendor,
            operator,
            fresh_asp_profile_sha256,
            asp_audience,
            release_baseline,
            minimum_baseline_generation,
            signer_endpoint,
            asp_store,
            listen_port,
        } => {
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::WARN)
                .with_ansi(false)
                .with_target(false)
                .init();
            compute::serve(
                &config,
                &approval,
                &vendor,
                operator.as_deref(),
                fresh_asp_profile_sha256.as_deref(),
                &asp_audience,
                release_baseline.zip(minimum_baseline_generation),
                &signer_endpoint,
                asp_store.as_deref(),
                listen_port,
            )
            .await
        }
        Mode::ComputeKey {
            config,
            realm,
            signer_endpoint,
        } => {
            let (_, key) = compute::authority(&config, &realm, &signer_endpoint).await?;
            println!("{}", hex::encode(key));
            Ok(())
        }
        Mode::LocalReleases {
            state,
            socket,
            pool,
            operator,
            hardware_profile,
            audience,
        } => {
            let parent = socket.parent().context("missing socket directory")?;
            let md = parent.symlink_metadata()?;
            let db = state.symlink_metadata()?;
            ensure!(
                state.is_absolute()
                    && state.canonicalize()? == state
                    && state.starts_with("/data")
                    && db.is_file()
                    && db.nlink() == 1
                    && db.mode() & 0o077 == 0
                    && parent.is_absolute()
                    && parent.canonicalize()? == parent
                    && parent.starts_with("/data")
                    && md.is_dir()
                    && md.uid() == db.uid()
                    && md.mode() & 0o077 == 0,
                "expected an existing restricted ASP store and a private local socket directory"
            );
            let digest = |s: &str| {
                actr_protocol::verifier::decode_digest(s)
                    .filter(|d| *d != [0; 32])
                    .context("invalid trust input")
            };
            let operator = VerifyingKey::from_bytes(&digest(&operator)?)?;
            ensure!(
                !operator.is_weak() && !pool.is_nil(),
                "invalid operator or pool"
            );
            let policy = Policy {
                operator,
                audience,
                pool,
                policy: actr_protocol::verifier::compute::POLICY_VERSION.into(),
                hardware_profile: digest(&hardware_profile)?,
            };
            let listener = UnixListener::bind(&socket)?;
            fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
            let router = management_router(Arc::new(Store::open_existing(&state)?), policy);
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    if let Ok(mut stop) =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    {
                        stop.recv().await;
                    }
                })
                .await?;
            fs::remove_file(&socket)?;
            Ok(())
        }
    }
}
