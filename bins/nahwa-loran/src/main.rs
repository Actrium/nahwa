//! Fresh ASP compute verification and public Realm key lookup.
mod compute;
mod hardware;
mod release_baseline;
use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Mode,
}

#[derive(Subcommand)]
enum Mode {
    /// Authenticate one ASP-approved Test deployment using the colocated Signer.
    Compute(ComputeArgs),
    /// Resolve the current public Realm assurance key from the local Test Signer.
    ComputeKey {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        realm: String,
        #[arg(long, default_value = "http://127.0.0.1:19450")]
        signer_endpoint: String,
    },
}

#[derive(clap::Args)]
struct ComputeArgs {
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    approval: PathBuf,
    #[arg(long)]
    vendor: PathBuf,
    /// Independently approved, measured bootstrap profile for direct Test deployments.
    #[arg(long)]
    fresh_asp_profile_sha256: String,
    /// Locally trusted ASP domain for direct approvals.
    #[arg(long)]
    asp_audience: String,
    /// Directory with the independently approved OS release baseline.
    #[arg(long)]
    release_baseline: PathBuf,
    /// Rollback floor retained by the verifier administrator across restarts.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    minimum_baseline_generation: u64,
    /// Loopback gRPC endpoint of the colocated Signer.
    #[arg(long, default_value = "http://127.0.0.1:19450")]
    signer_endpoint: String,
    /// Optional ASP SQLite store path under the authority directory.
    #[arg(long)]
    asp_store: Option<PathBuf>,
    /// Loopback TCP port for the compute verifier HTTP listener.
    #[arg(long, default_value_t = 29445)]
    listen_port: u16,
}

#[tokio::main]
async fn main() -> Result<()> {
    match Args::parse().command {
        Mode::Compute(args) => {
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::WARN)
                .with_ansi(false)
                .with_target(false)
                .init();
            compute::serve(args).await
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_direct_deployment_with_a_baseline_is_supported() {
        let args = [
            "nahwa-loran",
            "compute",
            "--config",
            "cfg",
            "--approval",
            "dir",
            "--vendor",
            "vendor",
            "--asp-audience",
            "asp.example",
        ];
        let pins = [
            "--fresh-asp-profile-sha256",
            "digest",
            "--release-baseline",
            "base",
            "--minimum-baseline-generation",
            "1",
        ];
        assert!(Args::try_parse_from(args.into_iter().chain(pins)).is_ok());
        for missing in [0, 2, 4] {
            assert!(
                Args::try_parse_from(
                    args.into_iter().chain(
                        pins.into_iter()
                            .enumerate()
                            .filter_map(|(i, v)| (i / 2 != missing / 2).then_some(v))
                    )
                )
                .is_err()
            );
        }
        assert!(
            Args::try_parse_from(args.into_iter().chain(pins).chain(["--operator", "old"]))
                .is_err()
        );
        assert!(Args::try_parse_from(["nahwa-loran", "local-releases"]).is_err());
    }
}
