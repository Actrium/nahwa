//! Transport-only composition for a verified managed OCI guest.
#[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
mod discovery;
#[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
mod front;
#[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
mod managed;
#[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
mod protected;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    if let Err(error) = start().await {
        eprintln!("{error}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

async fn start() -> anyhow::Result<()> {
    use clap::{Parser, Subcommand};
    #[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
    use std::path::PathBuf;
    #[derive(Parser)]
    struct Arguments {
        #[command(subcommand)]
        command: Command,
    }
    #[derive(Subcommand)]
    enum Command {
        /// Show the standalone, signed Runtime version.
        Version,
        #[cfg(feature = "operator")]
        /// Workstation-only diagnostic, evidence and approval tools.
        Confidential {
            #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
            args: Vec<String>,
        },
        #[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
        Oci {
            #[command(subcommand)]
            action: Action,
        },
    }
    #[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
    #[derive(Subcommand)]
    enum Action {
        ManagedRelay {
            #[arg(long)]
            directory: PathBuf,
            #[arg(long)]
            ipc: PathBuf,
            #[arg(long)]
            guest_uid: u32,
            #[arg(long)]
            deployment: PathBuf,
        },
    }
    match Arguments::parse().command {
        Command::Version => {
            println!("actr {} (service runtime)", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        #[cfg(feature = "operator")]
        Command::Confidential { args } => nahwa_operator::run(args).await,
        #[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
        Command::Oci {
            action:
                Action::ManagedRelay {
                    directory,
                    ipc,
                    guest_uid,
                    deployment,
                },
        } => protected::managed_service(&directory, &ipc, guest_uid, &deployment)
            .await
            .map_err(|e| {
                let stage = e.downcast_ref::<Stage>().map_or("control", |s| s.0);
                anyhow::anyhow!("Protected relay stopped during {stage}")
            }),
    }
}
#[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
#[derive(Debug)]
struct Stage(&'static str);
#[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
impl std::fmt::Display for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
