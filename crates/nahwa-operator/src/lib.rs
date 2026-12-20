//! Operator tools. Only the live Verifier can issue a compute grant.
use anyhow::Result;
use clap::{Args, Parser, Subcommand, builder::NonEmptyStringValueParser};
use nahwa_evidence::{hex_bytes, profile::cloud_h20};
use serde_json::json;
use std::path::PathBuf;

mod evidence;
mod release;
#[cfg(target_os = "linux")]
mod spool;

#[derive(Debug, Parser)]
#[command(name = "actr")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    #[command(long_flag = "version")]
    Version,
    Confidential {
        #[command(subcommand)]
        operation: Operation,
    },
}

#[derive(Debug, Subcommand)]
enum Operation {
    Evidence {
        #[command(subcommand)]
        operation: Evidence,
    },
    Approve {
        document: PathBuf,
        key: PathBuf,
        folder: PathBuf,
    },
    Profile {
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        reference: String,
    },
    #[cfg(target_os = "linux")]
    CheckSpool { root: PathBuf, policy: PathBuf },
    SignDeployment {
        document: PathBuf,
        key: PathBuf,
        release: PathBuf,
        output: PathBuf,
    },
    #[cfg(target_os = "linux")]
    Inventory { root: PathBuf },
    #[cfg(target_os = "linux")]
    Recover { root: PathBuf, lease: PathBuf },
}

#[derive(Debug, Subcommand)]
enum Evidence {
    Inspect(EvidenceScope),
    Verify {
        #[command(flatten)]
        scope: EvidenceScope,
        config: PathBuf,
    },
    Audit {
        #[arg(value_parser = NonEmptyStringValueParser::new())]
        operator_pub_hex: String,
        deployment_dir: PathBuf,
    },
}

#[derive(Debug, Args)]
struct EvidenceScope {
    #[arg(value_parser = NonEmptyStringValueParser::new())]
    context: String,
    #[arg(value_parser = NonEmptyStringValueParser::new())]
    reference: String,
    #[arg(value_parser = NonEmptyStringValueParser::new())]
    profile: String,
    #[arg(value_parser = NonEmptyStringValueParser::new())]
    frame_sha256: String,
}

/// Run the administrative command tree for the operator-only executable.
pub async fn run_cli(version: &str) -> Result<()> {
    let Command::Confidential { operation } = Cli::parse().command else {
        println!("actr {version} (service runtime)");
        return Ok(());
    };

    let result = match operation {
        Operation::Evidence { operation } => match operation {
            Evidence::Inspect(scope) => evidence::inspect(
                &scope.context,
                &scope.reference,
                &scope.profile,
                &scope.frame_sha256,
            )?,
            Evidence::Verify { scope, config } => {
                evidence::verify(
                    &scope.context,
                    &scope.reference,
                    &scope.profile,
                    &scope.frame_sha256,
                    &config,
                )
                .await?
            }
            Evidence::Audit {
                operator_pub_hex,
                deployment_dir,
            } => evidence::audit(&operator_pub_hex, &deployment_dir)?,
        },
        Operation::Approve {
            document,
            key,
            folder,
        } => release::approve(&document, &key, &folder)?,
        Operation::Profile { reference } => {
            let profile = cloud_h20(hex_bytes(&reference)?);
            let digest = profile.digest().map_err(anyhow::Error::msg)?;
            json!({"profile_sha256": hex::encode(digest)})
        }
        #[cfg(target_os = "linux")]
        Operation::CheckSpool { root, policy } => spool::check(&root, &policy).await?,
        Operation::SignDeployment {
            document,
            key,
            release,
            output,
        } => release::deployment(&document, &key, &release, &output)?,
        #[cfg(target_os = "linux")]
        Operation::Inventory { root } => {
            let snapshot = nahwa_launcher::inventory::measure(&root)?;
            snapshot.plan(&root)?;
            json!({"inventory":snapshot,"sha256":hex::encode(snapshot.digest())})
        }
        #[cfg(target_os = "linux")]
        Operation::Recover { root, lease } => {
            nahwa_launcher::recover::reconcile(&root, &lease).await?;
            json!({"released":true,"admission":false})
        }
    };
    println!("{result}");
    Ok(())
}

#[cfg(test)]
mod cli_tests {
    use super::*;
    use clap::{CommandFactory, error::ErrorKind};

    #[test]
    fn operator_accepts_only_its_explicit_commands() {
        Cli::command().debug_assert();
        for version in ["version", "--version"] {
            assert!(matches!(
                Cli::try_parse_from(["actr", version]).unwrap().command,
                Command::Version
            ));
        }
        for tail in [
            "evidence inspect c r p f",
            "evidence verify c r p f cfg",
            "evidence audit k d",
            "approve doc k d",
            "profile r",
            "sign-deployment doc k release out",
        ] {
            assert!(
                Cli::try_parse_from(
                    ["actr", "confidential"]
                        .into_iter()
                        .chain(tail.split_whitespace())
                )
                .is_ok(),
                "{tail}"
            );
        }
        #[cfg(target_os = "linux")]
        for tail in ["check-spool r p", "inventory r", "recover r l"] {
            assert!(
                Cli::try_parse_from(
                    ["actr", "confidential"]
                        .into_iter()
                        .chain(tail.split_whitespace())
                )
                .is_ok(),
                "{tail}"
            );
        }
        assert!(matches!(
            Cli::try_parse_from(["actr", "confidential", "evidence", "audit", "key", "path with spaces"])
                .unwrap()
                .command,
            Command::Confidential {
                operation: Operation::Evidence {
                    operation: Evidence::Audit { deployment_dir, .. },
                },
            } if deployment_dir == std::path::Path::new("path with spaces")
        ));
        for tail in [
            "unknown",
            "broker --root r --service s",
            "workload --root r --deployment d",
            "-- workload",
            "evidence broker",
            "evidence inspect a b c",
            "evidence verify-boot n r s o",
            "approve d k f extra",
            "policy spec",
            "runtime status r",
            "recover r",
        ] {
            assert!(
                Cli::try_parse_from(
                    ["actr", "confidential"]
                        .into_iter()
                        .chain(tail.split_whitespace())
                )
                .is_err(),
                "{tail}"
            );
        }
        assert!(
            Cli::try_parse_from(["actr", "confidential", "broker", "--help"])
                .is_err_and(|error| error.kind() != ErrorKind::DisplayHelp)
        );
    }
}
