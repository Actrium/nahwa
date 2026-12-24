//! Authorize a single attached service volume. No result grants workload admission.
#[cfg(any(test, target_os = "linux"))]
mod asp_endpoint;
#[cfg(target_os = "linux")]
mod boot;
#[cfg(any(test, target_os = "linux"))]
mod bootstrap;
#[cfg(any(test, target_os = "linux"))]
mod bootstrap_net;
#[cfg(any(test, target_os = "linux"))]
mod enrollment;
#[cfg(any(test, target_os = "linux"))]
mod fresh;
#[cfg(any(test, target_os = "linux"))]
mod grants;
#[cfg(any(test, target_os = "linux"))]
mod metadata;
#[cfg(any(test, target_os = "linux"))]
mod network;
#[cfg(any(test, target_os = "linux"))]
mod registration;
#[cfg(any(test, target_os = "linux"))]
mod release_trust;
#[cfg(any(test, target_os = "linux"))]
mod seed;
#[cfg(any(test, target_os = "linux"))]
mod volume;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(cmd) = args.next() else {
        return std::process::ExitCode::FAILURE;
    };
    if cmd == "accelerator-slot" && rustix::process::geteuid().is_root() {
        use std::io::Read;
        let op = args.next().and_then(|value| value.into_string().ok());
        let service = args
            .next()
            .and_then(|value| value.into_string().ok())
            .and_then(|value| uuid::Uuid::parse_str(&value).ok());
        if let (Some(op), Some(service), None) = (op, service, args.next()) {
            let mut input = Vec::new();
            if std::io::stdin().take(4097).read_to_end(&mut input).is_ok()
                && input.len() <= 4096
            {
                match fresh::accelerator_slot(&op, service, &input) {
                    Ok(reply) => {
                        println!("{reply}");
                        return std::process::ExitCode::SUCCESS;
                    }
                    Err(err) if fresh::is_transient_asp_error(&err) => {
                        eprintln!("ACTRIUM_ACCELERATOR_SLOT_REJECTED");
                        return std::process::ExitCode::from(75);
                    }
                    Err(_) => {}
                }
            }
        }
        eprintln!("ACTRIUM_ACCELERATOR_SLOT_REJECTED");
        return std::process::ExitCode::FAILURE;
    }
    if cmd == "verify-direct-deployment" && rustix::process::geteuid().is_root() {
        let uuid = |arg: Option<std::ffi::OsString>| {
            arg.and_then(|value| value.into_string().ok()).and_then(|value| uuid::Uuid::parse_str(&value).ok())
        };
        let service = uuid(args.next());
        let operation = uuid(args.next());
        let revision = args.next().and_then(|value| value.into_string().ok()).and_then(|value| value.parse::<u64>().ok());
        if let (Some(service), Some(operation), Some(revision), None) = (service, operation, revision, args.next()) {
            match fresh::deployment_approval(service, operation, revision) {
                Ok(approval) => {
                    println!("{approval}");
                    return std::process::ExitCode::SUCCESS;
                }
                Err(err) if fresh::is_transient_asp_error(&err) => {
                    eprintln!("ACTRIUM_DIRECT_DEPLOYMENT_REJECTED");
                    return std::process::ExitCode::from(75);
                }
                Err(_) => {}
            }
        }
        eprintln!("ACTRIUM_DIRECT_DEPLOYMENT_REJECTED");
        return std::process::ExitCode::FAILURE;
    }
    if (cmd == "verify-broker" || cmd == "verify-current") && rustix::process::geteuid().is_root() {
        let service = args
            .next()
            .and_then(|v| v.into_string().ok())
            .and_then(|v| uuid::Uuid::parse_str(&v).ok());
        let expected = if cmd == "verify-current" {
            let Some(pin) = args.next().and_then(|v| v.into_string().ok()) else {
                return std::process::ExitCode::FAILURE;
            };
            Some(pin)
        } else {
            None
        };
        if let Some(service) = service
            && args.next().is_none()
        {
            return match grants::verify_broker(service, expected.as_deref()) {
                Ok(()) => std::process::ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("ACTRIUM_WORKLOAD_GRANT_REJECTED");
                    if expected.is_some() {
                        grants::current_failure_exit(&error)
                    } else {
                        std::process::ExitCode::FAILURE
                    }
                }
            };
        }
        eprintln!("ACTRIUM_WORKLOAD_GRANT_REJECTED");
        return std::process::ExitCode::FAILURE;
    }
    if args.next().is_some() {
        return std::process::ExitCode::FAILURE;
    }
    if cmd == "--version" || cmd == "version" {
        println!("nahwa-provision {}", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    if cmd == "pool-identity" && rustix::process::geteuid().is_root() {
        if let Ok(Some(_)) = fresh::load() {
            return match fresh::public_boot_identity() {
                Ok(identity) => { println!("{identity}"); std::process::ExitCode::SUCCESS }
                Err(_) => std::process::ExitCode::FAILURE,
            };
        }
        return match enrollment::registered_pool() {
            Ok((pool, agent)) => {
                println!(
                    "{}",
                    serde_json::json!({
                        "pool": pool,
                        "agent_sha256": hex::encode(agent),
                    })
                );
                std::process::ExitCode::SUCCESS
            }
            Err(_) => {
                eprintln!("ACTRIUM_POOL_IDENTITY_UNAVAILABLE");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if cmd == "activate-fresh-volume" && rustix::process::geteuid().is_root() {
        return match fresh::activate_volume() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(_) => {
                eprintln!("ACTRIUM_FRESH_VOLUME_REJECTED");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if cmd == "activate-storage" && rustix::process::geteuid().is_root() {
        return match grants::verify_delivery(true) {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(_) => {
                eprintln!("ACTRIUM_STORAGE_ACTIVATION_REJECTED");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if (cmd == "verify-storage" || cmd == "verify-grants" || cmd == "verify-delivery")
        && rustix::process::geteuid().is_root()
    {
        let result = if cmd == "verify-delivery" {
            grants::verify_delivery(false)
        } else {
            grants::verify_local(cmd == "verify-storage")
        };
        return match result {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(_) => {
                eprintln!("ACTRIUM_GRANTS_REJECTED");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if cmd != "boot" || !rustix::process::geteuid().is_root() {
        return std::process::ExitCode::FAILURE;
    }
    boot::execute()
}

#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("guest provisioning requires Linux")
}
