//! Mount local storage, enroll the Agent and independently confirm its boot.
#[cfg(any(test, target_os = "linux"))]
mod asp_endpoint;
#[cfg(target_os = "linux")]
mod boot;
#[cfg(any(test, target_os = "linux"))]
mod bootstrap;
#[cfg(any(test, target_os = "linux"))]
mod bootstrap_net;
#[cfg(any(test, target_os = "linux"))]
mod cloud;
#[cfg(any(test, target_os = "linux"))]
mod enrollment;
#[cfg(any(test, target_os = "linux"))]
mod fresh;
#[cfg(any(test, target_os = "linux"))]
mod metadata;
#[cfg(any(test, target_os = "linux"))]
mod network;
#[cfg(any(test, target_os = "linux"))]
mod release_trust;
#[cfg(any(target_os = "linux", test))]
mod state;
#[cfg(any(test, target_os = "linux"))]
mod vm_capacity;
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
            if std::io::stdin().take(4097).read_to_end(&mut input).is_ok() && input.len() <= 4096 {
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
            arg.and_then(|value| value.into_string().ok())
                .and_then(|value| uuid::Uuid::parse_str(&value).ok())
        };
        let service = uuid(args.next());
        let operation = uuid(args.next());
        let revision = args
            .next()
            .and_then(|value| value.into_string().ok())
            .and_then(|value| value.parse::<u64>().ok());
        if let (Some(service), Some(operation), Some(revision), None) =
            (service, operation, revision, args.next())
        {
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
    if args.next().is_some() {
        return std::process::ExitCode::FAILURE;
    }
    if cmd == "--version" || cmd == "version" {
        println!("nahwa-provision {}", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    if cmd == "pool-identity" && rustix::process::geteuid().is_root() {
        return match fresh::public_boot_identity() {
            Ok(identity) => {
                println!("{identity}");
                std::process::ExitCode::SUCCESS
            }
            Err(_) => {
                eprintln!("ACTRIUM_POOL_IDENTITY_UNAVAILABLE");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if cmd == "watch-boot" && rustix::process::geteuid().is_root() {
        let mut failed = false;
        loop {
            let unavailable = fresh::sync_boot().is_err();
            if unavailable && !failed {
                eprintln!("ACTRIUM_BOOT_BINDING_UNAVAILABLE");
            }
            failed = unavailable;
            std::thread::sleep(std::time::Duration::from_secs(15));
        }
    }
    if cmd == "sync-boot" && rustix::process::geteuid().is_root() {
        return match fresh::sync_boot() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(_) => {
                eprintln!("ACTRIUM_BOOT_BINDING_UNAVAILABLE");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if cmd != "boot" || !rustix::process::geteuid().is_root() {
        eprintln!("ACTRIUM_PROVISION_COMMAND_REJECTED");
        return std::process::ExitCode::FAILURE;
    }
    boot::execute()
}

#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("guest provisioning requires Linux")
}
