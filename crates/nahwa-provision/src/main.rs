//! Authorize a single attached service volume. No result grants workload admission.
#[cfg(target_os = "linux")]
mod boot;
#[cfg(any(test, target_os = "linux"))]
mod bootstrap;
#[cfg(any(test, target_os = "linux"))]
mod bootstrap_net;
#[cfg(any(test, target_os = "linux"))]
mod enrollment;
#[cfg(any(test, target_os = "linux"))]
mod metadata;
#[cfg(any(test, target_os = "linux"))]
mod network;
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
    if args.next().is_some() {
        return std::process::ExitCode::FAILURE;
    }
    if cmd == "--version" || cmd == "version" {
        println!("nahwa-provision {}", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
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
