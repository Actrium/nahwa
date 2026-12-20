//! Purpose-specific Actrium command profiles. Each deployed process is built
//! with one role. No privileged role is selected from a deployment document.
#[cfg(any(feature = "agent", feature = "launcher", feature = "runtime"))]
use actr_cli::host::{self, Capability, Command};
use anyhow::{Result, ensure};

#[cfg(all(feature = "agent", target_os = "linux", target_arch = "x86_64"))]
mod agent;
#[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
mod discovery;
#[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
mod inputs;
#[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
mod managed;
#[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
mod protected;

#[cfg(any(feature = "agent", feature = "launcher", feature = "runtime"))]
struct Profile;

#[cfg(feature = "runtime")]
fn service_identity() -> &'static str {
    // The release tool inspects this unique read-only marker without running
    // an untrusted candidate. Keep it attached to the actual displayed value.
    let marked = std::hint::black_box(concat!(
        "ACTR-RUNTIME-V2\0actr ",
        env!("CARGO_PKG_VERSION"),
        " (service runtime) hyper ",
        env!("ACTR_HYPER_VERSION"),
        " revision ",
        env!("ACTR_SDK_REVISION"),
        "\0",
    ));
    &marked["ACTR-RUNTIME-V2\0".len()..marked.len() - 1]
}

fn single_profile(flags: [bool; 4]) -> Result<()> {
    ensure!(
        flags.into_iter().filter(|v| *v).count() == 1,
        "build an executable with exactly one command profile"
    );
    Ok(())
}

#[cfg(any(feature = "agent", feature = "launcher", feature = "runtime"))]
impl host::Host for Profile {
    fn capabilities(&self) -> &[Capability] {
        &[
            #[cfg(all(feature = "agent", target_os = "linux", target_arch = "x86_64"))]
            Capability::Agent,
            #[cfg(all(feature = "launcher", target_os = "linux", target_arch = "x86_64"))]
            Capability::Broker,
            #[cfg(all(feature = "launcher", target_os = "linux", target_arch = "x86_64"))]
            Capability::Workload,
            #[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
            Capability::ManagedRelay,
        ]
    }

    async fn execute(&self, command: Command) -> Result<()> {
        match command {
            Command::Version => {
                #[cfg(feature = "runtime")]
                println!("{}", service_identity());
                #[cfg(not(feature = "runtime"))]
                println!("actr {} (service runtime)", env!("CARGO_PKG_VERSION"));
                Ok(())
            }
            #[cfg(all(feature = "agent", target_os = "linux", target_arch = "x86_64"))]
            Command::Agent { root, config } => agent::run(root, config).await,
            #[cfg(all(feature = "launcher", target_os = "linux", target_arch = "x86_64"))]
            Command::Broker { root, service } => {
                ensure!(
                    rustix::process::geteuid().is_root(),
                    "broker identity required"
                );
                nahwa_launcher::control::serve(&root, service).await
            }
            #[cfg(all(feature = "launcher", target_os = "linux", target_arch = "x86_64"))]
            Command::Workload { root, deployment } => {
                ensure!(
                    rustix::process::geteuid().is_root(),
                    "workload supervisor identity required"
                );
                nahwa_launcher::workload::run(&root, &deployment).await
            }
            #[cfg(all(feature = "runtime", target_os = "linux", target_arch = "x86_64"))]
            Command::ManagedRelay {
                directory,
                ipc,
                guest_uid,
                deployment,
            } => protected::managed_service(&directory, &ipc, guest_uid, &deployment)
                .await
                .map_err(|e| {
                    let stage = e.downcast_ref::<Stage>().map_or("control", |s| s.0);
                    anyhow::anyhow!("Protected relay stopped during {stage}")
                }),
            #[cfg(not(all(
                feature = "agent",
                feature = "launcher",
                feature = "runtime",
                target_os = "linux",
                target_arch = "x86_64"
            )))]
            _ => anyhow::bail!("command is not available to this process"),
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let profiles = [
        cfg!(feature = "runtime"),
        cfg!(feature = "agent"),
        cfg!(feature = "launcher"),
        cfg!(feature = "operator"),
    ];
    single_profile(profiles)?;
    #[cfg(feature = "operator")]
    if profiles[3] {
        return nahwa_operator::run_cli(env!("CARGO_PKG_VERSION")).await;
    }
    #[cfg(any(feature = "agent", feature = "launcher", feature = "runtime"))]
    return host::run(&Profile).await;
    #[cfg(not(any(feature = "agent", feature = "launcher", feature = "runtime")))]
    unreachable!("the command profile was validated");
}

#[cfg(test)]
#[test]
fn feature_unification_cannot_expand_a_deployed_process() {
    for bits in 0u8..16 {
        let flags = std::array::from_fn(|i| bits & (1 << i) != 0);
        assert_eq!(single_profile(flags).is_ok(), bits.count_ones() == 1);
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
