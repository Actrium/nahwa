//! Trusted launcher for a single ASP-approved operation.
//! Separate processes own enrollment, Hyper, the supervisor and the Guest.
mod authority;
mod boot;
pub use boot::SpoolApproval;
pub(crate) use boot::approved_artifact;
mod monitor;
use crate::{
    assessment,
    authority::Client,
    bundle, control,
    guest::{Guest, GuestListener},
    inventory,
    package::{self, Package},
    relay::{self, Relay},
    runtime::Runtime,
    sandbox::{self, Sandbox},
    slot::Slot,
    view::Volume,
};
use actr_protocol::verifier::{
    compute::execution::{Deployment, Grant, Launch, Registration},
    hash_bytes, now_ms,
};
use anyhow::{Context, Result, ensure};
use asp_protocol::accelerator::Owner;
use authority::Auth;
use boot::Boot;
use ed25519_dalek::{SigningKey, VerifyingKey};
use nahwa_evidence::hex_bytes;
use nahwa_gpu::{Assignment, device::PrivateDevices};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    signal::unix::{SignalKind, signal},
    time::{sleep, timeout},
};
use uuid::Uuid;

#[derive(Default)]
struct Running {
    relay: Option<Arc<Relay>>,
    runtime: Option<Runtime>,
    volume: Option<Volume>,
    sandbox: Option<Sandbox>,
    devices: Option<PrivateDevices>,
    guest: Option<Guest>,
    registered: bool,
}

impl Running {
    async fn execute(&mut self, b: &Boot, mut package: Package, slot: &Slot) -> Result<()> {
        let a = &b.accounts;
        b.check_fresh()?;
        slot.check()?;
        let runtime = self
            .runtime
            .insert(Runtime::mount(&b.run, package.runtime_digest()).context("mount runtime")?);
        let volume = self.volume.insert(
            Volume::mount(
                &b.run.join("volume"),
                package.model_views()?,
                a.guest_uid,
                a.guest_gid,
            )
            .context("mount verified model resources")?,
        );
        volume.check()?;
        ensure!(
            !b.run.join("volume/model").try_exists()?,
            "premature model exposure"
        );
        eprintln!("Runtime mounted. Model hidden pending verified admission");
        let guest_log = b.guest_log(&package)?;
        let relay = self.relay.insert(
            b.start_relay(&package, guest_log)
                .await
                .context("managed runtime registration")?,
        );
        slot.check()?;
        let listener = GuestListener::bind(&b.run, a.guest_uid, a.guest_gid, &b.verifier)?;
        let devices = self.devices.insert(slot.private_devices(a.guest_uid)?);
        let (spec, measurement) = b
            .sandbox(slot, runtime, guest_log)
            .context("authorized mount plan")?;
        let sandbox = self
            .sandbox
            .insert(Sandbox::start(spec, devices).context("OCI supervisor startup")?);
        let guest = self.guest.insert(
            listener
                .accept(b.instance, b.deployment.model, slot.generation())
                .await?,
        );
        sandbox
            .bind(guest.pid(), guest.opener(), devices)
            .context("bind Guest process")?;
        let mut host = Host {
            runtime,
            sandbox,
            devices,
            volume,
            slot,
            guest,
        };
        host.check(b)?;
        let auth = Auth::register(
            b,
            host.guest,
            relay.clone(),
            slot,
            measurement,
            host.sandbox.closed_network_policy()?,
            host.sandbox.guest_log_capture()?,
        )
        .await
        .context("register live Service with Loran")?;
        self.registered = true;
        eprintln!("Managed identity and live accelerator assignment verified");
        let grant = auth
            .admission(host.guest, volume)
            .await
            .context("runtime admission")?;
        host.check(b)?;
        ensure!(
            b.run.join("volume/model").is_dir(),
            "model publication failed"
        );
        eprintln!(
            "{}",
            json!({"event":"authorized-resources","model_bytes":package.model_bytes(),
            "runtime_bytes":package.runtime_bytes(),"archive":hex::encode(b.deployment.archive)})
        );
        let volume = host.volume;
        volume
            .while_authorized(host.guest.load_public())
            .await
            .context("load admitted model")?;
        let start = Instant::now();
        loop {
            let ready = volume
                .while_authorized(async {
                    ensure!(
                        start.elapsed() < Duration::from_secs(1450),
                        "engine readiness deadline"
                    );
                    sleep(Duration::from_secs(3)).await;
                    host.check(b)?;
                    auth.relay.live()?;
                    host.guest.health().await
                })
                .await?;
            if ready {
                break;
            }
        }
        let engine = volume
            .while_authorized(async {
                let engine = host.engine(b).context("exclusive engine and bundled ABI")?;
                host.check(b)?;
                let mut attempt = 0u32;
                loop {
                    match auth.ready(&grant).await {
                        Ok(()) => break,
                        Err(err)
                            if crate::authority::is_transient_verifier_error(&err)
                                && attempt < 5 =>
                        {
                            attempt += 1;
                            sleep(Duration::from_secs(2)).await;
                            host.check(b)?;
                            auth.relay.live()?;
                        }
                        Err(err) => return Err(err),
                    }
                }
                Ok(engine)
            })
            .await?;
        control::notify_ready(&b.root, &b.snapshot, relay.actor_id())?;
        eprintln!(
            "{}",
            json!({"event":"ready","gpu_memory_mib":engine.2,"private_devices":true,
           "direct_archive":true,"profile":"actr.container/1"})
        );
        monitor::run(&auth, &mut host, engine).await
    }

    async fn cleanup(&mut self, b: &Boot, slot: &Slot) -> Result<()> {
        // Fence before removing any mount and before a replacement can acquire.
        let mut drained = slot.fence().is_ok();
        if let Some(vol) = &self.volume {
            vol.fence()
        }
        // Fence the local data paths before any remote authority request.
        let guest = self.guest.take();
        let had_guest = guest.is_some();
        let (graceful, hyper_fenced) = tokio::join!(
            async {
                let Some(mut guest) = guest else { return false };
                let closed = timeout(Duration::from_secs(6), async {
                    guest.fence().await?;
                    guest.revoke().await
                })
                .await;
                matches!(closed, Ok(Ok(())))
            },
            async {
                let Some(relay) = self.relay.as_ref() else {
                    return true;
                };
                matches!(
                    timeout(Duration::from_secs(6), authority::fence(relay)).await,
                    Ok(Ok(()))
                )
            }
        );
        if had_guest && !graceful {
            eprintln!("Guest control closed before graceful exit")
        }
        if !hyper_fenced {
            eprintln!("Hyper fencing was not acknowledged");
        }
        if let Some(mut sandbox) = self.sandbox.take()
            && let Err(e) = sandbox.shutdown(graceful)
        {
            eprintln!("Sandbox shutdown: {e}");
            drained = false;
        }
        if let Some(relay) = self.relay.take() {
            let mut relay = relay;
            for _ in 0..30 {
                if Arc::get_mut(&mut relay).is_some() {
                    break;
                }
                sleep(Duration::from_millis(40)).await;
            }
            match Arc::try_unwrap(relay) {
                Ok(mut r) => {
                    if let Err(e) = r.shutdown().await {
                        eprintln!("Relay shutdown: {e}");
                        drained = false;
                    }
                }
                Err(_) => {
                    eprintln!("Relay still referenced");
                    drained = false;
                }
            }
        }
        if self.registered {
            let revoked = b
                .client
                .call("invalidate", json!({"instance":b.instance}))
                .await;
            if !matches!(revoked,Ok(ref answer) if answer["ok"]==true) {
                eprintln!("Live grant invalidation was not acknowledged");
            }
        }
        if let Some(devices) = self.devices.take()
            && let Err(e) = devices.release()
        {
            eprintln!("Device removal: {e}");
            drained = false;
        }
        drained &= nahwa_gpu::device::check_no_private_devices().is_ok();
        if let Some(view) = self.volume.take()
            && let Err(e) = view.unmount()
        {
            eprintln!("Model unmount: {e}");
            drained = false;
        }
        if let Some(rt) = self.runtime.take()
            && let Err(e) = rt.unmount()
        {
            eprintln!("Runtime unmount: {e}");
            drained = false;
        }
        let group = Path::new("/sys/fs/cgroup/system.slice").join(format!("{}.service", b.unit));
        match std::fs::read_to_string(group.join("cgroup.events")) {
            Ok(events) => drained &= events.lines().any(|s| s == "populated 0"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => drained = false,
        }
        ensure!(drained, "incomplete drain");
        Ok(())
    }
}

struct Host<'a> {
    runtime: &'a Runtime,
    sandbox: &'a mut Sandbox,
    devices: &'a PrivateDevices,
    volume: &'a Volume,
    slot: &'a Slot,
    guest: &'a mut Guest,
}

fn unexpected_guest_exit(result: &Result<()>) -> bool {
    result
        .as_ref()
        .is_err_and(|error| error.is::<sandbox::UnexpectedGuestExit>())
}

impl Host<'_> {
    fn check(&mut self, b: &Boot) -> Result<()> {
        b.check()?;
        self.slot.check()?;
        self.runtime.check()?;
        self.volume.check()?;
        self.sandbox.live(self.devices)?;
        self.guest.check_live()?;
        self.slot.check()
    }
    fn engine(&mut self, b: &Boot) -> Result<(u32, u64, u64)> {
        self.check(b)?;
        let engine =
            b.inventory
                .engine(self.devices, self.sandbox.cgroup(), self.sandbox.network())?;
        let root = self.runtime.root();
        let drivers = bundle::driver_files()?;
        let driver = &drivers
            .iter()
            .find(|(name, _)| *name == "libcuda.so.1")
            .context("missing approved CUDA driver")?
            .1;
        let observed = nahwa_integrity::tree::verify_engine(
            engine.pid,
            b.accounts.guest_uid,
            &root.join("usr/bin/python3.12"),
            &[
                &b.run.join("driver-view/libc.so.6"),
                &b.run.join("driver-view/libpython3.12.so.1.0"),
                &bundle::engine_library(root, &b.spec.runtime_dir)?,
                driver,
            ],
            &nahwa_integrity::tree::EngineMounts {
                library_view: &b.run.join("driver-view"),
                volume: &b.run.join("volume"),
                drivers: &drivers,
            },
        )?;
        self.check(b)?;
        Ok((engine.pid, observed.start_ticks(), engine.gpu_mib))
    }
}

/// Called in a fresh notify unit. Never accept an Agent-selected command line.
pub async fn run(root: &Path, deployment: &Path) -> Result<()> {
    let mut stop = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut revoke = signal(SignalKind::user_defined1())?;
    let _renew = signal(SignalKind::user_defined2())?;
    let b = Boot::prepare(root, deployment).context("authenticate local inputs")?;
    let cancelled = AtomicBool::new(false);
    let package = tokio::select! {
        biased;
        _=stop.recv()=>return Ok(()),
        _=interrupt.recv()=>return Ok(()),
        _=revoke.recv()=>anyhow::bail!("runtime revocation requested"),
        result=b.package(&cancelled)=>result.context("local signed package")?,
    };
    let plan = b.inventory.plan(root)?;
    let assignment = b.assignment()?;
    b.check_fresh()?;
    crate::control::gpu_attempt_notice(&b.root, &b.snapshot, b.direct())?;
    let slot = Slot::acquire(b.client.clone(), assignment, plan)
        .await
        .context("acquire exclusive accelerator")?;
    let mut service = Running::default();
    let result = tokio::select! {
        biased;
        _=stop.recv()=>Ok(()),
        _=interrupt.recv()=>Ok(()),
        _=revoke.recv()=>Err(anyhow::anyhow!("runtime revocation requested")),
        _=slot.revoked()=>Err(anyhow::anyhow!("accelerator revoked")),
        error=b.authorization_failure()=>Err(error),
        result=service.execute(&b,package,&slot)=>result,
    };
    cancelled.store(true, Ordering::Release);
    if let Err(ref err) = result {
        eprintln!("Workload failed: {err:#}")
    }
    let recovering = unexpected_guest_exit(&result);
    let drained = service.cleanup(&b, &slot).await;
    let released = slot
        .shutdown_with_checkpoint(drained.is_ok(), |lease| {
            if recovering && let Err(error) = control::stage_recovery(&b.root, &b.snapshot, lease) {
                eprintln!("Recovery checkpoint was not persisted: {error}");
            }
        })
        .await;
    drained?;
    released.context("release exclusive accelerator")?;
    crate::control::release_notice(&b.root, &b.snapshot)?;
    eprintln!("Accelerator released after complete drain");
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_typed_guest_exit_is_a_cleanup_candidate() {
        assert!(unexpected_guest_exit(&Err(
            sandbox::UnexpectedGuestExit.into()
        )));
        assert!(!unexpected_guest_exit(&Ok(())));
        assert!(!unexpected_guest_exit(&Err(
            sandbox::GuestExitPending.into()
        )));
        assert!(!unexpected_guest_exit(&Err(anyhow::anyhow!(
            "Guest exited before teardown"
        ))));
        assert!(!unexpected_guest_exit(&Err(anyhow::anyhow!(
            "runtime revocation requested"
        ))));
    }
}
