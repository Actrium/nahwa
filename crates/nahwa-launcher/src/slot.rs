//! Keep the signed ASP grant and host lock together through teardown.
//! Dropping a live slot stops the watcher but leaves durable quarantine.
use crate::authority::{Cleanup, Client};
use actr_protocol::verifier::now_ms;
use anyhow::{Context, Result, anyhow, ensure};
use asp_protocol::accelerator::Lease;
#[cfg(target_os = "linux")]
use nahwa_gpu::device::PrivateDevices;
use nahwa_gpu::{ActiveSlot, Assignment, device::DevicePlan};
use std::{
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    process::Command,
    sync::watch,
    task::{JoinHandle, spawn_blocking},
    time::{Instant, Interval, MissedTickBehavior, interval_at, sleep, timeout},
};

const INTERVAL: Duration = Duration::from_secs(7);
// Leave one full minute for scheduling, authority latency and local I/O
// before the five-minute renewal margin.
const RENEW_MS: u64 = 6 * 60_000;

fn operation(expires_ms: u64, now: u64) -> Result<&'static str> {
    ensure!(now < expires_ms, "accelerator lease expired");
    Ok(if expires_ms - now <= RENEW_MS {
        "renew"
    } else {
        "status"
    })
}

async fn finish_release<T, L, LocalFuture, F, Fut>(
    drained: bool,
    poisoned: bool,
    local: L,
    remote: F,
    checkpoint: impl FnOnce(),
) -> Result<T>
where
    L: FnOnce() -> LocalFuture,
    LocalFuture: std::future::Future<Output = Result<()>>,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    ensure!(drained && !poisoned, "accelerator cleanup not confirmed");
    local().await?;
    // Attempt to record the local cleanup before requesting remote release.
    // A stored candidate covers either reply outcome but grants no restart.
    checkpoint();
    remote().await
}

// Called only in a blocking worker, while the per-device flock is held.
pub(crate) fn idle() -> Result<String> {
    tokio::runtime::Handle::current()
        .block_on(timeout(Duration::from_secs(5), async {
            let mut child = Command::new("/usr/bin/nvidia-smi")
                .args(["--query-compute-apps=pid", "--format=csv,noheader,nounits"])
                .env_clear()
                .env("LC_ALL", "C")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            // The only accepted outputs are empty or a single newline. Never
            // retain or log a list of other processes, even on failure.
            let mut report = String::new();
            child
                .stdout
                .take()
                .context("missing SMI output")?
                .take(2)
                .read_to_string(&mut report)
                .await?;
            DevicePlan::require_idle(&report)?;
            let mut warning = [0u8; 1];
            ensure!(
                child
                    .stderr
                    .take()
                    .context("missing SMI diagnostics")?
                    .read(&mut warning)
                    .await?
                    == 0
                    && child.wait().await?.success(),
                "GPU idle check failed"
            );
            Ok(report)
        }))
        .context("GPU idle check timed out")?
}

struct State {
    active: ActiveSlot,
    lease: Lease,
    // Do not release an old token if the authority committed a renewal
    // but its reply was lost.
    renewing: bool,
}

type Shared = Arc<Mutex<State>>;

fn lock(state: &Shared) -> Result<std::sync::MutexGuard<'_, State>> {
    state
        .lock()
        .map_err(|_| anyhow!("accelerator guard poisoned"))
}

async fn refresh(client: &Client, assignment: &Assignment, state: &Shared) -> Result<()> {
    let (prior, op) = {
        let mut state = lock(state)?;
        state.active.check()?;
        let op = operation(state.lease.expires_at_ms, now_ms())?;
        state.renewing = op == "renew";
        (state.lease, op)
    };
    // A concurrent local fence must be immediate. Finish an in-flight
    // renewal so teardown always learns the last signed token.
    let (observation, lease) = client.observe(assignment, Some(prior), op).await?;
    let mut state = lock(state)?;
    state.lease = lease;
    state.renewing = false;
    state.active.observe(observation)
}

async fn tick(timer: &mut Interval, stop: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        biased;
        _ = stop.wait_for(|stopped| *stopped) => false,
        _ = timer.tick() => true,
    }
}

struct Monitor {
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Monitor {
    fn start(start: Instant, client: Client, assignment: Arc<Assignment>, state: Shared) -> Self {
        let (stop, mut rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut timer = interval_at(start + INTERVAL, INTERVAL);
            timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
            while tick(&mut timer, &mut rx).await {
                if refresh(&client, &assignment, &state).await.is_err() {
                    // Receiver closure also notifies revoked() on a panic.
                    if let Ok(mut guard) = lock(&state) {
                        let _ = guard.active.fence();
                    }
                    return;
                }
            }
        });
        Self { stop, task }
    }
}

#[must_use]
pub struct Slot {
    monitor: Monitor,
    client: Client,
    assignment: Arc<Assignment>,
    state: Shared,
    generation: u64,
    plan: DevicePlan,
}

impl Slot {
    pub async fn acquire(client: Client, assignment: Assignment, plan: DevicePlan) -> Result<Self> {
        ensure!(
            assignment.device_digest == plan.uuid_sha256(),
            "wrong GPU assignment"
        );
        let start = Instant::now();
        let (observation, lease) = client.observe(&assignment, None, "acquire").await?;
        let selected = plan.clone();
        let acquired = spawn_blocking(move || observation.acquire(selected, idle))
            .await
            .context("accelerator lock worker failed")
            .and_then(|r| r);
        let active = match acquired {
            Ok(active) => active,
            Err(error) => {
                client
                    .observe(&assignment, Some(lease), "quarantine")
                    .await
                    .context("accelerator lock failed and quarantine was not confirmed")?;
                return Err(error);
            }
        };
        let generation = active.generation();
        let assignment = Arc::new(assignment);
        let state = Arc::new(Mutex::new(State {
            active,
            lease,
            renewing: false,
        }));
        let monitor = Monitor::start(start, client.clone(), assignment.clone(), state.clone());
        Ok(Self {
            monitor,
            client,
            assignment,
            state,
            generation,
            plan,
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn plan(&self) -> &DevicePlan {
        &self.plan
    }

    pub fn check(&self) -> Result<()> {
        let mut state = lock(&self.state)?;
        ensure!(
            !self.monitor.stop.is_closed() && !*self.monitor.stop.borrow(),
            "accelerator monitor stopped"
        );
        state.active.check()
    }

    #[cfg(target_os = "linux")]
    pub fn private_devices(&self, uid: u32) -> Result<PrivateDevices> {
        self.check()?;
        lock(&self.state)?.active.private_devices(uid)
    }

    /// Wake immediately on an authority failure and also check the local
    /// monotonic observation deadline while an authority request is pending.
    pub async fn revoked(&self) {
        while self.check().is_ok() {
            tokio::select! {
                _ = self.monitor.stop.closed() => break,
                _ = sleep(Duration::from_secs(1)) => {}
            }
        }
    }

    /// Stop local delivery before stopping the guest and removing devices.
    pub fn fence(&self) -> Result<()> {
        self.monitor.stop.send_replace(true);
        lock(&self.state)?.active.fence()
    }

    /// Set drained only after verifying an empty cgroup, no remaining mounts,
    /// and successful explicit removal of all private nodes.
    pub async fn shutdown(self, drained: bool) -> Result<()> {
        self.shutdown_with_checkpoint(drained, |_| {}).await
    }

    pub(crate) async fn shutdown_with_checkpoint(
        mut self,
        drained: bool,
        checkpoint: impl FnOnce(Lease),
    ) -> Result<()> {
        let fenced = self.fence();
        let joined = (&mut self.monitor.task).await;
        let state = Arc::into_inner(self.state).context("accelerator monitor still running")?;
        let poisoned = state.is_poisoned();
        let State {
            active,
            mut lease,
            renewing,
        } = state.into_inner().unwrap_or_else(|e| e.into_inner());
        let client = &self.client;
        let assignment = &self.assignment;
        let result: Result<()> = async {
            // Reconcile a lost renewal only to fence the same owner and
            // generation. Never use the recovered token for running work.
            if renewing
                && let Ok((_, recovered)) = client.observe(assignment, None, "acquire").await
            {
                ensure!(
                    recovered.generation == lease.generation,
                    "changed accelerator generation"
                );
                lease = recovered;
            }
            let (revoked, _) = client.observe(assignment, Some(lease), "revoke").await?;
            fenced?;
            joined.context("accelerator monitor failed")?;
            finish_release(
                drained,
                poisoned,
                || async move {
                    spawn_blocking(move || active.release(revoked, || idle().map(drop)))
                        .await
                        .context("accelerator cleanup worker failed")?
                },
                || {
                    client.release(
                        assignment,
                        lease,
                        Cleanup {
                            cgroup_drained: drained,
                            nodes_removed: drained,
                            engine_idle: true,
                        },
                    )
                },
                || checkpoint(lease),
            )
            .await?;
            Ok(())
        }
        .await;
        if let Err(error) = result {
            client
                .observe(assignment, Some(lease), "quarantine")
                .await
                .context("accelerator cleanup and quarantine both unconfirmed")?;
            return Err(error);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn release_checkpoints_only_after_local_success_and_before_remote() {
        use std::cell::{Cell, RefCell};
        let local_called = Cell::new(false);
        let remote_called = Cell::new(false);
        let checkpointed = Cell::new(false);
        for (drained, poisoned) in [(false, false), (true, true)] {
            let result = finish_release(
                drained,
                poisoned,
                || async {
                    local_called.set(true);
                    Ok(())
                },
                || async {
                    remote_called.set(true);
                    Ok(())
                },
                || checkpointed.set(true),
            )
            .await;
            assert!(result.is_err());
            assert!(!local_called.get());
            assert!(!remote_called.get());
            assert!(!checkpointed.get());
        }
        let result = finish_release(
            true,
            false,
            || async { Err(anyhow!("local device integrity failed")) },
            || async {
                remote_called.set(true);
                Ok(())
            },
            || checkpointed.set(true),
        )
        .await;
        assert!(result.is_err());
        assert!(!remote_called.get());
        assert!(!checkpointed.get());

        let order = RefCell::new(Vec::new());
        let result = finish_release(
            true,
            false,
            || async {
                order.borrow_mut().push("local");
                Ok(())
            },
            || async {
                order.borrow_mut().push("remote");
                remote_called.set(true);
                Err::<(), _>(anyhow!("remote acknowledgement lost"))
            },
            || {
                order.borrow_mut().push("checkpoint");
                checkpointed.set(true)
            },
        )
        .await;
        assert!(result.is_err());
        assert!(remote_called.get());
        assert!(checkpointed.get());
        assert_eq!(*order.borrow(), ["local", "checkpoint", "remote"]);

        checkpointed.set(false);
        order.borrow_mut().clear();
        finish_release(
            true,
            false,
            || async {
                order.borrow_mut().push("local");
                Ok(())
            },
            || async {
                order.borrow_mut().push("remote");
                Ok(())
            },
            || {
                order.borrow_mut().push("checkpoint");
                checkpointed.set(true)
            },
        )
        .await
        .unwrap();
        assert!(checkpointed.get());
        assert_eq!(*order.borrow(), ["local", "checkpoint", "remote"]);
    }

    #[test]
    fn renewal_precedes_the_five_minute_margin_and_never_revives_expiry() {
        let expires = 30 * 60_000;
        assert_eq!(operation(expires, 0).unwrap(), "status");
        assert_eq!(operation(expires, 24 * 60_000).unwrap(), "renew");
        assert_eq!(operation(expires, expires - 1).unwrap(), "renew");
        assert!(operation(expires, expires).is_err());
        assert!(operation(expires, expires + 1).is_err());
    }

    #[tokio::test]
    async fn stop_wins_over_a_due_lookup_and_closed_channels_stop_the_worker() {
        let (tx, mut rx) = watch::channel(false);
        let mut timer = interval_at(Instant::now(), INTERVAL);
        assert!(tick(&mut timer, &mut rx).await);
        tx.send_replace(true);
        timer.reset_immediately();
        assert!(!tick(&mut timer, &mut rx).await);
        let (tx, mut rx) = watch::channel(false);
        drop(tx);
        assert!(!tick(&mut timer, &mut rx).await);
    }
}
