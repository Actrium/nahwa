//! Keep the signed ASP grant and host lock together through teardown.
//! Dropping a live slot leaves durable quarantine until explicit cleanup.
use crate::authority::{AcceleratorAction, Cleanup, Client};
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
    task::spawn_blocking,
    time::{sleep, timeout},
};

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
}

type Shared = Arc<Mutex<State>>;

fn lock(state: &Shared) -> Result<std::sync::MutexGuard<'_, State>> {
    state
        .lock()
        .map_err(|_| anyhow!("accelerator guard poisoned"))
}

#[must_use]
pub struct Slot {
    fenced: watch::Sender<bool>,
    client: Client,
    assignment: Arc<Assignment>,
    state: Shared,
    generation: u64,
    plan: DevicePlan,
}

async fn accelerator_with_retry(
    client: &Client,
    assignment: &Assignment,
    action: AcceleratorAction,
) -> Result<(nahwa_gpu::VerifiedSlot, Lease)> {
    let mut attempt = 0u32;
    loop {
        match client.accelerator(assignment, action).await {
            Ok(reply) => return Ok(reply),
            Err(err) if crate::authority::is_transient_verifier_error(&err) && attempt < 3 => {
                attempt += 1;
                sleep(Duration::from_secs(u64::from(attempt))).await;
            }
            Err(err) => return Err(err),
        }
    }
}

impl Slot {
    pub async fn acquire(client: Client, assignment: Assignment, plan: DevicePlan) -> Result<Self> {
        ensure!(
            assignment.device_digest == plan.uuid_sha256(),
            "wrong GPU assignment"
        );
        let (observation, lease) =
            accelerator_with_retry(&client, &assignment, AcceleratorAction::Reserve).await?;
        let selected = plan.clone();
        let acquired = spawn_blocking(move || observation.acquire(selected, idle))
            .await
            .context("accelerator lock worker failed")
            .and_then(|r| r);
        let active = match acquired {
            Ok(active) => active,
            Err(error) => {
                accelerator_with_retry(&client, &assignment, AcceleratorAction::Quarantine(lease))
                    .await
                    .context("accelerator lock failed and quarantine was not confirmed")?;
                return Err(error);
            }
        };
        let generation = active.generation();
        let assignment = Arc::new(assignment);
        let state = Arc::new(Mutex::new(State { active, lease }));
        let (fenced, _) = watch::channel(false);
        Ok(Self {
            fenced,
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
        ensure!(!*self.fenced.borrow(), "accelerator slot fenced");
        state.active.check()
    }

    #[cfg(target_os = "linux")]
    pub fn private_devices(&self, uid: u32) -> Result<PrivateDevices> {
        self.check()?;
        lock(&self.state)?.active.private_devices(uid)
    }

    /// Wake immediately on local fencing or if local lease integrity fails.
    pub async fn revoked(&self) {
        let mut rx = self.fenced.subscribe();
        while self.check().is_ok() {
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow() {
                        break;
                    }
                }
                _ = sleep(Duration::from_secs(1)) => {}
            }
        }
    }

    /// Stop local delivery before stopping the guest and removing devices.
    pub fn fence(&self) -> Result<()> {
        self.fenced.send_replace(true);
        lock(&self.state)?.active.fence()
    }

    /// Set drained only after verifying an empty cgroup, no remaining mounts,
    /// and successful explicit removal of all private nodes.
    pub async fn shutdown(self, drained: bool) -> Result<()> {
        self.shutdown_with_checkpoint(drained, |_| {}).await
    }

    pub(crate) async fn shutdown_with_checkpoint(
        self,
        drained: bool,
        checkpoint: impl FnOnce(Lease),
    ) -> Result<()> {
        let fenced = self.fence();
        let state = Arc::into_inner(self.state).context("accelerator state still referenced")?;
        let poisoned = state.is_poisoned();
        let State { active, mut lease } = state.into_inner().unwrap_or_else(|e| e.into_inner());
        let client = &self.client;
        let assignment = &self.assignment;
        let result: Result<()> = async {
            // Fence the same owner and generation in ASP before local release.
            let (revoked, fenced_lease) = accelerator_with_retry(
                client,
                assignment,
                AcceleratorAction::FenceGeneration(lease),
            )
            .await?;
            lease = fenced_lease;
            fenced?;
            finish_release(
                drained,
                poisoned,
                || async move {
                    spawn_blocking(move || active.release(revoked, || idle().map(drop)))
                        .await
                        .context("accelerator cleanup worker failed")?
                },
                || {
                    accelerator_with_retry(
                        client,
                        assignment,
                        AcceleratorAction::Release(
                            lease,
                            Cleanup {
                                cgroup_drained: drained,
                                nodes_removed: drained,
                                engine_idle: true,
                            },
                        ),
                    )
                },
                || checkpoint(lease),
            )
            .await?;
            Ok(())
        }
        .await;
        if let Err(error) = result {
            accelerator_with_retry(client, assignment, AcceleratorAction::Quarantine(lease))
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
}
