//! Monitor local process, engine, and sandbox health after startup-once admission.
use super::*;
use tokio::time::{MissedTickBehavior, interval};

const CHECK_INTERVAL: Duration = Duration::from_secs(6);
const MEASURE_INTERVAL: Duration = Duration::from_secs(20);

fn check_engine(expected: (u32, u64, u64), observed: (u32, u64, u64)) -> Result<()> {
    ensure!(
        observed.0 == expected.0 && observed.1 == expected.1,
        "engine replaced"
    );
    Ok(())
}

// Only a typed event from the pinned supervisor can authorize recovery. A
// closed control pipe alone does not identify an unexpected Guest exit.
async fn confirmed_exit(
    auth: &Auth<'_>,
    host: &mut Host<'_>,
    original: anyhow::Error,
) -> anyhow::Error {
    let mut event = original;
    for _ in 0..20 {
        if event.is::<sandbox::UnexpectedGuestExit>() {
            let valid =
                auth.boot.check().is_ok() && host.slot.check().is_ok() && auth.relay.live().is_ok();
            return if valid {
                event
            } else {
                anyhow::anyhow!("Guest exited while local authorization was unconfirmed")
            };
        }
        if !event.is::<sandbox::GuestExitPending>() {
            return event;
        }
        sleep(Duration::from_millis(50)).await;
        match host.sandbox.probe_exit() {
            Ok(()) => return anyhow::anyhow!("Guest exit could not be confirmed"),
            Err(next) => event = next,
        }
    }
    anyhow::anyhow!("Guest exit event timed out")
}

pub(super) async fn run(
    auth: &Auth<'_>,
    host: &mut Host<'_>,
    engine: (u32, u64, u64),
) -> Result<()> {
    let mut timer = interval(CHECK_INTERVAL);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut last_measure = Instant::now();
    let volume = host.volume;
    loop {
        volume
            .while_authorized(async {
                timer.tick().await;

                if let Err(error) = host.check(auth.boot) {
                    return Err(confirmed_exit(auth, host, error).await);
                }
                auth.relay.live()?;
                match host.guest.health().await {
                    Ok(true) => {}
                    Ok(false) => anyhow::bail!("engine failed after publication"),
                    Err(error) => {
                        return match host.sandbox.probe_exit() {
                            Err(exit)
                                if exit.is::<sandbox::UnexpectedGuestExit>()
                                    || exit.is::<sandbox::GuestExitPending>() =>
                            {
                                Err(confirmed_exit(auth, host, exit).await)
                            }
                            _ => Err(error),
                        };
                    }
                }
                if last_measure.elapsed() >= MEASURE_INTERVAL {
                    let observed = match host.engine(auth.boot) {
                        Ok(observed) => observed,
                        Err(error) => {
                            return Err(confirmed_exit(auth, host, error).await);
                        }
                    };
                    check_engine(engine, observed)?;
                    last_measure = Instant::now();
                }
                Ok(())
            })
            .await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_identity_must_survive_remeasurement() {
        let expected = (42, 7, 1024);
        assert!(check_engine(expected, (42, 7, 2048)).is_ok());
        assert!(check_engine(expected, (43, 7, 1024)).is_err());
        assert!(check_engine(expected, (42, 8, 1024)).is_err());
    }
}
