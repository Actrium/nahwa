//! Maintain the live runtime admission while Hyper authorizes application RPCs.
use super::*;
use tokio::time::{MissedTickBehavior, interval};

const CHECK_INTERVAL: Duration = Duration::from_secs(6);
const MEASURE_INTERVAL: Duration = Duration::from_secs(20);
const RENEW_BEFORE_MS: u64 = 180_000;
pub(super) const CONTROL_PLANE_GRACE: Duration = Duration::from_secs(300);

fn should_renew(refresh: bool, expires: u64, now: u64) -> bool {
    refresh || expires.saturating_sub(now) < RENEW_BEFORE_MS
}

fn check_control_plane_grace(
    err: anyhow::Error,
    unreachable_since: &mut Option<Instant>,
    now_inst: Instant,
    now_epoch_ms: u64,
    not_after_ms: u64,
) -> Result<Duration> {
    if !crate::authority::is_transient_verifier_error(&err) {
        return Err(err);
    }
    let since = *unreachable_since.get_or_insert(now_inst);
    let elapsed = now_inst.saturating_duration_since(since);
    if elapsed < CONTROL_PLANE_GRACE && now_epoch_ms < not_after_ms {
        Ok(elapsed)
    } else {
        Err(err)
    }
}

fn check_engine(expected: (u32, u64, u64), observed: (u32, u64, u64)) -> Result<()> {
    ensure!(
        observed.0 == expected.0 && observed.1 == expected.1,
        "engine replaced"
    );
    Ok(())
}

// Only a typed event from the pinned supervisor can authorize recovery. A
// closed control pipe or a failed admission check does not identify an exit.
async fn confirmed_exit(
    auth: &Auth<'_>,
    host: &mut Host<'_>,
    admission: &Grant,
    original: anyhow::Error,
) -> anyhow::Error {
    let mut event = original;
    for _ in 0..20 {
        if event.is::<sandbox::UnexpectedGuestExit>() {
            let valid = auth.boot.check_fresh().is_ok()
                && host.slot.check().is_ok()
                && auth.relay.live().is_ok()
                && auth.current(admission).await.is_ok();
            return if valid {
                event
            } else {
                anyhow::anyhow!("Guest exited while authorization was unconfirmed")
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
    mut admission: Grant,
    engine: (u32, u64, u64),
    renew: &mut Signal,
) -> Result<()> {
    let mut timer = interval(CHECK_INTERVAL);
    timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut last_measure = Instant::now();
    let mut unreachable_since: Option<Instant> = None;
    let mut pending_refresh = false;
    let mut pending_ready = false;
    let volume = host.volume;
    loop {
        volume
            .while_authorized(async {
                let refresh = tokio::select! {
                    biased;
                    result = renew.recv() => {
                        ensure!(result.is_some(), "runtime renewal signal unavailable");
                        true
                    }
                    _ = timer.tick() => false,
                };
                pending_refresh |= refresh;

                if let Err(error) = host.check(auth.boot) {
                    return Err(confirmed_exit(auth, host, &admission, error).await);
                }
                auth.relay.live()?;
                let current_ok = match auth.current(&admission).await {
                    Ok(()) => {
                        unreachable_since = None;
                        true
                    }
                    Err(err) => {
                        let elapsed = check_control_plane_grace(
                            err,
                            &mut unreachable_since,
                            Instant::now(),
                            now_ms(),
                            admission.claims.not_after_ms,
                        )
                        .context("current runtime status")?;
                        eprintln!(
                            "{}",
                            json!({
                                "event": "control_plane_unreachable",
                                "op": "current",
                                "elapsed_secs": elapsed.as_secs(),
                                "grace_secs": CONTROL_PLANE_GRACE.as_secs(),
                            })
                        );
                        false
                    }
                };
                match host.guest.health().await {
                    Ok(true) => {}
                    Ok(false) => anyhow::bail!("engine failed after publication"),
                    Err(error) => {
                        return match host.sandbox.probe_exit() {
                            Err(exit)
                                if exit.is::<sandbox::UnexpectedGuestExit>()
                                    || exit.is::<sandbox::GuestExitPending>() =>
                            {
                                Err(confirmed_exit(auth, host, &admission, exit).await)
                            }
                            _ => Err(error),
                        };
                    }
                }
                if last_measure.elapsed() >= MEASURE_INTERVAL {
                    let observed = match host.engine(auth.boot) {
                        Ok(observed) => observed,
                        Err(error) => {
                            return Err(confirmed_exit(auth, host, &admission, error).await);
                        }
                    };
                    check_engine(engine, observed)?;
                    last_measure = Instant::now();
                }
                if current_ok {
                    if pending_ready {
                        match auth.ready(&admission).await {
                            Ok(()) => {
                                pending_ready = false;
                                unreachable_since = None;
                            }
                            Err(err) => {
                                let elapsed = check_control_plane_grace(
                                    err,
                                    &mut unreachable_since,
                                    Instant::now(),
                                    now_ms(),
                                    admission.claims.not_after_ms,
                                )
                                .context("runtime readiness")?;
                                eprintln!(
                                    "{}",
                                    json!({
                                        "event": "control_plane_unreachable",
                                        "op": "ready",
                                        "elapsed_secs": elapsed.as_secs(),
                                        "grace_secs": CONTROL_PLANE_GRACE.as_secs(),
                                    })
                                );
                            }
                        }
                    }
                    if !pending_ready
                        && should_renew(pending_refresh, admission.claims.not_after_ms, now_ms())
                    {
                        match auth.admission(host.guest, host.volume, Some(&admission)).await {
                            Ok(next) => {
                                admission = next;
                                pending_refresh = false;
                                unreachable_since = None;
                                match auth.ready(&admission).await {
                                    Ok(()) => unreachable_since = None,
                                    Err(err) => {
                                        let elapsed = check_control_plane_grace(
                                            err,
                                            &mut unreachable_since,
                                            Instant::now(),
                                            now_ms(),
                                            admission.claims.not_after_ms,
                                        )
                                        .context("runtime readiness")?;
                                        pending_ready = true;
                                        eprintln!(
                                            "{}",
                                            json!({
                                                "event": "control_plane_unreachable",
                                                "op": "ready",
                                                "elapsed_secs": elapsed.as_secs(),
                                                "grace_secs": CONTROL_PLANE_GRACE.as_secs(),
                                            })
                                        );
                                    }
                                }
                            }
                            Err(err) => {
                                let elapsed = check_control_plane_grace(
                                    err,
                                    &mut unreachable_since,
                                    Instant::now(),
                                    now_ms(),
                                    admission.claims.not_after_ms,
                                )
                                .context("runtime admission renewal")?;
                                eprintln!(
                                    "{}",
                                    json!({
                                        "event": "control_plane_unreachable",
                                        "op": "admission",
                                        "elapsed_secs": elapsed.as_secs(),
                                        "grace_secs": CONTROL_PLANE_GRACE.as_secs(),
                                    })
                                );
                            }
                        }
                    }
                }
                Ok(())
            })
            .await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::TransientVerifierError;

    #[test]
    fn admission_is_renewed_before_expiry_or_on_request() {
        let now = 1_000_000;
        assert!(!should_renew(false, now + RENEW_BEFORE_MS, now));
        assert!(should_renew(false, now + RENEW_BEFORE_MS - 1, now));
        assert!(should_renew(false, now, now));
        assert!(should_renew(false, now - 1, now));
        assert!(should_renew(true, now + RENEW_BEFORE_MS + 1, now));
    }

    #[test]
    fn engine_identity_must_survive_remeasurement() {
        let expected = (42, 7, 1024);
        assert!(check_engine(expected, (42, 7, 2048)).is_ok());
        assert!(check_engine(expected, (43, 7, 1024)).is_err());
        assert!(check_engine(expected, (42, 8, 1024)).is_err());
    }

    #[test]
    fn control_plane_grace_allows_only_bounded_transient_outages() {
        let start = Instant::now();
        let mut since = None;
        let not_after = 10_000;

        // First transient failure starts the grace timer.
        let elapsed = check_control_plane_grace(
            anyhow::Error::new(TransientVerifierError("verifier unavailable")),
            &mut since,
            start,
            5_000,
            not_after,
        )
        .unwrap();
        assert_eq!(elapsed, Duration::ZERO);
        assert_eq!(since, Some(start));

        // Subsequent transient failure preserves the original start timestamp.
        let elapsed = check_control_plane_grace(
            anyhow::Error::new(TransientVerifierError("verifier timed out")),
            &mut since,
            start + Duration::from_secs(299),
            9_999,
            not_after,
        )
        .unwrap();
        assert_eq!(elapsed, Duration::from_secs(299));
        assert_eq!(since, Some(start));

        // Reaching CONTROL_PLANE_GRACE exits.
        assert!(
            check_control_plane_grace(
                anyhow::Error::new(TransientVerifierError("verifier unavailable")),
                &mut since,
                start + CONTROL_PLANE_GRACE,
                9_999,
                not_after,
            )
            .is_err()
        );

        // Ticket expiry exits even inside the 5-minute window.
        let mut since = Some(start);
        assert!(
            check_control_plane_grace(
                anyhow::Error::new(TransientVerifierError("verifier unavailable")),
                &mut since,
                start + Duration::from_secs(10),
                not_after,
                not_after,
            )
            .is_err()
        );

        // Explicit DENY / revocation / signature / policy error exits immediately.
        let mut since = Some(start);
        assert!(
            check_control_plane_grace(
                anyhow::anyhow!("revoked"),
                &mut since,
                start + Duration::from_secs(1),
                5_000,
                not_after,
            )
            .is_err()
        );

        // Recovery clears unreachable_since so a later outage gets a fresh window.
        since = None;
        let later = start + Duration::from_secs(600);
        let elapsed = check_control_plane_grace(
            anyhow::Error::new(TransientVerifierError("verifier temporarily unavailable")),
            &mut since,
            later,
            5_000,
            not_after,
        )
        .unwrap();
        assert_eq!(elapsed, Duration::ZERO);
        assert_eq!(since, Some(later));
    }
}
