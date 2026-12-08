//! Lease deadlines use elapsed server lifetime, never an absolute local clock.
//! The thirty-second cadence only discovers missed work; it is not the timer.

use std::time::Duration;
use tokio::time::Instant;

pub(crate) enum Outcome {
    Idle,
    RetrySetup,
    Refused,
    Scheduled {
        remaining: Duration,
        after: Duration,
    },
}

pub(crate) async fn run<F>(tick: F)
where
    F: FnMut() -> Outcome + Send + 'static,
{
    let mut backstop = tokio::time::interval(Duration::from_secs(30));
    // The independent timer already starts immediately; drain interval's
    // initial tick so it cannot turn a failed setup into an immediate retry.
    backstop.tick().await;
    run_with_backstop(tick, backstop).await;
}

async fn run_with_backstop<F>(mut tick: F, mut backstop: tokio::time::Interval)
where
    F: FnMut() -> Outcome + Send + 'static,
{
    backstop.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut next = Instant::now();
    let mut margin = None;
    let mut backoff = Duration::from_millis(250);
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(next) => {},
            _ = backstop.tick() => {},
        }
        // This lane may await blocking work: the writer's tick is a separate
        // future, so neither its uploads nor the thirty-second tick delays us.
        let started = Instant::now();
        let Ok((returned_tick, outcome)) = tokio::task::spawn_blocking(move || {
            let outcome = tick();
            (tick, outcome)
        })
        .await
        else {
            return;
        };
        tick = returned_tick;
        let now = Instant::now();
        let delay = match outcome {
            Outcome::Scheduled { remaining, after } => {
                margin = Some(now + remaining);
                backoff = Duration::from_millis(250);
                after.max(Duration::from_millis(1))
            }
            Outcome::RetrySetup => {
                // Before the first successful read there is no server deadline.
                // Bound discovery retries to twenty seconds, not an invented
                // conversion of the persisted server expiry to wall-clock time.
                let deadline = *margin.get_or_insert(started + Duration::from_secs(20));
                let delay = backoff;
                backoff = (backoff * 2).min(Duration::from_secs(2));
                // Each setup HTTP attempt is bounded to five seconds. Do not
                // start another attempt when that reserve no longer fits.
                if now + delay + Duration::from_secs(5) < deadline {
                    delay
                } else {
                    Duration::from_secs(30)
                }
            }
            Outcome::Idle => {
                margin = None;
                backoff = Duration::from_millis(250);
                // Discover a newly acquired lease promptly even when the writer
                // tick is asleep. Idle discovery does no configuration or HTTP.
                Duration::from_secs(1)
            }
            Outcome::Refused => Duration::from_secs(30),
        };
        next = now + delay;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn renewal_timer_survives_a_backstop_delayed_past_expiry() {
        use engram_core::cloud::session_lease::{device_renewal_interval_ms, LEASE_TTL_MS};
        let lifetime = Duration::from_millis(LEASE_TTL_MS);
        let cadence = Duration::from_millis(device_renewal_interval_ms(LEASE_TTL_MS));
        let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
        let origin = Instant::now();
        let mut expiry = origin + lifetime;
        let delayed_tick =
            tokio::time::interval_at(expiry + Duration::from_secs(1), Duration::from_secs(30));
        let job = tokio::spawn(run_with_backstop(
            move || {
                let now = Instant::now();
                let alive = now < expiry;
                expiry = now + lifetime;
                sent.send((now.duration_since(origin), alive)).unwrap();
                Outcome::Scheduled {
                    remaining: lifetime,
                    after: cadence,
                }
            },
            delayed_tick,
        ));
        let mut renewals = Vec::new();
        // The backstop's first wake is past the initial expiry. Only the
        // independent timer can keep the grant live until then.
        for _ in 0..4 {
            renewals.push(received.recv().await.unwrap());
        }
        job.abort();
        assert!(renewals.iter().all(|(_, alive)| *alive), "{renewals:?}");
        assert_eq!(renewals[0].0, Duration::ZERO);
        assert_eq!(renewals[1].0, Duration::from_secs(120), "{renewals:?}");
        assert!(
            renewals
                .windows(2)
                .all(|pair| pair[1].0 - pair[0].0 <= cadence),
            "{renewals:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_timer_uses_the_device_lease_schedule() {
        let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
        let origin = Instant::now();
        let job = tokio::spawn(run(move || {
            sent.send(Instant::now().duration_since(origin)).unwrap();
            Outcome::Scheduled {
                remaining: Duration::from_secs(9),
                after: Duration::from_secs(3),
            }
        }));
        assert_eq!(received.recv().await.unwrap(), Duration::ZERO);
        let next = received.recv().await.unwrap();
        job.abort();
        assert_eq!(next, Duration::from_secs(3));
    }

    #[tokio::test(start_paused = true)]
    async fn setup_backoff_stops_short_retries_before_the_margin_is_used_up() {
        let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
        let origin = Instant::now();
        let mut first = true;
        let job = tokio::spawn(run(move || {
            sent.send(Instant::now().duration_since(origin)).unwrap();
            if std::mem::take(&mut first) {
                Outcome::Scheduled {
                    remaining: Duration::from_secs(9),
                    after: Duration::from_secs(3),
                }
            } else {
                Outcome::RetrySetup
            }
        }));
        let mut attempts = Vec::new();
        for _ in 0..5 {
            attempts.push(received.recv().await.unwrap());
        }
        job.abort();
        assert_eq!(
            attempts,
            vec![
                Duration::ZERO,
                Duration::from_secs(3),
                Duration::from_millis(3250),
                Duration::from_millis(3750),
                Duration::from_secs(30)
            ]
        );
    }
}
