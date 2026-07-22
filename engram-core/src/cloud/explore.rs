//! A small exhaustive schedule explorer (§18 suite 4).
//!
//! Every network call in a modeled protocol run passes through a
//! `Delivery` decision point with three outcomes: the call is delivered
//! and the response returns; the call is delivered but the RESPONSE is
//! lost (effect applied, caller times out); or the call is dropped
//! entirely (no effect, caller times out). The explorer enumerates every
//! combination across a run's decision points, so a passing property
//! holds under every crash/loss interleaving the protocol admits.
//!
//! This is deliberately brute-force: runs in the suites keep decision
//! points small (≤ 8 ⇒ ≤ 6561 schedules), which is exhaustive where a
//! random fault injector would only sample.

/// Outcome of one network call, chosen by the explorer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// Effect applied, response received.
    Ok,
    /// Effect applied, response LOST (caller sees timeout).
    ResponseLost,
    /// Call never arrived (no effect, caller sees timeout).
    Dropped,
}

/// One concrete schedule: a pre-chosen outcome per decision point.
/// Points beyond the pre-chosen prefix default to `Ok` (a finite run
/// always terminates).
pub struct Schedule {
    choices: Vec<Delivery>,
    cursor: usize,
    used: usize,
}

impl Schedule {
    #[allow(clippy::should_implement_trait)] // deliberate name: reads as "next delivery decision"
    pub fn next(&mut self) -> Delivery {
        let d = self
            .choices
            .get(self.cursor)
            .copied()
            .unwrap_or(Delivery::Ok);
        self.cursor += 1;
        self.used = self.used.max(self.cursor);
        d
    }
}

/// Run `f` under every schedule of up to `points` decision points.
/// `f` receives the schedule and asserts its own invariants; panics
/// propagate with the schedule's choice vector in the message.
pub fn explore<F: Fn(&mut Schedule)>(points: usize, f: F) {
    let total = 3usize.pow(points as u32);
    for idx in 0..total {
        let mut choices = Vec::with_capacity(points);
        let mut n = idx;
        for _ in 0..points {
            choices.push(match n % 3 {
                0 => Delivery::Ok,
                1 => Delivery::ResponseLost,
                _ => Delivery::Dropped,
            });
            n /= 3;
        }
        let printable = format!("{choices:?}");
        let mut schedule = Schedule {
            choices,
            cursor: 0,
            used: 0,
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut schedule)));
        if let Err(e) = result {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "panic".into());
            panic!("schedule {printable}: {msg}");
        }
    }
}
