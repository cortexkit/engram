use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant},
};

use engram_core::cloud::v3::session::Container;
use engram_store::{
    hub_cuts::{HubHandoffResult as Outcome, HubHandoffStep},
    EngramStore,
};
use serde_json::{json, Value};

use crate::{cloud::CloudTarget, session::device_lease, EngramState};

type StepKey = ([u8; 16], [u8; 16]);
const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(5 * 60);

pub(super) fn status(started: bool, progress: &BTreeMap<String, String>) -> Value {
    if let Some((session, code)) = progress
        .iter()
        .find_map(|(session, state)| state.strip_prefix("failed:").map(|code| (session, code)))
    {
        return json!({"state":"failed","sessionRef":session,"code":code});
    }
    let state = if progress.is_empty() && !started {
        "not_started"
    } else if progress
        .values()
        .any(|state| !matches!(state.as_str(), "released" | "taken_over" | "expiring"))
    {
        "in_progress"
    } else if progress.values().any(|state| state == "expiring") {
        "expiring"
    } else if progress.values().any(|state| state == "taken_over") {
        "taken_over"
    } else {
        "released"
    };
    json!({"state":state})
}

struct Retry {
    delay: Duration,
    due: Instant,
}

#[derive(Default)]
pub(super) struct RetrySchedule {
    steps: BTreeMap<StepKey, Retry>,
    reset_cuts: BTreeSet<[u8; 16]>,
}

impl RetrySchedule {
    pub(super) fn reset_cut(&mut self, cut_id: [u8; 16]) {
        // Consume resets on the next pass so a request arriving during an
        // in-flight attempt also cancels the delay that attempt may set.
        self.reset_cuts.insert(cut_id);
    }

    fn begin_pass(&mut self, pending: &BTreeSet<StepKey>) {
        let resets = std::mem::take(&mut self.reset_cuts);
        self.steps
            .retain(|key, _| pending.contains(key) && !resets.contains(&key.0));
    }

    fn due(&self, key: &StepKey, now: Instant) -> bool {
        self.steps.get(key).is_none_or(|retry| now >= retry.due)
    }

    fn record(&mut self, key: StepKey, outcome: Outcome, now: Instant) {
        if outcome == Outcome::Unavailable {
            let delay = self
                .steps
                .get(&key)
                .map_or(FIRST_RETRY, |retry| (retry.delay * 2).min(MAX_RETRY));
            self.steps.insert(
                key,
                Retry {
                    delay,
                    due: now + delay,
                },
            );
        } else {
            self.steps.remove(&key);
        }
    }
}

/// The handoff can refresh this device's lease to get a current writer, but it
/// never acquires or rebinds a container. With a Worker that can't remember a
/// move, older bindings are left for scheduler repair.
trait Binding {
    fn device(&self) -> [u8; 16];
    fn read(&mut self, session: [u8; 16]) -> Result<Option<Container>, ()>;
    fn release(&mut self, session: [u8; 16], binding: &Container) -> Result<(), ()>;
}

struct CloudBinding<P> {
    target: CloudTarget,
    account: [u8; 16],
    device: [u8; 16],
    /// Whether the conversation still moves away.
    pending: P,
}

impl<P: Fn() -> bool> Binding for CloudBinding<P> {
    fn device(&self) -> [u8; 16] {
        self.device
    }

    fn read(&mut self, session: [u8; 16]) -> Result<Option<Container>, ()> {
        device_lease::moved::read_with_moved(&self.target, self.account, session).map_err(|_| ())
    }

    fn release(&mut self, session: [u8; 16], binding: &Container) -> Result<(), ()> {
        if !(self.pending)() {
            return Err(());
        }
        device_lease::moved::give_away(
            &self.target,
            self.account,
            self.device,
            session,
            binding,
            "hub cut handoff",
            device_lease::moved::ObservedRelease::CurrentTermOnly,
        )
        .map_err(|_| ())
    }
}

fn release(step: &HubHandoffStep, binding: &mut impl Binding) -> (Outcome, Option<String>) {
    let found = match binding.read(step.session_ref) {
        Ok(Some(found)) if device_lease::moved::owes_release(&found, binding.device()) => found,
        Ok(Some(found))
            if found.holder_device.0 != binding.device()
                && !found.released
                && found.holder_lease_unexpired =>
        {
            return (Outcome::TakenOver, None);
        }
        Ok(_) => return (Outcome::Released, None),
        Err(()) => return (Outcome::Unavailable, None),
    };
    match binding.release(step.session_ref, &found) {
        Ok(()) => (Outcome::Released, None),
        // Includes a moved head or changed binding. The next pass starts with
        // a fresh signed read, so a lost success reply is safe too.
        Err(()) => (
            Outcome::Unavailable,
            Some(format!(
            "Hub handoff could not confirm release for session {} at lease term {}, bind_gen {}",
            crate::hex16(&step.session_ref), found.holder_term, found.bind_gen,
        )),
        ),
    }
}

pub(crate) fn pass(
    state: &EngramState,
    store: &EngramStore,
) -> Result<bool, engram_store::EngramStoreError> {
    pass_with(state, store, Instant::now, |step| {
        attempt(state, store, step)
    })
}

fn pass_with(
    state: &EngramState,
    store: &EngramStore,
    now: impl Fn() -> Instant,
    mut attempt: impl FnMut(
        &HubHandoffStep,
    ) -> Result<(Outcome, Option<String>), engram_store::EngramStoreError>,
) -> Result<bool, engram_store::EngramStoreError> {
    let steps = store.pending_hub_handoffs()?;
    let had_work = !steps.is_empty();
    let pending: BTreeSet<_> = steps
        .iter()
        .map(|step| (step.cut_id, step.session_ref))
        .collect();
    state
        .hub_cuts
        .handoff_defects
        .lock()
        .unwrap()
        .retain(|key, _| pending.contains(key));
    state
        .hub_cuts
        .handoff_retries
        .lock()
        .unwrap()
        .begin_pass(&pending);
    for step in steps {
        let key = (step.cut_id, step.session_ref);
        if !state
            .hub_cuts
            .handoff_retries
            .lock()
            .unwrap()
            .due(&key, now())
        {
            continue;
        }
        let lane = state.session_lane_for(step.session_ref);
        let Ok(_lane) = lane.try_lock() else {
            continue;
        };
        // Acceptance and lifecycle clears take this lane before changing the
        // source latch. Never release for a move that no longer fences writes.
        if !store.hub_handoff_pending(&step)? {
            continue;
        }
        let (outcome, defect) = attempt(&step)?;
        state
            .hub_cuts
            .handoff_retries
            .lock()
            .unwrap()
            .record(key, outcome, now());
        {
            let mut defects = state.hub_cuts.handoff_defects.lock().unwrap();
            if let Some(detail) = defect {
                if defects.get(&key) != Some(&detail) {
                    tracing::warn!(
                        session = %crate::hex16(&step.session_ref),
                        move_id = %crate::hex16(&step.cut_id),
                        detail = %detail,
                        "the cloud did not confirm that this computer gave up a session that is \
                        moving away; trying again"
                    );
                    defects.insert(key, detail);
                }
            } else if outcome != Outcome::Unavailable {
                defects.remove(&key);
            }
        }
        store.record_hub_handoff_result(&step, outcome)?;
    }
    Ok(had_work)
}

fn attempt(
    state: &EngramState,
    store: &EngramStore,
    step: &HubHandoffStep,
) -> Result<(Outcome, Option<String>), engram_store::EngramStoreError> {
    let enrollment = match state.enrollment_checked() {
        Ok(Some(enrollment)) => enrollment,
        Ok(None) if store.get_lease_state(step.session_ref)?.is_none() => {
            return Ok((Outcome::Expiring, None));
        }
        _ => return Ok((Outcome::Unavailable, None)),
    };
    let Some(target) = state.cloud_worker_target(
        &serde_json::Value::Null,
        &enrollment,
        state.keystore.as_ref(),
    ) else {
        return Ok((Outcome::Unavailable, None));
    };
    Ok(release(
        step,
        &mut CloudBinding {
            target,
            account: enrollment.account_id,
            device: enrollment.device_pseudonym,
            pending: || store.hub_handoff_pending(step).unwrap_or(false),
        },
    ))
}

pub(super) async fn run(state: Arc<EngramState>) {
    loop {
        let task = Arc::clone(&state);
        let had_work = match tokio::task::spawn_blocking(move || {
            task.store.as_ref().map(|store| pass(&task, store))
        })
        .await
        {
            Ok(Some(Ok(had_work))) => had_work,
            Ok(None) => false,
            Ok(Some(Err(error))) => {
                // A database fault lasts, and this loop runs every few seconds.
                static LIMIT: crate::LogLimit = crate::LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        error = %error,
                        "giving up sessions that are moving away waits, because the local \
                        database could not be used"
                    );
                }
                true
            }
            Err(error) => {
                static LIMIT: crate::LogLimit = crate::LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        error = %error,
                        "giving up sessions that are moving away stopped unexpectedly; trying \
                        again"
                    );
                }
                true
            }
        };
        super::wait_for_work(&state.hub_cuts.handoff_wake, had_work).await;
    }
}

#[cfg(test)]
mod tests;
