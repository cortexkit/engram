use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::{Duration, Instant},
};

use engram_core::cloud::v3::session::{Container, Hex, SessionReply, SessionRequest};
use engram_store::{
    hub_cuts::{HubHandoffResult as Outcome, HubHandoffStep},
    EngramStore,
};

use crate::{cloud::CloudTarget, session::device_lease, EngramState};

type StepKey = ([u8; 16], [u8; 16]);
const FIRST_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(5 * 60);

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
        if matches!(outcome, Outcome::Pending | Outcome::Unavailable) {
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

/// The handoff can only read and release. It never acquires or rebinds a lease
/// to make release possible, even when the recorded lease belongs to an older
/// process instance.
trait Binding {
    fn device(&self) -> [u8; 16];
    fn read(&mut self, session: [u8; 16]) -> Result<Option<Container>, ()>;
    fn release(&mut self, session: [u8; 16], term: u64, binding: &Container) -> Result<(), ()>;
}

struct CloudBinding {
    target: CloudTarget,
    account: [u8; 16],
    device: [u8; 16],
}

impl Binding for CloudBinding {
    fn device(&self) -> [u8; 16] {
        self.device
    }

    fn read(&mut self, session: [u8; 16]) -> Result<Option<Container>, ()> {
        device_lease::read(&self.target, self.account, session)
            .map(|(_, binding)| binding)
            .map_err(|_| ())
    }

    fn release(&mut self, session: [u8; 16], term: u64, binding: &Container) -> Result<(), ()> {
        if binding.holder_instance_id.0 == device_lease::instance_id() {
            let runtime = device_lease::runtime(&self.target, self.account, self.device);
            let mut lease = runtime.lock().map_err(|_| ())?;
            if lease.can_release(session, term) {
                return lease
                    .release(
                        &self.target,
                        self.account,
                        session,
                        term,
                        Some(binding.bind_gen),
                    )
                    .map_err(|_| ());
            }
        }
        // Device terms identify an instance for the authenticated holder. The
        // instance from the matching-term read lets a restart finish the old
        // release. Head and bind generation still fence a concurrent change.
        match device_lease::send(
            &self.target,
            self.account,
            SessionRequest::ContainerRelease {
                session_ref: Hex(session),
                term,
                instance_id: binding.holder_instance_id,
                expected_seq: binding.head.seq,
                expected_bind_gen: binding.bind_gen,
            },
        ) {
            Ok(SessionReply::ContainerReleased { .. }) => Ok(()),
            _ => Err(()),
        }
    }
}

fn release(
    step: &HubHandoffStep,
    term: u64,
    binding: &mut impl Binding,
) -> (Outcome, Option<String>) {
    let found = match binding.read(step.session_ref) {
        Ok(Some(found)) if !found.released && found.holder_lease_unexpired => found,
        Ok(_) => return (Outcome::Released, None),
        Err(()) => return (Outcome::Unavailable, None),
    };
    if found.holder_device.0 != binding.device() {
        return (Outcome::TakenOver, None);
    }
    if found.holder_term != term {
        let detail = format!(
            "Hub handoff for session {} recorded lease term {term}, but this device holds term {}",
            crate::hex16(&step.session_ref),
            found.holder_term,
        );
        return (Outcome::Pending, Some(detail));
    }
    let outcome = match binding.release(step.session_ref, term, &found) {
        Ok(()) => Outcome::Released,
        // Includes a moved head or changed binding. The next pass starts with
        // a fresh signed read, so a lost success reply is safe too.
        Err(()) => Outcome::Unavailable,
    };
    (outcome, None)
}

pub(crate) fn pass(
    state: &EngramState,
    store: &EngramStore,
) -> Result<(), engram_store::EngramStoreError> {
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
) -> Result<(), engram_store::EngramStoreError> {
    let steps = store.pending_hub_handoffs()?;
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
        // A lifecycle clear may have marked this step expiring since the scan.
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
                    eprintln!("engram: {detail}");
                    defects.insert(key, detail);
                }
            } else if outcome != Outcome::Unavailable {
                defects.remove(&key);
            }
        }
        store.record_hub_handoff_result(&step, outcome)?;
    }
    Ok(())
}

fn attempt(
    state: &EngramState,
    store: &EngramStore,
    step: &HubHandoffStep,
) -> Result<(Outcome, Option<String>), engram_store::EngramStoreError> {
    let Some(term) = step.lease_term else {
        return Ok((Outcome::Released, None));
    };
    if store.get_lease_state(step.session_ref)?.is_none() {
        return Ok((Outcome::Expiring, None));
    }
    let enrollment = match state.enrollment_checked() {
        Ok(Some(enrollment)) => enrollment,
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
        term,
        &mut CloudBinding {
            target,
            account: enrollment.account_id,
            device: enrollment.device_pseudonym,
        },
    ))
}

pub(super) async fn run(state: Arc<EngramState>) {
    loop {
        let task = Arc::clone(&state);
        match tokio::task::spawn_blocking(move || {
            task.store.as_ref().map(|store| pass(&task, store))
        })
        .await
        {
            Ok(Some(Err(error))) => eprintln!("engram: hub handoff journal: {error}"),
            Ok(_) => {}
            Err(error) => eprintln!("engram: hub handoff task: {error}"),
        }
        tokio::select! {
            () = state.hub_cuts.handoff_wake.notified() => {},
            () = tokio::time::sleep(Duration::from_secs(1)) => {},
        }
    }
}

#[cfg(test)]
mod tests;
