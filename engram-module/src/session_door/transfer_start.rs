use super::{confirmed_sequence, invalid_field, refusal, storage, stored_offset, Result};
use crate::EngramState;
use engram_core::cut::CutItem;
use engram_store::hub_cuts::{
    RetrySeal, SealAttempt, TransferCoverage, TransferStart, TransferStarts,
};
use engram_store::{CutOutcome, EngramStore, SealSessionCut};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

// Shortening stays private until participants and readers pass a joint trial.
pub(crate) const RELEASE_ENABLED: bool = false;
const CAPACITY: usize = 4096;
const LIFETIME: Duration = Duration::from_secs(3600);
const REFUSED: &str = "transfer_start_refused";

#[cfg(test)]
mod tests;

#[cfg(test)]
type CommitHook = Box<dyn FnMut(&TransferStarts)>;

#[cfg(test)]
thread_local! {
    static BEFORE_COMMIT: std::cell::RefCell<Option<CommitHook>> = const { std::cell::RefCell::new(None) };
    static BEFORE_INSERT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn before_commit_test_hook(starts: &TransferStarts) {
    BEFORE_COMMIT.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook(starts);
        }
    });
}

type Id = [u8; 16];
type Key = (Id, Id, String);

#[derive(Clone, Copy)]
struct Hint {
    start: TransferStart,
    end: u64,
    digest: [u8; 32],
}

#[derive(Default)]
pub(crate) struct Hints {
    entries: Mutex<BTreeMap<Key, Hint>>,
    #[cfg(test)]
    pub(crate) enabled_for_test: bool,
}

impl Hints {
    pub(crate) fn enabled(&self) -> bool {
        #[cfg(test)]
        if self.enabled_for_test {
            return true;
        }
        RELEASE_ENABLED
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<Key, Hint>> {
        self.entries
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn snapshot(&self, id: Id, items: &[CutItem]) -> TransferStarts {
        if !self.enabled() {
            return TransferStarts::new();
        }
        let mut entries = self.lock();
        let now = Instant::now();
        entries.retain(|_, hint| hint.start.expires_at > now);
        items
            .iter()
            .enumerate()
            .filter_map(|(index, item)| {
                let hint = entries.get(&key(id, item))?;
                (hint.end == item.end_offset && hint.digest == item.digest)
                    .then_some((index, hint.start))
            })
            .collect()
    }

    fn retire(&self, id: Id) {
        if self.enabled() {
            self.lock().retain(|(cut, _, _), _| *cut != id);
        }
    }
}

fn key(id: Id, item: &CutItem) -> Key {
    (id, item.session_ref, item.stream.clone())
}

fn hex<const N: usize>(params: &Value, name: &str) -> Result<[u8; N]> {
    params[name]
        .as_str()
        .and_then(engram_core::wire_hex::decode)
        .ok_or_else(|| invalid_field(name))
}

pub(super) fn register(state: &EngramState, stream: &str, params: &Value) -> Result<Value> {
    register_at(state, stream, params, Instant::now())
}

fn register_at(state: &EngramState, stream: &str, params: &Value, now: Instant) -> Result<Value> {
    let fields = params.as_object().ok_or_else(|| invalid_field("params"))?;
    if let Some(field) = fields.keys().find(|field| {
        !matches!(
            field.as_str(),
            "cutId" | "sessionRef" | "start" | "end" | "digest"
        )
    }) {
        return Err(invalid_field(field));
    }
    let id = hex(params, "cutId")?;
    let start = stored_offset(params, "start")?;
    if start == 0 {
        return Err(invalid_field("start"));
    }
    let end = stored_offset(params, "end")?;
    if end <= start {
        return Err(invalid_field("end"));
    }
    let item = CutItem {
        session_ref: hex(params, "sessionRef")?,
        stream: stream.into(),
        end_offset: end,
        digest: hex(params, "digest")?,
    };
    let lane = state.session_lane_for(item.session_ref);
    let _lane = lane.try_lock().map_err(|_| refusal("unavailable"))?;
    let store = state.store.as_ref().ok_or_else(|| refusal("unavailable"))?;
    let hints = &state.hub_cuts.transfer_starts;
    let key = key(id, &item);
    let previous = {
        let mut entries = hints.lock();
        entries.retain(|_, hint| hint.start.expires_at > now);
        entries.get(&key).copied()
    };
    if store.transfer_cut_exists(id).map_err(storage)? {
        return Err(refusal(REFUSED));
    }
    let same = previous.is_some_and(|hint| {
        hint.start.floor == start && hint.end == end && hint.digest == item.digest
    });
    let distinct = previous.filter(|_| !same).map(|hint| {
        (
            CutItem {
                end_offset: hint.end,
                digest: hint.digest,
                ..item.clone()
            },
            hint.start.floor,
        )
    });
    let (valid, previous_valid) = with_coverage(state, |coverage| {
        store
            .transfer_start_validity(
                &item,
                start,
                distinct.as_ref().map(|(item, floor)| (item, *floor)),
                coverage,
            )
            .map_err(storage)
    })?;
    #[cfg(test)]
    if let Some(hook) = BEFORE_INSERT.with_borrow_mut(Option::take) {
        hook();
    }
    let mut entries = hints.lock();
    // A seal for a different session doesn't take this lane. Order insertion
    // against retirement with the cut-ID check under the registry lock.
    if store.transfer_cut_exists(id).map_err(storage)? {
        return Err(refusal(REFUSED));
    }
    if !valid {
        if same {
            entries.remove(&key);
        }
        return Err(refusal(REFUSED));
    }
    if same {
        return Ok(json!({"registered":true}));
    }
    if previous_valid {
        return Err(refusal(REFUSED));
    }
    entries.remove(&key);
    if entries.len() >= CAPACITY {
        return Err(refusal("unavailable"));
    }
    entries.insert(
        key,
        Hint {
            start: TransferStart {
                floor: start,
                expires_at: now + LIFETIME,
            },
            end,
            digest: item.digest,
        },
    );
    Ok(json!({"registered":true}))
}

pub(crate) fn with_coverage<T>(
    state: &EngramState,
    action: impl FnOnce(TransferCoverage<'_>) -> Result<T>,
) -> Result<T> {
    // A file-only enrollment read avoids the vault, lease acquisition and
    // network. The local enrollment cannot change during the eligibility check.
    let _enrollment = state
        .keystore
        .as_ref()
        .map(crate::keystore::KeystoreFile::hold_enrollment);
    let enrollment = state.reporting_enrollment(false).map_err(storage)?;
    let wipe_pending = || {
        state
            .keystore
            .as_ref()
            .is_some_and(|file| file.cloud_wipe_waiting())
    };
    let coverage = if enrollment.is_none_or(|report| report.state.cloud_purged) {
        TransferCoverage::BackupOff
    } else {
        TransferCoverage::Confirmed {
            confirmed_seq: confirmed_sequence,
            wipe_pending: &wipe_pending,
        }
    };
    action(coverage)
}

/// Called only after checking replay under the cut's session lanes. The lanes
/// stay held through every attempt; appends that don't need the lane are caught
/// by the store transaction's recheck, not by resampling the registry.
pub(crate) fn seal(
    state: &EngramState,
    store: &EngramStore,
    id: Id,
    items: &[CutItem],
    mut attempt: impl FnMut(&TransferStarts) -> Result<Option<SealAttempt>>,
    whole: impl FnOnce() -> Result<SealSessionCut>,
) -> Result<SealSessionCut> {
    super::place::prepare_cut(state, store, items)?;
    let registry = &state.hub_cuts.transfer_starts;
    let mut starts = registry.snapshot(id, items);
    let forget_invalid = |starts: &mut TransferStarts, invalid: Vec<usize>| {
        let mut entries = registry.lock();
        for index in invalid {
            starts.remove(&index);
            entries.remove(&key(id, &items[index]));
        }
    };
    if !starts.is_empty() {
        let invalid = with_coverage(state, |coverage| {
            let mut invalid = Vec::new();
            for (&index, start) in &starts {
                if !store
                    .transfer_start_valid(&items[index], start.floor, coverage)
                    .map_err(storage)?
                {
                    invalid.push(index);
                }
            }
            Ok(invalid)
        })?;
        forget_invalid(&mut starts, invalid);
    }
    let retire = |sealed: SealSessionCut| {
        if matches!(sealed.outcome, CutOutcome::Row(_)) {
            registry.retire(id);
        }
        sealed
    };
    for _ in 0..2 {
        if starts.is_empty() {
            break;
        }
        match attempt(&starts)? {
            Some(Ok(sealed)) => return Ok(retire(sealed)),
            Some(Err(RetrySeal(invalid))) if !invalid.is_empty() => {
                forget_invalid(&mut starts, invalid)
            }
            _ => break,
        }
    }
    whole().map(retire)
}
