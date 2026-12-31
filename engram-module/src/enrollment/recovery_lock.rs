//! Ask the local vault about the recovery locks carried in verified history.

#[cfg(test)]
mod tests;
mod vault;

use super::revoke::{read_revoke_chain, ORDINARY_CONTROL_LIMIT};
use crate::cloud::{CloudError, CloudTarget};
use crate::keystore::{Keystore, KeystoreFile, PersistedState};
use crate::{EngramState, RunGuard, RunKind};
use ed25519_dalek::SigningKey;
use engram_core::control::{self, ControlRecord, RecordBody, RosterState};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::watch;

type Head = [u8; 32];
type Id = [u8; 16];

const ADDS_ENTRIES: bool = false;
const HOURLY_MS: u64 = 60 * 60 * 1_000;
const DAILY_MS: u64 = 24 * HOURLY_MS;
const ENTRY_COUNT_MAX: usize = 64;
const ROUNDS: usize = 3;
pub(crate) const OBSERVATION_FIELD: &str = "completed_recovery_lock";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LockState {
    Covered,
    Waiting,
    NeedsPerson,
    WrongEntry,
}

impl LockState {
    fn code(self) -> &'static str {
        match self {
            Self::Covered => "covered",
            Self::Waiting => "waiting",
            Self::NeedsPerson => "needs_person",
            Self::WrongEntry => "wrong_entry",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Enrollment {
    account: Id,
    device: Id,
    keyset: Id,
}

impl Enrollment {
    fn of(state: &PersistedState) -> Self {
        Self {
            account: state.account_id,
            device: state.device_pseudonym,
            keyset: state.keyset_id,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct At {
    head: Head,
    copy_id: Option<Id>,
    copy_locator: Head,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct CompletedCall {
    enrollment: Enrollment,
    at: At,
    at_ms: u64,
    pub(crate) state: LockState,
    opens_with: Vec<Id>,
}

impl CompletedCall {
    pub(crate) fn belongs_to(&self, state: &PersistedState) -> bool {
        self.enrollment == Enrollment::of(state)
    }

    pub(crate) fn opens_current_copy(&self, state: &PersistedState, id: Id) -> bool {
        // The locator names this exact copy, not just the key that was used
        // to seal it. A newer copy can be sealed to the same recovery key.
        state.wrapper_locator == self.at.copy_locator
            && self.at.copy_id == Some(id)
            && self.opens_with.contains(&id)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Unsupported,
    InvalidParams,
    RecoveryChangeUnfinished,
    AccountUnknown,
    AccountMismatch,
    RecoveryKeyUnreadable,
    StoreError,
    Unavailable,
    InvalidReply,
    AppendUnsettled,
}

impl Refusal {
    fn from_code(code: &str) -> Self {
        match code {
            "not_found" | "unknown_method" => Self::Unsupported,
            "invalid_params" => Self::InvalidParams,
            "recovery_change_unfinished" => Self::RecoveryChangeUnfinished,
            "account_unknown" => Self::AccountUnknown,
            "account_mismatch" => Self::AccountMismatch,
            "recovery_key_unreadable" => Self::RecoveryKeyUnreadable,
            "store_error" => Self::StoreError,
            _ => Self::Unavailable,
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::Unsupported => "not_found",
            Self::InvalidParams => "invalid_params",
            Self::RecoveryChangeUnfinished => "recovery_change_unfinished",
            Self::AccountUnknown => "account_unknown",
            Self::AccountMismatch => "account_mismatch",
            Self::RecoveryKeyUnreadable => "recovery_key_unreadable",
            Self::StoreError => "store_error",
            Self::Unavailable => "unavailable",
            Self::InvalidReply => "invalid_reply",
            Self::AppendUnsettled => "append_unsettled",
        }
    }

    fn interval_ms(self) -> u64 {
        match self {
            Self::RecoveryChangeUnfinished
            | Self::AccountUnknown
            | Self::StoreError
            | Self::Unavailable
            | Self::AppendUnsettled => HOURLY_MS,
            _ => DAILY_MS,
        }
    }
}

fn can_add(enabled: bool, count: usize, cloud_state: Option<&serde_json::Value>) -> bool {
    enabled
        && count < ORDINARY_CONTROL_LIMIT
        && cloud_state
            .and_then(|state| state["recovery_lock_readers_pending"].as_array())
            .is_some_and(Vec::is_empty)
}

fn adds_entries() -> bool {
    #[cfg(test)]
    if let Some(enabled) = TEST_ADDS_ENTRIES.get() {
        return enabled;
    }
    ADDS_ENTRIES
}

#[cfg(test)]
thread_local! {
    static TEST_ADDS_ENTRIES: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn record_for_test(kf: &KeystoreFile, state: LockState, opens_with: Vec<Id>) {
    let ks = kf.load().unwrap().unwrap().persisted();
    let frame = ks.current_recovery_frame().unwrap();
    kf.record_completed_recovery_lock(CompletedCall {
        enrollment: Enrollment::of(&ks),
        at: At {
            head: ks.control_head,
            copy_id: frame.recovery_key_id,
            copy_locator: ks.wrapper_locator,
        },
        at_ms: crate::backup_app::now_ms(),
        state,
        opens_with,
    })
    .unwrap();
}

/// A skipped startup look still counts as startup when it finally runs.
/// Return true when a call was attempted so health and overview can refresh.
pub(super) fn look(state: &EngramState, startup: bool) -> bool {
    look_with(state, startup, |body| {
        vault::call(&state.connection_file_path, body)
    })
}

fn look_with(
    state: &EngramState,
    startup: bool,
    call: impl FnMut(Vec<u8>) -> Result<vault::Answer, Refusal>,
) -> bool {
    let (Some(kf), Some(store)) = (&state.keystore, &state.store) else {
        return false;
    };
    let Some((saved, _, at)) = round_input(kf) else {
        return false;
    };
    if !due(
        Enrollment::of(&saved),
        at,
        crate::backup_app::now_ms(),
        startup,
        saved.completed_recovery_lock().as_ref(),
        kf.recovery_lock.refused(),
    ) {
        return false;
    }
    let Some(_ceremony) = crate::keystore::ceremony::try_lock() else {
        return false;
    };
    let Ok(_run) = RunGuard::acquire(state, RunKind::Lifecycle) else {
        return false;
    };
    let Ok(_renewal) = kf
        .recovery_lock
        .renewal
        .try_lock()
        .or_else(|error| match error {
            std::sync::TryLockError::Poisoned(error) => Ok(error.into_inner()),
            other => Err(other),
        })
    else {
        return false;
    };
    if kf.require_no_erasure().is_err()
        || kf.require_no_replacement().is_err()
        || !store
            .pending_recovery_confirm()
            .is_ok_and(|pending| !pending.as_ref().is_some_and(super::has_recovery_witness))
        || !store.pending_purge().is_ok_and(|pending| pending.is_none())
    {
        return false;
    }
    let Ok(Some(target)) = state.cloud_target_for_read(&serde_json::Value::Null) else {
        return false;
    };
    rounds(kf, store, &target, startup, call)
}

/// Whether the history kept here is missing or doesn't end at the head that
/// this computer has verified.
pub(super) fn needs_history(kf: &KeystoreFile, head: &Head) -> bool {
    kf.recovery_lock
        .read()
        .is_none_or(|history| history.head != *head)
}

fn round_input(kf: &KeystoreFile) -> Option<(PersistedState, Arc<History>, At)> {
    let state = kf.reporting_enrollment(false).ok()??.state;
    if state.cloud_purged || !state.cloud_account {
        return None;
    }
    let history = kf.recovery_lock.read()?;
    let at = history.at(&state)?;
    Some((state, history, at))
}

fn rounds(
    kf: &KeystoreFile,
    store: &engram_store::EngramStore,
    target: &CloudTarget,
    startup: bool,
    mut call: impl FnMut(Vec<u8>) -> Result<vault::Answer, Refusal>,
) -> bool {
    let mut attempted = false;
    for _ in 0..ROUNDS {
        let Some((state, history, at)) = round_input(kf) else {
            break;
        };
        let enrollment = Enrollment::of(&state);
        if !attempted
            && !due(
                enrollment,
                at,
                crate::backup_app::now_ms(),
                startup,
                state.completed_recovery_lock().as_ref(),
                kf.recovery_lock.refused(),
            )
        {
            break;
        }
        let ks = if adds_entries() && history.count < ORDINARY_CONTROL_LIMIT {
            // Only a due, write-enabled call with room for an append needs
            // the list of computers that have not yet reported a new reader.
            kf.load().ok().flatten().filter(|ks| {
                ks.control_head == at.head && Enrollment::of(&ks.persisted()) == enrollment
            })
        } else {
            None
        };
        let cloud_state = ks.as_ref().and_then(|ks| {
            target.ensure_worker_token(ks).ok()?;
            target.get_state(&ks.account_id).ok()
        });
        let allowed = can_add(adds_entries(), history.count, cloud_state.as_ref());
        if history.invalid_entry && !attempted {
            tracing::debug!(
                code = "invalid_history_entry",
                "the recovery lock history contains an entry the vault must ignore"
            );
        }
        attempted = true;
        let reply = call(vault::request(
            enrollment.account,
            at.copy_id,
            &history.entries,
            allowed,
        ));
        let round = reply.and_then(|reply| complete(kf, enrollment, at, reply, allowed));
        let entry = match round {
            Ok(Some(entry)) => entry,
            Ok(None) => break,
            Err(error) => {
                record_refusal(kf, enrollment, at, error);
                break;
            }
        };
        let Some(ks) = ks else {
            break;
        };
        if !append(kf, store, target, &ks, &history, entry) {
            record_refusal(kf, enrollment, at, Refusal::AppendUnsettled);
            break;
        }
    }
    attempted
}

fn record_refusal(kf: &KeystoreFile, enrollment: Enrollment, at: At, refusal: Refusal) {
    kf.recovery_lock.set_refused(Some(RefusedCall {
        enrollment,
        at,
        at_ms: crate::backup_app::now_ms(),
        refusal,
    }));
    if refusal == Refusal::Unsupported {
        tracing::debug!(
            code = refusal.code(),
            "the vault does not offer recovery locks"
        );
    } else {
        tracing::warn!(
            code = refusal.code(),
            "the recovery lock sync did not finish"
        );
    }
}

fn complete(
    kf: &KeystoreFile,
    enrollment: Enrollment,
    at: At,
    reply: vault::Answer,
    can_add: bool,
) -> Result<Option<Vec<u8>>, Refusal> {
    let opens_with = reply
        .opens_with
        .iter()
        .map(|id| crate::hex_to_16(id))
        .collect::<Option<Vec<_>>>()
        .filter(|ids| ids.len() <= 2)
        .ok_or(Refusal::InvalidReply)?;
    let add = if can_add {
        reply
            .add
            .as_ref()
            .map(vault::Entry::compact_add)
            .transpose()?
    } else {
        None
    };
    tracing::info!(
        state = reply.state.code(),
        "the vault checked its recovery locks"
    );
    kf.record_completed_recovery_lock(CompletedCall {
        enrollment,
        at,
        at_ms: crate::backup_app::now_ms(),
        state: reply.state,
        opens_with,
    })
    .map_err(|_| Refusal::Unavailable)?;
    kf.recovery_lock.set_refused(None);
    Ok(add)
}

/// Read history back even when the append lost its reply. Another append
/// with the same number is not ours: only the exact signed record can prove
/// that ours landed. Either way a changed head is input for a fresh call.
fn append(
    kf: &KeystoreFile,
    store: &engram_store::EngramStore,
    target: &CloudTarget,
    ks: &Keystore,
    history: &History,
    entry: Vec<u8>,
) -> bool {
    let signer = SigningKey::from_bytes(&ks.device_seed);
    let record = control::sign_record(
        history.head,
        ks.control_seq + 1,
        &signer,
        RecordBody::RecoveryLock {
            number: history.last_number + 1,
            entry,
            ts: crate::now_micros(),
        },
    );
    let result = target.control_append(
        ks.account_id,
        &signer,
        history.head,
        control::record_to_bytes(&record),
    );
    let Ok((chain, roster)) = read_revoke_chain(target, ks) else {
        return false;
    };
    let landed = chain.get(record.seq as usize) == Some(&record);
    // Install wipe evidence before exposing any new head to the backup tasks.
    match kf.observe_cloud_wipe(ks.account_id, ks.device_pseudonym, &chain) {
        Ok(true) => crate::SESSION_WRITER_WAKE.notify_one(),
        Ok(false) => {}
        Err(_) => return false,
    }
    super::key_change::observe(kf, ks.account_id, &chain);
    let copy_unchanged = ks.wrapper_locator == roster.wrapper_locator
        && ks
            .persisted()
            .current_recovery_frame()
            .is_some_and(|frame| frame.wrapper_epoch == roster.key_epoch);
    let installed = if copy_unchanged {
        kf.advance_verified_roster(&roster, None).is_ok()
    } else {
        super::recovery_renewal::cache_copy(target, kf, store, ks, &chain, &roster).is_ok()
    };
    if !installed {
        return false;
    }
    kf.recovery_lock
        .replace_history(&chain, &roster, false, false);
    let head_moved = roster.head != history.head;
    if landed {
        return true;
    }
    match result {
        Err(CloudError::Rejected(409, ref body)) => {
            head_moved
                && (super::chain::is_stale_control_head_refusal(body)
                    || crate::cloud::typed_refusal_code(body).as_deref()
                        == Some("readers_not_ready"))
        }
        // A transport failure may hide a lost reply. If it did not hide our
        // record, a newer head still gives the vault a new view of the race.
        Err(_) => head_moved,
        Ok(_) => false,
    }
}

#[derive(Clone, Copy)]
struct RefusedCall {
    enrollment: Enrollment,
    at: At,
    at_ms: u64,
    refusal: Refusal,
}

fn due(
    enrollment: Enrollment,
    at: At,
    now_ms: u64,
    startup: bool,
    last: Option<&CompletedCall>,
    refused: Option<RefusedCall>,
) -> bool {
    let elapsed = |then, interval| now_ms.checked_sub(then).is_none_or(|age| age >= interval);
    if let Some(last) = refused.filter(|last| last.enrollment == enrollment) {
        return startup
            || (last.refusal != Refusal::Unsupported && last.at != at)
            || elapsed(last.at_ms, last.refusal.interval_ms());
    }
    startup
        || last.is_none_or(|last| {
            last.enrollment != enrollment
                || last.at != at
                || elapsed(
                    last.at_ms,
                    if last.state == LockState::Waiting {
                        HOURLY_MS
                    } else {
                        DAILY_MS
                    },
                )
        })
}

struct History {
    account: Id,
    keyset: Id,
    head: Head,
    copy_locator: Head,
    count: usize,
    last_number: u32,
    entries: Vec<vault::Entry>,
    invalid_entry: bool,
}

impl History {
    fn new(chain: &[ControlRecord], roster: &RosterState) -> Self {
        let mut tail = VecDeque::new();
        let mut last_number = 0;
        for (number, raw) in control::recovery_lock_entries(chain) {
            if tail.len() == ENTRY_COUNT_MAX {
                tail.pop_front();
            }
            tail.push_back(raw);
            last_number = number;
        }
        let mut invalid_entry = false;
        let entries = tail
            .into_iter()
            .map(|raw| {
                let (entry, invalid) = vault::Entry::from_history(raw);
                invalid_entry |= invalid;
                entry
            })
            .collect();
        Self {
            account: roster.account_id,
            keyset: roster.keyset_id,
            head: roster.head,
            copy_locator: roster.wrapper_locator,
            count: chain.len(),
            last_number,
            entries,
            invalid_entry,
        }
    }

    fn at(&self, state: &PersistedState) -> Option<At> {
        if (
            state.account_id,
            state.keyset_id,
            state.control_head,
            state.wrapper_locator,
        ) != (self.account, self.keyset, self.head, self.copy_locator)
        {
            return None;
        }
        Some(At {
            head: self.head,
            copy_id: state.current_recovery_frame()?.recovery_key_id,
            copy_locator: self.copy_locator,
        })
    }
}

/// Local input for the hourly look. The chain readers publish only the tail
/// the vault needs, and a look never asks the cloud whether that input changed.
pub(crate) struct Runtime {
    history: Mutex<Option<Arc<History>>>,
    changed: watch::Sender<()>,
    refused: Mutex<Option<RefusedCall>>,
    pub(super) renewal: Mutex<()>,
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            history: Mutex::default(),
            changed: watch::channel(()).0,
            refused: Mutex::default(),
            renewal: Mutex::default(),
        }
    }
}

impl Runtime {
    pub(crate) fn subscribe(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    pub(crate) fn forget(&self) {
        *self.history.lock().unwrap_or_else(PoisonError::into_inner) = None;
        *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }

    pub(crate) fn remember(
        &self,
        chain: &[ControlRecord],
        roster: &RosterState,
        copy_changed: bool,
    ) {
        self.replace_history(chain, roster, copy_changed, true);
    }

    fn replace_history(
        &self,
        chain: &[ControlRecord],
        roster: &RosterState,
        copy_changed: bool,
        wake: bool,
    ) {
        let mut saved = self.history.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(old) = &*saved {
            if (old.account, old.keyset) == (roster.account_id, roster.keyset_id) {
                if old.head == roster.head {
                    if wake && copy_changed {
                        self.changed.send_replace(());
                    }
                    return;
                }
                if old.count > chain.len() {
                    return;
                }
            }
        }
        *saved = Some(Arc::new(History::new(chain, roster)));
        if wake {
            self.changed.send_replace(());
        }
    }

    fn read(&self) -> Option<Arc<History>> {
        self.history
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn refused(&self) -> Option<RefusedCall> {
        *self.refused.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_refused(&self, last: Option<RefusedCall>) {
        *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = last;
    }
}
