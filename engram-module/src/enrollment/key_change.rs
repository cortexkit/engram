//! After a computer is removed from the backup, the backup keys have to change:
//! the removed one still has the old ones. Both are records of their own in the
//! account's signed history, and something can break off between them. The change
//! is then owed, and this module finishes it.
//!
//! The history says whether it is owed, so every computer of the account knows.
//! The one that began goes on as soon as it can, because the person agreed to
//! the removal and the key change with one answer. If it doesn't come back, any
//! other one that could have done the same removal changes the keys after a day.
//! The cloud takes only one key change after a removal, whoever is first.

use super::recovery_seal::{current_frame, SealPlan};
use super::revoke::{read_revoke_chain, resume_revoke, KEYS_STAY, ORDINARY_CONTROL_LIMIT};
use crate::keystore::ceremony::lock as ceremony_lock;
use crate::keystore::owed_change::OwedRemoval;
use crate::keystore::{Keystore, KeystoreFile, PersistedState};
use crate::*;
use engram_core::control::{self, ControlRecord, RecordBody, RosterState};
use engram_store::{EngramStore, RevokeJournal};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

type Refusal = (String, String);

/// How long the computer that removed another one has the key change to itself.
const LEFT_TO_OTHERS_MS: u64 = 24 * 60 * 60 * 1_000;
/// A removal normally takes seconds. Only after this time is it news that the
/// keys haven't changed.
const SHOWN_AFTER_MS: u64 = 10 * 60 * 1_000;
/// While a key change is owed, this computer signs in to the cloud this often,
/// to learn from the history that another one has made it. The first time is
/// early enough that nobody reads about a removal that just took its seconds.
const ASK_EVERY_MS: u64 = 60 * 60 * 1_000;
const FIRST_ASKED_AFTER_MS: u64 = SHOWN_AFTER_MS / 2;
/// The wait after a failure, doubled for each earlier one up to the last. These
/// are the waits of the other clean-up work that nobody stands by for.
const FIRST_WAIT_MS: u64 = 30_000;
const LAST_WAIT_MS: u64 = 6 * 60 * 60 * 1_000;

pub(super) fn cleanup_wait_ms(failures: u32) -> u64 {
    FIRST_WAIT_MS
        .saturating_mul(2u64.saturating_pow(failures))
        .min(LAST_WAIT_MS)
}
/// The history can't grow beyond this. Its last places, from
/// `ORDINARY_CONTROL_LIMIT` on, are kept for recoveries and for a key change by
/// the same computer that signed the removal.
const CONTROL_LIMIT: usize = 4_096;

/// The code that health and the overview give for an owed key change.
pub(crate) const CODE: &str = "key_change_owed";
/// A background attempt found that only a person can go on.
const NEEDS_PERSON: &str = "key_change_needs_person";
/// A background attempt found that the removal itself never got through.
const NOT_IN_HISTORY: &str = "removal_not_in_history";

/// The removals in `chain` after which the keys haven't changed, the newest
/// first.
pub(super) fn owed_removals(chain: &[ControlRecord]) -> impl Iterator<Item = &ControlRecord> {
    chain
        .iter()
        .rev()
        .take_while(|record| !matches!(record.body, RecordBody::KeyRotate { .. }))
        .filter(|record| {
            matches!(record.body, RecordBody::RosterRevoke { reason_class, .. }
                if reason_class != KEYS_STAY)
        })
}

/// How a signed removal is named in this computer's records.
pub(super) fn digest(record: &ControlRecord) -> [u8; 32] {
    *blake3::hash(&control::record_to_bytes(record)).as_bytes()
}

/// The computer that `removal`, a record of the verified history `chain`, took
/// off the list.
fn removed_device(chain: &[ControlRecord], removal: &ControlRecord) -> Option<[u8; 16]> {
    let RecordBody::RosterRevoke { revoked_pubkey, .. } = removal.body else {
        return None;
    };
    let before = chain.get(..usize::try_from(removal.seq).ok()?)?;
    let roster = control::verify_chain(before).ok()?;
    roster.devices.get(&revoked_pubkey).copied()
}

/// Note which removals in `chain`, the account's verified history, still wait
/// for the key change. The next look at the history does it again, so a failure
/// only delays it.
pub(super) fn observe(kf: &KeystoreFile, account_id: [u8; 16], chain: &[ControlRecord]) {
    let Ok(Some(report)) = kf.reporting_enrollment(false) else {
        return;
    };
    let noted = report.state.owed_removals();
    if report.state.has_unchecked_account_removal()
        && kf.confirm_account_attempts(account_id, chain).is_err()
    {
        tracing::warn!("could not save whether a computer was removed from the backup");
    }
    let owed: Vec<_> = owed_removals(chain)
        .filter_map(|removal| {
            let record = digest(removal);
            // Naming the computer costs a check of the whole history.
            let device = noted
                .iter()
                .find(|noted| noted.record == record)
                .map(|noted| noted.device)
                .or_else(|| removed_device(chain, removal))?;
            Some((record, device))
        })
        .collect();
    if owed.is_empty() && noted.is_empty() {
        return;
    }
    if let Err(error) = kf.note_owed_removals(account_id, &owed, crate::backup_app::now_ms()) {
        tracing::warn!(
            error = ?error,
            "could not note whether the backup keys still have to change after a removal"
        );
    }
}

/// Whether the cloud still has room for a key change by `signer`. This is the
/// Worker's own rule, so that no request is spent on a certain refusal.
fn has_room(chain: &[ControlRecord], signer: [u8; 32]) -> bool {
    let own_removal_is_open = || {
        chain
            .iter()
            .rev()
            .filter(|record| record.signer_pubkey == signer)
            .find_map(|record| match record.body {
                RecordBody::RosterRevoke { .. } => Some(true),
                RecordBody::KeyRotate { .. } => Some(false),
                _ => None,
            })
            .unwrap_or(false)
    };
    chain.len() < ORDINARY_CONTROL_LIMIT || (chain.len() < CONTROL_LIMIT && own_removal_is_open())
}

/// Start the key change that `removal`, a record in the account's history,
/// still owes: with a seed of this computer's own, and with the same journal as
/// for a removal that began here. It makes no difference who signed the removal.
pub(super) fn begin(
    ks: &Keystore,
    store: &EngramStore,
    (chain, roster): (&[ControlRecord], &RosterState),
    removal: &ControlRecord,
    seal: SealPlan,
) -> Result<RevokeJournal, Refusal> {
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
        .verifying_key()
        .to_bytes();
    if !has_room(chain, signer) {
        return Err((
            "control_chain_full".into(),
            "the control chain has no slot left for this computer's key change".into(),
        ));
    }
    require_bmks(ks, roster)?;
    let target = removed_device(chain, removal).ok_or((
        "chain_invalid".into(),
        "the history does not say which computer was removed".into(),
    ))?;
    let mut seed = [0; 32];
    fill_random(&mut seed)?;
    let (seal_format, recovery_key_id) = seal.journal_fields();
    let journal = RevokeJournal {
        id: digest(removal),
        account_id: ks.account_id,
        target,
        attempts: vec![control::record_to_bytes(removal)],
        derivation_seed: Some(seed),
        decline_rotation: false,
        capacity_blocked: false,
        seal_format,
        recovery_key_id,
    };
    let _ceremony = ceremony_lock();
    store.put_revoke_journal(&journal).map_err(store_error)?;
    Ok(journal)
}

fn require_bmks(ks: &Keystore, roster: &RosterState) -> Result<(), Refusal> {
    ks.require_bmks_through(roster.key_epoch)?;
    ks.require_current_bmks()
}

/// The removals that this computer knows to need no key change, although their
/// record doesn't say so: a person declined it, and the record is from a version
/// that didn't write that down. No other computer can know that.
fn declined_here(
    store: &EngramStore,
    account_id: [u8; 16],
    journal: Option<&RevokeJournal>,
) -> Result<Vec<[u8; 32]>, Refusal> {
    let mut declined = store.declined_revokes(account_id).map_err(store_error)?;
    if let Some(journal) = journal.filter(|journal| journal.decline_rotation) {
        declined.extend(attempts(journal));
    }
    Ok(declined)
}

fn attempts(journal: &RevokeJournal) -> impl Iterator<Item = [u8; 32]> + '_ {
    journal
        .attempts
        .iter()
        .map(|wire| *blake3::hash(wire).as_bytes())
}

/// What the module remembers between two looks. Everything else is in the
/// history, the setup and the journal.
#[derive(Default)]
pub(crate) struct KeyChange {
    /// Locked while an attempt runs, so there is never a second one.
    retry: Mutex<Retry>,
    needs_person: AtomicBool,
    /// When this computer last signed in only to see how the change is going.
    asked_at_ms: AtomicU64,
}

#[cfg(test)]
impl KeyChange {
    /// As after a restart.
    pub(super) fn forget_waits(&self) {
        *self.retry.lock().unwrap() = Retry::default();
    }

    pub(crate) fn set_needs_person(&self, needs_person: bool) {
        self.needs_person.store(needs_person, Ordering::Release);
    }
}

#[derive(Default)]
struct Retry {
    removal: [u8; 32],
    failures: u32,
    not_before_ms: u64,
}

impl Retry {
    fn is_due(&mut self, removal: [u8; 32], now_ms: u64) -> bool {
        if self.removal != removal {
            *self = Self {
                removal,
                ..Self::default()
            };
        }
        // A longer wait than there is means that the clock was put back.
        let left = self.not_before_ms.saturating_sub(now_ms);
        left == 0 || left > LAST_WAIT_MS
    }

    fn failed(&mut self, now_ms: u64) {
        let wait = cleanup_wait_ms(self.failures);
        self.failures = self.failures.saturating_add(1);
        self.not_before_ms = now_ms.saturating_add(wait);
    }
}

/// What to do about an owed key change now.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    /// Nothing is owed or left unfinished.
    Nothing,
    /// This computer can't do or ask anything now.
    Wait,
    /// It isn't this computer's turn.
    Watch,
    /// The vault didn't say which recovery key it has, so nothing is known.
    Unknown,
    /// Only a person can go on here.
    Person,
    /// Go on with the removal that this computer began. Whether the history
    /// owes the key change isn't known before it is read again if `owed` is
    /// false.
    Resume { removal: [u8; 32], owed: bool },
    /// Begin a change that has no journal yet.
    StartChange([u8; 32]),
}

/// An owed key change, as health and the overview tell it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OwedKeyChange {
    /// The computer to remove once more if a person has to go on.
    pub(crate) device: [u8; 16],
    since_ms: u64,
    pub(crate) needs_person: bool,
}

impl OwedKeyChange {
    pub(crate) fn is_news(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.since_ms) >= SHOWN_AFTER_MS
    }

    pub(crate) fn report(&self) -> (String, Option<String>) {
        const WHAT: &str =
            "A computer was removed from the backup, but the backup keys haven't changed yet.";
        if !self.needs_person {
            return (format!("{WHAT} This finishes by itself."), None);
        }
        let name = device_name::known_in_words(&self.device, 40);
        let computer = name.as_deref().unwrap_or("that computer");
        (
            format!("{WHAT} Remove {computer} once more to finish it."),
            name,
        )
    }
}

impl EngramState {
    pub(crate) fn owed_key_change(&self, state: &PersistedState) -> Option<OwedKeyChange> {
        if state.cloud_purged {
            return None;
        }
        let store = self.store.as_ref()?;
        let journal = store.revoke_journal().ok()?;
        let owed = self
            .undeclined(store, journal.as_ref(), state)
            .inspect_err(|(code, detail)| {
                tracing::warn!(
                    code = %code,
                    detail = %detail,
                    "could not read which removals were declined a key change"
                );
            })
            .ok()?;
        Some(OwedKeyChange {
            // While a removal is pending, no other one can be repeated.
            device: journal.map_or(owed.first()?.device, |journal| journal.target),
            since_ms: owed.iter().map(|removal| removal.since_ms).min()?,
            needs_person: self.key_change.needs_person.load(Ordering::Acquire),
        })
    }

    fn undeclined(
        &self,
        store: &EngramStore,
        journal: Option<&RevokeJournal>,
        state: &PersistedState,
    ) -> Result<Vec<OwedRemoval>, Refusal> {
        let mut owed = state.owed_removals();
        if !owed.is_empty() {
            let declined = declined_here(store, state.account_id, journal)?;
            owed.retain(|removal| !declined.contains(&removal.record));
        }
        Ok(owed)
    }

    /// The removal of `device` that still owes its key change, as this computer
    /// last saw it. Asks nobody.
    pub(crate) fn noted_owed_removal(&self, device: [u8; 16]) -> Result<Option<[u8; 32]>, Refusal> {
        let (Some(store), Some(kf)) = (&self.store, &self.keystore) else {
            return Ok(None);
        };
        let Some(report) = kf
            .reporting_enrollment(false)
            .map_err(crate::state::enrollment_load_failure)?
        else {
            return Ok(None);
        };
        Ok(self
            .undeclined(store, None, &report.state)?
            .iter()
            .find(|removal| removal.device == device)
            .map(|removal| removal.record))
    }

    /// The same from the verified history itself.
    pub(super) fn owed_removal<'a>(
        &self,
        store: &EngramStore,
        chain: &'a [ControlRecord],
        roster: &RosterState,
        device: [u8; 16],
    ) -> Result<Option<&'a ControlRecord>, Refusal> {
        if roster.devices.values().any(|listed| *listed == device) {
            return Ok(None);
        }
        let declined = declined_here(store, roster.account_id, None)?;
        Ok(owed_removals(chain).find(|removal| {
            !declined.contains(&digest(removal)) && removed_device(chain, removal) == Some(device)
        }))
    }

    /// Finish an owed key change, if it is this computer's turn. The schedule
    /// calls this at every look, also while backups are paused: a changed key
    /// isn't a backup. Unless something is owed, it asks nobody.
    pub(crate) fn finish_owed_key_change(&self) {
        self.finish_owed_key_change_at(crate::backup_app::now_ms());
    }

    pub(super) fn finish_owed_key_change_at(&self, now_ms: u64) {
        let Ok(mut retry) = self.key_change.retry.try_lock() else {
            return;
        };
        let step = self
            .key_change_step(now_ms)
            .unwrap_or_else(|(code, detail)| {
                tracing::warn!(
                    code = %code,
                    detail = %detail,
                    "could not tell whether the backup keys still have to change"
                );
                Step::Unknown
            });
        let needs_person = match step {
            Step::Unknown => return,
            Step::Nothing | Step::Wait => false,
            Step::Watch => {
                self.ask_how_it_goes(now_ms);
                false
            }
            Step::Person => {
                self.ask_how_it_goes(now_ms);
                // Once the person has set it right, go on without a wait.
                *retry = Retry::default();
                true
            }
            Step::Resume { removal, .. } | Step::StartChange(removal) => {
                if !retry.is_due(removal, now_ms) {
                    self.ask_how_it_goes(now_ms);
                    return;
                }
                let finished = match step {
                    Step::Resume { owed, .. } => self.resume_removal(owed).map(|_| ()),
                    _ => self.begin_owed_key_change(now_ms),
                };
                let owed = !matches!(step, Step::Resume { owed: false, .. });
                self.key_change_attempted(finished, owed, &mut retry, now_ms)
            }
        };
        let before = self
            .key_change
            .needs_person
            .swap(needs_person, Ordering::AcqRel);
        if before != needs_person || matches!(step, Step::Resume { .. } | Step::StartChange(_)) {
            self.refresh_health_cache();
            self.backup_activity.notify();
        }
    }

    /// Sign in to the cloud, at most every hour. If the history has grown, the
    /// sign-in reads it and notes what it says about the removal.
    fn ask_how_it_goes(&self, now_ms: u64) {
        let since = || {
            let state = self.keystore.as_ref()?.reporting_enrollment(false).ok()??;
            let owed = state.state.owed_removals();
            owed.iter().map(|removal| removal.since_ms).min()
        };
        let asked = self.key_change.asked_at_ms.load(Ordering::Acquire);
        let too_soon = asked <= now_ms && now_ms - asked < ASK_EVERY_MS;
        let before = since();
        if too_soon
            || before.is_none_or(|since| now_ms.saturating_sub(since) < FIRST_ASKED_AFTER_MS)
        {
            return;
        }
        self.key_change.asked_at_ms.store(now_ms, Ordering::Release);
        self.check_membership();
        if since() != before {
            self.refresh_health_cache();
            self.backup_activity.notify();
        }
    }

    /// Whether a person has to go on after this attempt.
    fn key_change_attempted(
        &self,
        finished: Result<(), Refusal>,
        owed: bool,
        retry: &mut Retry,
        now_ms: u64,
    ) -> bool {
        // Another computer that was faster ends the journal, too, and then this
        // one gets the new keys like every other one.
        let settled = || {
            let store = self.store.as_ref();
            store.is_some_and(|store| matches!(store.revoke_journal(), Ok(None)))
        };
        let (code, detail) = match finished {
            Ok(()) => {
                *retry = Retry::default();
                crate::SESSION_WRITER_WAKE.notify_one();
                return false;
            }
            Err((code, _))
                if matches!(code.as_str(), "rotation_conflict" | "keys_out_of_date")
                    && settled() =>
            {
                *retry = Retry::default();
                tracing::info!("another computer changed the backup keys after a removal");
                return false;
            }
            Err(refusal) => refusal,
        };
        if code == "busy" {
            return self.key_change.needs_person.load(Ordering::Acquire);
        }
        retry.failed(now_ms);
        if code == NOT_IN_HISTORY {
            // It may still be on its way, so look again later. If a change is
            // owed after another removal, this one is in the way here.
            return owed;
        }
        tracing::warn!(
            code = %code,
            detail = %detail,
            "the backup keys still have to change after a removal"
        );
        matches!(
            code.as_str(),
            NEEDS_PERSON
                | "control_chain_full"
                | "recovery_key_changed"
                | "recovery_key_missing"
                | "recovery_key_outdated"
        )
    }

    fn key_change_step(&self, now_ms: u64) -> Result<Step, Refusal> {
        let (Some(store), Some(kf)) = (&self.store, &self.keystore) else {
            return Ok(Step::Nothing);
        };
        let Some(report) = kf
            .reporting_enrollment(false)
            .map_err(crate::state::enrollment_load_failure)?
        else {
            return Ok(Step::Nothing);
        };
        let state = report.state;
        if state.cloud_purged
            || self.account_is_gone(&state)
            || !(state.cloud_account || state.cloud_quota_bytes.is_some())
        {
            return Ok(Step::Nothing);
        }
        let journal = store
            .revoke_journal()
            .map_err(store_error)?
            .filter(|journal| journal.account_id == state.account_id);
        let owed = self.undeclined(store, journal.as_ref(), &state)?;
        if journal.is_none() && owed.is_empty() {
            return Ok(Step::Nothing);
        }
        if self.recovery_request_refusal().is_some()
            || self.membership.is_removed(state.device_pseudonym)
            || self.stopped_as_a_copy()
        {
            return Ok(Step::Wait);
        }
        match journal {
            Some(journal) => self.step_for_journal(store, &journal, &owed),
            None => self.step_without_journal(store, &state, &owed, now_ms),
        }
    }

    /// The person agreed to this removal and its key change already. That
    /// answer still counts as long as the question would be the same.
    fn step_for_journal(
        &self,
        store: &EngramStore,
        journal: &RevokeJournal,
        owed: &[OwedRemoval],
    ) -> Result<Step, Refusal> {
        let removal = journal.id;
        let resume = Step::Resume {
            removal,
            owed: true,
        };
        if owed.is_empty() {
            // The history has to say how far it got. A removal that the cloud
            // refused for lack of room can't be in there.
            return if journal.capacity_blocked {
                Ok(Step::Nothing)
            } else {
                Ok(Step::Resume {
                    removal,
                    owed: false,
                })
            };
        }
        if journal.decline_rotation {
            return Ok(resume);
        }
        if !attempts(journal).any(|own| owed.iter().any(|removal| removal.record == own)) {
            // The journal is for another computer, which is still on the list.
            // Removing that one needs a fresh yes. It would settle both.
            return Ok(Step::Person);
        }
        let SealPlan::Vault(started_with) =
            SealPlan::from_journal(journal.seal_format, journal.recovery_key_id)?
        else {
            return Ok(Step::Person);
        };
        Ok(match self.vault_has(started_with) {
            Some(true) => resume,
            // The key change may have reached the history without an answer.
            // Then no recovery key is needed to finish it.
            Some(false) if store.rotation_wal().map_err(store_error)?.is_some() => resume,
            Some(false) => Step::Person,
            None => Step::Unknown,
        })
    }

    /// Whether this computer could start the owed key change.
    fn step_without_journal(
        &self,
        store: &EngramStore,
        state: &PersistedState,
        owed: &[OwedRemoval],
        now_ms: u64,
    ) -> Result<Step, Refusal> {
        if store.rotation_wal().map_err(store_error)?.is_some() {
            // From a version without a journal. It shows a recovery code.
            return Ok(Step::Person);
        }
        if store
            .pending_recovery_confirm()
            .map_err(store_error)?
            .as_ref()
            .is_some_and(super::has_recovery_witness)
        {
            return Ok(Step::Watch);
        }
        let lacks_keys = self
            .enrollment_checked()?
            .is_none_or(|ks| ks.require_current_bmks().is_err());
        if lacks_keys {
            return Ok(Step::Watch);
        }
        // A computer that just joined hasn't read the recovery copy yet. If
        // it made the removal itself, read the copy now instead of waiting
        // for its next scheduled check.
        let Some(copy) = state.cached_recovery_frame() else {
            return Ok(own_removal(state, owed)
                .map_or(Step::Watch, |removal| Step::StartChange(removal.record)));
        };
        let Some(copy_key) = copy.recovery_key_id else {
            return Ok(Step::Person);
        };
        match self.vault_has(copy_key) {
            Some(true) => {}
            // This vault has the newer key. The daily check locks the copy to it.
            Some(false) if state.unknown.recovery_renewal().last_matched_id == Some(copy_key) => {
                return Ok(Step::Watch);
            }
            Some(false) => return Ok(Step::Person),
            None => return Ok(Step::Unknown),
        }
        Ok(due_removal(state, owed, now_ms)
            .map_or(Step::Watch, |removal| Step::StartChange(removal.record)))
    }

    /// Whether the vault's recovery key is `id`. `None` if it doesn't say.
    fn vault_has(&self, id: [u8; 16]) -> Option<bool> {
        match self.recovery_seal_key() {
            Ok(key) => Some(key.id == id),
            Err((code, _)) if code == "recovery_key_missing" => Some(false),
            Err(_) => None,
        }
    }

    /// Begin the journal for a key change that is already owed in the history.
    fn begin_owed_key_change(&self, now_ms: u64) -> Result<(), Refusal> {
        let _guard = RunGuard::acquire_over_upload(self, RunKind::Lifecycle)?;
        let (store, kf) = self.store_and_keystore()?;
        if store.revoke_journal().map_err(store_error)?.is_some() {
            return Err(("busy".into(), "A removal has begun here meanwhile".into()));
        }
        let target = self
            .cloud_target(&serde_json::Value::Null)
            .ok_or(("cloud_required".into(), "No cloud address".into()))?;
        // This also notes what the history says now.
        let ks = sync_cloud(self, &target, kf)?;
        let (chain, roster) = read_revoke_chain(&target, &ks)?;
        let persisted = ks.persisted();
        let owed = self.undeclined(store, None, &persisted)?;
        let Some(due) = due_removal(&persisted, &owed, now_ms) else {
            return Ok(());
        };
        let Some(removal) = owed_removals(&chain).find(|record| digest(record) == due.record)
        else {
            return Ok(());
        };
        require_bmks(&ks, &roster)?;
        let frame = if persisted.cached_recovery_frame().is_none() {
            super::recovery_renewal::cache_copy(&target, kf, store, &ks, &chain, &roster)?
        } else {
            current_frame(&target, &chain, &roster)?
        };
        let key = self.recovery_seal_key()?;
        if frame.recovery_key_id != Some(key.id) {
            return Err((
                NEEDS_PERSON.into(),
                "this vault's recovery key doesn't open the account's recovery copy".into(),
            ));
        }
        let journal = begin(
            &ks,
            store,
            (&chain, &roster),
            removal,
            SealPlan::Vault(key.id),
        )?;
        resume_revoke(
            self,
            &ks,
            kf,
            store,
            &target,
            journal,
            ((chain, roster), Some(key), None),
        )
        .map(|_| {
            tracing::info!("changed the backup keys after a computer was removed");
        })
    }
}

fn due_removal<'a>(
    state: &PersistedState,
    owed: &'a [OwedRemoval],
    now_ms: u64,
) -> Option<&'a OwedRemoval> {
    own_removal(state, owed).or_else(|| {
        owed.iter()
            .find(|row| now_ms.saturating_sub(row.since_ms) >= LEFT_TO_OTHERS_MS)
    })
}

fn own_removal<'a>(state: &PersistedState, owed: &'a [OwedRemoval]) -> Option<&'a OwedRemoval> {
    let own = state.own_account_removals();
    owed.iter()
        .find(|row| own.get(&row.device) == Some(&row.record))
}

/// How far a journaled removal got, as the account's history says.
pub(super) struct Reached {
    /// The history contains the removal.
    pub(super) removal: bool,
    /// The history contains this computer's own key change after it.
    pub(super) key_change: bool,
    /// This computer still has to put a recovery copy in place.
    pub(super) still_seals: bool,
}

/// Refuse to go on with `journal` in the background if the person has to say
/// something first.
pub(super) fn require_earlier_answer(
    journal: &RevokeJournal,
    key_changed: bool,
    reached: Reached,
) -> Result<(), Refusal> {
    let refuse = |why: &str| Err((NEEDS_PERSON.into(), why.into()));
    if !reached.removal {
        // The person saw this removal fail and may have changed their mind.
        return Err((
            NOT_IN_HISTORY.into(),
            "the removal never reached the account, so it needs a new answer".into(),
        ));
    }
    if journal.decline_rotation {
        return Ok(());
    }
    // The reply to the person is the only place that shows a new recovery code.
    let makes_code =
        SealPlan::from_journal(journal.seal_format, journal.recovery_key_id)? == SealPlan::Code;
    if makes_code && (reached.key_change || reached.still_seals) {
        return refuse("the key change makes a new recovery code, which a person has to see");
    }
    if key_changed && reached.still_seals {
        return refuse("the vault's recovery key changed since the removal");
    }
    Ok(())
}
