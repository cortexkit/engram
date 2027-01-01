//! Moving an account whose recovery copy is still format 1 (sealed under the
//! old backup recovery code) to a format-2 copy sealed with the vault's
//! recovery key.
//!
//! The move appends RecoveryRenew, which builds that cannot decode it refuse,
//! so it waits until every active computer reports a control reader that
//! knows the record. The start-up and daily check records what it learns
//! (waiting, ready, or declined) for health and `backup.overview`. Only the
//! person-initiated `engram.recovery_move` asks the computer's check, because
//! a prompt can only be shown during an incoming call.

use super::recovery_renewal::{cache_copy, enrollment_changed, renew, Current, RenewFailure};
use super::recovery_seal::{uses_vault_key, RecoverySealKey};
use super::revoke::read_revoke_chain;
use super::{cloud_route_error, ensure_worker_token_resyncing, fill_random};
use crate::cloud::CloudTarget;
use crate::keystore::{
    ceremony_failure, Keystore, KeystoreFile, PersistedState, RecoveryMoveGate, RecoveryMoveState,
    RecoveryRenewalJournal, RecoveryRenewalState,
};
use crate::EngramState;
use engram_core::wrapper::parse_wrapper_frame;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

type Refusal = (String, String);

#[derive(Debug)]
pub(crate) enum MoveRefusal {
    Operation(crate::management::started::OperationRefusal),
    Confirmation(crate::operator_confirm::Refusal),
}

pub(crate) const READY_LINE: &str =
    "Backup recovery can move to your vault's recovery key. Open Backup and Restore to finish.";
pub(crate) const DECLINED_LINE: &str = "Backups still use the old recovery code";

/// Computer names opened from the roster's sealed names, kept only in memory:
/// engram never writes a computer name to disk in the clear.
static NAMES: Mutex<BTreeMap<[u8; 16], String>> = Mutex::new(BTreeMap::new());

/// Held from the gate check through the prompt and the append, so this
/// computer shows at most one move prompt at a time.
static MOVE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The move record, but only while it still matters: a cloud account whose
/// cached current copy is format 1.
fn offered(
    cloud: bool,
    wrapper_wire: &[u8],
    recovery_move: impl FnOnce() -> RecoveryMoveState,
) -> Option<RecoveryMoveState> {
    let frame = parse_wrapper_frame(wrapper_wire).ok()?;
    (cloud && frame.recovery_key_id.is_none()).then(recovery_move)
}

fn from_state(state: &PersistedState) -> Option<RecoveryMoveState> {
    offered(
        state.cloud_account && !state.cloud_purged,
        &state.wrapper_wire,
        || state.unknown.recovery_move(),
    )
}

fn from_keystore(ks: &Keystore) -> Option<RecoveryMoveState> {
    offered(
        ks.cloud_account && !ks.cloud_purged,
        &ks.wrapper_wire,
        || ks.recovery_move(),
    )
}

/// The health line for a move that is waiting, ready or declined.
pub(crate) fn health(state: &PersistedState) -> Option<String> {
    let recovery_move = from_state(state)?;
    if recovery_move.declined {
        return Some(DECLINED_LINE.into());
    }
    match recovery_move.gate? {
        RecoveryMoveGate::Ready => Some(READY_LINE.into()),
        RecoveryMoveGate::Waiting(devices) => Some(waiting_line(&devices)),
    }
}

/// `backup.overview`'s `recoveryMove` member, absent once the account moved.
pub(crate) fn overview(ks: &Keystore) -> Option<Value> {
    let recovery_move = from_keystore(ks)?;
    if recovery_move.declined {
        return Some(json!({"state": "declined", "waitingFor": []}));
    }
    Some(match recovery_move.gate? {
        RecoveryMoveGate::Ready => json!({"state": "ready", "waitingFor": []}),
        RecoveryMoveGate::Waiting(devices) => {
            let names = NAMES.lock().unwrap_or_else(PoisonError::into_inner);
            json!({
                "state": "waiting",
                "waitingFor": devices.iter().map(|device| names.get(device)).collect::<Vec<_>>(),
            })
        }
    })
}

fn waiting_line(devices: &[[u8; 16]]) -> String {
    let names = NAMES.lock().unwrap_or_else(PoisonError::into_inner);
    let mut labels = devices
        .iter()
        .filter_map(|device| names.get(device).cloned())
        .collect::<Vec<_>>();
    match devices.len() - labels.len() {
        0 => {}
        1 => labels.push("another computer".into()),
        unnamed => labels.push(format!("{unnamed} other computers")),
    }
    let who = match labels.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => "another computer".into(),
    };
    format!("Waiting for {who} to update before backups use your vault's recovery key")
}

fn waiting_refusal(devices: &[[u8; 16]]) -> Refusal {
    ("readers_not_ready".into(), waiting_line(devices))
}

/// Active computers that have not reported a control reader that decodes
/// RecoveryRenew, from the Worker's account state.
fn readers_pending(target: &CloudTarget, ks: &Keystore) -> Result<Vec<[u8; 16]>, Refusal> {
    let state = target
        .get_state(&ks.account_id)
        .map_err(cloud_route_error)?;
    state["recovery_renew_readers_pending"]
        .as_array()
        .and_then(|devices| {
            devices
                .iter()
                .map(|device| device.as_str().and_then(crate::hex_to_16))
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| {
            (
                "unavailable".into(),
                "The backup service does not report which computers have updated yet".into(),
            )
        })
}

/// Best effort: a computer whose name cannot be read is called "another
/// computer".
fn learn_names(target: &CloudTarget, ks: &Keystore, devices: &[[u8; 16]]) {
    let Ok(reply) = target.get_roster(&ks.account_id) else {
        return;
    };
    let opened = super::device_name::roster_names(ks, &reply);
    let mut names = NAMES.lock().unwrap_or_else(PoisonError::into_inner);
    for device in devices {
        if let Some(name) = opened.get(device) {
            names.insert(*device, name.clone());
        }
    }
}

fn record_gate(
    kf: &KeystoreFile,
    account_id: [u8; 16],
    gate: Option<RecoveryMoveGate>,
) -> Result<(), Refusal> {
    kf.update_recovery_move(account_id, |recovery_move| recovery_move.gate = gate)
        .map_err(ceremony_failure)
}

/// Read the gate and record the computers it waits for, if any.
fn refresh_waiting(
    target: &CloudTarget,
    kf: &KeystoreFile,
    ks: &Keystore,
) -> Result<Vec<[u8; 16]>, Refusal> {
    let pending = readers_pending(target, ks)?;
    if !pending.is_empty() {
        learn_names(target, ks, &pending);
        record_gate(
            kf,
            ks.account_id,
            Some(RecoveryMoveGate::Waiting(pending.clone())),
        )?;
    }
    Ok(pending)
}

/// The start-up and daily gate check for a format-1 current copy. It never
/// prompts and never appends.
pub(super) fn observe_gate(
    target: &CloudTarget,
    kf: &KeystoreFile,
    ks: &Keystore,
    get_key: &dyn Fn() -> Result<RecoverySealKey, Refusal>,
) -> Result<(), Refusal> {
    if !refresh_waiting(target, kf, ks)?.is_empty() {
        return Ok(());
    }
    let gate = if ks.recovery_move().declined {
        // The person already answered; the line stays "declined" whatever the
        // vault holds, so it is not consulted.
        Some(RecoveryMoveGate::Ready)
    } else {
        match get_key() {
            Ok(_) => Some(RecoveryMoveGate::Ready),
            // Without a vault recovery key this computer cannot offer the move.
            Err((code, _)) if code == "recovery_key_missing" => None,
            // A locked or changing vault says nothing new; keep the last answer.
            Err(error) => return Err(error),
        }
    };
    record_gate(kf, ks.account_id, gate)
}

fn moved_reply() -> Value {
    json!({"moved": true})
}

fn forget(kf: &KeystoreFile, account_id: [u8; 16]) -> Result<(), Refusal> {
    kf.update_recovery_move(account_id, |recovery_move| {
        *recovery_move = RecoveryMoveState::default();
    })
    .map_err(ceremony_failure)
}

struct Enrolled<'a> {
    kf: &'a KeystoreFile,
    store: &'a engram_store::EngramStore,
    target: CloudTarget,
}

impl Enrolled<'_> {
    fn reload(&self) -> Result<Keystore, Refusal> {
        self.kf
            .load()
            .map_err(ceremony_failure)?
            .ok_or_else(enrollment_changed)
    }
}

fn cloud_required() -> Refusal {
    (
        "cloud_required".into(),
        "Backup recovery moves only for a cloud backup account".into(),
    )
}

/// Resolve this computer's cloud enrollment and mint its worker token.
fn enrolled<'a>(state: &'a EngramState, params: &Value) -> Result<Enrolled<'a>, Refusal> {
    let (Some(kf), Some(store)) = (state.keystore.as_ref(), state.store.as_ref()) else {
        return Err(("no_storage".into(), "no managed storage".into()));
    };
    let ks = state.enrollment_checked()?.ok_or_else(|| {
        (
            "not_enrolled".to_string(),
            crate::enrollment::NOT_ENROLLED_SENTENCE.to_string(),
        )
    })?;
    if ks.cloud_purged || !ks.is_cloud_enrollment() {
        return Err(cloud_required());
    }
    let target = state
        .cloud_target_for_read(params)?
        .ok_or_else(cloud_required)?;
    ensure_worker_token_resyncing(&target, &ks, Some(kf)).map_err(cloud_route_error)?;
    Ok(Enrolled { kf, store, target })
}

pub(super) enum Prepared {
    Moved,
    Confirm(RecoverySealKey),
}

/// How the op gets the vault's derived key: `EngramState::recovery_seal_key`
/// in the daemon, a fixed key in tests.
pub(crate) type GetKey = fn(&EngramState) -> Result<RecoverySealKey, Refusal>;

/// Everything checked before the prompt: the account has not moved, every
/// computer reads RecoveryRenew, and this vault has a recovery key.
pub(super) fn prepare(
    state: &EngramState,
    params: &Value,
    get_key: GetKey,
) -> Result<Prepared, Refusal> {
    let at = enrolled(state, params)?;
    let ks = at.reload()?;
    let (chain, roster) = read_revoke_chain(&at.target, &ks)?;
    if cache_copy(&at.target, at.kf, at.store, &ks, &chain, &roster)?
        .recovery_key_id
        .is_some()
    {
        forget(at.kf, ks.account_id)?;
        return Ok(Prepared::Moved);
    }
    let pending = refresh_waiting(&at.target, at.kf, &ks)?;
    if !pending.is_empty() {
        return Err(waiting_refusal(&pending));
    }
    let key = get_key(state)?;
    record_gate(at.kf, ks.account_id, Some(RecoveryMoveGate::Ready))?;
    Ok(Prepared::Confirm(key))
}

/// Record that the person declined the computer's check, so the move is no
/// longer offered.
pub(super) fn record_decline(state: &EngramState) -> Result<(), Refusal> {
    let Some(kf) = state.keystore.as_ref() else {
        return Ok(());
    };
    let Some(ks) = kf.load().map_err(ceremony_failure)? else {
        return Ok(());
    };
    kf.update_recovery_move(ks.account_id, |recovery_move| {
        recovery_move.declined = true;
    })
    .map_err(ceremony_failure)
}

/// The approved move. It re-reads the chain first: if another computer moved
/// the account while the person was answering, the approval has nothing left
/// to do and is dropped without a further append.
pub(super) fn execute(
    state: &EngramState,
    params: &Value,
    key: RecoverySealKey,
) -> Result<Value, Refusal> {
    let at = enrolled(state, params)?;
    let ks = at.reload()?;
    let (chain, roster) = read_revoke_chain(&at.target, &ks)?;
    if cache_copy(&at.target, at.kf, at.store, &ks, &chain, &roster)?
        .recovery_key_id
        .is_some()
    {
        forget(at.kf, ks.account_id)?;
        return Ok(moved_reply());
    }
    let ks = at.reload()?;
    if ks.control_head != roster.head || ks.wrapper_locator != roster.wrapper_locator {
        return Err(enrollment_changed());
    }
    let recovery = ks.recovery_renewal();
    // A journal from an earlier attempt under the same vault key reproduces
    // the same copy at the same locator. Another key needs a new locator,
    // because a stored locator refuses different bytes.
    let row = match recovery.journal.filter(|row| row.recovery_key_id == key.id) {
        Some(row) => row,
        None => {
            let mut derivation_seed = [0; 32];
            fill_random(&mut derivation_seed)?;
            RecoveryRenewalJournal {
                derivation_seed,
                recovery_key_id: key.id,
            }
        }
    };
    let next = RecoveryRenewalState {
        journal: Some(row),
        different_key: false,
        ..recovery
    };
    let current = Current {
        target: &at.target,
        kf: at.kf,
        store: at.store,
        ks: &ks,
        chain: &chain,
        roster: &roster,
    };
    match renew(current, recovery, next, row, key) {
        Ok(()) => {}
        Err(RenewFailure::ReadersNotReady(devices)) => {
            // A computer was added or downgraded after the gate check. Nothing
            // was appended; the journal keeps the uploaded copy for a retry.
            learn_names(&at.target, &ks, &devices);
            record_gate(
                at.kf,
                ks.account_id,
                Some(RecoveryMoveGate::Waiting(devices.clone())),
            )?;
            return Err(waiting_refusal(&devices));
        }
        Err(RenewFailure::Refused(refusal)) => return Err(refusal),
    }
    let ks = at.reload()?;
    if !uses_vault_key(&ks.wrapper_wire) {
        return Err((
            "recovery_move_conflict".into(),
            "Another key change replaced the recovery copy first; try again".into(),
        ));
    }
    forget(at.kf, ks.account_id)?;
    Ok(moved_reply())
}

async fn blocking<T: Send + 'static>(
    state: &Arc<EngramState>,
    run: impl FnOnce(&EngramState) -> Result<T, Refusal> + Send + 'static,
) -> Result<T, Refusal> {
    let state = Arc::clone(state);
    tokio::task::spawn_blocking(move || run(&state))
        .await
        .unwrap_or_else(|error| Err(blocking_failure(error)))
}

fn blocking_failure(error: tokio::task::JoinError) -> Refusal {
    (
        "internal_error".into(),
        format!("the recovery move stopped on an internal failure: {error}"),
    )
}

/// `engram.recovery_move`: check the gate, ask the computer's check with
/// `confirm`, and move. A decline is recorded so the move is no longer
/// offered; running the op again still asks and moves.
pub(crate) async fn handle<F, Fut>(
    state: &Arc<EngramState>,
    params: Value,
    get_key: GetKey,
    confirm: F,
) -> Result<Value, MoveRefusal>
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<(), crate::operator_confirm::Refusal>>,
{
    use crate::management::started::OperationRefusal;

    let before = |refusal| MoveRefusal::Operation(OperationRefusal::before(refusal));
    let uncertain = |refusal| MoveRefusal::Operation(OperationRefusal::uncertain(refusal));
    let Ok(_lock) = MOVE_LOCK.try_lock() else {
        return Err(before((
            "recovery_move_in_progress".into(),
            "Backup recovery is already being moved on this computer".into(),
        )));
    };
    let check_params = params.clone();
    let prepared = blocking(state, move |state| {
        let account = crate::approval::account_of(state);
        prepare(state, &check_params, get_key).map(|prepared| (account, prepared))
    });
    let (account, prepared) = prepared.await.map_err(before)?;
    let key = match prepared {
        Prepared::Moved => return Ok(moved_reply()),
        Prepared::Confirm(key) => key,
    };
    if let Err(refusal) = confirm(crate::approval::recovery_move_summary()).await {
        drop(key);
        if refusal.code == "operator_declined" {
            blocking(state, record_decline).await.map_err(before)?;
        }
        return Err(MoveRefusal::Confirmation(refusal));
    }
    let state = Arc::clone(state);
    let moved = tokio::task::spawn_blocking(move || {
        // The question can be open for minutes, and this account's key is moved.
        if crate::approval::account_of(&state) != account {
            return Err(before(crate::approval::account_changed()));
        }
        execute(&state, &params, key).map_err(uncertain)
    });
    moved
        .await
        .unwrap_or_else(|error| Err(uncertain(blocking_failure(error))))
}
