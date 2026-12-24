use super::approval;
use crate::keystore::ceremony::{self, Ceremonies, CeremonyGuard, CeremonyKey};
use crate::keystore::{ceremony_failure, KeystoreFile};
use crate::{now_micros, store_error, EngramState};
use engram_core::control::{self, ControlRecord, RecordBody};
use engram_store::{EngramStore, ENROLLMENT_INTENT_RECONCILIATION_LIMIT};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

type Refusal = (String, String);

#[cfg(test)]
thread_local! {
    pub(super) static APPROVAL_CLOCK: std::cell::RefCell<Option<Box<dyn Fn() -> i64>>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn approval_now_ms() -> i64 {
    #[cfg(test)]
    if let Some(now) = APPROVAL_CLOCK.with_borrow(|clock| clock.as_ref().map(|read| read())) {
        return now;
    }
    (now_micros() / 1_000) as i64
}

pub(super) fn promote_request(
    kf: &KeystoreFile,
    store: &EngramStore,
    ceremonies: &mut Ceremonies<'_>,
    ks: &crate::keystore::Keystore,
    roots: &[u8],
    digest: [u8; 32],
) -> Result<(), Refusal> {
    // Keep the requester secret until its operational keys and roots are
    // durable and its SQLite witness has been removed.
    kf.store_recovered(ks).map_err(ceremony_failure)?;
    store
        .prune_backup_app_accounts_preserving_setup(
            ks.account_id,
            crate::backup_enable::setup_scope(kf),
        )
        .map_err(store_error)?;
    store.put_root_set(roots).map_err(store_error)?;
    finish_request(store, ceremonies, digest)
}

pub(super) fn resume_promoted_request(
    kf: &KeystoreFile,
    store: &EngramStore,
    ceremonies: &mut Ceremonies<'_>,
    roots: &[u8],
    digest: [u8; 32],
    account_id: [u8; 16],
) -> Result<(), Refusal> {
    store
        .prune_backup_app_accounts_preserving_setup(
            account_id,
            crate::backup_enable::setup_scope(kf),
        )
        .map_err(store_error)?;
    store.resume_enrollment_roots(roots).map_err(store_error)?;
    finish_request(store, ceremonies, digest)
}

fn finish_request(
    store: &EngramStore,
    ceremonies: &mut Ceremonies<'_>,
    digest: [u8; 32],
) -> Result<(), Refusal> {
    store
        .clear_pending_enrollment(digest)
        .map_err(store_error)?;
    ceremonies
        .remove([CeremonyKey::Requester(digest)])
        .map_err(ceremony_failure)
}

pub(super) fn open<'a>(
    state: &EngramState,
    guard: &'a CeremonyGuard,
    store: &EngramStore,
    kf: &KeystoreFile,
    params: &Value,
) -> Result<Ceremonies<'a>, Refusal> {
    if state.backup_setup.joining() {
        return Err((
            "busy".into(),
            "Backup join is running on this computer".into(),
        ));
    }
    open_shared(state, guard, store, kf, params)
}

pub(super) fn open_shared<'a>(
    state: &EngramState,
    guard: &'a CeremonyGuard,
    store: &EngramStore,
    kf: &KeystoreFile,
    params: &Value,
) -> Result<Ceremonies<'a>, Refusal> {
    kf.require_no_erasure().map_err(ceremony_failure)?;
    kf.require_no_replacement().map_err(ceremony_failure)?;
    if state.backup_setup.busy() {
        kf.require_no_backup_setup()?;
    }
    // Retire the referring rows before erasing their secrets. A crash between
    // the two leaves orphans that the next open can erase.
    reconcile_expired_intents(state, store, kf, params)?;
    let mut ceremonies = guard.open(kf).map_err(ceremony_failure)?;
    remove_orphans(store, &mut ceremonies)?;
    Ok(ceremonies)
}

impl EngramState {
    pub(crate) fn cancel_join_ceremony(&self, account: [u8; 16]) -> Result<(), Refusal> {
        let guard = crate::keystore::ceremony::lock();
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "No managed storage".into()))?;
        let file = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "No keystore".into()))?;
        if let Some(request) = store.pending_enrollment().map_err(store_error)? {
            if request.account_id == account {
                let mut ceremonies = guard.open(file).map_err(ceremony_failure)?;
                finish_request(store, &mut ceremonies, request.request_digest)?;
            }
        }
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
pub(super) enum IntentPlacement {
    Landed,
    Displaced,
    Ambiguous,
}

pub(super) fn intent_placement(
    chain: &[ControlRecord],
    sequence: u64,
    wire: &[u8],
) -> IntentPlacement {
    let occupying_record = usize::try_from(sequence)
        .ok()
        .and_then(|seq| chain.get(seq));
    match occupying_record {
        Some(record) if control::record_to_bytes(record) == wire => IntentPlacement::Landed,
        Some(_) => IntentPlacement::Displaced,
        None => IntentPlacement::Ambiguous,
    }
}

fn reconcile_expired_intents(
    state: &EngramState,
    store: &EngramStore,
    kf: &KeystoreFile,
    params: &Value,
) -> Result<(), Refusal> {
    let now_ms = approval_now_ms();
    let retired = store
        .clear_expired_enrollment_ceremonies(now_ms)
        .map_err(store_error)?;
    let remaining = ENROLLMENT_INTENT_RECONCILIATION_LIMIT - retired;
    if remaining == 0
        || !state.cloud_configured(params)
        || !store
            .has_expired_unobserved_enrollment_intents(now_ms)
            .map_err(store_error)?
    {
        return Ok(());
    }
    let Some(ks) = state.enrollment() else {
        return Ok(());
    };
    let Some(target) = state
        .cloud_worker_target(params, &ks, Some(kf))
        .or_else(|| state.cloud_target(params))
    else {
        return Ok(());
    };
    let (chain, roster) = match approval::read_chain(&target, &ks) {
        Ok(read) => read,
        Err((code, detail)) => {
            // No proof is better than treating a missing or stale read as absence.
            tracing::warn!(
                code = %code,
                detail = %detail,
                "an unfinished enrollment step stays open for now, because the account's signed \
                history could not be read"
            );
            return Ok(());
        }
    };
    let witnesses = store
        .expired_enrollment_intent_witnesses(ks.account_id, now_ms, roster.head_seq, remaining)
        .map_err(store_error)?;
    let observed_at = approval_now_ms();
    for witness in witnesses {
        if !control::record_from_bytes(&witness.record_wire).is_some_and(|record| {
            record.seq == witness.sequence && matches!(record.body, RecordBody::RosterAdd { .. })
        }) {
            continue;
        }
        match intent_placement(&chain, witness.sequence, &witness.record_wire) {
            IntentPlacement::Landed => store
                .observe_enrollment_add(witness.challenge_id, observed_at)
                .map_err(store_error)?,
            IntentPlacement::Displaced => store
                .retire_enrollment_intent(witness.challenge_id)
                .map_err(store_error)?,
            IntentPlacement::Ambiguous => {}
        }
    }
    Ok(())
}

pub(super) fn remove_orphans(
    store: &EngramStore,
    ceremonies: &mut Ceremonies<'_>,
) -> Result<(), Refusal> {
    let pending = store.pending_enrollment().map_err(store_error)?;
    let mut orphaned = Vec::new();
    for key in ceremonies.keys() {
        let referred = match key {
            CeremonyKey::Requester(id) => {
                pending.as_ref().is_some_and(|row| row.request_digest == id)
            }
            CeremonyKey::Responder(id) => store.has_approval_ceremony(id).map_err(store_error)?,
            // No ceremony opens while a replacement needs its keys.
            CeremonyKey::Replacement => false,
        };
        if !referred {
            orphaned.push(key);
        }
    }
    ceremonies.remove(orphaned).map_err(ceremony_failure)
}

pub(super) fn retire_approval(
    store: &EngramStore,
    ceremonies: &mut Ceremonies<'_>,
    id: [u8; 32],
) -> Result<(), Refusal> {
    store.retire_enrollment_intent(id).map_err(store_error)?;
    ceremonies
        .remove([CeremonyKey::Responder(id)])
        .map_err(ceremony_failure)
}

impl EngramState {
    pub(crate) fn reconcile_ceremony_vault(&self) -> Result<(), Refusal> {
        if let (Some(store), Some(kf)) = (&self.store, &self.keystore) {
            let guard = ceremony::lock();
            if !kf.erasure_pending().map_err(ceremony_failure)?
                && !kf.replacement_pending().map_err(ceremony_failure)?
            {
                open(self, &guard, store, kf, &json!({}))?;
                if let Ok(Some(enrollment)) = kf.reporting_enrollment(false) {
                    if super::recovery_seal::uses_vault_key(&enrollment.state.wrapper_wire) {
                        super::recovery_seal::clear_moved_recovery_state(
                            store,
                            kf,
                            enrollment.state.account_id,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn reconcile_ceremony_vault_on_tick(
        self: &Arc<Self>,
        last_run: &mut Instant,
        now: Instant,
    ) {
        if now.duration_since(*last_run) < Duration::from_secs(60 * 60) {
            return;
        }
        *last_run = now;
        let state = Arc::clone(self);
        match tokio::task::spawn_blocking(move || state.reconcile_ceremony_vault()).await {
            Ok(Ok(())) => {}
            Ok(Err((code, detail))) => {
                tracing::warn!(
                    code = %code,
                    detail = %detail,
                    "cleaning up unfinished enrollment steps is put off"
                );
            }
            Err(join) => {
                tracing::warn!(
                    error = %join,
                    "cleaning up unfinished enrollment steps stopped unexpectedly"
                )
            }
        }
    }
}
