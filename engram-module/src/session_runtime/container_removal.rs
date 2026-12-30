//! Deleting the cloud container of a conversation in which nothing is left.
//!
//! An idle session is released. One whose every stream was discarded would
//! leave its emptied container in the account for good, so this computer
//! deletes the container instead. `engram_store::container_removal` holds the
//! local side and why it is safe to stop at any point. A container that this
//! computer replaces by a more complete one goes the same way, see
//! `container_replacement`.

use super::scheduler::{session_recovery_now_ms, session_wait_now_ms};
use crate::session::device_lease::{self, removal::Removal};
use crate::*;
use engram_store::container_removal::{
    CONTAINER_REMOVAL_MAX_WAIT_MS, CONTAINER_REPLACEMENT_MAX_WAIT_MS,
};

/// Removals retried in one scheduler tick. Each costs a few cloud requests on
/// the thread that also starts every other session's work.
const PER_TICK: u32 = 4;

/// Wait after a failure: 30 seconds, doubled for each earlier one, capped at
/// six hours. Nobody waits for the result, but it must not be given up either.
fn retry_delay_ms(failures: u32) -> u64 {
    let first = SESSION_WRITER_INTERVAL.as_millis() as u64;
    first
        .saturating_mul(2u64.saturating_pow(failures))
        .min(CONTAINER_REMOVAL_MAX_WAIT_MS)
}

/// The look for containers that were released although nothing is left in them:
/// by a program that couldn't remove them, or while the Worker couldn't. Every
/// later idle pass removes such a container itself, so one look through the
/// local leases after each start is enough, and another one after a Worker was
/// found to be too old.
#[derive(Default)]
pub(crate) struct ReleasedContainers {
    done: bool,
    after: Option<[u8; 16]>,
    /// A session was in use when its turn came.
    skipped: bool,
    failures: u32,
    /// By `session_wait_now_ms`.
    not_before_ms: u64,
}

impl ReleasedContainers {
    /// The next sessions to look at, together with `others` at most `PER_TICK`.
    pub(super) fn next(
        &mut self,
        target: &cloud::CloudTarget,
        store: &engram_store::EngramStore,
        others: usize,
    ) -> Vec<[u8; 16]> {
        if device_lease::removal::known_unsupported(target) {
            *self = Self::default();
            return Vec::new();
        }
        let limit = PER_TICK.saturating_sub(others as u32);
        if self.done || limit == 0 || session_wait_now_ms() < self.not_before_ms {
            return Vec::new();
        }
        let Ok(page) = store.discarded_inactive_containers(self.after, limit) else {
            return Vec::new();
        };
        if page.is_empty() {
            self.done = !self.skipped;
            self.skipped = false;
            self.after = None;
        }
        page
    }
}

/// Nobody can write to a conversation before its old container is gone, so a
/// failure is worth another attempt sooner.
fn replacement_retry_delay_ms(failures: u32) -> u64 {
    retry_delay_ms(failures).min(CONTAINER_REPLACEMENT_MAX_WAIT_MS)
}

impl EngramState {
    /// Whether the enrollment is still the one that a tick began with, and no
    /// wipe is running.
    fn may_remove_containers(
        &self,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
    ) -> bool {
        matches!(store.backup_wipe_unfinished(), Ok(false))
            && self.enrollment().is_some_and(|current| {
                !current.cloud_purged
                    && current.account_id == ks.account_id
                    && current.device_pseudonym == ks.device_pseudonym
            })
    }

    /// Remove the containers of `sessions` that an idle release left behind with
    /// nothing in them. Returns the sessions that have no lease any more.
    pub(super) fn remove_released_containers(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        look: &mut ReleasedContainers,
        sessions: Vec<[u8; 16]>,
    ) -> Vec<[u8; 16]> {
        let mut removed = Vec::new();
        let any = !sessions.is_empty();
        for session in sessions {
            let lane = self.session_lane_for(session);
            let Ok(_lane) = lane.try_lock() else {
                look.skipped = true;
                look.after = Some(session);
                continue;
            };
            if !self.may_remove_containers(ks, store) {
                return removed;
            }
            match self.remove_released_container(target, ks, store, session) {
                Ok(Some(gone)) => {
                    if gone {
                        removed.push(session);
                    }
                    look.failures = 0;
                    look.after = Some(session);
                }
                // The Worker is too old. The next look starts from the beginning
                // once that answer has expired.
                Ok(None) => return removed,
                Err(error) => {
                    static LIMIT: LogLimit = LogLimit::new();
                    if LIMIT.allow() {
                        tracing::warn!(
                            session = %hex16(&session),
                            n_earlier_failures = look.failures,
                            error = %error,
                            "could not look yet whether the emptied cloud copy of a session can \
                             go; trying again later"
                        );
                    }
                    look.not_before_ms =
                        session_wait_now_ms().saturating_add(retry_delay_ms(look.failures));
                    look.failures = look.failures.saturating_add(1);
                    return removed;
                }
            }
        }
        if any {
            // Another page may follow. Without one, the next tick ends the look.
            SESSION_WRITER_WAKE.notify_one();
        }
        removed
    }

    /// Remove one container, with its session's upload lane held. `Some(false)`
    /// if it has to stay, `None` if the Worker doesn't know the operation.
    fn remove_released_container(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        session: [u8; 16],
    ) -> Result<Option<bool>, String> {
        crate::state::with_session_history(store, session, |store| {
            self.remove_released_container_at(target, ks, store, session)
                .map_err(|detail| ("container_removal_failed".into(), detail))
        })
        .or_else(|(code, detail)| {
            if code == engram_store::SESSION_HISTORY_CHANGED {
                Ok(Some(false))
            } else {
                Err(detail)
            }
        })
    }

    fn remove_released_container_at(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        session: [u8; 16],
    ) -> Result<Option<bool>, String> {
        let released = || -> Result<Option<u64>, String> {
            let Some(row) = store.get_lease_state(session).map_err(|e| e.to_string())? else {
                return Ok(None);
            };
            let term = row.classification_term.unwrap_or(0);
            Ok((idle_released(store, &row)?
                && store
                    .container_removable(session, row.state, term)
                    .map_err(|e| e.to_string())?)
            .then_some(term))
        };
        if released()?.is_none() {
            return Ok(Some(false));
        }
        {
            // Asked before the fence below, which a door call may wait for.
            let _lease = session_door::VERIFY_LEASE_LANE
                .lock()
                .map_err(|e| e.to_string())?;
            if !device_lease::removal::supported(target, ks.account_id)
                .map_err(|e| format!("{e:?}"))?
            {
                return Ok(None);
            }
        }
        let fence = self.session_handoff_fence_for(session);
        let fence = fence.lock().map_err(|e| e.to_string())?;
        let _lease = session_door::VERIFY_LEASE_LANE
            .lock()
            .map_err(|e| e.to_string())?;
        let Some(term) = released()? else {
            return Ok(Some(false));
        };
        if !store
            .begin_container_removal(session, engram_store::LeaseState::Inactive, term)
            .map_err(|e| e.to_string())?
        {
            return Ok(Some(false));
        }
        drop(fence);
        self.clear_released_session_health(session);
        self.send_container_removal(target, ks, store, session)
            .map_err(|e| e.to_string())?;
        Ok(Some(true))
    }

    /// Send the removal that was recorded for this session. Called with its
    /// upload lane and `VERIFY_LEASE_LANE` held. The conversation is already in
    /// the state that a finished removal leaves behind, so a failure is only
    /// noted for a later attempt.
    pub(super) fn send_container_removal(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        session: [u8; 16],
    ) -> Result<(), engram_store::EngramStoreError> {
        if store.session_has_old_container(session)? {
            return Ok(());
        }
        let Some(removal) = store.claim_container_removal(session)? else {
            return Ok(());
        };
        let outcome = target.session_runtime(ks.account_id).and_then(|lease| {
            lease
                .lock()
                .map_err(|_| cloud::CloudError::Http("device lease state unavailable".into()))?
                .remove_container(target, ks.account_id, session, removal.token_object_id)
        });
        let now = session_recovery_now_ms();
        let replacing = store.container_replacement_pending(session)?;
        match outcome {
            Ok(Removal::Gone) => {
                tracing::debug!(
                    session = %hex16(&session),
                    replacing,
                    "deleted the cloud copy that a session no longer needs"
                );
                store.confirm_container_removal(session, removal.token_object_id)?;
                if replacing {
                    SESSION_WRITER_WAKE.notify_one();
                }
                Ok(())
            }
            Ok(Removal::NotOurs) => {
                tracing::info!(
                    session = %hex16(&session),
                    "kept the cloud copy of a session, because it is no longer the one that was \
                     given up"
                );
                store.finish_container_removal(session)
            }
            // The next bind takes the old copy up again and waits for a Worker
            // that knows the operation.
            Ok(Removal::Unsupported) if replacing => store.finish_container_removal(session),
            Ok(Removal::Unsupported) => store.retry_container_removal(
                session,
                now.saturating_add(CONTAINER_REMOVAL_MAX_WAIT_MS),
            ),
            Err(error) => {
                static LIMIT: LogLimit = LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        session = %hex16(&session),
                        n_earlier_failures = removal.failures,
                        error = ?error,
                        "could not delete the cloud copy of a session yet; trying again later"
                    );
                }
                store.retry_container_removal(
                    session,
                    now.saturating_add(if replacing {
                        replacement_retry_delay_ms(removal.failures)
                    } else {
                        retry_delay_ms(removal.failures)
                    }),
                )
            }
        }
    }

    /// Try the removals again that earlier passes, or an earlier process, left
    /// unfinished. A finished one leaves nothing to look at, so neither a start
    /// nor an idle daemon asks the cloud about it.
    pub(super) fn retry_container_removals(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        due: Vec<engram_store::PendingContainerRemoval>,
    ) {
        let mut tried = 0;
        for removal in due {
            let session = removal.session;
            let lane = self.session_lane_for(session);
            let Ok(_lane) = lane.try_lock() else {
                continue;
            };
            // The enrollment or a wipe can have changed since the tick began.
            if !self.may_remove_containers(ks, store) {
                return;
            }
            let replacing = store
                .container_replacement_pending(session)
                .unwrap_or(false);
            let result = if !replacing && device_lease::removal::known_unsupported(target) {
                store.retry_container_removal(
                    session,
                    session_recovery_now_ms().saturating_add(CONTAINER_REMOVAL_MAX_WAIT_MS),
                )
            } else {
                let Ok(_lease) = session_door::VERIFY_LEASE_LANE.lock() else {
                    return;
                };
                self.send_container_removal(target, ks, store, session)
            };
            if let Err(error) = result {
                tracing::warn!(
                    session = %hex16(&session),
                    error = %error,
                    "could not save the state of a session's cloud removal"
                );
                return;
            }
            tried += 1;
        }
        if tried == PER_TICK {
            SESSION_WRITER_WAKE.notify_one();
        }
    }
}

pub(super) fn due(store: &engram_store::EngramStore) -> Vec<engram_store::PendingContainerRemoval> {
    store
        .due_container_removals(session_recovery_now_ms(), PER_TICK)
        .unwrap_or_default()
}
