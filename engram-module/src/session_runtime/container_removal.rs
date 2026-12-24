//! Deleting the cloud container of a conversation in which nothing is left.
//!
//! An idle session is released. One whose every stream was discarded would
//! leave its emptied container in the account for good, so this computer
//! deletes the container instead. `engram_store::container_removal` holds the
//! local side and why it is safe to stop at any point.

use super::scheduler::session_recovery_now_ms;
use crate::session::device_lease::{self, removal::Removal};
use crate::*;

/// Removals retried in one scheduler tick. Each costs a few cloud requests on
/// the thread that also starts every other session's work.
const PER_TICK: u32 = 4;

/// Wait after a failure: 30 seconds, doubled for each earlier one, capped at
/// six hours. Nobody waits for the result, but it must not be given up either.
fn retry_delay_ms(failures: u32) -> u64 {
    let first = SESSION_WRITER_INTERVAL.as_millis() as u64;
    let last = device_lease::removal::UNSUPPORTED_RECHECK.as_millis() as u64;
    first
        .saturating_mul(2u64.saturating_pow(failures))
        .min(last)
}

impl EngramState {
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
        match outcome {
            Ok(Removal::Gone) => {
                tracing::debug!(
                    session = %hex16(&session),
                    "deleted the emptied cloud copy of a session"
                );
                store.finish_container_removal(session)
            }
            Ok(Removal::NotOurs) => {
                tracing::info!(
                    session = %hex16(&session),
                    "kept the cloud copy of a session, because it is no longer the emptied one"
                );
                store.finish_container_removal(session)
            }
            Ok(Removal::Unsupported) => store.retry_container_removal(
                session,
                now.saturating_add(device_lease::removal::UNSUPPORTED_RECHECK.as_millis() as u64),
            ),
            Err(error) => {
                static LIMIT: LogLimit = LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        session = %hex16(&session),
                        n_earlier_failures = removal.failures,
                        error = ?error,
                        "could not delete the emptied cloud copy of a session yet; trying again \
                         later"
                    );
                }
                store.retry_container_removal(
                    session,
                    now.saturating_add(retry_delay_ms(removal.failures)),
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
            if !matches!(store.backup_wipe_unfinished(), Ok(false))
                || self.enrollment().is_none_or(|current| {
                    current.cloud_purged
                        || current.account_id != ks.account_id
                        || current.device_pseudonym != ks.device_pseudonym
                })
            {
                return;
            }
            let result = if device_lease::removal::known_unsupported(target) {
                store.retry_container_removal(
                    session,
                    session_recovery_now_ms().saturating_add(
                        device_lease::removal::UNSUPPORTED_RECHECK.as_millis() as u64,
                    ),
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
