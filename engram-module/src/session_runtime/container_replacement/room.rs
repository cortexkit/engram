//! Whether the cloud would take the new first copy of a conversation.
//!
//! A replacement deletes the old container before it uploads anything, and the
//! Worker looks at the account's credit and storage limit only when something
//! is uploaded. If it refused then, the cloud would have nothing of the
//! conversation for as long as that lasts. So this computer asks first, and
//! leaves the old container alone until there is credit and room.

use super::super::scheduler::session_recovery_now_ms;
use crate::*;
use std::collections::BTreeMap;

/// How long one answer serves every conversation on this computer.
const ANSWER_MS: u64 = 60_000;
/// How long a conversation waits before it looks again.
const RECHECK_MS: u64 = 2 * 60_000;
/// How long a waiting conversation looks only for room. Then its copies are
/// compared again, which reads the cloud's whole copy.
const COMPARE_AGAIN_MS: u64 = 60 * 60_000;
/// When room that was promised to a first copy is given up. The copy is
/// uploaded much sooner, or its conversation has gone another way.
const PROMISE_MS: u64 = 60 * 60_000;

#[derive(Default)]
pub(crate) struct FirstCopyRoom(std::sync::Mutex<RoomState>);

#[derive(Default)]
struct RoomState {
    answer: Option<Answer>,
    /// First copies that may not be uploaded yet. The account's storage use
    /// doesn't show them, and several conversations are often replaced at once.
    promised: BTreeMap<[u8; 16], Promise>,
}

/// A conversation whose new copy the cloud wouldn't take. Times are in Unix
/// milliseconds.
#[derive(Clone, Copy)]
pub(crate) struct RoomWait {
    pub(crate) looked_at_ms: u64,
    compared_at_ms: u64,
    held: u64,
}

impl RoomWait {
    pub(crate) fn next_look_ms(self) -> u64 {
        self.looked_at_ms.saturating_add(RECHECK_MS)
    }
}

struct Answer {
    account: [u8; 16],
    asked_at_ms: u64,
    /// The free bytes, or None if there is no credit or no answer.
    free: Option<u64>,
}

struct Promise {
    account: [u8; 16],
    at_ms: u64,
    bytes: u64,
    through: u64,
}

fn within(at_ms: u64, now_ms: u64, limit_ms: u64) -> bool {
    now_ms.checked_sub(at_ms).is_some_and(|age| age < limit_ms)
}

/// What the first copy of `held` bytes takes in the cloud. Session records are
/// sealed without compression, and an index, a commit and a token come on top
/// in every pass of the upload.
pub(crate) fn upload_bytes(held: u64) -> u64 {
    held.saturating_add(held / 64).saturating_add(256 * 1024)
}

impl RoomState {
    fn free(
        &mut self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        now: u64,
    ) -> Option<u64> {
        if let Some(answer) = self.answer.as_ref().filter(|answer| {
            answer.account == ks.account_id && within(answer.asked_at_ms, now, ANSWER_MS)
        }) {
            return answer.free;
        }
        let free = target.read_upload_room(ks).unwrap_or_else(|error| {
            tracing::debug!(error = ?error, "could not read how much room the cloud backup has");
            None
        });
        self.answer = Some(Answer {
            account: ks.account_id,
            asked_at_ms: now,
            free,
        });
        free
    }

    /// The bytes promised to other conversations and not uploaded yet.
    fn promised_to_others(
        &mut self,
        store: &engram_store::EngramStore,
        account: [u8; 16],
        session: [u8; 16],
        now: u64,
    ) -> Result<u64, engram_store::EngramStoreError> {
        let mut bytes = 0u64;
        let mut settled = Vec::new();
        for (other, promise) in &self.promised {
            let active = store
                .get_lease_state(*other)?
                .is_some_and(|row| row.state == engram_store::LeaseState::Active);
            if promise.account != account
                || !within(promise.at_ms, now, PROMISE_MS)
                || (active
                    && store
                        .writer_uploaded_through(*other)?
                        .is_some_and(|uploaded| uploaded >= promise.through))
            {
                settled.push(*other);
            } else if *other != session {
                bytes = bytes.saturating_add(promise.bytes);
            }
        }
        if !settled.is_empty() {
            // An answer from before those uploads still counts their room as free.
            self.answer = None;
        }
        for other in settled {
            self.promised.remove(&other);
        }
        Ok(bytes)
    }
}

impl EngramState {
    /// Whether the cloud would take a new first copy of `held` bytes now. While
    /// it wouldn't, or doesn't say, the session waits and `false` is returned.
    pub(crate) fn first_copy_fits(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        session: [u8; 16],
        held: u64,
    ) -> Result<bool, engram_store::EngramStoreError> {
        let now = session_recovery_now_ms();
        let mut wait = RoomWait {
            looked_at_ms: now,
            compared_at_ms: now,
            held,
        };
        if let Some(earlier) = self
            .room_wait(session)
            .filter(|earlier| within(earlier.looked_at_ms, now, RECHECK_MS))
        {
            wait.looked_at_ms = earlier.looked_at_ms;
            self.clear_released_session_health(session);
            self.note_room_wait(session, wait);
            return Ok(false);
        }
        // Held while the cloud is asked, so that sessions which are verified
        // side by side ask once and don't get the same room twice.
        let mut room = self
            .session_background
            .first_copy_room
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bytes = upload_bytes(held);
        let needed = room
            .promised_to_others(store, ks.account_id, session, now)?
            .saturating_add(bytes);
        let fits = room
            .free(target, ks, now)
            .is_some_and(|free| needed <= free);
        if fits {
            room.promised.insert(
                session,
                Promise {
                    account: ks.account_id,
                    at_ms: now,
                    bytes,
                    through: store.session_wal_watermark(session)?,
                },
            );
        } else {
            room.promised.remove(&session);
        }
        drop(room);
        if !fits {
            // Waiting isn't a failure of this session. Health already says that
            // the credit or the storage limit is used up.
            self.clear_released_session_health(session);
        }
        if fits {
            self.session_progress_health
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .waiting_for_room
                .remove(&session);
        } else if self.note_room_wait(session, wait) {
            tracing::info!(
                session = %hex16(&session),
                needed_bytes = bytes,
                "this computer has more of a session than the cloud; the cloud's copy stays until \
                 there is credit and room for a new one"
            );
        }
        Ok(fits)
    }

    /// Whether a session that waits for room has to go on waiting. Its whole
    /// verification would read the cloud's copy each time, so mostly only the
    /// room is looked at.
    pub(crate) fn still_waits_for_room(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        session: [u8; 16],
    ) -> Result<bool, engram_store::EngramStoreError> {
        let Some(wait) = self.room_wait(session).filter(|wait| {
            within(
                wait.compared_at_ms,
                session_recovery_now_ms(),
                COMPARE_AGAIN_MS,
            )
        }) else {
            return Ok(false);
        };
        if self.first_copy_fits(target, ks, store, session, wait.held)? {
            return Ok(false);
        }
        if let Some(noted) = self.room_wait(session) {
            self.note_room_wait(
                session,
                RoomWait {
                    compared_at_ms: wait.compared_at_ms,
                    ..noted
                },
            );
        }
        Ok(true)
    }

    /// Returns whether the session didn't wait before.
    fn note_room_wait(&self, session: [u8; 16], wait: RoomWait) -> bool {
        let mut progress = self
            .session_progress_health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        progress.waiting_for_worker.remove(&session);
        progress.waiting_for_room.insert(session, wait).is_none()
    }

    pub(crate) fn room_wait(&self, session: [u8; 16]) -> Option<RoomWait> {
        self.session_progress_health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .waiting_for_room
            .get(&session)
            .copied()
    }
}
