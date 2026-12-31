//! Keeps a publication's reservation open for as long as its upload takes.
//!
//! The cloud holds an upload's place for two days at most. An upload that
//! outlives its place starts again from nothing, so the daemon asks for two more
//! days again and again, while it uploads and while the upload has to wait.

use super::*;
use engram_core::cloud::v3::{
    publish_wire::{Envelope, Reply, Request, Source},
    session::Hex,
};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

/// Ask for more time once this much of a reservation is used. The request costs
/// next to nothing, and what is left when a computer is switched off is the time
/// it may stay off without losing its upload.
pub(super) const EXTEND_AFTER_MS: u64 = 6 * 60 * 60 * 1_000;

/// When to ask again after a request that got no answer.
const RETRY_AFTER_MS: u64 = 10 * 60 * 1_000;

/// Waiting backups whose extension the cloud refused, and when to ask again. An
/// older Worker refuses every time. This is kept in memory only: after a restart
/// the cloud is asked once more.
static REFUSED_UNTIL: Mutex<BTreeMap<[u8; 16], u64>> = Mutex::new(BTreeMap::new());

#[cfg(test)]
thread_local! {
    /// Lets a test move the time by which reservations and upload permissions
    /// are judged. Signing requests keeps the real time.
    pub(crate) static TEST_RESERVATION_CLOCK: std::cell::RefCell<Option<std::sync::Arc<std::sync::atomic::AtomicU64>>> =
        const { std::cell::RefCell::new(None) };
}

/// The time by which reservations and upload permissions are judged.
pub(super) fn reservation_now_ms() -> u64 {
    #[cfg(test)]
    if let Some(clock) = TEST_RESERVATION_CLOCK.with_borrow(Clone::clone) {
        return clock.load(std::sync::atomic::Ordering::SeqCst);
    }
    now_ms()
}

fn extension_due(expires_at: u64) -> bool {
    reservation_now_ms().saturating_add(PUBLICATION_RESERVATION_TTL_MS - EXTEND_AFTER_MS)
        >= expires_at
}

pub(super) fn reservation_may_still_be_open(expires_at: u64, now: u64) -> bool {
    // A reply may have been lost, but no previous extension could have kept
    // the reservation open for more than one extra period.
    expires_at.saturating_add(PUBLICATION_RESERVATION_TTL_MS) > now
}

/// Whether claim receipts with this end last until well after the next
/// extension, which brings the next chance to renew them.
pub(super) fn receipts_outlast_an_extension(expires_at: u64) -> bool {
    expires_at > reservation_now_ms().saturating_add(2 * EXTEND_AFTER_MS)
}

/// Decides when a running upload asks for more time.
pub(super) struct ExtensionTimer {
    expires_at: Cell<u64>,
    next_try_at: Cell<u64>,
}

impl ExtensionTimer {
    pub(super) fn new(expires_at: u64) -> Self {
        Self {
            expires_at: Cell::new(expires_at),
            next_try_at: Cell::new(0),
        }
    }

    pub(super) fn expires_at(&self) -> u64 {
        self.expires_at.get()
    }

    pub(super) fn due(&self) -> bool {
        reservation_now_ms() >= self.next_try_at.get() && extension_due(self.expires_at.get())
    }

    /// Take in the answer. Returns whether the reservation lasts longer now.
    ///
    /// A Worker that refuses is older than extensions, or the reservation has
    /// ended. Neither changes during this upload, so it isn't asked again.
    pub(super) fn answered(&self, answer: &Result<Option<u64>, CloudError>) -> bool {
        match answer {
            Ok(Some(expires_at)) => {
                self.expires_at.set(*expires_at);
                return true;
            }
            Ok(None) => self.next_try_at.set(u64::MAX),
            Err(error) => {
                tracing::debug!(error = ?error, "the cloud didn't answer a request for more upload time");
                self.next_try_at
                    .set(reservation_now_ms().saturating_add(RETRY_AFTER_MS));
            }
        }
        false
    }
}

pub(super) fn is_head_conflict(error: &CloudError) -> bool {
    matches!(error, CloudError::PublishRefusal(refusal)
        if refusal.status == 409 && publish_refusal_token(&refusal.detail, "head_conflict"))
}

/// The backups waiting to upload whose reservation should be extended now.
pub(crate) fn waiting_reservations_to_extend(
    store: &engram_store::EngramStore,
) -> Result<Vec<engram_store::WaitingReservation>, engram_store::EngramStoreError> {
    let now = reservation_now_ms();
    let mut waiting = store.waiting_publication_reservations()?;
    let mut refused = REFUSED_UNTIL.lock().unwrap_or_else(PoisonError::into_inner);
    refused.retain(|_, until| *until > now);
    waiting.retain(|waiting| {
        let reservation = &waiting.reservation;
        reservation_may_still_be_open(reservation.expires_at, now)
            && extension_due(reservation.expires_at)
            && !refused.contains_key(&reservation.pub_id)
    });
    Ok(waiting)
}

impl CloudTarget {
    /// Extend the reservation of a backup that isn't uploading now.
    pub(crate) fn extend_waiting_reservation(
        &self,
        account_id: [u8; 16],
        control_head: [u8; 32],
        store: &engram_store::EngramStore,
        waiting: &engram_store::WaitingReservation,
    ) {
        let answer = serde_json::from_slice::<Vec<Source>>(&waiting.sources_json)
            .map_err(|error| CloudError::Http(error.to_string()))
            .and_then(|sources| {
                self.extend_publication_reservation(
                    account_id,
                    control_head,
                    store,
                    &waiting.reservation,
                    &sources,
                )
            });
        if matches!(answer, Ok(None) | Err(CloudError::PublishRefusal(_))) {
            REFUSED_UNTIL
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(
                    waiting.reservation.pub_id,
                    reservation_now_ms().saturating_add(EXTEND_AFTER_MS),
                );
        }
        if let Err(error) = answer {
            tracing::debug!(error = ?error, "could not extend the reservation of a waiting backup");
        }
    }

    /// Ask the Worker to hold a reservation for another two days and store the
    /// new end. `None` means it keeps the old one: the reservation has ended, or
    /// the Worker is older than extensions.
    ///
    /// One attempt only. There are many hours left to ask again, and an upload
    /// that waits for the answer stands still.
    pub(super) fn extend_publication_reservation(
        &self,
        account_id: [u8; 16],
        control_head: [u8; 32],
        store: &engram_store::EngramStore,
        reservation: &engram_store::PublicationReservationRow,
        sources: &[Source],
    ) -> Result<Option<u64>, CloudError> {
        let invalid = |error: &dyn std::fmt::Display| CloudError::Http(error.to_string());
        let expires_at = reservation_now_ms().saturating_add(PUBLICATION_RESERVATION_TTL_MS);
        let body = serde_json::to_vec(&Envelope {
            control_head: Hex(control_head),
            request: Request::Reserve {
                pub_id: Hex(reservation.pub_id),
                bytes: reservation.bytes,
                expires_at,
                sources: sources.to_vec(),
            },
        })
        .map_err(|error| invalid(&error))?;
        let reply = exchange(
            self.client()
                .post(format!("{}/a/{}/publish", self.base_url, hex(&account_id)))
                .bearer_auth(self.bearer().map_err(AttemptError::into_cloud_error)?)
                .header("content-type", "application/json")
                .body(body),
        )
        .map_err(AttemptError::into_cloud_error)?;
        if reply.status != 200 {
            let text = reply.error_text();
            self.maybe_discard_stale_token(reply.status, &text);
            if reply.status == 409 && publish_refusal_token(&text, "claim_batch_conflict") {
                return Ok(None);
            }
            return Err(CloudError::PublishRefusal(classify_publish_refusal(
                reply.status,
                text,
            )));
        }
        let answer: Reply = serde_json::from_slice(&reply.body).map_err(|error| invalid(&error))?;
        if answer
            != (Reply::Reserved {
                pub_id: Hex(reservation.pub_id),
            })
        {
            return Err(CloudError::Http("invalid reservation reply".into()));
        }
        store
            .extend_publication_reservation(reservation.pub_id, expires_at)
            .map_err(|error| invalid(&error))?;
        Ok(Some(expires_at))
    }
}
