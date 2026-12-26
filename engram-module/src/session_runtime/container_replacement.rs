//! A takeover whose computer has a more complete copy than the cloud, and one
//! that finds another container than the one it knew.
//!
//! `engram_store::container_replacement` holds the rule and the local side. The
//! old container is deleted by the same request, with the same retries, as an
//! emptied one (see `container_removal`).

use crate::session::device_lease::removal;
use crate::*;
use engram_core::cloud::token::{AncestryHeader, SignedToken, TokenBlob};
use engram_store::{ComparedCloudCopy, CopyComparison};

pub(crate) mod room;

type VerifyError = (String, String);

fn compare_again(detail: &str) -> VerifyError {
    ("lease_acquiring".into(), detail.into())
}

/// Whether the cloud's head belongs to another container than the one that this
/// computer's records name, or None if nothing recorded here can tell. If it
/// does, another computer replaced the known one, or removed it and somebody
/// began the conversation again.
///
/// `ancestry` are the headers that the read of the head has walked anyway, so
/// this costs no request. If they end before the newest record here, they end
/// at a head that a receipt of this computer names, in the same container.
fn names_another_container(
    store: &engram_store::EngramStore,
    session: [u8; 16],
    blob: &TokenBlob,
    token: &SignedToken,
    ancestry: &[AncestryHeader],
) -> Result<Option<bool>, VerifyError> {
    let record = store.session_cloud_record(session).map_err(store_error)?;
    let Some((known, known_seq)) = record.confirmed else {
        // The program can have stopped while it brought in the conversation for
        // the first time. The signed state is stored by then, but no head.
        return Ok(None);
    };
    if known == blob.object_id {
        return Ok(Some(false));
    }
    let hashed = |error| {
        (
            "takeover_verification_failed".to_string(),
            format!("{error:?}"),
        )
    };
    let head_seq = token.body.token_seq;
    let at = |seq: u64| ancestry.iter().find(|h| h.body.token_seq == seq);
    // A head of this computer that the cloud confirmed is a predecessor of
    // every later one in the same container.
    if let Some(fold) = store.writer_fold_watermarks(session).map_err(store_error)? {
        if fold.completed_token_seq > head_seq {
            return Ok(Some(true));
        }
        if let Some(header) = at(fold.completed_token_seq) {
            return Ok(Some(
                header.hash().map_err(hashed)? != fold.completed_header_hash,
            ));
        }
    }
    if let Some(root) = store.session_root(session).map_err(store_error)? {
        if root.token_seq > head_seq {
            return Ok(Some(true));
        }
        if root.token_seq == head_seq {
            return Ok(Some(
                token.body.plaintext_hash().map_err(hashed)? != root.last_verified_token_hash,
            ));
        }
        if let Some(next) = at(root.token_seq + 1) {
            return Ok(Some(
                next.body.predecessor_token_hash != root.last_verified_token_hash,
            ));
        }
    }
    // This computer has only read the conversation so far. The objects of a
    // head are also noted here (`session_protected_unions`) before the cloud
    // has confirmed it, and such a note proves nothing.
    if known_seq >= head_seq {
        return Ok(Some(
            store
                .pending_writer_fold_plan(session)
                .map_err(store_error)?
                .is_none_or(|plan| plan.token_seq != known_seq),
        ));
    }
    // A new container can already have more heads than the old one had.
    Ok(store
        .writer_uploaded_through(session)
        .map_err(store_error)?
        .is_some_and(|uploaded| uploaded > token.body.last_seq)
        .then_some(true))
}

impl EngramState {
    /// Whether the cloud still has the container that this computer knew. False
    /// if nothing recorded here can tell. If it is another one, forget the cloud
    /// records of the session and fail, so that the next bind compares what is
    /// here with that one. Called with the session's upload lane held.
    pub(super) fn require_known_container(
        &self,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        session: [u8; 16],
        status: &serde_json::Value,
        (blob, token, ancestry): (&TokenBlob, &SignedToken, &[AncestryHeader]),
    ) -> Result<bool, VerifyError> {
        match names_another_container(store, session, blob, token, ancestry)? {
            Some(false) => Ok(true),
            None => Ok(false),
            Some(true) => Err(self.forget_replaced_cloud_copy(ks, store, session, status)?),
        }
    }

    /// Returns the error that asks for another attempt.
    pub(super) fn forget_replaced_cloud_copy(
        &self,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        session: [u8; 16],
        status: &serde_json::Value,
    ) -> Result<VerifyError, VerifyError> {
        let bound_here = status["holder"].as_str().and_then(hex_to_16) == Some(ks.device_pseudonym)
            && status["unexpired"] == true
            && status["handoffTo"].is_null();
        if bound_here {
            let record = store.session_cloud_record(session).map_err(store_error)?;
            if store
                .forget_missing_cloud_copy(&record)
                .map_err(store_error)?
                .is_some()
            {
                tracing::info!(
                    session = %hex16(&session),
                    "the cloud has a new copy of a session; it is compared with what is kept here"
                );
            }
        }
        SESSION_WRITER_WAKE.notify_one();
        Ok(compare_again(
            "the cloud has another copy of the session than before; binding it again",
        ))
    }

    /// Decide which copy the conversation goes on with. `behind` is whether the
    /// cloud has records that are missing here, which `import` adds without
    /// touching this computer's floors. `before_write` proves that the lease and
    /// the compared head are still current.
    ///
    /// Returns the number of bytes that are lost here if the cloud's copy stays,
    /// and an error that asks for another attempt if it doesn't.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn settle_copies(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        session: [u8; 16],
        cloud: &ComparedCloudCopy<'_>,
        behind: bool,
        before_write: &mut impl FnMut(bool) -> Result<Option<serde_json::Value>, VerifyError>,
        import: impl FnOnce(
            &mut dyn FnMut(bool) -> Result<Option<serde_json::Value>, VerifyError>,
        ) -> Result<(), VerifyError>,
    ) -> Result<u64, VerifyError> {
        let compare = |behind| {
            store
                .compare_session_copies(session, cloud, behind)
                .map_err(store_error)
        };
        match compare(behind)? {
            CopyComparison::Cloud => return Ok(0),
            CopyComparison::Kept { lost_bytes } => return Ok(lost_bytes),
            CopyComparison::CutPending => {
                self.session_progress_health
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .waiting_for_room
                    .remove(&session);
                return Err(compare_again(
                    "this computer has more of the session than the cloud, and a move or an \
                     archive still needs it as it is",
                ));
            }
            CopyComparison::Here => {}
        }
        // An old Worker that is known to refuse needs no other question. A new
        // one is asked for room first, before anything about a removal is sent.
        if !removal::known_unsupported_now(target) {
            let held = store
                .first_copy_bytes(session, cloud)
                .map_err(store_error)?;
            if !self
                .first_copy_fits(target, ks, store, session, held)
                .map_err(store_error)?
            {
                return Err(compare_again(
                    "this computer has more of the session than the cloud, and the cloud has no \
                     credit or room for a new copy yet",
                ));
            }
        }
        self.require_removable_containers(target, ks, session)?;
        if behind {
            before_write(true)?;
            if !store
                .begin_import_below_cloud_floors(session, cloud)
                .map_err(store_error)?
            {
                return Err(compare_again("the session changed; comparing it again"));
            }
            import(before_write)?;
        }
        let term = before_write(true)?
            .and_then(|status| status["term"].as_u64())
            .ok_or_else(|| compare_again("the lease of the session is unknown"))?;
        #[cfg(test)]
        BEFORE_REPLACEMENT.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook();
            }
        });
        let fence = self.session_handoff_fence_for(session);
        let fence = fence
            .lock()
            .map_err(|error| compare_again(&error.to_string()))?;
        let _lease = session_door::VERIFY_LEASE_LANE
            .lock()
            .map_err(|error| compare_again(&error.to_string()))?;
        if !store
            .begin_container_replacement(session, term, cloud)
            .map_err(store_error)?
        {
            return Err(compare_again("the session changed; comparing it again"));
        }
        drop(fence);
        tracing::info!(
            session = %hex16(&session),
            "this computer has more of a session than the cloud, so the cloud's copy starts again \
             from here"
        );
        self.clear_released_session_health(session);
        self.send_container_removal(target, ks, store, session)
            .map_err(store_error)?;
        SESSION_WRITER_WAKE.notify_one();
        Err(compare_again(
            "the cloud's copy of the session was given up for the one here; binding it again",
        ))
    }

    /// Adopting the cloud's floors would delete the older part here for good, so
    /// a Worker that can't delete containers makes this session wait for one
    /// that can. Health says so if that takes long.
    fn require_removable_containers(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session: [u8; 16],
    ) -> Result<(), VerifyError> {
        let supported = {
            let _lease = session_door::VERIFY_LEASE_LANE
                .lock()
                .map_err(|error| compare_again(&error.to_string()))?;
            removal::supported_now(target, ks.account_id).map_err(cloud_route_error)?
        };
        let mut progress = self
            .session_progress_health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if supported {
            progress.waiting_for_worker.remove(&session);
            return Ok(());
        }
        progress.waiting_for_worker.insert(session);
        progress.waiting_for_room.remove(&session);
        Err(compare_again(
            "this computer has more of the session than the cloud, and the backup service is too \
             old to replace its copy",
        ))
    }

    /// Say once that records were lost here because the cloud's copy stays.
    pub(super) fn log_lost_records(session: [u8; 16], lost_bytes: u64) {
        if lost_bytes > 0 {
            tracing::warn!(
                session = %hex16(&session),
                lost_bytes,
                "an older part of a session was only on this computer, and the cloud's copy \
                 couldn't be joined with it; the session goes on with the cloud's copy"
            );
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Runs after the last check of the compared head, before it is given up.
    pub(crate) static BEFORE_REPLACEMENT: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}
