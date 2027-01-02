use super::{
    compare_again, lifecycle, replacement, ComparedCloudCopy, ReplacementFence, VerifyError,
};
use crate::*;

impl EngramState {
    /// Resume the comparison earned when a hub receiver verified and bound
    /// this exact cloud head. No record walk runs while uploads are held or
    /// while there is no room. A different head requires ordinary verification.
    pub(in crate::session_runtime) fn resume_receiver_replacement(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        session_ref: [u8; 16],
        term: u64,
    ) -> Result<Option<session::WriterOutcome>, VerifyError> {
        let Some(expected) = store
            .deferred_receiver_replacement(session_ref)
            .map_err(store_error)?
        else {
            return Ok(None);
        };
        if let Some(hold) = self.upload_gate().hold(ks.account_id) {
            return Ok(Some(session::WriterOutcome::Held(hold)));
        }
        let deferred_for_room = || {
            Some(session::WriterOutcome::Deferred(
                session::WriterDeferral::PublicationBlocked(engram_store::LeasePubOk::QuotaBlocked),
            ))
        };
        if self
            .still_waits_for_room(target, ks, store, session_ref)
            .map_err(store_error)?
        {
            return Ok(deferred_for_room());
        }
        let bytes = store.local_copy_bytes(session_ref).map_err(store_error)?;
        if !self
            .first_copy_fits(target, ks, store, session_ref, bytes)
            .map_err(store_error)?
        {
            return Ok(deferred_for_room());
        }

        let caller = ObjectReadCaller::LeaseVerify;
        let base = read_verified_session_head(target, ks, session_ref, Some(store), None, caller)
            .map_err(|error| ("unavailable".into(), error.into_message()))?;
        let expected_head = lifecycle::head_in_status(&base.status)
            .ok_or_else(|| compare_again("the cloud head is unknown"))?;
        let candidate = base
            .token
            .as_ref()
            .filter(|(blob, _)| blob.object_id == expected);
        let state = store
            .session_confirmed_state(session_ref)
            .map_err(store_error)?;
        let compared = if let Some(((blob, token), state)) = candidate.zip(state.as_ref()) {
            use session::lease_driver::prefix::{for_verified_head, HeadNoteError};
            let proofs = for_verified_head(target, ks, store, session_ref, blob, &expected_head)
                .map_err(|error| match error {
                    HeadNoteError::Store(error) => store_error(error),
                    HeadNoteError::Unavailable => (
                        "unavailable".into(),
                        "waiting for the exact head's prefix proof".into(),
                    ),
                })?;
            let restored = store
                .has_archive_restore_proof(session_ref)
                .map_err(store_error)?;
            if (!restored && proofs.is_empty()) || replacement::known_unsupported(target) {
                None
            } else {
                let mut ends =
                    session::state::visit_records(target, ks, &token.body, None, caller, |_, _| {
                        Ok(())
                    })
                    .map_err(|error| ("unavailable".into(), error))?;
                if !base.status["tail"]["object"].is_null() {
                    let row = serde_json::from_value(base.status["tail"].clone())
                        .map_err(|error| ("unavailable".into(), error.to_string()))?;
                    if let Some(tail) = super::super::session_tail::read(
                        target,
                        ks,
                        Some(store),
                        session_ref,
                        row,
                        &base,
                        None,
                        caller,
                    )
                    .map_err(|error| ("unavailable".into(), error.to_string()))?
                    {
                        if !tail.records.is_empty() {
                            return Err(compare_again(
                                "the cloud has more session records than this receiver",
                            ));
                        }
                        ends = tail.stream_ends;
                    }
                }
                Some((state, token.body.last_seq, ends, proofs))
            }
        } else {
            None
        };
        let runtime = target
            .session_runtime(ks.account_id)
            .map_err(cloud_route_error)?;
        let fence = self.session_handoff_fence_for(session_ref);
        let fence = fence
            .lock()
            .map_err(|error| compare_again(&error.to_string()))?;
        let grant = runtime
            .lock()
            .map_err(|error| compare_again(&error.to_string()))?;
        if let Some(hold) = self.upload_gate().hold(ks.account_id) {
            return Ok(Some(session::WriterOutcome::Held(hold)));
        }
        if !grant.has_live_binding(session_ref, term) {
            return Err(compare_again("the receiver's cloud binding changed"));
        }
        let bind_gen = grant
            .bind_generation(session_ref)
            .ok_or_else(|| compare_again("the binding generation is unknown"))?;
        if base.status["bindGen"].as_u64() != Some(bind_gen) {
            return Err(compare_again("the receiver's cloud binding changed"));
        }
        let picked = compared
            .as_ref()
            .map(|(state, last_seq, ends, proofs)| {
                Ok::<_, VerifyError>((
                    ComparedCloudCopy {
                        token_object_id: expected,
                        last_seq: *last_seq,
                        state,
                        ends,
                        proofs,
                    },
                    ReplacementFence {
                        journal_tail: base.status["tail"]["object"]["object_id"]
                            .as_str()
                            .and_then(hex_to_16),
                        head: expected_head,
                        bind_gen,
                    },
                    lifecycle::new_attempt()?,
                ))
            })
            .transpose()?;
        let started = store
            .finish_deferred_receiver_replacement(
                session_ref,
                expected,
                term,
                candidate.is_some() || base.token.is_none(),
                picked.as_ref().map(|(copy, fence, id)| (copy, fence, *id)),
            )
            .map_err(store_error)?;
        drop(grant);
        drop(fence);
        if started {
            self.clear_released_session_health(session_ref);
            self.advance_replacement(target, ks, store, session_ref, false)?;
            SESSION_WRITER_WAKE.notify_one();
            return Ok(Some(session::WriterOutcome::Uploaded(0)));
        }
        Ok(None)
    }
}
