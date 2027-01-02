use super::*;
use crate::session::device_lease::{
    replacement::Operation,
    tails::{read_with_options, ObservedContainer},
};
use engram_core::cloud::v3::session::{Container, Head, Hex, SessionReply};
use engram_store::{ReplacementIntent, ReplacementOutcome};
use serde_json::{json, Value};

use super::pacing::{self, HOUR_MS};
use super::readback::Readback;

pub(super) fn new_attempt() -> Result<[u8; 16], VerifyError> {
    let mut attempt = [0; 16];
    getrandom::getrandom(&mut attempt).map_err(|error| compare_again(&error.to_string()))?;
    Ok(attempt)
}

pub(in crate::session_runtime) fn head_in_status(status: &Value) -> Option<Head> {
    Some(Head {
        seq: status["tokenSeq"].as_u64()?,
        token_object_id: status["currentObjectId"]
            .as_str()
            .and_then(hex_to_16)
            .map(Hex),
        token_digest: status["currentBlobB3"]
            .as_str()
            .and_then(hex_to_32)
            .map(Hex),
        header_hash: status["currentHeaderHash"]
            .as_str()
            .and_then(hex_to_32)
            .map(Hex),
    })
}

fn fence(container: &Container) -> ReplacementFence {
    ReplacementFence {
        journal_tail: None,
        head: container.head.clone(),
        bind_gen: container.bind_gen,
    }
}

fn start_fence(view: &ObservedContainer) -> ReplacementFence {
    ReplacementFence {
        journal_tail: view.tail_id().map(|object| object.0),
        ..fence(&view.container)
    }
}

fn ours(view: &ObservedContainer, ks: &keystore::Keystore) -> bool {
    view.container.holder_device.0 == ks.device_pseudonym && view.container.handoff_to.is_none()
}

fn attempt(view: &ObservedContainer) -> Option<[u8; 16]> {
    view.replacement_attempt.map(|id| id.0)
}

fn unknown_operation(error: &cloud::CloudError) -> bool {
    matches!(error, cloud::CloudError::Rejected(404, body) if body.trim() == "not found")
}

struct Work<'a> {
    state: &'a EngramState,
    target: &'a cloud::CloudTarget,
    ks: &'a keystore::Keystore,
    store: &'a engram_store::EngramStore,
    session: [u8; 16],
}

impl Work<'_> {
    fn read(&self) -> Result<Option<ObservedContainer>, cloud::CloudError> {
        replacement::read_with_replacement(self.target, self.ks.account_id, self.session)
    }

    fn read_legacy(&self) -> Result<Option<ObservedContainer>, cloud::CloudError> {
        read_with_options(
            self.target,
            self.ks.account_id,
            json!({"operation":"v3.container_read", "session_ref":Hex(self.session)}),
        )
        .map(|(_, view)| view)
    }

    fn send(
        &self,
        view: &ObservedContainer,
        head: &Head,
        attempt: [u8; 16],
        op: Operation,
    ) -> Result<SessionReply, cloud::CloudError> {
        let _guard = session_door::VERIFY_LEASE_LANE
            .lock()
            .map_err(|error| cloud::CloudError::Http(error.to_string()))?;
        if !matches!(self.store.backup_wipe_unfinished(), Ok(false))
            || !self.state.enrollment().is_some_and(|current| {
                !current.cloud_purged
                    && current.account_id == self.ks.account_id
                    && current.device_pseudonym == self.ks.device_pseudonym
            })
        {
            return Err(cloud::CloudError::Http(
                "the enrollment changed during replacement".into(),
            ));
        }
        let runtime = self.target.session_runtime(self.ks.account_id)?;
        let mut lease = runtime
            .lock()
            .map_err(|error| cloud::CloudError::Http(error.to_string()))?;
        lease.send_replacement(
            self.target,
            self.ks.account_id,
            self.session,
            view,
            head,
            attempt,
            op,
        )
    }

    fn reset_binding(&self) -> Result<(), VerifyError> {
        let runtime = self
            .target
            .session_runtime(self.ks.account_id)
            .map_err(cloud_route_error)?;
        runtime
            .lock()
            .map_err(|error| compare_again(&error.to_string()))?
            .forget_replacement_binding(self.session);
        Ok(())
    }

    fn close(&self, intent: &ReplacementIntent, finished: bool) -> Result<(), VerifyError> {
        let outcome = if finished {
            ReplacementOutcome::Confirmed
        } else {
            ReplacementOutcome::Abandoned
        };
        self.close_as(intent, outcome)
    }

    fn close_as(
        &self,
        intent: &ReplacementIntent,
        outcome: ReplacementOutcome,
    ) -> Result<(), VerifyError> {
        if self
            .store
            .close_session_replacement(self.session, intent, outcome)
            .map_err(store_error)?
        {
            self.state
                .note_replacement_readback(self.session, intent.attempt, false);
            if outcome != ReplacementOutcome::Confirmed {
                self.reset_binding()?;
            }
            SESSION_WRITER_WAKE.notify_one();
        }
        Ok(())
    }

    fn observe_start(&self, intent: &ReplacementIntent) -> Result<(), VerifyError> {
        let mut next = intent.clone();
        next.started = true;
        next.previous_attempt = None;
        next.failure = None;
        next.retry_at_ms = 0;
        if self
            .store
            .update_session_replacement(self.session, intent, &next, true)
            .map_err(store_error)?
        {
            self.reset_binding()?;
            SESSION_WRITER_WAKE.notify_one();
        }
        Ok(())
    }

    fn start(&self, intent: &ReplacementIntent) -> Result<(), VerifyError> {
        // An older Worker can refuse the opt-in itself. Ask it to start only
        // against the unchanged old binding, never against an unknown attempt.
        let may_read_legacy = intent.previous_attempt.is_none();
        let view = match self.read() {
            Ok(view) => view,
            Err(error @ cloud::CloudError::Rejected(400 | 404, _)) if may_read_legacy => {
                let old = self.read_legacy().map_err(cloud_route_error)?;
                if !old
                    .as_ref()
                    .is_some_and(|view| ours(view, self.ks) && start_fence(view) == intent.start)
                {
                    // A legacy read cannot tell what became of our attempt.
                    return Err(cloud_route_error(error));
                }
                old
            }
            Err(error) => return Err(cloud_route_error(error)),
        };
        let Some(view) = view.filter(|view| ours(view, self.ks)) else {
            return self.close(intent, false);
        };
        if attempt(&view) == Some(intent.attempt) {
            return self.observe_start(intent);
        }
        if attempt(&view) != intent.previous_attempt {
            return self.close(intent, false);
        }
        if start_fence(&view) != intent.start {
            return self.refresh_start_fence(intent, &view.container);
        }
        let result = self.send(
            &view,
            &intent.start.head,
            intent.attempt,
            Operation::Start {
                previous: intent.previous_attempt,
            },
        );
        let unsupported = result.as_ref().is_err_and(unknown_operation) && may_read_legacy;
        let current = self
            .read()
            .or_else(|error| {
                if unsupported {
                    self.read_legacy()
                } else {
                    Err(error)
                }
            })
            .map_err(cloud_route_error)?;
        if let Some(current) = current.filter(|view| ours(view, self.ks)) {
            if attempt(&current) == Some(intent.attempt) {
                return self.observe_start(intent);
            }
            if attempt(&current) == intent.previous_attempt {
                if unsupported && current.container.head == intent.start.head {
                    replacement::note_unsupported(self.target);
                    self.close(intent, false)?;
                    return Err(self.state.replacement_unsupported(self.session));
                }
                if start_fence(&current) != intent.start {
                    return self.refresh_start_fence(intent, &current.container);
                }
                return Err(compare_again("the cloud has not started the replacement"));
            }
        }
        self.close(intent, false)
    }

    fn refresh_start_fence(
        &self,
        intent: &ReplacementIntent,
        current: &Container,
    ) -> Result<(), VerifyError> {
        // The initial comparison applies only to its old fence. A retry,
        // however, has already verified that the set-aside copy remains and
        // must not release local protection while that attempt is still open.
        if intent.previous_attempt.is_none() {
            return self.close(intent, false);
        }
        let mut next = intent.clone();
        next.start = fence(current);
        self.store
            .update_session_replacement(self.session, intent, &next, false)
            .map_err(store_error)?;
        Err(compare_again(
            "the unfinished copy changed before it could be restarted",
        ))
    }

    fn finish(
        &self,
        intent: &ReplacementIntent,
        view: &ObservedContainer,
        proof: &ReplacementFence,
    ) -> Result<(), VerifyError> {
        let open = attempt(view) == Some(intent.attempt);
        if view.container.head != proof.head || (!open && attempt(view).is_some()) {
            return if open {
                let mut next = intent.clone();
                next.finish = None;
                self.store
                    .update_session_replacement(self.session, intent, &next, false)
                    .map_err(store_error)?;
                Ok(())
            } else {
                self.close(intent, false)
            };
        }
        if self.state.upload_gate().hold(self.ks.account_id).is_some() {
            return Ok(());
        }
        let result = self.send(view, &proof.head, intent.attempt, Operation::Finish);
        if matches!(result, Ok(SessionReply::ContainerReplaced {})) {
            return self.close(intent, true);
        }
        let current = self.read().map_err(cloud_route_error)?;
        match current {
            Some(current) if attempt(&current) == Some(intent.attempt) => {
                Err(compare_again("the cloud has not finished the replacement"))
            }
            // The exact independently verified head survives without a set-
            // aside attempt only after finish, not after a take or expiry.
            Some(current)
                if ours(&current, self.ks)
                    && attempt(&current).is_none()
                    && current.container.head == proof.head =>
            {
                self.close(intent, true)
            }
            _ => self.close(intent, false),
        }
    }

    fn discard(
        &self,
        intent: &ReplacementIntent,
        view: &ObservedContainer,
        discard: &ReplacementFence,
    ) -> Result<(), VerifyError> {
        if attempt(view) != Some(intent.attempt) {
            return self.close(intent, false);
        }
        if view.container.head != discard.head {
            let mut next = intent.clone();
            next.discard = Some(fence(&view.container));
            self.store
                .update_session_replacement(self.session, intent, &next, false)
                .map_err(store_error)?;
            return Err(compare_again("the replacement head changed before discard"));
        }
        let result = self.send(view, &discard.head, intent.attempt, Operation::Discard);
        if matches!(result, Ok(SessionReply::ContainerDiscarded {})) {
            return self.close_as(intent, ReplacementOutcome::Discarded);
        }
        match self.read().map_err(cloud_route_error)? {
            None => self.close_as(intent, ReplacementOutcome::Discarded),
            Some(current)
                if ours(&current, self.ks) && attempt(&current) == Some(intent.attempt) =>
            {
                Err(compare_again("the cloud has not discarded the session"))
            }
            _ => self.close(intent, false),
        }
    }
}

impl EngramState {
    fn note_replacement_readback(&self, session: [u8; 16], attempt: [u8; 16], no_answer: bool) {
        if let Ok(mut progress) = self.session_progress_health.lock() {
            let retries = &mut progress.replacement_readback_retries;
            if no_answer {
                pacing::note_no_answer(
                    retries,
                    session,
                    attempt,
                    super::super::scheduler::session_wait_now_ms(),
                );
            } else {
                retries.remove(&session);
            }
        }
    }

    /// Resolve the open attempt before a returning holder verifies any cloud
    /// history. An unfinished copy can disappear while this daemon is away.
    pub(in crate::session_runtime) fn reconcile_replacement_before_verify(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        session: [u8; 16],
    ) -> Result<(), VerifyError> {
        let Some(intent) = store
            .session_replacement_intent(session)
            .map_err(store_error)?
        else {
            return Ok(());
        };
        let work = Work {
            state: self,
            target,
            ks,
            store,
            session,
        };
        if intent.started && intent.finish.is_none() && intent.discard.is_none() {
            let current = work.read().map_err(cloud_route_error)?;
            if current.is_some_and(|view| ours(&view, ks) && attempt(&view) == Some(intent.attempt))
            {
                return Ok(());
            }
            work.close(&intent, false)?;
        }
        SESSION_WRITER_WAKE.notify_one();
        Err(compare_again(
            "the cloud copy of the session is being reconciled",
        ))
    }

    pub(in crate::session_runtime) fn advance_replacement(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        store: &engram_store::EngramStore,
        session: [u8; 16],
        reading_back: bool,
    ) -> Result<(), VerifyError> {
        let Some(intent) = store
            .session_replacement_intent(session)
            .map_err(store_error)?
        else {
            return Ok(());
        };
        let work = Work {
            state: self,
            target,
            ks,
            store,
            session,
        };
        if !intent.started {
            return work.start(&intent);
        }
        let current = match work.read() {
            Ok(current) => current,
            Err(_) if reading_back => {
                self.note_replacement_readback(session, intent.attempt, true);
                return Ok(());
            }
            Err(error) => return Err(cloud_route_error(error)),
        };
        if current.is_none() && intent.discard.is_some() {
            return work.close_as(&intent, ReplacementOutcome::Discarded);
        }
        let Some(view) = current.filter(|view| ours(view, ks)) else {
            return work.close(&intent, false);
        };
        if let Some(discard) = &intent.discard {
            return work.discard(&intent, &view, discard);
        }
        let now = super::super::scheduler::session_recovery_now_ms();
        let head = fence(&view.container);
        if attempt(&view) != Some(intent.attempt) {
            if let Some(proof) = &intent.finish {
                return work.finish(&intent, &view, proof);
            }
            return work.close(&intent, false);
        }
        if store
            .session_cut_fence(session)
            .map_err(store_error)?
            .is_some()
            || store
                .session_cloud_writer_refusal(session)
                .map_err(store_error)?
                .is_some()
        {
            return Ok(());
        }
        let handoff = self.session_handoff_fence_for(session);
        let guard = handoff
            .lock()
            .map_err(|error| compare_again(&error.to_string()))?;
        let discarded = store
            .claim_replacement_discard(session, &intent, &head)
            .map_err(store_error)?;
        drop(guard);
        if let Some(discarded) = discarded {
            return work.discard(&discarded, &view, &head);
        }
        if self.upload_gate().hold(ks.account_id).is_some() {
            return Ok(());
        }
        if let Some(proof) = &intent.finish {
            return work.finish(&intent, &view, proof);
        }
        if intent.failure.is_some() {
            if !pacing::restart_due(now, intent.retry_at_ms) {
                return Ok(());
            }
            if self
                .still_waits_for_room(target, ks, store, session)
                .map_err(store_error)?
            {
                return Ok(());
            }
            let held = store
                .session_replacement_bytes(session)
                .map_err(store_error)?;
            if self
                .first_copy_fits(target, ks, store, session, held)
                .map_err(store_error)?
            {
                let mut next = intent.clone();
                next.started = false;
                next.start = head;
                next.previous_attempt = Some(intent.attempt);
                next.attempt = new_attempt()?;
                if store
                    .update_session_replacement(session, &intent, &next, true)
                    .map_err(store_error)?
                {
                    return work.start(&next);
                }
            }
            return Ok(());
        }
        if head.head.token_object_id.is_none()
            || store
                .writer_uploaded_through(session)
                .map_err(store_error)?
                .is_none_or(|seq| seq < intent.local_seq)
        {
            return Ok(());
        }
        let _phase = self.track_session_phase(session, crate::state::SessionPhase::Verifying);
        let stop = self.upload_stop(ks.account_id);
        let network_stop = std::sync::Arc::clone(&stop);
        let read_target = target.clone().for_container_work(move || {
            !super::super::background::verification_stopping() && network_stop.since().is_none()
        });
        let stopped =
            || super::super::background::verification_stopping() || stop.since().is_some();
        match super::readback::check(
            &read_target,
            ks,
            store,
            session,
            &head,
            intent.local_seq,
            &stopped,
        ) {
            Readback::Matches => {
                self.note_replacement_readback(session, intent.attempt, false);
                let mut next = intent.clone();
                next.finish = Some(head.clone());
                if store
                    .update_session_replacement(session, &intent, &next, false)
                    .map_err(store_error)?
                {
                    work.finish(&next, &view, &head)?;
                }
            }
            Readback::Deferred => {}
            Readback::NoAnswer => self.note_replacement_readback(session, intent.attempt, true),
            Readback::Differs(reason) => {
                self.note_replacement_readback(session, intent.attempt, false);
                let mut next = intent.clone();
                next.failure = Some(reason.clone());
                let delay = HOUR_MS * (1_u64 << intent.failures.min(5)).min(24);
                next.failures = intent.failures.saturating_add(1);
                next.retry_at_ms =
                    super::super::scheduler::session_recovery_now_ms().saturating_add(delay);
                if store
                    .update_session_replacement(session, &intent, &next, false)
                    .map_err(store_error)?
                {
                    tracing::warn!(session = %hex16(&session), detail = reason, "the cloud's new copy of a session did not pass read-back; keeping both copies");
                }
            }
        }
        Ok(())
    }
}
