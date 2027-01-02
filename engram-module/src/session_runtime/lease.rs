use crate::*;

#[cfg(test)]
thread_local! {
    /// Where tests collect history verification lines. Shared, so the
    /// verification jobs a tick starts write to the capture of the thread
    /// that started them.
    pub(crate) static HISTORY_VERIFICATION_LOG:
        std::cell::RefCell<Option<Arc<std::sync::Mutex<Vec<String>>>>> =
        const { std::cell::RefCell::new(None) };
}

/// How a session's uploaded history was checked before this computer writes to
/// it again.
#[derive(Clone, Copy)]
enum HistoryCheck {
    /// Only the newest state, which this computer uploaded itself.
    Newest,
    /// Everything, read from the cloud, for the given reason.
    Whole(&'static str),
}

fn log_history_verification(session_ref: [u8; 16], check: HistoryCheck) {
    let session = hex16(&session_ref);
    match check {
        HistoryCheck::Newest => tracing::debug!(
            session = %session,
            "a session's newest uploaded state matches this computer"
        ),
        HistoryCheck::Whole(reason) => tracing::info!(
            session = %session,
            detail = reason,
            "checking the whole uploaded history of a session"
        ),
    }
    #[cfg(test)]
    HISTORY_VERIFICATION_LOG.with(|log| {
        if let Some(lines) = log.borrow().as_ref() {
            let check = match check {
                HistoryCheck::Newest => "newest state".to_owned(),
                HistoryCheck::Whole(reason) => format!("whole history: {reason}"),
            };
            lines
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("session {session} checked {check}"));
        }
    });
}

/// Lets a test leave a store as a program did that didn't notice a missing head.
#[cfg(test)]
pub(crate) static KEEP_RECORDS_OF_MISSING_HEADS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(super) fn require_session_cloud(
    store: &engram_store::EngramStore,
    session: [u8; 16],
) -> Result<(), (String, String)> {
    if store
        .session_has_old_container(session)
        .map_err(store_error)?
    {
        return Err((
            "lease_unavailable".into(),
            "this chat is not continuing its cloud backup".into(),
        ));
    }
    Ok(())
}

pub(crate) fn now_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_micros() as u64)
        .unwrap_or(0)
}

pub(crate) fn local_root_set(
    store: &engram_store::EngramStore,
) -> Result<engram_core::roots::RootSet, (String, String)> {
    let mut live = Vec::new();
    for row in store.lease_states().map_err(store_error)? {
        if let Some(root) = store.session_root(row.session_ref).map_err(store_error)? {
            live.push(engram_core::roots::TokenRoot {
                session_ref: root.session_ref,
                token_hash: root.last_verified_token_hash,
                token_seq: root.token_seq,
            });
        }
    }
    if live.is_empty() {
        match store.root_set().map_err(store_error)? {
            Some(blob) => engram_core::roots::RootSet::decode(&blob).map_err(|_| {
                (
                    "roots_invalid".into(),
                    "persisted root set is invalid".into(),
                )
            }),
            None => Ok(engram_core::roots::RootSet::default()),
        }
    } else {
        Ok(engram_core::roots::RootSet {
            live,
            // Preserve the root-set wire shape; session retirement has no emitter.
            retired: Vec::new(),
        })
    }
}

impl EngramState {
    pub(crate) fn session_register(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session registration requires the module store".into(),
        ))?;
        if store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .is_some()
        {
            return Err((
                "already_registered".into(),
                "sessionRef is already present in the live or retired root store".into(),
            ));
        }
        let publication = "local_registered";
        store
            .put_lease_state(&engram_store::LeaseRow {
                session_ref,
                state: engram_store::LeaseState::Inactive,
                classification_term: Some(0),
                classification_token_hash: Some([0; 32]),
                classification_cloud_durable: Some(false),
                pub_ok: engram_store::LeasePubOk::QuotaBlocked,
                last_token_hash: Some([0; 32]),
                acquire_id: None,
                ack_through_seq: 0,
                renewal_deadline_unix_ms: None,
            })
            .map_err(store_error)?;
        Ok(
            json!({ "sessionRef": hex16(&session_ref), "registered": true, "publication": publication }),
        )
    }

    pub(crate) fn session_handoff(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session handoff requires the module store".into(),
        ))?;
        let store = store.enrollment_scope().map_err(store_error)?;
        self.session_handoff_in_store(params, &store)
    }

    pub(crate) fn session_handoff_in_store(
        &self,
        params: &serde_json::Value,
        store: &engram_store::EngramStore,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        require_session_cloud(store, session_ref)?;
        if !store
            .session_has_finished_cloud_copy(session_ref)
            .map_err(store_error)?
        {
            return Err((
                "handoff_not_covered".into(),
                "cloud token does not cover locally admitted records".into(),
            ));
        }
        let row = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or(("not_found".into(), "session has not been registered".into()))?;
        if !matches!(
            row.state,
            engram_store::LeaseState::Active
                | engram_store::LeaseState::Uncertain
                | engram_store::LeaseState::Handoff
                | engram_store::LeaseState::Ambiguous
        ) {
            return Err((
                "invalid_state".into(),
                "only an active or release-ambiguous holder may hand off".into(),
            ));
        }
        // A keystore or vault failure is passed through under its own code,
        // never read as a missing cloud target: the keys are only out of reach
        // for now, and the operator should retry rather than reconfigure.
        let (ks, target) = match (self.enrollment_checked()?, self.cloud_target(params)) {
            (Some(ks), Some(target)) => {
                ensure_worker_token_resyncing(&target, &ks, self.keystore.as_ref())
                    .map_err(|error| ("cloud_credential_failed".into(), format!("{error:?}")))?;
                (ks, target)
            }
            _ => {
                return Err((
                    "cloud_target_required".into(),
                    "session handoff must complete the cloud lease protocol".into(),
                ))
            }
        };
        let row = self.session_writer_lease_row_in_store(&target, &ks, session_ref, true, store)?;
        if !matches!(
            row.state,
            engram_store::LeaseState::Active
                | engram_store::LeaseState::Handoff
                | engram_store::LeaseState::Ambiguous
        ) {
            session::WriterOutcome::Deferred(session::WriterDeferral::LeaseNotActive(row.state))
                .require_upload()?;
        }
        if row.state == engram_store::LeaseState::Active {
            let status = target
                .session_status(ks.account_id, session_ref)
                .map_err(|error| ("session_status_failed".into(), format!("{error:?}")))?;
            let local_end = store
                .session_wal_watermark(session_ref)
                .map_err(store_error)?;
            let mut covered = read_session_coverage(store, &target, &ks, session_ref)
                .is_ok_and(|last_seq| last_seq >= local_end);
            let mut is_fold = status["lastCasWasFold"] == serde_json::Value::Bool(true);
            let mut previous_seq = status["tokenSeq"].as_u64().unwrap_or(0);
            let mut settlement_waits = 0;
            while !is_fold || !covered {
                // Drive the final fold now rather than refusing: handoff is the
                // one caller allowed to fold on demand because the released head
                // must carry a fold so the successor seeds from a complete
                // archive index.
                self.drive_session_writer_in_store(&target, &ks, session_ref, true, store)?
                    .require_upload()?;
                let refreshed = target
                    .session_status(ks.account_id, session_ref)
                    .map_err(|error| ("session_status_failed".into(), format!("{error:?}")))?;
                is_fold = refreshed["lastCasWasFold"] == serde_json::Value::Bool(true);
                covered = read_session_coverage(store, &target, &ks, session_ref)
                    .is_ok_and(|last_seq| last_seq >= local_end);
                let next_seq = refreshed["tokenSeq"].as_u64().unwrap_or(0);
                if next_seq <= previous_seq {
                    settlement_waits += 1;
                    if settlement_waits > 16
                        || read_fold_journal(store, session_ref)
                            .map_err(|e| ("writer_fold_failed".into(), e))?
                            .publications
                            .is_empty()
                    {
                        return Err((
                            "handoff_not_covered".into(),
                            "final fold made no publication progress".into(),
                        ));
                    }
                } else {
                    settlement_waits = 0;
                }
                previous_seq = next_seq;
            }
        }
        // Recheck coverage even on release retries. An earlier compaction
        // snapshot does not prove that subsequently admitted records reached
        // the cloud; releasing without them would abandon local data.
        //
        // Door admits do not take the upload lane this handoff holds, so a
        // record can still be admitted while the final fold uploads. Read the
        // cloud token's coverage first, without the fence: its last_seq only
        // grows, so an earlier read is the conservative one. Then take the
        // handoff fence, read the local WAL end and release while holding it,
        // so no admit lands between that read and the persisted Handoff state
        // (the store refuses admits once the lease is Handoff). A record that
        // was admitted before the read and is not covered makes this handoff
        // refuse with handoff_not_covered; the lease stays Active and the
        // writer uploads that record, so nothing is stranded.
        //
        // While this handoff holds the fence, a door admit for this session
        // waits for one `driver.release()` call. From `Active` that is a lease
        // read, the release request (its attempts and readback share a
        // 30-second budget, see `session_lease_mutation` in cloud.rs), and
        // after a failed send one more lease read; a retry from `Handoff` or
        // `Ambiguous` adds one reconciling lease read first. Each of those
        // requests carries the cloud client's request timeout, so the wait is
        // bounded by that one release step.
        // No upload or coverage pass runs while the fence is held.
        let covered_seq = read_session_coverage(store, &target, &ks, session_ref).ok();
        let fence = self.session_handoff_fence_for(session_ref);
        let _fence = fence.lock().unwrap_or_else(|error| {
            log_recovered_lock("session_handoff");
            fence.clear_poison();
            error.into_inner()
        });
        let local_end = store
            .session_wal_watermark(session_ref)
            .map_err(store_error)?;
        #[cfg(test)]
        handoff_fence_test_point();
        if !covered_seq.is_some_and(|last_seq| last_seq >= local_end) {
            return Err((
                "handoff_not_covered".into(),
                "cloud token does not cover locally admitted records".into(),
            ));
        }
        let transport = session::lease_driver::CloudLeaseTransport {
            target,
            account_id: ks.account_id,
            session_ref,
            holder: ks.device_pseudonym,
        };
        let mut driver = session::lease_driver::LeaseDriver::load(store, session_ref, transport)
            .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
        self.session_background
            .verification
            .cancel_waiting(session_ref);
        driver
            .release()
            .map_err(|error| ("handoff_failed".into(), format!("{error:?}")))?;
        let state = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or((
                "not_found".into(),
                "session disappeared during handoff".into(),
            ))?;
        Ok(json!({
            "sessionRef": hex16(&session_ref),
            "leaseState": state.state.as_str(),
            "finalFoldRequired": true,
        }))
    }

    pub(crate) fn session_force_take(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        if params.get("confirm") != Some(&serde_json::Value::Bool(true)) {
            return Err((
                "confirmation_required".into(),
                "session.force_take requires confirm:true".into(),
            ));
        }
        let session_ref = Self::session_ref(params)?;
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session force take requires the module store".into(),
        ))?;
        let unregistered = || ("not_found".into(), "session has not been registered".into());
        require_session_cloud(store, session_ref)?;
        let row = store.get_lease_state(session_ref).map_err(store_error)?;
        // A keystore or vault failure refuses under its own code. Falling
        // through to the local branch would record a takeover that never
        // reached the cloud and report it as merely pending.
        if let Some((ks, target)) = self.enrollment_checked()?.and_then(|ks| {
            self.cloud_worker_target(params, &ks, self.keystore.as_ref())
                .or_else(|| self.cloud_target(params))
                .map(|target| (ks, target))
        }) {
            // The door doesn't register a session that lives on another computer,
            // and this is how a person can still go on with it here.
            if row.is_none()
                && session::device_lease::read(&target, ks.account_id, session_ref)
                    .map_err(cloud_route_error)?
                    .1
                    .is_none()
            {
                return Err(unregistered());
            }
            // The explicit operator confirmation is the only path that sets
            // FORCE. The driver persists the takeover state and acquire id
            // before the signed account/session request is issued.
            let target_for_verify = target.clone();
            let transport = session::lease_driver::CloudLeaseTransport {
                target,
                account_id: ks.account_id,
                session_ref,
                holder: ks.device_pseudonym,
            };
            let mut driver =
                session::lease_driver::LeaseDriver::load(store, session_ref, transport)
                    .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
            let reply = driver
                .acquire_takeover(true)
                .map_err(|error| ("force_take_failed".into(), format!("{error:?}")))?;
            // The acquire lands in TAKEOVER_VERIFY; verification below is
            // what makes the lease ACTIVE and allows publication.
            self.complete_forced_takeover_verify(&target_for_verify, &ks, session_ref)?;
            let lease_state = store
                .get_lease_state(session_ref)
                .map_err(store_error)?
                .map(|row| row.state.as_str())
                .unwrap_or("takeover_verify");
            return Ok(
                json!({ "sessionRef": hex16(&session_ref), "leaseState": lease_state, "term": reply.term, "force": true }),
            );
        }
        let mut row = row.ok_or_else(unregistered)?;
        let expected = row.clone();
        row.state = engram_store::LeaseState::TakeoverVerify;
        let mut acquire_id = [0u8; 16];
        fill_random(&mut acquire_id)?;
        row.acquire_id = Some(acquire_id);
        if !store
            .compare_forced_lease_acquisition(&expected, &row)
            .map_err(store_error)?
        {
            return Err((
                "lease_acquiring".into(),
                "session lease changed before force take".into(),
            ));
        }
        Ok(
            json!({ "sessionRef": hex16(&session_ref), "leaseState": row.state.as_str(), "acquireId": hex16(&acquire_id), "force": true, "publication": "pending_cloud_takeover" }),
        )
    }

    /// Explicit operator repair for retirement evidence lost before the
    /// tombstone schema existed. The confirmation phrase and evidence source are
    /// persisted in the cause so this mutation remains attributable in the
    /// module-owned store. It deliberately leaves the generation allocator
    /// untouched.
    pub(crate) fn generation_retirement_backfill(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        const CONFIRMATION: &str = "BACKFILL RETIRED GENERATION EVIDENCE";
        let device_seq = params
            .get("deviceSeq")
            .and_then(serde_json::Value::as_u64)
            .ok_or(("invalid_request".into(), "deviceSeq is required".into()))?;
        let pub_id = params
            .get("pubId")
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_16)
            .ok_or((
                "invalid_request".into(),
                "pubId must be 32 lowercase or uppercase hexadecimal characters".into(),
            ))?;
        let commit_hash = params
            .get("commitHash")
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_32)
            .ok_or((
                "invalid_request".into(),
                "commitHash must be 64 lowercase or uppercase hexadecimal characters".into(),
            ))?;
        let evidence = params
            .get("evidence")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or((
                "invalid_request".into(),
                "evidence must identify the independent records supporting this backfill".into(),
            ))?;
        if params.get("confirm").and_then(serde_json::Value::as_str) != Some(CONFIRMATION) {
            return Err((
                "confirmation_required".into(),
                format!("confirm must exactly equal '{CONFIRMATION}'"),
            ));
        }
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "generation retirement backfill requires the module store".into(),
        ))?;
        let cause = format!("operator_backfill: {evidence}");
        store
            .backfill_generation_retirement(device_seq, pub_id, commit_hash, &cause)
            .map_err(store_error)?;
        tracing::warn!(
            generation_ref = device_seq,
            pub_id = %hex16(&pub_id),
            detail = %evidence,
            commit_hash = %hex32(&commit_hash),
            "a retired backup was recorded by hand"
        );
        Ok(json!({
            "deviceSeq": device_seq,
            "pubId": hex16(&pub_id),
            "commitHash": hex32(&commit_hash),
            "cause": cause,
            "generationWatermarkChanged": false,
        }))
    }

    pub(crate) fn session_park_repair(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        let retry = params
            .get("retryGeneration")
            .and_then(serde_json::Value::as_u64);
        let abandon = params
            .get("abandon")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        if retry.is_none() && !abandon {
            return Err((
                "invalid_request".into(),
                "provide retryGeneration or abandon:true".into(),
            ));
        }
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "park repair requires the module store".into(),
        ))?;
        require_session_cloud(store, session_ref)?;
        let mut row = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or(("not_found".into(), "session has not been registered".into()))?;
        if row.state != engram_store::LeaseState::Parked {
            return Err((
                "invalid_state".into(),
                "only PARKED sessions accept repair commands".into(),
            ));
        }
        if abandon && retry.is_none() {
            row.state = engram_store::LeaseState::Inactive;
            row.acquire_id = None;
            row.renewal_deadline_unix_ms = None;
            store.put_lease_state(&row).map_err(store_error)?;
            store
                .clear_session_authority_v3(session_ref)
                .map_err(store_error)?;
            return Ok(
                json!({"sessionRef":hex16(&session_ref),"leaseState":"inactive","retryGeneration":retry,"abandoned":true}),
            );
        }
        // As in handoff: a keystore or vault failure keeps its own code rather
        // than reading as a missing cloud target.
        let (ks, target) = match (self.enrollment_checked()?, self.cloud_target(params)) {
            (Some(ks), Some(target)) => {
                ensure_worker_token_resyncing(&target, &ks, self.keystore.as_ref())
                    .map_err(|error| ("cloud_credential_failed".into(), format!("{error:?}")))?;
                (ks, target)
            }
            _ => {
                return Err((
                    "cloud_target_required".into(),
                    "park repair must drive the session lease protocol".into(),
                ))
            }
        };
        let target_for_verify = target.clone();
        let transport = session::lease_driver::CloudLeaseTransport {
            target,
            account_id: ks.account_id,
            session_ref,
            holder: ks.device_pseudonym,
        };
        let mut driver = session::lease_driver::LeaseDriver::load(store, session_ref, transport)
            .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
        if retry.is_some() {
            driver
                .acquire_takeover(true)
                .map_err(|error| ("park_retry_failed".into(), format!("{error:?}")))?;
            self.complete_forced_takeover_verify(&target_for_verify, &ks, session_ref)?;
        } else {
            driver
                .operator_abandon()
                .map_err(|error| ("park_abandon_failed".into(), format!("{error:?}")))?;
        }
        row = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or((
                "not_found".into(),
                "session disappeared during repair".into(),
            ))?;
        Ok(
            json!({ "sessionRef": hex16(&session_ref), "leaseState": row.state.as_str(), "retryGeneration": retry, "abandoned": abandon }),
        )
    }

    pub(crate) fn session_fork_publish(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        let base = params
            .get("baseTokenHash")
            .and_then(serde_json::Value::as_str)
            .and_then(hex_to_32)
            .ok_or((
                "invalid_request".into(),
                "baseTokenHash must be 32-byte hex".into(),
            ))?;
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "fork publication requires the module store".into(),
        ))?;
        let nonce = store.fork_nonce(session_ref, base).map_err(store_error)?;
        let mut material = Vec::with_capacity(16 + 32 + 16 + 16);
        material.extend_from_slice(b"engram/v1/fork");
        material.extend_from_slice(&session_ref);
        material.extend_from_slice(&base);
        material.extend_from_slice(&nonce);
        let digest = blake3::hash(&material);
        let mut identity = [0u8; 16];
        identity.copy_from_slice(&digest.as_bytes()[..16]);
        let registered = true;
        let publication = "local_registered";
        store
            .initialize_lease_state(&engram_store::LeaseRow {
                session_ref: identity,
                state: engram_store::LeaseState::Inactive,
                classification_term: Some(0),
                classification_token_hash: Some(base),
                classification_cloud_durable: Some(false),
                pub_ok: engram_store::LeasePubOk::QuotaBlocked,
                last_token_hash: Some(base),
                acquire_id: None,
                ack_through_seq: 0,
                renewal_deadline_unix_ms: None,
            })
            .map_err(store_error)?;
        Ok(
            json!({ "sessionRef": hex16(&session_ref), "forkSessionRef": hex16(&identity), "forkNonce": hex16(&nonce), "registered": registered, "publication": publication }),
        )
    }

    pub(crate) fn verify_foreign_session(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
    ) -> Result<(), (String, String)> {
        if let Some(store) = self.store.as_ref() {
            let store = store.enrollment_scope().map_err(store_error)?;
            self.reconcile_replacement_before_verify(target, ks, &store, session_ref)?;
        }
        let cache = session_door::read_cache(self, ks, session_ref)?;
        if read_current_session_token_cached(
            target,
            ks,
            session_ref,
            Some(&cache),
            ObjectReadCaller::LeaseVerify,
        )
        .map_err(|e| ("unavailable".into(), e))?
        .is_some()
        {
            let status = target
                .session_status(ks.account_id, session_ref)
                .map_err(cloud_route_error)?;
            verified_session_headers_cached(
                target,
                ks,
                session_ref,
                &status,
                None,
                Some(&cache),
                ObjectReadCaller::LeaseVerify,
            )
            .map_err(|e| ("unavailable".into(), e))?;
        }
        Ok(())
    }

    /// Run after every successful acquire: verify the cloud head (or accept
    /// an empty session), then check publication headroom. The lease only
    /// becomes ACTIVE — and the writer gate only opens — when both succeed;
    /// verification failure parks the lease. See `SESSION_WRITER_CONTRACT.md`.
    pub(crate) fn complete_takeover_verify(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
    ) -> Result<(), (String, String)> {
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "takeover verification requires the module store".into(),
        ))?;
        let store = store.enrollment_scope().map_err(store_error)?;
        self.complete_takeover_verify_in_store(target, ks, session_ref, &store)
    }

    pub(crate) fn complete_takeover_verify_in_store(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        store: &engram_store::EngramStore,
    ) -> Result<(), (String, String)> {
        crate::state::with_session_history(store, session_ref, |store| {
            self.complete_takeover_verify_at(target, ks, session_ref, store)
        })
    }

    fn complete_takeover_verify_at(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        store: &engram_store::EngramStore,
    ) -> Result<(), (String, String)> {
        // Reads the whole history unless a receipt says it was read already.
        // The store deletes a receipt when another computer took the lease or
        // when this computer gave the conversation away. A fresh acquisition
        // reuses only a receipt whose head this device signed. Recovery and an
        // idle wake continue a lease of this device, so they may also reuse one
        // whose head another device signed.
        let own_receipt = store
            .session_history_receipt(session_ref)
            .map_err(store_error)?
            .is_some_and(|receipt| receipt.device == ks.device_pseudonym);
        if own_receipt {
            self.verify_takeover_with_receipt(target, ks, session_ref, store)
        } else {
            self.verify_takeover(target, ks, session_ref, store, false)
        }
    }

    fn complete_forced_takeover_verify(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
    ) -> Result<(), (String, String)> {
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "takeover verification requires the module store".into(),
        ))?;
        let store = store.enrollment_scope().map_err(store_error)?;
        crate::state::with_session_history(&store, session_ref, |store| {
            self.verify_takeover(target, ks, session_ref, store, false)
        })
    }

    pub(crate) fn complete_recovery_verify(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        store: &engram_store::EngramStore,
    ) -> Result<(), (String, String)> {
        let store = store.enrollment_scope().map_err(store_error)?;
        crate::state::with_session_history(&store, session_ref, |store| {
            self.verify_takeover_with_receipt(target, ks, session_ref, store)
        })
    }

    pub(crate) fn complete_idle_wake_verify(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        store: &engram_store::EngramStore,
    ) -> Result<(), (String, String)> {
        let store = store.enrollment_scope().map_err(store_error)?;
        crate::state::with_session_history(&store, session_ref, |store| {
            self.verify_takeover_with_receipt(target, ks, session_ref, store)
        })
    }

    fn verify_takeover_with_receipt(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        store: &engram_store::EngramStore,
    ) -> Result<(), (String, String)> {
        match self.verify_takeover(target, ks, session_ref, store, true) {
            Err((code, _)) if code == "takeover_history_receipt_changed" => {
                // This computer's confirmed CAS can install a newer, equally
                // trustworthy receipt while activation is in flight. Read that
                // proof once more; a missing proof replays inside this attempt,
                // and a second change gets one bounded full-walk fallback.
                match self.verify_takeover(target, ks, session_ref, store, true) {
                    Err((code, _)) if code == "takeover_history_receipt_changed" => self
                        .verify_takeover_with_full_walk_reason(
                            target,
                            ks,
                            session_ref,
                            store,
                            false,
                            "local history proof changed again before activation",
                        ),
                    result => result,
                }
            }
            result => result,
        }
    }

    fn verify_takeover(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        store: &engram_store::EngramStore,
        allow_exact: bool,
    ) -> Result<(), (String, String)> {
        self.verify_takeover_with_full_walk_reason(
            target,
            ks,
            session_ref,
            store,
            allow_exact,
            "full verification required for this acquisition",
        )
    }

    /// The bound container has no head. If one is recorded here, another
    /// computer discarded the conversation and removed its container, or this
    /// store is an old copy from before that. The records would keep every later
    /// upload from being confirmed, so drop them and start over with what is
    /// kept here. Called with the session's upload lane held.
    pub(super) fn forget_missing_cloud_copy(
        &self,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        store: &engram_store::EngramStore,
        status: &serde_json::Value,
    ) -> Result<(), (String, String)> {
        let record = store
            .session_cloud_record(session_ref)
            .map_err(store_error)?;
        // A takeover that stopped has stored only the signed state so far.
        let described = record.confirmed.is_some()
            || store
                .session_confirmed_state(session_ref)
                .map_err(store_error)?
                .is_some();
        if !described {
            return Ok(());
        }
        #[cfg(test)]
        if KEEP_RECORDS_OF_MISSING_HEADS.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        let bound_here = status["holder"].as_str().and_then(hex_to_16) == Some(ks.device_pseudonym)
            && status["unexpired"] == true
            && status["tokenSeq"] == 0
            && status["handoffTo"].is_null();
        let lost = if bound_here {
            store
                .forget_missing_cloud_copy(&record)
                .map_err(store_error)?
        } else {
            None
        };
        match lost {
            Some(0) => tracing::info!(
                session = %hex16(&session_ref),
                "the cloud has no copy of a session any more; what is kept here is uploaded again"
            ),
            Some(lost_bytes) => tracing::warn!(
                session = %hex16(&session_ref),
                lost_bytes,
                "the cloud lost a session, and this computer no longer has all of it either; the \
                 rest is uploaded again"
            ),
            None => {}
        }
        SESSION_WRITER_WAKE.notify_one();
        Err((
            "lease_acquiring".into(),
            "the cloud has no head for a session that was uploaded before; binding it again".into(),
        ))
    }

    fn verify_takeover_with_full_walk_reason(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        store: &engram_store::EngramStore,
        allow_exact: bool,
        full_walk_reason: &'static str,
    ) -> Result<(), (String, String)> {
        // A completed acquisition can expire while verification is pending.
        // Check authority before importing anything, even for an empty session
        // or a head whose protected union already matches the local binding.
        {
            let _lease = session_door::VERIFY_LEASE_LANE
                .lock()
                .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
            let transport = session::lease_driver::CloudLeaseTransport {
                target: target.clone(),
                account_id: ks.account_id,
                session_ref,
                holder: ks.device_pseudonym,
            };
            let mut driver =
                session::lease_driver::LeaseDriver::load(store, session_ref, transport)
                    .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
            driver
                .require_process_binding()
                .map_err(|error| ("lease_acquiring".into(), error.to_string()))?;
            if !driver
                .takeover_lease_is_live()
                .map_err(|error| ("takeover_verification_failed".into(), format!("{error:?}")))?
            {
                return Err((
                    "takeover_verification_failed".into(),
                    "the acquired lease lapsed before takeover verification".into(),
                ));
            }
        }
        let _walk_phase;
        self.reconcile_replacement_before_verify(target, ks, store, session_ref)?;
        let cache = session_door::read_cache(self, ks, session_ref)?;
        let mut expected_head = None;
        let mut extension = None;
        let mut history_receipt = None;
        let mut exact_receipt = None;
        let mut cloud_ends = std::collections::BTreeMap::new();
        let mut checked = read_verified_session_head(
            target,
            ks,
            session_ref,
            allow_exact.then_some(store),
            Some(&cache),
            ObjectReadCaller::LeaseVerify,
        );
        let mut tail_snapshot = serde_json::Value::Null;
        let mut tail_records = Vec::new();
        let mut tail_ends = None;
        let mut own_tail = false;
        if let Ok(checked) = &mut checked {
            if let Some(tail) =
                super::session_tail::recover(target, ks, store, session_ref, checked, &cache)
                    .map_err(|error| {
                        let code = if matches!(error, super::session_tail::TailReadError::Fork(_)) {
                            "takeover_verification_failed"
                        } else {
                            "lease_acquiring"
                        };
                        (code.into(), error.to_string())
                    })?
            {
                own_tail = tail.from_own_note;
                tail_ends = Some(tail.stream_ends);
                tail_records = tail
                    .records
                    .into_iter()
                    .map(|(seq, record)| {
                        session::records::encode(&record).map(|bytes| (seq, bytes))
                    })
                    .collect::<Result<_, _>>()
                    .map_err(|error| ("lease_acquiring".into(), error))?;
            }
            tail_snapshot.clone_from(&checked.status["tail"]);
        }
        let verified = match checked {
            Ok(VerifiedSessionHead {
                status,
                token: None,
                ..
            }) => {
                self.forget_missing_cloud_copy(ks, session_ref, store, &status)?;
                // An empty session has no existing cloud token or records to
                // verify.
                true
            }
            Ok(VerifiedSessionHead {
                status,
                token: Some((blob, token)),
                ancestry,
            }) => {
                // The read above has checked who signed the token.
                if token.body.session_ref == session_ref {
                    let ancestry_status = target
                        .session_status(ks.account_id, session_ref)
                        .map_err(cloud_route_error)?;
                    // Keep the fresh lease snapshot, but do not walk the
                    // same authenticated head again when the lease changes.
                    if [
                        "tokenSeq",
                        "currentObjectId",
                        "currentBlobB3",
                        "currentHeaderHash",
                    ]
                    .into_iter()
                    .any(|field| status[field] != ancestry_status[field])
                        || status["tail"] != ancestry_status["tail"]
                    {
                        return Err((
                            "takeover_verification_failed".into(),
                            "cloud head changed during takeover verification".into(),
                        ));
                    }
                    #[cfg(test)]
                    TAKEOVER_VERIFY_BEFORE_IMPORT.with(|hook| {
                        if let Some(hook) = hook.borrow_mut().as_mut() {
                            hook();
                        }
                    });
                    let known_container = self.require_known_container(
                        ks,
                        store,
                        session_ref,
                        &ancestry_status,
                        (&blob, &token, &ancestry),
                    )?;
                    let identity = (token.body.token_seq, blob.object_id, blob.object_b3());
                    let expected = super::container_replacement::head_in_status(&ancestry_status)
                        .ok_or_else(|| {
                        (
                            "lease_acquiring".into(),
                            "waiting for the exact head's prefix proof".into(),
                        )
                    })?;
                    let proofs = session::lease_driver::prefix::for_verified_head(
                        target,
                        ks,
                        store,
                        session_ref,
                        &blob,
                        &expected,
                    )
                    .map_err(|error| match error {
                        session::lease_driver::prefix::HeadNoteError::Store(error) => {
                            store_error(error)
                        }
                        session::lease_driver::prefix::HeadNoteError::Unavailable => (
                            "lease_acquiring".into(),
                            "waiting for the exact head's prefix proof".into(),
                        ),
                    })?;
                    let mut fence =
                        TakeoverImportFence::new(store, target, ks, session_ref, Some(identity));
                    let mut before_write = |force| {
                        fence.check(force)?;
                        if force
                            && fence
                                .status
                                .as_ref()
                                .is_some_and(|status| status["tail"] != tail_snapshot)
                        {
                            return Err((
                                "lease_acquiring".into(),
                                "the cloud tail changed during verification".into(),
                            ));
                        }
                        #[cfg(test)]
                        TAKEOVER_VERIFY_WRITE_AUTHORITY.with(|hook| {
                            if let Some(hook) = hook.borrow_mut().as_mut() {
                                hook();
                            }
                        });
                        Ok(force.then(|| fence.status.clone().unwrap()))
                    };
                    let head = history_head(target, ks, &blob, &token, &ancestry_status);
                    let exact = if allow_exact {
                        head.clone().and_then(|head| {
                            exact_history_extension(store, target, ks, &token, &cache, head)
                        })
                    } else {
                        Err(full_walk_reason)
                    };
                    extension = match exact {
                        Ok(extension) => {
                            if let Ok(mut head) = head.clone() {
                                head.streams.clone_from(&extension.streams);
                                exact_receipt = Some(head);
                            }
                            Some(extension)
                        }
                        Err(reason) => {
                            _walk_phase = self.track_session_phase(
                                session_ref,
                                crate::state::SessionPhase::Verifying,
                            );
                            log_history_verification(session_ref, HistoryCheck::Whole(reason));
                            let compared = verify_local_session_extension(
                                store,
                                target,
                                ks,
                                session_ref,
                                &token,
                                &cache,
                            )?;
                            // A computer that never wrote here, or stopped while
                            // it brought the conversation in, can only tell another
                            // container by floors or ends that went down.
                            if !known_container
                                && !store
                                    .continues_confirmed_state(
                                        session_ref,
                                        compared.cloud.state.as_ref(),
                                    )
                                    .map_err(store_error)?
                            {
                                return Err(self.forget_replaced_cloud_copy(
                                    ks,
                                    store,
                                    session_ref,
                                    &ancestry_status,
                                )?);
                            }
                            cloud_ends = compared
                                .cloud
                                .streams
                                .iter()
                                .map(|stream| (stream.label.clone(), stream.end))
                                .collect();
                            if own_tail {
                                // The note only needs offsets for changed
                                // streams; copy comparison needs them all.
                                if let Some(ends) = &mut tail_ends {
                                    for (stream, &end) in &cloud_ends {
                                        let current = ends.entry(stream.clone()).or_default();
                                        *current = (*current).max(end);
                                    }
                                }
                            }
                            if let Some(state) = compared.cloud.state.as_ref() {
                                self.settle_copies(
                                    target,
                                    ks,
                                    store,
                                    session_ref,
                                    &engram_store::ComparedCloudCopy {
                                        token_object_id: blob.object_id,
                                        last_seq: compared.cloud.last_seq,
                                        state,
                                        ends: tail_ends.as_ref().unwrap_or(&cloud_ends),
                                        proofs: &proofs,
                                    },
                                    compared.behind,
                                    &tail_records,
                                    &mut before_write,
                                    |before_write| {
                                        import_above_local_history(
                                            store,
                                            target,
                                            ks,
                                            session_ref,
                                            &token,
                                            &cache,
                                            before_write,
                                        )
                                    },
                                )?;
                            }
                            let verified = (!compared.behind).then_some(compared.cloud);
                            if let (Ok(mut head), Some(verified)) =
                                (head.clone(), verified.as_ref())
                            {
                                head.streams.clone_from(&verified.streams);
                                history_receipt = Some(head);
                            }
                            verified
                        }
                    };
                    if extension.is_some() {
                        save_takeover_binding(
                            store,
                            target,
                            ks,
                            session_ref,
                            (&blob, &token),
                            &cache,
                            &mut before_write,
                        )?;
                    } else {
                        import_verified_session_head(
                            store,
                            target,
                            ks,
                            session_ref,
                            (&blob, &token),
                            &cloud_ends,
                            &cache,
                            &mut before_write,
                        )?;
                        // Every record of the head has now been compared with
                        // the local log or written to it, so what the local
                        // index says about them is the proof. Without it, each
                        // writer pass would read all signed headers again
                        // until the next start.
                        let streams = store
                            .session_history_streams(session_ref, token.body.last_seq)
                            .map_err(store_error)?;
                        if let (Ok(mut head), Some(streams)) = (head, streams) {
                            head.streams = streams;
                            history_receipt = Some(head);
                        }
                    }
                    expected_head = Some(identity);
                    true
                } else {
                    false
                }
            }
            // A head that is missing, malformed or fails authentication is
            // a verification FAILURE (fail closed). A failed cloud read, or an
            // account history that doesn't reach the state the head names, is
            // not evidence about the head: the lease stays in
            // TakeoverVerify and the next attempt verifies again.
            Err(TokenReadError::Unavailable(reason)) => {
                return Err(("cloud_unreachable".into(), reason));
            }
            Err(TokenReadError::Untrusted(_) | TokenReadError::Gone(_)) => false,
        };
        if !verified {
            let _lease = session_door::VERIFY_LEASE_LANE
                .lock()
                .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
            let transport = session::lease_driver::CloudLeaseTransport {
                target: target.clone(),
                account_id: ks.account_id,
                session_ref,
                holder: ks.device_pseudonym,
            };
            let mut driver =
                session::lease_driver::LeaseDriver::load(store, session_ref, transport)
                    .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
            driver
                .takeover_failed()
                .map_err(|error| ("takeover_park_failed".into(), format!("{error:?}")))?;
            self.session_lane_for(session_ref)
                .note_parked(ks.control_head);
            return Err((
                "takeover_verification_failed".into(),
                "the cloud head did not verify against the account's history; the lease is parked"
                    .into(),
            ));
        }
        // Publication axis: quota headroom from the account state. The DO
        // enforces authoritatively at reserve time; this merely opens the
        // client-side gate.
        let state = target
            .get_state(&ks.account_id)
            .map_err(|error| ("cloud_unreachable".into(), format!("{error:?}")))?;
        let used = state["used_bytes"].as_u64().ok_or((
            "cloud_state_invalid".into(),
            "account state omitted used_bytes".into(),
        ))?;
        let quota = state["quota_bytes"].as_u64().ok_or((
            "cloud_state_invalid".into(),
            "account state omitted quota_bytes".into(),
        ))?;
        let mut fence = TakeoverImportFence::new(store, target, ks, session_ref, expected_head);
        fence.check(true)?;
        cache
            .clear()
            .map_err(|error| ("takeover_verification_failed".into(), error))?;
        // Reading cloud history can outlive a grant. Reuse
        // the verified head, but re-fence it under fresh authority before
        // opening admission; reacquisition must not restart the history walk.
        #[cfg(test)]
        TAKEOVER_VERIFY_BEFORE_ACTIVATE.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook();
            }
        });
        fence.check(true)?;
        if fence
            .status
            .as_ref()
            .is_some_and(|status| status["tail"] != tail_snapshot)
        {
            return Err((
                "lease_acquiring".into(),
                "the cloud tail changed during verification".into(),
            ));
        }
        let _lease = session_door::VERIFY_LEASE_LANE
            .lock()
            .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
        let transport = session::lease_driver::CloudLeaseTransport {
            target: target.clone(),
            account_id: ks.account_id,
            session_ref,
            holder: ks.device_pseudonym,
        };
        let mut driver = session::lease_driver::LeaseDriver::load(store, session_ref, transport)
            .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
        driver
            .require_process_binding()
            .map_err(|error| ("lease_acquiring".into(), error.to_string()))?;
        // Import may take most of a lease's lifetime. Do not
        // open admission if that term expired while verification was running.
        if !driver
            .takeover_lease_is_live()
            .map_err(|error| ("takeover_verification_failed".into(), format!("{error:?}")))?
        {
            return Err((
                "takeover_verification_failed".into(),
                "the acquired lease lapsed during takeover verification".into(),
            ));
        }
        let term = fence.checked.expect("authority checked above").0;
        // A verification job that outlived the module's shutdown must not
        // open admission for a process that is going away.
        if crate::session_runtime::background::verification_stopping() {
            return Err((
                "lease_acquiring".into(),
                "verification stopped: the module is shutting down".into(),
            ));
        }
        let publication = if used < quota {
            engram_store::LeasePubOk::Ok
        } else {
            engram_store::LeasePubOk::QuotaBlocked
        };
        let history = exact_receipt
            .as_ref()
            .map(engram_store::TakeoverHistory::Exact)
            .or_else(|| {
                history_receipt
                    .as_ref()
                    .map(engram_store::TakeoverHistory::Replayed)
            });
        #[cfg(test)]
        TAKEOVER_VERIFY_BEFORE_HISTORY_CHECK.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook();
            }
        });
        let activated = store
            .finish_verified_takeover_with_tail(
                session_ref,
                term,
                extension.as_ref().and_then(|e| e.state.as_ref()),
                extension.as_ref().map(|e| e.last_seq),
                publication,
                history,
                &tail_records,
            )
            .map_err(store_error)?;
        if !activated {
            return Err((
                "takeover_history_receipt_changed".into(),
                "local history proof changed before activation".into(),
            ));
        }
        if let Some(status) = fence.status.as_ref() {
            if let (Some(head), Some(generation), Ok(tail)) = (
                super::container_replacement::head_in_status(status),
                status["bindGen"].as_u64(),
                serde_json::from_value(tail_snapshot.clone()),
            ) {
                target
                    .session_runtime(ks.account_id)
                    .map_err(cloud_route_error)?
                    .lock()
                    .expect("device lease")
                    .set_journal_binding(
                        session_ref,
                        term,
                        generation,
                        session::device_lease::JournalBinding {
                            head,
                            tail,
                            header_interval: status["headerInterval"]
                                .as_array()
                                .map_or(0, Vec::len),
                        },
                    );
            }
        }
        if let Some(object) = tail_snapshot["object"]["object_id"]
            .as_str()
            .and_then(hex_to_16)
        {
            if own_tail {
                store
                    .confirm_session_cloud_tail(
                        session_ref,
                        object,
                        session::device_lease::instance_id(),
                    )
                    .map_err(store_error)?;
            } else {
                // A verified import has no local admission clock for these
                // records. Publish them as an ordinary save rather than
                // guessing how long the old writer left them outside a head.
                let _lock = FOLD_RECOVERY_LANE
                    .lock()
                    .map_err(|error| ("writer_fold_failed".into(), error.to_string()))?;
                let mut journal = read_fold_journal(store, session_ref)
                    .map_err(|error| ("writer_fold_failed".into(), error))?;
                journal.start_container_clock(
                    0,
                    store
                        .session_wal_watermark(session_ref)
                        .map_err(store_error)?,
                );
                write_fold_journal(store, session_ref, &journal)
                    .map_err(|error| ("writer_fold_failed".into(), error))?;
            }
            let generation = fence
                .status
                .as_ref()
                .and_then(|status| status["bindGen"].as_u64())
                .ok_or_else(|| {
                    (
                        "lease_acquiring".into(),
                        "the tail binding generation is unknown".into(),
                    )
                })?;
            target
                .session_runtime(ks.account_id)
                .map_err(cloud_route_error)?
                .lock()
                .expect("device lease")
                .set_verified_tail(
                    session_ref,
                    term,
                    generation,
                    Some(engram_core::cloud::v3::session::Hex(object)),
                );
        }
        if exact_receipt.is_some() {
            log_history_verification(session_ref, HistoryCheck::Newest);
        }
        if let Ok(mut progress) = self.session_progress_health.lock() {
            progress.previous_lease_waits.remove(&session_ref);
            progress.renewal_errors.remove(&session_ref);
            progress.recovery_retries.remove(&session_ref);
            progress.held_elsewhere.remove(&session_ref);
            progress.waiting_for_worker.remove(&session_ref);
            progress.waiting_for_room.remove(&session_ref);
        }
        Ok(())
    }
}
