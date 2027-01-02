use crate::*;

#[derive(Clone, Copy)]
pub(crate) enum SessionBackupBlocker {
    WriterDeferred,
    RenewalOverdue,
    ReplacementReadback,
    /// The history failed its check, and it isn't due for another one.
    Parked,
}

#[derive(Default, Clone)]
pub(crate) struct SessionBackupStatus {
    pub(crate) lease_read_failed: bool,
    pub(crate) blocked: std::collections::BTreeMap<[u8; 16], SessionBackupBlocker>,
    pub(crate) held_elsewhere: std::collections::BTreeSet<[u8; 16]>,
    pub(crate) not_backed_up: std::collections::BTreeMap<[u8; 16], bool>,
    /// Some conversation from here has records that aren't uploaded yet.
    pub(crate) uploads_waiting: bool,
}

pub(crate) fn has_records_to_upload(store: &engram_store::EngramStore, session: [u8; 16]) -> bool {
    store.session_wal_watermark(session).unwrap_or(0)
        > store
            .writer_uploaded_through(session)
            .ok()
            .flatten()
            .unwrap_or(0)
}

const STALE_CAS_CONTEXT: &str = "stale_cas_context";

/// Runs after a pass over the named session has uploaded, before it decides
/// whether records are left.
/// Not thread-local, because the scheduler runs its passes on other threads.
#[cfg(test)]
pub(crate) static BEFORE_PASS_ENDS: std::sync::Mutex<Option<([u8; 16], BeforePassEnds)>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
pub(crate) type BeforePassEnds = Box<dyn FnMut(&EngramState) + Send>;

#[cfg(test)]
thread_local! {
    /// Runs in a scheduled pass after the signed read that establishes a
    /// foreign takeover and before the loss is recorded, so a test can change
    /// the lease row in between.
    pub(crate) static BEFORE_FOREIGN_LOSS_RECORD: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

fn update_writer_retry(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
    retry: Option<WriterRetry>,
) -> Result<(), String> {
    let _guard = FOLD_RECOVERY_LANE
        .lock()
        .map_err(|error| error.to_string())?;
    let mut journal = read_fold_journal(store, session_ref)?;
    journal.writer_retry = retry;
    write_fold_journal(store, session_ref, &journal)
}

pub(crate) fn session_upload_error(
    error: session::writer::UploadError,
    fallback: &str,
) -> (String, String) {
    match error {
        session::writer::UploadError::DeviceLeaseNotActive
        | session::writer::UploadError::DeviceLeaseOtherInstance
        | session::writer::UploadError::ContainerNotBound => {
            ("lease_acquiring".into(), format!("{error:?}"))
        }
        session::writer::UploadError::TakenOver => (
            "lease_held_elsewhere".into(),
            "TakeoverVerify required".into(),
        ),
        session::writer::UploadError::ContainerHandedOff => (
            "container_handed_off".into(),
            "container was handed off".into(),
        ),
        error if error.stale_cas_context() => (
            STALE_CAS_CONTEXT.into(),
            "signed session CAS used stale account context".into(),
        ),
        session::writer::UploadError::IndexExpired => (
            "unavailable".into(),
            "session index expired before publication".into(),
        ),
        session::writer::UploadError::InvalidInput(_) => {
            ("unavailable".into(), "writer_defect: invalid_input".into())
        }
        defect if defect.writer_defect() => {
            // The same session runs into the same defect on every pass.
            static LIMIT: crate::LogLimit = crate::LogLimit::new();
            if LIMIT.allow() {
                tracing::error!(error = ?defect, "a session upload stopped on an internal error");
            }
            ("unavailable".into(), format!("writer_defect: {defect:?}"))
        }
        session::writer::UploadError::StorageCeiling => (
            engram_core::cloud::rows::STORAGE_CEILING_EXCEEDED.into(),
            engram_core::cloud::rows::STORAGE_CEILING_MESSAGE.into(),
        ),
        session::writer::UploadError::BackupWipePending => (
            BACKUP_WIPE_PENDING_CODE.into(),
            BACKUP_WIPE_PENDING_SESSION_DETAIL.into(),
        ),
        session::writer::UploadError::CreditExhausted(detail) => {
            (crate::backup_app::credit::PAUSED.into(), detail.sentence())
        }
        session::writer::UploadError::SteppedAside => (
            crate::backup_app::STEPPED_ASIDE_CODE.into(),
            "the upload stopped and goes on later".into(),
        ),
        other => (fallback.into(), format!("{other:?}")),
    }
}

/// The code a session writer pass or publish returns while it waits for a
/// backup wipe to finish.
pub(crate) const BACKUP_WIPE_PENDING_CODE: &str = "backup_wipe_pending";

pub(crate) const BACKUP_WIPE_PENDING_SESSION_DETAIL: &str = "a backup wipe is not finished; session records stay in the local log and upload after engram.backup_wipe completes";

pub(crate) fn session_writer_stop_code(message: &str) -> &'static str {
    if message.starts_with("writer_defect:") {
        return "unavailable";
    }
    "session_history_unrepairable"
}

/// True when a tail prepared by an earlier pass has no saved upload receipt.
/// Such a tail may already be held by an open claim batch, and the edge may
/// even have stored it before a crash lost the reply. The pass then claims
/// exactly those tails again, which replays that batch, and prepares newer
/// records only once they are confirmed or cleared: adding a tail would make a
/// different batch, and the account refuses a batch that claims an object an
/// open batch holds (`ObjectExists`). Once the old batch has expired, the
/// replay answers `ClaimExpired`, which clears these tails so that the next
/// pass seals the same records again under fresh object ids.
fn unconfirmed_prepared_tails(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
    head_last_seq: u64,
) -> Result<bool, (String, String)> {
    let receipts = store
        .session_upload_receipts_v3(session_ref)
        .map_err(store_error)?;
    Ok(store
        .completed_tail_uploads(session_ref)
        .map_err(store_error)?
        .iter()
        .any(|row| {
            row.claim.last_seq > head_last_seq
                && !receipts
                    .iter()
                    .any(|proof| proof.object_id.0 == row.claim.object_id)
        }))
}

/// Whether a pass ended because uploads wait. Nothing failed then, and the next
/// pass goes on where this one stopped.
pub(crate) fn session_uploads_wait(code: &str) -> bool {
    matches!(
        code,
        crate::backup_app::credit::PAUSED
            | crate::backup_app::STEPPED_ASIDE_CODE
            | engram_store::SESSION_HISTORY_CHANGED
    )
}

pub(crate) fn session_writer_error(
    error: session::writer::WriterError,
    fallback: &str,
) -> (String, String) {
    match error {
        session::writer::WriterError::Upload(error) => session_upload_error(error, fallback),
        session::writer::WriterError::Backpressure(delay) => {
            ("batch_floor".into(), delay.to_string())
        }
        other => (fallback.into(), other.to_string()),
    }
}

pub(crate) fn session_fold_error(error: session::state::FoldError) -> (String, String) {
    match error {
        session::state::FoldError::Invalid(error) => ("writer_fold_failed".into(), error),
    }
}

pub(crate) fn session_mutation(
    state: &EngramState,
    method: &str,
    params: &serde_json::Value,
) -> Result<serde_json::Value, (String, String)> {
    // Cloud replay is read-only and must not wait for a slow upload or handoff.
    if method == SESSION_READ_OP {
        return state.session_read(params);
    }
    let lane = state.session_lane_for(EngramState::session_ref(params)?);
    let _guard = lane.lock().unwrap_or_else(|error| {
        log_recovered_lock("session_upload");
        lane.clear_poison();
        error.into_inner()
    });
    match method {
        SESSION_ADMIT_OP => state.session_admit(params),
        SESSION_READ_OP => state.session_read(params),
        SESSION_STOP_EVAL_OP => state.session_stop_eval(params),
        SESSION_SEED_FENCE_OP => state.session_seed_fence(params),
        SESSION_REGISTER_OP => state.session_register(params),
        SESSION_HANDOFF_OP => state.session_handoff(params),
        SESSION_FORCE_TAKE_OP => state.session_force_take(params),
        SESSION_PARK_REPAIR_OP => state.session_park_repair(params),
        SESSION_FORK_PUBLISH_OP => state.session_fork_publish(params),
        _ => Err(("unknown_method".into(), "unknown session mutation".into())),
    }
}

impl EngramState {
    pub(crate) fn session_writer_lease_row_in_store(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        resolve_uncertain: bool,
        store: &engram_store::EngramStore,
    ) -> Result<engram_store::LeaseRow, (String, String)> {
        super::lease::require_session_cloud(store, session_ref)?;
        let mut row = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or(("not_found".into(), "session has not been registered".into()))?;
        if resolve_uncertain && row.state == engram_store::LeaseState::Uncertain {
            // A renewal reply timeout is not proof that the holder lost its
            // lease. Final publication must read it back before refusing; the
            // driver only resends when signed readback proves that is safe.
            let transport = session::lease_driver::CloudLeaseTransport {
                target: target.clone(),
                account_id: ks.account_id,
                session_ref,
                holder: ks.device_pseudonym,
            };
            let mut driver =
                session::lease_driver::LeaseDriver::load(store, session_ref, transport)
                    .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
            match driver.resume_renewal(session_wall_now_ms()) {
                Ok(_)
                | Err(session::lease_driver::DriverError::Transport(_))
                | Err(session::lease_driver::DriverError::LeaseRowChanged)
                | Err(session::lease_driver::DriverError::AdmissionRefused(_)) => {}
                Err(error) => return Err(("lease_driver_failed".into(), format!("{error:?}"))),
            }
            // Failed readback may leave Uncertain or prove LocalOnly. Use the
            // persisted state so refusal still names the actual lease state.
            row = store
                .get_lease_state(session_ref)
                .map_err(store_error)?
                .ok_or(("not_found".into(), "session has not been registered".into()))?;
        }
        Ok(row)
    }

    /// `force_fold` drives a final fold CAS even when no new tail bytes are
    /// pending — the handoff path requires the LAST CAS to be a fold, and
    /// waiting for the fold triggers would strand an idle handoff forever.
    pub(crate) fn drive_session_writer(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        force_fold: bool,
    ) -> Result<session::WriterOutcome, (String, String)> {
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session writer requires the module store".into(),
        ))?;
        let store = store.enrollment_scope().map_err(store_error)?;
        self.drive_session_writer_in_store(target, ks, session_ref, force_fold, &store)
    }

    pub(crate) fn drive_session_writer_in_store(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        force_fold: bool,
        store: &engram_store::EngramStore,
    ) -> Result<session::WriterOutcome, (String, String)> {
        // A foreground request may finish while automatic uploads wait, but
        // it cannot keep sending records to an account this computer has left.
        let target = target
            .clone()
            .with_default_upload_stop(|| self.account_change_upload_stop(ks.account_id));
        self.run_session_writer_pass(&target, ks, session_ref, force_fold, store, None)
            .inspect_err(|(code, reason)| {
                self.log_session_writer_failure(session_ref, code, reason)
            })
    }

    /// A pass the writer scheduler runs in an upload job, holding `lane`. If
    /// the container turns out to be held by another computer, the check of
    /// that computer's history goes to the verification queue instead of
    /// running in this upload slot.
    pub(crate) fn drive_scheduled_session_writer(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        force_fold: bool,
        store: &engram_store::EngramStore,
        lane: &super::lane::UploadGuard<'_>,
    ) -> Result<session::WriterOutcome, (String, String)> {
        self.run_session_writer_pass(target, ks, session_ref, force_fold, store, Some(lane))
            .inspect_err(|(code, reason)| {
                self.log_session_writer_failure(session_ref, code, reason)
            })
    }

    fn run_session_writer_pass(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        force_fold: bool,
        store: &engram_store::EngramStore,
        scheduled_lane: Option<&super::lane::UploadGuard<'_>>,
    ) -> Result<session::WriterOutcome, (String, String)> {
        if self
            .membership
            .left_backup_as(ks.account_id, ks.device_pseudonym)
        {
            return Ok(session::WriterOutcome::Held(
                crate::UploadHold::AccountChanged,
            ));
        }
        if self.membership.waiting_at_startup() {
            return Ok(session::WriterOutcome::Held(
                crate::UploadHold::CheckingAccount,
            ));
        }
        crate::state::with_session_history(store, session_ref, |store| {
            self.run_session_writer_pass_at(
                target,
                ks,
                session_ref,
                force_fold,
                store,
                scheduled_lane,
            )
        })
    }

    fn run_session_writer_pass_at(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        force_fold: bool,
        store: &engram_store::EngramStore,
        scheduled_lane: Option<&super::lane::UploadGuard<'_>>,
    ) -> Result<session::WriterOutcome, (String, String)> {
        let replacement = store
            .session_replacement_intent(session_ref)
            .map_err(store_error)?;
        if replacement.as_ref().is_some_and(|intent| {
            !intent.started
                || intent.failure.is_some()
                || intent.finish.is_some()
                || intent.discard.is_some()
        }) {
            return Err((
                crate::backup_app::STEPPED_ASIDE_CODE.into(),
                "the replacement copy is being reconciled".into(),
            ));
        }
        // Session uploads wait for an unfinished backup wipe, as publication
        // does: a resumed wipe may still clear this device's session state,
        // and the cloud refuses session writes until the wipe finishes.
        if store.backup_wipe_unfinished().map_err(store_error)? {
            return Err((
                BACKUP_WIPE_PENDING_CODE.into(),
                BACKUP_WIPE_PENDING_SESSION_DETAIL.into(),
            ));
        }
        if let Some(code) = store
            .session_cloud_writer_refusal(session_ref)
            .map_err(store_error)?
        {
            return Err((code.into(), "container is not held here".into()));
        }
        let _phase = self.track_session_phase(session_ref, crate::state::SessionPhase::Uploading);
        let (stale_cas, previous_retry, previous_seq) = {
            let _guard = FOLD_RECOVERY_LANE
                .lock()
                .map_err(|e| ("writer_fold_failed".into(), e.to_string()))?;
            let mut journal = read_fold_journal(store, session_ref)
                .map_err(|e| ("writer_fold_failed".into(), e))?;
            if let Some(message) = journal.writer_stop() {
                return Err((session_writer_stop_code(message).into(), message.into()));
            }
            let retrying_old_stop = journal.history_unrepairable.take().is_some();
            journal.writer_stop_version = None;
            journal.cycle_started_unix_ms = Some(session_wall_now_ms());
            // Only the scheduler's next pass over the same backlog keeps the
            // flush's end. A call that asks for a pass wants everything
            // admitted by now.
            let continues = scheduled_lane.is_some()
                && journal.flush_backlog
                && !journal.flush_requested
                && journal
                    .flush_through_seq
                    .is_some_and(|through| through > journal.confirmed_last_seq);
            if !continues {
                journal.flush_through_seq = Some(
                    store
                        .session_wal_watermark(session_ref)
                        .map_err(store_error)?,
                );
            }
            journal.flush_requested = false;
            write_fold_journal(store, session_ref, &journal)
                .map_err(|e| ("writer_fold_failed".into(), e))?;
            if retrying_old_stop {
                if let Ok(mut cache) = self.health_cache.write() {
                    cache.session_history_errors.remove(&session_ref);
                }
            }
            (
                journal.stale_cas_header.is_some(),
                journal.writer_retry,
                journal.confirmed_last_seq,
            )
        };
        // A step of the clean-up below a floor can move only its cursor.
        let progress = || {
            Ok::<_, (String, String)>((
                store.session_root(session_ref).map_err(store_error)?,
                store.compaction_cursor(session_ref).map_err(store_error)?,
            ))
        };
        let before = progress()?;
        let result =
            self.attempt_session_writer_pass(target, ks, session_ref, force_fold, store, stale_cas);
        store
            .session_history_generation(session_ref)
            .map_err(store_error)?;
        if result
            .as_ref()
            .is_err_and(|(code, _)| code == engram_store::SESSION_HISTORY_CHANGED)
        {
            return result;
        }
        let mut lease_handover = false;
        if let Err((code, reason)) = &result {
            let first_copy_stop = reason.starts_with("first_copy_floor_")
                && !matches!(
                    reason.as_str(),
                    "first_copy_floor_plane_version_unsupported"
                        | "first_copy_floor_cut_reservations_full"
                );
            if reason.starts_with("writer_defect:") || first_copy_stop {
                return Err(self.persist_session_writer_stop(store, session_ref, reason.clone()));
            }
            lease_handover = matches!(
                code.as_str(),
                "lease_acquiring" | "lease_held_elsewhere" | "container_handed_off"
            );
            if lease_handover {
                self.session_background
                    .verification
                    .cancel_waiting(session_ref);
                target
                    .session_runtime(ks.account_id)
                    .map_err(cloud_route_error)?
                    .lock()
                    .expect("device lease")
                    .invalidate(session_ref);
                if code == "lease_held_elsewhere" {
                    self.note_session_held_elsewhere(session_ref);
                    match scheduled_lane {
                        Some(lane) => {
                            self.queue_foreign_verification(target, ks, session_ref, store, lane)
                        }
                        None => self.verify_foreign_session(target, ks, session_ref)?,
                    }
                }
                if previous_retry.is_some() {
                    update_writer_retry(store, session_ref, None).map_err(|error| {
                        (
                            code.clone(),
                            format!("{reason}; could not clear writer retry: {error}"),
                        )
                    })?;
                }
            }
        }
        let result = result.and_then(|outcome| {
            let moved = progress()? != before;
            self.finish_session_writer_pass(store, session_ref, moved, previous_retry)?;
            if let Some(intent) = &replacement {
                if previous_seq < intent.local_seq
                    && store
                        .writer_uploaded_through(session_ref)
                        .map_err(store_error)?
                        .is_some_and(|seq| seq >= intent.local_seq)
                {
                    SESSION_WRITER_WAKE.notify_one();
                }
            }
            Ok(outcome)
        });
        let uploads_wait = result
            .as_ref()
            .is_err_and(|(code, _)| session_uploads_wait(code));
        if let Ok(mut progress) = self.session_progress_health.lock() {
            match &result {
                Err((_, reason)) if !uploads_wait => {
                    let fault = crate::https::LocalFault::marked_in(reason);
                    progress.upload_errors.insert(session_ref, fault);
                }
                _ => {
                    progress.upload_errors.remove(&session_ref);
                }
            }
        }
        if let Err((code, reason)) = &result {
            if code == crate::backup_app::STEPPED_ASIDE_CODE {
                // Go on as soon as uploads may, not up to five minutes later.
                self.note_session_backlog(store, session_ref)?;
            }
            if !lease_handover && !uploads_wait {
                let retry = WriterRetry::after_failure(
                    previous_retry,
                    force_fold,
                    super::scheduler::session_recovery_now_ms(),
                );
                // Other sessions can wake the scheduler before its regular tick.
                // Persist the deadline without waking it so those ticks wait too.
                update_writer_retry(store, session_ref, Some(retry)).map_err(|error| {
                    (
                        code.clone(),
                        format!("{reason}; could not persist writer retry: {error}"),
                    )
                })?;
            }
        }
        result
    }

    fn note_session_backlog(
        &self,
        store: &engram_store::EngramStore,
        session_ref: [u8; 16],
    ) -> Result<(), (String, String)> {
        let failed = |error: String| ("writer_fold_failed".to_string(), error);
        let _guard = FOLD_RECOVERY_LANE
            .lock()
            .map_err(|error| failed(error.to_string()))?;
        let mut journal = read_fold_journal(store, session_ref).map_err(failed)?;
        journal.flush_backlog = true;
        write_fold_journal(store, session_ref, &journal).map_err(failed)
    }

    fn attempt_session_writer_pass(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        force_fold: bool,
        store: &engram_store::EngramStore,
        stale_cas: bool,
    ) -> Result<session::WriterOutcome, (String, String)> {
        let recover =
            || self.drive_session_writer_once_in_store(target, ks, session_ref, force_fold, store);
        let mut result = if stale_cas {
            Err((STALE_CAS_CONTEXT.into(), String::new()))
        } else {
            recover()
        };
        let fresh_plan = match result.as_ref().err().map(|(code, _)| code.as_str()) {
            Some("object_replan_fold") => Some(true),
            Some("object_replan_compaction") => Some(false),
            _ => None,
        };
        if let Some(force_fold) = fresh_plan {
            result =
                self.drive_session_writer_once_in_store(target, ks, session_ref, force_fold, store);
        }
        if result
            .as_ref()
            .is_err_and(|(code, _)| code == "batch_floor")
        {
            // The cloud refused this checkpoint update because it arrived inside
            // the minimum spacing between updates, and has saved the time after
            // which a retry is allowed. A caller that publishes synchronously
            // needs the session's new head before it returns, so sleep until
            // that saved time (outside any SQLite transaction) and try once
            // more. Lease renewal runs on its own timer and is not blocked.
            if let Some((retry_at, _)) = store.writer_schedule(session_ref).map_err(store_error)? {
                std::thread::sleep(std::time::Duration::from_millis(
                    retry_at
                        .saturating_sub(session_wall_now_ms())
                        .saturating_add(1)
                        .min(30_001),
                ));
                result = recover();
            }
        }
        if result
            .as_ref()
            .is_err_and(|(code, _)| code == STALE_CAS_CONTEXT)
        {
            result = match self.recover_stale_cas_context(store, target, ks, session_ref) {
                Ok(Some(synced)) => self.drive_session_writer_once_in_store(
                    target,
                    &synced,
                    session_ref,
                    force_fold,
                    store,
                ),
                Ok(None) => Ok(session::WriterOutcome::Uploaded(0)),
                Err(error) => Err(error),
            };
            if let Err((code, _)) = &mut result {
                if code == STALE_CAS_CONTEXT {
                    // The account context changed again while recovery ran.
                    // Leave its marker for the next writer pass instead of
                    // syncing in a loop. Modules calling the session door get
                    // the retryable `unavailable`, never this cloud-internal
                    // code, which isn't in their published refusal set.
                    *code = "unavailable".into();
                }
            }
        }
        result
    }

    /// After a scheduled pass learns that another computer took the
    /// container over, record the loss from a signed read, as a failed lease
    /// renewal does, and queue the check of that computer's history on the
    /// lane for the verification queue. The queued check runs only for a
    /// recorded foreign-holder loss. If the read fails, the lease has merely
    /// expired, or the row changed meanwhile, nothing is queued: the next
    /// recovery reads the lease again and handles the loss itself.
    fn queue_foreign_verification(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        store: &engram_store::EngramStore,
        lane: &super::lane::UploadGuard<'_>,
    ) {
        use session::lease_driver::LeaseTransport;
        let Ok(Some(row)) = store.get_lease_state(session_ref) else {
            return;
        };
        if !matches!(
            row.state,
            engram_store::LeaseState::Active | engram_store::LeaseState::Uncertain
        ) {
            return;
        }
        let mut transport = session::lease_driver::CloudLeaseTransport {
            target: target.clone(),
            account_id: ks.account_id,
            session_ref,
            holder: ks.device_pseudonym,
        };
        let Ok(read) = transport.signed_read(session_ref) else {
            return;
        };
        #[cfg(test)]
        if let Some(hook) = BEFORE_FOREIGN_LOSS_RECORD.with(|hook| hook.borrow_mut().take()) {
            hook();
        }
        let foreign = read.unexpired && read.holder != ks.device_pseudonym;
        if (!read.unexpired || read.holder != ks.device_pseudonym)
            && matches!(
                store.record_cut_lease_loss(&row, read.term, read.token_hash, foreign),
                Ok(true)
            )
            && foreign
        {
            lane.queue_verification(super::lane::DoorVerification::ForeignHolder);
        }
    }

    fn finish_session_writer_pass(
        &self,
        store: &engram_store::EngramStore,
        session_ref: [u8; 16],
        moved: bool,
        previous_retry: Option<WriterRetry>,
    ) -> Result<(), (String, String)> {
        #[cfg(test)]
        if let Some((session, hook)) = BEFORE_PASS_ENDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
        {
            if *session == session_ref {
                hook(self);
            }
        }
        let _guard = FOLD_RECOVERY_LANE
            .lock()
            .map_err(|e| ("writer_fold_failed".into(), e.to_string()))?;
        let mut journal =
            read_fold_journal(store, session_ref).map_err(|e| ("writer_fold_failed".into(), e))?;
        let through = match journal.flush_through_seq {
            Some(through) => through,
            None => store
                .session_wal_watermark(session_ref)
                .map_err(store_error)?,
        };
        let records_left = through > journal.confirmed_last_seq;
        journal.flush_backlog = records_left
            || session_trim_pending(store, session_ref)
                .map_err(|e| ("writer_fold_failed".into(), e))?;
        // The clean-up after a trim stops for as long as an unfinished move or
        // archive needs the chat. Then the next pass waits, or passes would ask
        // the cloud several times a second. Unsaved records don't wait: a pass can
        // have prepared their upload without moving the head.
        let stuck = journal.flush_backlog && !records_left && !moved;
        journal.writer_retry = stuck.then(|| {
            WriterRetry::after_failure(
                previous_retry,
                false,
                super::scheduler::session_recovery_now_ms(),
            )
        });
        write_fold_journal(store, session_ref, &journal)
            .map_err(|e| ("writer_fold_failed".into(), e))?;
        if journal.flush_backlog && !stuck {
            SESSION_WRITER_WAKE.notify_one();
        }
        // Synchronous triggers and back-to-back backlog cycles must also
        // respect the minimum spacing between compare-and-swap attempts.
        store
            .put_writer_schedule(session_ref, session_wall_now_ms().saturating_add(250), 250)
            .map_err(store_error)
    }

    fn recover_stale_cas_context(
        &self,
        store: &engram_store::EngramStore,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
    ) -> Result<Option<keystore::Keystore>, (String, String)> {
        let failed = |message| ("unavailable".into(), message);
        let journal = read_fold_journal(store, session_ref).map_err(failed)?;
        let encoded = store
            .session_cas_intent_v3(session_ref)
            .map_err(store_error)?;
        let Some(encoded) = encoded else {
            // A crash may follow intent retirement but precede marker cleanup.
            let _lane = FOLD_RECOVERY_LANE
                .lock()
                .map_err(|e| failed(e.to_string()))?;
            let mut journal = read_fold_journal(store, session_ref).map_err(failed)?;
            journal.stale_cas_header = None;
            write_fold_journal(store, session_ref, &journal).map_err(failed)?;
            return Ok(None);
        };
        let pending = engram_core::cloud::session_gateway::TokenCasRequest::decode(&encoded)
            .map_err(|e| failed(format!("invalid CAS intent: {e:?}")))?;
        let header = &pending.ancestry_header;
        let hash = header
            .hash()
            .map_err(|e| failed(format!("invalid CAS header: {e:?}")))?;
        if journal.stale_cas_header != Some(hash) {
            return Err(failed(
                "stale account context refusal does not name the saved CAS".into(),
            ));
        }
        let (_, current) = session::device_lease::read(target, ks.account_id, session_ref)
            .map_err(cloud_route_error)?;
        let publisher = session::lease_driver::CloudTokenCasPublisher {
            object_read_caller: ObjectReadCaller::WriterCommitIndex,
            keystore: ks,
            token_claim_seq: 0,
            store,
            target: target.clone(),
            account_id: ks.account_id,
            session_ref,
            account_generation: ks.account_generation,
        };
        let fold = store
            .pending_writer_fold_plan(session_ref)
            .map_err(store_error)?;
        if current.is_some_and(|c| {
            c.head.seq == header.body.token_seq
                && c.head.token_object_id.map(|id| id.0) == Some(pending.new_blob.object_id)
                && c.head.token_digest.map(|d| d.0) == Some(pending.new_blob.object_b3())
                && c.head.header_hash.map(|h| h.0) == Some(hash)
        }) {
            let cache = session_door::read_cache(self, ks, session_ref)?;
            let _cache = session::read_cache::writer_scope(cache);
            publisher
                .record_v3_cas(&pending, None)
                .map_err(|e| session_upload_error(e, "unavailable"))?;
            drop(_cache);
            reconcile_pending_fold(store, target, ks, session_ref).map_err(failed)?;
            return Ok(None);
        }

        let kf = self
            .keystore
            .as_ref()
            .ok_or_else(|| failed("no keystore for control sync".into()))?;
        let latest = self
            .enrollment()
            .ok_or_else(|| failed("enrollment missing before control sync".into()))?;
        if latest.account_id != ks.account_id || latest.device_pseudonym != ks.device_pseudonym {
            return Err(failed("enrollment changed before control sync".into()));
        }
        let control_head = sync_chain_settling(target, &latest, kf)?;
        let synced = self
            .enrollment()
            .filter(|current| {
                current.control_head == control_head
                    && current.account_id == ks.account_id
                    && current.device_pseudonym == ks.device_pseudonym
            })
            .ok_or_else(|| failed("enrollment changed during control sync".into()))?;
        if control_head == header.body.control_head
            && synced.account_generation == header.body.account_generation
        {
            return Err(failed(
                "verified account context still matches the refused CAS".into(),
            ));
        }

        // Read history after sync so it can verify headers signed by a device
        // added since this writer last read the roster. A newer session head
        // must be verified before preparing another publication.
        let status = target
            .session_status(ks.account_id, session_ref)
            .map_err(cloud_route_error)?;
        let seq = status["tokenSeq"]
            .as_u64()
            .ok_or_else(|| failed("missing session token sequence".into()))?;
        let advanced = seq >= header.body.token_seq;
        if fold
            .as_ref()
            .is_some_and(|plan| plan.token_header_hash == hash)
        {
            reconcile_pending_fold_with_fence(
                store,
                target,
                &synced,
                session_ref,
                Some(hash),
                ObjectReadCaller::FrozenFoldRetry,
            )
            .map_err(failed)?;
        } else {
            let landed = advanced
                && verified_session_headers(
                    target,
                    &synced,
                    session_ref,
                    &status,
                    Some(hash),
                    ObjectReadCaller::WriterAncestry,
                )
                .map_err(failed)?
                .iter()
                .any(|h| h.hash().ok() == Some(hash));
            if landed {
                confirm_session_coverage(store, session_ref, header.body.last_seq)
                    .map_err(failed)?;
                store
                    .clear_session_cas_intent_v3(session_ref, &encoded)
                    .map_err(store_error)?;
            } else {
                publisher
                    .record_v3_refusal(
                        &pending,
                        &encoded,
                        engram_store::SessionCasRetryV3::FreshToken,
                    )
                    .map_err(|e| session_upload_error(e, "unavailable"))?;
            }
            let _lane = FOLD_RECOVERY_LANE
                .lock()
                .map_err(|e| failed(e.to_string()))?;
            let mut journal = read_fold_journal(store, session_ref).map_err(failed)?;
            journal.stale_cas_header = None;
            write_fold_journal(store, session_ref, &journal).map_err(failed)?;
        }
        if advanced {
            return Err((
                "lease_acquiring".into(),
                "a newer token head requires verification".into(),
            ));
        }
        Ok(Some(synced))
    }

    pub(crate) fn persist_session_writer_stop(
        &self,
        store: &engram_store::EngramStore,
        session_ref: [u8; 16],
        message: String,
    ) -> (String, String) {
        let code = session_writer_stop_code(&message).to_owned();
        let persisted = (|| {
            let _guard = FOLD_RECOVERY_LANE.lock().unwrap();
            let mut journal = read_fold_journal(store, session_ref)?;
            journal.history_unrepairable = Some(message.clone());
            journal.writer_stop_version = Some(super::fold::WRITER_STOP_VERSION.into());
            journal.writer_retry = None;
            write_fold_journal(store, session_ref, &journal)
        })();
        if let Ok(mut cache) = self.health_cache.write() {
            cache
                .session_history_errors
                .insert(session_ref, message.clone());
        }
        match persisted {
            Ok(()) => (code, message),
            Err(error) => (code, format!("{message}; stop persistence failed: {error}")),
        }
    }

    pub(crate) fn session_history_errors(&self) -> std::collections::BTreeMap<[u8; 16], String> {
        let rows = self
            .store
            .as_ref()
            .and_then(|store| store.session_writer_candidates().ok())
            .unwrap_or_default();
        self.session_history_errors_in_rows(&rows)
    }

    pub(super) fn session_history_errors_in_rows(
        &self,
        rows: &[engram_store::LeaseRow],
    ) -> std::collections::BTreeMap<[u8; 16], String> {
        let mut errors = self
            .health_cache
            .read()
            .map(|cache| cache.session_history_errors.clone())
            .unwrap_or_default();
        if let Some(store) = self.store.as_ref() {
            for row in rows {
                if let Ok(journal) = read_fold_journal(store, row.session_ref) {
                    if let Some(message) = journal.writer_stop() {
                        errors.insert(row.session_ref, message.into());
                    }
                }
            }
        }
        errors
    }

    #[cfg(test)]
    pub(crate) fn session_backup_blocked(&self) -> bool {
        let status = self.session_backup_status();
        status.lease_read_failed || !status.blocked.is_empty()
    }

    pub(crate) fn session_backup_status(&self) -> SessionBackupStatus {
        let Some(store) = self.store.as_ref() else {
            return SessionBackupStatus::default();
        };
        let Ok(rows) = store.session_writer_candidates() else {
            return SessionBackupStatus {
                lease_read_failed: true,
                ..Default::default()
            };
        };
        self.session_backup_status_in_rows(store, &rows)
    }

    pub(super) fn session_backup_status_in_rows(
        &self,
        store: &engram_store::EngramStore,
        rows: &[engram_store::LeaseRow],
    ) -> SessionBackupStatus {
        use engram_store::{LeaseLossCause, LeaseState};
        let mut status = SessionBackupStatus::default();
        let isolated = store
            .session_old_container_statuses_for_display()
            .unwrap_or_else(|_| {
                status.lease_read_failed = true;
                Default::default()
            });
        status.not_backed_up = isolated
            .iter()
            .filter_map(|(&session, &older)| older.map(|older| (session, older)))
            .collect();
        match store.session_replacements() {
            Ok(replacements) => {
                status.uploads_waiting = !replacements.is_empty();
                for work in replacements {
                    if work.intent.failure.is_some() {
                        status
                            .blocked
                            .insert(work.session, SessionBackupBlocker::ReplacementReadback);
                    }
                }
            }
            Err(_) => status.lease_read_failed = true,
        }
        let observed = self
            .session_progress_health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .held_elsewhere
            .clone();
        for row in rows {
            let session = row.session_ref;
            if isolated.contains_key(&session) {
                continue;
            }
            let handed_off = matches!(
                store.session_hub_writer_refusal(session),
                Ok(Some("container_handed_off"))
            ) || store
                .session_cut_fence(session)
                .ok()
                .flatten()
                .is_some_and(|(_, handed_off)| handed_off);
            let foreign_loss = row.state == LeaseState::LocalOnly
                && matches!(
                    store.lease_loss_cause(session),
                    Ok(Some(LeaseLossCause::ForeignHolder))
                );
            if handed_off || foreign_loss {
                status.held_elsewhere.insert(session);
                continue;
            }
            if observed.contains(&session) {
                continue;
            }
            let container =
                read_fold_journal(store, session).map_or(0, |journal| journal.confirmed_last_seq);
            let tail = store
                .confirmed_session_cloud_tail_seq(session, session::device_lease::instance_id())
                .unwrap_or(0);
            let pending = store.session_wal_watermark(session).unwrap_or(0) > container.max(tail);
            status.uploads_waiting |= pending;
            if matches!(
                status.blocked.get(&session),
                Some(SessionBackupBlocker::ReplacementReadback)
            ) {
                continue;
            }
            let writer_deferred = pending && session::WriterDeferral::for_row(row).is_some();
            let renewal_overdue = matches!(row.state, LeaseState::Active | LeaseState::Uncertain)
                && row
                    .renewal_deadline_unix_ms
                    .is_some_and(|deadline| session_wall_now_ms() >= deadline);
            let parked = row.state == LeaseState::Parked
                && self.session_lane_for(session).parked_under().is_some();
            if parked {
                status.blocked.insert(session, SessionBackupBlocker::Parked);
            } else if renewal_overdue {
                status
                    .blocked
                    .insert(session, SessionBackupBlocker::RenewalOverdue);
            } else if writer_deferred {
                status
                    .blocked
                    .insert(session, SessionBackupBlocker::WriterDeferred);
            }
        }
        status
    }

    pub(crate) fn note_session_held_elsewhere(&self, session: [u8; 16]) {
        self.session_background.verification.cancel_waiting(session);
        let mut progress = self
            .session_progress_health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        progress.previous_lease_waits.remove(&session);
        progress.recovery_retries.remove(&session);
        progress.renewal_errors.remove(&session);
        progress.waiting_for_room.remove(&session);
        progress.held_elsewhere.insert(session);
    }

    pub(crate) fn log_session_renewal_skip(&self, session_ref: [u8; 16], reason: &str) {
        let Ok(mut progress) = self.session_progress_health.lock() else {
            return;
        };
        progress.renewal_errors.insert(session_ref);
        let now = std::time::Instant::now();
        if progress
            .skip_logged_at
            .get(&session_ref)
            .is_none_or(|last| now.duration_since(*last) >= std::time::Duration::from_secs(60))
        {
            progress.skip_logged_at.insert(session_ref, now);
            tracing::warn!(
                session = %hex16(&session_ref),
                detail = reason,
                "a session's lease was not extended"
            );
        }
    }

    fn log_session_writer_failure(&self, session_ref: [u8; 16], code: &str, reason: &str) {
        if session_uploads_wait(code) {
            return;
        }
        let Ok(mut progress) = self.session_progress_health.lock() else {
            return;
        };
        let now = std::time::Instant::now();
        if progress
            .upload_failure_logged_at
            .get(&session_ref)
            .is_none_or(|last| now.duration_since(*last) >= std::time::Duration::from_secs(60))
        {
            progress.upload_failure_logged_at.insert(session_ref, now);
            tracing::warn!(
                session = %hex16(&session_ref),
                code = %code,
                detail = %reason,
                "could not upload a session; it will be tried again"
            );
        }
    }

    pub(crate) fn clear_session_renewal_errors(&self, sessions: &[[u8; 16]]) {
        let mut progress = self
            .session_progress_health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for session in sessions {
            progress.renewal_errors.remove(session);
        }
    }

    pub(crate) fn log_session_recovery_failure(&self, session_ref: [u8; 16], reason: &str) {
        self.log_session_recovery_issue(session_ref, reason, false);
    }

    pub(crate) fn log_session_recovery_retry(&self, session_ref: [u8; 16], reason: &str) {
        self.log_session_recovery_issue(session_ref, reason, true);
    }

    fn log_session_recovery_issue(&self, session_ref: [u8; 16], reason: &str, retrying: bool) {
        let mut progress = self
            .session_progress_health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        progress.previous_lease_waits.remove(&session_ref);
        if retrying {
            progress.renewal_errors.remove(&session_ref);
            progress
                .recovery_retries
                .entry(session_ref)
                .or_insert_with(tokio::time::Instant::now);
        } else {
            progress.recovery_retries.remove(&session_ref);
            progress.renewal_errors.insert(session_ref);
        }
        let now = std::time::Instant::now();
        if progress
            .recovery_logged_at
            .get(&session_ref)
            .is_none_or(|last| now.duration_since(*last) >= std::time::Duration::from_secs(60))
        {
            progress.recovery_logged_at.insert(session_ref, now);
            if retrying {
                tracing::warn!(
                    session = %hex16(&session_ref),
                    detail = %reason,
                    "could not get back a session's lease; trying again"
                );
            } else {
                tracing::error!(
                    session = %hex16(&session_ref),
                    detail = %reason,
                    "could not get back a session's lease"
                );
            }
        }
    }

    pub(super) fn clear_session_recovery_retry(&self, session: [u8; 16]) {
        if let Ok(mut progress) = self.session_progress_health.lock() {
            progress.recovery_retries.remove(&session);
        }
    }

    pub(super) fn retain_session_recovery_retries(&self, sessions: &[[u8; 16]]) {
        if let Ok(mut progress) = self.session_progress_health.lock() {
            if !progress.recovery_retries.is_empty() || !progress.waiting_for_room.is_empty() {
                let sessions: std::collections::HashSet<_> = sessions.iter().collect();
                progress
                    .recovery_retries
                    .retain(|session, _| sessions.contains(session));
                progress
                    .waiting_for_room
                    .retain(|session, _| sessions.contains(session));
            }
        }
    }

    pub(crate) fn log_previous_lease_wait(&self, session_ref: [u8; 16]) {
        let mut progress = self
            .session_progress_health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        progress.renewal_errors.remove(&session_ref);
        progress.recovery_retries.remove(&session_ref);
        progress.held_elsewhere.remove(&session_ref);
        if progress.previous_lease_waits.insert(session_ref) {
            tracing::info!(
                session = %hex16(&session_ref),
                "a session waits until its previous lease ends"
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn drive_session_writer_once(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        force_fold: bool,
    ) -> Result<session::WriterOutcome, (String, String)> {
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session writer requires the module store".into(),
        ))?;
        let store = store.enrollment_scope().map_err(store_error)?;
        self.drive_session_writer_once_in_store(target, ks, session_ref, force_fold, &store)
    }

    pub(crate) fn drive_session_writer_once_in_store(
        &self,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        session_ref: [u8; 16],
        force_fold: bool,
        store: &engram_store::EngramStore,
    ) -> Result<session::WriterOutcome, (String, String)> {
        let store = &store
            .session_history_scope(session_ref)
            .map_err(store_error)?;
        // A saved compare-and-swap request from a replaced copy must not be
        // reused by fold recovery or retried as if it covered the live copy.
        let pending_cas = store
            .session_cas_intent_v3(session_ref)
            .map_err(store_error)?;
        if let Some(code) = store
            .session_cloud_writer_refusal(session_ref)
            .map_err(store_error)?
        {
            return Err((code.into(), "container is not held here".into()));
        }
        // A sealed sync can advance the verified epoch without installing a
        // key. Refuse before resuming or planning uploads, including a fresh
        // attempt after stale-CAS reconciliation.
        ks.require_current_bmks()?;
        let cache = session_door::read_cache(self, ks, session_ref)?;
        let _cache = session::read_cache::writer_scope(cache);
        // Final folds must finish before handoff; ordinary admission and timer
        // uploads can defer until the independent renewal job resolves doubt.
        let row =
            self.session_writer_lease_row_in_store(target, ks, session_ref, force_fold, store)?;
        if row.state == engram_store::LeaseState::Active {
            if let Some(term) = row.classification_term {
                if let Some(outcome) =
                    self.resume_receiver_replacement(target, ks, store, session_ref, term)?
                {
                    return Ok(outcome);
                }
            }
        }
        {
            if let Some(plan) = store
                .pending_writer_fold_plan(session_ref)
                .map_err(store_error)?
            {
                if recover_expired_fold_v3(store, target, ks, session_ref, &plan, false)? {
                    return Err((
                        "claim_replan".into(),
                        "expired fold retired; a fresh publication is scheduled".into(),
                    ));
                }
            }
            if let Some(encoded) = pending_cas {
                let pending =
                    engram_core::cloud::session_gateway::TokenCasRequest::decode(&encoded)
                        .map_err(|e| {
                            ("unavailable".into(), format!("invalid CAS intent: {e:?}"))
                        })?;
                let (_, current) = session::device_lease::read(target, ks.account_id, session_ref)
                    .map_err(cloud_route_error)?;
                let landed = current.as_ref().is_some_and(|c| {
                    c.head.token_object_id.map(|id| id.0) == Some(pending.new_blob.object_id)
                        && c.head.token_digest.map(|d| d.0) == Some(pending.new_blob.object_b3())
                        && c.head.header_hash.map(|h| h.0) == pending.ancestry_header.hash().ok()
                });
                let same_term = row.classification_term == Some(pending.expected_term);
                let predecessor_matches = current.as_ref().is_some_and(|c| {
                    c.head.seq.checked_add(1) == Some(pending.ancestry_header.body.token_seq)
                        && c.head.token_digest.map_or([0; 32], |d| d.0) == pending.expected_blob_b3
                });
                let pending_compaction = store
                    .pending_writer_fold_plan(session_ref)
                    .map_err(store_error)?
                    .filter(|plan| {
                        plan.kind == engram_store::WriterFoldKind::Compaction
                            && pending.ancestry_header.hash().ok() == Some(plan.token_header_hash)
                    });
                // The cloud refuses any header past a full interval unless it
                // is a fold. Only a fold, which also moves the head, can empty
                // the interval, and a moved head no longer matches this
                // request's predecessor, so an unlanded non-fold request can
                // never land. Resending it every pass would wedge the writer.
                let interval_full = !landed
                    && pending.fold_marker.is_none()
                    && current.as_ref().is_some_and(|c| {
                        c.header_interval.len() >= engram_core::cloud::token::HEADER_INTERVAL_LIMIT
                    });
                if interval_full {
                    // Drop the request, and a compaction plan frozen around
                    // it, and continue this pass; it publishes the tails it
                    // carried with a fold.
                    store
                        .record_session_cas_refusal_v3(
                            session_ref,
                            &encoded,
                            pending.new_blob.object_id,
                            engram_store::SessionCasRetryV3::FreshToken,
                        )
                        .map_err(store_error)?;
                    if let Some(plan) = &pending_compaction {
                        discard_compaction_publication(store, session_ref, plan, false)
                            .map_err(|error| ("writer_fold_failed".into(), error))?;
                    }
                } else if !landed
                    && same_term
                    && predecessor_matches
                    && pending_compaction.is_some()
                    && !compaction_may_resume(store, session_ref)
                        .map_err(|error| ("writer_fold_failed".into(), error))?
                {
                    // A compaction whose saved decision no longer holds (a
                    // cut reservation, a lease change, or a floor no longer
                    // requested) must never be sent again, whichever path
                    // would send it. The plan stays unsent until
                    // reconciliation finds it landed or superseded.
                } else {
                    if !landed && same_term && predecessor_matches {
                        if let Some(reason) = session::WriterDeferral::for_row(&row) {
                            // A durable CAS intent may already be in flight. The
                            // local publication gate applies to its resend too;
                            // uncertain authority is not permission to send again.
                            return Ok(session::WriterOutcome::Deferred(reason));
                        }
                    }
                    if landed || (same_term && predecessor_matches) {
                        use session::writer::TokenCasPublisher;
                        let mut publisher = session::lease_driver::CloudTokenCasPublisher {
                            object_read_caller: if pending.fold_marker.is_some()
                                || pending_compaction.is_some()
                            {
                                ObjectReadCaller::FrozenFoldRetry
                            } else {
                                ObjectReadCaller::WriterCommitIndex
                            },
                            keystore: ks,
                            token_claim_seq: store
                                .writer_claim_seq(session_ref)
                                .map_err(store_error)?
                                .unwrap_or(0),
                            store,
                            target: target.clone(),
                            account_id: ks.account_id,
                            session_ref,
                            account_generation: ks.account_generation,
                        };
                        publisher
                            .cas(pending)
                            .map_err(|e| session_upload_error(e, "unavailable"))?;
                        return Ok(session::WriterOutcome::Uploaded(0));
                    }
                    // A new term or a changed predecessor cannot replay this header.
                    // Cloud abandoned-claim resolution (ResolveAbandoned) reclaims
                    // the pending token if it never committed; confirmed tokens
                    // remain protected by the cloud's state.
                    store
                        .record_session_cas_refusal_v3(
                            session_ref,
                            &encoded,
                            pending.new_blob.object_id,
                            engram_store::SessionCasRetryV3::FreshToken,
                        )
                        .map_err(store_error)?;
                    if same_term {
                        return Err((
                            "lease_acquiring".into(),
                            "a newer token head requires verification".into(),
                        ));
                    }
                }
            }
        }
        if let Some((retry_at, _)) = store.writer_schedule(session_ref).map_err(store_error)? {
            let now = session_wall_now_ms();
            if writer_wait_running(retry_at, now) {
                return Err((
                    "batch_floor".into(),
                    format!("retry in {}ms", retry_at - now),
                ));
            }
        }
        reconcile_pending_fold(store, target, ks, session_ref)
            .map_err(|error| ("writer_fold_failed".into(), error))?;
        let compaction_sendable = compaction_may_resume(store, session_ref)
            .map_err(|error| ("writer_fold_failed".into(), error))?;
        if let Some(reason) = session::WriterDeferral::for_row(&row) {
            return Ok(session::WriterOutcome::Deferred(reason));
        }
        if let Some(pending) = store
            .pending_writer_fold_plan(session_ref)
            .map_err(store_error)?
        {
            if compaction_sendable {
                resume_writer_fold(
                    store,
                    target,
                    ks,
                    session_ref,
                    &pending,
                    ObjectReadCaller::FrozenFoldRetry,
                )?;
            }
            return Ok(session::WriterOutcome::Uploaded(0));
        }
        // A lost CAS response does not mean the cloud head stayed unchanged.
        // Read the confirmed token's last_seq before uploading local WAL records
        // again, or a landed replacement could make those records appear twice.
        let base = read_verified_session_head(
            target,
            ks,
            session_ref,
            Some(store),
            None,
            ObjectReadCaller::WriterHead,
        )
        .map_err(|error| ("writer_token_failed".into(), error.into_message()))?;
        if let Some(request) =
            super::checkpoint::resume_checkpoint(store, target, ks, session_ref, &base)?
        {
            use session::writer::TokenCasPublisher;
            let mut publisher = session::lease_driver::CloudTokenCasPublisher {
                object_read_caller: ObjectReadCaller::WriterCommitIndex,
                keystore: ks,
                token_claim_seq: 0,
                store,
                target: target.clone(),
                account_id: ks.account_id,
                session_ref,
                account_generation: ks.account_generation,
            };
            let last_seq = request.ancestry_header.body.last_seq;
            match publisher.cas(request) {
                Ok(()) => store
                    .put_writer_uploaded_through(session_ref, last_seq)
                    .map_err(store_error)?,
                Err(session::writer::UploadError::BatchFloor { retry_after_do_ms }) => {
                    store
                        .put_writer_schedule(
                            session_ref,
                            session_wall_now_ms().saturating_add(retry_after_do_ms.min(30_000)),
                            500,
                        )
                        .map_err(store_error)?;
                    return Err(("batch_floor".into(), retry_after_do_ms.to_string()));
                }
                Err(error) => return Err(session_upload_error(error, "writer_token_failed")),
            }
            return Ok(session::WriterOutcome::Uploaded(0));
        }
        if let Some((blob, token)) = &base.token {
            let root_seq = store
                .session_root(session_ref)
                .map_err(store_error)?
                .map(|root| root.token_seq)
                .unwrap_or(0);
            if token.body.token_seq > root_seq {
                if let Some(intent) = store
                    .session_protected_union(session_ref)
                    .map_err(store_error)?
                {
                    if intent.token_object_id == blob.object_id
                        && intent.token_seq == token.body.token_seq
                    {
                        store
                            .put_session_root(&engram_store::SessionRootRow {
                                session_ref,
                                token_seq: token.body.token_seq,
                                last_verified_token_hash: token.body.plaintext_hash().map_err(
                                    |error| ("writer_token_failed".into(), format!("{error:?}")),
                                )?,
                            })
                            .map_err(store_error)?;
                    }
                }
            }
            let local = store
                .writer_uploaded_through(session_ref)
                .map_err(store_error)?
                .unwrap_or(0);
            if token.body.last_seq > local {
                store
                    .put_writer_uploaded_through(session_ref, token.body.last_seq)
                    .map_err(store_error)?;
            }
        }
        let account_generation = target
            .current_generation(&ks.account_id)
            .map_err(|error| ("writer_cloud_failed".into(), format!("{error:?}")))?;
        let authoritative_claim_seq = store
            .writer_claim_seq(session_ref)
            .map_err(store_error)?
            .unwrap_or(0);
        store
            .put_writer_claim_seq(
                session_ref,
                authoritative_claim_seq.max(
                    store
                        .writer_claim_seq(session_ref)
                        .map_err(store_error)?
                        .unwrap_or(0),
                ),
            )
            .map_err(store_error)?;
        let (key_epoch, bmk) = ks
            .write_key()
            .ok_or(("keystore_corrupt".into(), "no BMK".into()))?;
        let wal = ConfirmedSessionWal {
            local: session::writer::StoreWalSource::new(store, session_ref),
            confirmed_through: store
                .writer_uploaded_through(session_ref)
                .map_err(store_error)?
                .unwrap_or(0),
        };
        let uploader = session::lease_driver::CycleTailUploader {
            inner: session::lease_driver::CloudTailUploader {
                target: target.clone(),
                account_id: ks.account_id,
                account_generation,
                keyset_id: ks.keyset_id,
                key_epoch,
                bmk,
            },
        };
        let last_claim_seq = session::writer::WriterLoop::<
            session::writer::StoreWalSource<'_>,
            session::lease_driver::CloudTailUploader,
        >::load_claim_seq(store, session_ref)
        .map_err(store_error)?;
        let uploaded_through = session::writer::WriterLoop::<
            session::writer::StoreWalSource<'_>,
            session::lease_driver::CloudTailUploader,
        >::load_uploaded_through(store, session_ref)
        .map_err(store_error)?;
        let mut fold_state = session::writer::WriterLoop::<
            session::writer::StoreWalSource<'_>,
            session::lease_driver::CloudTailUploader,
        >::load_fold_state(store, session_ref)
        .map_err(store_error)?;
        if fold_state.last_fold_unix_ms == 0 {
            fold_state.last_fold_unix_ms = session_wall_now_ms();
        }
        let now = std::time::Instant::now();
        let mut writer = session::writer::WriterLoop::new_with_fold_state(
            session_ref,
            wal,
            uploader,
            now,
            last_claim_seq,
            uploaded_through,
            fold_state,
            writer_fold_limits().tail_byte_budget,
        );
        let head_last_seq = base
            .token
            .as_ref()
            .map_or(0, |(_, token)| token.body.last_seq);
        let first_copy_through = read_fold_journal(store, session_ref)
            .map_err(|error| ("writer_fold_failed".into(), error))?
            .first_copy_through;
        let first_copy_through = if base.token.is_none()
            && Self::session_has_nonzero_floor(store, session_ref).map_err(store_error)?
        {
            Some(
                first_copy_through.unwrap_or(
                    store
                        .session_wal_watermark(session_ref)
                        .map_err(store_error)?,
                ),
            )
        } else {
            first_copy_through.filter(|through| *through > head_last_seq)
        };
        let no_completed_tails = !store
            .completed_tail_uploads(session_ref)
            .map_err(store_error)?
            .iter()
            .any(|row| row.claim.last_seq > head_last_seq);
        writer
            .begin_lease_term(
                store,
                head_last_seq,
                base.token
                    .as_ref()
                    .map_or(0, |(_, token)| token.body.tails.len()),
            )
            .map_err(|error| session_writer_error(error, "writer_upload_failed"))?;
        writer
            .barrier()
            .map_err(|error| ("writer_barrier_failed".into(), error.to_string()))?;
        writer.persist_watermark(store).map_err(store_error)?;
        let pending_tail = store.pending_tail_claim(session_ref).map_err(store_error)?;
        // A prepared binding found on disk may belong to a released writer's
        // already accepted claim. Only objects made in this pass can be moved
        // into a new batch with a different membership.
        let fresh_tails =
            no_completed_tails && pending_tail.is_none_or(|claim| claim.last_seq <= head_last_seq);
        let local_backlog = if first_copy_through.is_none() && fresh_tails {
            writer.local_backlog()
        } else {
            None
        };
        let uploaded = if first_copy_through.is_some()
            || local_backlog.is_some()
            || unconfirmed_prepared_tails(store, session_ref, head_last_seq)?
        {
            0
        } else {
            writer
                .upload_after_barrier(store, std::time::Instant::now())
                .map_err(|error| session_writer_error(error, "writer_upload_failed"))?
        };
        let completed = writer.take_completed_uploads();
        // A discard beyond the folded end can only be signed after its tails
        // are folded. Once the fold covers it, leave the floor to compaction.
        let fold_for_discard = first_copy_through.is_none()
            && (!completed.is_empty()
                || base
                    .token
                    .as_ref()
                    .is_some_and(|(_, token)| !token.body.tails.is_empty()))
            && store
                .session_discard_needs_covering_fold(session_ref, writer.fold_last_seq())
                .map_err(store_error)?
            && session_plane_version(target).is_ok_and(|version| {
                engram_core::session_plane::require_session_retention_plane(version).is_ok()
            });
        // Unfinished trim work needs ordinary folds even when no new tails
        // arrive. Each compaction step adds a header to the cloud's header
        // interval, and once the interval is full only a fold, whose marker
        // archives the interval, can publish; a requested floor whose
        // checkpoint is covered only by tails also waits for a fold to sign
        // its end. So a due fold goes first, as it does when tails are new.
        let fold_for_trim = writer.fold_due(now)
            && session_trim_pending(store, session_ref)
                .map_err(|error| ("writer_fold_failed".into(), error))?;
        if first_copy_through.is_none()
            && local_backlog.is_none()
            && completed.is_empty()
            && !force_fold
            && !fold_for_trim
            && !fold_for_discard
            && store
                .session_prefix_note_refresh(session_ref)
                .map_err(store_error)?
                .is_none()
        {
            writer.persist_fold_state(store).map_err(store_error)?;
            // No ordinary fold is due, so this pass may take one bounded
            // compaction step. Each pass and each completed step raise the
            // barrier count, which makes an ordinary fold due above even
            // without new appends.
            {
                writer_compaction_step(
                    store,
                    target,
                    ks,
                    session_ref,
                    &mut writer,
                    account_generation,
                )?;
            }
            return Ok(session::WriterOutcome::Uploaded(uploaded));
        }

        let current = read_verified_session_head(
            target,
            ks,
            session_ref,
            Some(store),
            None,
            ObjectReadCaller::WriterPublishRecheck,
        )
        .map_err(|error| ("writer_token_failed".into(), error.into_message()))?;
        if !current.matches_publication_base(&base) || current.status["unexpired"] != true {
            // Prepared tails extend the original base, not a head that moved
            // while they were prepared. Reverify before uploading any of them.
            return Err((
                "lease_acquiring".into(),
                "session head or lease changed during writer pass".into(),
            ));
        }
        let VerifiedSessionHead {
            status,
            token: current,
            ..
        } = current;
        let term = status["term"].as_u64().ok_or((
            "writer_cloud_failed".into(),
            "session status has no term".into(),
        ))?;
        let expected_blob_b3 = current
            .as_ref()
            .map_or([0; 32], |(blob, _)| blob.object_b3());
        let predecessor_header_hash = match current.as_ref() {
            Some(_) => status["currentHeaderHash"]
                .as_str()
                .and_then(hex_to_32)
                .ok_or((
                    "writer_cloud_failed".into(),
                    "session status has no current header hash".into(),
                ))?,
            None => [0; 32],
        };
        let holder_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let mut body = match current {
            Some((_, signed)) => {
                let mut body = signed.body;
                let predecessor = body
                    .plaintext_hash()
                    .map_err(|error| ("writer_token_failed".into(), format!("{error:?}")))?;
                body.predecessor_token_hash = predecessor;
                body.token_seq = body.token_seq.saturating_add(1);
                body
            }
            None => engram_core::cloud::token::TokenBody {
                fmt: engram_core::cloud::token::TOKEN_FMT,
                account_id: ks.account_id,
                session_ref,
                term,
                account_generation,
                holder: ks.device_pseudonym,
                token_seq: 1,
                predecessor_token_hash: [0; 32],
                control_head: ks.control_head,
                lineage_id: session_ref,
                last_seq: 0,
                fence_epoch: term,
                folded_commit: None,
                tails: Vec::new(),
                hints: engram_core::cloud::token::TokenHints {
                    segment_id: session_ref,
                    end_offset: 0,
                    end_hash: [0; 32],
                },
            },
        };
        body.term = term;
        body.account_generation = account_generation;
        body.holder = ks.device_pseudonym;
        body.control_head = ks.control_head;
        writer.extend_checkpoint(&mut body, &completed, key_epoch);
        if let Some(last) = completed.last() {
            body.hints.segment_id = last.object_id;
            body.hints.end_offset = last.last_seq;
            body.hints.end_hash = last.digest;
        }
        let token_seq = body.token_seq;
        let build_context = session::writer::TokenBuildContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch,
            bmk,
            predecessor_header_hash,
        };
        // The local fold counters can undercount the cloud's header interval,
        // for example after a takeover inherits a long interval or after a
        // crash before the counters were saved. The cloud refuses a header
        // past the limit unless it is a fold, so a full interval forces one.
        let fold_due = first_copy_through.is_some()
            || local_backlog.is_some()
            || writer.fold_due(now)
            || force_fold
            || fold_for_discard
            || header_interval_full(&status);
        if fold_due {
            // A direct local fold covers its bounded durable suffix, whereas a
            // tail-backed fold must stop at the uploaded-through position.
            body.last_seq = if first_copy_through.is_some() {
                head_last_seq
            } else {
                local_backlog
                    .as_ref()
                    .map_or_else(|| writer.fold_last_seq(), |input| input.last_seq)
            };
            // A receipt can prove the head without reading this interval.
            // Authenticate the bytes separately before publishing them.
            let header_interval = verified_live_header_interval(target, &status, ks, session_ref)
                .map_err(|error| ("writer_fold_failed".into(), error))?;
            let archive = if header_interval.is_empty() {
                None
            } else {
                Some(
                    prepare_header_archive_upload(
                        ks.account_id,
                        ks.keyset_id,
                        key_epoch,
                        bmk,
                        session_ref,
                        writer.consume_claim_seq(),
                        &engram_core::cloud::token::encode_header_archive(&header_interval),
                    )
                    .map_err(|error| ("writer_fold_failed".into(), error))?,
                )
            };
            let archive_refs: Vec<_> = archive
                .iter()
                .map(|(_, reference)| reference.clone())
                .collect();
            // ESC2/ESI2 objects are written only once the operator has set
            // the cloud plane to the retention version; until then the fold
            // stays ESC1 exactly as before.
            let plane = session_plane_version(target);
            let plane_version = if first_copy_through.is_some() {
                plane.map_err(cloud_route_error)?
            } else {
                // An existing legacy head can still fold without the new formats.
                // A head using the newer format will wait rather than write the older format.
                plane.unwrap_or(2)
            };
            let input = if let Some(through) = first_copy_through {
                session::state::FoldInput::FirstCopy { through }
            } else {
                local_backlog.map_or(
                    session::state::FoldInput::UploadedTails,
                    session::state::FoldInput::LocalBacklog,
                )
            };
            let incremental = session::state::plan_incremental_fold_with_plane(
                target,
                ks,
                &body,
                &mut writer,
                store,
                &archive_refs,
                writer_fold_limits(),
                input,
                plane_version,
            )
            .map_err(session_fold_error)?;
            body.last_seq = incremental.state.folded_seq;
            body.folded_commit = Some(incremental.commit_ref.clone());
            body.tails.clear();
            // Every older archive is already a leaf child. Only the archive
            // for the interval being closed needs direct token protection.
            let marker = archive
                .as_ref()
                .map(|(_, reference)| {
                    engram_core::cloud::token::FoldMarker::new(
                        reference.clone(),
                        vec![reference.clone()],
                    )
                })
                .transpose()
                .map_err(|error| ("writer_fold_failed".into(), format!("{error:?}")))?;
            let token = session::writer::build_fold_token_v3(
                &build_context,
                body,
                &holder_key,
                marker.as_ref(),
            )
            .map_err(|error| ("writer_token_failed".into(), format!("{error:?}")))?;
            let mut union =
                engram_core::cloud::session_gateway::TokenCasRequest::protected_union_for(
                    &token.body,
                    marker.as_ref(),
                )
                .map_err(|error| ("writer_token_failed".into(), format!("{error:?}")))?;
            union.extend(
                session::state::commit_roots(&incremental.state)
                    .iter()
                    .map(|reference| reference.object_id),
            );
            union.push(token.blob.object_id);
            union.sort_unstable();
            union.dedup();
            let request =
                session::writer::token_cas_request(term, expected_blob_b3, token, marker, union);
            let token_claim_seq = writer.consume_claim_seq();
            writer.persist_claim_seq(store).map_err(store_error)?;
            let (mut plan, fallback) = persistable_writer_fold(
                ks,
                &incremental.fold,
                archive.as_ref().map(|(upload, _)| upload),
                &request,
                token_claim_seq,
            )
            .map_err(|error| ("writer_fold_failed".into(), error))?;
            if let Some(retention) = &incremental.retention {
                // Completion writes this signed state as the local confirmed
                // mirror (floors, ends, reservations) in the same transaction.
                plan.plane_version = plane_version;
                plan.confirmed_state = Some(confirmed_session_state(
                    retention,
                    incremental.state.folded_seq,
                ));
            }
            let mut index_ids: Vec<_> = incremental
                .state
                .closed_super_indexes
                .iter()
                .chain(incremental.state.open_super_index.iter())
                .chain(incremental.state.open_leaf.iter())
                .map(|reference| reference.object_id)
                .collect();
            drop(incremental);
            index_ids.sort_unstable();
            let payload = request
                .encode_with_index_ids(&index_ids)
                .map_err(|error| ("writer_fold_failed".into(), format!("{error:?}")))?;
            writer_fold_crash_point("before_plan")?;
            {
                let _guard = FOLD_RECOVERY_LANE.lock().unwrap();
                let mut journal = read_fold_journal(store, session_ref)
                    .map_err(|error| ("writer_fold_failed".into(), error))?;
                if first_copy_through.is_some_and(|through| plan.last_seq < through) {
                    journal.first_copy_through = first_copy_through;
                }
                journal.publications.push(FoldPublication {
                    plan: plan.clone(),
                    cas_payload: payload,
                });
                write_fold_journal(store, session_ref, &journal)
                    .map_err(|error| ("writer_fold_failed".into(), error))?;
                // Save fallback input and plan under the same local lane as
                // the publication journal, before renewal can inspect it.
                store
                    .put_writer_fold_plan(session_ref, &plan, &fallback)
                    .map_err(store_error)?;
            }
            drop(fallback);
            // Both the exact publication and fallback WAL input are durable
            // before the first declaration, claim or PUT of a fold object.
            writer_fold_crash_point("after_plan")?;
            resume_writer_fold(
                store,
                target,
                ks,
                session_ref,
                &plan,
                ObjectReadCaller::WriterCommitIndex,
            )?;
            return Ok(session::WriterOutcome::Uploaded(uploaded));
        }
        let folded_ids = body
            .folded_commit
            .as_ref()
            .map(|reference| {
                session::state::fold_refs(target, ks, reference, ObjectReadCaller::WriterTailRoots)
            })
            .transpose()
            .map_err(|error| ("writer_fold_failed".into(), error))?
            .unwrap_or_default();
        let root_hash = body
            .plaintext_hash()
            .map_err(|error| ("writer_token_failed".into(), format!("{error:?}")))?;
        let token = session::writer::build_checkpoint_token_v3(&build_context, body, &holder_key)
            .map_err(|error| ("writer_token_failed".into(), format!("{error:?}")))?;
        let mut protected_union =
            engram_core::cloud::session_gateway::TokenCasRequest::protected_union_for(
                &token.body,
                None,
            )
            .map_err(|error| ("writer_token_failed".into(), format!("{error:?}")))?;
        protected_union.extend(folded_ids.iter().map(|reference| reference.object_id));
        protected_union.extend(
            session_archive_ids(&status).map_err(|error| ("writer_fold_failed".into(), error))?,
        );
        protected_union.push(token.blob.object_id);
        protected_union.sort_unstable();
        protected_union.dedup();
        let request = session::writer::token_cas_request(
            term,
            expected_blob_b3,
            token,
            None,
            protected_union,
        );
        let token_claim_seq = writer.consume_claim_seq();
        writer.persist_claim_seq(store).map_err(store_error)?;
        if fresh_tails && !completed.is_empty() {
            let tails = store
                .completed_tail_uploads(session_ref)
                .map_err(store_error)?;
            super::checkpoint::freeze_checkpoint(
                store,
                session_ref,
                &request,
                token_claim_seq,
                tails,
            )?;
            super::checkpoint::upload_frozen_checkpoint(store, target, ks, session_ref, &request)?;
        } else {
            upload_prepared_tails_v3(store, target, ks, session_ref, head_last_seq)?;
            if !completed.is_empty() {
                writer_fold_crash_point("after_tail")?;
            }
        }
        let mut publisher = session::lease_driver::CloudTokenCasPublisher {
            object_read_caller: ObjectReadCaller::WriterCommitIndex,
            keystore: ks,
            token_claim_seq,
            store,
            target: target.clone(),
            account_id: ks.account_id,
            session_ref,
            account_generation,
        };
        writer
            .cas_token(store, &mut publisher, request, std::time::Instant::now())
            .map_err(|error| session_writer_error(error, "writer_token_failed"))?;
        store
            .put_session_root(&engram_store::SessionRootRow {
                session_ref,
                last_verified_token_hash: root_hash,
                token_seq,
            })
            .map_err(store_error)?;
        writer.persist_claim_seq(store).map_err(store_error)?;
        writer
            .persist_uploaded_through(store)
            .map_err(store_error)?;
        for tail in completed {
            store
                .clear_completed_tail_upload(session_ref, tail.object_id)
                .map_err(store_error)?;
        }
        writer.persist_fold_state(store).map_err(store_error)?;
        Ok(session::WriterOutcome::Uploaded(uploaded))
    }

    pub(crate) fn session_stop_eval(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session stop evaluation requires the module store".into(),
        ))?;
        let row = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or(("not_found".into(), "session has not been registered".into()))?;
        // A keystore or vault failure refuses under its own code. Skipping the
        // cloud evaluation instead would report the session as evaluated with
        // no classification, as if this device had no cloud to ask.
        let classification = if let (Some(ks), Some(target)) =
            (self.enrollment_checked()?, self.cloud_target(params))
        {
            ensure_worker_token_resyncing(&target, &ks, self.keystore.as_ref())
                .map_err(|error| ("cloud_credential_failed".into(), format!("{error:?}")))?;
            let transport = session::lease_driver::CloudLeaseTransport {
                target,
                account_id: ks.account_id,
                session_ref,
                holder: ks.device_pseudonym,
            };
            let mut driver =
                session::lease_driver::LeaseDriver::load(store, session_ref, transport)
                    .map_err(|error| ("lease_driver_failed".into(), format!("{error:?}")))?;
            Some(
                driver
                    .stop_eval()
                    .map_err(|error| ("stop_eval_failed".into(), format!("{error:?}")))?,
            )
        } else {
            None
        };
        let state = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .unwrap_or(row);
        Ok(json!({
            "sessionRef": hex16(&session_ref),
            "evaluated": true,
            "leaseState": state.state.as_str(),
            "classification": classification.map(|value| json!({
                "term": value.term,
                "baseTokenHash": hex32(&value.base_token_hash),
                "cloudDurable": value.cloud_durable,
            })),
        }))
    }

    pub(crate) fn session_seed_fence(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let session_ref = Self::session_ref(params)?;
        let store = self.store.as_ref().ok_or((
            "no_storage".into(),
            "session seed requires the module store".into(),
        ))?;
        let row = store
            .get_lease_state(session_ref)
            .map_err(store_error)?
            .ok_or(("not_found".into(), "session has not been registered".into()))?;
        // A keystore or vault failure keeps its own code rather than reading
        // as a missing cloud target.
        let (ks, target) = match (self.enrollment_checked()?, self.cloud_target(params)) {
            (Some(ks), Some(target)) => {
                ensure_worker_token_resyncing(&target, &ks, self.keystore.as_ref())
                    .map_err(|error| ("cloud_credential_failed".into(), format!("{error:?}")))?;
                (ks, target)
            }
            _ => {
                return Err((
                    "cloud_target_required".into(),
                    "session.seed_fence requires the current cloud token".into(),
                ))
            }
        };
        let token_fence_epoch =
            read_session_fence_epoch(&target, &ks, session_ref, ObjectReadCaller::SessionAdmin)
                .map_err(|error| ("token_read_failed".into(), error))?;
        let fence_epoch = token_fence_epoch.saturating_add(1);
        Ok(
            json!({ "sessionRef": hex16(&session_ref), "fenceEpoch": fence_epoch, "cloudTerm": row.classification_term.unwrap_or(0) }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{session_fix_acquire, session_fix_pub, session_worker_fixture};
    use engram_core::control::{self, RecordBody};
    use engram_worker_harness::{proxy::RecordingProxy, HarnessBindings};

    #[test]
    fn normal_writer_pass_reads_a_base_and_a_fresh_verified_head() {
        let _kdf = crate::test_support::kdf();
        let _serial = crate::test_support::SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = *b"writer-head-read";
        let Some((_worker, path, state, target, _)) =
            session_worker_fixture(id, HarnessBindings::default())
        else {
            return;
        };
        let _dir = session::TestDirectory(path);
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let ks = state.enrollment().unwrap();
        crate::test_support::door_admit(&state, id, 0, b"base").unwrap();
        state.drive_session_writer(&target, &ks, id, false).unwrap();
        let base = read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap()
            .1;
        assert_eq!(base.body.last_seq, 1);
        assert_eq!(base.body.tails.len(), 1);
        crate::test_support::door_admit(&state, id, 4, b"suffix").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        session::device_lease::SESSION_STATUS_READS.set(0);
        state.drive_session_writer(&target, &ks, id, false).unwrap();
        let reads = session::device_lease::SESSION_STATUS_READS.get();
        let head = read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap()
            .1;
        assert_eq!(head.body.last_seq, 2);
        assert_eq!(head.body.tails.len(), 2);
        println!("normal writer pass called session_status {reads} times");
        assert_eq!(reads, 2);
    }

    #[test]
    fn synced_missing_epoch_fences_session_uploads_real_worker() {
        let _serial = crate::test_support::SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = *b"missing-epoch-01";
        let Some((worker, path, state, rotation_target, mut params)) =
            session_worker_fixture(id, HarnessBindings::default())
        else {
            return;
        };
        let _dir = session::TestDirectory(path);
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        params["workerUrl"] = proxy.url().into();
        let target = cloud::CloudTarget::new(proxy.url(), rotation_target.jwt.clone(), None);
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();

        // Publish a small tail and checkpoint before rotating so the old
        // epoch's ciphertext can be read again after the writer is fenced.
        request_session_flush(&state, id).unwrap();
        params["walBytes"] = "aa".into();
        let admitted = session_mutation(&state, SESSION_ADMIT_OP, &params).unwrap();
        assert_eq!(admitted["admittedWalSeq"], 1);
        let (old_blob, old_token) =
            read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
                .unwrap()
                .unwrap();
        assert_eq!(old_token.body.last_seq, 1);
        assert_eq!(old_token.body.tails.len(), 1);
        proxy.take_requests();

        let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let mut copy = vec![27; 96];
        copy[..4].copy_from_slice(b"ENGW");
        rotation_target.ensure_worker_token(&ks).unwrap();
        rotation_target
            .put_rotation_wrapper(&ks.account_id, &signer, &[26; 32], &copy, 1)
            .unwrap();
        let rotation = control::sign_record(
            ks.control_head,
            ks.control_seq + 1,
            &signer,
            RecordBody::KeyRotate {
                new_key_epoch: 1,
                new_wrapper_locator: [26; 32],
                new_wrapper_ct_hash: *blake3::hash(&copy).as_bytes(),
                new_recovery_authority_pubkey: ed25519_dalek::SigningKey::from_bytes(&[23; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [28; 32],
                ts: 2,
            },
        );
        let rotated_head = control::record_hash(&rotation);
        let account = ks.account_id;
        rotation_target.ensure_worker_token(&ks).unwrap();
        session::lease_driver::TOKEN_CAS_TEST_HOOK.with(|hook| {
            hook.replace(Some(Box::new(move || {
                rotation_target
                    .control_append(
                        account,
                        &signer,
                        rotation.parent,
                        control::record_to_bytes(&rotation),
                    )
                    .unwrap();
            })));
        });
        store.put_writer_schedule(id, 0, 250).unwrap();

        let retry = state.drive_session_writer(&target, &ks, id, true);
        assert_eq!(
            retry.err().map(|(code, _)| code).as_deref(),
            Some("keys_out_of_date"),
            "stale CAS retry"
        );
        let synced = state.enrollment().unwrap();
        assert_eq!(synced.control_head, rotated_head);
        assert_eq!(synced.verified_key_epoch, Some(1));
        assert!(synced.bmk_for_epoch(1).is_none());
        assert_eq!(
            proxy
                .take_requests()
                .iter()
                .filter(|r| r
                    .json_body
                    .as_ref()
                    .is_some_and(|b| b["operation"] == "v3.session_cas"))
                .count(),
            1,
            "only the original, stale CAS may be sent"
        );
        let (blob, token) =
            read_current_session_token(&target, &synced, id, crate::ObjectReadCaller::Other)
                .unwrap()
                .unwrap();
        assert_eq!(blob.object_id, old_blob.object_id);
        assert_eq!(token.body.last_seq, 1);

        let claim_seq = store.writer_claim_seq(id).unwrap();
        request_session_flush(&state, id).unwrap();
        params["walBytes"] = "bb".into();
        let admitted = session_mutation(&state, SESSION_ADMIT_OP, &params).unwrap();
        assert_eq!(admitted["admittedWalSeq"], 2);
        assert_eq!(
            admitted["writerUpload"]["error"], "keys_out_of_date",
            "tail and checkpoint"
        );
        assert_eq!(
            state
                .drive_session_writer(&target, &synced, id, true)
                .err()
                .map(|(code, _)| code)
                .as_deref(),
            Some("keys_out_of_date"),
            "fold"
        );
        assert_eq!(store.writer_claim_seq(id).unwrap(), claim_seq);
        assert_eq!(store.session_wal_watermark(id).unwrap(), 2);
        assert!(store.pending_tail_claim(id).unwrap().is_none());
        assert!(store.pending_writer_fold_plan(id).unwrap().is_none());
        assert!(store.session_cas_intent_v3(id).unwrap().is_none());
    }
}
