mod capacity;
pub(crate) mod newest_backup;
pub(crate) mod outage;
pub(crate) mod recovery;
mod restored_base;
pub(crate) mod retention;
pub(crate) mod uploaded_staging;
pub(crate) mod waiting;

pub(crate) use capacity::{BACKUP_SERVICE_UPDATE_CODE, BACKUP_SERVICE_UPDATE_SENTENCE};
pub(crate) use recovery::*;

use crate::*;
use engram_store::BackupRunTrigger;
use management::{
    app_causes::BackupObservation,
    started::{OperationRefusal, OperationReply},
};

fn can_publish_local_genesis(ks: &keystore::Keystore) -> bool {
    use engram_core::control::{record_from_bytes, record_hash, RecordBody};

    if ks.cloud_account || ks.control_seq != 0 || ks.account_generation != 0 {
        return false;
    }
    let Some(genesis) = record_from_bytes(&ks.genesis_wire) else {
        return false;
    };
    genesis.seq == 0
        && record_hash(&genesis) == ks.control_head
        && genesis.signer_pubkey
            == ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
                .verifying_key()
                .to_bytes()
        && matches!(genesis.body, RecordBody::Genesis { account_id, keyset_id, .. }
            if account_id == ks.account_id && keyset_id == ks.keyset_id)
}

/// Removes an owned scratch directory on scope exit until its caller reaches
/// the durable handoff where later recovery must preserve it. Process
/// termination bypasses `Drop`, so each use that can contain plaintext also
/// needs a startup reclaim based on its durable state.
pub(crate) struct ProvisionalDirectory {
    pub(crate) path: PathBuf,
    pub(crate) armed: bool,
}

impl ProvisionalDirectory {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ProvisionalDirectory {
    fn drop(&mut self) {
        if self.armed {
            // A drop cannot report. A directory this fails to remove is the
            // same leftover a process kill leaves, which the startup reclaim
            // for each use already removes.
            if let Err(error) = std::fs::remove_dir_all(&self.path) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(
                        path = %self.path.display(),
                        error = %error,
                        "could not remove a temporary folder; the next start removes it"
                    );
                }
            }
        }
    }
}

pub(crate) fn commit_generation_after_staging_barrier(
    staging: &engram_core::staging::Staging<'_>,
    journal: &engram_core::staging::Journal,
    mint_object_id: &mut dyn FnMut() -> [u8; 16],
    additional_object_ids: &[[u8; 16]],
    backup_source_expected: bool,
    record_generation: impl FnOnce() -> Result<u64, engram_store::EngramStoreError>,
) -> Result<(u64, u64), (String, String)> {
    let journal_bytes = if backup_source_expected {
        staging.write_journal_with_backup_source(journal, mint_object_id, additional_object_ids)
    } else {
        staging.write_journal(journal, mint_object_id, additional_object_ids)
    }
    .map_err(|error| {
        (
            "capture_failed".to_string(),
            format!("staging barrier: {error:?}"),
        )
    })?;
    let sequence =
        record_generation().map_err(|error| ("store_failed".to_string(), format!("{error}")))?;
    Ok((sequence, journal_bytes))
}

/// Log the account's cloud quota (usedBytes / quotaBytes) to stderr.
/// Diagnostic for publishes refused at the account's storage safety ceiling
/// (`storage_ceiling_exceeded`): surfaces the real
/// numbers in the supervisor log instead of guessing whether the account
/// is genuinely full or the reserve is inflated by duplicate objects from
/// an empty-map capture.
///
/// Mints a worker token before reading. `/state` is bearer-gated, and under
/// the collapsed device-auth profile the account JWT on disk is expired by
/// design, so a target built without a token falls back to that dead JWT and
/// the read fails 401 on every scheduler tick. Publishing is unaffected,
/// because it mints first, so a 401 here once read as a credential outage
/// while publishing was actually blocked by something else. A diagnostic that
/// cannot read is worse than none: it reports a failure of itself in the
/// vocabulary of the thing it was watching.
pub(crate) fn log_cloud_quota(state: &EngramState) {
    let Some(ks) = state.enrollment() else {
        tracing::debug!(reason = "not_enrolled", "the cloud storage use is not read");
        return;
    };
    let Some(target) = state.cloud_worker_target(&json!({}), &ks, state.keystore.as_ref()) else {
        tracing::debug!(
            reason = "cloud_not_ready",
            "the cloud storage use is not read"
        );
        return;
    };
    match target.get_state(&ks.account_id) {
        Ok(st) => match (
            st.get("used_bytes").and_then(serde_json::Value::as_u64),
            st.get("quota_bytes").and_then(serde_json::Value::as_u64),
        ) {
            (Some(used), Some(quota)) => {
                tracing::info!(
                    used_bytes = used,
                    quota_bytes = quota,
                    "read the cloud storage use"
                )
            }
            _ => tracing::warn!("the cloud did not report its storage use"),
        },
        Err(e) => tracing::warn!(error = ?e, "could not read the cloud storage use"),
    }
}

/// Publish at most one healthy staged generation, preferring the freshest full
/// snapshot while continuing past plans that delete themselves as unpublishable.
/// Keeping the walk here makes the queue progress rule directly testable without
/// waiting for the five-minute ticker.
pub(crate) async fn drain_staged_backlog(
    state: Arc<EngramState>,
    publish_params: serde_json::Value,
) -> bool {
    // The listing is a SQLite read, so it runs on the blocking pool like
    // every other store access from this loop. A failed read is logged and
    // drains nothing this tick; it is not an empty backlog.
    let list_state = Arc::clone(&state);
    let unpublished = match tokio::task::spawn_blocking(move || {
        list_state
            .store
            .as_ref()
            .map(EngramState::staged_upload_order)
    })
    .await
    {
        Ok(None) => Vec::new(),
        Ok(Some(Ok(rows))) => rows,
        Ok(Some(Err((code, error)))) => {
            tracing::warn!(
                code = %code,
                error = %error,
                "waiting backups are not uploaded, because they could not be listed"
            );
            return false;
        }
        Err(join) => {
            tracing::warn!(error = %join, "listing the waiting backups stopped unexpectedly");
            return false;
        }
    };
    // Newest first, so a successful publish preserves the freshest sibling. A
    // failure that retires an unusable generation moves on to an older one,
    // so one bad generation cannot block the queue.
    for row in unpublished {
        let drain_state = Arc::clone(&state);
        let seq = row.device_seq;
        let mut params = publish_params.clone();
        params["generation"] = json!(seq);
        let outcome = backup_thread::spawn(move || {
            drain_state.backup_publish_for_caller(&params, engram_store::CaptureCaller::Scheduler)
        })
        .await;
        match outcome {
            Ok(Ok(response)) if response["published"] == true => {
                tracing::info!(
                    generation_ref = %response["generation"],
                    "uploaded a waiting backup"
                );
                return true;
            }
            Ok(Ok(_)) => break,
            Ok(Err((code, _))) if code == STAGED_GENERATION_RETIRED => continue,
            Ok(Err((code, _))) if code == backup_app::pause::PAUSED || code == "busy" => break,
            Ok(Err((code, message))) => {
                tracing::warn!(
                    generation_ref = seq,
                    code = %code,
                    detail = %message,
                    "could not upload a waiting backup"
                );
                if code == "staging_missing" {
                    // This could be a transient local read failure. Leave the
                    // row and its files alone and try the other backups.
                    continue;
                }
                // CloudTarget uses reqwest's blocking client. Keep its quota
                // diagnostic on the blocking pool too; dropping that client's
                // private runtime on this async task panics and kills the drain.
                let quota_state = Arc::clone(&state);
                if let Err(join) =
                    tokio::task::spawn_blocking(move || log_cloud_quota(&quota_state)).await
                {
                    tracing::warn!(
                        error = %join,
                        "reading the cloud storage use stopped unexpectedly"
                    );
                }
                if code != "stale_dedup_plan" && code != engram_store::RESERVATION_ENDED_CODE {
                    break;
                }
            }
            Err(join) => {
                tracing::error!(
                    generation_ref = seq,
                    error = %join,
                    "uploading a waiting backup stopped unexpectedly"
                );
                break;
            }
        }
    }
    false
}

impl EngramState {
    pub(crate) fn export_generation(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let _guard = RunGuard::acquire_over_upload(self, RunKind::Restore)?;
        self.explain_read(self.export_generation_inner(params, None))
    }

    pub(crate) fn validate_export_job(
        &self,
        params: &serde_json::Value,
        ks: &keystore::Keystore,
    ) -> Result<(), (String, String)> {
        let (generation_seq, dir) = export_params(params)?;
        refuse_other_device_generation(
            params,
            &ks.device_pseudonym,
            EXPORT_GENERATION_OP,
            Some(generation_seq),
        )?;
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        export::validate_destination(kf, std::path::Path::new(dir))
            .map_err(|error| ("export_failed".into(), error.to_string()))?;
        // Without a Worker, fail for a missing ledger row before prompting.
        // With a Worker, a missing row can still have a signed deletion.
        if self.cloud_target_for_read(params)?.is_none() {
            self.preflight_export_point(ks, params, None, true)?;
        }
        Ok(())
    }

    pub(crate) fn preflight_export_job(
        &self,
        params: &serde_json::Value,
        ks: &keystore::Keystore,
    ) -> Result<(), (String, String)> {
        let target = self.cloud_worker_target_for_read(params, ks)?;
        self.preflight_export_point(ks, params, target.as_ref(), true)
    }

    fn preflight_export_point(
        &self,
        ks: &keystore::Keystore,
        params: &serde_json::Value,
        target: Option<&cloud::CloudTarget>,
        for_job: bool,
    ) -> Result<(), (String, String)> {
        let (rank, _) = export_params(params)?;
        let choice = restore_runtime::identity::Choice::of_export(params)?;
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let local = store.generation(Some(rank)).map_err(store_error)?;
        let allow_offline = || {
            Ok((for_job && local.is_none())
                || crate::generation_deletions::generation_allows_offline(store, local.as_ref())?)
        };
        if let Some(chain) = self.generation_read_chain(ks, target, allow_offline)? {
            chain.check_requested(target, ks, ks.device_pseudonym, rank, local.as_ref())?;
            if let Some(target) = target {
                choice.number_is_taken(target, ks, local.as_ref(), !for_job)?;
            }
        }
        let Some(local) = local else {
            return Err((
                "export_failed".into(),
                export::ExportError::GenerationNotFound(rank).to_string(),
            ));
        };
        choice.check_manifest(local.manifest_object_id, rank)
    }

    pub(crate) fn export_generation_inner(
        &self,
        params: &serde_json::Value,
        job: Option<&crate::backup_app::jobs::Job>,
    ) -> Result<serde_json::Value, (String, String)> {
        let (generation_seq, dir) = export_params(params)?;
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let keystore_file = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let keystore = self
            .enrollment_checked()?
            .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?;
        if job.is_some_and(|job| job.account() != keystore.account_id) {
            return Err(("not_enrolled".into(), "The backup account changed.".into()));
        }
        refuse_other_device_generation(
            params,
            &keystore.device_pseudonym,
            EXPORT_GENERATION_OP,
            Some(generation_seq),
        )?;
        self.note_generation_read(
            keystore.account_id,
            keystore.device_pseudonym,
            generation_seq,
        );
        let target = self.cloud_target_for_read(params)?.ok_or((
            "export_cloud_not_configured".into(),
            "this computer is not set up for cloud backup".into(),
        ))?;
        let reads = cloud::ReadRun::bounded();
        let target = target.with_read_run(match job {
            Some(job) => reads.until(job.stop()),
            None => reads,
        });
        // No cloud-plane version preflight here: export only READS objects, and
        // the cutover runbook exports against the old Worker before deploying
        // the new one. The preflight guards mutating calls.
        let token = ensure_worker_token_resyncing(&target, &keystore, Some(keystore_file));
        if matches!(&token, Err(error) if error.is_device_not_enrolled_refusal()) {
            return Err(backup_app::not_in_backup());
        }
        if job.is_none() {
            self.preflight_export_point(&keystore, params, Some(&target), false)?;
        }
        if let Err(error) = token {
            // An outage doesn't refuse the export yet: the cached recovery copy
            // can stand in for the cloud's, and the cloud may answer again for
            // the objects. Staging can't stand in for those, because it holds
            // no data object that was already uploaded. A refused credential
            // would refuse every object too, so it ends here.
            if !export::wrapper_cloud_unavailable(&error) {
                return Err(("cloud_credential_failed".into(), format!("{error:?}")));
            }
        }
        let path = std::path::Path::new(dir);
        let result = match job {
            Some(job) => export::export_generation_inner(
                store,
                keystore_file,
                &keystore,
                &target,
                generation_seq,
                path,
                Some(job),
            ),
            None => export::export_generation(
                store,
                keystore_file,
                &keystore,
                &target,
                generation_seq,
                path,
            ),
        }
        .map_err(|error| ("export_failed".into(), error.to_string()))?;
        if !result.missing.is_empty() || result.not_asked > 0 {
            let mut detail = format!("export retained at {dir} for inspection, but ");
            if !result.missing.is_empty() {
                detail.push_str(&format!(
                    "{} objects are missing or invalid: {}. ",
                    result.missing.len(),
                    result.missing.join(", ")
                ));
            }
            if result.unreadable > 0 {
                detail.push_str(&format!(
                    "The cloud could not be read for {} of them, which doesn't mean the backup \
                     is damaged; export again once it can be reached. ",
                    result.unreadable
                ));
            }
            if result.not_asked > 0 {
                detail.push_str(&format!(
                    "{} objects were left out without asking for them, because the cloud had \
                     stopped answering; export again once it can be reached. ",
                    result.not_asked
                ));
            }
            return Err(("export_incomplete".into(), detail.trim_end().into()));
        }
        serde_json::to_value(result).map_err(|error| ("export_failed".into(), error.to_string()))
    }

    /// Resume a staged publication, or recapture once when its source head has
    /// been superseded and its immutable reuse inventory is no longer safe.
    #[cfg(test)]
    pub(crate) fn backup_publish(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.backup_publish_staged(params)
            .map(|reply| reply.value)
            .map_err(|refusal| refusal.legacy)
    }

    pub(crate) fn backup_publish_staged(
        &self,
        params: &serde_json::Value,
    ) -> Result<OperationReply, OperationRefusal> {
        let mut observation = None;
        let result = self.backup_publish_for_caller_observed(
            params,
            engram_store::CaptureCaller::Management,
            &mut observation,
        );
        match result {
            Ok(value) => Ok(OperationReply {
                value,
                upload_stop: BackupObservation::upload_stop(observation),
                overview_causes: None,
            }),
            Err(legacy) => {
                let mut refusal = OperationRefusal::uncertain(legacy);
                refusal.backup_observation = observation;
                Err(refusal)
            }
        }
    }

    pub(crate) fn backup_publish_for_caller(
        &self,
        params: &serde_json::Value,
        caller: engram_store::CaptureCaller,
    ) -> Result<serde_json::Value, (String, String)> {
        self.backup_publish_for_caller_observed(params, caller, &mut None)
    }

    fn backup_publish_for_caller_observed(
        &self,
        params: &serde_json::Value,
        caller: engram_store::CaptureCaller,
        observation: &mut Option<BackupObservation>,
    ) -> Result<serde_json::Value, (String, String)> {
        let guard = RunGuard::acquire(self, RunKind::Publish)?;
        if caller == engram_store::CaptureCaller::Scheduler {
            guard.nobody_asked();
        }
        let scope = self.store.as_ref().zip(
            self.enrollment_checked()
                .ok()
                .flatten()
                .map(|ks| ks.account_id),
        );
        if caller == engram_store::CaptureCaller::Scheduler {
            if let Some((store, account)) = scope {
                backup_app::pause::admit_scheduled(store, account, backup_app::now_ms())?;
            }
        }
        let activity = scope.map(|(_, account)| self.backup_activity.start(account, false));
        let mut result = self.backup_publish_inner_observed(params, observation);
        if caller == engram_store::CaptureCaller::Scheduler
            && result
                .as_ref()
                .is_err_and(|(code, _)| code == "staging_missing")
        {
            if let Some(seq) = params["generation"].as_u64() {
                self.unreadable_waiting_backups
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(seq);
            }
        }
        if let (Some((store, account)), Some(activity)) = (scope, &activity) {
            if activity.history().1.is_some() {
                backup_app::history::completed(
                    activity,
                    store,
                    account,
                    BackupRunTrigger::Retry,
                    params,
                    &result,
                    false,
                );
            }
        }
        if matches!(&result, Err((code, _)) if code == "stale_publication_base") {
            *observation = None;
            drop(activity);
            // A replan is a new capture, not the successful end of the old
            // upload. Admit it separately in case a pause arrived mid-upload.
            if caller == engram_store::CaptureCaller::Scheduler {
                if let Some((store, account)) = scope {
                    backup_app::pause::admit_scheduled(store, account, backup_app::now_ms())?;
                }
            }
            let admission = crate::restore_runtime::confirmed::admit_backup(self)?;
            admission.check_explicit(params)?;
            let environment = measure_capture_environment(self, params, &admission);
            // A full backup overtaken by a partial one stays staged until the
            // recapture is published, so the scheduler comes back here on every
            // sample. Repeated failures must stop that as they stop its own
            // captures.
            if caller == engram_store::CaptureCaller::Scheduler
                && capture_failure_gate_holds(self, &environment) != Some(false)
            {
                self.refresh_health_cache();
                return result;
            }
            let activity = scope.map(|(_, account)| self.backup_activity.start(account, true));
            let mut cost = None;
            let mut run = capture::run::RunContext::admitted(caller, admission);
            run.recaptured_for_new_base = true;
            result = self.backup_run_in_context(params, &mut cost, &mut run);
            if let (Some((store, account)), Some(activity)) = (scope, &activity) {
                backup_app::history::completed(
                    activity,
                    store,
                    account,
                    BackupRunTrigger::Capture(capture::run::generation_trigger(caller)),
                    params,
                    &result,
                    false,
                );
            }
            if let Some(store) = &self.store {
                let outcome = self.outcome_for_the_count(&run, &result);
                store
                    .record_capture_attempt_with_cost(
                        outcome.as_ref().map(|(code, _)| code.as_str()),
                        outcome.as_ref().map(|(_, detail)| detail.as_str()),
                        cost.map(|cost| engram_store::CaptureAttemptCost {
                            bytes_read: cost.source_bytes_read,
                            bytes_written: cost.local_bytes_written,
                        }),
                        Some(environment.token()),
                        caller,
                    )
                    .map_err(store_error)?;
            }
            self.refresh_health_cache();
            *observation = run.observation;
            return result;
        }
        self.refresh_health_cache();
        result
    }

    #[cfg(test)]
    pub(crate) fn backup_publish_inner(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.backup_publish_inner_observed(params, &mut None)
    }

    fn backup_publish_inner_observed(
        &self,
        params: &serde_json::Value,
        observation: &mut Option<BackupObservation>,
    ) -> Result<serde_json::Value, (String, String)> {
        if self.enrollment_checked()?.is_none() {
            return Err(("not_enrolled".into(), "run engram.enroll first".into()));
        }
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let requested = match params.get("generation") {
            Some(value) if !value.is_null() => Some(value.as_u64().ok_or((
                "invalid_request".into(),
                "generation must be an unsigned integer".into(),
            ))?),
            _ => None,
        };
        let generation = match requested {
            Some(_) => store
                .unpublished_generation(requested)
                .map_err(store_error)?,
            None => Self::staged_upload_order(store)?.into_iter().next(),
        };
        let generation = generation.ok_or((
            "nothing_to_publish".into(),
            "no staged unpublished generation is available".into(),
        ))?;
        self.backup_activity.generation(generation.device_seq);
        let cloud = match self.publish_generation_observed(params, &generation, observation) {
            Ok(cloud) => cloud.ok_or((
                "publish_cloud_not_configured".into(),
                "this computer is not set up for cloud backup".into(),
            ))?,
            Err((code, detail))
                if code == backup_app::credit::PAUSED || code == backup_app::STEPPED_ASIDE_CODE =>
            {
                let mut reply = json!({
                    "generation": generation.device_seq,
                    "commitHash": hex32(&generation.commit_hash),
                    "published": false,
                    "cloud": null,
                    "detail": detail,
                });
                if code == backup_app::STEPPED_ASIDE_CODE {
                    reply["uploadSteppedAside"] = json!(true);
                }
                return Ok(reply);
            }
            Err(error) => return Err(publish_phase_error(error)),
        };
        Ok(json!({
            "generation": generation.device_seq,
            "commitHash": hex32(&generation.commit_hash),
            "published": true,
            "cloud": cloud,
            "detail": "published the existing staged generation without recapturing",
        }))
    }

    /// Run the cloud publication pipeline shared by backup.run and
    /// backup.publish. New attempts check staging before contacting the cloud;
    /// recorded attempts check whether the head landed first.
    pub(crate) fn publish_generation(
        &self,
        params: &serde_json::Value,
        generation: &engram_store::GenerationRow,
    ) -> Result<Option<serde_json::Value>, (String, String)> {
        self.publish_generation_observed(params, generation, &mut None)
    }

    pub(crate) fn publish_generation_observed(
        &self,
        params: &serde_json::Value,
        generation: &engram_store::GenerationRow,
        observation: &mut Option<BackupObservation>,
    ) -> Result<Option<serde_json::Value>, (String, String)> {
        *observation = None;
        let mut quota = None;
        self.forget_upload_outage();
        let result = self.publish_generation_inner(params, generation, &mut quota, observation);
        self.record_publish_outcome(generation.device_seq, &result, quota);
        result
    }

    fn publish_generation_inner(
        &self,
        params: &serde_json::Value,
        generation: &engram_store::GenerationRow,
        failure_quota: &mut Option<(u64, u64)>,
        observation: &mut Option<BackupObservation>,
    ) -> Result<Option<serde_json::Value>, (String, String)> {
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        // A recorded wipe that has not finished may still clear this device's
        // local backup state when it resumes, which would orphan a generation
        // published now. The capture stays staged and publishes after the
        // wipe completes.
        if store.backup_wipe_unfinished().map_err(store_error)? {
            return Err((
                BACKUP_WIPE_PENDING_CODE.into(),
                "a backup wipe is recorded but not finished; this generation stays staged and publishes after engram.backup_wipe completes".into(),
            ));
        }
        let kf = self
            .keystore
            .as_ref()
            .ok_or(("no_storage".into(), "no keystore home".into()))?;
        let mut ks = self
            .enrollment_checked()?
            .ok_or(("not_enrolled".into(), "run engram.enroll first".into()))?;
        let staging_dir = kf
            .data_dir()
            .join("staging")
            .join(hex16(&generation.pub_id));
        let attempt_before = store
            .publication_attempt(generation.device_seq)
            .map_err(store_error)?;
        let attempted_target = if attempt_before.is_some() {
            self.cloud_target_for_publish(params)?
        } else {
            None
        };
        let observed_attempt = if let (Some(attempt), Some(target)) =
            (&attempt_before, &attempted_target)
        {
            self.backup_activity.uploading();
            if ks.cloud_purged {
                return Err((
                    backup_app::PURGED_CODE.into(),
                    backup_app::PURGED_SENTENCE.into(),
                ));
            }
            // A prior attempt may have committed just before losing its reply.
            // The cloud verdict is authoritative even when staging is gone.
            ensure_cloud_plane_version(target).map_err(|failure| self.upload_failed(failure))?;
            sync_chain_settling_with_cause(target, &ks, kf)
                .map_err(|failure| self.upload_failed(failure))?;
            ks = self.enrollment_checked()?.ok_or((
                "keystore_corrupt".into(),
                "keystore vanished during v3 cloud sync".into(),
            ))?;
            let observed = target
                .read_publish_head(&ks.account_id, &ks.device_pseudonym)
                .map_err(|error| self.upload_request_failed("cloud_head_read_failed", error))?;
            if observed
                == (
                    Some(generation.manifest_object_id),
                    Some(generation.commit_hash),
                )
            {
                let journal = ks.bmk_for_epoch(generation.key_epoch).and_then(|bmk| {
                    resume_publication_journal(&ks, &bmk, generation.key_epoch, &staging_dir).ok()
                });
                return self.adopt_landed_publication(
                    generation,
                    attempt.pub_id,
                    &ks,
                    target,
                    journal.as_ref(),
                );
            }
            Some(observed)
        } else {
            None
        };
        let Some(bmk) = ks.bmk_for_epoch(generation.key_epoch) else {
            ks.require_current_bmks()?;
            return Err((
                "keystore_corrupt".into(),
                format!("generation {} BMK is unavailable", generation.device_seq),
            ));
        };
        match std::fs::metadata(&staging_dir) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return self.recover_unusable_staging(
                    params,
                    generation,
                    UnusableStaging::MissingDirectory,
                );
            }
            Ok(metadata) if metadata.is_dir() => {}
            other => {
                return Err((
                    "staging_missing".into(),
                    format!(
                        "staging for generation {} cannot be opened as a directory ({other:?})",
                        generation.device_seq
                    ),
                ));
            }
        }
        let mut journal = match resume_publication_journal(&ks, &bmk, generation.key_epoch, &staging_dir) {
            Ok(journal) => journal,
            Err(engram_core::staging::StageError::JournalMissing) => {
                return self.recover_unusable_staging(params, generation, UnusableStaging::MissingJournal);
            }
            Err(engram_core::staging::StageError::Envelope(_)) => {
                return self.recover_unusable_staging(params, generation, UnusableStaging::DamagedJournal);
            }
            Err(error) => return Err((
                "staging_missing".into(),
                format!(
                    "staging for generation {} cannot be resumed ({error:?}); re-run backup.run to capture it again",
                    generation.device_seq
                ),
            )),
        };

        // Journals written before publication could be resumed do not have an immutable cloud plan.
        let Some(engram_core::staging::PublicationPlan {
            mut declaration,
            pin_ids: reused_object_ids,
            expected_head: planned_head,
            ..
        }) = journal.publication.take()
        else {
            return self.recover_unusable_staging(
                params,
                generation,
                UnusableStaging::LegacyJournal,
            );
        };
        // The journal lists every file of the backup. That can be tens of
        // megabytes, and an upload can take hours, so what is needed from it
        // later is taken now. The manifest takes its file and database items
        // directly from the sealed staging journal, before deduplication changes
        // any references.
        let size_bytes = journal
            .entries
            .values()
            .flatten()
            .try_fold(0u64, |sum, item| sum.checked_add(item.raw_len))
            .filter(|&size| i64::try_from(size).is_ok());
        let page_db_deaths = page_db_head_deaths(&journal);
        drop(journal);
        // Debug builds only: grow the binary declaration with entries sharing
        // the real closure, so a test can push the declaration across the
        // cloud's per-page byte limit and force a multi-page commit. Shared
        // members add declaration bytes but no new uploads, so the cloud
        // reserves and receives nothing extra. Skipped-entry reasons are not
        // sent in the binary declaration pages, so inflating them would leave
        // the page count unchanged.
        match params["testInflateDeclarationBytes"].as_u64() {
            Some(padding) if cfg!(debug_assertions) => {
                let objects: Vec<_> = declaration.closure.iter().map(|c| c.object_id).collect();
                let entry_bytes = 21 + 16 * objects.len() as u64;
                let mut remaining = padding;
                let mut index = 0u32;
                while remaining > 0 {
                    if declaration.entries.len() == engram_core::client_ops::PUBLICATION_ENTRY_CAP {
                        return Err((
                            "capture_failed".into(),
                            "test declaration padding exceeds the entry cap".into(),
                        ));
                    }
                    let mut entry_pseudonym = [0xFD; 16];
                    entry_pseudonym[12..].copy_from_slice(&(u32::MAX - index).to_be_bytes());
                    declaration
                        .entries
                        .push(engram_core::client_ops::PublicationEntry {
                            entry_pseudonym,
                            disposition: engram_core::client_ops::PublicationDisposition::Captured,
                            object_count: objects.len() as u64,
                        });
                    declaration.support.extend(objects.iter().map(|object_id| {
                        engram_core::client_ops::PublicationSupport {
                            entry_pseudonym,
                            object_id: *object_id,
                        }
                    }));
                    remaining = remaining.saturating_sub(entry_bytes);
                    index += 1;
                }
            }
            _ => {}
        }
        // Journals of older versions can be in another order. The upload puts its
        // own copy in order, unless this one already is.
        declaration.normalize();
        // The journal's declaration lists the entry objects but not the manifest.
        let closure_objects = declaration.closure.len() as u64 + 1;

        // A fresh attempt starts cloud work only after validating its staging.
        // An interrupted attempt reuses the target that checked its remote head.
        let target = match attempted_target {
            Some(target) => Some(target),
            None => self.cloud_target_for_publish(params)?,
        };
        let Some(target) = target else {
            return Ok(None);
        };
        self.backup_activity.uploading();
        if ks.cloud_purged {
            return Err((
                backup_app::PURGED_CODE.into(),
                backup_app::PURGED_SENTENCE.into(),
            ));
        }
        let newest = store.newest_publication_head().map_err(store_error)?;
        if Self::base_is_stale(planned_head.as_ref(), newest.as_ref()) {
            if newest
                .as_ref()
                .is_some_and(|head| head.device_seq < generation.device_seq)
            {
                if self.keeps_unreadable_waiting_backup(generation.device_seq) {
                    return Err((
                        "staging_missing".into(),
                        "the unreadable backup is kept until a newer full backup is uploaded"
                            .into(),
                    ));
                }
                if let Some(attempt) = &attempt_before {
                    // A previous drain may have uploaded an older sibling and
                    // then restarted. Its unconfirmed pieces still need checking
                    // before a now-obsolete plan can be removed.
                    match recovery::read_unconfirmed_pieces(store, attempt.pub_id, &staging_dir)? {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            return self.recover_unusable_staging(
                                params,
                                generation,
                                UnusableStaging::MissingPiece,
                            );
                        }
                        Err(error) => return Err(("staging_missing".into(), error.to_string())),
                    }
                }
            }
            if Self::superseded_only_by_a_partial_backup(store, generation, newest.as_ref()) {
                return Err(("stale_publication_base".into(), "a partial backup was published after this full one was staged; the full one is kept until a new full backup is published".into()));
            }
            // The retention floor protects the newest head's complete support
            // closure, so one recapture from that head replaces every obsolete
            // reuse source without discovering condemned ids one at a time.
            store
                .delete_generation(generation.device_seq, "stale_publication_base")
                .map_err(store_error)?;
            finish_staged_plan_retirement(
                kf,
                generation.device_seq,
                generation.pub_id,
                "publication base is no longer the newest head",
            );
            return Err(("stale_publication_base".into(), "staged publication was based on an older head; recapture from the newest published generation".into()));
        }
        if observed_attempt.is_none() {
            ensure_cloud_plane_version(&target).map_err(|failure| self.upload_failed(failure))?;
        }
        let had_cloud_enrollment = ks.cloud_account;
        if let Some(Err(failure)) = observed_attempt
            .is_none()
            .then(|| sync_chain_settling_with_cause(&target, &ks, kf))
        {
            // The account object answers "account not found" before routing
            // sync when its registers are absent (account_do.rs:635-641).
            // This also happens after purge, so require local evidence that
            // this is our own as-yet unpublished genesis, not an old enrollment.
            if failure.reason.0 != "cloud_sync_failed"
                || !failure
                    .cloud
                    .as_deref()
                    .is_some_and(cloud::CloudError::is_sync_account_missing)
                || newest.is_some()
                || !can_publish_local_genesis(&ks)
            {
                return Err(self.upload_failed(failure));
            }
            ks.require_current_bmks()?;
            let quota_bytes = ks.cloud_quota_bytes.ok_or((
                "quota_bytes_required".into(),
                "cloud genesis requires the quotaBytes recorded at enrollment".into(),
            ))?;
            if !ks.wrapper_wire.is_empty() {
                target
                    .put_wrapper(&ks.wrapper_locator, &ks.wrapper_wire)
                    .map_err(|error| {
                        if error.is_purge_followup_pending() {
                            return cloud_route_error(error);
                        }
                        let code = if matches!(error, cloud::CloudError::UploadTransport { .. }) {
                            engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE
                        } else {
                            "cloud_wrapper_failed"
                        };
                        self.upload_request_failed(code, error)
                    })?;
            }
            cloud::publish_genesis_blocking(
                &target,
                ks.account_id,
                ks.device_seed,
                ks.genesis_wire.clone(),
                quota_bytes,
            )
            .map_err(|error| {
                if error.is_purge_followup_pending() {
                    cloud_route_error(error)
                } else if let Some(credit) = cloud::credit_refusal(&error) {
                    (backup_app::credit::REFUSAL.into(), credit.enable_sentence().into())
                } else if matches!(&error, cloud::CloudError::Rejected(503, body) if cloud::typed_refusal_code(body).as_deref() == Some("unavailable")) {
                    self.upload_failed(CloudFailure {
                        reason: (backup_app::credit::CHECK_UNAVAILABLE.into(), "Cloud backup credit could not be checked. Try again shortly.".into()),
                        cloud: Some(Box::new(error)),
                    })
                } else {
                    self.upload_request_failed("cloud_genesis_failed", error)
                }
            })?;
            kf.mark_cloud_account(ks.account_id)
                .map_err(crate::keystore::ceremony_failure)?;
            sync_chain_settling_with_cause(&target, &ks, kf)
                .map_err(|failure| self.upload_failed(failure))?;
        }
        ks = self.enrollment_checked()?.ok_or((
            "keystore_corrupt".into(),
            "keystore vanished during v3 cloud sync".into(),
        ))?;
        ks.require_current_bmks()?;
        if !had_cloud_enrollment && ks.cloud_account {
            crate::enrollment::device_name::publish(&target, kf, &ks);
        }
        if ks
            .verified_key_epoch
            .is_some_and(|epoch| generation.key_epoch < epoch)
        {
            return Err((
                "keys_out_of_date".into(),
                "this generation was sealed under a retired backup key; capture it again".into(),
            ));
        }

        let mut head_checked_before_attempt = false;
        if newest.is_some() || attempt_before.is_some() {
            let observed = match observed_attempt {
                Some(observed) => observed,
                None => target
                    .read_publish_head(&ks.account_id, &ks.device_pseudonym)
                    .map_err(|error| self.upload_request_failed("cloud_head_read_failed", error))?,
            };
            let local = newest
                .as_ref()
                .map(|head| (head.object_id, head.commit_hash));
            let landed = observed
                == (
                    Some(generation.manifest_object_id),
                    Some(generation.commit_hash),
                );
            if !landed && observed != (local.map(|head| head.0), local.map(|head| head.1)) {
                let pending = store.list_unpublished_generations().map_err(store_error)?;
                if let Some(known) = pending
                    .iter()
                    .find(|row| observed == (Some(row.manifest_object_id), Some(row.commit_hash)))
                {
                    self.publish_generation(params, known)?;
                    // Publishing the known landed head sweeps the older
                    // generation that this call was originally asked to publish.
                    return Err((
                        "stale_publication_base".into(),
                        "a newer landed publication was reconciled; recapture from its head".into(),
                    ));
                }
                // Another device's backup wipe removed this device's head and
                // every object this staged plan reuses. Clearing local state
                // deletes this staged generation too; the re-capture that
                // stale_publication_base asks for publishes fresh.
                if observed == (None, None)
                    && newest.is_some()
                    && backup_wipe::adopt_wipe_by_another_device(self, &target, &ks)
                        .map_err(|failure| self.upload_failed(failure))?
                {
                    return Err((
                        "stale_publication_base".into(),
                        "another device wiped this account's cloud backups and this device cleared its local backup state to match; recapture to publish fresh".into(),
                    ));
                }
                return Err((
                    "cloud_equivocation_detected".into(),
                    "calling device head is not a known local publication".into(),
                ));
            }
            self.end_copied_state();
            head_checked_before_attempt = !landed;
        }

        self.check_publication_capacity(&target, closure_objects)?;
        let journal_cursor = store.journal_cursor().map_err(store_error)?;
        let mut attempt = match store
            .publication_attempt(generation.device_seq)
            .map_err(store_error)?
        {
            Some(attempt) => attempt,
            None => {
                let attempt = engram_store::PublicationAttemptRow {
                    generation_seq: generation.device_seq,
                    pub_id: generation.pub_id,
                    attempt: 0,
                };
                store
                    .put_publication_attempt(&attempt)
                    .map_err(store_error)?;
                attempt
            }
        };
        let restore_sources = restored_base::CapturedSources::read(store, attempt.pub_id)?;
        let restore_note = restore_sources
            .as_ref()
            .map(|sources| sources.note(self, &ks))
            .transpose()?
            .flatten();
        if restore_sources.is_some() && restore_note.is_none() {
            return Err(restored_base::retire(store, kf, generation)?);
        }
        let mut reservation_refreshes = 0u32;
        let refresh_control_head = || {
            let cloud_error =
                |(code, detail)| cloud::CloudError::Http(format!("[{code}] {detail}"));
            let load = || {
                self.enrollment_checked()
                    .map_err(cloud_error)?
                    .ok_or_else(|| {
                        cloud::CloudError::Http(
                            "keystore vanished during publication restaging".into(),
                        )
                    })
            };
            sync_chain_settling_with_cause(&target, &load()?, kf).map_err(|failure| {
                let (code, detail) = &failure.reason;
                cloud::CloudError::lost_if(failure.is_outage(), format!("[{code}] {detail}"))
            })?;
            let latest = load()?;
            Ok((latest.account_id == ks.account_id
                && latest.device_pseudonym == ks.device_pseudonym
                && latest.account_generation == ks.account_generation
                && latest.verified_key_epoch.unwrap_or(0) == ks.verified_key_epoch.unwrap_or(0))
            .then_some(latest.control_head))
        };
        let expected_manifest = generation_commit_ref(generation);
        let manifest_ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: generation.manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: generation.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let verifier = VerifierCell::new();
        let authenticate_manifest = |wire: &[u8]| {
            let plaintext =
                engram_core::envelope::open(&bmk, &manifest_ctx, wire).map_err(|error| {
                    cloud::CloudError::StagingRootInvalid(format!("opening manifest: {error:?}"))
                })?;
            verify_capture_base_root(
                generation.manifest_object_id,
                &plaintext,
                &expected_manifest,
                &ks,
                Some(&target),
                &verifier,
            )
            .map(|_| ())
            .map_err(|(code, detail)| {
                if code == "object_corrupt" {
                    cloud::CloudError::StagingRootInvalid(detail)
                } else {
                    cloud::CloudError::lost_if(
                        code == engram_store::TRANSIENT_DEDUP_READ_CODE,
                        format!("[{code}] {detail}"),
                    )
                }
            })
        };
        // Keep local staged rows until reading the cloud head confirms whether
        // this exact publication succeeded or was superseded. Retire stale
        // plans only after that confirmation.
        let uploading = self.begin_upload();
        let result = loop {
            let expire_initial_reservation = cfg!(debug_assertions)
                && params["testExpireFirstReservation"].as_bool() == Some(true)
                && attempt.attempt == 0;
            let lapse_stored_reservation = cfg!(debug_assertions)
                && params["testLapseStoredReservation"].as_bool() == Some(true)
                && attempt.attempt == 0;
            // Read BEFORE this attempt touches the publication id: a
            // reservation row already in the store was written by an earlier
            // attempt, before that attempt told the worker the id exists, so
            // finding one means the worker may already hold claims under it.
            // The lapse arm simulates a restart onto a stored reservation and
            // therefore stands for the same history.
            let reservation_predates_attempt = lapse_stored_reservation
                || store
                    .publication_reservation(attempt.pub_id)
                    .map_err(store_error)?
                    .is_some();
            // Test reuse without a reserved source through the real Worker,
            // without corrupting its generation sets or encrypted manifest. A
            // backup that was made again after such a refusal uploads normally.
            if cfg!(debug_assertions)
                && params["testPublishWithoutSources"].as_bool() == Some(true)
                && (self
                    .consecutive_stale_dedup_self_heals
                    .load(std::sync::atomic::Ordering::Acquire)
                    == 0
                    || params["testRepeatPublishWithoutSources"].as_bool() == Some(true))
            {
                store
                    .put_publication_sources(attempt.pub_id, b"[]")
                    .map_err(store_error)?;
            }
            let result = cloud::publish_blocking(
                &target,
                cloud::PublishArgs {
                    size_bytes,
                    account_id: ks.account_id,
                    journal_cursor,
                    commit_hash: generation.commit_hash,
                    control_head: ks.control_head,
                    device_pseudonym: ks.device_pseudonym,
                    pub_id: attempt.pub_id,
                    rank: generation.device_seq,
                    declaration: &declaration,
                    reused_object_ids: &reused_object_ids,
                    store,
                    staging_dir: staging_dir.clone(),
                    expected_head: planned_head.as_ref().map(|head| cloud::WireRefOwned {
                        object_id: head.object_id,
                    }),
                    head_checked_before_attempt: std::mem::take(&mut head_checked_before_attempt),
                    new_head: cloud::WireRefOwned {
                        object_id: generation.manifest_object_id,
                    },
                    authenticate_manifest: &authenticate_manifest,
                    test_expire_after_reserve: expire_initial_reservation,
                    test_lapse_stored_reservation: lapse_stored_reservation,
                    test_stop_after_first_upload: cfg!(debug_assertions)
                        && params["testStopAfterFirstUpload"].as_bool() == Some(true),
                    // The health lane learns the publish's durable progress
                    // from the loop itself; the probe never reads the store.
                    progress: Some(&|event| self.record_publish_progress(event)),
                    activity: Some(&self.backup_activity),
                    refresh_control_head: Some(&refresh_control_head),
                    step_aside: Some(&|| self.upload_must_step_aside()),
                },
            );
            if matches!(result, Err(cloud::CloudError::SteppedAside)) {
                *observation = Some(BackupObservation::UploadStopped(self.upload_stop_reason()));
                let held = self.upload_stopped_by();
                match held {
                    Some(UploadHold::Paused) => {
                        tracing::info!("an upload stopped because backups were paused");
                        // The pause may already be over by now, and the scheduler
                        // should then go on with this upload at once.
                        self.backup_activity.pause_changed.notify_one();
                    }
                    Some(_) => tracing::info!(
                        "an upload stopped because the network is metered now; it continues on \
                        another network"
                    ),
                    None => tracing::info!(
                        "an upload stopped to make way for a request; it continues later"
                    ),
                }
                return Err((
                    backup_app::STEPPED_ASIDE_CODE.into(),
                    backup_app::stepped_aside_sentence(held).into(),
                ));
            }
            if let Some(detail) = result.as_ref().err().and_then(cloud::credit_refusal) {
                return Err((backup_app::credit::PAUSED.into(), detail.sentence()));
            }
            if let Some(gone) = result
                .as_ref()
                .err()
                .filter(|error| error.is_account_gone_refusal())
            {
                // The next sign-in can be a while off, and until this is known, the
                // page would say something else.
                self.membership.observe(ks.device_pseudonym, Some(gone));
            }
            let recovery = result
                .as_ref()
                .err()
                .map(|error| classify_publish_recovery(error, reservation_refreshes));
            if recovery == Some(PublishRecoveryAction::RefreshReservation) {
                let lapse_recovery = lapsed_reservation_recovery(
                    store,
                    attempt.pub_id,
                    reservation_predates_attempt,
                )
                .map_err(|detail| {
                    (
                        "stale_dedup_repair_failed".to_string(),
                        format!("reservation_expired: {detail}"),
                    )
                })?;
                if let LapsedReservationRecovery::RecaptureGeneration {
                    code,
                    condemned_object_ids,
                } = lapse_recovery
                {
                    let uploaded = store
                        .publication_upload_receipts(attempt.pub_id)
                        .ok()
                        .map(|receipts| receipts.len() as u64);
                    let total = self
                        .backup_activity
                        .snapshot(Some(ks.account_id))
                        .and_then(|progress| progress["objectsToUpload"].as_u64())
                        .filter(|&total| {
                            total > 0 && uploaded.is_none_or(|uploaded| uploaded <= total)
                        });
                    self.update_upload_lapses(kf, &ks, |before| {
                        // Retrying local cleanup of this generation isn't a new lapse.
                        if before.count > 0 && before.generation == generation.device_seq {
                            before
                        } else {
                            keystore::UploadLapses {
                                generation: generation.device_seq,
                                count: before.count.saturating_add(1),
                                uploaded,
                                total,
                            }
                        }
                    });
                    tracing::warn!(
                        pub_id = %hex16(&attempt.pub_id),
                        code = %code,
                        n_objects = condemned_object_ids.len(),
                        "the cloud's reservation for this upload has run out; making the backup \
                        again"
                    );
                    let detail = recover_stale_publish_plan(
                        store,
                        kf,
                        &ks,
                        generation,
                        code,
                        &condemned_object_ids,
                    )?;
                    return Err((engram_store::RESERVATION_ENDED_CODE.into(), detail));
                }
                let mut next_pub_id = [0u8; 16];
                getrandom::getrandom(&mut next_pub_id).map_err(|error| {
                    ("publication_attempt_failed".to_string(), error.to_string())
                })?;
                attempt = store
                    .rotate_publication_attempt_with_sources(
                        generation.device_seq,
                        attempt.pub_id,
                        next_pub_id,
                        restore_sources
                            .as_ref()
                            .map(|sources| sources.bytes.as_slice()),
                    )
                    .map_err(store_error)?;
                reservation_refreshes = reservation_refreshes.saturating_add(1);
                continue;
            }
            break result;
        };
        drop(uploading);

        if let (Some(note), Err(cloud::CloudError::PublishRefusal(refusal))) =
            (&restore_note, &result)
        {
            if restored_base::is_source_refusal(refusal)
                && restored_base::source_lost(self, &target, &ks, note)?
            {
                return Err(restored_base::retire(store, kf, generation)?);
            }
        }

        if matches!(result, Err(cloud::CloudError::StagingRootMissing)) {
            return self.recover_unusable_staging(
                params,
                generation,
                UnusableStaging::MissingManifest,
            );
        }
        if matches!(result, Err(cloud::CloudError::StagingPieceMissing)) {
            return self.recover_unusable_staging(
                params,
                generation,
                UnusableStaging::MissingPiece,
            );
        }
        if let Err(cloud::CloudError::StagingRootInvalid(detail)) = &result {
            tracing::warn!(
                generation_ref = generation.device_seq,
                detail = %detail,
                "the contents list of a waiting backup is damaged"
            );
            return self.recover_unusable_staging(
                params,
                generation,
                UnusableStaging::DamagedManifest,
            );
        }
        if let Err(error) = &result {
            self.upload_outage
                .store(error.is_outage(), std::sync::atomic::Ordering::Relaxed);
            // A deployment may have changed since preflight. Confirm the
            // advertised limit rather than guessing from an ambiguous refusal.
            if capacity::could_be_a_size_refusal(error) {
                self.check_publication_capacity(&target, closure_objects)?;
            }
            match target.get_state(&ks.account_id) {
                Ok(st) => match (
                    st.get("used_bytes").and_then(serde_json::Value::as_u64),
                    st.get("quota_bytes").and_then(serde_json::Value::as_u64),
                ) {
                    (Some(used), Some(quota)) => {
                        *failure_quota = Some((used, quota));
                        tracing::info!(
                            used_bytes = used,
                            quota_bytes = quota,
                            "read the cloud storage use"
                        );
                    }
                    _ => tracing::warn!("the cloud did not report its storage use"),
                },
                Err(e) => tracing::warn!(error = ?e, "could not read the cloud storage use"),
            }
        }
        let (mut response, advanced_cursor) = match result {
            Ok(result) => result,
            Err(cloud::CloudError::StagingMissing(detail)) => {
                return Err(("staging_missing".into(), detail));
            }
            Err(cloud::CloudError::Equivocation(detail)) => {
                return Err((
                    "cloud_equivocation_detected".into(),
                    format!("device head anomaly (possible rollback/equivocation): {detail}"),
                ));
            }
            Err(error) => match classify_publish_recovery(&error, reservation_refreshes) {
                PublishRecoveryAction::ReplanObjectIds { code, object_ids } => {
                    let detail =
                        recover_stale_publish_plan(store, kf, &ks, generation, &code, &object_ids)?;
                    return Err(("stale_dedup_plan".into(), detail));
                }
                PublishRecoveryAction::Terminal { code, detail } => {
                    if has_structured_storage_ceiling(&error) {
                        *observation = Some(BackupObservation::StorageCeiling);
                    }
                    return Err((code, detail));
                }
                PublishRecoveryAction::TransientUpload { detail } => {
                    // Keep the reservation and batch markers intact. The next
                    // scheduler tick drains the same staged generation, even
                    // when the separate gate for new captures is closed.
                    return Err((engram_store::TRANSIENT_PUBLISH_UPLOAD_CODE.into(), detail));
                }
                PublishRecoveryAction::RefreshReservation => {
                    return Err((
                        "reservation_refresh_failed".into(),
                        "reservation refresh escaped the bounded retry loop".into(),
                    ));
                }
            },
        };
        response
            .as_object_mut()
            .ok_or((
                "cloud_publish_failed".into(),
                "v3 publish reply is not an object".into(),
            ))?
            .insert("reservationRetries".into(), json!(reservation_refreshes));
        let uploaded_bytes = response
            .get("uploadedBytes")
            .and_then(serde_json::Value::as_u64)
            .ok_or((
                "cloud_publish_failed".into(),
                "v3 publish reply omitted uploadedBytes".into(),
            ))?;
        let uploaded_objects = response
            .get("uploadedObjects")
            .and_then(serde_json::Value::as_u64)
            .ok_or((
                "cloud_publish_failed".into(),
                "v3 publish reply omitted uploadedObjects".into(),
            ))?;
        newest_backup::remember(
            store,
            kf,
            &ks,
            generation,
            Some((uploaded_bytes, uploaded_objects)),
        );
        store
            .complete_publication_with_page_db_deaths(
                generation.device_seq,
                uploaded_bytes,
                uploaded_objects,
                advanced_cursor.0,
                advanced_cursor.1,
                Some(&page_db_deaths),
            )
            .map_err(store_error)?;
        self.finish_landed_publication(kf, &ks, generation, &target);

        Ok(Some(response))
    }

    fn update_upload_lapses(
        &self,
        kf: &keystore::KeystoreFile,
        ks: &keystore::Keystore,
        change: impl FnOnce(keystore::UploadLapses) -> keystore::UploadLapses,
    ) {
        match kf.update_upload_lapses(ks, change) {
            Ok(lapses) => {
                if let Ok(mut snapshot) = self.health_cache.write() {
                    if snapshot.account_id == Some(ks.account_id) {
                        snapshot.upload_lapses = lapses;
                    }
                }
                self.backup_activity.notify();
            }
            Err(error) => {
                tracing::warn!(error = ?error, "could not remember uploads that had to start over")
            }
        }
    }

    fn finish_landed_publication(
        &self,
        kf: &keystore::KeystoreFile,
        ks: &keystore::Keystore,
        generation: &engram_store::GenerationRow,
        target: &cloud::CloudTarget,
    ) {
        let Some(store) = self.store.as_ref() else {
            return;
        };
        if generation.full_backup {
            let _ = crate::restore_runtime::confirmed::reuse::forget(self, None);
        }
        self.backup_usage_cache.credit.published(ks.account_id);
        if ks.persisted().unknown.upload_lapses().count != 0 {
            self.update_upload_lapses(kf, ks, |_| keystore::UploadLapses::default());
        }
        // A successful publish proves the dedup plan was sound, so clear the
        // consecutive-self-heal count; any degraded state lifts and the next
        // stale plan starts its bound from zero.
        self.consecutive_stale_dedup_self_heals
            .store(0, std::sync::atomic::Ordering::Release);

        // The head has landed. Use its authenticated entries to replace the
        // reusable rows and find its map tips before sweeping predecessor
        // staging, which may still hold index pieces and older map links.
        let index_kept = match self.rebuild_dedup_map_from_published(
            store,
            kf,
            ks,
            generation,
            Some(target),
            true,
        ) {
            DedupRebuildOutcome::Resolved { tips, .. } => {
                refresh_page_map_cache_after_landing(kf, ks, generation, target, tips);
                true
            }
            DedupRebuildOutcome::Unreadable(failure) => {
                tracing::warn!(
                    generation_ref = generation.device_seq,
                    detail = failure.describe(),
                    "the indexes for the next backup were not refreshed after an upload"
                );
                false
            }
        };

        // A published predecessor no longer needs its local cache. The newest
        // published generation keeps its index and page maps for the next capture.
        // The publish has landed, so a cleanup failure here costs disk, not
        // correctness: it is logged, and the next publish retries the sweep.
        match index_kept.then(|| store.published_pub_ids_before(generation.device_seq)) {
            Some(Ok(old)) => {
                for pub_id in old {
                    let dir = kf.data_dir().join("staging").join(hex16(&pub_id));
                    if let Err(error) = std::fs::remove_dir_all(&dir) {
                        if error.kind() != std::io::ErrorKind::NotFound {
                            tracing::warn!(
                                path = %dir.display(),
                                error = %error,
                                "could not remove the local files of an uploaded backup"
                            );
                        }
                    }
                }
            }
            Some(Err(error)) => {
                tracing::warn!(
                    error = %error,
                    "the local files of uploaded backups are kept, because the uploaded backups \
                    could not be listed"
                )
            }
            // Some reused pieces may exist only in predecessor staging.
            None => {}
        }
        // Every publisher holds the run guard, so nothing is reading these
        // files. A predecessor kept above loses its data objects here too.
        self.delete_uploaded_staging();
        self.delete_unused_page_maps();

        // Post-publish hygiene (Bug 1): every OTHER unpublished generation is
        // re-evaluated against the new head. Captures and publishes are
        // RunGuard-serialized, so anything staged before this publish that
        // does not chain onto the new head is dead — its expected_head no
        // longer matches (head CAS would refuse) and its pins may reference
        // objects that never reached the cloud. Sweep those rows + dirs now.
        self.sweep_stale_generations(store, kf);
        if generation.full_backup {
            self.unreadable_waiting_backups
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|&seq| seq > generation.device_seq);
        }
    }

    /// The staleness predicate (Bug 1). A staged UNPUBLISHED generation is
    /// STALE iff its sealed journal's planned `expected_head` does not match
    /// the CURRENT locally reconciled cloud head:
    /// - `plan.expected_head = None` matches "no reconciled head exists";
    /// - `plan.expected_head = Some(ref)` matches the newest published row or
    ///   observed-landed tombstone's object id;
    /// - a legacy journal with NO plan (`publication: None`) is not classified
    ///   by this predicate; publication refuses it as `staging_incompatible`;
    /// - a journal that is definitively absent, incomplete, or corrupt counts
    ///   as STALE — it can never publish anyway (publish would fail with
    ///   `staging_missing`) — but ONLY when at least one published generation
    ///   exists; the sweep does not call this predicate when an I/O failure
    ///   leaves the published-head or journal state unknown.
    ///
    /// Returns true when the generation should be swept.
    pub(crate) fn generation_is_stale(
        journal: Option<&engram_core::staging::Journal>,
        newest_published: Option<&engram_store::PublicationHead>,
    ) -> bool {
        match journal {
            None => {
                // Definitively unusable journal: stale only if something has published
                // (fail-safe: never destroy on a never-published account).
                newest_published.is_some()
            }
            Some(journal) => match &journal.publication {
                None => false, // legacy journal: never stale by this predicate
                Some(plan) => Self::base_is_stale(plan.expected_head.as_ref(), newest_published),
            },
        }
    }

    /// The same for the head that a journal's plan expects.
    fn base_is_stale(
        planned: Option<&engram_core::staging::StagedCommitRef>,
        newest_published: Option<&engram_store::PublicationHead>,
    ) -> bool {
        match (planned, newest_published) {
            (None, None) => false,   // planned against empty head, still empty → matches
            (None, Some(_)) => true, // planned against empty head, now a head exists → stale
            (Some(_), None) => true, // planned against a head, none exists now → stale
            (Some(planned), Some(pub_row)) => planned.object_id != pub_row.object_id,
        }
    }
}

fn has_structured_storage_ceiling(error: &cloud::CloudError) -> bool {
    use engram_core::cloud::v3::refusal::{Refusal, RefusalReply};
    // The classified refusal still owns the original HTTP answer. Its legacy
    // kind can also come from a token in text, so require a decoded v3 reply.
    matches!(error, cloud::CloudError::PublishRefusal(refusal)
        if refusal.kind == cloud::PublishRefusalKind::StorageCeiling
            && RefusalReply::decode(refusal.status, refusal.detail.as_bytes())
                .is_some_and(|reply| reply.code == Refusal::PublishStorageCeilingExceeded))
}

fn export_params(params: &serde_json::Value) -> Result<(u64, &str), (String, String)> {
    let generation = params["generationSeq"].as_u64().ok_or((
        "invalid_request".into(),
        "generationSeq must be an unsigned integer".into(),
    ))?;
    let dir = params["dir"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or((
            "invalid_request".into(),
            "dir must be a non-empty path".into(),
        ))?;
    Ok((generation, dir))
}

fn resume_publication_journal(
    ks: &keystore::Keystore,
    bmk: &[u8; 32],
    key_epoch: u32,
    dir: &Path,
) -> Result<engram_core::staging::Journal, engram_core::staging::StageError> {
    engram_core::staging::Staging {
        bmk,
        // Resume authenticates the journal but never chunks source bytes.
        chunker_bmk_epoch0: bmk,
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        key_epoch,
        dir: dir.to_path_buf(),
    }
    .resume_for_publication()
}

#[cfg(test)]
mod tests;
