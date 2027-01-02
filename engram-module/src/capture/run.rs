use super::project::ProjectCapture;
use super::restored_base::{self, RestoredBase};
use crate::management::{
    app_causes::BackupObservation,
    started::{OperationRefusal, OperationReply},
};
use crate::{
    restore_runtime::confirmed::{admit_backup, BackupAdmission},
    *,
};
use engram_core::{catalog::EntryRoot, path_identity::filesystem_path_comparison_key};
use engram_store::{BackupRunTrigger, CaptureCaller, GenerationScope, GenerationTrigger};

/// Record which phase a running capture is in. The phase is a progress
/// readout for status; a failed write is logged and the capture continues,
/// because stopping a backup over its own progress gauge would give up data
/// protection for a display field.
pub(crate) fn note_capture_phase(store: &engram_store::EngramStore, phase: &str) {
    tracing::info!(state = phase, "a backup entered its next phase");
    if let Err(error) = store.record_capture_phase(phase) {
        tracing::warn!(
            state = phase,
            error = %error,
            "could not save the phase of a running backup"
        );
    }
}

/// One line for how a backup ended. A failed one is a warning, because the
/// scheduler tries again; it logs an error itself once it stops trying.
fn log_backup_result(
    kind: &'static str,
    elapsed: std::time::Duration,
    result: &Result<serde_json::Value, (String, String)>,
) {
    let elapsed_ms = elapsed.as_millis() as u64;
    match result {
        Ok(reply) => tracing::info!(
            kind,
            generation_ref = %reply["generation"],
            is_uploaded = reply["published"] == true,
            elapsed_ms,
            "a backup is done"
        ),
        Err((code, _)) if capture_outcome_class(code) == "routine" => {
            tracing::info!(kind, code = %code, elapsed_ms, "there was nothing to back up")
        }
        Err((code, detail)) => tracing::warn!(
            kind,
            code = crate::https::logged_code(code, detail),
            elapsed_ms,
            detail = %detail,
            "a backup did not finish"
        ),
    }
}

/// What this program knows about one backup run. `params` hold what the caller
/// asked for and can come from outside, so nothing here is read from them: a
/// field that only looks like ours must not change what counts as a failure.
/// The same context goes through every attempt of the run.
#[derive(Debug)]
pub(crate) struct RunContext {
    pub(crate) caller: CaptureCaller,
    admission: Option<BackupAdmission>,
    /// The scheduler keeps this backup on this computer, because the sign-in
    /// for its upload got no verdict.
    pub(crate) sign_in_unanswered: bool,
    /// The scheduler's upload policy, evaluated after backup admission.
    pub(super) scheduled_upload: Option<bool>,
    /// Already captured again because a newer upload had replaced the backup
    /// that this one builds on. Once per run.
    pub(crate) recaptured_for_new_base: bool,
    /// Already captured again because the cloud no longer had, or no longer
    /// held for this upload, what the staged backup relied on. Once per run.
    recaptured_for_lost_objects: bool,
    recaptured_without_restore: bool,
    /// This run is on record as one with rejected module lists, so a later
    /// attempt must not count it again.
    rejection_recorded: bool,
    /// The log already says that this run only knows roughly how old the entries
    /// are that it takes over. Once per run.
    carried_times_estimated: std::cell::Cell<bool>,
    pub(crate) observation: Option<BackupObservation>,
}

impl RunContext {
    pub(super) fn new(caller: CaptureCaller) -> Self {
        Self {
            caller,
            admission: None,
            sign_in_unanswered: false,
            scheduled_upload: None,
            recaptured_for_new_base: false,
            recaptured_for_lost_objects: false,
            recaptured_without_restore: false,
            rejection_recorded: false,
            carried_times_estimated: Default::default(),
            observation: None,
        }
    }

    pub(crate) fn admitted(caller: CaptureCaller, admission: BackupAdmission) -> Self {
        Self {
            admission: Some(admission),
            ..Self::new(caller)
        }
    }
}

/// The typed refusal for a manifest that cannot be sealed: one past the
/// edge upload limit is named with its size, anything else is a capture failure.
pub(crate) fn manifest_seal_refusal(
    error: engram_core::envelope::EnvelopeError,
) -> (String, String) {
    match error {
        engram_core::envelope::EnvelopeError::ManifestExceedsUploadLimit { sealed_size, limit } => {
            (
                "manifest_exceeds_upload_limit".into(),
                format!("sealing manifest: sealed_size={sealed_size} limit={limit}"),
            )
        }
        other => (
            "capture_failed".into(),
            format!("sealing manifest: {other:?}"),
        ),
    }
}

impl EngramState {
    #[cfg(test)]
    pub(crate) fn backup_run(
        &self,
        params: &serde_json::Value,
        caller: CaptureCaller,
        environment: [u8; 32],
    ) -> Result<serde_json::Value, (String, String)> {
        self.backup_run_selected(
            params,
            &mut RunContext::new(caller),
            Some((BackupAdmission::default(), environment)),
            None,
        )
        .map_err(|error| error.legacy)
    }

    /// `backup.run` captures and durably stages one generation before it
    /// considers cloud publication. `captureOnly:true` stops at that barrier;
    /// otherwise a configured cloud target is read fresh and the shared
    /// publication pipeline runs.
    ///
    /// `caller` is stated by the entry point that started this attempt and is
    /// recorded on the latch below. It is an argument rather than something read
    /// back out of `params` because the two entry points that reach here mean
    /// different things -- the scheduler's own cadence is governed by the capture
    /// ceiling, a management run is not -- and recovering that difference from
    /// request fields downstream would be the same guess the column exists to
    /// remove.
    ///
    /// The scheduler measures the environment for its failure gate. Reuse that
    /// witness only when admission under the guard agrees with its earlier
    /// answer. Manual runs measure once under the guard; a project doesn't use
    /// the fleet's failure latch and doesn't measure its environment at all.
    pub(super) fn backup_run_selected(
        &self,
        params: &serde_json::Value,
        run: &mut RunContext,
        prepared: Option<(BackupAdmission, [u8; 32])>,
        project: Option<ProjectCapture<'_>>,
    ) -> Result<serde_json::Value, OperationRefusal> {
        let caller = run.caller;
        // Keep acquisition and execution converged on the terminal funnel below.
        // Only the guard holder has a capture outcome to report: a `busy` caller
        // did no pipeline work, so recording its refusal would overwrite the live
        // phase and previous outcome of the run that actually owns the device.
        // The guard result remains bound through the funnel so recording cannot
        // drift back into individual `_inner` branches as new early returns appear.
        //
        // Bind the guard for the whole body rather than only the inner call: the
        // latch write and health refresh must happen before a successful claim is
        // released. A match arm would drop the guard at its own end and leave both
        // unguarded.
        let guard = match caller {
            // The schedule comes back by itself a few minutes later.
            CaptureCaller::Scheduler => RunGuard::acquire(self, RunKind::Backup),
            _ => RunGuard::acquire_after_account_work(
                self,
                RunKind::Backup,
                crate::state::ACCOUNT_WORK_LIMIT,
            ),
        }
        .map_err(OperationRefusal::before)?;
        if !restored_base::stage_only(params) {
            self.wait_for_initial_account_check();
        }
        let admission = admit_backup(self).map_err(OperationRefusal::before)?;
        admission
            .check_explicit(params)
            .map_err(OperationRefusal::before)?;
        if project.is_some() {
            // Its answer is the finished upload, and a person waits for it.
            guard.keep_slot();
        }
        if caller == CaptureCaller::Scheduler {
            guard.nobody_asked();
        }
        let scope = self.store.as_ref().zip(
            self.enrollment_checked()
                .ok()
                .flatten()
                .map(|ks| ks.account_id),
        );
        if caller == CaptureCaller::Scheduler {
            if let Some((store, account)) = scope {
                backup_app::pause::admit_scheduled(store, account, backup_app::now_ms())
                    .map_err(OperationRefusal::before)?;
            }
        }
        if (restored_base::stage_only(params) || run.scheduled_upload == Some(false))
            && crate::restore_runtime::confirmed::reuse::awaiting_first_full(self)
        {
            return Err(OperationRefusal::before(restored_base::waiting()));
        }
        let environment = if project.is_some() {
            None
        } else {
            Some(match prepared {
                Some((earlier, token)) if earlier == admission => token,
                prepared => {
                    let measured = measure_capture_environment(self, params, &admission);
                    if prepared.is_some() && caller == CaptureCaller::Scheduler {
                        let gate = evaluate_capture_failure_gate(self, &measured);
                        if gate.halted() != Some(false) {
                            return Err(OperationRefusal::before((
                                "capture_halted".into(),
                                "The capture safety gate did not open.".into(),
                            )));
                        }
                    }
                    measured.token()
                }
            })
        };
        run.admission = Some(admission);
        let stage_only = run.scheduled_upload.and_then(|network_upload| {
            let (upload, sign_in_outage) =
                super::scheduler::scheduled_upload(self, params, network_upload);
            run.sign_in_unanswered = sign_in_outage;
            (!upload).then(|| {
                let mut params = params.clone();
                params["stageOnly"] = json!(true);
                params
            })
        });
        let params = stage_only.as_ref().unwrap_or(params);
        if let (Some((store, account)), Some(waiting)) = (
            scope,
            self.full_backup_to_upload_first(params, project)
                .map_err(OperationRefusal::before)?,
        ) {
            let mut stop = None;
            if let Err((code, sentence)) =
                self.upload_waiting_full_backup(store, account, params, &waiting, caller, &mut stop)
            {
                // Nothing was captured, so neither the capture latch nor the
                // nightly clock moves.
                backup_app::history::record_refusal(
                    store,
                    account,
                    BackupRunTrigger::Capture(generation_trigger(caller)),
                    &code,
                    &sentence,
                );
                let mut refusal = OperationRefusal::uncertain((code, sentence));
                refusal.backup_observation = stop.map(BackupObservation::UploadStopped);
                return Err(refusal);
            }
        }
        let activity = scope.map(|(_, account)| self.backup_activity.start(account, true));
        let kind = if project.is_some() {
            "project"
        } else if params["descriptorPath"].is_null() {
            "full"
        } else {
            "one_module"
        };
        let started = std::time::Instant::now();
        tracing::info!(kind, cause = caller.as_str(), "a backup started");
        let mut capture_cost = None;
        let result = self.backup_run_selected_inner(
            params,
            &mut capture_cost,
            capture_manifest::UPLOAD_LIMIT,
            run,
            project,
        );
        log_backup_result(kind, started.elapsed(), &result);
        if let (Some((store, account)), Some(activity)) = (scope, &activity) {
            backup_app::history::completed(
                activity,
                store,
                account,
                BackupRunTrigger::Capture(generation_trigger(caller)),
                params,
                &result,
                self.metered_network_holds_uploads(),
            );
        }
        // Every fleet or module capture that acquired the guard is latched HERE, at the one line
        // all `_inner` exits return through, rather than at the sites that happen
        // to be about failure. The predecessor alarm (a "capture refusal" latch,
        // now the descriptor rejection record) had a single writer, invalid
        // descriptors, and a name covering the whole category, so a dedup refusal
        // that halted this box for eleven hours returned straight past it while
        // backup.status reported no refusal. Latching at the funnel
        // makes a future early return in `_inner` structurally unable to skip the
        // record without letting a caller that never ran clobber the owner.
        //
        // Successes are latched too. The diagnostic hole was never "which
        // failure" -- it was that a stale generation count could not separate
        // IDLE from HALTED from LOOP-DEAD. A recorded attempt is the positive
        // signal that the loop RAN, so silence becomes the loudest state.
        //
        // A project backup is the exception. The latch and its failure streak
        // decide whether the nightly backup may run, and one project's outcome
        // is no evidence about that in either direction.
        if project.is_some() {
            if let Some(Err(error)) = self.store.as_ref().map(|store| store.end_capture_phase()) {
                tracing::warn!(error = %error, "could not clear the phase of a finished backup");
            }
        } else if let Some(store) = self.store.as_ref() {
            let outcome = self.outcome_for_the_count(run, &result);
            let cost = capture_cost.map(|cost: engram_core::staging::CaptureCost| {
                engram_store::CaptureAttemptCost {
                    bytes_read: cost.source_bytes_read,
                    bytes_written: cost.local_bytes_written,
                }
            });
            // The caller and the environment ride along with the outcome; they
            // never decide whether there is an outcome to record. Every exit
            // through this funnel latches, which is what makes silence -- no
            // recent row at all -- readable as the loop having stopped.
            if let Err(error) = store.record_capture_attempt_with_cost(
                outcome.as_ref().map(|(code, _)| code.as_str()),
                outcome.as_ref().map(|(_, detail)| detail.as_str()),
                cost,
                environment,
                caller,
            ) {
                // The attempt outcome is the report; failing to RECORD it must
                // not replace it, or a store blip turns a real refusal into a
                // different error and the operator chases the wrong one.
                tracing::warn!(error = %error, "could not save the result of a backup");
            }
        }
        // Health serves from a cache (never a store read on the probe lane);
        // fold the observable latch state in before releasing a successful claim.
        self.refresh_health_cache();
        drop(activity);
        drop(guard);
        result.map_err(|legacy| {
            let mut refusal = OperationRefusal::uncertain(legacy);
            refusal.backup_observation = run.observation;
            refusal
        })
    }

    /// The full backup that must upload before this run, if the run publishes
    /// a partial one and would overtake it. A run that is going to be refused
    /// anyway has none, so its refusal does not wait for an upload.
    fn full_backup_to_upload_first(
        &self,
        params: &serde_json::Value,
        project: Option<ProjectCapture<'_>>,
    ) -> Result<Option<engram_store::GenerationRow>, (String, String)> {
        let publishes_one_module = !params["descriptorPath"].is_null()
            && params["captureOnly"] != true
            && params["stageOnly"] != true
            && self.cloud_configured(params);
        if project.is_none() && !publishes_one_module {
            return Ok(None);
        }
        let Some(waiting) = self.waiting_full_backup()? else {
            return Ok(None);
        };
        if self.check_global_restore_recovery().is_err()
            || project.is_some_and(|project| self.discover_project(project.id).is_err())
        {
            return Ok(None);
        }
        Ok(Some(waiting))
    }

    /// Entry point for a capture somebody ASKED for: the `backup.run`
    /// management op, and the tests that stand in for an operator typing it.
    ///
    pub(crate) fn backup_run_management(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.backup_run_management_staged(params)
            .map(|reply| reply.value)
            .map_err(|error| error.legacy)
    }

    pub(crate) fn backup_run_management_staged(
        &self,
        params: &serde_json::Value,
    ) -> Result<OperationReply, OperationRefusal> {
        let mut run = RunContext::new(CaptureCaller::Management);
        let value = self.backup_run_selected(params, &mut run, None, None)?;
        Ok(OperationReply {
            value,
            upload_stop: BackupObservation::upload_stop(run.observation),
            overview_causes: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn backup_run_inner(
        &self,
        params: &serde_json::Value,
        capture_cost: &mut Option<engram_core::staging::CaptureCost>,
        caller: CaptureCaller,
    ) -> Result<serde_json::Value, (String, String)> {
        self.backup_run_in_context(
            params,
            capture_cost,
            &mut RunContext::admitted(caller, BackupAdmission::default()),
        )
    }

    /// A run whose caller already keeps other backups and restores from starting
    /// (`RunGuard`), and records the outcome itself.
    pub(crate) fn backup_run_in_context(
        &self,
        params: &serde_json::Value,
        capture_cost: &mut Option<engram_core::staging::CaptureCost>,
        run: &mut RunContext,
    ) -> Result<serde_json::Value, (String, String)> {
        self.backup_run_selected_inner(
            params,
            capture_cost,
            capture_manifest::UPLOAD_LIMIT,
            run,
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn backup_run_inner_with_manifest_limit(
        &self,
        params: &serde_json::Value,
        capture_cost: &mut Option<engram_core::staging::CaptureCost>,
        manifest_upload_limit: u64,
        caller: CaptureCaller,
    ) -> Result<serde_json::Value, (String, String)> {
        self.backup_run_selected_inner(
            params,
            capture_cost,
            manifest_upload_limit,
            &mut RunContext::admitted(caller, BackupAdmission::default()),
            None,
        )
    }

    fn backup_run_selected_inner(
        &self,
        params: &serde_json::Value,
        capture_cost: &mut Option<engram_core::staging::CaptureCost>,
        manifest_upload_limit: u64,
        run: &mut RunContext,
        project: Option<ProjectCapture<'_>>,
    ) -> Result<serde_json::Value, (String, String)> {
        run.observation = None;
        self.backup_activity.reading();
        self.forget_upload_outage();
        let result = repo_budget::run(&mut repo_budget::DaemonLog, |repo_budget| {
            self.backup_run_attempt_selected(
                params,
                capture_cost,
                manifest_upload_limit,
                repo_budget,
                run,
                project,
            )
        });
        if matches!(&result, Err((code, _)) if code == restored_base::RECAPTURE)
            && !run.recaptured_without_restore
        {
            run.recaptured_without_restore = true;
            return self.backup_run_selected_inner(
                params,
                capture_cost,
                manifest_upload_limit,
                run,
                project,
            );
        }
        result
    }

    #[cfg(test)]
    pub(crate) fn backup_run_attempt(
        &self,
        params: &serde_json::Value,
        capture_cost: &mut Option<engram_core::staging::CaptureCost>,
        manifest_upload_limit: u64,
        repo_budget: &mut repo_budget::RepoBudget,
        caller: CaptureCaller,
    ) -> Result<serde_json::Value, (String, String)> {
        self.backup_run_attempt_selected(
            params,
            capture_cost,
            manifest_upload_limit,
            repo_budget,
            &mut RunContext::admitted(caller, BackupAdmission::default()),
            None,
        )
    }

    fn backup_run_attempt_selected(
        &self,
        params: &serde_json::Value,
        capture_cost: &mut Option<engram_core::staging::CaptureCost>,
        manifest_upload_limit: u64,
        repo_budget: &mut repo_budget::RepoBudget,
        run: &mut RunContext,
        project: Option<ProjectCapture<'_>>,
    ) -> Result<serde_json::Value, (String, String)> {
        let admission = run.admission.as_ref().expect("capture has been admitted");
        self.check_global_restore_recovery()?;
        if let Some((code, sentence)) = self
            .disconnected_backup_problem(None)
            .filter(|(code, _)| *code == crate::enrollment::account_change::CODE)
        {
            return Err((code.into(), sentence.into()));
        }
        let ks = self
            .enrollment_checked()?
            .filter(|ks| project.is_none() || (ks.is_cloud_enrollment() && !ks.cloud_purged))
            .ok_or_else(|| {
                (
                    "not_enrolled".into(),
                    crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
                )
            })?;
        if project.is_some_and(|project| project.account != ks.account_id) {
            return Err((
                "unavailable".into(),
                "backup account changed before capture".into(),
            ));
        }
        let Some(store) = self.store.as_ref() else {
            return Err(("no_storage".into(), "no managed storage".into()));
        };
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no keystore home".into()));
        };
        if ks.cloud_purged && params["captureOnly"].as_bool() != Some(true) {
            // Refused before anything is read: a full copy of all data on this
            // computer's own disk would be left behind each time.
            return Err((
                backup_app::PURGED_PUBLISH_CODE.into(),
                backup_app::PURGED_SENTENCE.into(),
            ));
        }
        ks.require_current_bmks()?;
        let project_discovery = project
            .map(|project| self.discover_project(project.id))
            .transpose()?;
        let capture_target = std::cell::OnceCell::new();
        let capture_cloud = |ks: &keystore::Keystore| {
            capture_target
                .get_or_init(|| {
                    self.cloud_worker_target(params, ks, Some(kf))
                        .or_else(|| self.cloud_target(params))
                })
                .as_ref()
        };
        let capture_verifier = VerifierCell::new();
        self.reconcile_capture_head(params, store, &ks, || capture_cloud(&ks))?;
        let ks = self.enrollment_checked()?.ok_or((
            "keystore_failed".into(),
            "keystore disappeared during head reconciliation".into(),
        ))?;
        ks.require_current_bmks()?;
        // The local head alone supplies carried entries and the immutable
        // compare-and-swap base for publishing.
        // The rows of uploaded backups outlive a purge, but their data doesn't.
        let published_head = if ks.cloud_purged {
            None
        } else {
            store.newest_published_generation().map_err(store_error)?
        };
        let cloud_factory = || capture_cloud(&ks).cloned();
        let published_base = PublishedBase::new(
            kf,
            &ks,
            published_head.as_ref(),
            &cloud_factory,
            &capture_verifier,
        );
        // Capture set: explicit {descriptorPath, sourceRoot} params
        // (single-module mode, tests and targeted runs), or — absent
        // both — discover catalogs by walking the CortexKit daemon's module
        // data directories for engram-catalog.json files.
        let mut capture_set: Vec<(
            String,
            engram_core::catalog::CapturePlan,
            std::path::PathBuf,
        )> = Vec::new();
        let mut fleet_status: Vec<serde_json::Value> = Vec::new();
        // A project backup carries its existing non-project entries as before.
        let half_placed = if project.is_some() {
            &std::collections::BTreeSet::new()
        } else {
            &admission.half_placed
        };
        // Modules whose descriptor was rejected. They do not stop the capture:
        // each one's last good entries are carried forward below, and the
        // rejection is recorded durably so status and health stay loud.
        let mut invalid_descriptors: Vec<(String, String)> = Vec::new();
        // Modules that a rejected descriptor names, although it lies in the
        // directory of another one, by that directory.
        let mut claimed_modules = std::collections::BTreeMap::<String, String>::new();
        match (
            project,
            params["descriptorPath"].as_str(),
            params["sourceRoot"].as_str(),
        ) {
            (Some(_), _, _) => {}
            (None, Some(descriptor_path), Some(source_root)) => {
                let descriptor = std::fs::read_to_string(descriptor_path).map_err(|e| {
                    (
                        "capture_failed".to_string(),
                        format!("reading descriptor: {e}"),
                    )
                })?;
                let plan = engram_core::catalog::plan(&descriptor).map_err(|e| {
                    (
                        "capture_failed".to_string(),
                        format!("descriptor rejected: {e:?}"),
                    )
                })?;
                capture_set.push((
                    plan.module_id.clone(),
                    plan,
                    std::path::PathBuf::from(source_root),
                ));
            }
            (None, None, None) => {
                // The data home is the keystore dir's parent (the
                // layout is contract: <data_home>/cortexkit/<module>/).
                let data_home = kf.data_dir().parent().map(|p| p.to_path_buf()).ok_or((
                    "no_storage".to_string(),
                    "data dir has no parent".to_string(),
                ))?;
                if let Some(diag) = fleet::layout_divergence(&kf.data_dir(), "engram") {
                    tracing::warn!(
                        detail = %diag,
                        "the data folder is not where this program expects it"
                    );
                }
                let discovery = super::discover_for_backup(&data_home, admission);
                if let Some(error) = discovery.error {
                    return Err(("capture_failed".to_string(), error));
                }
                for found in discovery.modules {
                    match found {
                        fleet::ModuleCatalog::Enrolled {
                            module_id,
                            data_dir,
                            plan,
                        } => {
                            fleet_status.push(json!({"module": module_id, "status": "captured"}));
                            capture_set.push((module_id, plan, data_dir));
                        }
                        fleet::ModuleCatalog::NotEnrolled { module_id, stores } => {
                            if module_id != "engram" {
                                fleet_status.push(json!({
                                    "module": module_id,
                                    "status": "not_enrolled",
                                    "stores": stores,
                                }));
                            }
                        }
                        fleet::ModuleCatalog::Invalid {
                            module_id,
                            claimed_module_id,
                            error,
                        } => {
                            tracing::warn!(
                                module_id = %module_id,
                                error = %error,
                                "a module's backup list was rejected; its earlier copy is kept"
                            );
                            fleet_status.push(json!({
                                "module": module_id, "status": "invalid", "error": error,
                            }));
                            claimed_modules.extend(
                                claimed_module_id.map(|claimed| (module_id.clone(), claimed)),
                            );
                            invalid_descriptors.push((module_id, error));
                        }
                        fleet::ModuleCatalog::SkippedCopy {
                            directory,
                            claimed_module_id,
                            reason,
                        } => {
                            // A copy of a module's directory, not a module: the
                            // module it names is captured from its own
                            // directory in this same run, so passing over this
                            // one drops nothing. Loud anyway — a directory
                            // nobody meant to leave here is still a finding.
                            tracing::warn!(
                                folder = %directory,
                                detail = %reason,
                                "skipped a copy of a module's data folder"
                            );
                            fleet_status.push(json!({
                                "module": directory,
                                "status": "skipped_copy",
                                "claimedModule": claimed_module_id,
                                "reason": reason,
                            }));
                        }
                    }
                }
                if half_placed.contains("engram") {
                    // This built-in entry belongs to every module's settings,
                    // not to Engram's data folder or its on-disk catalog.
                    let mut plan = engram_core::catalog::plan(
                        std::str::from_utf8(crate::startup::catalog::ENGRAM_CATALOG_JSON)
                            .expect("the built-in catalog is UTF-8"),
                    )
                    .expect("the built-in catalog is valid");
                    plan.include
                        .retain(|entry| entry.entry_id == super::set_aside::SETTINGS_ENTRY);
                    plan.excluded.clear();
                    plan.excluded_filetrees.clear();
                    capture_set.push(("engram".into(), plan, kf.data_dir().to_path_buf()));
                }
                if !invalid_descriptors.is_empty() {
                    // Recorded before anything else can fail, so a capture that
                    // later stops for another reason still leaves the rejection
                    // on record. A generation produced below moves the record's
                    // position to itself; only a later capture with every
                    // descriptor valid resolves it. A run can capture more than
                    // once, and the modules' lists can change between two
                    // attempts: each attempt puts its own rejections on record,
                    // and `count` stays one per run.
                    let recorded = if run.rejection_recorded {
                        store.update_descriptor_rejection(&invalid_descriptors)
                    } else {
                        store.record_descriptor_rejection(&invalid_descriptors)
                    };
                    recorded.map_err(|error| {
                        let details = invalid_descriptors
                            .iter()
                            .map(|(module_id, error)| format!("{module_id}: {error}"))
                            .collect::<Vec<_>>()
                            .join("; ");
                        (
                            "capture_failed".to_string(),
                            format!(
                                "descriptors were rejected ({details}) and recording the \
                                 rejection failed: {error}"
                            ),
                        )
                    })?;
                    run.rejection_recorded = true;
                }
            }
            _ => {
                return Err((
                    "invalid_request".to_string(),
                    "pass BOTH descriptorPath and sourceRoot, or NEITHER (fleet discovery)"
                        .to_string(),
                ));
            }
        }

        self.settings
            .get()
            .map_err(|error| ("config_invalid".into(), error))?;
        let mut repo_discovery =
            project_discovery.unwrap_or_else(|| repos::discover(self.repo_roots()));
        repo_budget.implicit_lists = repo_discovery
            .plan
            .approved_file_digests
            .keys()
            .cloned()
            .collect();
        for id in &repo_budget.implicit_lists {
            if let Some((_, carry)) = repo_budget.skipped.get_mut(id) {
                *carry = false;
            }
        }
        if !repo_discovery.plan.include.is_empty() {
            capture_set.push((
                "engram".into(),
                repo_discovery.plan,
                kf.data_dir().to_path_buf(),
            ));
        }
        if half_placed.contains(super::set_aside::RESTORED_SETTINGS) {
            for (_, plan, _) in &mut capture_set {
                plan.include
                    .retain(|entry| entry.entry_id != super::set_aside::SETTINGS_ENTRY);
            }
        }
        // The settings folder is backed up for all modules at once, so their lists
        // have to be together before anything measures or reads it.
        let settings_exclusions = engram_core::staging::SettingsExclusions::for_backup(
            capture_set.iter_mut().map(|(_, plan, _)| plan),
            invalid_descriptors
                .iter()
                .map(|(module_id, _)| module_id.as_str())
                .chain(claimed_modules.values().map(String::as_str)),
            half_placed,
        );
        // A portable entry whose source is absent is checked here, before any
        // staging exists, with one stat per entry. In fleet mode it no longer
        // refuses the generation: one module's missing folder (often one the
        // module has not created yet) must not stop every other module's
        // backup. The entry is set aside, its last good copy is carried forward
        // below, and the generation records why it was not captured. Explicit
        // single-descriptor runs still refuse, since they asked for exactly
        // that module.
        let config_home = config::config_home();
        let fleet_mode = params["descriptorPath"].is_null();
        let scope = if fleet_mode && project.is_none() {
            GenerationScope::Full
        } else {
            GenerationScope::Partial
        };
        let mut absent_sources: Vec<AbsentPortableSource> = Vec::new();
        let local_only_dirs = Arc::new(super::private_paths::with_repair_files(
            &kf.data_dir(),
            crate::restore_runtime::scratch::journaled_sibling_dirs(
                store,
                &kf.data_dir().join("restore"),
            )
            .map_err(store_error)?,
        ));
        for (module_id, plan, source_root) in &mut capture_set {
            plan.local_only_dirs = Arc::clone(&local_only_dirs);
            // A restore marker is local to the module's data root. Omit it before
            // preflight so an absent or unreadable marker can't trigger carry.
            // Earlier backups don't record source placement; an item with this
            // name in a carried entry may be ordinary data from another path.
            plan.include.retain(|entry| {
                entry.root != EntryRoot::Data
                    || !entry
                        .rel_path
                        .to_str()
                        .is_some_and(|path| filesystem_path_comparison_key(path) == "restored.json")
            });
            let roots =
                engram_core::staging::CaptureRoots::new(source_root, config_home.as_deref())
                    .with_workspaces(&repo_discovery.roots);
            plan.include.retain(|entry| {
                roots.resolve(entry.root).map_or(true, |root| {
                    !engram_core::staging::path_is_local_only(
                        &root.join(&entry.rel_path),
                        &local_only_dirs,
                    )
                })
            });
            self.check_restore_recovery_paths(plan.include.iter().filter_map(|entry| {
                roots
                    .resolve(entry.root)
                    .ok()
                    .map(|base| base.join(&entry.rel_path))
            }))?;
            let absent = roots.absent_portable_sources(plan).map_err(|error| {
                (
                    "capture_failed".to_string(),
                    format!("preflight for {module_id}: {error:?}"),
                )
            })?;
            if !fleet_mode {
                if let Some((entry_id, path)) = absent.first() {
                    return Err((
                        "capture_failed".to_string(),
                        format!(
                            "preflight refused before staging: portable entry {entry_id} of \
                             {module_id} has no source at {}",
                            path.display()
                        ),
                    ));
                }
            }
            for (entry_id, path) in absent {
                tracing::warn!(
                    module_id = %module_id,
                    entry_id = %entry_id,
                    path = %path.display(),
                    "a module's data is missing; it is left out of this backup"
                );
                let filled_by_people = plan
                    .include
                    .iter()
                    .any(|entry| entry.entry_id == entry_id && entry.filled_by_people);
                plan.include.retain(|entry| entry.entry_id != entry_id);
                absent_sources.push(AbsentPortableSource {
                    filled_by_people,
                    module_id: module_id.clone(),
                    entry_id,
                    path,
                });
            }
        }
        let mut carried = if project.is_some() {
            let carried = self.carry_forward_other_projects(
                store,
                &ks,
                &published_base,
                &repo_discovery.roots,
                &mut repo_budget.carry_objects,
            )?;
            repo_budget.protected_entries = carried
                .entries
                .keys()
                .filter(|id| id.starts_with("repo/"))
                .cloned()
                .collect();
            carried
        } else if invalid_descriptors.is_empty()
            && absent_sources.is_empty()
            && half_placed.is_empty()
        {
            CarriedModules::default()
        } else {
            self.carry_forward_set_aside_modules(
                store,
                &ks,
                &published_base,
                &invalid_descriptors,
                &claimed_modules,
                &absent_sources,
                half_placed,
            )?
        };
        // The settings are carried if Engram's own list was rejected.
        for (entry_id, (_, items)) in &mut carried.entries {
            settings_exclusions.remove_from(entry_id, items);
        }
        // Use the same last-good journal and carried-item representation as
        // descriptor rejection. Only repo entries can be removed by this plan.
        if !repo_budget.skipped.is_empty() {
            for (_, plan, _) in &mut capture_set {
                plan.include
                    .retain(|entry| !repo_budget.skipped.contains_key(&entry.entry_id));
            }
            let ids = repo_budget
                .skipped
                .iter()
                .filter(|(_, (_, carry))| *carry)
                .map(|(id, _)| id.as_str())
                .collect::<Vec<_>>();
            if !ids.is_empty() {
                match self.carry_base_journal(store, &ks, &published_base, &ids) {
                    Ok(Some(base)) => {
                        for id in ids {
                            if let Some(items) = base.journal.entries.get(id) {
                                carried.entries.insert(
                                    id.to_string(),
                                    ("engram".into(), carried_items(items, base.key_epoch)),
                                );
                            }
                        }
                    }
                    Ok(None) => {}
                    Err((_, reason)) => {
                        // Repo carry is optional; an unavailable older copy
                        // must not block publication of the module fleet.
                        tracing::warn!(
                            detail = %reason,
                            "project files over the size limit are left out without an earlier \
                            copy, because the previous backup could not be read"
                        );
                    }
                }
            }
        }
        // Agents and Projects didn't say which projects there are.
        if let Some(outage) = repo_discovery
            .skips
            .iter_mut()
            .find(|skip| skip.entry_id == "repo")
        {
            let base = self.carry_base_journal(store, &ks, &published_base, &["repo"]);
            // The projects are there again as soon as the cloud answers.
            if let Err((code, detail)) = &base {
                if code == engram_store::TRANSIENT_DEDUP_READ_CODE {
                    return Err((code.clone(), detail.clone()));
                }
            }
            super::set_aside::keep_projects_without_a_list(
                base,
                outage,
                &repo_budget.skipped,
                &mut carried,
            );
        }
        for status in &mut fleet_status {
            if status["status"] == "invalid" {
                let module_id = status["module"].as_str().unwrap_or_default().to_string();
                status["carriedFromGeneration"] = json!(carried.from_generation);
                status["carriedEntries"] = json!(carried.entry_ids_of(&module_id));
            }
        }
        fleet_status.extend(half_placed.iter().map(|module_id| {
            json!({
                "module": module_id,
                "status": "restore_unfinished",
                "carriedFromGeneration": carried.from_generation,
                "carriedEntries": carried.entry_ids_of(module_id),
            })
        }));
        if capture_set.is_empty() && carried.entries.is_empty() {
            return Err((engram_store::NOTHING_TO_CAPTURE_CODE.into(), format!("no enrolled module descriptors or declared repo paths found: {fleet_status:?}; repo skips: {:?}", repo_discovery.skips)));
        }

        // Per-catalog planning cannot see cross-module collisions. Discovery has
        // now assembled every planned entry ID, making this the earliest point
        // where the complete capture set can be checked before staging exists.
        // Carried entries take part: a valid module may not claim an entry ID
        // that a rejected module's carried data still occupies.
        validate_capture_entry_ids(
            capture_set
                .iter()
                .flat_map(|(module_id, plan, _)| {
                    plan.include
                        .iter()
                        .map(move |entry| (entry.entry_id.as_str(), module_id.as_str()))
                })
                .chain(
                    carried
                        .entries
                        .iter()
                        .map(|(entry_id, (module_id, _))| (entry_id.as_str(), module_id.as_str())),
                ),
        )?;

        // The copy of a folder that people fill waits until everything else has
        // its room.
        let copies_for_last: Vec<_> = absent_sources
            .iter()
            .filter(|source| source.filled_by_people)
            .filter_map(|source| carried.entries.remove_entry(&source.entry_id))
            .collect();

        // Before the published head is read, which can cost cloud requests: the
        // scheduler comes back every few minutes while the disk is full.
        if scope == GenerationScope::Full {
            let filled = capture_set
                .iter()
                .flat_map(|(_, plan, _)| &plan.include)
                .filter(|entry| entry.filled_by_people)
                .map(|entry| entry.entry_id.as_str())
                .chain(
                    absent_sources
                        .iter()
                        .filter(|source| source.filled_by_people)
                        .map(|source| source.entry_id.as_str()),
                )
                .collect();
            if let Some(shortfall) = super::space::check(
                store,
                &capture_set,
                config_home.as_deref(),
                &repo_discovery.roots,
                &filled,
                &kf.data_dir(),
                params,
            )? {
                let super::space::Shortfall { free, needed } = shortfall;
                run.observation = Some(BackupObservation::DiskSpace { free, needed });
                return Err((
                    engram_store::NOT_ENOUGH_DISK_SPACE_CODE.into(),
                    super::space::sentence(needed, free),
                ));
            }
        }

        // This legacy generation column records the stream-chunk boundary policy:
        // Filetree and WholeDb remain CDC, while PageDb's page/slab layout is
        // explicit in its manifest refs and fragmentation status.
        let chunk_policy = engram_store::ChunkPolicy::ContentDefined;

        // Dedup map from the store blob (fail-open to empty: a missing
        // or corrupt cache costs duplicate uploads, never correctness).
        let mut dedup = engram_core::dedup::DedupMap::default();
        let mut published_tips = HeadMapTips::new();
        let mut restored = if run.recaptured_without_restore {
            None
        } else {
            RestoredBase::read(self, &ks, store, cloud_factory)?
        };
        // Reset the map to a cloud-backed manifest before capture: the restored
        // one when it applies, otherwise the newest local publication. The map is warmed
        // with this capture's own just-minted object ids and persisted BEFORE
        // the publish runs; if that publish then fails for any reason other
        // than stale_dedup_plan (e.g. a storage ceiling refusal, transient network),
        // those unpublished ids stay in the map and poison the next capture
        // (pin refused at reserve). Resetting to published truth every capture
        // makes the map reflect ONLY cloud-live objects, so a failed publish
        // can never corrupt the next one. The cost is one local manifest read
        // per capture; the lost cross-unpublished-generation dedup is
        // acceptable (duplicate uploads are waste, never incorrect).
        //
        // A cloud device with neither a restore base nor a published head
        // starts empty, so the only rows a
        // stored map could hold are ones an earlier capture warmed and whose
        // publish never landed -- every one of them Pending or DeletePending in
        // the cloud. Reusing one is refused (`object_being_deleted`); the
        // self-heal evicts the single id the worker named, deletes the staged
        // generation and recaptures, and the next capture reuses the next
        // poisoned row. That loop spent 43.7 GB of quota in ten minutes on the
        // cutover account, paying a full fleet capture per bad id. A LOCAL-ONLY
        // device is the opposite case: its reusable set is local staging, which
        // is exactly what its stored map names, and no reuse can be refused.
        //
        // This reset (and the load above) runs BEFORE capture so the SAME map
        // value can be threaded into capture — where a hit skips sealing — and
        // then into the publication build. The publication plan is built from
        // the very object that made the skips; nothing reloads the map between
        // the skip decision and journal_to_entries.
        // A store read failure here MUST refuse, not read as "never published".
        // The `if let Some` below is what routes a device with a head through
        // the dedup rebuild, and the rebuild's own refusal exists to stop a
        // capture that would re-upload the entire catalog. An error mapped to
        // None skips both, and the capture proceeds with an empty map against
        // a genesis plan -- the full re-upload the guard was built to prevent,
        // staged in full and then swept when the head CAS refuses it.
        if let Some(base) = restored.as_mut() {
            dedup = std::mem::take(&mut base.map);
            published_tips = std::mem::take(&mut base.tips);
        } else if let Some(newest) = published_head.as_ref() {
            // Phase writes bracket the intervals that are otherwise silent. The
            // rebuild's slab fetch is the longest of them and had no surface at
            // all: during one it took a process sample to tell fetching from
            // wedged, because staging, the latch and the map all read exactly as
            // they do when nothing is running.
            note_capture_phase(store, "rebuilding_dedup_map");
            // Not persisted here: this capture seals its own map when it
            // finishes, so writing the rebuilt one first would seal and store
            // a PageDb-scale map twice per capture for nothing.
            match self.rebuild_dedup_map_with_capture_verifier(
                store,
                kf,
                &ks,
                newest,
                capture_cloud(&ks),
                &capture_verifier,
            ) {
                DedupRebuildOutcome::Resolved { map, tips } => {
                    tracing::info!(
                        generation_ref = newest.device_seq,
                        n_objects = map.rows.len(),
                        "rebuilt the index of data already backed up"
                    );
                    dedup = map;
                    published_tips = tips;
                }
                // Refusal is about RESOLUTION, not emptiness: a readable
                // zero-object manifest legitimately produces an empty map, while
                // an unresolved manifest leaves the reusable set unknown even if
                // an old cache happens to contain rows.
                DedupRebuildOutcome::Unreadable(cause) => {
                    let code = if cause == DedupRebuildFailure::CloudReadUnavailable {
                        engram_store::TRANSIENT_DEDUP_READ_CODE
                    } else {
                        "dedup_map_unreadable"
                    };
                    return Err((
                        code.into(),
                        format!(
                            "published generation {} exists but {}. Refusing to capture, which \
                             would re-upload the entire catalog.",
                            newest.device_seq,
                            cause.describe()
                        ),
                    ));
                }
            }
        } else if ks.builds_on_staging() {
            // A LOCAL-ONLY enrollment (no cloud account at all) is the opposite
            // case: its reusable set is local staging, which is exactly what
            // the stored map names, and no reuse can be refused. Dropping it
            // would re-seal every unchanged byte on every capture.
            //
            // The discriminator is the enrollment, not this run's flags: a
            // `captureOnly` run on a CLOUD device is still a cloud device, and
            // the objects its map names still have to exist in the cloud before
            // a later publish may reuse them. The quota alone is not that
            // discriminator: only the device that created the account records
            // one, and a device that joined the account later, with staged
            // captures and no publication yet, reused its own never-uploaded
            // objects here until every publish was refused
            // `reuse_not_in_source` (`Keystore::is_cloud_enrollment`).
            dedup = load_dedup_map(store, &ks).unwrap_or_default();
            if ks.cloud_purged {
                super::after_purge::keep_staged_rows(&mut dedup, &kf.data_dir().join("staging"));
            }
            // Filetree pack members are never persisted, so they come from the
            // head this capture builds on. A local-only device has no published
            // head; its head is its newest local generation, the one the new
            // generation chains from. A cloud device never takes this path,
            // even with an unreadable published head: there, no member reuse.
            let local_head = store.generation(None).map_err(|error| {
                (
                    "store_unreadable".to_string(),
                    format!("cannot read the newest local generation: {error:?}"),
                )
            })?;
            if let Some(local_head) = local_head {
                warm_local_head_members(&mut dedup, kf, &ks, &local_head);
            }
        }

        let replan_exclusions = store.publication_replan_exclusions().map_err(store_error)?;
        let excluded = replan_exclusions
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        if !excluded.is_empty() {
            // Member rows too: a refused pack must not be pinned again, so its
            // files are re-read and sealed into new packs by this capture.
            let removed = dedup.evict_object_ids(&excluded);
            if removed > 0 {
                tracing::info!(
                    n_objects = removed,
                    "the cloud no longer has some data; it is backed up again"
                );
            }
        }

        // The generation closure bound (`GENERATION_CLOSURE_LIMIT`) is checked
        // over the captured journal before sealing; absent portable sources
        // were set aside above, before the carry.
        note_capture_phase(store, "planning_manifest");
        // Every budgeted entry gets a floor and an estimate
        // (`PageDbClosureNeed`). The floor is proven: a PageDb entry adds at
        // least a map root and one slab, a filetree possibly nothing. The
        // estimate is what the entry is expected to take consolidated: for a
        // PageDb entry, its content as the previous capture saw it (two
        // pragmas per database, no page read); for a filetree, its packs fully
        // consolidated (a stat walk, `FILETREE_PACKING.md`). Only floors, and
        // the exact counts of carried copies, can refuse the generation before
        // staging exists or evict a repo entry; estimates only steer how the
        // spare room is shared out as escalation targets. A database full of
        // zeroed or duplicate pages consolidates far below one slot per page,
        // so a reserve built from estimates would evict repo folders that fit.
        // Debug builds only: gate this capture against a smaller closure limit,
        // so a test can put a fleet of a few megabytes under the pressure the
        // real limit puts on gigabytes and exercise cap escalation end to end.
        let closure_limit = match params["testGenerationClosureLimit"].as_u64() {
            Some(limit) if cfg!(debug_assertions) => limit,
            _ => engram_core::staging::GENERATION_CLOSURE_LIMIT,
        };
        let mut absent_settings = Vec::new();
        for (_, plan, source_root) in &mut capture_set {
            let roots =
                engram_core::staging::CaptureRoots::new(source_root, config_home.as_deref());
            absent_settings.extend(roots.take_absent_settings(plan));
        }
        // The generation this capture builds on: its PageDb statuses feed the
        // estimates, and its repo entries are the copies a repo omitted for
        // object pressure may carry forward. It is optional here: unreadable,
        // the estimates fall back to one slot per page and no repo copy is
        // offered for carrying.
        let wants_previous_statuses = capture_set.iter().any(|(_, plan, _)| {
            plan.include
                .iter()
                .any(|entry| entry.mechanism == engram_core::catalog::CaptureMechanism::PageDb)
        });
        let wants_carry_sizes = repo_budget.carry_objects.is_none()
            && capture_set
                .iter()
                .flat_map(|(_, plan, _)| plan.include.iter())
                .any(|entry| entry.entry_id.starts_with("repo/"));
        let mut previous_page_db = std::collections::BTreeMap::new();
        if wants_previous_statuses || wants_carry_sizes {
            match self.carry_base_journal(store, &ks, &published_base, &[]) {
                Ok(Some(base)) => {
                    previous_page_db = base.journal.page_db.clone();
                    // Database pages are reused from the page list, not from
                    // the map above. Without its list the database is uploaded
                    // whole, once, and leaves the lost pages behind.
                    if restored.is_none() && !excluded.is_empty() {
                        published_tips.retain(|entry_id, _| {
                            let lost = base.unreadable.contains_key(entry_id)
                                || base.journal.entries.get(entry_id).is_some_and(|items| {
                                    engram_core::staging::entry_closure(items)
                                        .any(|object| excluded.contains(&object.object_id))
                                });
                            if lost {
                                tracing::info!(
                                    entry_id = %entry_id,
                                    "the cloud no longer has some data of a database; the whole \
                                    database is backed up again"
                                );
                            }
                            !lost
                        });
                    }
                    if wants_carry_sizes {
                        repo_budget.carry_objects = Some(base.repo_object_counts());
                    }
                }
                Ok(None) => {}
                Err((_, reason)) => {
                    tracing::warn!(
                        detail = %reason,
                        "the size of this backup is only estimated, because the previous backup \
                        could not be read"
                    )
                }
            }
            // Without a readable base there is no copy to carry; asking again
            // on a later attempt would not change that.
            if wants_carry_sizes && repo_budget.carry_objects.is_none() {
                repo_budget.carry_objects = Some(Default::default());
            }
        }
        // An entry whose data can't be read is left out alone, and its last good
        // copy joins the carried entries, so the budget below counts that copy
        // exactly. An explicit single-descriptor run refuses instead.
        use engram_core::staging::SourceFaults as _;
        let mut set_aside =
            super::set_aside::SetAside::new(self, store, &ks, &published_base, fleet_mode)
                .without(settings_exclusions.clone());
        published_base.reads_sources.set(true);
        let mut budget_needs = std::collections::BTreeMap::new();
        for (module_id, plan, source_root) in &mut capture_set {
            let roots =
                engram_core::staging::CaptureRoots::new(source_root, config_home.as_deref())
                    .with_workspaces(&repo_discovery.roots);
            let preflight_failed = |error| {
                (
                    "capture_failed".to_string(),
                    format!("preflight for {module_id}: {error:?}"),
                )
            };
            let mut faults = Vec::new();
            budget_needs.extend(
                roots
                    .closure_needs(plan, &previous_page_db, &mut faults)
                    .map_err(preflight_failed)?,
            );
            for fault in faults {
                let entry_id = fault.entry_id.clone();
                let copy = set_aside.set_aside(fault).map_err(|error| {
                    set_aside
                        .take_failure()
                        .unwrap_or_else(|| preflight_failed(error))
                })?;
                plan.include.retain(|entry| entry.entry_id != entry_id);
                if let Some(items) = copy {
                    carried.entries.insert(entry_id, (module_id.clone(), items));
                }
            }
        }
        // Genuinely empty entries emit no piece. Before capture, charge the
        // root and a piece for each group already known to contain items.
        use engram_core::commit::pieced_group_key;
        let carried_pieces = carried
            .entries
            .iter()
            .filter(|(_, (_, items))| !items.is_empty())
            .map(|(entry_id, _)| pieced_group_key(entry_id))
            .collect::<std::collections::BTreeSet<_>>()
            .len() as u64;
        // What the gates may charge before an entry is captured: its floor.
        // A carried copy is charged exactly.
        let mut budget_projection: std::collections::BTreeMap<String, u64> = budget_needs
            .iter()
            .map(|(id, need)| (id.clone(), need.floor))
            .collect();
        let (mut carried_closure, _) = generation_payload_charges(
            carried
                .entries
                .iter()
                .map(|(id, (_, items))| (id.as_str(), items.as_slice())),
            &dedup,
        );
        carried_closure.insert("(manifest)".into(), 1);
        carried_closure.insert("(index pieces)".into(), carried_pieces);
        budget_projection.extend(carried_closure.clone());
        engram_core::staging::PageDbClosureBudget::new(
            closure_limit,
            &carried_closure,
            budget_needs.clone(),
        )
        .map_err(|error| {
            repo_budget.refusal(
                repo_budget::RefusalGate::Preflight,
                &budget_projection,
                &std::collections::BTreeMap::new(),
                error,
            )
        })?;

        // Staging under the keystore's data dir (module-owned space) begins only
        // after the fleet-wide projection has proved this generation feasible.
        let mut pub_id = [0u8; 16];
        fill_random(&mut pub_id)?;
        let staging_dir = kf.data_dir().join("staging").join(hex16(&pub_id));
        engram_core::private_fs::create_dir_all(&staging_dir).map_err(|error| {
            (
                "capture_failed".to_string(),
                format!("creating staging directory: {error}"),
            )
        })?;
        let mut staging_cleanup = ProvisionalDirectory::new(staging_dir.clone());
        // Seal under the MATCHED (epoch, BMK) pair — never a key from one
        // epoch with a key-epoch stamp from another epoch, which would seal
        // ciphertext under a key its header epoch does not name.
        let (write_epoch, write_bmk) = ks
            .write_key()
            .ok_or(("keystore_corrupt".to_string(), "no BMK".to_string()))?;
        let staging = engram_core::staging::Staging {
            bmk: &write_bmk,
            chunker_bmk_epoch0: &ks.bmk_for_epoch(0).ok_or((
                "keystore_corrupt".to_string(),
                "epoch-zero BMK required for stable chunk boundaries".to_string(),
            ))?,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: write_epoch,
            dir: staging_dir.clone(),
        };
        // The staging engine's id minter cannot return an error. The run
        // has already drawn from the same source, so a failure here means
        // the OS lost its CSPRNG mid-run, and the resulting panic is answered
        // as an internal_error by the management dispatcher.
        let mut mint = || {
            let mut id = [0u8; 16];
            getrandom::getrandom(&mut id).expect("OS CSPRNG");
            id
        };

        // Capture every module in the set into ONE journal (one
        // generation covers the fleet; entry_ids are already
        // module-prefixed by the descriptor convention). The combined
        // journal is re-written last, making it the resume authority.
        let mut journal = engram_core::staging::Journal {
            module_id: "fleet".to_string(),
            ..Default::default()
        };
        for (entry_id, reason) in absent_settings {
            journal.skip_reports.entry(entry_id).or_default().push((
                engram_core::staging::CaptureSkipCause::SettingsSourceAbsent,
                reason,
            ));
        }
        for module in half_placed {
            let earlier_entries = carried.entry_ids_of(module);
            let reason = if earlier_entries.is_empty() {
                format!(
                    "a restore of {module} is unfinished; no earlier module entries were carried"
                )
            } else {
                format!(
                    "a restore of {module} is unfinished; earlier entries kept: {}",
                    earlier_entries.join(", ")
                )
            };
            journal
                .skip_reports
                .entry(module.clone())
                .or_default()
                .push((
                    engram_core::staging::CaptureSkipCause::RestoreUnfinished,
                    reason,
                ));
        }
        // A rejected module's last good entries join the journal before any
        // capture pass, so the closure budget and the closure gate below count
        // their objects exactly as publication will declare them.
        let carried_times =
            CarriedTimes::new(store, &ks, &published_base, &run.carried_times_estimated)?;
        for (entry_id, (_, items)) in &carried.entries {
            journal.entries.insert(entry_id.clone(), items.clone());
            carried_times.note(&mut journal, entry_id);
        }
        // The rebuild preamble is behind us; what follows is the capture walk.
        note_capture_phase(store, "capturing");
        // Quiesce-required entries are read only under an owner-granted hold,
        // reached over the same per-call management route the restore-unit
        // import uses. The publication id is the hold's correlation: the
        // generation sequence does not exist until after the walk.
        let capture_id = hex16(&pub_id);
        let mut hold = capture_hold::wire_capture_hold(&self.connection_file_path);
        // PageDb entries patch against the reuse base's map, which can come
        // from the restored backup without changing the head publishing compares against.
        let publication_head = published_head.as_ref().map(generation_commit_ref);
        let reuse_manifest = restored
            .as_ref()
            .map(|base| base.manifest_id)
            .or_else(|| publication_head.as_ref().map(|head| head.object_id));
        let head_map_bmk = ks.bmk_for_epoch(0).ok_or((
            "keystore_corrupt".to_string(),
            "epoch-zero BMK required for the page-map cache".to_string(),
        ))?;
        let mut published_head_maps = None;
        let mut no_published_head = engram_core::staging::NoPublishedHead;
        let head_maps: &mut dyn engram_core::staging::PageDbHeadMaps = match reuse_manifest {
            Some(head_manifest_id) => {
                // Only a lookup hint: without it the reader walks every
                // staging directory, which finds the same objects.
                let head_staging_dir = published_head
                    .as_ref()
                    .map(|row| kf.data_dir().join("staging").join(hex16(&row.pub_id)));
                published_head_maps.insert(PublishedHeadMaps {
                    store,
                    capture_time_ms: page_db_capture_time_ms(),
                    reader: MapObjectReader {
                        keystore: &ks,
                        staging_root: kf.data_dir().join("staging").into(),
                        preferred_dir: head_staging_dir,
                        cloud_factory: &cloud_factory,
                        cloud: std::cell::OnceCell::new(),
                        used_cloud: std::cell::Cell::new(false),
                        outage: std::cell::Cell::new(false),
                        cloud_errors_unanswered: restored.is_some(),
                    },
                    cache: page_map_cache(kf, &ks, &head_map_bmk),
                    head_manifest_id,
                    tips: published_tips,
                    map_read_failed: false,
                })
            }
            None => &mut no_published_head,
        };
        // Fleet pass order is declared once in staging. The unbudgeted entries
        // establish the exact initial closure; all remaining passes share the
        // closure budget (`FILETREE_PACKING.md`, apportioned by `PageDbClosureBudget`).
        let entries_total = capture_set
            .iter()
            .map(|(_, plan, _)| plan.include.len() as u64)
            .sum();
        let mut entries_done = 0;
        self.backup_activity.entries(entries_done, entries_total);
        let filled_disk_room = || super::space::filled_room(&staging_dir, params);
        let mut capture_pass = |pass: engram_core::staging::CapturePass,
                                head_maps: &mut dyn engram_core::staging::PageDbHeadMaps,
                                journal: &mut engram_core::staging::Journal,
                                repo_budget: &mut repo_budget::RepoBudget|
         -> Result<(), (String, String)> {
            #[cfg(test)]
            capture_pass_test_hook::notify(pass, false, journal);
            let mut modules: Vec<_> = capture_set.iter().collect();
            if pass == engram_core::staging::CapturePass::FilledByPeopleOnly {
                // In the order of the entry ids, which start with the module's.
                modules.sort_by_key(|(module_id, ..)| format!("{module_id}/"));
            }
            for (module_id, plan, source_root) in modules {
                let roots =
                    engram_core::staging::CaptureRoots::new(source_root, config_home.as_deref())
                        .with_workspaces(&repo_discovery.roots);
                let one = staging
                    .capture_pass_with_faults_and_room(
                        plan,
                        roots,
                        &mut mint,
                        Some(&dedup),
                        engram_core::staging::CaptureHoldContext {
                            hold: &mut hold,
                            capture_id: &capture_id,
                        },
                        head_maps,
                        pass,
                        &mut set_aside,
                        Some(&filled_disk_room),
                    )
                    .map_err(|e| match e {
                        _ if set_aside.failed() => set_aside.take_failure().expect("just checked"),
                        // Refused, not downgraded to a Base: a silent Base would
                        // re-upload the whole database on every capture.
                        engram_core::staging::StageError::HeadPageMapUnavailable {
                            entry_id,
                            error,
                        } => (
                            "head_page_map_unavailable".to_string(),
                            format!(
                                "capture {module_id}: the published head's page map for \
                                 {entry_id} could not be materialised ({error}); refusing this \
                                 capture rather than taking a full Base, which would re-upload \
                                 the whole database"
                            ),
                        ),
                        engram_core::staging::StageError::GenerationClosureOverCap(mut refusal) => {
                            let mut projection = budget_projection.clone();
                            let (mut captured, _) = generation_payload_charges(
                                journal
                                    .entries
                                    .iter()
                                    .map(|(id, items)| (id.as_str(), items.as_slice())),
                                &dedup,
                            );
                            projection.extend(captured.clone());
                            for consumer in &refusal.top_consumers {
                                projection.insert(consumer.entry_id.clone(), consumer.objects);
                                captured.insert(consumer.entry_id.clone(), consumer.objects);
                            }
                            // Entry caps subtract the other entries' captures and
                            // reserves. Restore those charges for a fleet-wide log.
                            refusal.used = closure_limit
                                .saturating_add(refusal.used.saturating_sub(refusal.limit));
                            refusal.limit = closure_limit;
                            let needed = refusal.used.saturating_sub(refusal.limit);
                            let failure = repo_budget.refusal(
                                repo_budget::RefusalGate::EntryCapture,
                                &projection,
                                &captured,
                                refusal,
                            );
                            if pass == engram_core::staging::CapturePass::PageDbOnly {
                                repo_budget.omit_repo_pieces(journal, needed);
                            }
                            failure
                        }
                        e => (
                            "capture_failed".to_string(),
                            format!("capture {module_id}: {e:?}"),
                        ),
                    })?;
                #[cfg(test)]
                capture_pass_test_hook::notify(pass, true, &one);
                entries_done += (one.entries.len()
                    + one
                        .skip_reports
                        .keys()
                        .filter(|id| !one.entries.contains_key(*id))
                        .count()) as u64;
                self.backup_activity
                    .entries(entries_done.min(entries_total), entries_total);
                for (entry_id, items) in one.entries {
                    journal.entries.insert(entry_id, items);
                }
                for (entry_id, status) in one.page_db {
                    log_page_db_capture(&entry_id, &status, one.page_db_exclusions.get(&entry_id));
                    journal.page_db.insert(entry_id, status);
                }
                journal.page_db_exclusions.extend(one.page_db_exclusions);
                journal.page_db_deaths.extend(one.page_db_deaths);
                journal.filetree.extend(one.filetree);
                journal.unreadable_items.extend(one.unreadable_items);
                journal.files_without_room.extend(one.files_without_room);
                // Carry every module's skipped entries into the fleet
                // journal so the honesty report is complete across modules. Causes
                // travel separately from prose so a later reader never has to infer
                // the emitting code path by matching words in the reason.
                for (entry_id, reports) in one.skip_reports {
                    journal
                        .skip_reports
                        .entry(entry_id)
                        .or_default()
                        .extend(reports);
                }
                journal.capture_cost.merge(one.capture_cost);
            }
            Ok(())
        };
        let mut fleet_passes = engram_core::staging::FLEET_CAPTURE_PASSES.into_iter();
        let unbudgeted = fleet_passes
            .next()
            .expect("fleet capture sequence starts with its unbudgeted pass");
        debug_assert_eq!(unbudgeted, engram_core::staging::CapturePass::Unbudgeted);
        capture_pass(unbudgeted, &mut *head_maps, &mut journal, repo_budget)?;
        // Charge the closure of every entry captured so far, counted exactly as
        // the gate below counts it, and reserve every budgeted entry's floor
        // before any of them is captured.
        let (mut fixed_closure, charged) = generation_payload_charges(
            journal
                .entries
                .iter()
                .map(|(id, items)| (id.as_str(), items.as_slice())),
            &dedup,
        );
        let fixed_groups = journal
            .entries
            .iter()
            .filter(|(_, items)| !items.is_empty())
            .map(|(entry_id, _)| pieced_group_key(entry_id))
            .collect::<std::collections::BTreeSet<_>>();
        fixed_closure.insert("(manifest)".into(), 1);
        fixed_closure.insert("(index pieces)".into(), fixed_groups.len() as u64);
        let mut fixed_projection = budget_projection.clone();
        fixed_projection.extend(fixed_closure.clone());
        let budget = engram_core::staging::PageDbClosureBudget::new(
            closure_limit,
            &fixed_closure,
            budget_needs,
        )
        .map_err(|error| {
            repo_budget.refusal(
                repo_budget::RefusalGate::AfterUnbudgeted,
                &fixed_projection,
                &fixed_closure,
                error,
            )
        })?;
        let mut budgeted = engram_core::staging::BudgetedHeadMaps::new(&mut *head_maps, budget)
            .with_charged(charged)
            .with_piece_groups(fixed_groups);
        // The named sequence's remaining passes include ordinary filetrees,
        // PageDb, filetrees that declare `capture=after_databases`, and finally
        // the folders that people fill.
        for pass in fleet_passes {
            if let Err(failure) = capture_pass(pass, &mut budgeted, &mut journal, repo_budget) {
                if let Some(base) = &restored {
                    if failure.0 == "head_page_map_unavailable" {
                        drop(budgeted);
                        return Err(restored_base::page_map_failure(
                            self,
                            base,
                            published_head_maps.as_ref(),
                            failure,
                        ));
                    }
                }
                return Err(failure);
            }
        }
        for (entry_id, (module_id, items)) in copies_for_last {
            use engram_core::staging::PageDbHeadMaps as _;
            if engram_core::staging::last_copy_fits(&mut budgeted, &entry_id, &items) {
                budgeted
                    .record_closure(&entry_id, &items)
                    .map_err(|error| ("generation_closure_over_cap".into(), error.to_string()))?;
                journal.entries.insert(entry_id.clone(), items.clone());
                carried_times.note(&mut journal, &entry_id);
                carried.entries.insert(entry_id, (module_id, items));
            } else {
                carried
                    .unreadable
                    .insert(entry_id, super::set_aside::COPY_WITHOUT_ROOM.into());
            }
        }
        repo_budget.filled_by_people = capture_set
            .iter()
            .flat_map(|(_, plan, _)| &plan.include)
            .filter(|entry| entry.filled_by_people)
            .map(|entry| &entry.entry_id)
            .chain(
                absent_sources
                    .iter()
                    .filter(|source| source.filled_by_people)
                    .map(|source| &source.entry_id),
            )
            .cloned()
            .collect();
        let fragmentation_slack = budgeted.fragmentation_slack();
        drop(budgeted);
        drop(published_head_maps);
        for entry_id in set_aside.copied() {
            carried_times.note(&mut journal, entry_id);
        }
        // A PageDb entry whose exclude_tables could not be emptied in this
        // snapshot was skipped by capture, alone: the rest of the fleet is
        // captured. Its last good copy is carried forward exactly as an absent
        // portable source's is, by entry id from the generation this one builds
        // on. The refusal is only known inside the entry's read transaction, so
        // this runs after the capture passes rather than in the preflight.
        let refused_exclusions: Vec<String> = capture_set
            .iter()
            .flat_map(|(_, plan, _)| plan.include.iter())
            .filter(|entry| {
                journal
                    .skip_reports
                    .get(&entry.entry_id)
                    .is_some_and(|reports| {
                        reports.iter().any(|(cause, _)| {
                            *cause == engram_core::staging::CaptureSkipCause::PageDbExclusionRefused
                        })
                    })
            })
            .map(|entry| entry.entry_id.clone())
            .collect();
        let mut exclusion_carry = std::collections::BTreeMap::new();
        if !refused_exclusions.is_empty() {
            let not_captured = refused_exclusions
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>();
            let base = self.carry_base_journal(store, &ks, &published_base, &not_captured)?;
            for entry_id in &refused_exclusions {
                let unreadable = base.as_ref().and_then(|base| base.why_unreadable(entry_id));
                let carried = match &base {
                    _ if unreadable.is_some() => format!(
                        "this generation has none, because {}",
                        unreadable.unwrap_or_default()
                    ),
                    Some(CarryBase {
                        generation,
                        key_epoch,
                        journal: base_journal,
                        ..
                    }) => match base_journal.entries.get(entry_id) {
                        Some(items) => {
                            journal
                                .entries
                                .insert(entry_id.clone(), carried_items(items, *key_epoch));
                            carried_times.note(&mut journal, entry_id);
                            format!("last good copy carried unchanged from generation {generation}")
                        }
                        None => format!(
                            "generation {generation} holds no copy of it, so this generation \
                                 has none"
                        ),
                    },
                    None => "no earlier generation holds a copy of it, so this generation has \
                             none"
                        .to_string(),
                };
                exclusion_carry.insert(entry_id.clone(), carried);
            }
        }
        let project_file_counts = project.map(|_| super::project::file_counts(&journal));
        super::set_aside::keep_unreadable_files(&mut journal, &settings_exclusions, |entries| {
            self.carry_base_journal(store, &ks, &published_base, entries)
        });
        super::set_aside::keep_half_placed_settings(
            &mut journal,
            &settings_exclusions,
            std::mem::take(&mut carried.earlier_settings),
            &carried_times,
        );
        // Only a completed fleet walk is a measurement. A partial journal would
        // understate an attempt that failed after writing an unreturned module.
        if let Some(cost) = capture_cost.as_mut() {
            cost.merge(journal.capture_cost);
        } else {
            *capture_cost = Some(journal.capture_cost);
        }
        let mut capture_skips = journal
            .skip_reports
            .iter()
            .flat_map(|(entry_id, reports)| {
                reports
                    .iter()
                    .map(move |(cause, reason)| (entry_id, cause, reason))
            })
            .map(|(entry_id, cause, reason)| {
                let cause = match cause {
                    engram_core::staging::CaptureSkipCause::LegacyUnspecified => {
                        return Err((
                            "capture_failed".to_string(),
                            format!("capture skip for {entry_id} predates typed causes"),
                        ));
                    }
                    engram_core::staging::CaptureSkipCause::ExcludedRootSymlink => {
                        engram_store::GenerationCaptureSkipCause::ExcludedRootSymlink
                    }
                    engram_core::staging::CaptureSkipCause::ExcludedPathAbsent => {
                        engram_store::GenerationCaptureSkipCause::ExcludedPathAbsent
                    }
                    engram_core::staging::CaptureSkipCause::NonPortablePathPruned => {
                        engram_store::GenerationCaptureSkipCause::NonPortablePathPruned
                    }
                    engram_core::staging::CaptureSkipCause::NonRegularFilesystemEntry => {
                        engram_store::GenerationCaptureSkipCause::NonRegularFilesystemEntry
                    }
                    engram_core::staging::CaptureSkipCause::UnrepresentableItemPath => {
                        engram_store::GenerationCaptureSkipCause::UnrepresentableItemPath
                    }
                    engram_core::staging::CaptureSkipCause::UnimplementedMechanism => {
                        engram_store::GenerationCaptureSkipCause::UnimplementedMechanism
                    }
                    engram_core::staging::CaptureSkipCause::WorkspaceUnavailable => {
                        engram_store::GenerationCaptureSkipCause::WorkspaceUnavailable
                    }
                    engram_core::staging::CaptureSkipCause::WorkspaceUnreadable => {
                        engram_store::GenerationCaptureSkipCause::WorkspaceUnreadable
                    }
                    engram_core::staging::CaptureSkipCause::WorkspaceSymlink => {
                        engram_store::GenerationCaptureSkipCause::WorkspaceSymlink
                    }
                    engram_core::staging::CaptureSkipCause::WorkspaceInvalidName => {
                        engram_store::GenerationCaptureSkipCause::WorkspaceInvalidName
                    }
                    engram_core::staging::CaptureSkipCause::WorkspaceRootKindChanged => {
                        engram_store::GenerationCaptureSkipCause::WorkspaceRootKindChanged
                    }
                    engram_core::staging::CaptureSkipCause::FiletreeOpenRefused => {
                        engram_store::GenerationCaptureSkipCause::FiletreeOpenRefused
                    }
                    engram_core::staging::CaptureSkipCause::FileUnreadable => {
                        engram_store::GenerationCaptureSkipCause::FileUnreadable
                    }
                    engram_core::staging::CaptureSkipCause::RestoreUnfinished => {
                        engram_store::GenerationCaptureSkipCause::RestoreUnfinished
                    }
                    engram_core::staging::CaptureSkipCause::NamePairLeftOut => {
                        engram_store::GenerationCaptureSkipCause::NamePairLeftOut
                    }
                    engram_core::staging::CaptureSkipCause::FilesOverBackupLimit => {
                        engram_store::GenerationCaptureSkipCause::FilesOverBackupLimit
                    }
                    engram_core::staging::CaptureSkipCause::FolderOverBackupLimit => {
                        engram_store::GenerationCaptureSkipCause::FolderOverBackupLimit
                    }
                    engram_core::staging::CaptureSkipCause::FilesOverDiskSpace => {
                        engram_store::GenerationCaptureSkipCause::FilesOverDiskSpace
                    }
                    engram_core::staging::CaptureSkipCause::FolderOverDiskSpace => {
                        engram_store::GenerationCaptureSkipCause::FolderOverDiskSpace
                    }
                    engram_core::staging::CaptureSkipCause::PlainFileOverLimit => {
                        engram_store::GenerationCaptureSkipCause::PlainFileOverLimit
                    }
                    engram_core::staging::CaptureSkipCause::SettingsSourceAbsent => {
                        engram_store::GenerationCaptureSkipCause::SettingsSourceAbsent
                    }
                    engram_core::staging::CaptureSkipCause::PageDbExclusionRefused => {
                        // The ledger row also says what stands in for the
                        // entry, decided after capture above.
                        let carried = exclusion_carry
                            .get(entry_id)
                            .map(String::as_str)
                            .unwrap_or("nothing carried");
                        return Ok(engram_store::GenerationCaptureSkip {
                            entry_id: entry_id.clone(),
                            repo_limit: None,
                            cause: engram_store::GenerationCaptureSkipCause::PageDbExclusionRefused,
                            reason: format!("{reason}; {carried}"),
                        });
                    }
                };
                Ok(engram_store::GenerationCaptureSkip {
                    entry_id: entry_id.clone(),
                    repo_limit: None,
                    cause,
                    reason: reason.clone(),
                })
            })
            .collect::<Result<Vec<_>, (String, String)>>()?;
        capture_skips.extend(repo_discovery.skips);
        capture_skips.extend(carried.skips(&invalid_descriptors));
        capture_skips.extend(carried.absent_skips(&absent_sources));
        capture_skips.extend(set_aside.skips());
        // The journal owns the carried items now; do not retain their source
        // copy while packing the full fleet index.
        drop(carried);
        note_capture_phase(store, "sealing_manifest");
        // Object pressure may omit repo entries, never module entries. Every
        // count here is exact, so a repo entry that must go is omitted in
        // place, without recapturing the fleet: it leaves the journal, whose
        // closure is all that publication uploads and declares, and its last
        // good copy takes its place when that copy fits. Count the root and
        // one piece per group with items as a lower bound. The exact gate
        // below uses the sealed generation's object inventory.
        let final_projection = |journal: &engram_core::staging::Journal| {
            let (mut projection, _) = generation_payload_charges(
                journal
                    .entries
                    .iter()
                    .map(|(id, items)| (id.as_str(), items.as_slice())),
                &dedup,
            );
            let groups = journal
                .entries
                .iter()
                .filter(|(_, items)| !items.is_empty())
                .map(|(entry_id, _)| pieced_group_key(entry_id))
                .collect::<std::collections::BTreeSet<_>>();
            projection.insert("(manifest)".into(), 1);
            projection.insert("(index pieces)".into(), groups.len() as u64);
            projection
        };
        // Earlier copies of files that couldn't be read were added after the
        // folders that people fill took what was left.
        let filled_by_people = repo_budget.filled_by_people.clone();
        repo_budget::leave_out_largest(
            &mut journal,
            &filled_by_people,
            closure_limit,
            &staging_dir,
            |journal| Ok(final_projection(journal).values().sum()),
        )?;
        let mut omitted_in_place = std::collections::BTreeSet::new();
        repo_budget::fit_entry_count(
            &mut journal,
            repo_budget,
            capture_set.iter().flat_map(|(_, plan, _)| &plan.include),
            &staging_dir,
            &mut omitted_in_place,
        )?;
        let projection = final_projection(&journal);
        let repo_payload = projection
            .iter()
            .filter(|(id, _)| repo_budget.may_omit(id))
            .map(|(_, count)| count)
            .sum::<u64>();
        // If this cannot fit by dropping repo payload alone, wait for the
        // exact piece inventory so that the omission accounts for pieces freed.
        if let Some(error) =
            engram_core::staging::generation_closure_within(&projection, closure_limit)
                .err()
                .filter(|error| error.used.saturating_sub(error.limit) <= repo_payload)
        {
            let omitted = repo_budget.evict_in_place(&projection, error, fragmentation_slack)?;
            let mut carry_ids = Vec::new();
            let mut evicted_objects = std::collections::BTreeSet::new();
            for (entry_id, carry) in &omitted {
                if let Some(items) = journal.entries.remove(entry_id) {
                    evicted_objects.extend(
                        engram_core::staging::entry_closure(&items)
                            .filter(|reference| reference.staged_locally)
                            .map(|reference| reference.object_id),
                    );
                }
                journal.filetree.remove(entry_id);
                journal.skip_reports.remove(entry_id);
                omitted_in_place.insert(entry_id.clone());
                if *carry {
                    carry_ids.push(entry_id.as_str());
                }
            }
            if !carry_ids.is_empty() {
                match self.carry_base_journal(store, &ks, &published_base, &carry_ids) {
                    Ok(Some(base)) => {
                        for entry_id in carry_ids {
                            if let Some(items) = base.journal.entries.get(entry_id) {
                                journal.entries.insert(
                                    entry_id.to_string(),
                                    carried_items(items, base.key_epoch),
                                );
                                carried_times.note(&mut journal, entry_id);
                            }
                        }
                    }
                    Ok(None) => {}
                    // Repo carry is optional; an unavailable older copy must
                    // not block publication of the module fleet.
                    Err((_, reason)) => {
                        tracing::warn!(
                            detail = %reason,
                            "project files over the size limit are left out without an earlier \
                            copy, because the previous backup could not be read"
                        )
                    }
                }
            }
            // The omissions were sized from these exact counts, so this holds.
            // Should it not, a restart without the omitted entries is still
            // correct, only slower.
            let projection = final_projection(&journal);
            engram_core::staging::generation_closure_within(&projection, closure_limit).map_err(
                |error| {
                    repo_budget.refusal(
                        repo_budget::RefusalGate::FinalPayload,
                        &projection,
                        &projection,
                        error,
                    )
                },
            )?;
            repo_budget::prune_evicted_objects(&staging_dir, &journal, evicted_objects).map_err(
                |error| {
                    (
                        "capture_failed".into(),
                        format!("pruning evicted repo objects: {error}"),
                    )
                },
            )?;
        }
        // Reserve the signed identity before building the commit. The same
        // fenced read snapshots the newest surviving parent, while the durable
        // watermark retains sequences of swept generations. A swept manifest
        // therefore leaves a sequence gap but never a dangling parent reference.
        let device_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let reservation = store
            .reserve_generation()
            .map_err(|e| ("store_failed".to_string(), format!("{e}")))?;
        let device_seq = reservation.device_seq();
        let parent_commit_hash = reservation.parent_commit_hash();
        let parents = parent_commit_hash
            .map(|commit_hash| {
                // Signed into the manifest header as the format defines it:
                // the local ledger carries only the parent's hash, and readers
                // join the object id from the cloud head. Filling the other
                // fields would change every commit hash from here on.
                vec![engram_core::commit::CommitRef {
                    object_id: [0; 16],
                    commit_hash,
                    key_epoch: 0,
                    encoding_id: 1,
                }]
            })
            .unwrap_or_default();
        let header = engram_core::commit::CommitHeader {
            fmt_features: 0,
            writer_device_id: ks.device_pseudonym,
            writer_device_seq: device_seq,
            control_head: ks.control_head,
            parents,
            key_epoch: staging.key_epoch,
            entries_hash: [0; 32],
            state_root: [0; 32],
            checkpoint: true, // every local-only generation is self-contained
            checkpoint_anchors: vec![],
            header_archives: vec![],
        };
        let mut manifest_object_id = [0u8; 16];
        fill_random(&mut manifest_object_id)?;
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(0);
        let planned_expected_head =
            publication_head
                .as_ref()
                .map(|previous| engram_core::staging::StagedCommitRef {
                    object_id: previous.object_id,
                    commit_hash: previous.commit_hash,
                    key_epoch: previous.key_epoch,
                    encoding_id: previous.encoding_id,
                });
        // The publication intent `build_publication` returns is not used:
        // the plan journaled below carries the expected head the publish
        // fences on. It is still given the real head (or the all-zero "no
        // head" reference for a first publication), not a placeholder.
        let expected_head = planned_expected_head
            .as_ref()
            .map(|head| engram_core::commit::CommitRef {
                object_id: head.object_id,
                commit_hash: head.commit_hash,
                key_epoch: head.key_epoch,
                encoding_id: head.encoding_id,
            })
            .unwrap_or(engram_core::commit::CommitRef {
                object_id: [0; 16],
                commit_hash: [0; 32],
                key_epoch: 0,
                encoding_id: 1,
            });
        let manifest_ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: staging.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        // Every capture writes the pieced index: a small signed root plus
        // sealed index pieces, at least one per packing group. Pieces reuse
        // the reuse base's rows by piece digest with unchanged
        // bindings and no re-seal; an unpieced base seals every piece fresh.
        // Member reuse is capture-only and is not serialized in the dedup map.
        // Release the previous head's per-file rows before index packing.
        dedup.members.clear();
        let repo_budget::PackedCaptureIndex {
            mut split,
            packed,
            payload_ids: mut seen_piece_ids,
        } = repo_budget::fit_index(
            &mut journal,
            repo_budget,
            closure_limit,
            |journal| {
                let split = engram_core::publish::journal_to_entries(
                    journal,
                    &dedup,
                    staging.key_epoch,
                    ts,
                )
                .map_err(|error| ("publication_invalid".to_string(), error))?;
                let packed =
                    engram_core::commit::pack_index(&split.entries).map_err(
                        |error| match error {
                            engram_core::commit::PiecedIndexError::BodyLimit(code) => {
                                ("publication_invalid".to_string(), code.to_string())
                            }
                            other => (other.code().to_string(), other.to_string()),
                        },
                    )?;
                let payload_ids = split
                    .closure
                    .values()
                    .flatten()
                    .map(|reference| reference.object_id)
                    .collect();
                Ok(repo_budget::PackedCaptureIndex {
                    split,
                    packed,
                    payload_ids,
                })
            },
            |ids| match self.carry_base_journal(store, &ks, &published_base, ids) {
                Ok(Some(base)) => base
                    .journal
                    .entries
                    .iter()
                    .filter(|(id, _)| ids.contains(&id.as_str()))
                    .map(|(id, items)| {
                        let copy = carried_items(items, base.key_epoch);
                        (id.clone(), (copy, carried_times.of(id)))
                    })
                    .collect(),
                Ok(None) => Default::default(),
                Err((_, reason)) => {
                    tracing::warn!(
                        detail = %reason,
                        "project files over the size limit are left out without an earlier copy, \
                        because the previous backup could not be read"
                    );
                    Default::default()
                }
            },
            &staging_dir,
            &mut omitted_in_place,
        )?;
        // An omitted entry's object-limit skip replaces its capture-time skips.
        capture_skips.retain(|skip| !omitted_in_place.contains(&skip.entry_id));
        let earlier_copy = |entry_id: &str| {
            last_copy::find(store, entry_id, |row| {
                carried_times.signed_time(row, entry_id)
            })
            // Only a note about the past, so it doesn't stop a backup.
            .inspect_err(|error| {
                tracing::warn!(
                    error = %error,
                    "could not note when a folder that is left out of the backup was last saved"
                );
            })
            .ok()
        };
        capture_skips.extend(repo_budget.skips(&journal, closure_limit, earlier_copy));
        repo_budget::refresh_skips(&journal, &filled_by_people, &mut capture_skips);
        let mut base_rows = if let Some(base) = restored.as_mut() {
            std::mem::take(&mut base.pieces)
        } else {
            match published_head.as_ref() {
                Some(base) => {
                    base_piece_reuse_map(kf, &ks, base, capture_cloud(&ks), &capture_verifier)
                }
                None => Default::default(),
            }
        };
        // A refused piece must be sealed again, even when its plaintext digest
        // still matches a piece in the previous manifest.
        exclude_refused_piece_rows(&mut base_rows, &replan_exclusions);
        let mut piece_rows: Vec<engram_core::commit::ObjRef> =
            Vec::with_capacity(packed.pieces.len());
        let mut new_piece_ids: Vec<[u8; 16]> = Vec::new();
        let mut reused_piece_ids: Vec<[u8; 16]> = Vec::new();
        let mut new_piece_bytes: u64 = 0;
        seen_piece_ids.insert(manifest_object_id);
        for plaintext in &packed.pieces {
            let digest = engram_core::commit::piece_digest(plaintext);
            if let Some(row) = base_rows.get(&digest) {
                reused_piece_ids.push(row.object_id);
                piece_rows.push(row.clone());
                continue;
            }
            let mut object_id = [0u8; 16];
            loop {
                fill_random(&mut object_id)?;
                if seen_piece_ids.insert(object_id) {
                    break;
                }
            }
            let mut nonce = [0u8; 24];
            fill_random(&mut nonce)?;
            let sealed = engram_core::commit::seal_index_piece(
                &write_bmk,
                ks.account_id,
                ks.keyset_id,
                staging.key_epoch,
                object_id,
                &nonce,
                plaintext,
            )
            .map_err(|error| (error.code().to_string(), error.to_string()))?;
            {
                use std::io::Write as _;
                let mut piece_file =
                    engram_core::private_fs::create_file(staging_dir.join(hex16(&object_id)))
                        .map_err(|error| {
                            (
                                "capture_failed".to_string(),
                                format!("creating staged piece: {error}"),
                            )
                        })?;
                piece_file.write_all(&sealed.wire).map_err(|error| {
                    (
                        "capture_failed".to_string(),
                        format!("writing staged piece: {error}"),
                    )
                })?;
            }
            new_piece_bytes = new_piece_bytes.saturating_add(sealed.wire.len() as u64);
            new_piece_ids.push(object_id);
            piece_rows.push(sealed.row);
        }
        let pieced_root = packed
            .into_root(piece_rows)
            .map_err(|error| ("capture_failed".to_string(), error.to_string()))?;
        drop(base_rows);
        drop(seen_piece_ids);
        let commit = engram_core::commit::SignedCommit::build_pieced(
            header.clone(),
            &split.entries,
            &pieced_root,
            &device_key,
        )
        .map_err(|error| ("publication_invalid".to_string(), error.to_string()))?;
        // Ask once for each new signed root, even if it stays local. A
        // recapture makes its own observation rather than reusing the old one.
        let backup_source = super::backup_source::observe(self, kf.machine.as_ref());
        {
            let new_set: std::collections::BTreeSet<[u8; 16]> =
                new_piece_ids.iter().copied().collect();
            let reused_set: std::collections::BTreeSet<[u8; 16]> =
                reused_piece_ids.iter().copied().collect();
            for (entry_index, root_entry) in pieced_root.entries.iter().enumerate() {
                let entry_id = &split.entries[entry_index].entry_id;
                debug_assert_eq!(entry_id, &root_entry.entry_id);
                let mut entry_pieces: std::collections::BTreeSet<[u8; 16]> =
                    std::collections::BTreeSet::new();
                for span in &root_entry.spans {
                    let row = &pieced_root.pieces[span.piece as usize];
                    entry_pieces.insert(row.object_id);
                }
                let slot = split.closure.get_mut(entry_id).ok_or_else(|| {
                    (
                        "publication_invalid".to_string(),
                        "publication_entry_support_missing".to_string(),
                    )
                })?;
                // Reserve the final length without doubling the occurrence-level
                // payload inventory just to append a few piece references.
                slot.reserve_exact(entry_pieces.len());
                for object_id in entry_pieces {
                    let row = pieced_root
                        .pieces
                        .iter()
                        .find(|row| row.object_id == object_id)
                        .ok_or_else(|| {
                            (
                                "publication_invalid".to_string(),
                                "pieced_root_row_missing".to_string(),
                            )
                        })?;
                    let staged_locally = new_set.contains(&object_id);
                    debug_assert!(staged_locally || reused_set.contains(&object_id));
                    slot.push(engram_core::staging::ChunkRef {
                        object_type: engram_core::envelope::ObjectType::IndexPiece,
                        object_id: row.object_id,
                        digest: row.digest,
                        raw_len: row.raw_len,
                        encoding_id: row.encoding_id,
                        key_epoch: row.key_epoch,
                        slice: None,
                        wire_len: Some(row.wire_len),
                        wire_b3: Some(row.wire_b3),
                        staged_locally,
                    });
                }
            }
            let _ = (new_set, reused_set);
        }
        split.upload_ids.extend(new_piece_ids.iter().copied());
        split.upload_ids.sort();
        split.upload_ids.dedup();
        split.pin_ids.extend(reused_piece_ids.iter().copied());
        split.pin_ids.sort();
        split.pin_ids.dedup();
        let bmk_epoch0 = ks.bmk_for_epoch(0).ok_or((
            "keystore_corrupt".into(),
            "epoch-zero BMK required for stable entry pseudonyms".into(),
        ))?;
        let declaration = engram_core::publish::publication_declaration(&split, &bmk_epoch0)
            .map_err(|error| ("capture_failed".into(), error.to_string()))?;
        engram_core::publish::validate_pieced_reference_inventory(
            &commit,
            &pieced_root.pieces,
            &split.entries,
            &split.upload_ids,
            &split.pin_ids,
            &split.closure,
        )
        .map_err(|error| ("publication_invalid".to_string(), error))?;
        let root_plaintext = commit
            .to_pieced_root_plaintext(&pieced_root)
            .map_err(|error| ("capture_failed".to_string(), error.to_string()))?;
        let mut manifest_nonce = [0u8; 24];
        fill_random(&mut manifest_nonce)?;
        let manifest_wire = capture_manifest::seal(
            &write_bmk,
            &manifest_ctx,
            &manifest_nonce,
            &root_plaintext,
            manifest_upload_limit,
        )
        .map_err(manifest_seal_refusal)?;
        let (_, payload_complete, payload_bytes) =
            capture_manifest::wire_inventory(&journal, &staging_dir);
        let staged_accounting_complete = payload_complete;
        // A landed head keeps reused pieces locally as well as fresh ones.
        // Count their authenticated wire lengths without charging them as uploads.
        let piece_bytes = pieced_root
            .pieces
            .iter()
            .fold(0u64, |total, piece| total.saturating_add(piece.wire_len));
        let mut staged_bytes = if staged_accounting_complete {
            payload_bytes.saturating_add(piece_bytes)
        } else {
            0
        };
        let _ = &expected_head;
        // Each entry counts only its own payload objects. A piece is shared by
        // every entry it holds items for, so counting it per entry would
        // charge one object several times and refuse captures that fit;
        // pieces are counted once, as their own line.
        let piece_ids: std::collections::BTreeSet<[u8; 16]> =
            pieced_root.pieces.iter().map(|row| row.object_id).collect();
        let mut closure_by_entry: std::collections::BTreeMap<String, u64> =
            std::collections::BTreeMap::new();
        for (entry_id, references) in &split.closure {
            let distinct: std::collections::BTreeSet<[u8; 16]> = references
                .iter()
                .map(|reference| reference.object_id)
                .filter(|object_id| !piece_ids.contains(object_id))
                .collect();
            closure_by_entry.insert(entry_id.clone(), distinct.len() as u64);
        }
        closure_by_entry.insert("(index pieces)".to_string(), piece_ids.len() as u64);
        // The declaration already deduplicates payload and index piece IDs.
        // The root counts toward the total, but it does not support a particular entry.
        let closure_projection = engram_core::reference_budget::generation_distinct_closure_within(
            &closure_by_entry,
            declaration.closure.len() as u64 + 1,
            closure_limit,
        )
        .map_err(|error| ("generation_closure_over_cap".into(), error.to_string()))?;
        let entry_count = split.entries.len() as u64;
        // Keep only the scalar accounting and reusable map rows after finalizing
        // the index, not a second manifest/closure during journal serialization.
        let total_chunks = split
            .closure
            .values()
            .flatten()
            .filter(|reference| {
                reference.object_type != engram_core::envelope::ObjectType::IndexPiece
            })
            .map(|reference| reference.object_id)
            .collect::<std::collections::BTreeSet<_>>()
            .len() as u64;
        let upload_objects = split.upload_ids.len() as u64 + 1; // + manifest
        let pinned_objects = split.pin_ids.len() as u64;
        dedup.warm_from_entries(&split.entries);
        drop(split.entries);
        drop(split.closure);
        journal.publication = Some(engram_core::staging::PublicationPlan {
            declaration,
            upload_ids: split.upload_ids,
            pin_ids: split.pin_ids,
            expected_head: planned_expected_head,
        });
        let commit_hash = commit.commit_hash();

        // Persist the exact projection that admitted capture; status consumes
        // these values instead of constructing another closure count. Reuse
        // records the objects already pinned by this publication, using the
        // immutable pin inventory admitted during capture.
        // Each entry counts only its own payload objects. A fresh piece is
        // shared by every entry whose items it holds, so adding it to each
        // entry would count one object several times. New pieces are counted
        // once on their own line, under the same name the closure accounting
        // uses, so the summed totals equal the true upload.
        let mut entry_new: std::collections::BTreeMap<String, engram_store::GenerationEntryNew> =
            std::collections::BTreeMap::new();
        for (entry_id, items) in &journal.entries {
            let mut fresh_objects = std::collections::BTreeMap::<[u8; 16], u64>::new();
            for reference in engram_core::staging::entry_closure(items) {
                if reference.staged_locally {
                    let wire_len = if let Some(len) = reference.wire_len {
                        len
                    } else {
                        std::fs::metadata(staging_dir.join(hex16(&reference.object_id)))
                            .map(|meta| meta.len())
                            .map_err(|error| {
                                (
                                    "capture_failed".to_string(),
                                    format!(
                                        "reading wire length for staged object {}: {error}",
                                        hex16(&reference.object_id)
                                    ),
                                )
                            })?
                    };
                    fresh_objects.entry(reference.object_id).or_insert(wire_len);
                }
            }
            let new_objects = fresh_objects.len() as u64;
            let new_bytes: u64 = fresh_objects.values().copied().sum();
            entry_new.insert(
                entry_id.clone(),
                engram_store::GenerationEntryNew {
                    new_objects,
                    new_bytes,
                },
            );
        }
        entry_new.insert(
            "(index pieces)".to_string(),
            engram_store::GenerationEntryNew {
                new_objects: new_piece_ids.len() as u64,
                new_bytes: new_piece_bytes,
            },
        );
        let total_new_objects: u64 = entry_new.values().map(|e| e.new_objects).sum();
        let total_new_bytes: u64 = entry_new.values().map(|e| e.new_bytes).sum();

        let closure_accounting = engram_store::GenerationClosureAccounting {
            objects: closure_projection.used,
            entry_objects: closure_by_entry.clone(),
            reused_objects: pinned_objects,
            entry_new: Some(entry_new.clone()),
            new_objects: Some(total_new_objects),
            new_bytes: Some(total_new_bytes),
        };

        let manifest_name: String = manifest_object_id
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        {
            use std::io::Write as _;
            let mut manifest_file = engram_core::private_fs::create_file(
                staging_dir.join(&manifest_name),
            )
            .map_err(|error| {
                (
                    "capture_failed".to_string(),
                    format!("creating staged manifest: {error}"),
                )
            })?;
            manifest_file.write_all(&manifest_wire).map_err(|error| {
                (
                    "capture_failed".to_string(),
                    format!("writing staged manifest: {error}"),
                )
            })?;
        }
        if let Some(source) = backup_source.as_ref() {
            super::backup_source::stage(
                &staging_dir,
                &write_bmk,
                &manifest_ctx,
                &commit,
                &device_key,
                source,
            )?;
        }
        // The manifest is part of the generation's staged wire inventory;
        // including it keeps the numerator and denominator on the same wire
        // byte basis when the publication is fully novel. An incomplete
        // reused-object inventory stays explicitly unknown.
        if let Some(cost) = capture_cost.as_mut() {
            cost.local_bytes_written = cost
                .local_bytes_written
                .saturating_add(manifest_wire.len() as u64)
                .saturating_add(new_piece_bytes);
        }
        if staged_accounting_complete {
            staged_bytes = staged_bytes.saturating_add(manifest_wire.len() as u64);
        } else {
            staged_bytes = 0;
        }
        journal.complete = true;
        // Durable local commit order (completing the staged-object barrier):
        // 1. every locally staged chunk, every new piece, the manifest and any
        //    sealed backup source are synced as one batch;
        // 2. the final journal bytes and id are written and synced;
        // 3. the staging directory is synced so every new name is durable;
        // 4. only then may the SQLite row make this generation selectable.
        let mut barrier_ids: Vec<[u8; 16]> = Vec::with_capacity(new_piece_ids.len() + 1);
        barrier_ids.extend(new_piece_ids.iter().copied());
        barrier_ids.push(manifest_object_id);
        let sources = restored
            .as_ref()
            .map(|base| {
                let own = store.newest_publication_head().map_err(store_error)?;
                base.publication_sources(ks.device_pseudonym, own.as_ref())
            })
            .transpose()?;
        let (seq, journal_bytes) = commit_generation_after_staging_barrier(
            &staging,
            &journal,
            &mut mint,
            &barrier_ids,
            backup_source.is_some(),
            || {
                store.record_generation_with_sources(
                    reservation,
                    pub_id,
                    commit_hash,
                    manifest_object_id,
                    staging.key_epoch,
                    chunk_policy,
                    entry_count,
                    staged_bytes,
                    &capture_skips,
                    Some(&closure_accounting),
                    match run.caller {
                        CaptureCaller::Scheduler => Some(GenerationTrigger::Scheduled),
                        CaptureCaller::Management => Some(GenerationTrigger::Manual),
                        CaptureCaller::Unknown => None,
                    },
                    scope,
                    sources.as_deref(),
                )
            },
        )?;
        self.backup_activity.generation(seq);
        if let Some(cost) = capture_cost.as_mut() {
            cost.local_bytes_written = cost.local_bytes_written.saturating_add(journal_bytes);
        }
        staging_cleanup.disarm();
        if !invalid_descriptors.is_empty() {
            // This generation carried rejected modules forward, so it must not
            // read as the clean capture that resolves the rejection.
            store
                .mark_descriptor_rejection_generation(seq)
                .map_err(|error| {
                    (
                        "store_failed".to_string(),
                        format!(
                            "generation {seq} carried rejected modules forward but recording \
                             that on the descriptor rejection failed: {error}"
                        ),
                    )
                })?;
        }

        // Persist the warmed map only after the generation is durable
        // (best-effort: a failed save costs future duplicate uploads,
        // never this publication).
        let map_body = serde_json::to_vec(&dedup).expect("map serializes");
        let mut map_object_id = [0u8; 16];
        fill_random(&mut map_object_id)?;
        let map_ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: map_object_id,
            object_type: engram_core::envelope::ObjectType::DedupMap,
            key_epoch: 0,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let mut map_nonce = [0u8; 24];
        fill_random(&mut map_nonce)?;
        // Every failure arm reports. These guards were nested and silent, and
        // between them they hid a STRUCTURAL impossibility for as long as PageDb
        // has been enrolled: a PageDb map is ~424k page rows, serialising to
        // ~120 MiB against DedupMap's 16 MiB wire cap, so `seal` returned
        // OverCap and neither arm ran. A map that never persists is
        // indistinguishable from one that persists fine, so every capture fell
        // back to rebuilding from the published manifest -- which for PageDb
        // needs slab BYTES, which after the predecessor sweep live only in the
        // cloud. That is the eleven-hour halt, and its only trace was an empty
        // table.
        if let Some(map_bytes) = persist_dedup_map(
            store,
            &ks,
            map_object_id,
            &map_ctx,
            &map_nonce,
            Some(map_body),
        ) {
            if let Some(cost) = capture_cost.as_mut() {
                cost.local_bytes_written = cost.local_bytes_written.saturating_add(map_bytes);
            }
        }

        drop(dedup);
        // Publication resumes its own journal. Retain only response metadata,
        // not the captured file members, across uploads or a recursive retry.
        let page_db_status = std::mem::take(&mut journal.page_db);
        let page_db_exclusions = std::mem::take(&mut journal.page_db_exclusions);
        let filetree_status = std::mem::take(&mut journal.filetree);
        let project_folders = project_file_counts.map(|counts| {
            super::project::folder_report(
                &repo_discovery.roots,
                &repo_discovery.unlisted_roots,
                &counts,
                &filetree_status,
                &capture_skips,
            )
        });
        drop(journal);

        // Publication starts only after the generation and its complete resume
        // journal are durable. The helper reads the credential once, now.
        let generation = engram_store::GenerationRow {
            device_seq: seq,
            pub_id,
            commit_hash,
            manifest_object_id,
            key_epoch: staging.key_epoch,
            chunk_policy,
            entry_count,
            staged_bytes,
            uploaded_bytes: None,
            uploaded_objects: None,
            capture_skips: Some(capture_skips.clone()),
            generation_closure_objects: Some(closure_accounting.objects),
            generation_closure_entries: Some(closure_accounting.entry_objects.clone()),
            reused_objects: Some(closure_accounting.reused_objects),
            created_at: 0,
            published: false,
            new_objects: Some(total_new_objects),
            new_bytes: Some(total_new_bytes),
            entry_new: Some(entry_new),
            full_backup: scope == GenerationScope::Full,
        };
        // Publishing is the longest phase and the one an operator is most
        // likely to mistake for a stall: the upload sidecar advances but the
        // latch, until this write existed, still reported the PREVIOUS
        // attempt's outcome for its whole duration.
        note_capture_phase(store, "publishing");
        let mut credit_pause = None;
        let mut stepped_aside = None;
        let cloud_result = match self.publish_generation_observed(
            params,
            &generation,
            &mut run.observation,
        ) {
            Ok(result) => result,
            Err((code, sentence)) if code == crate::backup_app::credit::PAUSED => {
                credit_pause = Some(sentence);
                None
            }
            Err((code, sentence)) if code == crate::backup_app::STEPPED_ASIDE_CODE => {
                stepped_aside = Some(sentence);
                None
            }
            Err((code, _)) if code == "stale_publication_base" && !run.recaptured_for_new_base => {
                run.recaptured_for_new_base = true;
                return self.backup_run_selected_inner(
                    params,
                    capture_cost,
                    manifest_upload_limit,
                    run,
                    project,
                );
            }
            Err((code, _))
                if code == engram_store::RESERVATION_ENDED_CODE
                    && !run.recaptured_for_lost_objects =>
            {
                // The staged generation is gone, so capture again. The dedup map
                // isn't stale, so this doesn't count as a repair of it below.
                run.recaptured_for_lost_objects = true;
                return self.backup_run_selected_inner(
                    params,
                    capture_cost,
                    manifest_upload_limit,
                    run,
                    project,
                );
            }
            Err((code, message))
                if code == "stale_dedup_plan" && !run.recaptured_for_lost_objects =>
            {
                // A typed delete-pending/pin refusal invalidates the staged
                // plan. publish_generation has already removed that row and
                // its staging files; recapture so backup.run repairs the
                // cache in the same management request instead of requiring a
                // second operator invocation. The run's context bounds
                // recursion within a single request to one recapture.
                //
                // Bound the CONSECUTIVE self-heals across attempts too: a map
                // that stays stale past MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS
                // recaptures is a livelock (recapture, refuse, recapture) that
                // presents as CPU with no progress, so stop recapturing and
                // surface a loud degraded state carrying the reason. The count
                // resets on any successful publish.
                let attempt =
                    match next_stale_dedup_self_heal(&self.consecutive_stale_dedup_self_heals) {
                        Ok(attempt) => attempt,
                        Err(attempt) => {
                            return Err((
                                "stale_dedup_plan_degraded".into(),
                                format!(
                                    "the dedup map has stayed stale for {attempt} consecutive \
                                 capture attempts (latest: {message}); recapture is stopped \
                                 to avoid a livelock. TWO CAUSES REACH THIS STATE AND THEY \
                                 WANT DIFFERENT ACTIONS. (1) An interrupted publish left \
                                 objects claimed under a publication id this device no \
                                 longer uses: each is re-planned one refusal at a time, so \
                                 more than {attempt} of them trips this ceiling before the \
                                 map converges. That clears itself once the old \
                                 reservation lapses and its claims are released -- wait for \
                                 it rather than intervening. (2) The cloud genuinely no \
                                 longer holds objects the published head references, which \
                                 does not clear on its own. Tell them apart by whether an \
                                 open reservation exists for a publication id that is not \
                                 the current attempt's; if so it is (1). Then publish a \
                                 healthy generation to clear this degraded state."
                                ),
                            ));
                        }
                    };
                run.recaptured_for_lost_objects = true;
                tracing::warn!(
                    n_attempt = attempt,
                    n_attempt_limit = MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS,
                    detail = %message,
                    "the cloud no longer has data that this backup relied on; making the backup \
                    again"
                );
                return self.backup_run_selected_inner(
                    params,
                    capture_cost,
                    manifest_upload_limit,
                    run,
                    project,
                );
            }
            Err(error) => return Err(publish_phase_error(error)),
        };
        self.backup_activity.finishing();
        let published = cloud_result.is_some();
        if let Some(folders) = project_folders {
            if !published {
                return Err((
                    "unavailable".into(),
                    credit_pause
                        .or(stepped_aside)
                        .unwrap_or_else(|| "the project capture was not published".into()),
                ));
            }
            let name = capture_cloud(&ks)
                .and_then(|target| target.get_roster(&ks.account_id).ok())
                .and_then(|reply| {
                    enrollment::device_name::roster_names(&ks, &reply).remove(&ks.device_pseudonym)
                });
            return Ok(json!({
                "computer": {"id": hex16(&ks.device_pseudonym), "name": name},
                "generation": seq,
                "folders": folders,
                // The shared history recorder checks this flag before the
                // management entry point removes it from the public reply.
                "published": true,
            }));
        }
        let cloud_detail = cloud_result.unwrap_or(serde_json::Value::Null);

        // Surface every runtime omission, whether it drops an entire entry or
        // leaves non-regular nodes out of an otherwise captured filetree. A
        // backup that silently omits declared data is dishonest; the caller sees
        // exactly what was not captured.
        let skipped = capture_skips
            .iter()
            .map(|skip| {
                json!({
                    "entry": skip.entry_id,
                    "cause": skip.cause.as_str(),
                    "reason": skip.reason,
                })
            })
            .collect::<Vec<_>>();
        let page_db = page_db_status
            .iter()
            .map(|(entry_id, status)| {
                json!({
                    "entry": entry_id,
                    "pageCount": status.page_count,
                    "mapSeq": status.seq,
                    "isBase": status.is_base,
                    "slabsWritten": status.slabs_written,
                    "slabsReused": status.slabs_reused,
                    "repackedSlabs": status.repacked_slabs,
                    "ageRepackedSlabs": status.age_repacked_slabs,
                    "oldestDeadPageVersionAgeDays": status.oldest_dead_page_version_age_days,
                    "closureObjects": status.closure_objects,
                    "capEscalation": cap_escalation_json(status.cap_escalation),
                    "capture": if status.is_base { "base" } else { "patch" },
                    "headMapSource": status.head_map_source.map(|source| source.as_str()),
                    "excludeTables": page_db_exclusion_json(page_db_exclusions.get(entry_id)),
                })
            })
            .collect::<Vec<_>>();
        // What filetree packing did per entry (`FILETREE_PACKING.md`), so its
        // reuse and repack cost is visible per capture.
        let filetree = filetree_status
            .iter()
            .map(|(entry_id, status)| {
                json!({
                    "entry": entry_id,
                    "membersReused": status.members_reused,
                    "membersPacked": status.members_packed,
                    "membersMoved": status.members_moved,
                    "packsWritten": status.packs_written,
                    "packsReused": status.packs_reused,
                    "repackedPacks": status.repacked_packs,
                    "escalated": status.escalated,
                    "largeFiles": status.large_files,
                    "packBound": status.pack_bound,
                    "closureObjects": status.closure_objects,
                })
            })
            .collect::<Vec<_>>();

        let mut reply = json!({
            "generation": seq,
            "commitHash": hex32(&commit_hash),
            "entries": entry_count,
            // Null when a staged object's length could not be read: the
            // ledger column stores 0 for that case, which is not a size.
            "stagedBytes": staged_accounting_complete.then_some(staged_bytes),
            "totalChunks": total_chunks,
            "uploadObjects": upload_objects,
            "pinnedObjects": pinned_objects,
            "published": published,
            "cloud": cloud_detail,
            "fleet": fleet_status,
            "skipped": skipped,
            "pageDb": page_db,
            "filetree": filetree,
            "detail": if let Some(sentence) = credit_pause.as_ref().or(stepped_aside.as_ref()) {
                sentence.as_str()
            } else if published {
                "captured, committed, and published to the cloud plane"
            } else if params["captureOnly"].as_bool() == Some(true) {
                "captured + committed locally; captureOnly skipped publication"
            } else if params["stageOnly"].as_bool() == Some(true) {
                "captured + committed locally; stageOnly deferred publication"
            } else {
                "captured + committed locally; run backup.publish after configuring cloud credentials"
            },
        });
        if stepped_aside.is_some() {
            reply["uploadSteppedAside"] = json!(true);
        }
        Ok(reply)
    }
}

pub(crate) fn generation_trigger(caller: CaptureCaller) -> GenerationTrigger {
    match caller {
        CaptureCaller::Scheduler => GenerationTrigger::Scheduled,
        CaptureCaller::Management | CaptureCaller::Unknown => GenerationTrigger::Manual,
    }
}

#[cfg(test)]
pub(crate) mod capture_pass_test_hook {
    use engram_core::staging::{CapturePass, Journal};
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut(CapturePass, bool, &Journal)>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
    }

    pub fn set(hook: impl FnMut(CapturePass, bool, &Journal) + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub fn clear() {
        HOOK.with(|slot| *slot.borrow_mut() = None);
    }

    pub fn notify(pass: CapturePass, completed: bool, journal: &Journal) {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow_mut().as_mut() {
                hook(pass, completed, journal);
            }
        });
    }
}
