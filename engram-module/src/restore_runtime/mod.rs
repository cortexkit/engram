pub(crate) mod confirmed;
pub(crate) mod damaged;
pub(crate) mod database_names;
mod handoff_preparation;
mod handoff_source;
pub(crate) mod identity;
pub(crate) mod job_plan;
pub(crate) mod journal;
pub(crate) mod preview;
#[cfg(any(unix, windows))]
pub(crate) mod private_target;
pub(crate) mod recovery;
pub(crate) mod repeated_reads;
pub(crate) mod scratch;
mod selection;
pub(crate) mod source;
pub(crate) use job_plan::validate_job_params;

use database_names::DatabaseRestoreNames;
pub(crate) use journal::*;
use selection::{install_groups, refuse_mixed_database, RestoreSelection, ScopedPaths};
pub(crate) use source::*;

use crate::generation_deletions::{
    cloud_generation_row, cloud_read_error, generation_allows_offline, generation_manifest_id,
};
use crate::*;
use cortexkit_restore::plan::PlanModule;
use std::borrow::Cow;

pub(crate) fn plan_facts_module(id: &str) -> Option<&str> {
    let (module, entry) = id.split_once('/')?;
    (!module.is_empty() && entry == "plan-facts").then_some(module)
}

fn restore_entries(module: &PlanModule) -> Cow<'_, PlanModule> {
    if module
        .entries
        .iter()
        .all(|id| plan_facts_module(id).is_none())
    {
        return Cow::Borrowed(module);
    }
    // Keep the service's plan and digest intact. Its total may include the
    // reserved file, so preparation measures the selected items instead.
    let mut visible = module.clone();
    visible.entries.retain(|id| plan_facts_module(id).is_none());
    visible.bytes = None;
    Cow::Owned(visible)
}

/// Test seam: runs before each `restore.run` entry install with the entry ID
/// and its live target, so a test can change the target between entries. For a
/// database and its logs it runs before the first of them is installed.
#[cfg(test)]
pub(crate) type RestoreEntryHook = Box<dyn FnMut(&str, &Path)>;

#[cfg(test)]
type RestoreAfterSwapHook = Box<dyn FnMut(&str, &Path) -> Result<(), String>>;

#[cfg(test)]
std::thread_local! {
    pub(crate) static RESTORE_BEFORE_ENTRY_INSTALL: std::cell::RefCell<Option<RestoreEntryHook>> =
        const { std::cell::RefCell::new(None) };
    // Runs after the swap and can reject the replacement during validation.
    pub(crate) static RESTORE_AFTER_ENTRY_SWAP: std::cell::RefCell<Option<RestoreAfterSwapHook>> =
        const { std::cell::RefCell::new(None) };
    // Runs after the journal commits, before the installer can clean up.
    static RESTORE_AFTER_ENTRY_COMMIT: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    // Runs when the verified prepared tree hands cleanup over to the install,
    // just before Installing is recorded, so a test can change the live target
    // after the final revalidation scan.
    pub(crate) static RESTORE_AT_CLEANUP_HANDOFF: std::cell::RefCell<Option<RestoreEntryHook>> =
        const { std::cell::RefCell::new(None) };
    #[cfg(any(unix, windows))]
    static BEFORE_PRIVATE_TARGET_PUBLISH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    #[cfg(windows)]
    static AFTER_PRIVATE_TARGET_WRITE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// The `target_in_use` refusal: another program holds the named restore target
/// open in a way that forbids deleting or renaming it (a Windows sharing
/// conflict), and nothing in that target was changed. `already_done` says what
/// earlier steps of the same call completed and keep. The message travels as
/// JSON so `send_route_error` can lift the path into `detail.path`.
pub(crate) fn target_in_use_refusal(path: &Path, already_done: &str) -> (String, String) {
    let message = format!(
        "{} is in use by another program and was not changed; close what holds it open and \
         run the restore again. {already_done}",
        path.display()
    );
    (
        "target_in_use".into(),
        json!({ "message": message, "path": path.display().to_string() }).to_string(),
    )
}

/// `committed` lists the entries of this run that are already in place.
fn unsupported_reparse_point_refusal(
    path: &Path,
    tag: u32,
    committed: &[String],
) -> (String, String) {
    let path = path.display().to_string();
    let message = name_committed(
        format!("restore cannot plan through {path}: unsupported reparse point (tag {tag:#010x})"),
        committed,
    );
    (
        "target_unsupported_reparse_point".into(),
        json!({"message": message, "path": path}).to_string(),
    )
}

/// The refusal for an object restore could not read from staging or the
/// cloud. The backup is not known to be damaged, and the same call can run
/// again once the source is reachable. The message travels as JSON so
/// `send_route_error` can lift the object and the retry hint into `detail`.
pub(crate) fn object_read_refusal(
    error: &engram_core::restore::ObjectReadError,
    context: &str,
) -> (String, String) {
    let object = hex16(&error.object_id);
    let message = format!(
        "{context}: object {object} could not be read ({}); the backup is not known to be \
         damaged, so run the call again once the source is reachable",
        error.detail
    );
    (
        error.from.code().into(),
        json!({ "message": message, "object": object, "retryable": true }).to_string(),
    )
}

/// Map an index-piece loading failure: a read failure is retryable, anything
/// else means the authenticated manifest cannot be rebuilt.
pub(crate) fn manifest_entries_refusal(
    error: engram_core::commit::ManifestResolveError,
) -> (String, String) {
    match error {
        engram_core::commit::ManifestResolveError::PieceReadUnavailable(error) => {
            object_read_refusal(&error, "manifest entries")
        }
        other => (
            "object_corrupt".into(),
            format!("manifest entries: {other}"),
        ),
    }
}

fn restore_plan_error(error: engram_core::restore::RestoreError) -> (String, String) {
    match error {
        engram_core::restore::RestoreError::UnsupportedReparsePoint { path, tag } => {
            unsupported_reparse_point_refusal(&path, tag, &[])
        }
        other => ("restore_failed".into(), format!("plan: {other:?}")),
    }
}

fn restore_plan_json(
    plan: &[engram_core::restore::PlannedChange],
    scoped: &ScopedPaths,
) -> Vec<serde_json::Value> {
    use engram_core::restore::PlannedAction;
    plan.iter()
        .map(|change| {
            let (entry, path) = scoped.item(&change.entry_id, &change.path);
            json!({
                "entry": entry,
                "path": path,
                "action": match change.action {
                    PlannedAction::Add => "add",
                    PlannedAction::Replace => "replace",
                    PlannedAction::Delete => "delete",
                    PlannedAction::Unchanged => "unchanged",
                },
                "bytes": change.bytes,
            })
        })
        .collect()
}

/// Add to a refusal what this run has already put in place and leaves there. Whoever
/// reads that one entry was refused would otherwise think that nothing changed.
fn name_committed(mut message: String, committed: &[String]) -> String {
    if !committed.is_empty() {
        if !message.ends_with('.') {
            message.push('.');
        }
        message.push_str(&format!(
            " Entries already committed by this restore stay committed: {}.",
            committed.join(", ")
        ));
    }
    message
}

/// Refuse if a log changed or appeared beside `entry` while it was swapped in. `rest`
/// holds the files that belong to it and are still to be installed.
fn refuse_late_log<'a>(
    run: &engram_core::restore::RestoreRun<'_>,
    entry: &str,
    group_targets: impl Iterator<Item = &'a Path> + Clone,
    mut rest: impl Iterator<
        Item = (
            &'a engram_core::commit::Entry,
            &'a [engram_core::restore::PlannedChange],
        ),
    >,
    labels: &ScopedPaths,
) -> Result<(), (String, String)> {
    // A name can start resolving to a selected file during the swap. Only this
    // group is checked together, so no other group's target can waive a refusal.
    selection::refuse_mixed_database_among(entry, &run.targets, group_targets, labels)?;
    let Some((log, _)) = rest.find(|(other, plan)| !run.is_unchanged(&other.entry_id, plan)) else {
        return Ok(());
    };
    Err((
        "restore_plan_changed".into(),
        format!(
            "{} changed during the restore. Close the program that uses the database, and run the \
             restore again.",
            run.targets[&log.entry_id].display()
        ),
    ))
}

/// Map one entry's install failure in `restore.run` to its wire error.
/// `committed` lists the entries of this run that committed before it. Every
/// message names them.
pub(crate) fn restore_install_refusal(
    entry_id: &str,
    error: engram_core::restore::RestoreError,
    committed: &[String],
) -> (String, String) {
    use engram_core::restore::RestoreError;
    let (code, message) = match error {
        // Both messages are JSON and name the entries themselves.
        RestoreError::TargetInUse { path, .. } => {
            return target_in_use_refusal(
                &path,
                &if committed.is_empty() {
                    format!("No entry of this restore was committed; {entry_id} and later entries were not installed.")
                } else {
                    format!(
                        "Entries already committed by this restore stay committed: {}; {entry_id} and later entries were not installed.",
                        committed.join(", ")
                    )
                },
            )
        }
        RestoreError::UnsupportedReparsePoint { path, tag } => {
            return unsupported_reparse_point_refusal(&path, tag, committed)
        }
        RestoreError::PreparedContentChanged { entry_id, path } => (
            "restore_prepared_content_changed",
            format!("verified replacement for {entry_id} changed at {}; original was not parked", path.display()),
        ),
        RestoreError::PreparedExpectationMissing { entry_id } => (
            "restore_prepared_expectation_missing",
            format!("{entry_id}: installation requires durable prepared-file expectations; prepare the entry again"),
        ),
        RestoreError::JournalWrite(error) => (
            "restore_journal_failed",
            format!("install {entry_id}: {error}"),
        ),
        RestoreError::PostSwapJournalFailure { write, rollback } => (
            "restore_journal_failed",
            format!("install {entry_id}: {write:?}; rollback incomplete: {rollback:?}"),
        ),
        RestoreError::PlanChanged {
            entry_id,
            consequences,
        } => (
            "restore_plan_changed",
            format!(
                "restore target changed after consent for {entry_id}; {}: {}",
                if committed.is_empty() {
                    "refusing before installation"
                } else {
                    "it and later entries were not installed"
                },
                consequences
                    .iter()
                    .map(|change| format!("{}:{:?}", change.path, change.action))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
        other => ("restore_failed", format!("install {entry_id}: {other:?}")),
    };
    (code.into(), name_committed(message, committed))
}

/// Scratch creation may create a missing target parent. On a dry run or an
/// early refusal, remove that parent only if it is still empty; never remove
/// an existing directory or a directory populated by another writer.
pub(crate) struct RestoreParentCleanup(Option<PathBuf>);

impl Drop for RestoreParentCleanup {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            // `remove_dir` fails exactly when the parent is not empty or is
            // already gone, and both mean it must be left as it is.
            let _ = std::fs::remove_dir(path);
        }
    }
}

pub(crate) fn restore_target_root(
    params: &serde_json::Value,
) -> Result<Option<&str>, (String, String)> {
    match params.get("targetRoot") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => {
            let root = value.as_str().ok_or((
                "invalid_request".into(),
                "targetRoot must be a string".into(),
            ))?;
            if !Path::new(root).is_absolute() {
                return Err((
                    "invalid_request".into(),
                    "targetRoot must be absolute".into(),
                ));
            }
            Ok(Some(root))
        }
    }
}

/// The local record of the generation to restore. Without a number that is the
/// newest one that can be restored: a backup that still waits to upload shares
/// data with uploaded ones, which only the cloud keeps, and the cloud doesn't
/// know the waiting one yet.
fn restore_row(
    store: &engram_store::EngramStore,
    rank: Option<u64>,
    ks: &keystore::Keystore,
) -> Result<Option<engram_store::GenerationRow>, engram_store::EngramStoreError> {
    // After a purge, no uploaded backup can be restored.
    if rank.is_none() && !ks.cloud_purged {
        if let Some(uploaded) = store.newest_published_generation()? {
            return Ok(Some(uploaded));
        }
    }
    store.generation(rank)
}

/// Ask the cloud to delete nothing that the restore of this backup reads.
///
/// A backup that waits to upload is unknown to the cloud, unless only the reply
/// to its upload was lost. What this computer doesn't have of it is what it
/// reuses from the uploaded backup before it, so that one is held instead, or
/// the newest one if that one is gone. If the cloud can hold none of them,
/// nothing it still has is safe from deletion, but the restore can work without
/// it. An object that is missing then stops it before it changes any file.
fn hold_cloud_data(
    target: &cloud::CloudTarget,
    store: &engram_store::EngramStore,
    account_id: [u8; 16],
    device: [u8; 16],
    rank: u64,
    waiting: bool,
    number_is_taken: bool,
) -> Result<Option<cloud::CloudRestorePin>, (String, String)> {
    // Under a number that belongs to a different backup, the cloud would hold
    // that one's data instead.
    let mut ranks = if number_is_taken {
        Vec::new()
    } else {
        vec![rank]
    };
    if waiting {
        let uploaded = [
            store.publication_head_before(rank).map_err(store_error)?,
            store.newest_publication_head().map_err(store_error)?,
        ];
        for head in uploaded.into_iter().flatten() {
            if !ranks.contains(&head.device_seq) {
                ranks.push(head.device_seq);
            }
        }
    }
    for rank in ranks {
        match cloud::CloudRestorePin::acquire_generation(target.clone(), account_id, device, rank) {
            Ok(pin) => return Ok(Some(pin)),
            Err(cloud::CloudError::Rejected(409, body))
                if waiting
                    && cloud::typed_refusal_code(&body).as_deref()
                        == Some("generation_not_restorable") => {}
            Err(error) => return Err(("restore_pin_failed".into(), format!("{error:?}"))),
        }
    }
    Ok(None)
}

fn private_target_requested(params: &serde_json::Value) -> Result<bool, (String, String)> {
    match params.get("privateTarget") {
        None => Ok(false),
        Some(value) => value.as_bool().ok_or_else(|| {
            (
                "invalid_request".into(),
                "privateTarget must be a boolean".into(),
            )
        }),
    }
}

impl EngramState {
    /// `restore.run` — restore a generation (see `RESTORE_CONTRACT.md`
    /// "Selective restore" and "Restore install and recovery"):
    /// decode + verify the sealed manifest from staging → prepare
    /// (digest-verified temp tree) → install with undo → offline
    /// validate → commit; every state durable in the store journal.
    /// Params: { "generation": u64 (optional, default latest),
    /// "device": "<32 hex>" (optional; the device whose generation
    /// `generation` numbers — omitted means THIS device),
    /// "manifestId": "<32 hex>" (optional, with "generation": refuse if that
    /// number means another backup now),
    /// "targetRoot": "..." (optional for repo-only selections, whose
    /// exact checkout paths must still be bound roots in Agents and Projects),
    /// "privateTarget": bool (optional; requires an existing empty, private targetRoot),
    /// "allowDamaged": bool (optional, only with privateTarget: take a database
    /// that was already damaged when it was backed up, or can't be checked),
    /// "paths": ["..."] (optional entry IDs or entry ID/child paths),
    /// "entry": "..." (optional: look for the paths in this entry only) }.
    ///
    /// Generation numbers are per device, so the device is fixed before the
    /// number is looked up: the local ledger answers only for this device,
    /// and another device's generation comes from the cloud `/generations`
    /// listing for that device and rank. A generation the named device does
    /// not have is refused; it is never replaced by another device's.
    #[cfg(test)]
    pub(crate) fn restore_run(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.restore_run_staged(params)
            .map_err(|error| error.legacy)
    }

    pub(crate) fn restore_run_staged(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, crate::management::started::OperationRefusal> {
        let _guard = RunGuard::acquire_over_upload(self, RunKind::Restore)?;
        let mut refused_damage = Vec::new();
        self.explain_read(self.restore_run_observed(params, None, &mut refused_damage))
            .map_err(|legacy| {
                // Refusing before publication leaves the target untouched, but
                // reading the cloud chain may already have applied deletions locally.
                let mut refusal = crate::management::started::OperationRefusal::uncertain(legacy);
                refusal.restore_damage = refused_damage;
                refusal
            })
    }

    pub(crate) fn preflight_restore_job(
        &self,
        params: &serde_json::Value,
        ks: &keystore::Keystore,
    ) -> Result<(), (String, String)> {
        let Some(cloud) = self.cloud_worker_target_for_read(params, ks)? else {
            return Ok(());
        };
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let rank = params["generation"].as_u64();
        let device = requested_generation_device(params)?.unwrap_or(ks.device_pseudonym);
        let own = device == ks.device_pseudonym;
        let local = if own {
            restore_row(store, rank, ks).map_err(store_error)?
        } else {
            None
        };
        let allow_offline = || {
            Ok(generation_allows_offline(store, local.as_ref())?
                || (own && rank.is_none() && local.is_none()))
        };
        let choice = identity::Choice::of_restore(params)?;
        // Without the cloud's answer, only the backups here can be checked.
        let chain = self.generation_read_chain(ks, Some(&cloud), allow_offline)?;
        let Some(rank) = local.as_ref().map(|row| row.device_seq).or(rank) else {
            return Ok(());
        };
        if let Some(chain) = &chain {
            chain.check_requested(Some(&cloud), ks, device, rank, local.as_ref())?;
            choice.number_is_taken(&cloud, ks, local.as_ref(), false)?;
        }
        let found = match &local {
            Some(row) => Some(row.manifest_object_id),
            None if choice.names_manifest() && chain.is_some() => {
                cloud_generation_row(&cloud, ks, device, rank, false)?
                    .as_ref()
                    .map(generation_manifest_id)
                    .transpose()?
            }
            None => None,
        };
        // A backup that isn't there is refused when the restore looks for it.
        found.map_or(Ok(()), |found| choice.check_manifest(found, rank))
    }

    pub(crate) fn restore_run_inner(
        &self,
        params: &serde_json::Value,
        job: Option<&Arc<crate::backup_app::jobs::Job>>,
    ) -> Result<serde_json::Value, (String, String)> {
        self.restore_run_observed(params, job, &mut Vec::new())
    }

    fn restore_run_observed(
        &self,
        params: &serde_json::Value,
        job: Option<&Arc<crate::backup_app::jobs::Job>>,
        refused_damage: &mut Vec<damaged::DamagedDatabase>,
    ) -> Result<serde_json::Value, (String, String)> {
        #[cfg(not(any(unix, windows)))]
        let _ = refused_damage;
        self.check_global_restore_recovery()?;
        // Read both the pending witness and the enrollment under the ceremony
        // lock, so recovery cannot install its bootstrap key between the reads.
        let ks = {
            let _guard = keystore::ceremony::lock();
            self.check_recovery_rekey_pending()?;
            self.enrollment_checked()?
        };
        let private = private_target_requested(params)?;
        let allow_damaged = damaged::allowed(params, private)?;
        #[cfg(not(any(unix, windows)))]
        if private {
            return Err((
                "unsupported".into(),
                "privateTarget is not supported on this platform".into(),
            ));
        }
        #[cfg(any(unix, windows))]
        let private_target = private
            .then(|| private_target::PrivateTarget::open(params["targetRoot"].as_str()))
            .transpose()?;
        let target_root = restore_target_root(params)?;
        let Some(ks) = ks else {
            return Err((
                "not_enrolled".into(),
                crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
            ));
        };
        let ks = Arc::new(ks);
        if let Some(job) = job {
            if job.account() != ks.account_id {
                return Err(("not_enrolled".into(), "The backup account changed.".into()));
            }
            job.restore_boundary()?;
        }
        let Some(store) = self.store.as_ref() else {
            return Err(("no_storage".into(), "no managed storage".into()));
        };
        let store = job.map_or(store, |job| &job.scope().store);
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no keystore home".into()));
        };
        let requested_paths = parse_restore_paths(params)?;
        let requested_entry = requested_entry(params)?;
        let choice = identity::Choice::of_restore(params)?;
        let seq = params["generation"].as_u64();
        let requested_device = requested_generation_device(params)?;
        // The local ledger holds only this device's generations (it has no
        // device column), so it may answer only when the request is for this
        // device.
        let for_this_device = requested_device.is_none_or(|device| device == ks.device_pseudonym);
        let device = requested_device.unwrap_or(ks.device_pseudonym);
        if let Some(rank) = seq {
            self.note_generation_read(ks.account_id, device, rank);
        }
        // MINT, not merely construct. Restore reads the chain, the head state
        // and the objects, all bearer-gated; on a device-auth deployment the
        // account JWT on disk is normally absent or long expired, so an
        // un-minted target turns every restore into "log in first" -- on the
        // one surface a user reaches for when something is already wrong.
        // The un-minted target stays as the fallback so a device that cannot
        // mint keeps the behaviour it had.
        let mut cloud = self.cloud_worker_target_for_read(params, &ks)?;

        // Generation source: the local ledger (this device only), else the
        // cloud — recovered machines have no ledger, which is why head
        // cells carry full CommitRefs: a restore can start from the cell
        // alone.
        let local = if for_this_device {
            restore_row(store, seq, &ks)
                .map_err(|e| ("store_failed".to_string(), format!("{e}")))?
        } else {
            None
        };
        if let Some(generation) = &local {
            self.note_generation_read(ks.account_id, device, generation.device_seq);
        }
        // Only a local-only capture or the newest published head can be
        // restored from staging without checking for a signed deletion.
        let staged_locally = local.as_ref().is_some_and(|generation| {
            kf.data_dir()
                .join("staging")
                .join(hex16(&generation.pub_id))
                .is_dir()
        });
        let allow_offline = || generation_allows_offline(store, local.as_ref());
        let read_chain = if job.is_none() {
            self.generation_read_chain(&ks, cloud.as_ref(), || {
                Ok(allow_offline()? && staged_locally)
            })?
        } else {
            // The start request already refreshed the chain under this run
            // guard. A job that has started does not recheck for deletions.
            None
        };
        let control_chain = if job.is_some() {
            if cloud.is_some() && staged_locally && allow_offline()? {
                manifest_verifier_for_local_read(cloud.as_ref(), &ks.account_id, RESTORE_RUN_OP)?
            } else {
                fetch_manifest_verifier(cloud.as_ref(), &ks.account_id)?
            }
        } else {
            read_chain
                .as_ref()
                .map(|chain| chain.manifest_verifier())
                .transpose()?
        };
        if control_chain.is_none() {
            cloud = None;
        }
        if let (Some(chain), Some(row)) = (&read_chain, &local) {
            chain.check(device, row.device_seq, Some(row.manifest_object_id))?;
        }
        let number_is_taken = match &cloud {
            Some(target) => choice.number_is_taken(target, &ks, local.as_ref(), job.is_none())?,
            None => false,
        };
        let (
            manifest_object_id,
            expected_commit_hash,
            pub_hex,
            generation_label,
            generation_device,
        ) = match &local {
            Some(g) => (
                g.manifest_object_id,
                g.commit_hash,
                hex16(&g.pub_id),
                g.device_seq,
                ks.device_pseudonym,
            ),
            None => {
                let missing = || {
                    (
                        "not_found".to_string(),
                        format!(
                            "device {} has no generation {}",
                            hex16(&device),
                            seq.map_or_else(|| "(latest)".to_string(), |rank| rank.to_string()),
                        ),
                    )
                };
                let Some(target) = cloud.as_ref() else {
                    return Err(missing());
                };
                if let Some(rank) = seq {
                    let row = cloud_generation_row(target, &ks, device, rank, job.is_none())?;
                    let oid = row.as_ref().map(generation_manifest_id).transpose()?;
                    if let Some(chain) = &read_chain {
                        chain.check(device, rank, oid)?;
                    }
                    let (row, oid) = row.zip(oid).ok_or_else(missing)?;
                    let hash = crate::generation_deletions::generation_commit_hash(&row)?;
                    (
                        oid,
                        hash,
                        format!("cloud-{}-{rank}", hex16(&device)),
                        rank,
                        device,
                    )
                } else {
                    if !for_this_device {
                        return Err((
                            "generation_required".to_string(),
                            format!(
                                "v2 /state exposes only this device's head; name the generation \
                                 of device {} to restore",
                                hex16(&device)
                            ),
                        ));
                    }
                    let state = target.get_state(&ks.account_id).map_err(cloud_read_error)?;
                    let head = state
                        .get("calling_device_head")
                        .and_then(serde_json::Value::as_object)
                        .ok_or((
                            "not_found".to_string(),
                            "this device has no cloud head".to_string(),
                        ))?;
                    let oid = head
                        .get("manifest_id")
                        .and_then(serde_json::Value::as_str)
                        .and_then(hex_to_16)
                        .ok_or((
                            "cloud_unreachable".to_string(),
                            "calling_device_head manifest_id is malformed".to_string(),
                        ))?;
                    let hash = head
                        .get("head_hash")
                        .and_then(serde_json::Value::as_str)
                        .and_then(hex_to_32)
                        .ok_or((
                            "cloud_unreachable".to_string(),
                            "calling_device_head head_hash is malformed".to_string(),
                        ))?;
                    let rank = head
                        .get("rank")
                        .and_then(serde_json::Value::as_u64)
                        .ok_or((
                            "cloud_unreachable".to_string(),
                            "calling_device_head rank is malformed".to_string(),
                        ))?;
                    if let Some(chain) = &read_chain {
                        chain.check(device, rank, Some(oid))?;
                    }
                    (
                        oid,
                        hash,
                        "cloud-head".to_string(),
                        rank,
                        ks.device_pseudonym,
                    )
                }
            }
        };
        choice.check_manifest(manifest_object_id, generation_label)?;
        let staging_dir = kf.data_dir().join("staging").join(&pub_hex);
        if !staging_dir.exists() && cloud.is_none() {
            return Err((
                "objects_unavailable".to_string(),
                "generation's staged objects are gone locally and this computer is not set up for cloud backup".to_string(),
            ));
        }

        // V2 restore pins the retained generation row before its first object
        // GET; the server scheduler treats that generation as one closure.
        let restore_pin = match cloud.as_ref() {
            Some(target) => hold_cloud_data(
                target,
                store,
                ks.account_id,
                generation_device,
                generation_label,
                local
                    .as_ref()
                    .is_some_and(|generation| !generation.published),
                number_is_taken,
            )?,
            None => None,
        };

        // Read + open + verify the manifest (decode is parse-only; the
        // verification here is the authority: signature against the
        // device key, body against entries_hash). Local staging first,
        // cloud GET fallback — same policy as chunks.
        if let Some(job) = job {
            job.restore_boundary()?;
        }
        let mut source = StagingSource {
            staging_dir,
            staging_root: kf.data_dir().join("staging").into(),
            cloud: cloud.clone().map(|target| match job {
                // Without a limit, because a restore ends with the first object
                // that can't be read.
                Some(job) => target.with_read_run(cloud::ReadRun::default().until(job.stop())),
                None => target,
            }),
            cloud_holds_objects: ks.is_cloud_enrollment()
                || local.as_ref().is_none_or(|generation| generation.published),
            restore_pin,
            keystore: Arc::clone(&ks),
            missing_cloud_objects: Arc::new(std::sync::Mutex::new(
                std::collections::BTreeSet::new(),
            )),
            job_reads: job.map(|job| Arc::new(job_plan::JobReads::new(Arc::clone(job)))),
            repeated: None,
        };
        let (authenticated, manifest_wire_len, _) = source.read_manifest_root(
            manifest_object_id,
            expected_commit_hash,
            local.as_ref().map(|generation| generation.key_epoch),
            control_chain.as_ref(),
        )?;
        if let Some(job) = job {
            job.satisfied(manifest_object_id);
        }
        // Resolve selectors against the authenticated table before fetching
        // pieces: an unrelated entry's missing piece must not block restore.
        let requested = (requested_paths.is_some() || requested_entry.is_some())
            .then(|| {
                RestoreSelection::resolve(
                    authenticated.entry_ids().into_iter().map(str::to_owned),
                    requested_paths.as_deref(),
                    requested_entry,
                )
            })
            .transpose()?;
        let selection = requested
            .as_ref()
            .map_or(engram_core::commit::Selection::All, |requested| {
                engram_core::commit::Selection::Subset(requested.entry_ids())
            });
        // Against the whole table: the entries of this restore alone don't show
        // when the backup was made.
        let mut read_earlier = authenticated.entries_read_earlier();
        if let Some(requested) = &requested {
            let selected = requested.entry_ids();
            read_earlier.retain(|entry_id, _| selected.contains(entry_id));
        }
        let reply = |mut result: serde_json::Value| {
            if !read_earlier.is_empty() {
                result["readAtMs"] = json!(read_earlier);
            }
            echo_restore_paths(result, requested_paths.as_deref())
        };
        let piece_keys = pieced_keys_from_keystore(&ks);
        let mut loaded = engram_core::commit::load_entries_batched(
            authenticated,
            &piece_keys,
            |ids| source.find_manifest_pieces(ids),
            selection,
            engram_core::commit::PieceLoadOptions {
                width: CLOUD_OBJECT_READS,
                keep_piece_wires: false,
            },
        )
        .map_err(manifest_entries_refusal)?;
        let verified_commit = loaded.commit.clone();
        let mut entries = std::mem::take(&mut loaded.entries);
        if entries.is_empty() {
            return Err(("not_found".to_string(), "no entries match".to_string()));
        }
        let origin = restore_origin(
            &verified_commit,
            &expected_commit_hash,
            control_chain.as_ref(),
            &ks,
        );
        log_restore_origin(origin, RESTORE_RUN_OP, &entries);
        let origin_warnings = restore_origin_warnings(origin);
        engram_core::restore::validate_restore_entry_ids(
            entries.iter().map(|entry| entry.entry_id.as_str()),
        )
        .map_err(|error| {
            (
                "restore_failed".to_string(),
                format!("restore entry IDs cannot derive unique filesystem keys: {error:?}"),
            )
        })?;
        // A legacy empty file entry names no material to install. Discard it
        // before selecting targets or writing any restore work for the file.
        let mut skipped = Vec::new();
        entries.retain(|entry| {
            let Some(name) = entry.legacy_empty_repo_file() else {
                return true;
            };
            let path = crate::decode_repo_entry_id(&entry.entry_id)
                .map_or(name, |(checkout, relative, _)| {
                    Path::new(&checkout).join(relative).display().to_string()
                });
            skipped.push(format!(
                "Skipped '{path}': this file was too large for the backup, so the backup holds no copy of it."
            ));
            false
        });
        if entries.is_empty() {
            return Err(("not_found".into(), skipped.join(" ")));
        }
        let reply = |mut result: serde_json::Value| {
            if !skipped.is_empty() {
                result["report"]
                    .as_array_mut()
                    .expect("a restore reports what happened to the selected files")
                    .extend(skipped.iter().cloned().map(serde_json::Value::String));
            }
            reply(result)
        };

        let restore_id = if let Some(job) = job {
            job.id()
        } else {
            let mut id = [0; 16];
            fill_random(&mut id)?;
            id
        };
        #[cfg(any(unix, windows))]
        if let Some(private_target) = private_target {
            let dry_run = params["dryRun"].as_bool().unwrap_or(false);
            let restored_data = RestoredData::of(origin, &entries);
            let result = private_target.restore(private_target::Request {
                restore_root: &kf.data_dir().join("restore"),
                restore_id,
                entries,
                requested,
                source: &source,
                generation_label,
                origin,
                warnings: origin_warnings,
                dry_run,
                allow_damaged,
                refused_damage,
            })?;
            if !dry_run {
                restored_data.remember(store)?;
            }
            return Ok(reply(result));
        }
        let mut targets = std::collections::BTreeMap::new();
        let bound_roots = if target_root.is_none() {
            let need_target = entries
                .iter()
                .filter(|entry| !entry.entry_id.starts_with("repo/"))
                .map(|entry| entry.entry_id.as_str())
                .collect::<Vec<_>>();
            if !need_target.is_empty() {
                return Err((
                    "invalid_request".into(),
                    format!(
                        "targetRoot required for entries: {}",
                        need_target.join(", ")
                    ),
                ));
            }
            self.repo_roots()
                .map_err(|(cause, reason)| (cause.as_str().into(), reason))?
        } else {
            Vec::new()
        };
        for entry in &entries {
            let key =
                engram_core::restore::restore_entry_key(&entry.entry_id).map_err(|error| {
                    (
                        "restore_failed".to_string(),
                        format!("restore entry ID is unsafe: {error:?}"),
                    )
                })?;
            targets.insert(
                entry.entry_id.clone(),
                match target_root {
                    Some(root) => std::path::Path::new(root).join(key),
                    None => repos::original_target(&entry.entry_id, &bound_roots)?,
                },
            );
        }
        let database_names = DatabaseRestoreNames::discover(&kf.data_dir(), &entries);
        database_names
            .project(&mut entries)
            .map_err(restore_plan_error)?;
        let scoped = requested.filter(RestoreSelection::has_children);
        let (entries, labels) = match &scoped {
            Some(requested) => requested.scope(
                entries,
                &mut targets,
                target_root.map(std::path::Path::new),
                &database_names,
            )?,
            None => {
                // Whole entries can still name nested targets in separate projects.
                selection::refuse_overlapping_targets(targets.values())?;
                (entries, ScopedPaths::default())
            }
        };
        for entry in &entries {
            refuse_mixed_database(&entry.entry_id, &targets, &labels)?;
        }
        if let Some(reads) = &source.job_reads {
            reads.plan(
                &source,
                &entries,
                loaded.selected_pieces(),
                (manifest_object_id, manifest_wire_len),
            )?;
        }
        self.check_restore_recovery_paths(targets.values())?;
        if params["dryRun"].as_bool().unwrap_or(false) {
            let preview = engram_core::restore::plan_restore_preview(&entries, &targets)
                .map_err(restore_plan_error)?;
            let mut warnings = origin_warnings;
            for (entry, path) in preview.unconfirmed_page_dbs {
                let (entry, path) = labels.item(&entry, &path);
                warnings.push(json!({
                    "code": "page_db_preview_identity_unconfirmed",
                    "entry": entry,
                    "path": path,
                }));
            }
            return Ok(reply(json!({
                "generation": generation_label,
                "dryRun": true,
                "origin": origin.json(),
                "warnings": warnings,
                "plan": restore_plan_json(&preview.plan, &labels),
                "report": labels.report(preview.report),
                "detail": "dry run: no payload fetched or files written",
            })));
        }
        // SAFETY GUARDS (all default-on):
        // - overwrite: false → any Replace or Delete in the plan refuses
        //   the run with a consequence-specific conflict list (explicit
        //   overwrite:true unlocks).
        // - keepBackup: true → pre-restore state retained under
        //   restore-backups/<restore-id>/ even after success.
        // - final revalidation refuses destructive target drift before Installing.
        // - commit retains an undo tree that contains content outside the
        //   consented plan, even when keepBackup is false.
        let overwrite = params["overwrite"].as_bool().unwrap_or(false);
        let keep_backup = params["keepBackup"].as_bool().unwrap_or(true);
        let restore_hex: String = restore_id.iter().map(|b| format!("{b:02x}")).collect();
        // Same-device copies can be renamed into the store's restore-backups/<id>/.
        // Copies on another device stay in the scratch sibling's restore-backups/,
        // avoiding a non-atomic cross-device move. The journal locates both layouts.
        // The backup directory holds the pre-restore copy so an
        // operator can undo a bad restore by hand, most usefully shortly after
        // the restore. Once every entry of this run is Committed, the copy is
        // kept until this computer's clock shows PRE_RESTORE_COPY_RETENTION_SECS
        // (7 days) after the commit. A look of `sweep_restore_retention`, at boot
        // or on a scheduler pass, only notes that. A second look at least a day
        // later removes the copy. If the clock was days behind during the restore,
        // the copy can therefore go about a day after the clock is right.
        // A copy whose run rolled back or never resolved is never removed
        // automatically, since it may be the only record of the prior state.
        // This expiry requires recorded keepBackup consent. Unconsented safety
        // copies go to restore-unconsented/<id> and are never removed automatically;
        // backup.status.unconsentedRestoreCopies exposes them for operator cleanup.
        // backup.status.preRestoreCopies lists opted-in copies and when
        // the seven days end.
        let backup_dir = kf.data_dir().join("restore-backups").join(&restore_hex);

        let scratch_dirs = targets
            .iter()
            .map(|(id, target)| {
                engram_core::restore::target_scratch_dir(target, &restore_hex)
                    .map(|scratch| (id.clone(), scratch))
                    .map_err(|error| {
                        (
                            "restore_failed".to_string(),
                            format!("target {target:?}: target-local sibling scratch unavailable: {error:?}"),
                        )
                    })
            })
            .collect::<Result<std::collections::BTreeMap<_, _>, _>>()?;
        // The files of one pack are restored one after the other, so only
        // chunks that several files share come up again.
        source.repeated = repeated_reads::RepeatedReads::of(
            repeated_reads::object_requests(entries.iter().flat_map(|entry| &entry.items))
                .filter(|(_, kind)| *kind == engram_core::envelope::ObjectType::Chunk),
        );
        let run = engram_core::restore::RestoreRun {
            scratch_dirs: scratch_dirs.clone(),
            targets: targets.clone(),
            work_dir: kf.data_dir().join("restore").join(&restore_hex),
            source: &source,
            retain_backup_dir: keep_backup.then(|| backup_dir.clone()),
            unconsented_backup_dir: Some(
                kf.data_dir().join("restore-unconsented").join(&restore_hex),
            ),
        };
        let _parent_cleanup = RestoreParentCleanup(target_root.filter(|root| matches!(std::fs::symlink_metadata(root), Err(error) if error.kind() == std::io::ErrorKind::NotFound)).map(PathBuf::from));
        let mut scratch_cleanup: std::collections::BTreeMap<_, _> = run
            .scratch_dirs
            .iter()
            .map(|(id, path)| (id.clone(), ProvisionalDirectory::new(path.clone())))
            .collect();
        let mut work_cleanup = ProvisionalDirectory::new(run.work_dir.clone());
        let mut journal = StoreJournal {
            store,
            restore_id,
            job: job.map(Arc::as_ref),
            origin: Some((origin, &labels)),
            detail: RestoreJournalDetail {
                paths: requested_paths.clone(),
                target_root: target_root.map(PathBuf::from).unwrap_or_default(),
                keep_backup,
                consented_plan: Vec::new(),
                preparations: Default::default(),
                damaged: Default::default(),
                scratch_dirs,
                targets: if target_root.is_none() || scoped.is_some() {
                    targets
                } else {
                    Default::default()
                },
            },
        };

        let report = match run.prepare(&entries, &mut journal) {
            Ok(report) => report,
            Err(engram_core::restore::RestoreError::JournalWrite(error)) => {
                return Err((
                    "restore_journal_failed".to_string(),
                    format!("prepare: {error}"),
                ));
            }
            Err(engram_core::restore::RestoreError::ObjectReadUnavailable(error)) => {
                return Err(object_read_refusal(&error, "prepare"));
            }
            Err(engram_core::restore::RestoreError::PackedFileRead {
                entry_id,
                path,
                source,
            }) => {
                let (entry, path) = labels.item(&entry_id, &path);
                let context = format!("prepare: {entry}/{path}");
                return Err(match *source {
                    engram_core::restore::RestoreError::ObjectReadUnavailable(error) => {
                        object_read_refusal(&error, &context)
                    }
                    error => ("restore_failed".into(), format!("{context}: {error:?}")),
                });
            }
            // Plain I/O errors at this stage come from writing the scratch
            // tree beside the target; reads of backup objects are typed.
            Err(error @ engram_core::restore::RestoreError::Io(_)) => {
                return Err(("restore_failed".to_string(), format!("prepare target-local sibling scratch (target parent must be writable): {error:?}")));
            }
            Err(error) => {
                return Err(("restore_failed".to_string(), format!("prepare: {error:?}")));
            }
        };

        // The overwrite gate uses the verified preparation, including the
        // assembled file digest that is not available in a PageDb preview.
        let mut plan = Vec::new();
        // Where each entry's changes are in the plan, so that installing an
        // entry doesn't search the changes of all the others.
        let mut entry_plans = Vec::with_capacity(entries.len());
        let mut damaged = std::collections::BTreeMap::new();
        for entry in &entries {
            let preparation = journal
                .detail
                .preparations
                .get(&entry.entry_id)
                .ok_or_else(|| {
                    (
                        "restore_journal_failed".into(),
                        format!("{}: missing verified preparation", entry.entry_id),
                    )
                })?;
            let start = plan.len();
            plan.extend(
                run.plan_prepared_entry(&entry.entry_id, preparation)
                    .map_err(restore_plan_error)?,
            );
            entry_plans.push(start..plan.len());
            let found = damaged::found(&entry.entry_id, preparation, &labels, true);
            if !found.is_empty() {
                damaged.insert(entry.entry_id.clone(), found);
            }
        }
        journal.detail.damaged = damaged;
        journal.detail.consented_plan.clone_from(&plan);
        // Bind the complete plan once before any Installing intent. Prepared
        // rows already have durable recovery paths, but no destructive consent.
        if !entries.is_empty() {
            let detail = serde_json::to_vec(&journal.detail)
                .map_err(|error| ("restore_journal_failed".to_string(), error.to_string()))?;
            store
                .finalize_restore_plan(restore_id, &detail)
                .map_err(|error| {
                    (
                        "restore_journal_failed".to_string(),
                        format!("persist consented restore plan: {error:?}"),
                    )
                })?;
        }

        let plan_json = restore_plan_json(&plan, &labels);

        let replacements: Vec<&engram_core::restore::PlannedChange> = plan
            .iter()
            .filter(|c| c.action == engram_core::restore::PlannedAction::Replace)
            .collect();
        let deletions: Vec<&engram_core::restore::PlannedChange> = plan
            .iter()
            .filter(|c| c.action == engram_core::restore::PlannedAction::Delete)
            .collect();
        if !overwrite && (!replacements.is_empty() || !deletions.is_empty()) {
            let mut consequences = Vec::new();
            if !replacements.is_empty() {
                consequences.push(format!(
                    "{} existing file(s) will be replaced: {}",
                    replacements.len(),
                    replacements
                        .iter()
                        .map(|c| {
                            let (entry, path) = labels.item(&c.entry_id, &c.path);
                            format!("{entry}:{path}")
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            if !deletions.is_empty() {
                consequences.push(format!(
                    "{} live-only file(s) will be deleted: {}",
                    deletions.len(),
                    deletions
                        .iter()
                        .map(|c| {
                            let (entry, path) = labels.item(&c.entry_id, &c.path);
                            format!("{entry}:{path}")
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            return Err((
                "would_overwrite".to_string(),
                format!(
                    "restore would modify live data (pass overwrite:true after reviewing a dryRun): {}",
                    consequences.join("; ")
                ),
            ));
        }

        let mut installed = Vec::<String>::new();
        let mut cleanup_pending = Vec::new();
        let mut retained_unconsented_data = Vec::new();
        let mut kept_copies = std::collections::BTreeMap::new();
        let groups = install_groups(&entries, &run.targets);
        let order = groups
            .iter()
            .flat_map(|group| (0..group.len()).map(move |at| (group, at)));
        let planned = |place: usize| (&entries[place], &plan[entry_plans[place].clone()]);
        let install_refusal = |entry_id: &str, mut error, installed: &[String]| {
            if let engram_core::restore::RestoreError::PlanChanged { consequences, .. } = &mut error
            {
                for change in consequences {
                    let path = labels.display_leaf(&change.entry_id, &change.path);
                    if path != change.path {
                        change.path = path.into();
                    }
                }
            }
            restore_install_refusal(entry_id, error, installed)
        };
        for (group, at) in order {
            if at == 0 {
                if let Some(job) = job {
                    job.restore_boundary()?;
                }
                // Preparing can take hours, and a program can open its database in
                // the meantime. The whole group is looked at while none of it is
                // touched: a database must not be replaced if its log then can't be.
                for (entry, _) in group.iter().map(|&place| planned(place)) {
                    #[cfg(test)]
                    RESTORE_BEFORE_ENTRY_INSTALL.with(|hook| {
                        if let Some(hook) = hook.borrow_mut().as_mut() {
                            hook(&entry.entry_id, &run.targets[&entry.entry_id]);
                        }
                    });
                    refuse_mixed_database(&entry.entry_id, &run.targets, &labels)
                        .map_err(|(code, message)| (code, name_committed(message, &installed)))?;
                }
                // The install of an entry starts with this check, so one that is
                // alone doesn't need it here.
                if group.len() > 1 {
                    for (entry, entry_plan) in group.iter().map(|&place| planned(place)) {
                        let entry_id = &entry.entry_id;
                        run.refuse_drift(entry_id, entry_plan, &journal)
                            .map_err(|error| install_refusal(entry_id, error, &installed))?;
                    }
                }
            }
            let (entry, entry_plan) = planned(group[at]);
            // What a look during the swap has found. The install only takes a text.
            let late_refusal = std::cell::RefCell::new(None);
            // Final verification leaves the scratch guards armed to reclaim
            // prepared plaintext on refusal. Once verification passes, the
            // handoff preserves scratch: after the Installing record it can
            // hold the only pre-restore copy.
            let outcome = run
                .install_entry_with_cleanup_handoff(
                    &entry.entry_id,
                    entry_plan,
                    &mut journal,
                    || {
                        work_cleanup.disarm();
                        if let Some(cleanup) = scratch_cleanup.get_mut(&entry.entry_id) {
                            cleanup.disarm();
                        }
                        #[cfg(test)]
                        RESTORE_AT_CLEANUP_HANDOFF.with(|hook| {
                            if let Some(hook) = hook.borrow_mut().as_mut() {
                                hook(&entry.entry_id, &run.targets[&entry.entry_id]);
                            }
                        });
                    },
                    &|_| {
                        #[cfg(test)]
                        RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
                            hook.borrow_mut().as_mut().map_or(Ok(()), |hook| {
                                hook(&entry.entry_id, &run.scratch_dirs[&entry.entry_id])
                            })
                        })?;
                        // Replacing a large database takes long enough for a program
                        // to write to its log.
                        let group_targets = group
                            .iter()
                            .map(|&place| run.targets[&entries[place].entry_id].as_path());
                        let rest = group[at + 1..].iter().map(|&place| planned(place));
                        refuse_late_log(&run, &entry.entry_id, group_targets, rest, &labels)
                            .map_err(|refusal| {
                                *late_refusal.borrow_mut() = Some(refusal);
                                "a log changed during the swap".to_owned()
                            })
                    },
                )
                .map_err(|error| {
                    use engram_core::restore::{RestoreError, RestoreJournal, RestoreState};

                    if let Some(job) = job.filter(|job| job.cancelled()) {
                        // The core hands off cleanup just before journaling the
                        // install. If cancel won the journal lock, no live path
                        // was touched and the handoff has nothing to preserve.
                        let _work = ProvisionalDirectory::new(run.work_dir.clone());
                        let _scratch =
                            ProvisionalDirectory::new(run.scratch_dirs[&entry.entry_id].clone());
                        return job.restore_boundary().expect_err("cancel was requested");
                    }

                    // An install error alone does not tell us whether rollback
                    // finished. A journal still in the swap window could undo a
                    // subsequent restore of the same bytes at boot.
                    let unrecovered = matches!(error, RestoreError::PostSwapJournalFailure { .. })
                        || !journal.try_states().is_ok_and(|states| {
                            matches!(
                                states.get(&entry.entry_id),
                                Some(RestoreState::Prepared | RestoreState::RolledBack)
                            )
                        });
                    let refusal = match late_refusal.take() {
                        Some((code, message))
                            if !unrecovered
                                && matches!(error, RestoreError::ValidationFailed(_)) =>
                        {
                            // The original is back in its place, so the scratch folder
                            // beside it holds nothing any more.
                            let scratch = run.scratch_dirs[&entry.entry_id].clone();
                            drop(ProvisionalDirectory::new(scratch));
                            let live = run.targets[&entry.entry_id].display();
                            let neither = if at == 0 && group.len() > 1 {
                                " Neither the database nor its log was restored."
                            } else {
                                ""
                            };
                            let message = format!(
                                "{live} had just been replaced and is back as it was.{neither} {message}"
                            );
                            (code, name_committed(message, &installed))
                        }
                        _ => install_refusal(&entry.entry_id, error, &installed),
                    };
                    if unrecovered {
                        // Leave the run's trees for recovery; the live owner must
                        // not restart while the journal and disk can disagree.
                        for cleanup in scratch_cleanup.values_mut() {
                            cleanup.disarm();
                        }
                        self.mark_restore_run_unrecovered(restore_hex.clone(), &refusal.1);
                    }
                    refusal
                })?;
            if let Some(retained) = outcome.retained_unconsented_data {
                let paths: Vec<_> = retained
                    .unconsented_paths
                    .iter()
                    .map(|path| labels.display_leaf(&retained.entry_id, path))
                    .collect();
                retained_unconsented_data.push(json!({
                    "entry": retained.entry_id,
                    "path": retained.path,
                    "unconsentedPaths": paths,
                }));
            }
            if let Some(error) = outcome.cleanup_error {
                self.record_restore_cleanup_pending(&restore_hex, &entry.entry_id, &error);
                cleanup_pending.push(entry.entry_id.clone());
            }
            if let Some(copy) = outcome.pre_restore_copy {
                kept_copies.insert(entry.entry_id.clone(), copy);
            }
            installed.push(match database_names.current(&entry.entry_id) {
                Some(name) => format!("{}/{name}", entry.entry_id),
                None => labels.selector(&entry.entry_id).to_owned(),
            });
        }
        // Keep the work directory available for boot recovery when undo is
        // still pending. The remover also preserves retained safety copies.
        if cleanup_pending.is_empty() {
            if let Err(error) = engram_core::restore::remove_finished_work_dir(
                &kf.data_dir().join("restore"),
                &restore_hex,
            ) {
                tracing::warn!(
                    restore_id = %restore_hex,
                    error = ?error,
                    "could not remove the temporary files of a finished restore"
                );
            }
        }

        // Name the directory a copy actually went to: a cross-mount rename can
        // fall back from the configured directory to the target-local scratch.
        let backup_locations: std::collections::BTreeMap<_, _> = run
            .targets
            .keys()
            .filter_map(|id| {
                kept_copies
                    .remove(id)
                    .or_else(|| run.backup_dir(id, false))
                    .map(|dir| (labels.selector(id).to_owned(), dir))
            })
            .collect();
        self.sweep_restore_retention(unix_now_secs()).log();
        let mut result = json!({
            "generation": generation_label,
            "origin": origin.json(),
            "warnings": origin_warnings,
            "restored": installed,
            "plan": plan_json,
            "report": labels.report(report),
            "preRestoreBackup": backup_locations.values().next(),
            "preRestoreBackups": backup_locations,
            "retainedUnconsentedData": retained_unconsented_data,
            "detail": if retained_unconsented_data.is_empty() {
                "restored; §9 journal in the module store"
            } else {
                "restored; unconsented pre-restore data retained at the reported path"
            },
        });
        if !cleanup_pending.is_empty() {
            result["cleanupPending"] = json!(cleanup_pending);
        }
        let damaged: Vec<_> = journal.detail.damaged.into_values().flatten().collect();
        damaged::add_to(&mut result, &damaged);
        Ok(reply(result))
    }
}

#[cfg(test)]
pub(crate) mod tests;
