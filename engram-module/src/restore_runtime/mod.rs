pub(crate) mod database_names;
pub(crate) mod job_plan;
pub(crate) mod journal;
#[cfg(any(unix, windows))]
mod private_target;
pub(crate) mod recovery;
mod selection;
pub(crate) mod source;
pub(crate) use job_plan::validate_job_params;

use database_names::DatabaseRestoreNames;
pub(crate) use journal::*;
use selection::{RestoreSelection, ScopedPaths};
pub(crate) use source::*;

use crate::generation_deletions::{
    cloud_generation_row, cloud_read_error, generation_allows_offline, generation_manifest_id,
};
use crate::*;

/// Test seam: runs before each `restore.run` entry install with the entry ID
/// and its live target, so a test can change the target between entries.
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

/// Whether an I/O error is a Windows sharing violation (ERROR_SHARING_VIOLATION):
/// another open handle forbids the requested access. Other platforms have no
/// mandatory sharing modes.
pub(crate) fn is_sharing_violation(error: &std::io::Error) -> bool {
    cfg!(windows) && error.raw_os_error() == Some(32)
}

fn unsupported_reparse_point_refusal(path: &Path, tag: u32) -> (String, String) {
    let path = path.display().to_string();
    let message =
        format!("restore cannot plan through {path}: unsupported reparse point (tag {tag:#010x})");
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
fn manifest_entries_refusal(error: engram_core::commit::ManifestResolveError) -> (String, String) {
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
            unsupported_reparse_point_refusal(&path, tag)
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

/// Map one entry's install failure in `restore.run` to its wire error.
/// `committed` lists the entries of this run that committed before it.
pub(crate) fn restore_install_refusal(
    entry_id: &str,
    error: engram_core::restore::RestoreError,
    committed: &[String],
) -> (String, String) {
    match error {
        engram_core::restore::RestoreError::PreparedContentChanged { entry_id, path } => (
            "restore_prepared_content_changed".into(),
            format!("verified replacement for {entry_id} changed at {}; original was not parked", path.display()),
        ),
        engram_core::restore::RestoreError::PreparedExpectationMissing { entry_id } => (
            "restore_prepared_expectation_missing".into(),
            format!("{entry_id}: installation requires durable prepared-file expectations; prepare the entry again"),
        ),
        engram_core::restore::RestoreError::JournalWrite(error) => (
            "restore_journal_failed".to_string(),
            format!("install {entry_id}: {error}"),
        ),
        engram_core::restore::RestoreError::PostSwapJournalFailure { write, rollback } => (
            "restore_journal_failed".into(),
            format!("install {entry_id}: {write:?}; rollback incomplete: {rollback:?}"),
        ),
        engram_core::restore::RestoreError::PlanChanged {
            entry_id,
            consequences,
        } => (
            "restore_plan_changed".to_string(),
            format!(
                "restore target changed after consent for {entry_id}; refusing before installation: {}",
                consequences
                    .iter()
                    .map(|change| format!("{}:{:?}", change.path, change.action))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
        engram_core::restore::RestoreError::TargetInUse { path, .. } => target_in_use_refusal(
            &path,
            &if committed.is_empty() {
                format!("No entry of this restore was committed; {entry_id} and later entries were not installed.")
            } else {
                format!(
                    "Entries already committed by this restore stay committed: {}; {entry_id} and later entries were not installed.",
                    committed.join(", ")
                )
            },
        ),
        engram_core::restore::RestoreError::UnsupportedReparsePoint { path, tag } =>
            unsupported_reparse_point_refusal(&path, tag),
        other => (
            "restore_failed".to_string(),
            format!("install {entry_id}: {other:?}"),
        ),
    }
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
    /// Resolve the BMK recorded with a generation rather than today's write
    /// key. Historical manifests remain readable after KEY_ROTATE while the
    /// corresponding epoch is still held locally.
    pub(crate) fn restore_generation_key(
        ks: &keystore::Keystore,
        generation: &engram_store::GenerationRow,
    ) -> Result<(u32, [u8; 32]), (String, String)> {
        let key_epoch = generation.key_epoch;
        let bmk = ks.bmk_for_epoch(key_epoch).ok_or((
            "keystore_corrupt".into(),
            "generation BMK is unavailable".into(),
        ))?;
        Ok((key_epoch, bmk))
    }

    /// Load one verified generation for `restore.unit`. Every participant is
    /// materialized from the same manifest and the same source instance.
    pub(crate) fn restore_unit_generation(
        &self,
        params: &serde_json::Value,
        participant_modules: &[&str],
    ) -> Result<VerifiedRestoreUnit, (String, String)> {
        let Some(ks) = self.enrollment_checked()? else {
            return Err(("not_enrolled".into(), "run engram.enroll first".into()));
        };
        let ks = Arc::new(ks);
        let Some(store) = self.store.as_ref() else {
            return Err(("no_storage".into(), "no managed storage".into()));
        };
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no keystore home".into()));
        };
        let generation_number = params["generation"]
            .as_u64()
            .ok_or(("invalid_request".into(), "generation required".into()))?;
        refuse_other_device_generation(
            params,
            &ks.device_pseudonym,
            RESTORE_UNIT_OP,
            Some(generation_number),
        )?;
        self.note_generation_read(ks.account_id, ks.device_pseudonym, generation_number);
        let local = store
            .generation(Some(generation_number))
            .map_err(store_error)?;
        let mut cloud = self.cloud_worker_target_for_read(params, &ks)?;
        // A unit can only restore a generation found in the local ledger.
        let allow_offline =
            || Ok(local.is_none() || generation_allows_offline(store, local.as_ref())?);
        let chain = self.generation_read_chain(&ks, cloud.as_ref(), allow_offline)?;
        if let Some(chain) = &chain {
            chain.check_requested(
                cloud.as_ref(),
                &ks,
                ks.device_pseudonym,
                generation_number,
                local.as_ref(),
            )?;
        } else {
            // Offline reads must not fall through to unpinned cloud objects.
            cloud = None;
        }
        let control_chain = chain
            .as_ref()
            .map(|chain| chain.manifest_verifier())
            .transpose()?;
        let generation = local.ok_or((
            "not_found".into(),
            format!("no such generation {generation_number}"),
        ))?;
        let staging_dir = kf
            .data_dir()
            .join("staging")
            .join(hex16(&generation.pub_id));
        // Pin the generation before the first object read while an owner
        // still needs artifacts, so retention cannot delete objects under a
        // running unit restore. Reads renew the pin. A replay whose owners all
        // finished reads only the manifest root and takes no pin.
        let restore_pin = match cloud.as_ref() {
            Some(target) if !participant_modules.is_empty() => Some(
                cloud::CloudRestorePin::acquire_generation(
                    target.clone(),
                    ks.account_id,
                    ks.device_pseudonym,
                    generation.device_seq,
                )
                .map_err(|error| ("restore_pin_failed".to_string(), format!("{error:?}")))?,
            ),
            _ => None,
        };
        let (key_epoch, bmk) = Self::restore_generation_key(&ks, &generation)?;
        let manifest_wire = read_manifest_wire_pinned(
            &staging_dir.join(hex16(&generation.manifest_object_id)),
            cloud.as_ref(),
            &generation.manifest_object_id,
            restore_pin.as_ref(),
        )?;
        let manifest_ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: generation.manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let plaintext = engram_core::envelope::open(&bmk, &manifest_ctx, &manifest_wire)
            .map_err(|_| ("object_corrupt".into(), "manifest failed to open".into()))?;
        let expected = engram_core::commit::CommitRef {
            object_id: generation.manifest_object_id,
            commit_hash: generation.commit_hash,
            key_epoch,
            encoding_id: manifest_ctx.encoding as u8,
        };
        let authenticated = verify_root_with_available_chain(
            generation.manifest_object_id,
            &plaintext,
            &expected,
            control_chain.as_ref(),
            &ks,
        )?;
        let source = StagingSource {
            staging_dir: staging_dir.clone(),
            staging_root: kf.data_dir().join("staging").into(),
            cloud,
            restore_pin,
            keystore: Arc::clone(&ks),
            missing_cloud_objects: Arc::new(std::sync::Mutex::new(
                std::collections::BTreeSet::new(),
            )),
            job_reads: None,
        };
        // The authenticated root names the owners without opening any piece.
        // An unrelated owner's missing piece must not block this restore.
        let prefixes = participant_modules
            .iter()
            .map(|module| format!("{module}/"))
            .collect::<Vec<_>>();
        let selected = authenticated
            .entry_ids()
            .into_iter()
            .filter(|id| prefixes.iter().any(|prefix| id.starts_with(prefix)))
            .map(str::to_owned)
            .collect();
        let verified_entries = if participant_modules.is_empty() {
            Vec::new()
        } else {
            let piece_keys = pieced_keys_from_keystore(&ks);
            engram_core::commit::load_entries_batched(
                &authenticated,
                &piece_keys,
                |ids| source.find_manifest_pieces(ids),
                engram_core::commit::Selection::Subset(selected),
                engram_core::commit::PieceLoadOptions {
                    width: CLOUD_OBJECT_READS,
                    keep_piece_wires: false,
                },
            )
            .map_err(manifest_entries_refusal)?
            .entries
        };
        let origin = restore_origin(
            authenticated.commit(),
            &generation.commit_hash,
            control_chain.as_ref(),
            &ks,
        );
        Ok(VerifiedRestoreUnit {
            generation,
            entries: verified_entries,
            source,
            origin,
        })
    }

    /// `restore.unit` — restore every configured owner from one generation,
    /// then report each owner's independent import outcome.
    pub(crate) fn restore_unit(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let _guard = RunGuard::acquire(self, RunKind::Restore)?;
        self.check_global_restore_recovery()?;
        if let Some(target_root) = restore_target_root(params)? {
            self.check_restore_recovery_paths([Path::new(target_root)])?;
        }
        let cfg = self
            .settings
            .get()
            .map_err(|error| ("config_invalid".into(), error))?;
        let store = self
            .store
            .as_ref()
            .ok_or(("no_storage".into(), "no managed storage".into()))?;
        let run = restore_unit::UnitRun::resolve(params, &cfg, store)?;
        let remaining = run.remaining_modules().collect::<Vec<_>>();
        let VerifiedRestoreUnit {
            generation,
            entries,
            source,
            origin,
        } = self.restore_unit_generation(params, &remaining)?;
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no keystore home".into()));
        };
        let warnings = restore_origin_warnings(origin);
        log_restore_origin(origin, RESTORE_UNIT_OP, &entries);
        let staging_root = kf.data_dir().join("staging");
        let database_names = DatabaseRestoreNames::discover(&kf.data_dir(), &entries);
        restore_unit::execute(
            params,
            run,
            &entries,
            &source,
            restore_unit::RestoreUnitContext {
                origin: origin.json(),
                warnings,
                staging_root: &staging_root,
                store,
                connection_file_path: &self.connection_file_path,
                recovery: self,
                database_names: &database_names,
            },
        )
        .map(|mut result| {
            result["generation"] = json!(generation.device_seq);
            result
        })
    }

    /// `restore.run` — the §9 canonical recipe over a local generation:
    /// decode + verify the sealed manifest from staging → prepare
    /// (digest-verified temp tree) → install with undo → offline
    /// validate → commit; every state durable in the store journal.
    /// Params: { "generation": u64 (optional, default latest),
    /// "device": "<32 hex>" (optional; the device whose generation
    /// `generation` numbers — omitted means THIS device),
    /// "targetRoot": "..." (optional for repo-only selections, whose
    /// exact checkout paths must still be bound roots in Entorhinal),
    /// "privateTarget": bool (optional; requires an existing empty, private targetRoot),
    /// "paths": ["..."] (optional entry IDs or entry ID/child paths),
    /// "entry": "..." (legacy optional filter) }.
    ///
    /// Generation numbers are per device, so the device is fixed before the
    /// number is looked up: the local ledger answers only for this device,
    /// and another device's generation comes from the cloud `/generations`
    /// listing for that device and rank. A generation the named device does
    /// not have is refused; it is never replaced by another device's.
    pub(crate) fn restore_run(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        let _guard = RunGuard::acquire(self, RunKind::Restore)?;
        self.restore_run_inner(params, None)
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
            store.generation(rank).map_err(store_error)?
        } else {
            None
        };
        let allow_offline = || {
            Ok(generation_allows_offline(store, local.as_ref())?
                || (own && rank.is_none() && local.is_none()))
        };
        if let (Some(chain), Some(rank)) = (
            self.generation_read_chain(ks, Some(&cloud), allow_offline)?,
            local.as_ref().map(|row| row.device_seq).or(rank),
        ) {
            chain.check_requested(Some(&cloud), ks, device, rank, local.as_ref())?;
        }
        Ok(())
    }

    pub(crate) fn restore_run_inner(
        &self,
        params: &serde_json::Value,
        job: Option<&Arc<crate::backup_app::jobs::Job>>,
    ) -> Result<serde_json::Value, (String, String)> {
        self.check_global_restore_recovery()?;
        // Read both the pending witness and the enrollment under the ceremony
        // lock, so recovery cannot install its bootstrap key between the reads.
        let ks = {
            let _guard = keystore::ceremony::lock();
            self.check_recovery_rekey_pending()?;
            self.enrollment_checked()?
        };
        let private = private_target_requested(params)?;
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
            return Err(("not_enrolled".into(), "run engram.enroll first".into()));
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
        // cloud — recovered machines have no ledger, which is exactly why
        // head cells carry full CommitRefs (design §6.2): cold traversal
        // starts from the cell alone.
        let local = if for_this_device {
            store
                .generation(seq)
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
                    let row = cloud_generation_row(target, &ks, device, rank, job.is_some())?;
                    let oid = row.as_ref().map(generation_manifest_id).transpose()?;
                    if let Some(chain) = &read_chain {
                        chain.check(device, rank, oid)?;
                    }
                    let (row, oid) = row.zip(oid).ok_or_else(missing)?;
                    let hash = row
                        .get("commit_hash")
                        .and_then(serde_json::Value::as_str)
                        .and_then(hex_to_32)
                        .ok_or((
                            "cloud_unreachable".to_string(),
                            "generation commit_hash is malformed".to_string(),
                        ))?;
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
        let staging_dir = kf.data_dir().join("staging").join(&pub_hex);
        if !staging_dir.exists() && cloud.is_none() {
            return Err((
                "objects_unavailable".to_string(),
                "generation's staged objects are gone locally; pass workerUrl/accountJwt to restore from the cloud".to_string(),
            ));
        }

        // V2 restore pins the retained generation row before its first object
        // GET; the server scheduler treats that generation as one closure.
        let restore_pin = cloud
            .as_ref()
            .map(|target| {
                cloud::CloudRestorePin::acquire_generation(
                    target.clone(),
                    ks.account_id,
                    generation_device,
                    generation_label,
                )
            })
            .transpose()
            .map_err(|error| ("restore_pin_failed".to_string(), format!("{error:?}")))?;

        // Read + open + verify the manifest (decode is parse-only; the
        // verification here is the authority: signature against the
        // device key, body against entries_hash). Local staging first,
        // cloud GET fallback — same policy as chunks.
        if let Some(job) = job {
            job.restore_boundary()?;
        }
        let manifest_wire = read_manifest_wire_pinned(
            &staging_dir.join(hex16(&manifest_object_id)),
            cloud.as_ref(),
            &manifest_object_id,
            restore_pin.as_ref(),
        )?;
        let manifest_header =
            engram_core::envelope::parse_header(&manifest_wire).map_err(|_| {
                (
                    "object_corrupt".to_string(),
                    "manifest envelope header is invalid".to_string(),
                )
            })?;
        if manifest_header.object_type != engram_core::envelope::ObjectType::Manifest
            || manifest_header.encoding != engram_core::envelope::Encoding::Zstd
        {
            return Err((
                "object_corrupt".to_string(),
                "manifest envelope has the wrong object type or encoding".to_string(),
            ));
        }
        let key_epoch = local
            .as_ref()
            .map(|generation| generation.key_epoch)
            .unwrap_or(manifest_header.key_epoch);
        if manifest_header.key_epoch != key_epoch {
            return Err((
                "object_corrupt".to_string(),
                "manifest epoch does not match its generation record".to_string(),
            ));
        }
        let bmk0 = ks.bmk_for_epoch(key_epoch).ok_or((
            "keystore_corrupt".to_string(),
            "generation BMK is unavailable".to_string(),
        ))?;
        let manifest_ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let manifest_plaintext = engram_core::envelope::open(&bmk0, &manifest_ctx, &manifest_wire)
            .map_err(|_| {
                (
                    "object_corrupt".to_string(),
                    "manifest failed to open".to_string(),
                )
            })?;
        // Restore and GC share the same authenticated, exhaustive resolver:
        // the pin must cover every reference the format can carry, not only
        // today's file-data fields.
        let expected = engram_core::commit::CommitRef {
            object_id: manifest_object_id,
            commit_hash: expected_commit_hash,
            key_epoch,
            encoding_id: manifest_ctx.encoding as u8,
        };
        let authenticated = verify_root_with_available_chain(
            manifest_object_id,
            &manifest_plaintext,
            &expected,
            control_chain.as_ref(),
            &ks,
        )?;
        if let Some(job) = job {
            job.satisfied(manifest_object_id);
        }
        // Resolve selectors against the authenticated table before fetching
        // pieces: an unrelated entry's missing piece must not block restore.
        let entry_filter = params["entry"].as_str();
        let requested = (requested_paths.is_some() || entry_filter.is_some())
            .then(|| {
                RestoreSelection::resolve(
                    authenticated.entry_ids().into_iter().map(str::to_owned),
                    requested_paths.as_deref(),
                    entry_filter,
                )
            })
            .transpose()?;
        let selection = requested
            .as_ref()
            .map_or(engram_core::commit::Selection::All, |requested| {
                engram_core::commit::Selection::Subset(requested.entry_ids())
            });
        let source = StagingSource {
            staging_dir,
            staging_root: kf.data_dir().join("staging").into(),
            cloud: cloud.clone(),
            restore_pin,
            keystore: Arc::clone(&ks),
            missing_cloud_objects: Arc::new(std::sync::Mutex::new(
                std::collections::BTreeSet::new(),
            )),
            job_reads: job.map(|job| Arc::new(job_plan::JobReads::new(Arc::clone(job)))),
        };
        let piece_keys = pieced_keys_from_keystore(&ks);
        let loaded = engram_core::commit::load_entries_batched(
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
        let mut entries = loaded.entries;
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

        let restore_id = if let Some(job) = job {
            job.id()
        } else {
            let mut id = [0; 16];
            fill_random(&mut id)?;
            id
        };
        #[cfg(any(unix, windows))]
        if let Some(private_target) = private_target {
            let result = private_target.restore(private_target::Request {
                restore_root: &kf.data_dir().join("restore"),
                restore_id,
                entries,
                requested,
                source: &source,
                generation_label,
                origin,
                warnings: origin_warnings,
                dry_run: params["dryRun"].as_bool().unwrap_or(false),
            })?;
            return Ok(echo_restore_paths(result, requested_paths.as_deref()));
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
                target_root.is_none(),
                &database_names,
            )?,
            None => (entries, ScopedPaths::default()),
        };
        if let Some(reads) = &source.job_reads {
            reads.plan(
                &source,
                &entries,
                manifest_object_id,
                manifest_wire.len() as u64,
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
            return Ok(echo_restore_paths(
                json!({
                    "generation": generation_label,
                    "dryRun": true,
                    "origin": origin.json(),
                    "warnings": warnings,
                    "plan": restore_plan_json(&preview.plan, &labels),
                    "report": labels.report(preview.report),
                    "detail": "dry run: no payload fetched or files written",
                }),
                requested_paths.as_deref(),
            ));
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
        // kept for PRE_RESTORE_COPY_RETENTION_SECS (7 days) after the commit and
        // then removed by `sweep_restore_retention` at boot or on a scheduler
        // pass. A copy whose run rolled back or never resolved is never removed
        // automatically, since it may be the only record of the prior state.
        // The seven-day expiry requires recorded keepBackup consent. Unconsented safety
        // copies go to restore-unconsented/<id> and are never removed automatically;
        // backup.status.unconsentedRestoreCopies exposes them for operator cleanup.
        // backup.status.preRestoreCopies lists opted-in copies and their expiry.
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
            detail: RestoreJournalDetail {
                paths: requested_paths.clone(),
                target_root: target_root.map(PathBuf::from).unwrap_or_default(),
                keep_backup,
                consented_plan: Vec::new(),
                preparations: Default::default(),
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
            plan.extend(
                run.plan_prepared_entry(&entry.entry_id, preparation)
                    .map_err(restore_plan_error)?,
            );
        }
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

        let mut installed = Vec::new();
        let mut cleanup_pending = Vec::new();
        let mut retained_unconsented_data = Vec::new();
        let mut kept_copies = std::collections::BTreeMap::new();
        for entry in &entries {
            if let Some(job) = job {
                job.restore_boundary()?;
            }
            // Final verification leaves the scratch guards armed to reclaim
            // prepared plaintext on refusal. Once verification passes, the
            // handoff preserves scratch: after the Installing record it can
            // hold the only pre-restore copy.
            #[cfg(test)]
            RESTORE_BEFORE_ENTRY_INSTALL.with(|hook| {
                if let Some(hook) = hook.borrow_mut().as_mut() {
                    hook(&entry.entry_id, &run.targets[&entry.entry_id]);
                }
            });
            let outcome = run
                .install_entry_with_cleanup_handoff(
                    &entry.entry_id,
                    &plan,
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
                        Ok(())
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
                    let refusal = restore_install_refusal(&entry.entry_id, error, &installed);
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
                retained_unconsented_data.push(json!({
                    "entry": retained.entry_id,
                    "path": retained.path,
                    "unconsentedPaths": retained.unconsented_paths,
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
                eprintln!(
                    "engram: restore {restore_hex} left its work directory in place: {error:?}"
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
        self.sweep_restore_retention(unix_now_secs())
            .log("restore completion");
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
        Ok(echo_restore_paths(result, requested_paths.as_deref()))
    }
}

#[cfg(test)]
mod tests;
