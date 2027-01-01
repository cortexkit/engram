use crate::cloud::object_read_metrics::ObjectReadCaller;
use crate::enrollment::cloud_target::ensure_worker_token_resyncing_with_fault;
use crate::management::started::OperationRefusal;
use crate::restore_runtime::source::{ordered_cloud_reads, ObjectRead, CLOUD_OBJECT_READS};
use crate::*;
use engram_core::{
    commit::{
        AuthenticatedManifest, ManifestResolveError, ObjRef, PieceLoadOptions, PieceReadResult,
    },
    envelope::ObjectType,
    restore::{ChunkSource, ObjectReadError, ObjectReadSource, RestoreError, VerifyFailure},
};

/// Reads one object's sealed bytes from the cloud. The production reader uses
/// `CloudTarget`; tests can verify healthy and corrupted objects without a Worker.
pub(crate) trait CloudObjectReader: Send + Sync {
    /// `Ok(None)` when the cloud answered that the object does not exist.
    fn read_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, CloudReadError>;
}

#[derive(Debug)]
pub(crate) struct CloudReadError(pub(crate) String);

impl std::fmt::Display for CloudReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

struct VerifyCloudTarget(cloud::CloudTarget, ObjectReadCaller);

impl CloudObjectReader for VerifyCloudTarget {
    fn read_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, CloudReadError> {
        self.0
            .get_object(object_id, self.1)
            .map_err(CloudReadError::from)
    }
}

impl From<cloud::CloudError> for CloudReadError {
    fn from(error: cloud::CloudError) -> Self {
        // The object reader has already separated 404 from refused reads.
        // No other HTTP status (including 408) says the bytes are damaged.
        Self(format!("{error:?}"))
    }
}

/// Where `backup.verify` reads objects from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyReadSource {
    /// Local staging first, the cloud for anything staging no longer holds:
    /// the order restore reads in. A pass says the generation is restorable
    /// from this machine. Staging holds no data object of an uploaded
    /// generation, so for one of those the cloud serves most of the reads.
    Local,
    /// Every object, the manifest included, from the cloud. Local staging is
    /// never read, so a pass exercises the whole cloud read path.
    Cloud,
}

impl VerifyReadSource {
    pub(crate) fn parse(params: &serde_json::Value) -> Result<Self, (String, String)> {
        match params.get("source") {
            None | Some(serde_json::Value::Null) => Ok(Self::Local),
            Some(value) => match value.as_str() {
                Some("local") => Ok(Self::Local),
                Some("cloud") => Ok(Self::Cloud),
                _ => Err((
                    "invalid_params".into(),
                    "source must be \"local\" (the default) or \"cloud\"".into(),
                )),
            },
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Cloud => "cloud",
        }
    }
}

/// The object source `backup.verify` checks a generation through. Unlike
/// `StagingSource` it reports why an object could not be read, and it counts
/// where each object came from, so the report can say how much of a pass the
/// cloud actually served.
pub(crate) struct VerifySource {
    pub(crate) read_source: VerifyReadSource,
    pub(crate) staging_dir: std::path::PathBuf,
    pub(crate) staging_root: SiblingDirs,
    pub(crate) cloud: Option<Arc<dyn CloudObjectReader>>,
    pub(crate) keystore: Arc<keystore::Keystore>,
    pub(crate) local_reads: std::sync::atomic::AtomicU64,
    pub(crate) cloud_reads: std::sync::atomic::AtomicU64,
}

fn failure_json(entry: &str, failure: VerifyFailure) -> serde_json::Value {
    json!({
        "entry": entry,
        "path": failure.item_path,
        "object": hex16(&failure.object_id),
        "kind": failure.read_source.map_or("integrity", ObjectReadSource::code),
        "problem": failure.problem,
    })
}

fn is_read_error(failure: &serde_json::Value) -> bool {
    matches!(
        failure["kind"].as_str(),
        Some("local_read_error" | "cloud_read_error")
    )
}

impl VerifySource {
    fn read_manifest_pieces(&self, ids: &[[u8; 16]]) -> Vec<PieceReadResult> {
        use ManifestResolveError::PieceReadUnavailable;
        let plan = ids
            .iter()
            .map(|id| match self.read_staged(id) {
                Ok(None) => ObjectRead::Cloud(id),
                result => ObjectRead::Ready(result.map_err(PieceReadUnavailable)),
            })
            .collect();
        ordered_cloud_reads(plan, |id| self.read_cloud(id).map_err(PieceReadUnavailable))
    }

    /// Preserve absence for the index loader, which distinguishes a missing
    /// piece from a source that could not be read.
    pub(crate) fn read_wire_optional(
        &self,
        object_id: &[u8; 16],
    ) -> Result<Option<Vec<u8>>, ObjectReadError> {
        match self.read_staged(object_id)? {
            Some(wire) => Ok(Some(wire)),
            None => self.read_cloud(object_id),
        }
    }

    fn read_staged(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, ObjectReadError> {
        if self.read_source == VerifyReadSource::Local {
            if let Some(wire) = self
                .staging_root
                .read_optional(Some(&self.staging_dir), &hex16(object_id))
                .map_err(|detail| ObjectReadError {
                    from: ObjectReadSource::Local,
                    object_id: *object_id,
                    detail,
                })?
            {
                self.local_reads
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Ok(Some(wire));
            }
        }
        Ok(None)
    }

    fn read_cloud(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, ObjectReadError> {
        let unavailable = |detail| ObjectReadError {
            from: ObjectReadSource::Cloud,
            object_id: *object_id,
            detail,
        };
        let Some(cloud) = self.cloud.as_ref() else {
            return Err(unavailable(match self.read_source {
                VerifyReadSource::Local => {
                    "object is not staged locally, where uploaded data is not kept, and no \
                     cloud target is configured"
                        .into()
                }
                VerifyReadSource::Cloud => "no cloud target is configured".into(),
            }));
        };
        match cloud.read_object(object_id) {
            Ok(Some(wire)) => {
                self.cloud_reads
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(Some(wire))
            }
            Ok(None) => Ok(None),
            Err(error) => Err(unavailable(format!(
                "cloud read failed: {error} (object {})",
                hex16(object_id)
            ))),
        }
    }

    fn absent(&self) -> String {
        match self.read_source {
            VerifyReadSource::Local => "object is neither staged locally nor in the cloud".into(),
            VerifyReadSource::Cloud => "object is absent from the cloud".into(),
        }
    }

    pub(crate) fn reads_json(&self) -> serde_json::Value {
        json!({
            "local": self.local_reads.load(std::sync::atomic::Ordering::Relaxed),
            "cloud": self.cloud_reads.load(std::sync::atomic::Ordering::Relaxed),
        })
    }
}

impl ChunkSource for VerifySource {
    fn fetch(&self, object: &ObjRef, object_type: ObjectType) -> Result<Vec<u8>, RestoreError> {
        self.open_fetched(
            object,
            object_type,
            self.read_wire_optional(&object.object_id),
        )
    }

    fn read_ahead_width(&self) -> usize {
        if self.cloud.is_some() {
            CLOUD_OBJECT_READS
        } else {
            1
        }
    }

    fn fetch_batch(&self, objects: &[(ObjRef, ObjectType)]) -> Vec<Result<Vec<u8>, RestoreError>> {
        let plan = objects
            .iter()
            .map(|(object, kind)| match self.read_staged(&object.object_id) {
                Ok(None) => ObjectRead::Cloud((object, *kind)),
                read => ObjectRead::Ready(self.open_fetched(object, *kind, read)),
            })
            .collect();
        ordered_cloud_reads(plan, |(object, kind)| {
            self.open_fetched(object, kind, self.read_cloud(&object.object_id))
        })
    }
}

impl VerifySource {
    fn open_fetched(
        &self,
        object: &ObjRef,
        object_type: ObjectType,
        wire: Result<Option<Vec<u8>>, ObjectReadError>,
    ) -> Result<Vec<u8>, RestoreError> {
        let wire = wire
            .map_err(RestoreError::ObjectReadUnavailable)?
            .ok_or_else(|| {
                RestoreError::ValidationFailed(format!(
                    "object {}: {}",
                    hex16(&object.object_id),
                    self.absent()
                ))
            })?;
        open_object_wire(&self.keystore, object, object_type, &wire).map_err(|error| match error {
            RestoreError::ObjectCorrupt(object_id) => RestoreError::ValidationFailed(format!(
                "object {}: failed authenticated decryption as a {object_type:?} object",
                hex16(&object_id)
            )),
            other => other,
        })
    }
}

/// How often the scheduler checks that the newest published generation can be
/// read back from the cloud: daily, the cadence of a full capture.
pub(crate) const SCHEDULED_VERIFY_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// How long a skipped scheduled check waits before the next attempt, so a
/// machine that is offline records one skip an hour rather than one per
/// five-minute scheduler tick.
pub(crate) const SCHEDULED_VERIFY_RETRY_SECS: u64 = 60 * 60;

/// Data objects the scheduled check reads per manifest entry, evenly spaced
/// across the entry. For a fleet of about thirty entries that is about 240
/// objects a day. Data objects are content-defined chunks (about 1 MiB typical,
/// 4 MiB at most) and slabs (at most 4 MiB), so the expected egress is roughly
/// 240 MiB a day and at most about 1 GiB, plus each page-db entry's page map,
/// which is always read in full because it is what names the slabs.
pub(crate) const SCHEDULED_VERIFY_SAMPLE_PER_ENTRY: u64 = 8;

/// Failures kept with a recorded scheduled check. The count is kept in full;
/// the first few name the entries and objects to look at.
pub(crate) const SCHEDULED_VERIFY_FAILURES_KEPT: usize = 5;

impl EngramState {
    /// `backup.verify` — restorability check (see `ARCHITECTURE.md` "Restore
    /// and verify"): for the chosen generation (latest by default), fetch,
    /// open and check the objects its manifest references, without writing
    /// anything to any target.
    ///
    /// Each entry is read the way restore reads it
    /// (`engram_core::restore::plan_entry_verification`): a page-db item's
    /// page map is fetched and materialized in full, and each slab the map
    /// names is checked against the page digests the map records for it; every
    /// other reference is checked against its own digest and byte ranges.
    ///
    /// `sample: N` checks N objects per ENTRY, evenly spaced across the entry
    /// (`engram_core::restore::spread_sample`). Page maps are still read in
    /// full, because they are what name the slabs. Without `sample` every
    /// object is checked. The scope label states exactly what was and was not
    /// checked: a sampled verify never claims full coverage.
    ///
    /// `source: "cloud"` reads every object, the manifest included, from the
    /// cloud and never from local staging; the default `"local"` reads staging
    /// first, as restore does. The result reports the source and how many
    /// objects each place served.
    ///
    /// `manifestId` names the backup for good, together with `generation`. The
    /// cloud can have another backup with the number of one that waits here.
    #[cfg(test)]
    pub(crate) fn backup_verify(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        self.backup_verify_staged(params)
            .map_err(|error| error.legacy)
    }

    pub(crate) fn backup_verify_staged(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, OperationRefusal> {
        // Verification reads staging that a publish's cleanup and the stale-
        // generation sweep delete, so it holds the run guard like they do: a
        // directory removed mid-read reports objects as failed that are not.
        let _guard = RunGuard::acquire(self, RunKind::Verify)?;
        self.verify_generation(params, ObjectReadCaller::ManualVerify, None)
            .map_err(|mut refusal| {
                let code = refusal.legacy.0.clone();
                refusal.legacy = self.explain_read(Err::<(), _>(refusal.legacy)).unwrap_err();
                // Keep the observed fault only if the reply still describes
                // the same refusal, not, for example, a deleted backup.
                if refusal.legacy.0 != code {
                    refusal.local_fault = None;
                }
                refusal
            })
    }

    /// The body of `backup.verify`; the caller holds the run guard. If the index
    /// of the generation is damaged, the check fails as a whole, and then
    /// `damaged_pieces` receives every index piece that is missing or damaged.
    fn verify_generation(
        &self,
        params: &serde_json::Value,
        caller: ObjectReadCaller,
        damaged_pieces: Option<&mut Vec<[u8; 16]>>,
    ) -> Result<serde_json::Value, OperationRefusal> {
        let Some(ks) = self.enrollment_checked()? else {
            return Err((
                "not_enrolled".into(),
                crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
            )
                .into());
        };
        let ks = Arc::new(ks);
        let Some(store) = self.store.as_ref() else {
            return Err(("no_storage".into(), "no managed storage".into()).into());
        };
        let Some(kf) = self.keystore.as_ref() else {
            return Err(("no_storage".into(), "no keystore home".into()).into());
        };
        let seq = crate::restore_runtime::identity::generation_number(params)?;
        let sample_per_entry = match params.get("sample") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(value.as_u64().ok_or((
                "invalid_params".to_string(),
                "sample must be a non-negative integer (objects per entry)".to_string(),
            ))?),
        };
        let read_source = VerifyReadSource::parse(params)?;
        refuse_other_device_generation(params, &ks.device_pseudonym, VERIFY_OP, seq)?;
        let choice = crate::restore_runtime::identity::Choice::of_check(params)?;

        let local = store.generation(seq).map_err(store_error)?;
        let staging_root = kf.data_dir().join("staging");
        let not_found = || ("not_found".into(), "no such generation".into());
        let (cloud, cloud_reader) = self
            .verify_cloud(params, &ks, read_source, caller)
            .map_err(|error| {
                if local.is_none()
                    && matches!(
                        error.legacy.0.as_str(),
                        "cloud_unavailable" | "cloud_unreachable"
                    )
                {
                    not_found().into()
                } else {
                    error
                }
            })?;
        let allow_offline = || {
            // Both verify sources require a local ledger row. Still check a
            // reachable chain before reporting a missing rank as not found.
            Ok(local.is_none()
                || (matches!(read_source, VerifyReadSource::Local)
                    && crate::generation_deletions::generation_allows_offline(
                        store,
                        local.as_ref(),
                    )?))
        };
        let chain = self.generation_read_chain(&ks, cloud.as_ref(), allow_offline)?;
        if let (Some(chain), Some(rank)) =
            (&chain, local.as_ref().map(|row| row.device_seq).or(seq))
        {
            chain.check_requested(
                cloud.as_ref(),
                &ks,
                ks.device_pseudonym,
                rank,
                local.as_ref(),
            )?;
            if let Some(cloud) = &cloud {
                choice.number_is_taken(cloud, &ks, local.as_ref(), true)?;
            }
        }
        let generation = local.ok_or_else(not_found)?;
        choice.check_manifest(generation.manifest_object_id, generation.device_seq)?;
        self.note_generation_read(ks.account_id, ks.device_pseudonym, generation.device_seq);
        let control_chain = chain
            .as_ref()
            .map(|chain| chain.manifest_verifier())
            .transpose()?;
        let authorization = match (&cloud, &control_chain) {
            (_, Some(_)) => "control_chain",
            (Some(_), None) => "current_roster_cloud_unreachable",
            (None, None) => "current_roster",
        };

        // Match the generation's recorded epoch to its BMK so verification
        // remains able to open historical generations after key rotation.
        let key_epoch = generation.key_epoch;
        let bmk0 = ks.bmk_for_epoch(key_epoch).ok_or((
            "keystore_corrupt".to_string(),
            "generation BMK is unavailable".to_string(),
        ))?;
        let source = VerifySource {
            read_source,
            staging_dir: staging_root.join(hex16(&generation.pub_id)),
            staging_root: staging_root.into(),
            cloud: cloud_reader,
            keystore: Arc::clone(&ks),
            local_reads: Default::default(),
            cloud_reads: Default::default(),
        };

        // Manifest: fetch, open, verify signature + body + identity.
        let manifest_wire = source
            .read_wire_optional(&generation.manifest_object_id)
            .map_err(|error| {
                (
                    error.from.code().into(),
                    format!(
                        "manifest {} could not be read: {error}",
                        hex16(&generation.manifest_object_id)
                    ),
                )
            })?
            .ok_or_else(|| {
                (
                    "objects_unavailable".into(),
                    format!(
                        "manifest {} could not be read: {}",
                        hex16(&generation.manifest_object_id),
                        source.absent()
                    ),
                )
            })?;
        let manifest_ctx = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: generation.manifest_object_id,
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
        let expected = engram_core::commit::CommitRef {
            object_id: generation.manifest_object_id,
            commit_hash: generation.commit_hash,
            key_epoch,
            encoding_id: manifest_ctx.encoding as u8,
        };
        let authenticated = verify_root_with_available_chain(
            generation.manifest_object_id,
            &manifest_plaintext,
            &expected,
            control_chain.as_ref(),
            &ks,
        )?;
        let piece_keys = pieced_keys_from_keystore(&ks);
        let piece_rows = match (&authenticated, &damaged_pieces) {
            (AuthenticatedManifest::Pieced(root), Some(_)) => root.root.pieces.clone(),
            _ => Vec::new(),
        };
        let entries = engram_core::commit::load_entries_batched(
            authenticated,
            &piece_keys,
            |ids| source.read_manifest_pieces(ids),
            engram_core::commit::Selection::All,
            PieceLoadOptions {
                width: source.read_ahead_width(),
                keep_piece_wires: false,
            },
        )
        .map(|loaded| loaded.entries)
        .map_err(|error| {
            if let (Some(damaged), Some(first)) = (damaged_pieces, error.damaged_piece()) {
                damaged.push(first);
                // The pieces before it are intact. The ones after it have not
                // been checked yet.
                let after = piece_rows
                    .iter()
                    .position(|row| row.object_id == first)
                    .map_or(piece_rows.len(), |index| index + 1);
                damaged.extend(engram_core::commit::damaged_pieces(
                    &piece_rows[after..],
                    &piece_keys,
                    |ids| source.read_manifest_pieces(ids),
                    source.read_ahead_width(),
                ));
            }
            let problem = format!("manifest entries: {error}");
            (
                match error {
                    ManifestResolveError::PieceReadUnavailable(error) => error.from.code(),
                    _ => "object_corrupt",
                }
                .into(),
                problem,
            )
        })?;

        let mut referenced = 0u64;
        let mut checked = 0u64;
        let mut skipped = 0u64;
        let mut map_objects = 0u64;
        let mut incomplete_plan = false;
        let mut encodings = std::collections::BTreeMap::<String, u64>::new();
        let mut failures: Vec<serde_json::Value> = Vec::new();
        let mut entry_reports = Vec::with_capacity(entries.len());
        for entry in &entries {
            let plan = engram_core::restore::plan_entry_verification(entry, &source);
            let mut reassembly = sample_per_entry
                .is_none()
                .then(|| plan.sequential_reassembly(entry));
            map_objects += plan.map_objects_checked;
            incomplete_plan |= !plan.failures.is_empty();
            let mut failed_objects = std::collections::BTreeSet::new();
            for planned in plan.failures {
                failed_objects.insert(planned.object_id);
                failures.push(failure_json(&entry.entry_id, planned));
            }
            let chosen: Vec<usize> = match sample_per_entry {
                None => (0..plan.objects.len()).collect(),
                Some(count) => engram_core::restore::spread_sample(
                    plan.objects.len(),
                    usize::try_from(count).unwrap_or(usize::MAX),
                ),
            };
            referenced += plan.objects.len() as u64;
            skipped += (plan.objects.len() - chosen.len()) as u64;
            let mut entry_checked = 0u64;
            let mut entry_encodings = std::collections::BTreeMap::<String, u64>::new();
            let chosen = chosen
                .iter()
                .map(|&index| &plan.objects[index])
                .collect::<Vec<_>>();
            for batch in chosen.chunks(source.read_ahead_width()) {
                let results = match reassembly.as_mut() {
                    Some(reassembly) => reassembly.check_batch(&source, batch),
                    None => engram_core::restore::verify_objects(&source, batch),
                };
                for (object, result) in batch.iter().zip(results) {
                    match result {
                        Ok(()) => {
                            entry_checked += 1;
                            let encoding_id = match object {
                                engram_core::restore::VerifyObject::Data { object, .. } => {
                                    object.encoding_id
                                }
                                engram_core::restore::VerifyObject::PageSlab { slab, .. } => {
                                    slab.encoding_id
                                }
                            };
                            let encoding = match encoding_id {
                                id if id == engram_core::envelope::Encoding::Raw as u8 => {
                                    "raw".to_string()
                                }
                                id if id == engram_core::envelope::Encoding::Zstd as u8 => {
                                    "zstd".to_string()
                                }
                                id => id.to_string(),
                            };
                            *entry_encodings.entry(encoding.clone()).or_default() += 1;
                            *encodings.entry(encoding).or_default() += 1;
                        }
                        // The failure names the item whose bytes failed, which for
                        // a pack is the member, not the first item of the pack.
                        Err(failed) => {
                            failed_objects.insert(failed.object_id);
                            failures.push(failure_json(&entry.entry_id, failed));
                        }
                    }
                }
            }
            if let Some(reassembly) = reassembly {
                for failed in reassembly.finish(entry, &source, &failed_objects) {
                    failures.push(failure_json(&entry.entry_id, failed));
                }
            }
            checked += entry_checked;
            entry_reports.push(json!({
                "entry": entry.entry_id,
                "objects": plan.objects.len(),
                "checked": entry_checked,
                "encodings": entry_encodings,
                "mapObjectsChecked": plan.map_objects_checked,
            }));
        }

        // A generation with no data references is fully verified, but one with
        // references needs at least one successful object check. Otherwise an empty
        // failure list would turn a verify that skipped every reference into a false success.
        let has_verification_coverage = referenced == 0 || checked > 0;
        let ok = failures.is_empty() && has_verification_coverage;
        let scope = if !failures.is_empty() && failures.iter().all(is_read_error) {
            let kinds = failures
                .iter()
                .filter_map(|failure| failure["kind"].as_str())
                .collect::<std::collections::BTreeSet<_>>();
            format!(
                "INCONCLUSIVE: {}: could not read {} objects",
                kinds.into_iter().collect::<Vec<_>>().join(", "),
                failures.len()
            )
        } else if incomplete_plan {
            format!(
                "INCOMPLETE: not all referenced objects could be found and checked \
                 ({checked} data objects checked, plus {map_objects} page-map objects)"
            )
        } else if referenced == 0 && failures.is_empty() {
            "EMPTY: generation contains no data references".to_string()
        } else if checked == 0 && failures.is_empty() {
            format!("INCONCLUSIVE: {referenced} data objects existed, but none were checked")
        } else if let Some(count) = sample_per_entry {
            format!(
                "SAMPLED: up to {count} objects per entry, evenly spaced, across {} entries; \
                  {checked} checked ({}), {skipped} skipped, {map_objects} page-map objects read in \
                  full — not a full-coverage claim",
                entries.len(),
                encodings.iter().map(|(name, count)| format!("{name} {count}")).collect::<Vec<_>>().join(", ")
            )
        } else {
            format!(
                "FULL: every referenced object checked ({checked}, plus {map_objects} \
                 page-map objects)"
            )
        };
        Ok(json!({
            "generation": generation.device_seq,
            "ok": ok,
            "source": read_source.as_str(),
            // How many objects each place served. With source "local" and an
            // uploaded generation, the local count is mostly its index.
            "reads": source.reads_json(),
            "manifestVerified": true,
            // What authorized the manifest's signer: the verified control
            // chain, or (without one) the roster this device holds now.
            "manifestAuthorization": authorization,
            "samplePerEntry": sample_per_entry,
            "sampleMethod": sample_per_entry.map(|_| "evenly spaced across each entry"),
            "objectsReferenced": referenced,
            // Data objects (chunks and slabs); the names predate page-db.
            "chunksChecked": checked,
            "encodings": encodings,
            "chunksSkipped": skipped,
            "mapObjectsChecked": map_objects,
            "entries": entry_reports,
            "scope": scope,
            "failures": failures,
        }))
    }

    /// The cloud a verification reads from: the target (for the control chain)
    /// and the object reader. A cloud-source verify refuses to start without
    /// one, because reading staging instead would answer a different question.
    #[allow(clippy::type_complexity)]
    fn verify_cloud(
        &self,
        params: &serde_json::Value,
        ks: &keystore::Keystore,
        read_source: VerifyReadSource,
        caller: ObjectReadCaller,
    ) -> Result<
        (
            Option<cloud::CloudTarget>,
            Option<Arc<dyn CloudObjectReader>>,
        ),
        OperationRefusal,
    > {
        #[cfg(test)]
        if let Some(reader) = self
            .verify_cloud_override
            .lock()
            .ok()
            .and_then(|reader| reader.clone())
        {
            return Ok((None, Some(reader)));
        }
        let target = match read_source {
            VerifyReadSource::Local => self.cloud_worker_target_for_read(params, ks)?,
            VerifyReadSource::Cloud => {
                let target = self.cloud_target_for_read(params)?.ok_or((
                    "cloud_unavailable".into(),
                    "source \"cloud\" needs a configured cloud target".into(),
                ))?;
                ensure_worker_token_resyncing_with_fault(&target, ks, self.keystore.as_ref())
                    .map_err(|failure| {
                        let mut refusal = OperationRefusal::uncertain((
                            "cloud_unreachable".into(),
                            format!(
                                "source \"cloud\": the worker token mint failed: {:?}",
                                failure.error
                            ),
                        ));
                        refusal.local_fault = failure.fault;
                        refusal
                    })?;
                Some(target)
            }
        };
        let reader = target.clone().map(|target| {
            // The check goes on after an object that can't be read, so an outage must
            // not cost the full retry time for each of them.
            let target = target.with_read_run(cloud::ReadRun::bounded());
            Arc::new(VerifyCloudTarget(target, caller)) as Arc<dyn CloudObjectReader>
        });
        Ok((target, reader))
    }

    /// Run the scheduled cloud restorability check when it is due, record the
    /// outcome, and return it. `None` means nothing was due: no generation has
    /// been published yet, the last check that ran is younger than
    /// `SCHEDULED_VERIFY_INTERVAL_SECS`, or the last attempt was skipped less
    /// than `SCHEDULED_VERIFY_RETRY_SECS` ago.
    ///
    /// The check is a sampled `backup.verify` of the newest published
    /// generation with `source: "cloud"`, the one routine exercise of the whole
    /// cloud read path (worker token mint, edge, object store, decryption).
    /// Nobody waits on its reply, so its outcome is persisted and reported on
    /// `backup.status` and the health line instead.
    pub(crate) fn scheduled_verify_tick(
        &self,
        scheduler_params: &serde_json::Value,
        now_unix: u64,
        network_allowed: bool,
    ) -> Option<engram_store::ScheduledVerifyRow> {
        let store = self.store.as_ref()?;
        let generation = match store.generation_stats() {
            Ok(stats) => stats.last_published?,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "the daily check did not run, because the local database could not be read"
                );
                return None;
            }
        };
        let (last_run, last_attempt) = match (
            store.last_run_scheduled_verify(),
            store.last_scheduled_verify(),
        ) {
            (Ok(last_run), Ok(last_attempt)) => (last_run, last_attempt),
            (Err(error), _) | (_, Err(error)) => {
                tracing::warn!(
                    error = %error,
                    "the daily check did not run, because the local database could not be read"
                );
                return None;
            }
        };
        // A time in the future means that the clock was wrong then, not that the
        // check is new. Counting it as new would stop the checks until that date.
        let younger_than = |row: &engram_store::ScheduledVerifyRow, limit: u64| {
            now_unix
                .checked_sub(row.attempted_at)
                .is_some_and(|age| age < limit)
        };
        if last_run
            .as_ref()
            .is_some_and(|row| younger_than(row, SCHEDULED_VERIFY_INTERVAL_SECS))
        {
            return None;
        }
        if last_attempt.as_ref().is_some_and(|row| {
            row.outcome == engram_store::ScheduledVerifyOutcome::Skipped
                && younger_than(row, SCHEDULED_VERIFY_RETRY_SECS)
        }) {
            return None;
        }
        if let Some(ks) = self.enrollment() {
            if backup_app::pause::admit_scheduled(
                store,
                ks.account_id,
                now_unix.saturating_mul(1000),
            )
            .is_err()
            {
                return None;
            }
        }
        let row =
            self.run_scheduled_verify(scheduler_params, generation, now_unix, network_allowed);
        if let Err(error) = store.record_scheduled_verify(&row) {
            tracing::warn!(error = %error, "could not save the result of the daily check");
        }
        self.refresh_health_cache();
        Some(row)
    }

    /// Keep the next backup from reusing what the cloud lost or damaged. The
    /// original is still on this computer, so that backup uploads it again;
    /// otherwise every backup from now on would share the damage. An object
    /// that only couldn't be read is not damaged.
    fn back_up_damaged_objects_again(&self, failures: &[serde_json::Value]) {
        let damaged: Vec<[u8; 16]> = failures
            .iter()
            .filter(|failure| !is_read_error(failure))
            .filter_map(|failure| failure["object"].as_str())
            .filter_map(engram_core::wire_hex::decode)
            .collect();
        self.exclude_from_reuse(&damaged);
    }

    fn exclude_from_reuse(&self, damaged: &[[u8; 16]]) {
        let Some(store) = self.store.as_ref().filter(|_| !damaged.is_empty()) else {
            return;
        };
        if let Err(error) = store.put_publication_replan_exclusions(damaged) {
            tracing::warn!(
                error = %error,
                "could not note which data in the cloud is damaged; the next backup may use it \
                again"
            );
        }
    }

    pub(crate) fn run_scheduled_verify(
        &self,
        scheduler_params: &serde_json::Value,
        generation: u64,
        now_unix: u64,
        network_allowed: bool,
    ) -> engram_store::ScheduledVerifyRow {
        let row =
            |outcome: engram_store::ScheduledVerifyOutcome| engram_store::ScheduledVerifyRow {
                attempted_at: now_unix,
                outcome,
                generation: Some(generation),
                source: Some(VerifyReadSource::Cloud.as_str().to_string()),
                scope: None,
                objects_checked: None,
                encodings_json: None,
                failure_count: 0,
                failures_json: None,
                skip_reason: None,
            };
        // A check that cannot run is recorded as skipped with its reason. It
        // is never recorded as a pass, and the next attempt comes after the
        // retry delay rather than a full interval.
        let skipped = |reason: String| engram_store::ScheduledVerifyRow {
            skip_reason: Some(reason),
            ..row(engram_store::ScheduledVerifyOutcome::Skipped)
        };
        if !network_allowed {
            return skipped(
                "the network is metered and metered transfers are not opted in".to_string(),
            );
        }
        // Held until the damage is noted. A backup that started before that
        // would build on the damaged data once more.
        let _guard = match RunGuard::acquire(self, RunKind::Verify) {
            Ok(guard) => guard,
            Err((code, message)) => return skipped(format!("{code}: {message}")),
        };
        let mut params = if scheduler_params.is_object() {
            scheduler_params.clone()
        } else {
            json!({})
        };
        params["generation"] = json!(generation);
        params["sample"] = json!(SCHEDULED_VERIFY_SAMPLE_PER_ENTRY);
        params["source"] = json!(VerifyReadSource::Cloud.as_str());
        let mut damaged_pieces = Vec::new();
        let result = self
            .verify_generation(
                &params,
                ObjectReadCaller::ScheduledVerify,
                Some(&mut damaged_pieces),
            )
            .map_err(|error| error.legacy);
        let found_damage = match &result {
            Err((code, _)) => matches!(code.as_str(), "objects_unavailable" | "object_corrupt"),
            Ok(report) => report["failures"]
                .as_array()
                .is_some_and(|failures| failures.iter().any(|failure| !is_read_error(failure))),
        };
        if found_damage
            && self
                .enrollment()
                .is_some_and(|ks| crate::backup_wipe::removed_own_head(self, &params, &ks))
        {
            return skipped("the account's backups were deleted".to_string());
        }
        match result {
            // No cloud to read from, or it could not be reached: the check
            // did not happen, which says nothing about the backup.
            Err((code, message))
                if matches!(
                    code.as_str(),
                    "cloud_unavailable" | "cloud_unreachable" | "not_enrolled" | "no_storage"
                ) =>
            {
                skipped(format!("{code}: {message}"))
            }
            Err((code, message))
                if matches!(code.as_str(), "objects_unavailable" | "object_corrupt") =>
            {
                self.exclude_from_reuse(&damaged_pieces);
                engram_store::ScheduledVerifyRow {
                    scope: Some(format!("ERROR: {code}: {message}")),
                    ..row(engram_store::ScheduledVerifyOutcome::Failed)
                }
            }
            Err((code, message)) => engram_store::ScheduledVerifyRow {
                scope: Some(format!("ERROR: {code}: {message}")),
                ..row(engram_store::ScheduledVerifyOutcome::Inconclusive)
            },
            Ok(report) => {
                let failures = report["failures"].as_array().cloned().unwrap_or_default();
                let outcome = if report["ok"] == json!(true) {
                    engram_store::ScheduledVerifyOutcome::Ok
                } else if failures.iter().all(is_read_error) {
                    engram_store::ScheduledVerifyOutcome::Inconclusive
                } else {
                    engram_store::ScheduledVerifyOutcome::Failed
                };
                if outcome == engram_store::ScheduledVerifyOutcome::Failed {
                    self.back_up_damaged_objects_again(&failures);
                }
                let kept = &failures[..failures.len().min(SCHEDULED_VERIFY_FAILURES_KEPT)];
                engram_store::ScheduledVerifyRow {
                    scope: report["scope"].as_str().map(str::to_string),
                    objects_checked: report["chunksChecked"].as_u64(),
                    encodings_json: Some(
                        serde_json::to_vec(&report["encodings"]).expect("JSON values serialize"),
                    ),
                    failure_count: failures.len() as u64,
                    failures_json: (!kept.is_empty())
                        .then(|| serde_json::to_vec(kept).expect("JSON values serialize")),
                    ..row(outcome)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
