use crate::restore_runtime::source::{ordered_cloud_reads, ObjectRead, CLOUD_OBJECT_READS};
use crate::*;
use engram_core::{
    commit::ObjRef,
    envelope::ObjectType,
    restore::{ChunkSource, RestoreError},
};

/// Reads one object's sealed bytes from the cloud. `CloudTarget` is the
/// production reader; tests substitute an in-memory copy of the cloud so a
/// cloud-only verification can run, and be corrupted, without a Worker.
pub(crate) trait CloudObjectReader: Send + Sync {
    /// `Ok(None)` when the cloud answered that the object does not exist.
    fn read_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, CloudReadError>;
}

#[derive(Debug)]
pub(crate) enum CloudReadError {
    Unavailable(String),
    Other(String),
}

impl std::fmt::Display for CloudReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(detail) | Self::Other(detail) => f.write_str(detail),
        }
    }
}

impl CloudObjectReader for cloud::CloudTarget {
    fn read_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, CloudReadError> {
        self.get_object(object_id).map_err(CloudReadError::from)
    }
}

impl From<cloud::CloudError> for CloudReadError {
    fn from(error: cloud::CloudError) -> Self {
        match error {
            cloud::CloudError::Http(_)
            | cloud::CloudError::Rejected(401 | 403 | 429 | 500..=599, _) => {
                Self::Unavailable(format!("{error:?}"))
            }
            _ => Self::Other(format!("{error:?}")),
        }
    }
}

/// Where `backup.verify` reads objects from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VerifyReadSource {
    /// Local staging first, the cloud for anything staging no longer holds:
    /// the order restore reads in. A pass says the generation is restorable
    /// from this machine, not that the cloud copy is readable, because a
    /// recent generation is served almost entirely from local disk.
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
    pub(crate) cloud_read_errors: std::sync::Mutex<Vec<VerifyCloudReadError>>,
}

#[derive(Clone)]
pub(crate) struct VerifyCloudReadError {
    pub(crate) object_id: [u8; 16],
    pub(crate) problem: String,
    pub(crate) marker: String,
}

impl VerifySource {
    /// Preserve absence for the index loader, which distinguishes a missing
    /// piece from a source that could not be read.
    pub(crate) fn read_wire_optional(
        &self,
        object_id: &[u8; 16],
    ) -> Result<Option<Vec<u8>>, String> {
        match self.read_staged(object_id)? {
            Some(wire) => Ok(Some(wire)),
            None => self.read_cloud(object_id),
        }
    }

    fn read_staged(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, String> {
        if self.read_source == VerifyReadSource::Local {
            if let Some(wire) = self
                .staging_root
                .read_optional(Some(&self.staging_dir), &hex16(object_id))?
            {
                self.local_reads
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Ok(Some(wire));
            }
        }
        Ok(None)
    }

    fn read_cloud(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, String> {
        let Some(cloud) = self.cloud.as_ref() else {
            return Err(match self.read_source {
                VerifyReadSource::Local => {
                    "object is not staged locally and no cloud target is configured".into()
                }
                VerifyReadSource::Cloud => "no cloud target is configured".into(),
            });
        };
        match cloud.read_object(object_id) {
            Ok(Some(wire)) => {
                self.cloud_reads
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(Some(wire))
            }
            Ok(None) => Ok(None),
            Err(error) => {
                let problem = format!("cloud read failed: {error} (object {})", hex16(object_id));
                if matches!(error, CloudReadError::Unavailable(_)) {
                    let mut errors = self.cloud_read_errors.lock().unwrap();
                    let marker =
                        format!("[cloud_read_error:{}:{}]", hex16(object_id), errors.len());
                    errors.push(VerifyCloudReadError {
                        object_id: *object_id,
                        problem: problem.clone(),
                        marker: marker.clone(),
                    });
                    return Err(format!("{problem} {marker}"));
                }
                Err(problem)
            }
        }
    }

    pub(crate) fn cloud_read_error(&self, problem: &str) -> Option<VerifyCloudReadError> {
        // Core's page-map and restore planners wrap source errors in strings,
        // sometimes with Debug escaping. A per-read ASCII marker survives those
        // wrappers and identifies the typed error without parsing its message.
        self.cloud_read_errors
            .lock()
            .unwrap()
            .iter()
            .find(|error| problem.contains(&error.marker))
            .cloned()
    }

    pub(crate) fn failure(
        &self,
        entry: &str,
        path: &str,
        object_id: &[u8; 16],
        problem: String,
    ) -> serde_json::Value {
        if let Some(error) = self.cloud_read_error(&problem) {
            json!({
                "entry": entry,
                "path": path,
                "object": hex16(&error.object_id),
                "kind": "cloud_read_error",
                "problem": error.problem,
            })
        } else {
            json!({
                "entry": entry,
                "path": path,
                "object": hex16(object_id),
                "kind": "integrity",
                "problem": problem,
            })
        }
    }

    pub(crate) fn read_wire(&self, object_id: &[u8; 16]) -> Result<Vec<u8>, String> {
        self.read_wire_optional(object_id)?
            .ok_or_else(|| self.absent())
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
        wire: Result<Option<Vec<u8>>, String>,
    ) -> Result<Vec<u8>, RestoreError> {
        let wire = wire
            .and_then(|wire| wire.ok_or_else(|| self.absent()))
            .map_err(|problem| {
                RestoreError::ValidationFailed(format!(
                    "object {}: {problem}",
                    hex16(&object.object_id)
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
    /// `backup.verify` — §15 restorability check: for the chosen generation
    /// (latest by default), fetch, open and check the objects its manifest
    /// references, without writing anything to any target.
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
    /// checked (§15: a sampled verify never claims full coverage).
    ///
    /// `source: "cloud"` reads every object, the manifest included, from the
    /// cloud and never from local staging; the default `"local"` reads staging
    /// first, as restore does. The result reports the source and how many
    /// objects each place served.
    pub(crate) fn backup_verify(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
        // Verification reads staging that a publish's cleanup and the stale-
        // generation sweep delete, so it holds the run guard like they do: a
        // directory removed mid-read reports objects as failed that are not.
        let _guard = RunGuard::acquire(self, RunKind::Verify)?;
        self.verify_generation(params)
    }

    /// The body of `backup.verify`; the caller holds the run guard.
    pub(crate) fn verify_generation(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, (String, String)> {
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
        let seq = params["generation"].as_u64();
        let sample_per_entry = match params.get("sample") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(value.as_u64().ok_or((
                "invalid_params".to_string(),
                "sample must be a non-negative integer (objects per entry)".to_string(),
            ))?),
        };
        let read_source = VerifyReadSource::parse(params)?;
        refuse_other_device_generation(params, &ks.device_pseudonym, VERIFY_OP, seq)?;

        let generation = store
            .generation(seq)
            .map_err(|e| ("store_failed".to_string(), format!("{e}")))?
            .ok_or(("not_found".to_string(), "no such generation".to_string()))?;
        let staging_root = kf.data_dir().join("staging");
        let (cloud, cloud_reader) = self.verify_cloud(params, &ks, read_source)?;
        // A local-source verify answers whether this machine can restore the
        // generation, which an unreachable cloud does not change. A cloud-
        // source verify exists to exercise the cloud, so there it stays fatal.
        let control_chain = match read_source {
            VerifyReadSource::Local => {
                manifest_verifier_for_local_read(cloud.as_ref(), &ks.account_id, VERIFY_OP)?
            }
            VerifyReadSource::Cloud => fetch_manifest_verifier(cloud.as_ref(), &ks.account_id)?,
        };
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
            cloud_read_errors: Default::default(),
        };

        // Manifest: fetch, open, verify signature + body + identity.
        let manifest_wire =
            source
                .read_wire(&generation.manifest_object_id)
                .map_err(|problem| {
                    (
                        if source.cloud_read_error(&problem).is_some() {
                            "cloud_read_error"
                        } else {
                            "objects_unavailable"
                        }
                        .to_string(),
                        format!(
                            "manifest {} could not be read: {problem}",
                            hex16(&generation.manifest_object_id)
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
        let mut fetch_piece = |object_id| source.read_wire_optional(&object_id);
        let entries = engram_core::commit::load_entries(
            &authenticated,
            &piece_keys,
            &mut fetch_piece,
            engram_core::commit::Selection::All,
        )
        .map(|loaded| loaded.entries)
        .map_err(|error| {
            let problem = format!("manifest entries: {error}");
            (
                if source.cloud_read_error(&problem).is_some() {
                    "cloud_read_error"
                } else {
                    "object_corrupt"
                }
                .into(),
                problem,
            )
        })?;

        let mut referenced = 0u64;
        let mut checked = 0u64;
        let mut skipped = 0u64;
        let mut map_objects = 0u64;
        let mut encodings = std::collections::BTreeMap::<String, u64>::new();
        let mut failures: Vec<serde_json::Value> = Vec::new();
        let mut entry_reports = Vec::with_capacity(entries.len());
        for entry in &entries {
            let plan = engram_core::restore::plan_entry_verification(entry, &source);
            map_objects += plan.map_objects_checked;
            let mut failed_objects = std::collections::BTreeSet::new();
            for planned in plan.failures {
                failed_objects.insert(planned.object_id);
                failures.push(source.failure(
                    &entry.entry_id,
                    &planned.item_path,
                    &planned.object_id,
                    planned.problem,
                ));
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
                for (object, result) in batch
                    .iter()
                    .zip(engram_core::restore::verify_objects(&source, batch))
                {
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
                            failures.push(source.failure(
                                &entry.entry_id,
                                &failed.item_path,
                                &failed.object_id,
                                failed.problem,
                            ));
                        }
                    }
                }
            }
            if sample_per_entry.is_none() {
                for failed in engram_core::restore::verify_multi_reference_items(
                    entry,
                    &source,
                    &failed_objects,
                ) {
                    failures.push(source.failure(
                        &entry.entry_id,
                        &failed.item_path,
                        &failed.object_id,
                        failed.problem,
                    ));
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
        let scope = if !failures.is_empty()
            && failures
                .iter()
                .all(|failure| failure["kind"] == "cloud_read_error")
        {
            format!(
                "INCONCLUSIVE: cloud_read_error: the cloud could not serve {} objects",
                failures.len()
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
            // How many objects each place served. With source "local" a large
            // local count means the pass said little about the cloud copy.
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
    pub(crate) fn verify_cloud(
        &self,
        params: &serde_json::Value,
        ks: &keystore::Keystore,
        read_source: VerifyReadSource,
    ) -> Result<
        (
            Option<cloud::CloudTarget>,
            Option<Arc<dyn CloudObjectReader>>,
        ),
        (String, String),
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
            VerifyReadSource::Local => self
                .cloud_worker_target(params, ks, self.keystore.as_ref())
                .or_else(|| self.cloud_target(params)),
            VerifyReadSource::Cloud => {
                match self.cloud_worker_target_or_reason(params, ks, self.keystore.as_ref()) {
                    Ok(target) => Some(target),
                    Err(WorkerTargetUnavailable::NotConfigured) => {
                        return Err((
                            "cloud_unavailable".into(),
                            "source \"cloud\" needs a configured cloud target".into(),
                        ))
                    }
                    Err(WorkerTargetUnavailable::ConfigInvalid(reason)) => {
                        return Err(("cloud_config_invalid".into(), reason));
                    }
                    Err(WorkerTargetUnavailable::MintFailed(error)) => {
                        return Err((
                            "cloud_unreachable".into(),
                            format!("source \"cloud\": the worker token mint failed: {error:?}"),
                        ))
                    }
                }
            }
        };
        let reader = target
            .clone()
            .map(|target| Arc::new(target) as Arc<dyn CloudObjectReader>);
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
                eprintln!("engram scheduler: scheduled verify not evaluated: {error}");
                return None;
            }
        };
        let (last_run, last_attempt) = match (
            store.last_run_scheduled_verify(),
            store.last_scheduled_verify(),
        ) {
            (Ok(last_run), Ok(last_attempt)) => (last_run, last_attempt),
            (Err(error), _) | (_, Err(error)) => {
                eprintln!("engram scheduler: scheduled verify not evaluated: {error}");
                return None;
            }
        };
        let age =
            |row: &engram_store::ScheduledVerifyRow| now_unix.saturating_sub(row.attempted_at);
        if last_run
            .as_ref()
            .is_some_and(|row| age(row) < SCHEDULED_VERIFY_INTERVAL_SECS)
        {
            return None;
        }
        if last_attempt.as_ref().is_some_and(|row| {
            row.outcome == engram_store::ScheduledVerifyOutcome::Skipped
                && age(row) < SCHEDULED_VERIFY_RETRY_SECS
        }) {
            return None;
        }
        let row =
            self.run_scheduled_verify(scheduler_params, generation, now_unix, network_allowed);
        if let Err(error) = store.record_scheduled_verify(&row) {
            eprintln!("engram scheduler: scheduled verify outcome not recorded: {error}");
        }
        self.refresh_health_cache();
        Some(row)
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
        let guard = match RunGuard::acquire(self, RunKind::Verify) {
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
        let result = self.verify_generation(&params);
        drop(guard);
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
                } else if failures
                    .iter()
                    .all(|failure| failure["kind"] == "cloud_read_error")
                {
                    engram_store::ScheduledVerifyOutcome::Inconclusive
                } else {
                    engram_store::ScheduledVerifyOutcome::Failed
                };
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
