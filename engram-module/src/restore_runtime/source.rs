use crate::*;
use engram_core::{
    backup_source::BackupSource,
    commit::{AuthenticatedManifest, CommitRef, ManifestResolveError, ObjRef, PieceReadResult},
    envelope::ObjectType,
    restore::{ObjectReadError, ObjectReadSource, RestoreError},
};

#[path = "rolling.rs"]
mod rolling;

/// Enough requests to overlap network round trips without buffering a
/// large part of the database. Each lane can hold one object and its plaintext.
pub(crate) const CLOUD_OBJECT_READS: usize = 8;

pub(crate) enum ObjectRead<I, R> {
    Ready(R),
    Cloud(I),
}

/// Read cloud requests on threads, returning results in request order.
/// Every request joins before callers consume bytes or clean up on failure.
pub(crate) fn ordered_cloud_reads<I: Send, R: Send>(
    plan: Vec<ObjectRead<I, R>>,
    read: impl Fn(I) -> R + Sync,
) -> Vec<R> {
    if plan
        .iter()
        .filter(|r| matches!(r, ObjectRead::Cloud(_)))
        .take(2)
        .count()
        < 2
    {
        return plan
            .into_iter()
            .map(|r| match r {
                ObjectRead::Ready(result) => result,
                ObjectRead::Cloud(input) => read(input),
            })
            .collect();
    }
    std::thread::scope(|scope| {
        let read = &read;
        let pending: Vec<_> = plan
            .into_iter()
            .map(|r| match r {
                ObjectRead::Ready(result) => ObjectRead::Ready(result),
                ObjectRead::Cloud(input) => ObjectRead::Cloud(scope.spawn(move || {
                    crate::thread_protection::protect_current_thread("restore object read");
                    read(input)
                })),
            })
            .collect();
        pending
            .into_iter()
            .map(|r| match r {
                ObjectRead::Ready(result) => result,
                ObjectRead::Cloud(task) => task
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            })
            .collect()
    })
}

/// Restore chunk source: locally staged objects first, cloud GETs as
/// fallback. Primary lookup is the generation's own staging dir; DEDUP
/// means a manifest may reference objects first staged by an EARLIER
/// publication, so misses walk the sibling staging dirs; a configured
/// cloud target then serves anything local staging no longer holds —
/// which is the entire inventory on a fresh machine, and every data object
/// of a published generation.
///
/// A clone shares the pin, keystore and missing-object record, so the
/// rolling read pool's threads read through the same source.
#[derive(Clone)]
pub(crate) struct StagingSource {
    pub(crate) staging_dir: std::path::PathBuf,
    pub(crate) staging_root: SiblingDirs,
    pub(crate) cloud: Option<cloud::CloudTarget>,
    /// Whether objects of this generation can be in the cloud alone: it was
    /// uploaded, or it waits to be and shares data with an uploaded one. With
    /// no cloud to ask, a missing object is then a failed read and says nothing
    /// about the backup.
    pub(crate) cloud_holds_objects: bool,
    pub(crate) restore_pin: Option<cloud::CloudRestorePin>,
    pub(crate) keystore: Arc<keystore::Keystore>,
    pub(crate) missing_cloud_objects: Arc<std::sync::Mutex<std::collections::BTreeSet<[u8; 16]>>>,
    pub(crate) job_reads: Option<Arc<super::job_plan::JobReads>>,
    /// Set once the run knows which files it reads, if it needs some objects
    /// more than once.
    pub(crate) repeated: Option<Arc<super::repeated_reads::RepeatedReads>>,
}

/// The staging root and, listed once on first use, the generation
/// directories under it. Object lookups that miss the preferred directory
/// walk these; listing the root again for every missing object made a
/// restore or verify cost a directory read per object.
#[derive(Clone)]
pub(crate) struct SiblingDirs {
    pub(crate) root: std::path::PathBuf,
    pub(crate) dirs: std::sync::OnceLock<Result<Vec<std::path::PathBuf>, String>>,
}

impl From<std::path::PathBuf> for SiblingDirs {
    fn from(root: std::path::PathBuf) -> Self {
        Self {
            root,
            dirs: std::sync::OnceLock::new(),
        }
    }
}

impl SiblingDirs {
    pub(crate) fn try_dirs(&self) -> Result<&[std::path::PathBuf], String> {
        self.dirs
            .get_or_init(|| match std::fs::read_dir(&self.root) {
                Ok(entries) => entries
                    .map(|entry| entry.map(|entry| entry.path()))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|error| format!("listing staging {}: {error}", self.root.display())),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
                Err(error) => {
                    let problem = format!("listing staging {}: {error}", self.root.display());
                    tracing::warn!(detail = %problem, "could not list the local backup files");
                    Err(problem)
                }
            })
            .as_deref()
            .map_err(Clone::clone)
    }

    /// The directories under the root. An unlistable root yields none, so a
    /// lookup falls through to the cloud or reports the object missing; the
    /// listing error is logged once.
    pub(crate) fn dirs(&self) -> &[std::path::PathBuf] {
        self.try_dirs().unwrap_or(&[])
    }

    /// Only absence permits a fallback. An unreadable staged object must not
    /// be hidden by a readable sibling or cloud copy.
    pub(crate) fn read_optional(
        &self,
        preferred: Option<&std::path::Path>,
        name: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        if let Some(dir) = preferred {
            if let Some(wire) = read_staged_file_optional(&dir.join(name))? {
                return Ok(Some(wire));
            }
        }
        for dir in self.try_dirs()? {
            if Some(dir.as_path()) != preferred {
                if let Some(wire) = read_staged_file_optional(&dir.join(name))? {
                    return Ok(Some(wire));
                }
            }
        }
        Ok(None)
    }

    /// The first `name` found in `preferred`, then in any sibling directory.
    pub(crate) fn read(&self, preferred: Option<&std::path::Path>, name: &str) -> Option<Vec<u8>> {
        if let Some(wire) = preferred.and_then(|dir| std::fs::read(dir.join(name)).ok()) {
            return Some(wire);
        }
        self.dirs()
            .iter()
            .find_map(|dir| std::fs::read(dir.join(name)).ok())
    }
}

/// A generation manifest's sealed bytes: the staged copy, else the cloud's
/// copy with its optional source header.
/// Both failures are named, so a cloud that refused or could not be reached
/// does not read as a manifest that simply does not exist.
fn read_manifest_wire_pinned(
    staged: &std::path::Path,
    cloud: Option<&cloud::CloudTarget>,
    manifest_object_id: &[u8; 16],
    pin: Option<&cloud::CloudRestorePin>,
) -> Result<(Vec<u8>, Option<String>), (String, String)> {
    let local_problem = match std::fs::read(staged) {
        Ok(wire) => return Ok((wire, None)),
        Err(error) => format!("staged copy {}: {error}", staged.display()),
    };
    let cloud_problem =
        match cloud.map(|cloud| cloud.get_manifest_with_restore_pin(manifest_object_id, pin)) {
            Some(Ok(Some(manifest))) => return Ok(manifest),
            Some(Ok(None)) => "the cloud has no such object".to_string(),
            Some(Err(error)) => format!("cloud read failed: {error:?}"),
            None => "no cloud target is configured".to_string(),
        };
    Err((
        "objects_unavailable".to_string(),
        format!(
            "manifest {} is unavailable ({local_problem}; {cloud_problem})",
            hex16(manifest_object_id)
        ),
    ))
}

/// Open one sealed object under the context its reference and envelope type
/// imply. The type is bound into the AEAD, so an object opened under the wrong
/// type fails here exactly as a corrupted one does.
pub(crate) fn open_object_wire(
    keystore: &keystore::Keystore,
    object: &engram_core::commit::ObjRef,
    object_type: engram_core::envelope::ObjectType,
    wire: &[u8],
) -> Result<Vec<u8>, engram_core::restore::RestoreError> {
    let bmk = keystore.bmk_for_epoch(object.key_epoch).ok_or(
        engram_core::restore::RestoreError::KeyUnavailable(object.key_epoch),
    )?;
    let encoding = engram_core::envelope::Encoding::from_u8(object.encoding_id).ok_or(
        engram_core::restore::RestoreError::ObjectCorrupt(object.object_id),
    )?;
    let ctx = engram_core::envelope::ObjectContext {
        account_id: keystore.account_id,
        keyset_id: keystore.keyset_id,
        object_id: object.object_id,
        object_type,
        key_epoch: object.key_epoch,
        encoding,
    };
    engram_core::envelope::open(&bmk, &ctx, wire)
        .map_err(|_| engram_core::restore::RestoreError::ObjectCorrupt(object.object_id))
}

pub(super) enum ManifestRootReadError {
    Unavailable((String, String)),
    Invalid(&'static str),
    KeyUnavailable,
    Verification(ManifestResolveError),
}

impl ManifestRootReadError {
    fn restore_refusal(self, has_verifier: bool) -> (String, String) {
        match self {
            Self::Unavailable(refusal) => refusal,
            Self::Invalid(message) => ("object_corrupt".into(), message.into()),
            Self::KeyUnavailable => (
                "keystore_corrupt".into(),
                "generation BMK is unavailable".into(),
            ),
            Self::Verification(error) => manifest_root_verification_refusal(error, has_verifier),
        }
    }
}

impl StagingSource {
    pub(crate) fn read_manifest_root(
        &self,
        object_id: [u8; 16],
        commit_hash: [u8; 32],
        expected_key_epoch: Option<u32>,
        verifier: Option<&ManifestVerifier>,
    ) -> Result<(AuthenticatedManifest, u64, Option<BackupSource>), (String, String)> {
        self.read_manifest_root_checked(object_id, commit_hash, expected_key_epoch, verifier)
            .map_err(|error| error.restore_refusal(verifier.is_some()))
    }

    pub(super) fn read_manifest_root_checked(
        &self,
        object_id: [u8; 16],
        commit_hash: [u8; 32],
        expected_key_epoch: Option<u32>,
        verifier: Option<&ManifestVerifier>,
    ) -> Result<(AuthenticatedManifest, u64, Option<BackupSource>), ManifestRootReadError> {
        let (wire, source_header) = read_manifest_wire_pinned(
            &self.staging_dir.join(hex16(&object_id)),
            self.cloud.as_ref(),
            &object_id,
            self.restore_pin.as_ref(),
        )
        .map_err(ManifestRootReadError::Unavailable)?;
        Self::authenticate_manifest_root(
            &self.keystore,
            object_id,
            commit_hash,
            expected_key_epoch,
            verifier,
            (wire, source_header),
        )
    }

    pub(super) fn authenticate_manifest_root(
        ks: &keystore::Keystore,
        object_id: [u8; 16],
        commit_hash: [u8; 32],
        expected_key_epoch: Option<u32>,
        verifier: Option<&ManifestVerifier>,
        (wire, source_header): (Vec<u8>, Option<String>),
    ) -> Result<(AuthenticatedManifest, u64, Option<BackupSource>), ManifestRootReadError> {
        use engram_core::envelope::{self, Encoding, ObjectContext};
        let corrupt = ManifestRootReadError::Invalid;
        let header = envelope::parse_header(&wire)
            .map_err(|_| corrupt("manifest envelope header is invalid"))?;
        if header.object_type != ObjectType::Manifest || header.encoding != Encoding::Zstd {
            return Err(corrupt(
                "manifest envelope has the wrong object type or encoding",
            ));
        }
        let key_epoch = header.key_epoch;
        if expected_key_epoch.is_some_and(|epoch| epoch != key_epoch) {
            return Err(corrupt(
                "manifest epoch does not match its generation record",
            ));
        }
        let bmk = ks
            .bmk_ref_for_epoch(key_epoch)
            .ok_or(ManifestRootReadError::KeyUnavailable)?;
        let ctx = ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id,
            object_type: ObjectType::Manifest,
            key_epoch,
            encoding: Encoding::Zstd,
        };
        let plaintext =
            envelope::open(bmk, &ctx, &wire).map_err(|_| corrupt("manifest failed to open"))?;
        let expected = CommitRef {
            object_id,
            commit_hash,
            key_epoch,
            encoding_id: ctx.encoding as u8,
        };
        let root =
            verify_root_with_available_chain_typed(object_id, &plaintext, &expected, verifier, ks)
                .map_err(ManifestRootReadError::Verification)?;
        let source = verifier.and_then(|_| {
            engram_core::backup_source::open(
                bmk,
                ctx.account_id,
                ctx.keyset_id,
                &root,
                source_header.as_deref(),
            )
        });
        Ok((root, wire.len() as u64, source))
    }

    pub(crate) fn find_manifest_pieces(&self, ids: &[[u8; 16]]) -> Vec<PieceReadResult> {
        use ManifestResolveError::PieceReadUnavailable;
        let plan = ids
            .iter()
            .map(
                |id| match self.job_boundary(id).and_then(|()| self.find_staged(id)) {
                    Ok(None) => ObjectRead::Cloud(id),
                    result => ObjectRead::Ready(result.map_err(PieceReadUnavailable)),
                },
            )
            .collect();
        let results = ordered_cloud_reads(plan, |id| {
            self.job_boundary(id)
                .and_then(|()| self.find_cloud(id))
                .map_err(PieceReadUnavailable)
        });
        if let Some(reads) = &self.job_reads {
            for (id, result) in ids.iter().zip(&results) {
                if matches!(result, Ok(Some(_))) {
                    reads.job.satisfied(*id);
                }
            }
        }
        results
    }

    fn job_boundary(&self, id: &[u8; 16]) -> Result<(), ObjectReadError> {
        self.job_reads
            .as_ref()
            .map_or(Ok(()), |reads| reads.boundary(id))
    }

    /// `Ok(None)` when no source holds the object; local I/O, cloud and pin
    /// failures are read errors naming their source, never evidence that the
    /// object is missing or damaged.
    pub(crate) fn find(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, ObjectReadError> {
        match self.find_staged(object_id)? {
            Some(wire) => Ok(Some(wire)),
            None => self.find_cloud(object_id),
        }
    }

    fn ensure_pinned(&self, object_id: &[u8; 16]) -> Result<(), ObjectReadError> {
        if let Some(pin) = &self.restore_pin {
            // The pin is held cloud-side, so a failed renewal is a cloud read
            // failure even when the object itself is staged locally.
            pin.ensure_valid().map_err(|error| ObjectReadError {
                from: ObjectReadSource::Cloud,
                object_id: *object_id,
                detail: format!("restore pin renewal failed: {error:?}"),
            })?;
        }
        Ok(())
    }

    fn find_staged(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, ObjectReadError> {
        self.ensure_pinned(object_id)?;
        self.staging_root
            .read_optional(Some(&self.staging_dir), &hex16(object_id))
            .map_err(|detail| ObjectReadError {
                from: ObjectReadSource::Local,
                object_id: *object_id,
                detail,
            })
    }

    fn find_cloud(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, ObjectReadError> {
        let Some(cloud) = self.cloud.as_ref() else {
            if self.cloud_holds_objects {
                return Err(ObjectReadError {
                    from: ObjectReadSource::Cloud,
                    object_id: *object_id,
                    detail: "uploaded backup data is kept only in the cloud, which can't be \
                             reached or isn't set up on this computer"
                        .into(),
                });
            }
            return Ok(None);
        };
        // Cloud fallback — authenticated encryption (AEAD) open below
        // verifies integrity, so a malicious or corrupt response cannot
        // slip past it: the object key binds account, keyset, object id and type.
        match cloud.get_object_with_restore_pin(
            object_id,
            self.restore_pin.as_ref(),
            cloud::object_read_metrics::ObjectReadCaller::Restore,
        ) {
            Ok(Some(wire)) => Ok(Some(wire)),
            Ok(None) => {
                if let Ok(mut missing) = self.missing_cloud_objects.lock() {
                    missing.insert(*object_id);
                }
                Ok(None)
            }
            Err(error) => Err(ObjectReadError {
                from: ObjectReadSource::Cloud,
                object_id: *object_id,
                detail: format!("cloud read failed: {error:?}"),
            }),
        }
    }
}

/// The optional `device` selector of an op that addresses a generation.
///
/// Generation numbers are counted per device, so every device on an account
/// has its own generation 1. A generation number therefore means nothing until
/// the device is fixed: `None` (selector omitted) means this device, and a
/// selector that is present but not a 32-character hex pseudonym is refused
/// rather than ignored, because ignoring it would silently pick this device.
pub(crate) fn requested_generation_device(
    params: &serde_json::Value,
) -> Result<Option<[u8; 16]>, (String, String)> {
    match params.get("device") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => value.as_str().and_then(hex_to_16).map(Some).ok_or((
            "invalid_params".to_string(),
            "device must be 32 lowercase hexadecimal characters".to_string(),
        )),
    }
}

/// Refuse an op that can only read this device's own generation ledger when
/// the caller named a different device.
///
/// The local `generations` table records only the generations this device
/// captured and has no device column, so its row N is this device's
/// generation N. Answering a request for another device's generation N from
/// it would hand back the wrong backup while reporting success.
pub(crate) fn refuse_other_device_generation(
    params: &serde_json::Value,
    this_device: &[u8; 16],
    op: &str,
    generation: Option<u64>,
) -> Result<(), (String, String)> {
    match requested_generation_device(params)? {
        Some(device) if device != *this_device => Err((
            "device_not_local".to_string(),
            format!(
                "{op} reads only this device's generations; generation {} of device {} \
                 cannot be served here",
                generation.map_or_else(|| "latest".to_string(), |seq| seq.to_string()),
                hex16(&device),
            ),
        )),
        _ => Ok(()),
    }
}

pub(crate) fn parse_restore_paths(
    params: &serde_json::Value,
) -> Result<Option<Vec<String>>, (String, String)> {
    let Some(value) = params.get("paths") else {
        return Ok(None);
    };
    let paths = value.as_array().ok_or((
        "invalid_request".to_string(),
        "paths must be an array of strings".to_string(),
    ))?;
    paths
        .iter()
        .map(|path| {
            path.as_str().map(ToOwned::to_owned).ok_or((
                "invalid_request".to_string(),
                "paths must be an array of strings".to_string(),
            ))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// The entry that a restore is limited to.
pub(crate) fn requested_entry(
    params: &serde_json::Value,
) -> Result<Option<&str>, (String, String)> {
    match params.get("entry") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(entry) => entry.as_str().map(Some).ok_or((
            "invalid_request".to_string(),
            "entry must be a string".to_string(),
        )),
    }
}

#[cfg(test)]
pub(crate) fn select_restore_entries(
    entries: Vec<engram_core::commit::Entry>,
    requested_paths: Option<&[String]>,
    entry_filter: Option<&str>,
) -> Result<Vec<engram_core::commit::Entry>, (String, String)> {
    let selected = super::selection::RestoreSelection::resolve(
        entries.iter().map(|entry| entry.entry_id.clone()),
        requested_paths,
        entry_filter,
    )?
    .entry_ids();
    Ok(entries
        .into_iter()
        .filter(|entry| selected.contains(&entry.entry_id))
        .collect())
}

pub(crate) fn echo_restore_paths(
    mut result: serde_json::Value,
    requested_paths: Option<&[String]>,
) -> serde_json::Value {
    if let Some(paths) = requested_paths {
        result["paths"] = json!(paths);
    }
    result
}

impl engram_core::restore::ChunkSource for StagingSource {
    fn fetch(&self, object: &ObjRef, object_type: ObjectType) -> Result<Vec<u8>, RestoreError> {
        let read = || {
            if let Some(reads) = &self.job_reads {
                return reads.fetch(self, object, object_type);
            }
            let wire = self.find(&object.object_id);
            self.open_fetched(object, object_type, wire)
        };
        let Some(repeated) = &self.repeated else {
            return read();
        };
        let may_reuse = || {
            self.job_boundary(&object.object_id)
                .and_then(|()| self.ensure_pinned(&object.object_id))
                .map_err(RestoreError::ObjectReadUnavailable)
        };
        repeated.fetch(object, object_type, may_reuse, read)
    }

    fn read_ahead_width(&self) -> usize {
        if self.cloud.is_some() {
            CLOUD_OBJECT_READS
        } else {
            1
        }
    }

    fn fetch_batch(&self, objects: &[(ObjRef, ObjectType)]) -> Vec<Result<Vec<u8>, RestoreError>> {
        if self.job_reads.is_some() {
            return ordered_cloud_reads(
                objects.iter().map(ObjectRead::Cloud).collect(),
                |(object, kind)| self.fetch(object, *kind),
            );
        }
        let plan = objects
            .iter()
            .map(|(object, kind)| match self.find_staged(&object.object_id) {
                Ok(None) => ObjectRead::Cloud((object, *kind)),
                read => ObjectRead::Ready(self.open_fetched(object, *kind, read)),
            })
            .collect();
        ordered_cloud_reads(plan, |(object, kind)| {
            self.open_fetched(object, kind, self.find_cloud(&object.object_id))
        })
    }

    fn ordered_reads(&self) -> Option<Box<dyn engram_core::restore::OrderedReads>> {
        let source = Arc::new(self.clone());
        Some(Box::new(rolling::PoolReads::new(
            self.read_ahead_width(),
            Arc::new(move |object: &ObjRef, kind| source.fetch(object, kind)),
        )))
    }

    fn fetch_for_writer(
        &self,
        objects: &[(ObjRef, ObjectType)],
        consume: &mut engram_core::restore::ObjectConsumer<'_>,
    ) -> Result<(), RestoreError> {
        rolling::read_while_consuming(
            objects.len(),
            self.read_ahead_width(),
            |index| {
                let (object, kind) = &objects[index];
                self.fetch(object, *kind)
            },
            consume,
        )
    }
}

impl StagingSource {
    /// A read failure stays a read failure: `ObjectReadUnavailable` names its
    /// source, so a transport outage is not reported as a damaged backup.
    /// An object no source holds is missing from the backup, which restore
    /// reports with the corruption verdict as before.
    fn open_fetched(
        &self,
        object: &ObjRef,
        kind: ObjectType,
        wire: Result<Option<Vec<u8>>, ObjectReadError>,
    ) -> Result<Vec<u8>, RestoreError> {
        let wire = wire
            .map_err(RestoreError::ObjectReadUnavailable)?
            .ok_or(RestoreError::ObjectCorrupt(object.object_id))?;
        open_object_wire(&self.keystore, object, kind, &wire)
    }
}

/// One verified control chain, folded once into the historical roster at every
/// control head, so any number of manifests can be authorized against it
/// without verifying the chain again for each one.
pub(crate) type ManifestVerifier = engram_core::commit::ManifestVerifier;

/// Build the manifest verifier for a chain that `decode_verified_chain` has
/// already accepted.
pub(crate) fn manifest_verifier(
    chain: &[engram_core::control::ControlRecord],
) -> Result<ManifestVerifier, (String, String)> {
    ManifestVerifier::new(chain).map_err(|error| ("chain_invalid".into(), format!("{error:?}")))
}

/// Fetch, verify and index the account's control chain. `None` without a
/// cloud target.
pub(crate) fn fetch_manifest_verifier(
    target: Option<&cloud::CloudTarget>,
    account_id: &[u8; 16],
) -> Result<Option<ManifestVerifier>, (String, String)> {
    target
        .map(|target| {
            let wires = target
                .get_chain(account_id, 0)
                .map_err(crate::generation_deletions::cloud_read_error)?;
            manifest_verifier(&decode_verified_chain(&wires)?)
        })
        .transpose()
}

/// The manifest verifier for a read that local staging can serve by itself:
/// a local-source verify, or a restore of a generation this device still has
/// staged. A configured cloud that cannot be reached does not fail the read;
/// it continues offline against the current roster, where a signer outside
/// that roster is refused as `authorization_unavailable_offline` rather than
/// accepted. A chain that was read and does not verify is never tolerated:
/// that is evidence of tampering, not of an outage.
pub(crate) fn manifest_verifier_for_local_read(
    target: Option<&cloud::CloudTarget>,
    account_id: &[u8; 16],
    context: &str,
) -> Result<Option<ManifestVerifier>, (String, String)> {
    match fetch_manifest_verifier(target, account_id) {
        Err((code, detail))
            if matches!(
                code.as_str(),
                "cloud_unreachable" | crate::https::CERTIFICATE_UNVERIFIED_CODE
            ) =>
        {
            tracing::warn!(
                operation = context,
                detail = %detail,
                "the account's signed history could not be read; checking the backup with the \
                computers known here instead"
            );
            Ok(None)
        }
        other => other,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RestoreOrigin {
    pub(crate) author: [u8; 16],
    pub(crate) this_machine: Option<bool>,
}

impl RestoreOrigin {
    pub(super) fn restored_module(self, entry_id: &str) -> Option<&str> {
        // The signer of an unresolved origin isn't proven.
        self.this_machine?;
        let (module, _) = entry_id.split_once('/')?;
        (module != "repo").then_some(module)
    }

    pub(crate) fn json(self) -> serde_json::Value {
        json!({
            "author": hex16(&self.author),
            "thisMachine": self.this_machine,
        })
    }

    pub(crate) fn warning(self) -> Option<serde_json::Value> {
        match self.this_machine {
            Some(true) => None,
            Some(false) => Some(json!({
                "code": RESTORE_FROM_ANOTHER_MACHINE,
                "author": hex16(&self.author),
            })),
            None => Some(json!({
                "code": RESTORE_ORIGIN_UNKNOWN,
                "author": hex16(&self.author),
            })),
        }
    }
}

/// Resolve the manifest signer's roster pseudonym without comparing device
/// keys to identify this machine. When the verified historical chain is
/// available it is authoritative; offline reads use the pseudonym bindings
/// persisted in the enrolled keystore.
pub(crate) fn restore_origin(
    commit: &engram_core::commit::SignedCommit,
    commit_hash: &[u8; 32],
    verifier: Option<&ManifestVerifier>,
    keystore: &keystore::Keystore,
) -> RestoreOrigin {
    let resolved_author = match verifier {
        Some(verifier) => verifier.signer_pseudonym(commit, commit_hash),
        None => {
            let signature = ed25519_dalek::Signature::from_bytes(&commit.sig);
            let own_key = ed25519_dalek::SigningKey::from_bytes(&keystore.device_seed)
                .verifying_key()
                .to_bytes();
            keystore
                .roster_devices
                .iter()
                .copied()
                .chain(std::iter::once((own_key, keystore.device_pseudonym)))
                .find_map(|(key_bytes, pseudonym)| {
                    let key = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes).ok()?;
                    key.verify_strict(commit_hash, &signature)
                        .ok()
                        .map(|()| pseudonym)
                })
        }
    };
    let author = resolved_author.unwrap_or(commit.header.writer_device_id);
    RestoreOrigin {
        author,
        this_machine: resolved_author.map(|author| author == keystore.device_pseudonym),
    }
}

/// Which modules' data a restore brings back, and whose backup it comes from.
pub(crate) struct RestoredData {
    author: [u8; 16],
    modules: std::collections::BTreeSet<String>,
}

impl RestoredData {
    pub(crate) fn of(origin: RestoreOrigin, entries: &[engram_core::commit::Entry]) -> Self {
        let modules = entries
            .iter()
            .filter_map(|entry| origin.restored_module(&entry.entry_id))
            .map(str::to_owned)
            .collect();
        Self {
            author: origin.author,
            modules,
        }
    }

    /// Remember it, so that the module may go on with the conversations of the
    /// computer that made the backup. Only a restore that succeeded may do that: after
    /// any other one the module has none of that computer's data.
    ///
    /// Where the data went doesn't matter. The data of a module is always
    /// restored into a folder first and put in place later.
    pub(crate) fn remember(
        &self,
        store: &engram_store::EngramStore,
    ) -> Result<(), (String, String)> {
        store
            .record_restored_author(self.modules.iter().map(String::as_str), self.author)
            .map_err(|error| {
                (
                    "restore_journal_failed".into(),
                    format!(
                        "the data was restored, but Engram couldn't save which computer's backup \
                         it comes from: {error}"
                    ),
                )
            })
    }
}

pub(crate) fn restore_origin_warnings(origin: RestoreOrigin) -> Vec<serde_json::Value> {
    origin.warning().into_iter().collect()
}

const RESTORE_FROM_ANOTHER_MACHINE: &str = "restore_from_another_machine";
const RESTORE_ORIGIN_UNKNOWN: &str = "restore_origin_unknown";

/// Enrich the known-other-machine warning only, without changing the result
/// that jobs save or return from cancel.
pub(crate) fn with_restore_origin_causes(result: &serde_json::Value) -> Option<serde_json::Value> {
    use engram_module::causes::{entry, Observations};

    let mut enriched = None;
    for (index, warning) in result.get("warnings")?.as_array()?.iter().enumerate() {
        if warning.get("code").and_then(serde_json::Value::as_str)
            == Some(RESTORE_FROM_ANOTHER_MACHINE)
        {
            let cause = entry(
                Some(RESTORE_FROM_ANOTHER_MACHINE),
                None,
                Observations::default(),
                None,
            )?;
            let reply = enriched.get_or_insert_with(|| result.clone());
            reply["warnings"][index]["causes"] = json!([cause]);
        }
    }
    enriched
}

pub(crate) fn with_restore_result_causes(result: &serde_json::Value) -> Option<serde_json::Value> {
    let mut enriched = with_restore_origin_causes(result);
    super::damaged::add_restored_causes(result, &mut enriched);
    enriched
}

pub(crate) fn log_restore_origin(
    origin: RestoreOrigin,
    operation: &str,
    entries: &[engram_core::commit::Entry],
) {
    if origin.this_machine == Some(true) {
        return;
    }
    let selected = entries
        .iter()
        .map(|entry| entry.entry_id.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if origin.this_machine == Some(false) {
        tracing::info!(
            operation,
            device_id = %hex16(&origin.author),
            detail = %selected,
            "reading a backup of another computer"
        );
    } else {
        tracing::info!(
            operation,
            device_id = %hex16(&origin.author),
            detail = %selected,
            "reading a backup, but it is not known which computer made it"
        );
    }
}

/// A manifest verifier fetched at most once, however many manifests a sweep
/// verifies through it. A failed fetch is remembered too, so a sweep does not
/// retry an unreachable cloud once per manifest.
pub(crate) type VerifierCell =
    std::cell::OnceCell<Result<Option<ManifestVerifier>, (String, String)>>;

pub(crate) fn cached_verifier(
    cell: &VerifierCell,
    fetch: impl FnOnce() -> Result<Option<ManifestVerifier>, (String, String)>,
) -> Result<Option<&ManifestVerifier>, (String, String)> {
    match cell.get_or_init(fetch) {
        Ok(verifier) => Ok(verifier.as_ref()),
        Err(error) => Err(error.clone()),
    }
}

/// Authenticate a manifest this account published, named by the CommitRef its
/// ledger row or publication head records. The current roster and this
/// device's own key are tried first, because that needs no network and covers
/// every manifest signed since the last device key change. A signer outside
/// them (a manifest signed before this device's key rotated, or by a device
/// since revoked) is checked against the verified control chain at the
/// manifest's own control head, which `verifier` supplies only in that case.
/// The CommitRef a local generation row names for its manifest. Every
/// generation manifest is sealed zstd.
pub(crate) fn generation_commit_ref(
    row: &engram_store::GenerationRow,
) -> engram_core::commit::CommitRef {
    engram_core::commit::CommitRef {
        object_id: row.manifest_object_id,
        commit_hash: row.commit_hash,
        key_epoch: row.key_epoch,
        encoding_id: engram_core::envelope::Encoding::Zstd as u8,
    }
}
