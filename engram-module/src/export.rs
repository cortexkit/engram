//! Generation export (`engram.export_generation`).
//!
//! The export is a self-contained ciphertext object directory that holds no
//! key. Beside the objects it carries the enrollment's secret-free state (whose
//! recovery wrapper holds the generation's BMK), a record naming the
//! generation, and, when the generation's signer has left the roster, the
//! control-chain records that authorize it. [`open_export`] restores from
//! those files plus the recovery code that opens the exported wrapper. Cloud
//! reads use the already-minted worker token; the account JWT is never the
//! authority for object recovery.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use engram_core::account::RecoveryInput;
use engram_core::commit::{DataRef, ObjRef};
use engram_core::envelope::ObjectType;

use crate::{backup_app::jobs::Job, cloud, hex16, hex_bytes as hex, keystore};

/// The enrollment's secret-free state, as `keystore.json` stores it.
const KEYSTORE_EXPORT_NAME: &str = "keystore.json";
const MANIFEST_SHA256_RECORD: &str = "manifest.sha256";
/// The generation's ledger identity, which restore needs to authenticate the
/// manifest once the ledger is gone.
const GENERATION_EXPORT_NAME: &str = "generation.json";
/// The control chain that authorized a signer missing from the exported
/// roster, as a JSON array of hex record wires. Absent when the roster sufficed.
const CONTROL_CHAIN_EXPORT_NAME: &str = "control-chain.json";

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
pub struct ExportResult {
    pub objects: u64,
    pub bytes: u64,
    pub missing: Vec<String>,
    /// How many of `missing` the cloud failed to serve. That is an outage,
    /// not evidence that the backup lacks them.
    #[serde(skip)]
    pub unreadable: u64,
    /// Objects that the export left out without asking the cloud for them, because
    /// it had stopped answering. Nothing is known about them, so they aren't in
    /// `missing`.
    #[serde(skip)]
    pub not_asked: u64,
    #[serde(rename = "wrapperEpoch")]
    pub wrapper_epoch: u32,
    #[serde(rename = "wrapperSource")]
    pub wrapper_source: WrapperSource,
}

#[derive(Debug, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum WrapperSource {
    Cloud,
    LocalFallback,
}

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("export was cancelled")]
    Cancelled,
    #[error("generation {0} is not present in the local ledger")]
    GenerationNotFound(u64),
    #[error("export directory must be outside module staging")]
    InsideStaging,
    #[error("export directory already exists: {0}")]
    DirectoryExists(PathBuf),
    #[error("export I/O at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("manifest for generation {generation} is unavailable locally and from the worker")]
    ManifestMissing { generation: u64 },
    #[error("fetching manifest for generation {generation}: {error:?}")]
    ManifestFetch {
        generation: u64,
        error: cloud::CloudError,
    },
    #[error("manifest for generation {generation} is invalid: {detail}")]
    ManifestInvalid { generation: u64, detail: String },
    #[error(
        "generation {generation} could not be read, which doesn't mean it is damaged: {detail}"
    )]
    ReadUnavailable { generation: u64, detail: String },
    #[error("no recovery wrapper can open generation {generation}: {detail}")]
    WrapperUnavailable { generation: u64, detail: String },
}

fn io(path: impl Into<PathBuf>, source: std::io::Error) -> ExportError {
    ExportError::Io {
        path: path.into(),
        source,
    }
}

/// Cloud reads an export falls back to when an object is not in local staging.
pub trait CloudObjectReader: Sync {
    fn get_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError>;

    /// The account's control chain names its current recovery wrapper and
    /// authorizes historical manifest signers. `Ok(None)` means no chain
    /// can be read from this source.
    fn control_chain(
        &self,
        _account_id: &[u8; 16],
    ) -> Result<Option<Vec<Vec<u8>>>, cloud::CloudError> {
        Ok(None)
    }

    /// The recovery wrapper stored at `locator`. `Ok(None)` means the
    /// requested wrapper is absent.
    fn get_wrapper(&self, _locator: &[u8; 32]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
        Ok(None)
    }
}

impl CloudObjectReader for cloud::CloudTarget {
    fn get_wrapper(&self, locator: &[u8; 32]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
        cloud::CloudTarget::get_wrapper(self, locator)
    }

    fn get_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
        cloud::CloudTarget::get_object(
            self,
            object_id,
            cloud::object_read_metrics::ObjectReadCaller::Export,
        )
    }

    fn control_chain(
        &self,
        account_id: &[u8; 16],
    ) -> Result<Option<Vec<Vec<u8>>>, cloud::CloudError> {
        self.get_chain(account_id, 0).map(Some)
    }
}

/// Export one generation's manifest-derived object closure.
///
/// The manifest root and, for a pieced root, every index piece are included
/// in `objects` and `bytes`, so a complete export has one file per object
/// needed to locate and restore the generation. Payload fetch failures are
/// accumulated in `missing`. The root and every piece must be available,
/// because no honest closure can be reported without decoding them: a piece
/// the loader cannot supply fails the export as `ManifestInvalid`.
/// PageDb maps have the same requirement: every predecessor and split chunk
/// must resolve before the slabs needed by the database can be enumerated.
pub fn export_generation(
    store: &engram_store::EngramStore,
    keystore_file: &keystore::KeystoreFile,
    keystore: &keystore::Keystore,
    target: &impl CloudObjectReader,
    generation_seq: u64,
    dir: &Path,
) -> Result<ExportResult, ExportError> {
    export_generation_inner(
        store,
        keystore_file,
        keystore,
        target,
        generation_seq,
        dir,
        None,
    )
}

pub(crate) fn validate_destination(
    keystore_file: &keystore::KeystoreFile,
    dir: &Path,
) -> Result<(), ExportError> {
    if resolves_inside(dir, &keystore_file.data_dir().join("staging")) {
        return Err(ExportError::InsideStaging);
    }
    if dir.exists() {
        return Err(ExportError::DirectoryExists(dir.to_path_buf()));
    }
    Ok(())
}

fn export_boundary(job: Option<&Job>) -> Result<(), ExportError> {
    if job.is_some_and(Job::cancelled) {
        return Err(ExportError::Cancelled);
    }
    Ok(())
}

pub(crate) fn export_generation_inner(
    store: &engram_store::EngramStore,
    keystore_file: &keystore::KeystoreFile,
    keystore: &keystore::Keystore,
    target: &impl CloudObjectReader,
    generation_seq: u64,
    dir: &Path,
    job: Option<&Job>,
) -> Result<ExportResult, ExportError> {
    export_boundary(job)?;
    let generation = store
        .generation(Some(generation_seq))
        .map_err(|error| {
            io(
                "generation ledger",
                std::io::Error::other(error.to_string()),
            )
        })?
        .ok_or(ExportError::GenerationNotFound(generation_seq))?;
    let staging_root = keystore_file.data_dir().join("staging");
    if resolves_inside(dir, &staging_root) {
        return Err(ExportError::InsideStaging);
    }
    let wrapper = export_wrapper(keystore, target, &generation)?;
    export_boundary(job)?;
    let directories_to_flush = create_private_directory(dir)?;
    let mut unfinished = UnfinishedExport {
        dir: Some(dir),
        job,
    };

    let staging_dir = staging_root.join(hex16(&generation.pub_id));
    let manifest_name = hex16(&generation.manifest_object_id);
    let manifest_path = staging_dir.join(&manifest_name);
    let manifest_wire = match fs::read(&manifest_path) {
        Ok(wire) => wire,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => target
            .get_object(&generation.manifest_object_id)
            .map_err(|error| ExportError::ManifestFetch {
                generation: generation_seq,
                error,
            })?
            .ok_or(ExportError::ManifestMissing {
                generation: generation_seq,
            })?,
        Err(error) => return Err(io(manifest_path, error)),
    };
    // Export must reach any retained generation, including one signed by a
    // device since revoked or rotated away, so it authorizes the signer the
    // way restore does: current roster first, then the historical chain.
    // Pieced roots load every entry through the core loader; the loader's
    // verified piece wires are written below alongside the payloads. The chain
    // records that authorized a signer outside the roster are kept for the
    // export, so restore can authorize it the same way.
    let mut authorizing_chain = None;
    let loaded = {
        let bmk = keystore
            .bmk_ref_for_epoch(generation.key_epoch)
            .ok_or_else(|| ExportError::ManifestInvalid {
                generation: generation_seq,
                detail: "generation key epoch is unavailable".to_string(),
            })?;
        let context = engram_core::envelope::ObjectContext {
            account_id: keystore.account_id,
            keyset_id: keystore.keyset_id,
            object_id: generation.manifest_object_id,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: generation.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let plaintext =
            engram_core::envelope::open(bmk, &context, &manifest_wire).map_err(|_| {
                ExportError::ManifestInvalid {
                    generation: generation_seq,
                    detail: "manifest failed to open".to_string(),
                }
            })?;
        let expected = engram_core::commit::CommitRef {
            object_id: generation.manifest_object_id,
            commit_hash: generation.commit_hash,
            key_epoch: generation.key_epoch,
            encoding_id: engram_core::envelope::Encoding::Zstd as u8,
        };
        let own_key = ed25519_dalek::SigningKey::from_bytes(&keystore.device_seed);
        let mut roster_keys = vec![own_key.verifying_key()];
        roster_keys.extend(
            keystore
                .roster_devices
                .iter()
                .filter_map(|(key, _)| ed25519_dalek::VerifyingKey::from_bytes(key).ok()),
        );
        let authenticated = match engram_core::commit::verify_manifest_root_object(
            generation.manifest_object_id,
            &plaintext,
            &expected,
            None,
            &roster_keys,
        ) {
            Ok(authenticated) => authenticated,
            Err(engram_core::commit::ManifestResolveError::UnauthorizedSignature)
            | Err(engram_core::commit::ManifestResolveError::ControlHeadNotFound) => {
                let wires = target
                    .control_chain(&keystore.account_id)
                    .map_err(|error| ExportError::ManifestInvalid {
                        generation: generation_seq,
                        detail: format!("reading the control chain: {error:?}"),
                    })?;
                let Some(wires) = wires else {
                    return Err(ExportError::ManifestInvalid {
                        generation: generation_seq,
                        detail: "manifest signer is not in the current roster".to_string(),
                    });
                };
                let (chain, _) =
                    verified_chain(&wires).map_err(|detail| ExportError::ManifestInvalid {
                        generation: generation_seq,
                        detail,
                    })?;
                authorizing_chain = Some(wires);
                let verifier =
                    engram_core::commit::ManifestVerifier::new(&chain).map_err(|error| {
                        ExportError::ManifestInvalid {
                            generation: generation_seq,
                            detail: format!("chain_invalid: {error:?}"),
                        }
                    })?;
                verifier
                    .verify_root_object(generation.manifest_object_id, &plaintext, &expected, None)
                    .map_err(|error| ExportError::ManifestInvalid {
                        generation: generation_seq,
                        detail: format!("manifest resolver: {error}"),
                    })?
            }
            Err(error) => {
                return Err(ExportError::ManifestInvalid {
                    generation: generation_seq,
                    detail: format!("manifest resolver: {error}"),
                })
            }
        };
        let piece_keys = engram_core::commit::PieceKeys::from_bmks(
            keystore.account_id,
            keystore.keyset_id,
            &keystore.bmks,
        );
        use crate::restore_runtime::source::{ordered_cloud_reads, ObjectRead, CLOUD_OBJECT_READS};
        use engram_core::commit::ManifestResolveError::PieceFetchFailed;
        engram_core::commit::load_entries_batched(
            authenticated,
            &piece_keys,
            |ids| {
                let plan = ids
                    .iter()
                    .map(|object_id| {
                        if let Err(error) = export_boundary(job) {
                            return ObjectRead::Ready(Err(PieceFetchFailed(error.to_string())));
                        }
                        let path = staging_dir.join(hex16(object_id));
                        match fs::read(&path) {
                            Ok(wire) => ObjectRead::Ready(Ok(Some(wire))),
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                ObjectRead::Cloud(object_id)
                            }
                            Err(error) => ObjectRead::Ready(Err(PieceFetchFailed(format!(
                                "staged read failed for {}: {error}",
                                path.display()
                            )))),
                        }
                    })
                    .collect();
                ordered_cloud_reads(plan, |id| {
                    export_boundary(job).map_err(|error| PieceFetchFailed(error.to_string()))?;
                    target
                        .get_object(id)
                        .map_err(|error| PieceFetchFailed(format!("cloud read failed: {error:?}")))
                })
            },
            engram_core::commit::Selection::All,
            engram_core::commit::PieceLoadOptions {
                width: CLOUD_OBJECT_READS,
                keep_piece_wires: true,
            },
        )
        .map_err(|error| ExportError::ManifestInvalid {
            generation: generation_seq,
            detail: format!("loading entries: {error}"),
        })?
    };
    let entries = loaded.entries;

    // The ledger retains closure counts, not object ids, and a published
    // generation's staging journal may have been swept. Resolve PageDb support
    // exactly as restore does: the tip alone does not name its slabs or all
    // predecessor and split map objects.
    let mut closure = BTreeMap::new();
    let mut include = |object: ObjRef, object_type: ObjectType| {
        if let Some(previous) = closure.insert(object.object_id, (object.clone(), object_type)) {
            if previous != (object.clone(), object_type) {
                return Err(ExportError::ManifestInvalid {
                    generation: generation_seq,
                    detail: format!("conflicting references for {}", hex16(&object.object_id)),
                });
            }
        }
        Ok(())
    };
    let source = ExportSource {
        dir: &staging_dir,
        keystore,
        target,
        job,
        unreadable: Default::default(),
        not_asked: Default::default(),
        maps: ExportedMaps {
            dir: Some(dir),
            written: Default::default(),
        },
    };
    for entry in entries {
        for item in entry.items {
            export_boundary(job)?;
            if let Some(tip) = engram_core::restore::page_map_tip(&item) {
                let map = engram_core::restore::fetch_page_map(&source, tip).map_err(|error| {
                    let generation = generation_seq;
                    let detail = format!("resolving page map for {}: {error:?}", entry.entry_id);
                    match error {
                        engram_core::restore::RestoreError::ObjectReadUnavailable(_) => {
                            ExportError::ReadUnavailable { generation, detail }
                        }
                        _ => ExportError::ManifestInvalid { generation, detail },
                    }
                })?;
                for object in map.map_objects {
                    include(object, ObjectType::PageMap)?;
                }
                for slab in map.rows.values().filter_map(|row| row.slab.as_ref()) {
                    include(slab.to_obj_ref(), ObjectType::Slab)?;
                }
                continue;
            }
            for data in item.data {
                match data {
                    DataRef::Whole { obj } => include(obj, ObjectType::Chunk)?,
                    DataRef::Slice { slab, .. } => include(slab, ObjectType::Slab)?,
                }
            }
        }
    }

    if let Some(job) = job {
        let mut plan: BTreeMap<_, _> = closure
            .values()
            .map(|(object, _)| (object.object_id, object.wire_len))
            .collect();
        plan.insert(generation.manifest_object_id, manifest_wire.len() as u64);
        job.satisfied(generation.manifest_object_id);
        for (id, wire) in &loaded.piece_wires {
            plan.insert(*id, wire.len() as u64);
            job.satisfied(*id);
        }
        job.plan(plan);
    }

    // The manifest is already in hand; write it directly instead of fetching
    // or copying it again with the payloads.
    write_new_file(&dir.join(&manifest_name), &manifest_wire)?;
    // Every piece's verified wire goes next to the root, one file per object
    // id, and counts in objects and bytes like any payload.
    let mut piece_objects: u64 = 0;
    let mut piece_bytes: u64 = 0;
    for (object_id, wire) in &loaded.piece_wires {
        export_boundary(job)?;
        let name = super::hex16(object_id);
        write_new_file(&dir.join(&name), wire)?;
        piece_objects += 1;
        piece_bytes = piece_bytes.saturating_add(wire.len() as u64);
    }
    let payloads = closure.into_values().collect::<Vec<_>>();
    let copied = copy_payloads(&payloads, &source, dir)?;
    export_boundary(job)?;

    // The state written is that of the keystore that just opened the
    // manifest, so the export can never pair this closure with a keystore
    // file that changed on disk since (a rotation, a re-enrollment). It holds
    // no key: its wrapper, opened with the recovery code, supplies the BMKs.
    let mut state = keystore.persisted();
    state.wrapper_locator = wrapper.locator;
    state.wrapper_wire = wrapper.wire;
    write_json_file(dir, KEYSTORE_EXPORT_NAME, &state)?;
    write_json_file(
        dir,
        GENERATION_EXPORT_NAME,
        &GenerationRecord {
            generation_seq,
            manifest_object_id: hex16(&generation.manifest_object_id),
            commit_hash: hex(&generation.commit_hash),
            key_epoch: generation.key_epoch,
        },
    )?;
    if let Some(wires) = authorizing_chain {
        let hex_wires = wires.iter().map(|wire| hex(wire)).collect::<Vec<_>>();
        write_json_file(dir, CONTROL_CHAIN_EXPORT_NAME, &hex_wires)?;
    }

    let digest = sha256(&manifest_wire);
    let record = format!("{}  {}\n", hex(&digest), manifest_name);
    write_new_file(&dir.join(MANIFEST_SHA256_RECORD), record.as_bytes())?;
    confirm_export_directory(&directories_to_flush)?;

    if job.is_some_and(|job| !job.seal_export()) {
        return Err(ExportError::Cancelled);
    }

    unfinished.dir = None;
    let unreadable = source.unreadable().len() as u64;
    let not_asked = source.not_asked().len() as u64;
    Ok(ExportResult {
        objects: copied.objects + piece_objects + 1,
        bytes: copied
            .bytes
            .saturating_add(piece_bytes)
            .saturating_add(manifest_wire.len() as u64),
        missing: copied.missing,
        unreadable,
        not_asked,
        wrapper_epoch: wrapper.epoch,
        wrapper_source: wrapper.source,
    })
}

/// `generation.json`: the ledger row's identity of the exported generation.
#[derive(serde::Serialize, serde::Deserialize)]
struct GenerationRecord {
    generation_seq: u64,
    manifest_object_id: String,
    commit_hash: String,
    key_epoch: u32,
}

fn write_json_file(
    dir: &Path,
    name: &str,
    value: &impl serde::Serialize,
) -> Result<(), ExportError> {
    let path = dir.join(name);
    let body = serde_json::to_vec_pretty(value)
        .map_err(|error| io(&path, std::io::Error::other(error.to_string())))?;
    write_new_file(&path, &body)
}

/// Decode and verify a control chain fetched or exported as record wires.
fn verified_chain(
    wires: &[Vec<u8>],
) -> Result<
    (
        Vec<engram_core::control::ControlRecord>,
        engram_core::control::RosterState,
    ),
    String,
> {
    let chain = wires
        .iter()
        .map(|wire| engram_core::control::record_from_bytes(wire))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| "undecodable control record".to_string())?;
    let roster = engram_core::control::verify_chain(&chain)
        .map_err(|error| format!("chain_invalid: {error:?}"))?;
    Ok((chain, roster))
}

struct ExportWrapper {
    locator: [u8; 32],
    wire: Vec<u8>,
    epoch: u32,
    source: WrapperSource,
}

pub(crate) fn wrapper_cloud_unavailable(error: &cloud::CloudError) -> bool {
    matches!(
        error,
        cloud::CloudError::Unanswered(_)
            | cloud::CloudError::Http(_)
            | cloud::CloudError::UploadTransport { .. }
            | cloud::CloudError::Rejected(408 | 429 | 500..=599, _)
    )
}

/// Each rotation carries earlier backup keys forward, so an older generation
/// can use today's recovery copy. Prefer the one the chain names over the
/// cached copy, which may have been sealed under a different credential.
fn export_wrapper(
    keystore: &keystore::Keystore,
    target: &impl CloudObjectReader,
    generation: &engram_store::GenerationRow,
) -> Result<ExportWrapper, ExportError> {
    let epoch = generation.key_epoch;
    let refuse = |detail: String| ExportError::WrapperUnavailable {
        generation: generation.device_seq,
        detail,
    };
    let epoch_of = |wire: &[u8]| {
        engram_core::wrapper::parse_wrapper_frame(wire)
            .ok()
            .map(|frame| frame.wrapper_epoch)
    };
    let fallback = |reason| match epoch_of(&keystore.wrapper_wire) {
        Some(sealed) if sealed >= epoch => Ok(ExportWrapper {
            locator: keystore.wrapper_locator,
            wire: keystore.wrapper_wire.clone(),
            epoch: sealed,
            source: WrapperSource::LocalFallback,
        }),
        _ => Err(refuse(format!(
            "{reason}; the local wrapper does not reach key epoch {epoch}"
        ))),
    };
    let wires = match target.control_chain(&keystore.account_id) {
        Ok(Some(wires)) => wires,
        Ok(None) => return fallback("no control chain is available".into()),
        Err(error) if wrapper_cloud_unavailable(&error) => {
            return fallback(format!("reading the control chain: {error:?}"));
        }
        Err(error) => return Err(refuse(format!("reading the control chain: {error:?}"))),
    };
    let (chain, roster) = verified_chain(&wires).map_err(refuse)?;
    if roster.account_id != keystore.account_id || roster.keyset_id != keystore.keyset_id {
        return Err(refuse(
            "the control chain belongs to another account".to_string(),
        ));
    }
    let hashes: Vec<_> = chain
        .iter()
        .map(engram_core::control::record_hash)
        .collect();
    crate::enrollment::chain::check_persisted_root(
        &hashes,
        keystore.control_seq,
        keystore.control_head,
    )
    .map_err(|(code, detail)| refuse(format!("{code}: {detail}")))?;
    if roster.key_epoch < epoch {
        return Err(refuse(format!(
            "the chain-named wrapper does not reach key epoch {epoch}"
        )));
    }
    let wire = match target.get_wrapper(&roster.wrapper_locator) {
        Ok(Some(wire)) => wire,
        Ok(None) => {
            return Err(refuse(
                "the chain-named wrapper is not stored cloud-side".into(),
            ))
        }
        Err(error) if wrapper_cloud_unavailable(&error) => {
            return fallback(format!("reading the chain-named wrapper: {error:?}"));
        }
        Err(error) => {
            return Err(refuse(format!(
                "reading the chain-named wrapper: {error:?}"
            )))
        }
    };
    if epoch_of(&wire) != Some(roster.key_epoch) {
        return Err(refuse(
            "the wrapper epoch disagrees with the verified control chain".into(),
        ));
    }
    let signed_hash = crate::enrollment::recovery_seal::named_copy_hash(&chain, &roster);
    if signed_hash.is_some_and(|hash| blake3::hash(&wire).as_bytes() != &hash) {
        return Err(refuse(
            "the wrapper digest disagrees with the verified control chain".into(),
        ));
    }
    Ok(ExportWrapper {
        locator: roster.wrapper_locator,
        wire,
        epoch: roster.key_epoch,
        source: WrapperSource::Cloud,
    })
}

/// Typed, authenticated reads for the same map resolver used by restore.
struct ExportSource<'a, T> {
    dir: &'a Path,
    keystore: &'a keystore::Keystore,
    target: &'a T,
    job: Option<&'a Job>,
    /// Objects the cloud failed to serve, as opposed to ones it doesn't have.
    unreadable: std::sync::Mutex<std::collections::BTreeSet<[u8; 16]>>,
    /// Objects that the cloud wasn't asked for any more.
    not_asked: std::sync::Mutex<std::collections::BTreeSet<[u8; 16]>>,
    maps: ExportedMaps<'a>,
}

/// Page maps have to be read before the objects they name are known, and they
/// belong to the export themselves. Each goes into the export directory with
/// that first read, so that copying the payloads doesn't download it again.
#[derive(Default)]
struct ExportedMaps<'a> {
    /// `None` for a source that only reads.
    dir: Option<&'a Path>,
    written: std::sync::Mutex<std::collections::BTreeSet<[u8; 16]>>,
}

impl ExportedMaps<'_> {
    fn written(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeSet<[u8; 16]>> {
        self.written
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write(&self, id: [u8; 16], wire: &[u8]) {
        let Some(dir) = self.dir else { return };
        let mut written = self.written();
        if written.contains(&id) {
            return;
        }
        let path = dir.join(hex16(&id));
        if write_new_file(&path, wire).is_ok() {
            written.insert(id);
        } else {
            // The copy of the payloads writes it again, and reports the error
            // if it is still there.
            let _ = fs::remove_file(&path);
        }
    }
}

struct VerifiedObject {
    wire: Vec<u8>,
    plaintext: Vec<u8>,
}

impl<T: CloudObjectReader> ExportSource<'_, T> {
    fn unreadable(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeSet<[u8; 16]>> {
        self.unreadable
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn not_asked(&self) -> std::sync::MutexGuard<'_, std::collections::BTreeSet<[u8; 16]>> {
        self.not_asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Return only a wire and plaintext that both match the authenticated
    /// reference. A damaged staged copy must not hide a healthy cloud copy.
    fn verified_object(
        &self,
        object: &ObjRef,
        object_type: ObjectType,
    ) -> Result<Option<VerifiedObject>, std::io::Error> {
        export_boundary(self.job).map_err(std::io::Error::other)?;
        let name = hex16(&object.object_id);
        let verify = |wire: &[u8]| {
            verify_wire(
                self.keystore.account_id,
                self.keystore.keyset_id,
                self.keystore.bmk_ref_for_epoch(object.key_epoch),
                object,
                object_type,
                wire,
            )
        };
        match fs::read(self.dir.join(&name)) {
            Ok(wire) => {
                if let Some(plaintext) = verify(&wire) {
                    if let Some(job) = self.job {
                        job.satisfied(object.object_id);
                    }
                    return Ok(Some(VerifiedObject { wire, plaintext }));
                }
                tracing::warn!(
                    object_id = %name,
                    "backup data on this computer is damaged; reading it from the cloud instead"
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        export_boundary(self.job).map_err(std::io::Error::other)?;
        match self.target.get_object(&object.object_id) {
            Ok(Some(wire)) => {
                if let Some(plaintext) = verify(&wire) {
                    if let Some(job) = self.job {
                        job.satisfied(object.object_id);
                    }
                    return Ok(Some(VerifiedObject { wire, plaintext }));
                }
                tracing::error!(object_id = %name, "backup data in the cloud is damaged");
            }
            Ok(None) => {}
            Err(cloud::CloudError::NotAsked) => {
                export_boundary(self.job).map_err(std::io::Error::other)?;
                self.not_asked().insert(object.object_id);
            }
            Err(error) => {
                export_boundary(self.job).map_err(std::io::Error::other)?;
                tracing::warn!(
                    object_id = %name,
                    error = ?error,
                    "backup data could not be read from the cloud"
                );
                self.unreadable().insert(object.object_id);
            }
        }
        Ok(None)
    }
}

impl<T: CloudObjectReader> engram_core::restore::ChunkSource for ExportSource<'_, T> {
    fn read_ahead_width(&self) -> usize {
        crate::restore_runtime::source::CLOUD_OBJECT_READS
    }

    fn fetch_batch(
        &self,
        objects: &[(ObjRef, ObjectType)],
    ) -> Vec<Result<Vec<u8>, engram_core::restore::RestoreError>> {
        use crate::restore_runtime::source::{ordered_cloud_reads, ObjectRead};

        // A map read also flushes the verified wire. Join the whole batch
        // before the resolver proceeds or export removes the partial output.
        ordered_cloud_reads(
            objects.iter().map(ObjectRead::Cloud).collect(),
            |(object, kind)| self.fetch(object, *kind),
        )
    }

    fn fetch(
        &self,
        object: &engram_core::commit::ObjRef,
        object_type: engram_core::envelope::ObjectType,
    ) -> Result<Vec<u8>, engram_core::restore::RestoreError> {
        use engram_core::restore::{ObjectReadError, ObjectReadSource, RestoreError};
        if let Some(verified) = self.verified_object(object, object_type)? {
            if object_type == ObjectType::PageMap {
                self.maps.write(object.object_id, &verified.wire);
            }
            return Ok(verified.plaintext);
        }
        let object_id = object.object_id;
        Err(
            if self.unreadable().contains(&object_id) || self.not_asked().contains(&object_id) {
                RestoreError::ObjectReadUnavailable(ObjectReadError {
                    from: ObjectReadSource::Cloud,
                    object_id,
                    detail: "cloud read failed".into(),
                })
            } else {
                RestoreError::ObjectCorrupt(object_id)
            },
        )
    }
}

/// The plaintext of `wire` when it is exactly the object `object` references:
/// the wire's length and hash, an open under the referenced epoch's key (the
/// object type is bound into the AEAD), then the plaintext's length and
/// digest. `None` on any mismatch, or when `bmk` (the referenced epoch's key)
/// is absent.
fn verify_wire(
    account_id: [u8; 16],
    keyset_id: [u8; 16],
    bmk: Option<&[u8; 32]>,
    object: &ObjRef,
    object_type: ObjectType,
    wire: &[u8],
) -> Option<Vec<u8>> {
    let bmk = bmk?;
    if wire.len() as u64 != object.wire_len || *blake3::hash(wire).as_bytes() != object.wire_b3 {
        return None;
    }
    let context = engram_core::envelope::ObjectContext {
        account_id,
        keyset_id,
        object_id: object.object_id,
        object_type,
        key_epoch: object.key_epoch,
        encoding: engram_core::envelope::Encoding::from_u8(object.encoding_id)?,
    };
    let plaintext = engram_core::envelope::open(bmk, &context, wire).ok()?;
    (plaintext.len() as u64 == object.raw_len
        && *blake3::hash(&plaintext).as_bytes() == object.digest)
        .then_some(plaintext)
}

#[derive(Debug, thiserror::Error)]
pub enum OpenExportError {
    #[error("reading the export at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("the export is malformed: {0}")]
    Malformed(String),
    #[error("the recovery credential does not open the exported wrapper: {0}")]
    WrapperUnopened(String),
    #[error("the exported wrapper holds no key for epoch {0}")]
    KeyEpochMissing(u32),
    #[error("the exported manifest does not verify: {0}")]
    ManifestInvalid(String),
}

/// An export directory opened with its recovery credential: the generation's
/// authenticated entries, and a [`engram_core::restore::ChunkSource`] that
/// reads and verifies their objects from the directory alone.
// Read only by the export tests until something outside them restores an
// export; see `open_export`.
#[cfg_attr(not(test), allow(dead_code))]
pub struct OpenedExport {
    dir: PathBuf,
    keys: engram_core::commit::PieceKeys,
    pub generation_seq: u64,
    pub key_epoch: u32,
    pub entries: Vec<engram_core::commit::Entry>,
}

impl engram_core::restore::ChunkSource for OpenedExport {
    fn fetch(
        &self,
        object: &ObjRef,
        object_type: ObjectType,
    ) -> Result<Vec<u8>, engram_core::restore::RestoreError> {
        let bmk = self.keys.bmks.get(&object.key_epoch).ok_or(
            engram_core::restore::RestoreError::KeyUnavailable(object.key_epoch),
        )?;
        let wire = fs::read(self.dir.join(hex16(&object.object_id)))?;
        verify_wire(
            self.keys.account_id,
            self.keys.keyset_id,
            Some(bmk),
            object,
            object_type,
            &wire,
        )
        .ok_or(engram_core::restore::RestoreError::ObjectCorrupt(
            object.object_id,
        ))
    }
}

/// Open an export directory written by [`export_generation`] with the
/// vault-derived key for a format-2 wrapper or the old backup recovery code
/// for format 1. Nothing outside `dir` is needed: no keystore, vault, ledger,
/// staging or cloud. The wrapper supplies the backup keys.
/// The manifest must open under the generation's epoch and carry a signature
/// from a device in the exported roster or, failing that, one the exported
/// control chain authorizes at the manifest's control head. Every index piece
/// loads from the directory, and the entries are rebuilt and checked against
/// the signed state root.
// The daemon has no operation that restores an export; this is the reference
// reader of the export format, exercised by the export tests.
#[cfg_attr(not(test), allow(dead_code))]
pub fn open_export(dir: &Path, input: RecoveryInput<'_>) -> Result<OpenedExport, OpenExportError> {
    let read = |name: &str| {
        let path = dir.join(name);
        fs::read(&path).map_err(|source| OpenExportError::Io { path, source })
    };
    let malformed =
        |name: &str, detail: String| OpenExportError::Malformed(format!("{name}: {detail}"));
    let state: keystore::PersistedState = serde_json::from_slice(&read(KEYSTORE_EXPORT_NAME)?)
        .map_err(|error| malformed(KEYSTORE_EXPORT_NAME, error.to_string()))?;
    let record: GenerationRecord = serde_json::from_slice(&read(GENERATION_EXPORT_NAME)?)
        .map_err(|error| malformed(GENERATION_EXPORT_NAME, error.to_string()))?;
    let manifest_object_id = crate::hex_to_16(&record.manifest_object_id)
        .ok_or_else(|| malformed(GENERATION_EXPORT_NAME, "manifest_object_id".into()))?;
    let commit_hash = crate::hex_to_32(&record.commit_hash)
        .ok_or_else(|| malformed(GENERATION_EXPORT_NAME, "commit_hash".into()))?;
    let manifest_name = hex16(&manifest_object_id);
    let manifest_wire = read(&manifest_name)?;
    let digest_record = format!("{}  {}\n", hex(&sha256(&manifest_wire)), manifest_name);
    if read(MANIFEST_SHA256_RECORD)? != digest_record.as_bytes() {
        return Err(malformed(
            MANIFEST_SHA256_RECORD,
            "does not match the manifest".into(),
        ));
    }

    let (_, payload) = match input {
        RecoveryInput::Code(code) => engram_core::wrapper::open_wrapper(
            code,
            &state.account_id,
            &state.keyset_id,
            &state.wrapper_wire,
        ),
        RecoveryInput::DerivedKey(key) => engram_core::wrapper::open_wrapper_v2(
            key,
            &state.account_id,
            &state.keyset_id,
            &state.wrapper_wire,
        ),
    }
    .map_err(|error| OpenExportError::WrapperUnopened(format!("{error:?}")))?;
    let payload = engram_core::account::parse_wrapper_payload(&payload)
        .ok_or_else(|| malformed(KEYSTORE_EXPORT_NAME, "the wrapper payload".into()))?;
    let mut opened = OpenedExport {
        dir: dir.to_path_buf(),
        keys: engram_core::commit::PieceKeys::from_bmks(
            state.account_id,
            state.keyset_id,
            &payload.bmks,
        ),
        generation_seq: record.generation_seq,
        key_epoch: record.key_epoch,
        entries: Vec::new(),
    };
    drop(payload);

    let bmk = opened
        .keys
        .bmks
        .get(&record.key_epoch)
        .ok_or(OpenExportError::KeyEpochMissing(record.key_epoch))?;
    let plaintext = engram_core::envelope::open(
        bmk,
        &engram_core::envelope::ObjectContext {
            account_id: state.account_id,
            keyset_id: state.keyset_id,
            object_id: manifest_object_id,
            object_type: ObjectType::Manifest,
            key_epoch: record.key_epoch,
            encoding: engram_core::envelope::Encoding::Zstd,
        },
        &manifest_wire,
    )
    .map_err(|_| {
        OpenExportError::ManifestInvalid("it does not open under the wrapper's key".into())
    })?;
    let expected = engram_core::commit::CommitRef {
        object_id: manifest_object_id,
        commit_hash,
        key_epoch: record.key_epoch,
        encoding_id: engram_core::envelope::Encoding::Zstd as u8,
    };
    let roster_keys = state
        .roster_devices
        .iter()
        .filter_map(|(key, _)| ed25519_dalek::VerifyingKey::from_bytes(key).ok())
        .collect::<Vec<_>>();
    let authenticated = match engram_core::commit::verify_manifest_root_object(
        manifest_object_id,
        &plaintext,
        &expected,
        None,
        &roster_keys,
    ) {
        Ok(authenticated) => authenticated,
        Err(engram_core::commit::ManifestResolveError::UnauthorizedSignature)
        | Err(engram_core::commit::ManifestResolveError::ControlHeadNotFound)
            if dir.join(CONTROL_CHAIN_EXPORT_NAME).exists() =>
        {
            let hex_wires: Vec<String> = serde_json::from_slice(&read(CONTROL_CHAIN_EXPORT_NAME)?)
                .map_err(|error| malformed(CONTROL_CHAIN_EXPORT_NAME, error.to_string()))?;
            let wires = hex_wires
                .iter()
                .map(|wire| decode_hex(wire))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| malformed(CONTROL_CHAIN_EXPORT_NAME, "not hex".into()))?;
            let (chain, roster) = verified_chain(&wires)
                .map_err(|detail| malformed(CONTROL_CHAIN_EXPORT_NAME, detail))?;
            if roster.account_id != state.account_id || roster.keyset_id != state.keyset_id {
                return Err(malformed(
                    CONTROL_CHAIN_EXPORT_NAME,
                    "the chain belongs to another account".into(),
                ));
            }
            engram_core::commit::ManifestVerifier::new(&chain)
                .map_err(|error| OpenExportError::ManifestInvalid(format!("chain: {error:?}")))?
                .verify_root_object(manifest_object_id, &plaintext, &expected, None)
                .map_err(|error| OpenExportError::ManifestInvalid(error.to_string()))?
        }
        Err(error) => return Err(OpenExportError::ManifestInvalid(error.to_string())),
    };

    let loaded = engram_core::commit::load_entries(
        authenticated,
        &opened.keys,
        |object_id| match fs::read(dir.join(hex16(&object_id))) {
            Ok(wire) => Ok(Some(wire)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.to_string()),
        },
        engram_core::commit::Selection::All,
    );
    opened.entries = loaded
        .map_err(|error| OpenExportError::ManifestInvalid(format!("loading entries: {error}")))?
        .entries;
    Ok(opened)
}

/// Lowercase or uppercase hex to bytes; `None` for odd length or a non-hex digit.
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

/// How many payload objects are read and written at once. Most come from
/// local staging; the ones that do not are cloud GETs, each a full round trip,
/// so a few in flight hide the latency without competing with a publish.
#[derive(Default)]
struct CopiedPayloads {
    objects: u64,
    bytes: u64,
    missing: Vec<String>,
}

/// Copy verified payloads into `dir`, falling back to the cloud when staging
/// is absent or corrupt. An object neither source can verify is recorded in
/// `missing`, unless the cloud wasn't asked for it; a local read or write
/// failure stops the export.
fn copy_payloads(
    payloads: &[(ObjRef, ObjectType)],
    source: &ExportSource<'_, impl CloudObjectReader>,
    dir: &Path,
) -> Result<CopiedPayloads, ExportError> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let copied = std::sync::Mutex::new(CopiedPayloads::default());
    let failure = std::sync::Mutex::new(None::<ExportError>);
    let lane = || loop {
        if failure.lock().map_or(true, |failure| failure.is_some()) {
            return;
        }
        let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Some((object, object_type)) = payloads.get(index) else {
            return;
        };
        let name = hex16(&object.object_id);
        let outcome = if source.maps.written().contains(&object.object_id) {
            Ok(Some(object.wire_len))
        } else {
            match source.verified_object(object, *object_type) {
                Ok(Some(verified)) => {
                    write_new_file(&dir.join(&name), &verified.wire).map(|()| Some(object.wire_len))
                }
                Ok(None) => Ok(None),
                Err(error) => Err(io(source.dir.join(&name), error)),
            }
        };
        let mut copied = copied
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match outcome {
            Ok(Some(len)) => {
                copied.objects += 1;
                copied.bytes = copied.bytes.saturating_add(len);
            }
            Ok(None) if source.not_asked().contains(&object.object_id) => {}
            Ok(None) => copied.missing.push(name),
            Err(error) => {
                failure
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get_or_insert(error);
                return;
            }
        }
    };
    std::thread::scope(|scope| {
        for _ in 0..crate::restore_runtime::source::CLOUD_OBJECT_READS.min(payloads.len()) {
            scope.spawn(|| {
                crate::thread_protection::protect_current_thread("export copy lane");
                lane()
            });
        }
    });
    if let Some(error) = failure
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        return Err(error);
    }
    let mut copied = copied
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Lanes finish in any order; report the misses in object order.
    copied.missing.sort();
    Ok(copied)
}

/// Whether `dir`, once created, would sit inside `root`. The comparison is on
/// resolved paths: a lexical prefix test is fooled by `..` components and by a
/// symlink that leads back into `root`. `dir` does not exist yet, so its
/// nearest existing ancestor is resolved and the rest is normalised on top.
fn resolves_inside(dir: &Path, root: &Path) -> bool {
    let normalize = |path: &Path| {
        let mut out = PathBuf::new();
        for component in path.components() {
            match component {
                std::path::Component::ParentDir => {
                    out.pop();
                }
                std::path::Component::CurDir => {}
                other => out.push(other),
            }
        }
        out
    };
    let resolve = |path: &Path| {
        let mut existing = path.to_path_buf();
        let mut rest = Vec::new();
        loop {
            if let Ok(resolved) = existing.canonicalize() {
                let mut full = resolved;
                for component in rest.iter().rev() {
                    full.push(component);
                }
                return normalize(&full);
            }
            let last = existing
                .components()
                .next_back()
                .map(|component| component.as_os_str().to_os_string());
            match (last, existing.parent()) {
                (Some(name), Some(parent)) => {
                    rest.push(name);
                    existing = parent.to_path_buf();
                }
                // A root that cannot be resolved: fall back to the lexical
                // form rather than claiming containment either way.
                _ => return normalize(path),
            }
        }
    };
    let absolute = |path: &Path| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        }
    };
    resolve(&absolute(dir)).starts_with(resolve(&absolute(root)))
}

fn create_private_directory(dir: &Path) -> Result<Vec<PathBuf>, ExportError> {
    if dir.exists() {
        return Err(ExportError::DirectoryExists(dir.to_path_buf()));
    }
    let mut directories = vec![dir.to_path_buf()];
    if let Some(parent) = dir.parent() {
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        // For each new name, flush the directory containing it. Capture the
        // missing ancestors before mkdir, ending at their first existing parent.
        for ancestor in parent.ancestors() {
            let ancestor = if ancestor.as_os_str().is_empty() {
                Path::new(".")
            } else {
                ancestor
            };
            directories.push(ancestor.to_path_buf());
            match fs::symlink_metadata(ancestor) {
                Ok(_) => break,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(io(ancestor, error)),
            }
        }
        engram_core::private_fs::create_dir_all(parent).map_err(|error| io(parent, error))?;
    }
    // Owner-only from creation: 0700 on Unix, a protected owner-only DACL on
    // Windows. An existing destination is refused, never reused.
    engram_core::private_fs::create_dir(dir).map_err(|error| io(dir, error))?;
    Ok(directories)
}

/// Persist the export's names before reporting success. An unconfirmed
/// barrier fails the export, whose guard then removes the directory.
fn confirm_export_directory(deepest_first: &[PathBuf]) -> Result<(), ExportError> {
    for dir in deepest_first {
        engram_core::durability::directory_barrier(dir).map_err(|error| io(dir, error))?;
    }
    Ok(())
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), ExportError> {
    let mut file = engram_core::private_fs::open_options()
        .create_new(true)
        .open(path)
        .map_err(|error| io(path, error))?;
    file.write_all(bytes).map_err(|error| io(path, error))?;
    engram_core::durability::flush_writer(&file).map_err(|error| io(path, error))
}

struct UnfinishedExport<'a> {
    dir: Option<&'a Path>,
    job: Option<&'a Job>,
}

impl Drop for UnfinishedExport<'_> {
    fn drop(&mut self) {
        // Only the directory created by this export is removed on failure;
        // pre-existing destinations never acquire this guard.
        if let Some(dir) = self.dir {
            if let Err(error) = fs::remove_dir_all(dir) {
                if let Some(job) = self.job {
                    job.export_cleanup_failed();
                }
                tracing::warn!(
                    path = %dir.display(),
                    error = %error,
                    "could not remove an incomplete export"
                );
            }
        }
    }
}

fn sha256(input: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(input).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recovery_copy_without_an_answer_from_the_cloud_is_unavailable() {
        let lost = cloud::CloudError::Unanswered("reset".into());
        assert!(wrapper_cloud_unavailable(&lost));
        let gone = cloud::CloudError::Rejected(404, "gone".into());
        assert!(!wrapper_cloud_unavailable(&gone));
    }

    #[test]
    fn manifest_sha256_uses_the_standard_digest() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

#[cfg(all(test, unix))]
mod permission_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn exported_secret_is_private_at_creation() {
        let base = std::env::temp_dir().join(format!("engram-export-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("parent/export");
        create_private_directory(&dir).unwrap();
        for path in [&base, &base.join("parent"), &dir] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        let path = dir.join("secret");
        write_new_file(&path, b"secret").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(base).unwrap();
    }
}

// Windows-only: an export is private through its protected owner-only DACL,
// the counterpart of the Unix modes checked above.
#[cfg(all(test, windows))]
mod windows_permission_tests {
    use super::*;
    use crate::private_windows::windowstests::{grant_users_read_inherited, unique_dir};

    #[test]
    fn exported_secret_is_owner_only_from_creation_under_a_readable_parent() {
        let base = unique_dir("export");
        grant_users_read_inherited(&base);
        let dir = base.join("parent/export");
        let directories_to_flush = create_private_directory(&dir).unwrap();
        let path = dir.join("secret");
        write_new_file(&path, b"secret").unwrap();
        for path in [&base.join("parent"), &dir, &path] {
            cortexkit_lease::verify_private(path)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        }
        assert!(
            matches!(
                create_private_directory(&dir),
                Err(ExportError::DirectoryExists(_))
            ),
            "an existing destination is never reused"
        );
        confirm_export_directory(&directories_to_flush).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"secret");
        fs::remove_dir_all(base).unwrap();
    }
}

#[cfg(test)]
mod restore_tests;

#[cfg(test)]
mod transport_tests {
    use super::*;
    use std::collections::BTreeSet;
    fn fixture() -> (PathBuf, crate::EngramState, engram_store::GenerationRow) {
        let (path, state, generation, _) = fixture_with(|_, code| code.to_string());
        (path, state, generation)
    }

    /// A local-only enrollment with one captured generation: a file tree and a
    /// PageDb. `prepare` runs between enrollment and capture, given the
    /// enrollment's recovery code, and returns the code that opens the wrapper
    /// the enrollment holds once it is done (a rotation issues a new one).
    /// Returns that code last.
    pub(super) fn fixture_with(
        prepare: impl FnOnce(&crate::EngramState, &str) -> String,
    ) -> (
        PathBuf,
        crate::EngramState,
        engram_store::GenerationRow,
        String,
    ) {
        use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "engram-export-transport-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        let store = engram_store::EngramStore::open(&StorageDescriptor {
            module_id: "engram-export-test".into(),
            storage_namespace: "engram".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        let state = crate::EngramState {
            operator: Default::default(),
            confirmed_restore: Default::default(),
            restore_preview: Default::default(),
            settings: std::sync::Arc::new(crate::settings::Current::for_test(
                crate::config::EngramConfig::default(),
            )),
            signals: Default::default(),
            store: Some(store),
            keystore: Some(keystore::KeystoreFile::new(&path)),
            connection_file_path: path.join("connection.json"),
            repo_roots_override: std::sync::Mutex::new(Some(Ok(Vec::new()))),
            run_slot: Default::default(),
            active_run: Default::default(),
            backup_jobs: Default::default(),
            backup_request_keys: Default::default(),
            unrecovered_restore_runs: Default::default(),
            restore_recovery_failures: Default::default(),
            restore_cleanup_pending: Default::default(),
            restore_recovery_ambiguities: Default::default(),
            run_acquisitions: Default::default(),
            capture_environment_derivations: Default::default(),
            verify_cloud_override: Default::default(),
            health_cache: Default::default(),
            backup_usage_cache: Default::default(),
            backup_activity: Default::default(),
            backup_browse_cache: Default::default(),
            process_started_at: tokio::time::Instant::now(),
            backup_setup: Default::default(),
            backup_join_incoming: Default::default(),
            membership: Default::default(),
            key_change: Default::default(),
            account_removal: Default::default(),
            key_refresh: Default::default(),
            replacement: Default::default(),
            capture_failure_gate: Default::default(),
            in_flight_ops: Default::default(),
            consecutive_stale_dedup_self_heals: Default::default(),
            unreadable_waiting_backups: Default::default(),
            upload_outage: Default::default(),
            session_lane: Default::default(),
            session_handoff_fence: Default::default(),
            session_progress_health: Default::default(),
            session_background: Default::default(),
            fragment_deletions: Default::default(),
            session_door_stale_head: Default::default(),
            hub_cuts: Default::default(),
            archive_tickets: Default::default(),
            session_routes: Default::default(),
            management_routes: Default::default(),
            request_budget: Default::default(),
            offsets_watches: Default::default(),
            session_door_metrics: Default::default(),
            repo_listing_cache: Default::default(),
            journal_summaries: Default::default(),
            repo_piece_decode_count: Default::default(),
            readiness_refusal: Default::default(),
            store_failure: None,
            store_path: None,
            store_check_damage: Default::default(),
            store_open_started_at: None,
            catalog_write_error: None,
            retired_cache_warnings: Default::default(),
        };
        let _kdf_slot = crate::test_support::kdf();
        let enrollment = state
            .enroll(&serde_json::json!({"localOnly": true}))
            .unwrap();
        let code = prepare(&state, enrollment["recoveryCode"].as_str().unwrap());
        let source = path.join("source");
        fs::create_dir_all(source.join("tree")).unwrap();
        fs::write(source.join("tree/data"), b"payload").unwrap();
        let db = rusqlite::Connection::open(source.join("pages.db")).unwrap();
        db.execute_batch(
            "PRAGMA page_size=512; PRAGMA journal_mode=WAL; \
             CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB);",
        )
        .unwrap();
        let tx = db.unchecked_transaction().unwrap();
        for id in 0..800 {
            tx.execute("INSERT INTO t VALUES (?1, zeroblob(400))", [id])
                .unwrap();
        }
        tx.commit().unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        let descriptor = path.join("catalog.json");
        fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"},{"entry_id":"configs/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"}]}"#).unwrap();
        state.backup_run_management(&serde_json::json!({"descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true})).unwrap();
        let generation = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        (path, state, generation, code)
    }
    struct Offline;
    impl CloudObjectReader for Offline {
        fn get_object(&self, _: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
            Err(cloud::CloudError::Http("transport offline".into()))
        }
    }
    /// A cloud that answers but holds none of the requested objects (404).
    struct Absent;
    impl CloudObjectReader for Absent {
        fn get_object(&self, _: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
            Ok(None)
        }
    }

    fn page_slab(
        state: &crate::EngramState,
        generation: &engram_store::GenerationRow,
        staging: &Path,
    ) -> engram_core::commit::ObjRef {
        let ks = state.enrollment().unwrap();
        let wire = fs::read(staging.join(hex16(&generation.manifest_object_id))).unwrap();
        let entries = crate::decode_generation_manifest(generation, &ks, &wire, &mut |id| {
            Ok(Some(fs::read(staging.join(hex16(&id))).unwrap()))
        })
        .unwrap();
        let tip = entries
            .iter()
            .flat_map(|entry| &entry.items)
            .find_map(engram_core::restore::page_map_tip)
            .unwrap();
        let source = ExportSource {
            job: None,
            dir: staging,
            keystore: &ks,
            target: &Offline,
            unreadable: Default::default(),
            not_asked: Default::default(),
            maps: Default::default(),
        };
        engram_core::restore::fetch_page_map(&source, tip)
            .unwrap()
            .rows
            .values()
            .find_map(|row| row.slab.as_ref())
            .unwrap()
            .to_obj_ref()
    }

    struct MissingPayloadCloud {
        url: String,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl MissingPayloadCloud {
        fn start(
            object_id: [u8; 16],
            generation: &engram_store::GenerationRow,
            ks: &keystore::Keystore,
        ) -> Self {
            use std::io::{BufRead, Read};
            use std::sync::atomic::Ordering;
            let generations = serde_json::json!({"rows": [{
                "device": hex16(&ks.device_pseudonym),
                "rank": generation.device_seq,
                "manifest_id": hex16(&generation.manifest_object_id),
            }], "next": null})
            .to_string()
            .into_bytes();
            let mut chain = (ks.genesis_wire.len() as u32).to_le_bytes().to_vec();
            chain.extend_from_slice(&ks.genesis_wire);
            let wrapper = ks.wrapper_wire.clone();
            let wrapper_path = format!("/wrapper/{}", hex(&ks.wrapper_locator));
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            listener.set_nonblocking(true).unwrap();
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stopped = stop.clone();
            let thread = std::thread::spawn(move || {
                while !stopped.load(Ordering::Relaxed) {
                    let (mut stream, _) = match listener.accept() {
                        Ok(connection) => connection,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(2));
                            continue;
                        }
                        Err(error) => panic!("accept export request: {error}"),
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                        .unwrap();
                    let mut reader = std::io::BufReader::new(&mut stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let request = line.clone();
                    let mut content_length = 0;
                    loop {
                        line.clear();
                        reader.read_line(&mut line).unwrap();
                        if line == "\r\n" {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':') {
                            if name.eq_ignore_ascii_case("content-length") {
                                content_length = value.trim().parse::<usize>().unwrap();
                            }
                        }
                    }
                    reader.read_exact(&mut vec![0; content_length]).unwrap();
                    let (status, body): (&str, &[u8]) = if request.starts_with("POST ") {
                        assert!(request.contains("/auth "), "{request}");
                        (
                            "200 OK",
                            br#"{"token":"test.eyJleHAiOjQxMDI0NDQ4MDB9.signature"}"#,
                        )
                    } else if request.contains("/chain?") {
                        ("200 OK", &chain)
                    } else if request.contains(&wrapper_path) {
                        ("200 OK", &wrapper)
                    } else if request.contains("/generations?after=") {
                        ("200 OK", &generations)
                    } else {
                        assert!(request.starts_with("GET "), "{request}");
                        assert!(request.contains(&hex16(&object_id)), "{request}");
                        ("404 Not Found", b"")
                    };
                    write!(
                        stream,
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .unwrap();
                    stream.write_all(body).unwrap();
                }
            });
            Self {
                url,
                stop,
                thread: Some(thread),
            }
        }
    }

    impl Drop for MissingPayloadCloud {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let answered = self.thread.take().unwrap().join();
            // A second panic would end the whole test program.
            if !std::thread::panicking() {
                answered.unwrap();
            }
        }
    }

    #[test]
    fn export_corrupt_staged_slab_uses_healthy_cloud_copy() {
        let (path, state, generation) = fixture();
        let staging = path.join("staging").join(hex16(&generation.pub_id));
        let slab = page_slab(&state, &generation, &staging);
        let name = hex16(&slab.object_id);
        let healthy = fs::read(staging.join(&name)).unwrap();
        struct HealthySlab([u8; 16], Vec<u8>);
        impl CloudObjectReader for HealthySlab {
            fn get_object(&self, id: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
                assert_eq!(id, &self.0);
                Ok(Some(self.1.clone()))
            }
        }
        let cloud = HealthySlab(slab.object_id, healthy.clone());
        for truncated in [false, true] {
            let mut corrupt = healthy.clone();
            if truncated {
                corrupt.pop();
            } else {
                let last = corrupt.len() - 1;
                corrupt[last] ^= 1;
            }
            fs::write(staging.join(&name), corrupt).unwrap();
            let output = path.join(format!("export-{truncated}"));
            let result = export_generation(
                state.store.as_ref().unwrap(),
                state.keystore.as_ref().unwrap(),
                &state.enrollment().unwrap(),
                &cloud,
                generation.device_seq,
                &output,
            )
            .unwrap();
            assert!(result.missing.is_empty(), "{result:?}");
            assert!(
                fs::read(output.join(&name)).unwrap() == healthy,
                "export must contain the healthy cloud wire, not the corrupt staged wire"
            );
        }
        drop(state);
        fs::remove_dir_all(path).unwrap();
    }

    fn assert_management_export_incomplete(corrupt: bool) {
        let (path, state, generation) = fixture();
        let staging = path.join("staging").join(hex16(&generation.pub_id));
        let slab = page_slab(&state, &generation, &staging);
        let name = hex16(&slab.object_id);
        if corrupt {
            let mut wire = fs::read(staging.join(&name)).unwrap();
            let last = wire.len() - 1;
            wire[last] ^= 1;
            fs::write(staging.join(&name), wire).unwrap();
        } else {
            fs::remove_file(staging.join(&name)).unwrap();
        }
        let cloud =
            MissingPayloadCloud::start(slab.object_id, &generation, &state.enrollment().unwrap());
        let output = path.join("export");
        let error = crate::dispatch_management_op(
            &state,
            crate::EXPORT_GENERATION_OP,
            &serde_json::json!({
                "generationSeq": generation.device_seq,
                "dir": output,
                "workerUrl": cloud.url,
                "accountJwt": "unused",
            }),
        )
        .expect_err("an incomplete export must never be management success");
        assert_eq!(error.0, "export_incomplete", "{error:?}");
        assert!(error.1.contains(&name), "{error:?}");
        assert!(output.join(KEYSTORE_EXPORT_NAME).is_file());
        assert!(output.join(MANIFEST_SHA256_RECORD).is_file());
        assert!(!output.join(&name).exists());
        drop(cloud);
        drop(state);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn export_corrupt_staged_slab_without_cloud_copy_refuses() {
        assert_management_export_incomplete(true);
    }

    #[test]
    fn export_missing_payload_refuses_at_management_op() {
        assert_management_export_incomplete(false);
    }

    #[test]
    fn export_checks_wire_plaintext_and_open_against_each_reference() {
        use engram_core::envelope::Encoding;
        use engram_core::restore::ChunkSource;

        let (path, state, _) = fixture();
        let ks = state.enrollment().unwrap();
        let source = ExportSource {
            job: None,
            dir: &path,
            keystore: &ks,
            target: &Absent,
            unreadable: Default::default(),
            not_asked: Default::default(),
            maps: Default::default(),
        };
        for kind in [ObjectType::Chunk, ObjectType::Slab, ObjectType::PageMap] {
            let object = seal_fixture_object(
                &ks,
                &path,
                [kind as u8; 16],
                kind,
                Encoding::Raw,
                b"verified plaintext",
            );
            assert_eq!(source.fetch(&object, kind).unwrap(), b"verified plaintext");
            for field in ["wire_len", "wire_b3", "raw_len", "digest", "key_epoch"] {
                let mut mismatched = object.clone();
                match field {
                    "wire_len" => mismatched.wire_len += 1,
                    "wire_b3" => mismatched.wire_b3[0] ^= 1,
                    "raw_len" => mismatched.raw_len += 1,
                    "digest" => mismatched.digest[0] ^= 1,
                    "key_epoch" => mismatched.key_epoch += 1,
                    _ => unreachable!(),
                }
                assert!(
                    source.fetch(&mismatched, kind).is_err(),
                    "{kind:?}: {field}"
                );
            }
            let name = hex16(&object.object_id);
            let mut wire = fs::read(path.join(&name)).unwrap();
            let last = wire.len() - 1;
            wire[last] ^= 1;
            fs::write(path.join(&name), &wire).unwrap();
            let mut matching_wire = object;
            matching_wire.wire_b3 = *blake3::hash(&wire).as_bytes();
            assert!(
                source.fetch(&matching_wire, kind).is_err(),
                "matching wire metadata is insufficient when the object cannot open"
            );
        }
        drop(state);
        fs::remove_dir_all(path).unwrap();
    }

    /// Open and authenticate a manifest root with nothing but a keystore and
    /// the generation's CommitRef: the keystore's own device key and roster
    /// are the authorized signers, as for a manifest this device wrote.
    fn authenticate_root(
        ks: &keystore::Keystore,
        generation: &engram_store::GenerationRow,
        wire: &[u8],
    ) -> engram_core::commit::AuthenticatedManifest {
        let plaintext = engram_core::envelope::open(
            &ks.bmk_for_epoch(generation.key_epoch).unwrap(),
            &engram_core::envelope::ObjectContext {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                object_id: generation.manifest_object_id,
                object_type: engram_core::envelope::ObjectType::Manifest,
                key_epoch: generation.key_epoch,
                encoding: engram_core::envelope::Encoding::Zstd,
            },
            wire,
        )
        .unwrap();
        let mut signers =
            vec![ed25519_dalek::SigningKey::from_bytes(&ks.device_seed).verifying_key()];
        signers.extend(
            ks.roster_devices
                .iter()
                .filter_map(|(key, _)| ed25519_dalek::VerifyingKey::from_bytes(key).ok()),
        );
        engram_core::commit::verify_manifest_root_object(
            generation.manifest_object_id,
            &plaintext,
            &engram_core::commit::CommitRef {
                object_id: generation.manifest_object_id,
                commit_hash: generation.commit_hash,
                key_epoch: generation.key_epoch,
                encoding_id: engram_core::envelope::Encoding::Zstd as u8,
            },
            None,
            &signers,
        )
        .unwrap()
    }

    /// Object files in an export directory (32-hex-character names), with
    /// their sizes. The keystore and the manifest digest record are not
    /// objects.
    fn exported_objects(dir: &Path) -> std::collections::BTreeMap<String, u64> {
        fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                (name.len() == 32 && name.chars().all(|c| c.is_ascii_hexdigit()))
                    .then(|| (name, entry.metadata().unwrap().len()))
            })
            .collect()
    }

    fn seal_fixture_object(
        ks: &keystore::Keystore,
        dir: &Path,
        object_id: [u8; 16],
        object_type: engram_core::envelope::ObjectType,
        encoding: engram_core::envelope::Encoding,
        bytes: &[u8],
    ) -> engram_core::commit::ObjRef {
        let context = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id,
            object_type,
            key_epoch: 0,
            encoding,
        };
        let wire =
            engram_core::envelope::seal(&ks.bmk_for_epoch(0).unwrap(), &context, &[0; 24], bytes)
                .unwrap();
        fs::write(dir.join(hex16(&object_id)), &wire).unwrap();
        engram_core::commit::ObjRef {
            object_id,
            digest: *blake3::hash(bytes).as_bytes(),
            raw_len: bytes.len() as u64,
            encoding_id: encoding as u8,
            key_epoch: 0,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        }
    }

    #[test]
    fn export_pagedb_patch_overlaps_split_map_reads_and_restores_from_export_alone() {
        use engram_core::capture_db::PageMap;
        use engram_core::envelope::{Encoding, ObjectType};
        use engram_core::restore::ChunkSource;

        let (path, state, initial, code) = fixture_with(|_, code| code.to_string());
        let store = state.store.as_ref().unwrap();
        let ks = state.enrollment().unwrap();
        let staging = path.join("staging").join(hex16(&initial.pub_id));
        let wire = fs::read(staging.join(hex16(&initial.manifest_object_id))).unwrap();
        let root = authenticate_root(&ks, &initial, &wire);
        let entries = crate::decode_generation_manifest(&initial, &ks, &wire, &mut |id| {
            Ok(Some(fs::read(staging.join(hex16(&id))).unwrap()))
        })
        .unwrap();
        let tip = entries
            .iter()
            .flat_map(|entry| &entry.items)
            .find_map(engram_core::restore::page_map_tip)
            .expect("fixture must contain a PageDb entry");
        let source = ExportSource {
            job: None,
            dir: &staging,
            keystore: &ks,
            target: &Offline,
            unreadable: Default::default(),
            not_asked: Default::default(),
            maps: Default::default(),
        };
        let mut base = PageMap::decode(&source.fetch(tip, ObjectType::PageMap).unwrap()).unwrap();
        let mut next = 0xAB00_u128;
        let mut mint = || {
            next += 1;
            next.to_le_bytes()
        };
        // Force a split at a small row count to exercise the production map
        // format without capturing a database with hundreds of thousands of pages.
        let rows = std::mem::take(&mut base.rows);
        for rows in rows.chunks(rows.len().div_ceil(2)) {
            let mut leaf = base.clone();
            leaf.header.chunks.clear();
            leaf.rows = rows.to_vec();
            base.header.chunks.push(seal_fixture_object(
                &ks,
                &staging,
                mint(),
                ObjectType::PageMap,
                Encoding::Raw,
                &leaf.encode().unwrap(),
            ));
        }
        assert_eq!(base.header.chunks.len(), 2);
        let leaves = [
            base.header.chunks[0].object_id,
            base.header.chunks[1].object_id,
        ];
        let base_tip = seal_fixture_object(
            &ks,
            &staging,
            mint(),
            ObjectType::PageMap,
            Encoding::Raw,
            &base.encode().unwrap(),
        );
        let base_map = engram_core::restore::fetch_page_map(&source, &base_tip).unwrap();
        assert_eq!(base_map.header.seq, 0);
        assert_eq!(base_map.map_objects.len(), 3);

        let db = rusqlite::Connection::open(path.join("source/pages.db")).unwrap();
        db.execute("UPDATE t SET v = ?1 WHERE id = 17", [vec![0x5A_u8; 400]])
            .unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        let expected = fs::read(path.join("source/pages.db")).unwrap();
        let bmk = ks.bmk_for_epoch(0).unwrap();
        let capture = engram_core::staging::Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: 0,
            dir: staging.clone(),
        }
        .capture_page_db(
            "configs/pages",
            &path.join("source/pages.db"),
            &mut mint,
            Some(&base_map),
        )
        .unwrap();
        assert!(!capture.status.is_base);
        assert_eq!(capture.status.seq, 1);
        assert!(capture.status.slabs_reused > 0);
        assert!(capture.status.slabs_written > 0);
        let patch_map = engram_core::restore::fetch_page_map(&source, &capture.map_tip).unwrap();
        assert_eq!(patch_map.header.prev.as_ref(), Some(&base_tip));
        assert_eq!(patch_map.map_objects.len(), 4);

        let journal = engram_core::staging::Journal {
            entries: [("configs/pages".into(), capture.items)].into(),
            ..Default::default()
        };
        let split = engram_core::publish::journal_to_entries(
            &journal,
            &engram_core::dedup::DedupMap::default(),
            0,
            1,
        )
        .unwrap();
        let reservation = store.reserve_generation().unwrap();
        let mut header = root.commit().header.clone();
        header.fmt_features &= !engram_core::commit::PIECED_INDEX;
        header.writer_device_seq = reservation.device_seq();
        let commit = engram_core::commit::SignedCommit::build(
            header,
            &split.entries,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
        )
        .unwrap();
        let manifest = seal_fixture_object(
            &ks,
            &staging,
            mint(),
            ObjectType::Manifest,
            Encoding::Zstd,
            &commit.to_manifest_plaintext(&split.entries).unwrap(),
        );
        let pub_id = mint();
        let seq = store
            .record_generation_full(
                reservation,
                pub_id,
                commit.commit_hash(),
                manifest.object_id,
                0,
                initial.chunk_policy,
                1,
                0,
                &[],
                None,
            )
            .unwrap();
        let generation = store.generation(Some(seq)).unwrap().unwrap();

        struct CloudObjects {
            objects: std::collections::BTreeMap<String, Vec<u8>>,
            reads: std::sync::Mutex<std::collections::BTreeMap<String, usize>>,
            leaves: [[u8; 16]; 2],
            leaf_reads: std::sync::Mutex<(usize, usize, usize)>,
            second_leaf: std::sync::Condvar,
        }
        impl CloudObjectReader for CloudObjects {
            fn get_object(&self, id: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
                let name = hex16(id);
                *self.reads.lock().unwrap().entry(name.clone()).or_default() += 1;
                if self.leaves.contains(id) {
                    // Hold the first request open until its sibling starts. The
                    // timeout lets a serial reader finish and fail the concurrency check.
                    let mut reads = self.leaf_reads.lock().unwrap();
                    reads.0 += 1;
                    reads.1 += 1;
                    reads.2 = reads.2.max(reads.1);
                    if reads.0 == 1 {
                        (reads, _) = self
                            .second_leaf
                            .wait_timeout_while(reads, std::time::Duration::from_secs(2), |reads| {
                                reads.0 == 1
                            })
                            .unwrap();
                    } else {
                        self.second_leaf.notify_one();
                    }
                    reads.1 -= 1;
                }
                Ok(self.objects.get(&name).cloned())
            }
        }
        let mut cloud = CloudObjects {
            objects: exported_objects(&staging)
                .into_keys()
                .map(|name| {
                    let bytes = fs::read(staging.join(&name)).unwrap();
                    (name, bytes)
                })
                .collect(),
            reads: Default::default(),
            leaves,
            leaf_reads: Default::default(),
            second_leaf: Default::default(),
        };
        drop(db);
        fs::remove_dir_all(path.join("staging")).unwrap();
        fs::remove_dir_all(path.join("source")).unwrap();
        let output = path.join("export");
        let result = export_generation(
            store,
            state.keystore.as_ref().unwrap(),
            &ks,
            &cloud,
            seq,
            &output,
        )
        .unwrap();
        assert!(result.missing.is_empty(), "{result:?}");
        assert_eq!(*cloud.leaf_reads.lock().unwrap(), (2, 0, 2));
        let exported = exported_objects(&output);
        assert_eq!(result.objects, exported.len() as u64);
        assert_eq!(result.bytes, exported.values().sum::<u64>());
        // The page maps are read to learn the slabs they name, and copied.
        // One download has to serve both.
        assert_eq!(
            *cloud.reads.lock().unwrap(),
            exported
                .keys()
                .map(|name| (name.clone(), 1))
                .collect::<std::collections::BTreeMap<_, usize>>()
        );
        cloud.objects.get_mut(&hex16(&leaves[0])).unwrap()[0] ^= 1;
        let stopped = path.join("stopped-export");
        let failed = export_generation(
            store,
            state.keystore.as_ref().unwrap(),
            &ks,
            &cloud,
            seq,
            &stopped,
        );
        assert!(matches!(failed, Err(ExportError::ManifestInvalid { .. })));
        assert!(!stopped.exists());
        drop(cloud);

        // The export directory and the recovery code are all restore reads.
        let opened = open_export(&output, RecoveryInput::Code(&code)).unwrap();
        assert_eq!(opened.generation_seq, seq);
        assert_eq!(opened.key_epoch, generation.key_epoch);
        let restored = path.join("restored");
        engram_core::restore::materialize_selected(&opened.entries, None, &opened, &restored)
            .expect("PageDb restore must need only the export, not staging or cloud");
        assert_eq!(fs::read(restored.join("configs/pages")).unwrap(), expected);
        let expected_ids: BTreeSet<_> = split
            .closure
            .values()
            .flatten()
            .map(|r| r.object_id)
            .collect();
        let mut expected_names: BTreeSet<_> = expected_ids.iter().map(hex16).collect();
        expected_names.insert(hex16(&manifest.object_id));
        let objects = exported_objects(&output);
        assert_eq!(
            objects.keys().cloned().collect::<BTreeSet<_>>(),
            expected_names
        );
        assert_eq!(result.objects, objects.len() as u64);
        assert_eq!(result.bytes, objects.values().sum::<u64>());
        drop(state);
        fs::remove_dir_all(path).unwrap();
    }

    /// An export stands alone: from the export directory and the keystore it
    /// carries, the root authenticates, every index piece loads from that
    /// directory, every entry rebuilds with a matching `state_root`, and every
    /// payload the entries reference is present, including PageDb slabs. The reported counts cover
    /// exactly the object files written: the root, each piece and each
    /// payload.
    #[test]
    fn export_round_trip_rebuilds_every_entry_from_the_export_directory_alone() {
        let (path, state, generation, code) = fixture_with(|_, code| code.to_string());
        let staging = path.join("staging").join(hex16(&generation.pub_id));
        let ks = state.enrollment().unwrap();
        let staged_wire = fs::read(staging.join(hex16(&generation.manifest_object_id))).unwrap();
        let staged_root = authenticate_root(&ks, &generation, &staged_wire);
        let piece_rows = staged_root.piece_rows().to_vec();
        assert!(
            matches!(
                staged_root,
                engram_core::commit::AuthenticatedManifest::Pieced(_)
            ),
            "a new capture writes a pieced root"
        );
        assert!(!piece_rows.is_empty());
        let staging_clone = staging.clone();
        let mut fetch_staged = move |object_id: [u8; 16]| -> Result<Option<Vec<u8>>, String> {
            match fs::read(staging_clone.join(hex16(&object_id))) {
                Ok(wire) => Ok(Some(wire)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(error) => Err(error.to_string()),
            }
        };
        let staged_entries =
            crate::decode_generation_manifest(&generation, &ks, &staged_wire, &mut fetch_staged)
                .unwrap();

        let output = path.join("export");
        // Offline: every object must come from staging, and nothing the
        // export writes can come from a cloud read.
        let result = export_generation(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
            &ks,
            &Offline,
            generation.device_seq,
            &output,
        )
        .unwrap();
        assert!(result.missing.is_empty(), "{result:?}");

        // Everything below reads the export directory only, with the recovery
        // code standing in for the keys the export does not carry.
        let record = fs::read_to_string(output.join(MANIFEST_SHA256_RECORD)).unwrap();
        let manifest_name = record.split_whitespace().nth(1).unwrap().to_string();
        assert_eq!(manifest_name, hex16(&generation.manifest_object_id));
        let root_wire = fs::read(output.join(&manifest_name)).unwrap();
        let root = authenticate_root(&ks, &generation, &root_wire);
        assert_eq!(root.piece_rows(), piece_rows.as_slice());
        let piece_ids: BTreeSet<[u8; 16]> = piece_rows.iter().map(|row| row.object_id).collect();
        // With staging gone, every piece the restore loads comes from the
        // export directory.
        fs::remove_dir_all(path.join("staging")).unwrap();
        let opened = open_export(&output, RecoveryInput::Code(&code)).unwrap();
        assert_eq!(opened.generation_seq, generation.device_seq);
        assert_eq!(opened.entries, staged_entries);
        let source = &opened;
        let restored = path.join("restored");
        engram_core::restore::materialize_selected(&opened.entries, None, source, &restored)
            .unwrap();
        let file = &opened
            .entries
            .iter()
            .find(|entry| entry.entry_id == "configs/tree")
            .unwrap()
            .items[0];
        assert_eq!(fs::read(restored.join(&file.path)).unwrap(), b"payload");
        assert!(opened.entries.iter().any(|entry| entry
            .items
            .iter()
            .any(|item| engram_core::restore::page_map_tip(item).is_some())));
        assert_eq!(
            fs::read(restored.join("configs/pages")).unwrap(),
            fs::read(path.join("source/pages.db")).unwrap()
        );

        let objects = exported_objects(&output);
        let mut payloads = BTreeSet::new();
        for entry in &opened.entries {
            for item in &entry.items {
                if let Some(tip) = engram_core::restore::page_map_tip(item) {
                    let map = engram_core::restore::fetch_page_map(source, tip).unwrap();
                    payloads.extend(map.map_objects.iter().map(|object| object.object_id));
                    payloads.extend(
                        map.rows
                            .values()
                            .filter_map(|row| row.slab.as_ref().map(|slab| slab.object_id)),
                    );
                }
                for data in &item.data {
                    let id = match data {
                        DataRef::Whole { obj } => obj.object_id,
                        DataRef::Slice { slab, .. } => slab.object_id,
                    };
                    assert!(
                        objects.contains_key(&hex16(&id)),
                        "payload {} is missing from the export",
                        hex16(&id)
                    );
                    payloads.insert(id);
                }
            }
        }
        assert!(!payloads.is_empty());
        let mut expected_names: BTreeSet<String> = payloads.iter().map(hex16).collect();
        expected_names.extend(piece_ids.iter().map(hex16));
        expected_names.insert(manifest_name);
        assert_eq!(
            objects.keys().cloned().collect::<BTreeSet<_>>(),
            expected_names
        );
        assert_eq!(
            result.objects,
            (1 + piece_ids.len() + payloads.len()) as u64
        );
        assert_eq!(result.bytes, objects.values().sum::<u64>());
        drop(state);
        fs::remove_dir_all(path).unwrap();
    }

    /// Without every piece the closure cannot be derived, so the export
    /// refuses as `ManifestInvalid` and leaves no directory behind, whether
    /// the cloud reports the piece absent or cannot be reached.
    #[test]
    fn export_with_an_unavailable_piece_fails_manifest_invalid() {
        for cloud in [&Offline as &dyn CloudObjectReader, &Absent] {
            let (path, state, generation) = fixture();
            let staging = path.join("staging").join(hex16(&generation.pub_id));
            let ks = state.enrollment().unwrap();
            let wire = fs::read(staging.join(hex16(&generation.manifest_object_id))).unwrap();
            let root = authenticate_root(&ks, &generation, &wire);
            let piece = root.piece_rows().first().unwrap().object_id;
            fs::remove_file(staging.join(hex16(&piece))).unwrap();
            let output = path.join("export");
            let result = export_generation(
                state.store.as_ref().unwrap(),
                state.keystore.as_ref().unwrap(),
                &ks,
                &DynReader(cloud),
                generation.device_seq,
                &output,
            );
            assert!(
                matches!(result, Err(ExportError::ManifestInvalid { .. })),
                "{result:?}"
            );
            assert!(!output.exists());
            drop(state);
            fs::remove_dir_all(path).unwrap();
        }
    }

    /// Lets the tests pass differently-typed readers through one loop.
    struct DynReader<'a>(&'a dyn CloudObjectReader);
    impl CloudObjectReader for DynReader<'_> {
        fn get_object(&self, id: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
            self.0.get_object(id)
        }
    }
    #[test]
    fn export_accumulates_payload_transport_failure_as_missing() {
        for missing_slab in [false, true] {
            let (path, state, generation) = fixture();
            let staging = path.join("staging").join(hex16(&generation.pub_id));
            let wire = fs::read(staging.join(hex16(&generation.manifest_object_id))).unwrap();
            let ks = state.enrollment().unwrap();
            let staging_clone = staging.clone();
            let mut fetch_piece = move |object_id: [u8; 16]| -> Result<Option<Vec<u8>>, String> {
                let name = hex16(&object_id);
                match std::fs::read(staging_clone.join(&name)) {
                    Ok(wire) => Ok(Some(wire)),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(error) => Err(format!("staged read failed: {error}")),
                }
            };
            let entries =
                crate::decode_generation_manifest(&generation, &ks, &wire, &mut fetch_piece)
                    .unwrap();
            let id = if missing_slab {
                let tip = entries
                    .iter()
                    .flat_map(|entry| &entry.items)
                    .find_map(engram_core::restore::page_map_tip)
                    .unwrap();
                let source = ExportSource {
                    job: None,
                    dir: &staging,
                    keystore: &ks,
                    target: &Offline,
                    unreadable: Default::default(),
                    not_asked: Default::default(),
                    maps: Default::default(),
                };
                let map = engram_core::restore::fetch_page_map(&source, tip).unwrap();
                map.rows
                    .values()
                    .next()
                    .unwrap()
                    .slab
                    .as_ref()
                    .unwrap()
                    .object_id
            } else {
                let data = &entries
                    .iter()
                    .flat_map(|entry| &entry.items)
                    .find(|item| {
                        engram_core::restore::page_map_tip(item).is_none() && !item.data.is_empty()
                    })
                    .unwrap()
                    .data[0];
                match data {
                    DataRef::Whole { obj } => obj.object_id,
                    DataRef::Slice { slab, .. } => slab.object_id,
                }
            };
            fs::remove_file(staging.join(hex16(&id))).unwrap();
            let result = export_generation(
                state.store.as_ref().unwrap(),
                state.keystore.as_ref().unwrap(),
                &ks,
                &Offline,
                generation.device_seq,
                &path.join("export"),
            )
            .unwrap();
            assert_eq!(result.missing, vec![hex16(&id)]);
            drop(state);
            fs::remove_dir_all(path).unwrap();
        }
    }

    /// An export that has given up on the cloud still copies what is on this computer,
    /// and says nothing about the rest that it doesn't know.
    #[test]
    fn an_object_that_was_not_asked_for_is_not_missing() {
        struct GaveUp;
        impl CloudObjectReader for GaveUp {
            fn get_object(&self, _: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
                Err(cloud::CloudError::NotAsked)
            }
        }
        let (path, state, generation) = fixture();
        let staging = path.join("staging").join(hex16(&generation.pub_id));
        let export = |cloud: &dyn CloudObjectReader, name: &str| {
            export_generation(
                state.store.as_ref().unwrap(),
                state.keystore.as_ref().unwrap(),
                &state.enrollment().unwrap(),
                &DynReader(cloud),
                generation.device_seq,
                &path.join(name),
            )
            .unwrap()
        };
        let complete = export(&Offline, "complete");
        assert_eq!((complete.unreadable, complete.not_asked), (0, 0));
        let slab = hex16(&page_slab(&state, &generation, &staging).object_id);
        fs::remove_file(staging.join(&slab)).unwrap();

        let given_up = export(&GaveUp, "given-up");
        assert!(given_up.missing.is_empty(), "{given_up:?}");
        assert_eq!((given_up.unreadable, given_up.not_asked), (0, 1));
        assert_eq!(given_up.objects, complete.objects - 1);

        let failed = export(&Offline, "failed");
        assert_eq!(failed.missing, [slab]);
        assert_eq!((failed.unreadable, failed.not_asked), (1, 0));
        drop(state);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn export_without_a_page_map_fails_and_calls_only_an_absent_one_damage() {
        let (path, state, generation) = fixture();
        let staging = path.join("staging").join(hex16(&generation.pub_id));
        let wire = fs::read(staging.join(hex16(&generation.manifest_object_id))).unwrap();
        let ks = state.enrollment().unwrap();
        let entries = crate::decode_generation_manifest(&generation, &ks, &wire, &mut |id| {
            Ok(Some(fs::read(staging.join(hex16(&id))).unwrap()))
        })
        .unwrap();
        let tip = entries
            .iter()
            .flat_map(|entry| &entry.items)
            .find_map(engram_core::restore::page_map_tip)
            .unwrap();
        fs::remove_file(staging.join(hex16(&tip.object_id))).unwrap();
        let output = path.join("export");
        let store = state.store.as_ref().unwrap();
        let kf = state.keystore.as_ref().unwrap();
        let absent = crate::test_support::ExportObjectReader::default();
        let result = export_generation(store, kf, &ks, &absent, generation.device_seq, &output);
        assert!(
            matches!(result, Err(ExportError::ManifestInvalid { detail, .. }) if detail.contains("resolving page map"))
        );
        assert!(!output.exists());
        let result = export_generation(store, kf, &ks, &Offline, generation.device_seq, &output);
        assert!(
            matches!(result, Err(ExportError::ReadUnavailable { detail, .. }) if detail.contains("resolving page map"))
        );
        assert!(!output.exists());
        drop(state);
        fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn export_flushes_nested_destination_parents_deepest_first() {
        use std::{cell::RefCell, rc::Rc};

        let (path, state, generation) = fixture();
        let first = path.join("new");
        let second = first.join("nested");
        let output = second.join("export");
        let recorded = Rc::new(RefCell::new(Vec::new()));
        let observed = recorded.clone();
        engram_core::durability::set_test_barrier(Some(Box::new(move |directory| {
            observed.borrow_mut().push(directory.to_path_buf());
            Ok(())
        })));
        let result = export_generation(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
            &state.enrollment().unwrap(),
            &Offline,
            generation.device_seq,
            &output,
        );
        engram_core::durability::set_test_barrier(None);
        assert!(result.unwrap().missing.is_empty());
        assert_eq!(*recorded.borrow(), [output, second, first, path.clone()]);
        drop(state);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn failed_manifest_export_leaves_destination_rerunnable() {
        let (path, state, generation) = fixture();
        let output = path.join("export");
        fs::remove_file(
            path.join("staging")
                .join(hex16(&generation.pub_id))
                .join(hex16(&generation.manifest_object_id)),
        )
        .unwrap();
        assert!(export_generation(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
            &state.enrollment().unwrap(),
            &Offline,
            generation.device_seq,
            &output
        )
        .is_err());
        assert!(!output.exists());
        drop(state);
        fs::remove_dir_all(path).unwrap();
    }

    /// A destination that reaches the staging root through `..` or a symlink
    /// is inside it, though it does not start with the staging path as text.
    #[cfg(unix)]
    #[test]
    fn export_into_staging_through_dotdot_or_a_symlink_is_refused() {
        let (path, state, generation) = fixture();
        std::os::unix::fs::symlink(&path, path.join("alias")).unwrap();
        for dir in [
            path.join("alias/staging/out"),
            path.join("not-yet/../staging/out"),
        ] {
            let result = export_generation(
                state.store.as_ref().unwrap(),
                state.keystore.as_ref().unwrap(),
                &state.enrollment().unwrap(),
                &Offline,
                generation.device_seq,
                &dir,
            );
            assert!(
                matches!(result, Err(ExportError::InsideStaging)),
                "{}: {result:?}",
                dir.display()
            );
        }
        drop(state);
        fs::remove_dir_all(path).unwrap();
    }

    /// The exported keystore is the one that opened the manifest, not
    /// whatever the keystore file holds by the time the export copies it.
    #[test]
    fn exported_keystore_is_the_one_that_decoded_the_manifest() {
        let (path, state, generation, code) = fixture_with(|_, code| code.to_string());
        let ks = state.enrollment().unwrap();
        // The file on disk moves on after the keystore was loaded.
        fs::write(path.join("keystore.json"), b"{\"replaced\": true}").unwrap();
        let output = path.join("export");
        export_generation(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
            &ks,
            &Offline,
            generation.device_seq,
            &output,
        )
        .unwrap();
        let exported: keystore::PersistedState =
            serde_json::from_slice(&fs::read(output.join("keystore.json")).unwrap()).unwrap();
        assert_eq!(exported.account_id, ks.account_id);
        assert_eq!(exported.keyset_id, ks.keyset_id);
        assert_eq!(exported.wrapper_wire, ks.wrapper_wire);
        // The wrapper it carries yields the keystore's BMKs.
        let opened = open_export(&output, RecoveryInput::Code(&code)).unwrap();
        assert_eq!(
            opened
                .keys
                .bmks
                .iter()
                .map(|(e, k)| (*e, *k))
                .collect::<Vec<_>>(),
            ks.bmks
        );
        drop(state);
        fs::remove_dir_all(path).unwrap();
    }
}
