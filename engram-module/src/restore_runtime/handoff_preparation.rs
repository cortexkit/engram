use std::{
    collections::BTreeMap,
    ffi::OsStr,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use cortexkit_restore::{
    folder::{Computer, Destination, FolderEntry, Handoff, MAX_DOCUMENT_BYTES},
    run::restore_document_sha256,
};
use engram_core::{
    commit::{
        load_entries_batched, AuthenticatedManifest, Item, ItemKind, ManifestResolveError,
        PieceLoadOptions, Selection,
    },
    restore_handoff::{build_handoff_metadata, HandoffMetadata, HandoffRequest},
    restore_inventory::item_bytes,
};

use super::{
    handoff_source::{AdmissionError, VerifiedManifest},
    private_target::handoff_publication::{
        publish_guarded, ContentError, ContentRequest, FolderShape, PublicationError,
    },
    source::CLOUD_OBJECT_READS,
};
use crate::{capture::pieced_keys_from_keystore, keystore::Keystore};

#[cfg(test)]
mod tests;

pub(super) struct Managed<'a> {
    pub progress: &'a engram_core::restore::RestoreCheckProgress,
    pub restore_run: &'a str,
    /// An empty, private directory already made by the coordinator on the module's volume.
    pub undo: &'a Path,
    /// Relative paths and kinds from the installed catalog, keyed by exact entry id.
    pub destinations: &'a BTreeMap<&'a str, Destination<'a>>,
    /// The module's data folder on this computer, to which the destinations are relative.
    pub data_here: &'a Path,
}

#[cfg(test)]
struct Request<'a> {
    selection: &'a super::handoff_source::TrustedSelection<'a>,
    pub managed: Managed<'a>,
    pub run_pin: Option<&'a crate::cloud::CloudRestorePin>,
    pub target: Option<&'a crate::cloud::CloudTarget>,
    pub keystore: std::sync::Arc<Keystore>,
    pub store: &'a engram_store::EngramStore,
    pub data_dir: &'a Path,
    pub parent: &'a Path,
    pub name: &'a OsStr,
}

#[cfg(test)]
struct PreparedHandoff {
    pub destination: PathBuf,
    pub document_sha256: String,
    pub manifest_id: [u8; 16],
    pub commit_hash: [u8; 32],
    pub module: String,
    pub entry_count: usize,
    pub item_bytes: u64,
    pub signer: [u8; 16],
    pub warnings: Vec<Warning>,
}

#[derive(Debug, PartialEq, Eq)]
struct Warning {
    pub code: WarningCode,
    pub count: usize,
}

#[derive(Debug, PartialEq, Eq)]
enum WarningCode {
    DroppedPrivilegedModeBits,
}

pub(super) struct VerifiedContent {
    pub document_sha256: String,
    pub bytes: u64,
    pub shape: FolderShape,
}

type PublishedContent = (PathBuf, VerifiedContent, Vec<Warning>);

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum PrepareError {
    #[error(transparent)]
    Admission(#[from] AdmissionError),
    #[error("a selected index piece is missing")]
    MissingSelectedPiece,
    #[error("could not read a selected index piece")]
    SelectedPieceUnavailable,
    #[error("selected index piece needs a key that is unavailable")]
    SelectedPieceKeyUnavailable,
    #[error("selected index failed verification")]
    InvalidSelectedIndex,
    #[error("selected content contains a symbolic link")]
    SymlinkItem,
    #[error("selected item bytes overflow")]
    ItemBytesOverflow,
    #[error("managed handoff needs a backup run, restore run, and absolute undo path")]
    InvalidManagedRun,
    #[error("managed handoff needs an installed destination for every selected entry")]
    MissingDestination,
    #[error("the restore descriptor does not satisfy the shared handoff contract")]
    InvalidDescriptor,
    #[error("could not obtain a private restore scratch identifier")]
    ScratchId,
    #[error(transparent)]
    Publication(#[from] PublicationError<ContentError>),
}

impl From<ManifestResolveError> for PrepareError {
    fn from(error: ManifestResolveError) -> Self {
        match error {
            ManifestResolveError::PieceMissing(_) => Self::MissingSelectedPiece,
            ManifestResolveError::PieceReadUnavailable(_)
            | ManifestResolveError::PieceFetchFailed(_) => Self::SelectedPieceUnavailable,
            ManifestResolveError::PieceKeyUnavailable(_) => Self::SelectedPieceKeyUnavailable,
            _ => Self::InvalidSelectedIndex,
        }
    }
}

fn managed_document(
    metadata: HandoffMetadata,
    managed: Managed<'_>,
) -> Result<Handoff, PrepareError> {
    let run = metadata.run.as_str();
    let valid_run = run.len() == 26
        || (run.len() == 32
            && run
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    let undo = managed.undo.to_str().filter(|_| managed.undo.is_absolute());
    let Some(undo) = undo.filter(|_| valid_run && !managed.restore_run.trim().is_empty()) else {
        return Err(PrepareError::InvalidManagedRun);
    };
    let entries = metadata
        .entries
        .into_iter()
        .map(|entry| {
            let to = managed
                .destinations
                .get(entry.id.as_str())
                .ok_or(PrepareError::MissingDestination)?;
            let mut selected = FolderEntry::new(entry.id, entry.path);
            selected.read_at_ms = Some(entry.read_at_ms);
            selected.to = Some(to.path().to_owned());
            selected.to_is = Some(to.word().to_owned());
            Ok(selected)
        })
        .collect::<Result<Vec<_>, PrepareError>>()?;
    let mut document = Handoff::new(metadata.module, entries)
        .with_run(metadata.run)
        .with_restore_run(managed.restore_run)
        .with_undo(undo)
        .with_computer(Computer {
            name: Some(metadata.computer.name),
            machine_id: metadata.computer.machine_id,
            ..Computer::default()
        });
    document.made_at_ms = Some(metadata.made_at_ms);
    document.this_computer = metadata.this_computer;

    // Validate the shared form without letting the codec open the staging path
    // for writing. Publication creates and flushes the file through its private handle.
    let value = serde_json::to_value(&document).map_err(|_| PrepareError::InvalidDescriptor)?;
    Handoff::from_value(value, &document.module).map_err(|_| PrepareError::InvalidDescriptor)
}

/// Whether what a `filetree` entry brings back is a file by itself, not a folder.
/// A catalog can name either, and the backup keeps no note of which it was: a file by
/// itself is one item under its own name. What stands here decides first, because a
/// folder can hold a single file with the folder's name, and a module can give its file
/// another name on this computer.
fn is_file_by_itself(items: &[Item], to: &str, data_here: &Path) -> bool {
    let [item] = items else {
        return false;
    };
    if item.kind != ItemKind::File || item.path.contains('/') {
        return false;
    }
    match std::fs::symlink_metadata(data_here.join(to)) {
        Ok(here) => here.is_file(),
        Err(_) => to.rsplit('/').next() == Some(item.path.as_str()),
    }
}

/// Prepare one module under the daemon's private handoff parent. Core must
/// budget space for the handoff and a second copy of the selected data in
/// private scratch on Engram's data volume. Nothing is installed into a live
/// module or recorded as its restored author here.
#[cfg(test)]
fn prepare(request: Request<'_>) -> Result<PreparedHandoff, PrepareError> {
    use super::handoff_source::{admit_source, AdmittedSource};
    let Request {
        selection,
        managed,
        run_pin,
        target,
        keystore,
        store,
        data_dir,
        parent,
        name,
    } = request;
    let AdmittedSource {
        reader,
        manifest,
        metadata,
        signer,
        ..
    } = admit_source(
        selection,
        run_pin,
        target,
        keystore.clone(),
        store,
        &data_dir.join("staging"),
    )?;
    let module = metadata.module.clone();
    let entry_count = metadata.entries.len();
    let progress = managed.progress;
    let data_here = managed.data_here;
    let document = managed_document(metadata, managed)?;
    let (destination, complete, warnings) = prepare_content(
        manifest,
        document,
        data_here,
        progress,
        Paths {
            data_dir,
            parent,
            name,
        },
        &keystore,
        &reader,
        Progress {
            bytes_total: None,
            bytes_done: None,
        },
        |_| Ok(()),
    )?;
    Ok(PreparedHandoff {
        destination,
        document_sha256: complete.document_sha256,
        manifest_id: selection.manifest_id,
        commit_hash: selection.commit_hash,
        module,
        entry_count,
        item_bytes: complete.bytes,
        signer,
        warnings,
    })
}

pub(super) struct Paths<'a> {
    pub data_dir: &'a Path,
    pub parent: &'a Path,
    pub name: &'a OsStr,
}

pub(super) struct Progress<'a> {
    pub bytes_total: Option<&'a AtomicU64>,
    pub bytes_done: Option<&'a AtomicU64>,
}

pub(super) struct VerifiedRequest<'a> {
    pub managed: Managed<'a>,
    pub handoff: HandoffRequest<'a>,
    pub entry_ids: &'a [String],
    pub paths: Paths<'a>,
    pub progress: Progress<'a>,
}

pub(super) fn prepare_verified(
    source: VerifiedManifest,
    keys: &Keystore,
    request: VerifiedRequest<'_>,
    authorize: impl FnOnce(&VerifiedContent) -> Result<(), ContentError>,
) -> Result<VerifiedContent, PrepareError> {
    let progress = request.managed.progress;
    let data_here = request.managed.data_here;
    let document = if request.entry_ids.is_empty() {
        let mut document = Handoff::new(request.handoff.module, Vec::new())
            .with_run(request.handoff.run)
            .with_restore_run(request.managed.restore_run)
            .with_undo(
                request
                    .managed
                    .undo
                    .to_str()
                    .ok_or(PrepareError::InvalidManagedRun)?,
            )
            .with_computer(Computer {
                name: Some(request.handoff.computer_name.to_owned()),
                machine_id: request.handoff.machine_id.map(str::to_owned),
                ..Computer::default()
            });
        document.made_at_ms = source
            .manifest
            .read_times()
            .values()
            .max()
            .map(|time| time / 1_000);
        document.this_computer = request.handoff.this_computer;
        document
    } else {
        let metadata =
            build_handoff_metadata(&source.manifest, &request.handoff, request.entry_ids)
                .map_err(AdmissionError::from)?;
        managed_document(metadata, request.managed)?
    };
    let (_, complete, _) = prepare_content(
        source.manifest,
        document,
        data_here,
        progress,
        request.paths,
        keys,
        &source.reader,
        request.progress,
        authorize,
    )?;
    Ok(complete)
}

#[allow(clippy::too_many_arguments)]
fn prepare_content(
    manifest: AuthenticatedManifest,
    mut document: Handoff,
    data_here: &Path,
    progress: &engram_core::restore::RestoreCheckProgress,
    paths: Paths<'_>,
    keystore: &Keystore,
    reader: &super::source::StagingSource,
    counters: Progress<'_>,
    authorize: impl FnOnce(&VerifiedContent) -> Result<(), ContentError>,
) -> Result<PublishedContent, PrepareError> {
    let Paths {
        data_dir,
        parent,
        name,
    } = paths;
    let selected = load_entries_batched(
        manifest,
        &pieced_keys_from_keystore(keystore),
        |ids| reader.find_manifest_pieces(ids),
        Selection::Subset(
            document
                .entries
                .iter()
                .map(|entry| entry.id.clone())
                .collect(),
        ),
        PieceLoadOptions {
            width: CLOUD_OBJECT_READS,
            keep_piece_wires: false,
        },
    )?;
    for entry in &mut document.entries {
        let Some(Destination::Folder(to)) = entry.destination() else {
            continue;
        };
        let by_itself = selected.entries.iter().any(|backed_up| {
            backed_up.entry_id == entry.id && is_file_by_itself(&backed_up.items, to, data_here)
        });
        if by_itself {
            entry.to_is = Some(Destination::File(to).word().to_owned());
        }
    }
    let mut privileged_modes = 0;
    for item in selected.entries.iter().flat_map(|entry| &entry.items) {
        if item.kind == ItemKind::Symlink {
            return Err(PrepareError::SymlinkItem);
        }
        if item.kind != ItemKind::Tombstone && item.mode & 0o7000 != 0 {
            privileged_modes += 1;
        }
    }
    let warnings = (privileged_modes != 0)
        .then_some(Warning {
            code: WarningCode::DroppedPrivilegedModeBits,
            count: privileged_modes,
        })
        .into_iter()
        .collect();
    let item_bytes = item_bytes(&selected.entries).map_err(|_| PrepareError::ItemBytesOverflow)?;
    if let Some(total) = counters.bytes_total {
        total.store(item_bytes, Ordering::Relaxed);
    }
    let mut restore_id = [0; 16];
    getrandom::getrandom(&mut restore_id).map_err(|_| PrepareError::ScratchId)?;
    let (destination, complete) = publish_guarded(
        parent,
        name,
        |stage| {
            let file_destinations = document
                .entries
                .iter()
                .filter_map(|entry| match entry.destination() {
                    Some(Destination::File(path)) => Some((entry.path.as_str(), path)),
                    _ => None,
                })
                .collect::<Vec<_>>();
            stage.restore(ContentRequest {
                progress,
                done: counters.bytes_done,
                restore_root: &data_dir.join("restore"),
                restore_id,
                entries: &selected.entries,
                source: reader,
                file_destinations: &file_destinations,
            })?;
            for entry in &mut document.entries {
                let to = entry.destination().ok_or(ContentError::EncodeDescriptor)?;
                entry.digest = Some(stage.entry_digest(&entry.path, to)?);
            }
            let bytes =
                serde_json::to_vec(&document).map_err(|_| ContentError::EncodeDescriptor)?;
            if bytes.len() > MAX_DOCUMENT_BYTES {
                return Err(ContentError::EncodeDescriptor);
            }
            let complete = VerifiedContent {
                document_sha256: restore_document_sha256(&bytes),
                bytes: item_bytes,
                shape: stage.folder_shape()?,
            };
            Ok((complete, bytes))
        },
        authorize,
    )?;
    Ok((destination, complete, warnings))
}
