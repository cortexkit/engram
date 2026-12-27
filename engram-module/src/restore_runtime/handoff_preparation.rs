use std::{
    collections::BTreeMap,
    ffi::OsStr,
    path::{Path, PathBuf},
    sync::Arc,
};

use cortexkit_restore::{
    folder::{Computer, Destination, FolderEntry, Handoff, MAX_DOCUMENT_BYTES},
    run::restore_document_sha256,
};
use engram_core::{
    commit::{load_entries_batched, ItemKind, ManifestResolveError, PieceLoadOptions, Selection},
    restore_handoff::HandoffMetadata,
    restore_inventory::item_bytes,
};

use super::{
    handoff_source::{admit_source, AdmissionError, AdmittedSource, TrustedSelection},
    private_target::handoff_publication::{
        publish, ContentError, ContentRequest, PublicationError,
    },
    source::CLOUD_OBJECT_READS,
};
use crate::{
    capture::pieced_keys_from_keystore,
    cloud::{CloudRestorePin, CloudTarget},
    keystore::Keystore,
};

mod tests;

pub(super) struct Managed<'a> {
    pub progress: &'a engram_core::restore::RestoreCheckProgress,
    pub restore_run: &'a str,
    /// An empty, private directory already made by the coordinator on the module's volume.
    pub undo: &'a Path,
    /// Relative paths and kinds from the installed catalog, keyed by exact entry id.
    pub destinations: &'a BTreeMap<&'a str, Destination<'a>>,
}

pub(super) struct Request<'a> {
    pub selection: &'a TrustedSelection<'a>,
    pub managed: Managed<'a>,
    pub run_pin: Option<&'a CloudRestorePin>,
    pub target: Option<&'a CloudTarget>,
    pub keystore: Arc<Keystore>,
    pub store: &'a engram_store::EngramStore,
    pub data_dir: &'a Path,
    pub parent: &'a Path,
    pub name: &'a OsStr,
}

pub(super) struct PreparedHandoff {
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
pub(super) struct Warning {
    pub code: WarningCode,
    pub count: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum WarningCode {
    DroppedPrivilegedModeBits,
}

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

/// Prepare one module under the daemon's private handoff parent. Core must
/// budget space for the handoff and a second copy of the selected data in
/// private scratch on Engram's data volume. Nothing is installed into a live
/// module or recorded as its restored author here.
pub(super) fn prepare(request: Request<'_>) -> Result<PreparedHandoff, PrepareError> {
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
    let progress = managed.progress;
    let mut document = managed_document(metadata, managed)?;
    let selected = load_entries_batched(
        manifest,
        &pieced_keys_from_keystore(&keystore),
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
    let mut restore_id = [0; 16];
    getrandom::getrandom(&mut restore_id).map_err(|_| PrepareError::ScratchId)?;
    let (destination, document_sha256) = publish(parent, name, |stage| {
        stage.restore(ContentRequest {
            progress,
            restore_root: &data_dir.join("restore"),
            restore_id,
            entries: &selected.entries,
            source: &reader,
        })?;
        for entry in &mut document.entries {
            let to = entry.destination().ok_or(ContentError::EncodeDescriptor)?;
            entry.digest = Some(stage.entry_digest(&entry.path, to)?);
        }
        let bytes = serde_json::to_vec(&document).map_err(|_| ContentError::EncodeDescriptor)?;
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(ContentError::EncodeDescriptor);
        }
        Ok((restore_document_sha256(&bytes), bytes))
    })?;
    Ok(PreparedHandoff {
        destination,
        document_sha256,
        manifest_id: selection.manifest_id,
        commit_hash: selection.commit_hash,
        module: document.module,
        entry_count: selected.entries.len(),
        item_bytes,
        signer,
        warnings,
    })
}
