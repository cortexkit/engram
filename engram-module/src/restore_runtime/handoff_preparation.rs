use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    sync::Arc,
};

use engram_core::{
    commit::{load_entries_batched, ItemKind, ManifestResolveError, PieceLoadOptions, Selection},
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

pub(super) struct Request<'a> {
    pub selection: &'a TrustedSelection<'a>,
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
    #[error("could not encode the restore descriptor")]
    EncodeDescriptor,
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

/// Prepare one module under the daemon's private handoff parent. Core must
/// budget space for the handoff and a second copy of the selected data in
/// private scratch on Engram's data volume. Nothing is installed into a live
/// module or recorded as its restored author here.
pub(super) fn prepare(request: Request<'_>) -> Result<PreparedHandoff, PrepareError> {
    let Request {
        selection,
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
    let selected = load_entries_batched(
        manifest,
        &pieced_keys_from_keystore(&keystore),
        |ids| reader.find_manifest_pieces(ids),
        Selection::Subset(
            metadata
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
    let descriptor = metadata
        .to_json_bytes()
        .map_err(|_| PrepareError::EncodeDescriptor)?;
    let mut restore_id = [0; 16];
    getrandom::getrandom(&mut restore_id).map_err(|_| PrepareError::ScratchId)?;
    let (destination, ()) = publish(parent, name, |stage| {
        stage
            .restore(ContentRequest {
                restore_root: &data_dir.join("restore"),
                restore_id,
                entries: &selected.entries,
                source: &reader,
            })
            .map(|()| ((), descriptor))
    })?;
    Ok(PreparedHandoff {
        destination,
        manifest_id: selection.manifest_id,
        commit_hash: selection.commit_hash,
        module: metadata.module,
        entry_count: selected.entries.len(),
        item_bytes,
        signer,
        warnings,
    })
}
