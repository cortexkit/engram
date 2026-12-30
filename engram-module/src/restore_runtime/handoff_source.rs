use std::{path::Path, sync::Arc};

use engram_core::{
    commit::{AuthenticatedManifest, ManifestResolveError},
    restore_handoff::{build_handoff_metadata, HandoffError, HandoffMetadata, HandoffRequest},
};

use super::source::{ManifestRootReadError, StagingSource};
use crate::{
    cloud::{typed_refusal_code, CloudError, CloudRestorePin, CloudTarget},
    generation_deletions::{
        cloud_generation_row, generation_commit_hash, generation_manifest_id, ReadChain,
    },
    hex16,
    keystore::Keystore,
};

#[cfg(test)]
mod tests;

pub(super) struct TrustedSelection<'a> {
    pub(super) account_id: [u8; 16],
    pub(super) keyset_id: [u8; 16],
    pub(super) device: [u8; 16],
    pub(super) rank: u64,
    pub(super) manifest_id: [u8; 16],
    pub(super) commit_hash: [u8; 32],
    pub(super) request: HandoffRequest<'a>,
    pub(super) entry_ids: &'a [&'a str],
}

pub(super) struct AdmittedSource {
    pub(super) reader: StagingSource,
    pub(super) manifest: AuthenticatedManifest,
    pub(super) manifest_wire_len: u64,
    pub(super) metadata: HandoffMetadata,
    pub(super) signer: [u8; 16],
}

/// No source diagnostic includes data from the cloud reply, manifest or disk.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum AdmissionError {
    #[error("selected account does not match the keystore")]
    AccountMismatch,
    #[error("selected keyset does not match the keystore")]
    KeysetMismatch,
    #[error("handoff needs an authenticated cloud target")]
    CloudRequired,
    #[error("handoff needs current run pin evidence")]
    RunPinRequired,
    #[error("run pin does not match the selected cloud generation")]
    RunPinMismatch,
    #[error("selected generation is absent from the cloud")]
    GenerationGone,
    #[error("selected generation is no longer restorable")]
    GenerationNotRestorable,
    #[error("selected generation was deleted in the signed account history")]
    GenerationDeleted,
    #[error("could not read the selected generation from the cloud")]
    GenerationReadFailed,
    #[error("could not take a preparation pin")]
    PreparationPinFailed,
    #[error("could not verify the account's control chain")]
    ControlChainUnavailable,
    #[error("selected manifest does not match the generation")]
    ManifestMismatch,
    #[error("selected commit does not match the generation")]
    CommitMismatch,
    #[error("manifest's signed generation number does not match the selection")]
    RankMismatch,
    #[error("could not read the selected manifest")]
    ManifestUnavailable,
    #[error("could not authenticate the selected manifest")]
    ManifestInvalid,
    #[error("keystore cannot open the selected manifest's key epoch")]
    ManifestKeyUnavailable,
    #[error("could not resolve the manifest's signer")]
    UnresolvedSigner,
    #[error("selected device does not match the manifest's signer")]
    SignerMismatch,
    #[error("could not read the staging ledger")]
    LocalLedgerUnavailable,
    #[error(transparent)]
    Selection(#[from] HandoffError),
}

impl From<ManifestRootReadError> for AdmissionError {
    fn from(error: ManifestRootReadError) -> Self {
        use ManifestResolveError::{
            CommitHashMismatch, ControlHeadNotFound, ObjectIdMismatch, UnauthorizedSignature,
        };
        match error {
            ManifestRootReadError::Unavailable(_) => Self::ManifestUnavailable,
            ManifestRootReadError::KeyUnavailable => Self::ManifestKeyUnavailable,
            ManifestRootReadError::Verification(ObjectIdMismatch) => Self::ManifestMismatch,
            ManifestRootReadError::Verification(CommitHashMismatch) => Self::CommitMismatch,
            ManifestRootReadError::Verification(UnauthorizedSignature | ControlHeadNotFound) => {
                Self::UnresolvedSigner
            }
            ManifestRootReadError::Invalid(_) | ManifestRootReadError::Verification(_) => {
                Self::ManifestInvalid
            }
        }
    }
}

/// Admit the fixed source before reading any selected pieces or preparing files.
/// The run coordinator attests that its borrowed pin is current. The identity
/// comparison is local; it does not inspect, renew or release that pin on the Worker.
/// The returned reader owns a separate pin for preparation and checks it even
/// when reading pieces and items from staging.
pub(super) fn admit_source(
    selection: &TrustedSelection<'_>,
    run_pin: Option<&CloudRestorePin>,
    target: Option<&CloudTarget>,
    keystore: Arc<Keystore>,
    store: &engram_store::EngramStore,
    staging_root: &Path,
) -> Result<AdmittedSource, AdmissionError> {
    use AdmissionError::*;

    let TrustedSelection {
        account_id,
        keyset_id,
        device,
        rank,
        manifest_id,
        commit_hash,
        request,
        entry_ids,
    } = *selection;
    if account_id != keystore.account_id {
        return Err(AccountMismatch);
    }
    if keyset_id != keystore.keyset_id {
        return Err(KeysetMismatch);
    }
    let target = target.ok_or(CloudRequired)?;
    if !run_pin
        .ok_or(RunPinRequired)?
        .matches_generation(target, account_id, device, rank)
    {
        return Err(RunPinMismatch);
    }

    let current_row = || {
        cloud_generation_row(target, &keystore, device, rank, true)
            .map_err(|_| GenerationReadFailed)
    };
    let preparation_pin =
        match CloudRestorePin::acquire_generation(target.clone(), account_id, device, rank) {
            Ok(pin) => pin,
            Err(CloudError::Rejected(409, body))
                if typed_refusal_code(&body).as_deref() == Some("generation_not_restorable") =>
            {
                return Err(if current_row()?.is_some() {
                    GenerationNotRestorable
                } else {
                    GenerationGone
                });
            }
            Err(_) => return Err(PreparationPinFailed),
        };

    // The pin request identifies a generation by number, not by content. Read
    // that exact row after setting the pin; staging records and the head are
    // not evidence that the number still names this backup.
    let row = current_row()?.ok_or(GenerationGone)?;
    if generation_manifest_id(&row).map_err(|_| GenerationReadFailed)? != manifest_id {
        return Err(ManifestMismatch);
    }
    if generation_commit_hash(&row).map_err(|_| GenerationReadFailed)? != commit_hash {
        return Err(CommitMismatch);
    }
    match row["state"].as_str() {
        Some("retained" | "quarantined") => {}
        // A retired generation can still grant a pin for entries it holds as
        // last copies. That pin does not protect the full backup.
        Some("retired" | "removing") => return Err(GenerationNotRestorable),
        _ => return Err(GenerationReadFailed),
    }
    let chain = ReadChain::read(&keystore, target).map_err(|_| ControlChainUnavailable)?;
    chain
        .check(device, rank, Some(manifest_id))
        .map_err(|_| GenerationDeleted)?;
    let verifier = chain
        .manifest_verifier()
        .map_err(|_| ControlChainUnavailable)?;

    let local_stage = if device == keystore.device_pseudonym {
        store
            .generation(Some(rank))
            .map_err(|_| LocalLedgerUnavailable)?
            .filter(|row| row.manifest_object_id == manifest_id && row.commit_hash == commit_hash)
    } else {
        None
    };
    let staged_publication = local_stage.as_ref().map_or_else(
        || format!("cloud-{}-{rank}", hex16(&device)),
        |row| hex16(&row.pub_id),
    );
    preparation_pin
        .ensure_valid()
        .map_err(|_| PreparationPinFailed)?;
    let reader = StagingSource {
        staging_dir: staging_root.join(staged_publication),
        staging_root: staging_root.to_path_buf().into(),
        cloud: Some(target.clone()),
        cloud_holds_objects: true,
        restore_pin: Some(preparation_pin),
        keystore,
        missing_cloud_objects: Default::default(),
        job_reads: None,
        repeated: None,
    };
    // Manifest opening binds the object id and the keystore's account and
    // keyset, already matched to the selection, in the authenticated envelope.
    let (manifest, manifest_wire_len, _) = reader.read_manifest_root_checked(
        manifest_id,
        commit_hash,
        local_stage.map(|row| row.key_epoch),
        Some(&verifier),
    )?;
    let signer = verifier
        .signer_pseudonym(manifest.commit(), &commit_hash)
        .ok_or(UnresolvedSigner)?;
    if signer != device {
        return Err(SignerMismatch);
    }
    if manifest.commit().header.writer_device_seq != rank {
        return Err(RankMismatch);
    }
    let metadata = build_handoff_metadata(&manifest, &request, entry_ids)?;
    Ok(AdmittedSource {
        reader,
        manifest,
        manifest_wire_len,
        metadata,
        signer,
    })
}
