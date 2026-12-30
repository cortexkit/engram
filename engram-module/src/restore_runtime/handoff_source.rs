use std::{path::Path, sync::Arc};

#[cfg(test)]
use engram_core::restore_handoff::{build_handoff_metadata, HandoffMetadata, HandoffRequest};
use engram_core::{
    commit::{AuthenticatedManifest, ManifestResolveError},
    restore_handoff::HandoffError,
};

use super::source::{ManifestRootReadError, ManifestVerifier, StagingSource};
use crate::{
    cloud::{CloudRestorePin, CloudTarget},
    generation_deletions::{
        cloud_generation_row, generation_commit_hash, generation_manifest_id, ReadChain,
    },
    hex16,
    keystore::Keystore,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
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

#[cfg(test)]
pub(super) struct AdmittedSource {
    pub(super) reader: StagingSource,
    pub(super) manifest: AuthenticatedManifest,
    pub(super) manifest_wire_len: u64,
    pub(super) metadata: HandoffMetadata,
    pub(super) signer: [u8; 16],
}

pub(super) struct VerifiedManifest {
    pub reader: StagingSource,
    pub manifest: AuthenticatedManifest,
    #[cfg(test)]
    pub wire_len: u64,
    #[cfg(test)]
    pub signer: [u8; 16],
}

#[derive(Clone, Copy)]
pub(super) struct BackupIdentity {
    pub device: [u8; 16],
    pub rank: u64,
    pub manifest_id: [u8; 16],
    pub commit_hash: [u8; 32],
}

/// No source diagnostic includes data from the cloud reply, manifest or disk.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum AdmissionError {
    #[error("selected account does not match the keystore")]
    #[cfg(test)]
    AccountMismatch,
    #[error("selected keyset does not match the keystore")]
    #[cfg(test)]
    KeysetMismatch,
    #[error("handoff needs an authenticated cloud target")]
    #[cfg(test)]
    CloudRequired,
    #[error("handoff needs current run pin evidence")]
    #[cfg(test)]
    RunPinRequired,
    #[error("run pin does not match the selected cloud generation")]
    #[cfg(test)]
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
#[cfg(test)]
pub(super) fn admit_source(
    selection: &TrustedSelection<'_>,
    run_pin: Option<&CloudRestorePin>,
    target: Option<&CloudTarget>,
    keystore: Arc<Keystore>,
    store: &engram_store::EngramStore,
    staging_root: &Path,
) -> Result<AdmittedSource, AdmissionError> {
    use crate::cloud::{typed_refusal_code, CloudError};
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

    let verified = verify_manifest(
        BackupIdentity {
            device,
            rank,
            manifest_id,
            commit_hash,
        },
        Some(preparation_pin),
        target,
        keystore,
        store,
        staging_root,
    )?;
    let metadata = build_handoff_metadata(&verified.manifest, &request, entry_ids)?;
    Ok(AdmittedSource {
        reader: verified.reader,
        manifest: verified.manifest,
        manifest_wire_len: verified.wire_len,
        metadata,
        signer: verified.signer,
    })
}

#[derive(Clone, Copy)]
enum SourcePolicy {
    Restore,
    Reuse,
}

fn check_generation(
    backup: BackupIdentity,
    target: &CloudTarget,
    keystore: &Keystore,
    policy: SourcePolicy,
) -> Result<(), AdmissionError> {
    use AdmissionError::*;

    // The rank alone does not identify a backup: compare the immutable identity.
    let row = cloud_generation_row(target, keystore, backup.device, backup.rank, true)
        .map_err(|_| GenerationReadFailed)?
        .ok_or(GenerationGone)?;
    if generation_manifest_id(&row).map_err(|_| GenerationReadFailed)? != backup.manifest_id {
        return Err(ManifestMismatch);
    }
    if generation_commit_hash(&row).map_err(|_| GenerationReadFailed)? != backup.commit_hash {
        return Err(CommitMismatch);
    }
    match (row["state"].as_str(), policy) {
        (Some("retained"), _) | (Some("quarantined"), SourcePolicy::Restore) => Ok(()),
        // A retired generation can still grant a pin for entries it holds as
        // last copies. That pin does not protect the full backup.
        (Some("retired" | "removing" | "quarantined"), _) => Err(GenerationNotRestorable),
        _ => Err(GenerationReadFailed),
    }
}

fn checked_verifier(
    backup: BackupIdentity,
    target: &CloudTarget,
    keystore: &Keystore,
    policy: SourcePolicy,
) -> Result<ManifestVerifier, AdmissionError> {
    use AdmissionError::*;

    let chain = ReadChain::read(keystore, target).map_err(|(code, _)| {
        if matches!(policy, SourcePolicy::Restore)
            || matches!(
                code.as_str(),
                "cloud_unreachable" | crate::https::CERTIFICATE_UNVERIFIED_CODE
            )
        {
            ControlChainUnavailable
        } else {
            ManifestInvalid
        }
    })?;
    chain
        .check(backup.device, backup.rank, Some(backup.manifest_id))
        .map_err(|_| GenerationDeleted)?;
    chain.manifest_verifier().map_err(|_| match policy {
        SourcePolicy::Restore => ControlChainUnavailable,
        SourcePolicy::Reuse => ManifestInvalid,
    })
}

fn check_signed_identity(
    backup: BackupIdentity,
    verifier: &ManifestVerifier,
    manifest: &AuthenticatedManifest,
) -> Result<[u8; 16], AdmissionError> {
    use AdmissionError::*;
    let signer = verifier
        .signer_pseudonym(manifest.commit(), &backup.commit_hash)
        .ok_or(UnresolvedSigner)?;
    if signer != backup.device {
        return Err(SignerMismatch);
    }
    if manifest.commit().header.writer_device_seq != backup.rank {
        return Err(RankMismatch);
    }
    Ok(signer)
}

#[derive(Debug)]
pub(crate) enum ReuseReadError {
    Missing,
    Damaged,
    Unanswered,
}

impl From<AdmissionError> for ReuseReadError {
    fn from(error: AdmissionError) -> Self {
        match error {
            AdmissionError::GenerationGone
            | AdmissionError::GenerationNotRestorable
            | AdmissionError::GenerationDeleted => Self::Missing,
            AdmissionError::GenerationReadFailed | AdmissionError::ControlChainUnavailable => {
                Self::Unanswered
            }
            _ => Self::Damaged,
        }
    }
}

pub(super) fn check_reuse_generation(
    backup: BackupIdentity,
    target: &CloudTarget,
    keystore: &Keystore,
) -> Result<(), ReuseReadError> {
    check_generation(backup, target, keystore, SourcePolicy::Reuse).map_err(Into::into)
}

/// A local copy cannot prove that the reservation can name this source.
pub(super) fn verify_manifest_for_reuse(
    backup: BackupIdentity,
    key_epoch: u32,
    target: &CloudTarget,
    keystore: &Keystore,
) -> Result<AuthenticatedManifest, ReuseReadError> {
    check_reuse_generation(backup, target, keystore)?;
    let verifier = checked_verifier(backup, target, keystore, SourcePolicy::Reuse)?;
    let wire = target
        .get_object(
            &backup.manifest_id,
            crate::cloud::object_read_metrics::ObjectReadCaller::Capture,
        )
        .map_err(|_| ReuseReadError::Unanswered)?
        .ok_or(ReuseReadError::Missing)?;
    let (manifest, _, _) = StagingSource::authenticate_manifest_root(
        keystore,
        backup.manifest_id,
        backup.commit_hash,
        Some(key_epoch),
        Some(&verifier),
        (wire, None),
    )
    .map_err(|_| ReuseReadError::Damaged)?;
    check_signed_identity(backup, &verifier, &manifest)?;
    Ok(manifest)
}

/// Verify the signed source independently of any one module's entry selection.
pub(super) fn verify_manifest(
    backup: BackupIdentity,
    pin: Option<CloudRestorePin>,
    target: &CloudTarget,
    keystore: Arc<Keystore>,
    store: &engram_store::EngramStore,
    staging_root: &Path,
) -> Result<VerifiedManifest, AdmissionError> {
    use AdmissionError::*;

    let BackupIdentity {
        device,
        rank,
        manifest_id,
        commit_hash,
    } = backup;

    check_generation(backup, target, &keystore, SourcePolicy::Restore)?;
    let verifier = checked_verifier(backup, target, &keystore, SourcePolicy::Restore)?;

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
    if let Some(pin) = &pin {
        pin.ensure_valid().map_err(|_| PreparationPinFailed)?;
    }
    let reader = StagingSource {
        staging_dir: staging_root.join(staged_publication),
        staging_root: staging_root.to_path_buf().into(),
        cloud: Some(target.clone()),
        cloud_holds_objects: true,
        restore_pin: pin,
        keystore,
        missing_cloud_objects: Default::default(),
        job_reads: None,
        repeated: None,
    };
    // Manifest opening binds the object id and the keystore's account and
    // keyset, already matched to the selection, in the authenticated envelope.
    let (manifest, _manifest_wire_len, _) = reader.read_manifest_root_checked(
        manifest_id,
        commit_hash,
        local_stage.map(|row| row.key_epoch),
        Some(&verifier),
    )?;
    let _signer = check_signed_identity(backup, &verifier, &manifest)?;
    Ok(VerifiedManifest {
        reader,
        manifest,
        #[cfg(test)]
        wire_len: _manifest_wire_len,
        #[cfg(test)]
        signer: _signer,
    })
}
