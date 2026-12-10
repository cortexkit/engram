use super::super::{list::GenerationPage, list::GenerationState, Refusal};
use crate::cloud::{self, CloudTarget};
use crate::keystore::Keystore;
use crate::restore_runtime::source::{
    fetch_manifest_verifier, ordered_cloud_reads, ObjectRead, CLOUD_OBJECT_READS,
};
use engram_core::commit::{
    load_entries_batched, AuthenticatedManifest, CommitRef, Entry, ManifestResolveError,
    PieceLoadOptions, Selection,
};
use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

pub(super) type Account = ([u8; 16], u32);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct GenerationKey {
    pub(super) computer: [u8; 16],
    pub(super) rank: u64,
    pub(super) object_id: [u8; 16],
    pub(super) commit_hash: [u8; 32],
}

impl GenerationKey {
    pub(super) fn read(
        target: &CloudTarget,
        ks: &Keystore,
        computer: [u8; 16],
        rank: u64,
    ) -> Result<Self, Refusal> {
        // Start just before the requested key so one page is enough. On this
        // fresh target, the token issued for the page is reused for object
        // reads and any historical chain reads.
        let row = GenerationPage::read(target, ks, Some((computer, rank - 1)))?
            .rows
            .into_iter()
            .next()
            .filter(|row| {
                row.device == computer
                    && row.rank == rank
                    && matches!(
                        row.state,
                        GenerationState::Retained | GenerationState::Quarantined
                    )
            })
            .ok_or_else(|| {
                (
                    "not_found".into(),
                    "No restorable generation matches this computer and generation.".into(),
                )
            })?;
        let commit_hash = row
            .commit_hash
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .and_then(cloud::hex_array)
            .ok_or_else(|| {
                (
                    "cloud_read_error".into(),
                    "The cloud generation has no valid commit hash.".into(),
                )
            })?;
        Ok(Self {
            computer,
            rank,
            object_id: row.manifest_id,
            commit_hash,
        })
    }
}

const CACHED_ROOTS: usize = 8;

#[derive(Default)]
pub(crate) struct BrowseCache(Mutex<CachedRoots>);

#[derive(Default)]
struct CachedRoots {
    account: Option<Account>,
    roots: VecDeque<(GenerationKey, Arc<AuthenticatedManifest>)>,
}

impl BrowseCache {
    pub(super) fn for_account(&self, account: Option<Account>) {
        let mut cache = self.0.lock().unwrap();
        if cache.account != account {
            cache.account = account;
            cache.roots.clear();
        }
    }

    pub(super) fn root(
        &self,
        target: &CloudTarget,
        ks: &Keystore,
        account: Account,
        key: GenerationKey,
    ) -> Result<Arc<AuthenticatedManifest>, Refusal> {
        {
            let mut cache = self.0.lock().unwrap();
            if cache.account == Some(account) {
                if let Some(position) = cache.roots.iter().position(|(id, _)| *id == key) {
                    let hit = cache.roots.remove(position).unwrap();
                    let root = Arc::clone(&hit.1);
                    cache.roots.push_front(hit);
                    return Ok(root);
                }
            }
        }
        let root = Arc::new(read_root(target, ks, key)?);
        let mut cache = self.0.lock().unwrap();
        if cache.account == Some(account) && !cache.roots.iter().any(|(id, _)| *id == key) {
            cache.roots.push_front((key, Arc::clone(&root)));
            cache.roots.truncate(CACHED_ROOTS);
        }
        Ok(root)
    }
}

fn signer_unverified() -> Refusal {
    (
        "browse_signer_unverified".into(),
        "The signed account history does not verify this restore point's signer.".into(),
    )
}

fn corrupt_root() -> Refusal {
    (
        "object_corrupt".into(),
        "The published manifest could not be verified.".into(),
    )
}

fn read_root(
    target: &CloudTarget,
    ks: &Keystore,
    key: GenerationKey,
) -> Result<AuthenticatedManifest, Refusal> {
    let wire = target
        .get_object(
            &key.object_id,
            crate::cloud::object_read_metrics::ObjectReadCaller::Browse,
        )
        .map_err(|_| {
            (
                "cloud_read_error".into(),
                "The cloud manifest could not be read.".into(),
            )
        })?
        .ok_or_else(|| {
            (
                "objects_unavailable".into(),
                "The cloud manifest is no longer available.".into(),
            )
        })?;
    let header = envelope::parse_header(&wire).map_err(|_| corrupt_root())?;
    let ctx = ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: key.object_id,
        object_type: ObjectType::Manifest,
        key_epoch: header.key_epoch,
        encoding: Encoding::Zstd,
    };
    let bmk = ks.bmk_for_epoch(ctx.key_epoch).ok_or_else(|| {
        (
            "keystore_corrupt".into(),
            "The generation's backup key is unavailable.".into(),
        )
    })?;
    let plaintext = envelope::open(&bmk, &ctx, &wire).map_err(|_| corrupt_root())?;
    let expected = CommitRef {
        object_id: key.object_id,
        commit_hash: key.commit_hash,
        key_epoch: ctx.key_epoch,
        encoding_id: ctx.encoding as u8,
    };

    // The minted token is bound to the keystore's verified current head.
    // Only that head can use the current roster without a history read.
    let current_key = if key.computer == ks.device_pseudonym {
        Some(ed25519_dalek::SigningKey::from_bytes(&ks.device_seed).verifying_key())
    } else {
        ks.roster_devices.iter().find_map(|(pubkey, device)| {
            (*device == key.computer)
                .then(|| ed25519_dalek::VerifyingKey::from_bytes(pubkey).ok())
                .flatten()
        })
    };
    if let Some(current_key) = current_key {
        match engram_core::commit::verify_manifest_root_object(
            key.object_id,
            &plaintext,
            &expected,
            Some(ks.control_head),
            &[current_key],
        ) {
            Ok(root) => return check_generation(root, key),
            Err(
                ManifestResolveError::ControlHeadMismatch
                | ManifestResolveError::UnauthorizedSignature,
            ) => {}
            Err(_) => return Err(corrupt_root()),
        }
    }

    // Restore verifies older signatures with the roster at the signed head,
    // including signatures by devices since removed. The verified root can
    // serve later pages without another history read while it is cached.
    let verifier = fetch_manifest_verifier(Some(target), &ks.account_id)
        .map_err(|(code, _)| {
            (
                code,
                "The cloud account history could not be verified.".into(),
            )
        })?
        .expect("a cloud target was supplied");
    let root = verifier
        .verify_root_object(key.object_id, &plaintext, &expected, None)
        .map_err(|error| match error {
            ManifestResolveError::UnauthorizedSignature
            | ManifestResolveError::ControlHeadNotFound => signer_unverified(),
            _ => corrupt_root(),
        })?;
    if verifier.signer_pseudonym(root.commit(), &key.commit_hash) != Some(key.computer) {
        return Err(signer_unverified());
    }
    check_generation(root, key)
}

fn check_generation(
    root: AuthenticatedManifest,
    key: GenerationKey,
) -> Result<AuthenticatedManifest, Refusal> {
    let header = &root.commit().header;
    if header.writer_device_id != key.computer || header.writer_device_seq != key.rank {
        return Err(corrupt_root());
    }
    Ok(root)
}

pub(super) fn read_entries(
    target: &CloudTarget,
    ks: &Keystore,
    root: &AuthenticatedManifest,
    selection: Selection,
) -> Result<Vec<Entry>, Refusal> {
    let loaded = load_entries_batched(
        root,
        &crate::pieced_keys_from_keystore(ks),
        |ids| {
            ordered_cloud_reads(ids.iter().copied().map(ObjectRead::Cloud).collect(), |id| {
                target
                    .get_object(
                        &id,
                        crate::cloud::object_read_metrics::ObjectReadCaller::Browse,
                    )
                    .map_err(|_| {
                        ManifestResolveError::PieceFetchFailed(
                            "The cloud index piece could not be read.".into(),
                        )
                    })
            })
        },
        selection,
        PieceLoadOptions {
            width: CLOUD_OBJECT_READS,
            keep_piece_wires: false,
        },
    )
    .map_err(|error| match error {
        ManifestResolveError::PieceFetchFailed(_) => (
            "cloud_read_error".into(),
            "The cloud index piece could not be read.".into(),
        ),
        ManifestResolveError::PieceMissing => (
            "objects_unavailable".into(),
            "A cloud index piece is no longer available.".into(),
        ),
        _ => (
            "object_corrupt".into(),
            "The published index piece could not be verified.".into(),
        ),
    })?;
    Ok(loaded.entries)
}
