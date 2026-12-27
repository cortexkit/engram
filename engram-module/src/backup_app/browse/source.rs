use super::super::{list::GenerationPage, list::GenerationState, Refusal};
use crate::cloud::{self, CloudTarget};
use crate::keystore::Keystore;
use crate::restore_runtime::source::{
    fetch_manifest_verifier, ordered_cloud_reads, ObjectRead, CLOUD_OBJECT_READS,
};
use engram_core::commit::{
    load_entries_batched, AuthenticatedManifest, CommitRef, DataRef, Entry, Item,
    ManifestResolveError, PieceLoadOptions, Selection,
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
/// Room for the file lists of the entries someone is browsing. A list takes
/// roughly 200 bytes per file.
const CACHED_ENTRY_BYTES: usize = 64 * 1024 * 1024;

/// Verified parts of restore points that were browsed recently. Callers look
/// up the generation in the cloud before every use, so a deleted restore point
/// is refused although its parts may still be here.
#[derive(Default)]
pub(crate) struct BrowseCache(Mutex<Cached>);

#[derive(Default)]
struct Cached {
    account: Option<Account>,
    roots: VecDeque<(GenerationKey, Arc<AuthenticatedManifest>)>,
    /// Most recently used first.
    entries: VecDeque<CachedEntry>,
}

struct CachedEntry {
    key: GenerationKey,
    entry: Arc<Entry>,
    bytes: usize,
}

impl Cached {
    fn entry(&mut self, key: GenerationKey, id: &str) -> Option<Arc<Entry>> {
        let position = self
            .entries
            .iter()
            .position(|cached| cached.key == key && cached.entry.entry_id == id)?;
        let hit = self.entries.remove(position)?;
        let entry = Arc::clone(&hit.entry);
        self.entries.push_front(hit);
        Some(entry)
    }

    fn keep_entry(&mut self, key: GenerationKey, entry: Arc<Entry>, limit: usize) {
        let bytes = entry_bytes(&entry);
        // One entry over the limit would only push out all the others.
        if bytes > limit || self.entry(key, &entry.entry_id).is_some() {
            return;
        }
        self.entries.push_front(CachedEntry { key, entry, bytes });
        let mut total = 0;
        self.entries.retain(|cached| {
            total += cached.bytes;
            total <= limit
        });
    }
}

fn entry_bytes(entry: &Entry) -> usize {
    let items = entry.items.iter().map(|item| {
        item.path.capacity()
            + item.symlink_target.capacity()
            + item.data.capacity() * std::mem::size_of::<DataRef>()
    });
    std::mem::size_of::<Entry>()
        + entry.entry_id.capacity()
        + entry.items.capacity() * std::mem::size_of::<Item>()
        + items.sum::<usize>()
}

impl BrowseCache {
    pub(super) fn for_account(&self, account: Option<Account>) {
        let mut cache = self.0.lock().unwrap();
        if cache.account != account {
            cache.account = account;
            cache.roots.clear();
            cache.entries.clear();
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

    /// One entry's file list, downloaded and verified the first time. `None`
    /// means the restore point has no such entry.
    pub(super) fn entry(
        &self,
        target: &CloudTarget,
        ks: &Keystore,
        account: Account,
        key: GenerationKey,
        root: &AuthenticatedManifest,
        id: &str,
    ) -> Result<Option<Arc<Entry>>, Refusal> {
        {
            let mut cache = self.0.lock().unwrap();
            if cache.account == Some(account) {
                if let Some(entry) = cache.entry(key, id) {
                    return Ok(Some(entry));
                }
            }
        }
        let selection = Selection::Subset([id.to_owned()].into());
        let Some(mut entry) = read_entries(target, ks, root, selection)?.pop() else {
            return Ok(None);
        };
        // Browsing shows names, kinds and sizes. Where the content is stored
        // takes most of the memory and is never shown.
        for item in &mut entry.items {
            item.data = Vec::new();
        }
        let entry = Arc::new(entry);
        let mut cache = self.0.lock().unwrap();
        if cache.account == Some(account) {
            cache.keep_entry(key, Arc::clone(&entry), CACHED_ENTRY_BYTES);
        }
        Ok(Some(entry))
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
        .map_err(|error| {
            (
                "cloud_read_error".into(),
                crate::https::read_failure(&error, "The cloud manifest could not be read."),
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
                    .map_err(|error| {
                        ManifestResolveError::PieceFetchFailed(crate::https::read_failure(
                            &error,
                            "The cloud index piece could not be read.",
                        ))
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
        ManifestResolveError::PieceFetchFailed(sentence) => ("cloud_read_error".into(), sentence),
        ManifestResolveError::PieceMissing(_) => (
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

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::commit::ItemKind;

    fn key(rank: u64) -> GenerationKey {
        GenerationKey {
            computer: [1; 16],
            rank,
            object_id: [2; 16],
            commit_hash: [3; 32],
        }
    }

    fn entry(id: &str, path_bytes: usize) -> Arc<Entry> {
        Arc::new(Entry {
            entry_id: id.into(),
            adapter_version: 1,
            class: 0,
            capture_stamp: 0,
            cursor_authority: 0,
            items: vec![Item {
                path: "p".repeat(path_bytes),
                kind: ItemKind::File,
                mode: 0o600,
                raw_len: 1,
                digest: [0; 32],
                data: Vec::new(),
                symlink_target: String::new(),
            }],
        })
    }

    #[test]
    fn entries_are_kept_by_bytes_and_the_least_recently_used_goes_first() {
        let mut cache = Cached::default();
        let limit = 3 * entry_bytes(&entry("a", 10_000)) + 100;
        for id in ["a", "b", "c"] {
            cache.keep_entry(key(1), entry(id, 10_000), limit);
        }
        assert!(cache.entry(key(1), "a").is_some());
        cache.keep_entry(key(1), entry("d", 10_000), limit);
        assert!(
            cache.entry(key(1), "b").is_none(),
            "b was used least recently"
        );
        for id in ["a", "c", "d"] {
            assert!(cache.entry(key(1), id).is_some(), "{id}");
        }
        assert!(cache.entry(key(2), "a").is_none(), "another restore point");

        cache.keep_entry(key(1), entry("huge", limit), limit);
        assert!(cache.entry(key(1), "huge").is_none());
        assert_eq!(cache.entries.len(), 3, "a huge entry evicts nothing");
        assert!(
            cache
                .entries
                .iter()
                .map(|cached| cached.bytes)
                .sum::<usize>()
                <= limit
        );
    }
}
