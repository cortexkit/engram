//! Restore engine (design §9): the one canonical recipe.
//!
//! PREPARED (temp tree complete + digest-verified) → per entry:
//! INSTALLED (rename-swap, prior state parked in an undo dir, never
//! deleted) → VALIDATED_OFFLINE (caller's offline hook) → [SEEDED →
//! post-start validate, live modules — module-layer concern] →
//! COMMITTED (undo dropped) or ROLLED_BACK (undo swapped back).
//!
//! Crash discipline: every state lands in the durable journal BEFORE
//! the corresponding filesystem step; recovery reads the journal and
//! rolls back any entry past INSTALLED but short of COMMITTED.
//!
//! Manifests are DATA, not instructions (F21): every item path is
//! re-validated as a slash-separated canonical relative path before any byte
//! lands in the temp tree; out-of-root symlink targets materialize as
//! placeholder files, never as links (V25).
//!
//! Spike scope: filetree entries restored from a chunk resolver (the
//! staging dir today, the cloud GET path later — same trait). Live-
//! module ordering (disable → seed → enable) is module-layer work
//! wired over the subc wire; the engine exposes the between-states
//! hooks it needs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::commit::{DataRef, Entry, ObjRef};
use crate::envelope::ObjectType;
use crate::private_fs::hex as hex_id;

#[cfg(test)]
const ABSENT_MARKER: &str = ".engram-was-absent";
const INCOMPLETE_ABSENT_UNDO_SUFFIX: &str = ".engram-absent-incomplete";

/// Durable journal sink (engram-store's restore_journal table in the
/// module; in-memory in tests). Writes must be durable when they
/// return; persistence errors use `RestoreError::JournalWrite` so callers can
/// distinguish a failed transition from a failed filesystem operation.
pub trait RestoreJournal {
    fn record(&mut self, entry_id: &str, state: RestoreState) -> Result<(), RestoreError>;
    fn states(&self) -> BTreeMap<String, RestoreState>;
    /// Persist verification evidence atomically with the state transition.
    fn record_preparation(
        &mut self,
        entry_id: &str,
        state: RestoreState,
        preparation: PreparedEntry,
    ) -> Result<(), RestoreError>;
    fn preparation(&self, entry_id: &str) -> Option<PreparedEntry>;
    /// A failed durable read must not be interpreted as an empty journal.
    fn try_states(&self) -> Result<BTreeMap<String, RestoreState>, RestoreError> {
        Ok(self.states())
    }
}

/// Trusted expectations captured while materializing, not by scanning temp later.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct PreparedEntry {
    pub nodes: BTreeMap<String, PreparedNode>,
    /// Set durably only after install observes an absent preimage, before it
    /// publishes the absence marker. Legacy journals have no such proof.
    pub original_absent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct PreparedNode {
    pub digest: [u8; 32],
    pub bytes: u64,
    pub symlink: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreState {
    Prepared,
    /// Durable INTENT recorded BEFORE any live-tree mutation (§9
    /// journal-before-mutation). A crash anywhere in the install
    /// window is observed as Installing and rolled back; without this
    /// state the window sat at Prepared, which recover() ignores —
    /// leaving the parked prior state stranded and the live path empty
    /// (the restore data-loss class).
    Installing,
    Installed,
    ValidatedOffline,
    Committed,
    RolledBack,
}

/// Resolves a chunk ObjRef to verified plaintext (staging dir or cloud;
/// the engine re-verifies digests regardless — never trust the source).
pub trait ChunkSource {
    fn fetch(&self, object: &ObjRef, object_type: ObjectType) -> Result<Vec<u8>, RestoreError>;
}

#[derive(Debug)]
pub enum RestoreError {
    Io(std::io::Error),
    /// Prepared plaintext no longer matches the verified materialization.
    PreparedContentChanged {
        entry_id: String,
        path: PathBuf,
    },
    /// Installing without durable verification evidence is never permitted.
    PreparedExpectationMissing {
        entry_id: String,
    },
    /// A missing undo path is not proof that no original was parked.
    UndoUnavailable {
        entry_id: String,
        path: PathBuf,
    },
    /// A Windows sharing conflict refused the entry before mutation, or after
    /// rollback durably restored its original state.
    TargetInUse {
        path: PathBuf,
        source: std::io::Error,
    },
    /// The durable transition failed; callers must not report a generic swap
    /// failure or assume the next state was recorded.
    JournalWrite(std::io::Error),
    /// The current filesystem target could not be read, so restore cannot
    /// determine which action to perform for that path.
    TargetRead {
        path: PathBuf,
        source: std::io::Error,
    },
    /// Digest mismatch, missing object, length mismatch — §4.6 collapse.
    ObjectCorrupt([u8; 16]),
    /// The manifest names a key epoch this device does not hold.
    KeyUnavailable(u32),
    /// A manifest path is not a slash-separated canonical relative path.
    HostilePath(String),
    /// A restore entry ID cannot safely derive a portable filesystem key.
    InvalidEntryId(String),
    /// Distinct entry IDs name the same legacy filesystem path.
    EntryKeyCollision {
        key: String,
        first: String,
        second: String,
    },
    /// Two items in one entry name the same target filesystem path.
    ItemPathCollision {
        entry_id: String,
        first: String,
        second: String,
    },
    /// The filesystem preimage no longer matches the plan to which the caller
    /// consented. The restore has not installed replacement data.
    PlanChanged {
        entry_id: String,
        consequences: Vec<PlannedChange>,
    },
    /// Recovery cannot prove that the parked tree is the consented preimage.
    /// Any current live tree and the undo tree remain for operator inspection.
    AmbiguousRollback {
        entry_id: String,
        live_path: PathBuf,
        undo_path: PathBuf,
    },
    /// A path restore was about to create, write into, or rename through is a
    /// symbolic link, or one of the directories between that path and the
    /// directory the caller handed restore is one. Following the link would put
    /// restored or pre-restore data outside the tree restore owns, so nothing is
    /// written. `link_target` is what the link points at, when it could be read,
    /// so the operator can decide whether to re-run against the resolved path.
    SymlinkInPath {
        path: PathBuf,
        link_target: Option<PathBuf>,
    },
    /// A finished run's work directory holds something other than the empty
    /// `tmp` and `undo` directories a completed run leaves behind, or a path
    /// in it is a link. It may be the only copy of displaced data, so it is
    /// left in place for an operator to inspect.
    UnexpectedWorkContent {
        path: PathBuf,
    },
    /// The offline validation hook rejected the installed entry.
    ValidationFailed(String),
    #[cfg(feature = "capture-db")]
    PageMap(crate::capture_db::PageMapError),
}

impl From<std::io::Error> for RestoreError {
    fn from(e: std::io::Error) -> Self {
        RestoreError::Io(e)
    }
}

#[cfg(feature = "capture-db")]
impl From<crate::capture_db::PageMapError> for RestoreError {
    fn from(e: crate::capture_db::PageMapError) -> Self {
        RestoreError::PageMap(e)
    }
}

fn path_ok(p: &str) -> bool {
    let bytes = p.as_bytes();
    let has_windows_drive_prefix =
        bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';

    !p.contains('\\')
        && !has_windows_drive_prefix
        && p.split('/')
            .all(|component| !component.is_empty() && component != "." && component != "..")
}

/// Validate a path supplied by a restore selector or owner configuration.
/// Protocol paths use `/` on every host, so keeping this check beside the
/// manifest restore check prevents different builds from judging a shared
/// manifest differently before a host-dependent path join.
pub fn validate_restore_path(path: &str) -> bool {
    path_ok(path)
}

/// Derive a per-entry filesystem key after validating its portable ID.
/// Module entries retain their legacy spelling for recovery of journal rows.
pub fn restore_entry_key(entry_id: &str) -> Result<String, RestoreError> {
    if !path_ok(entry_id) {
        return Err(RestoreError::InvalidEntryId(entry_id.to_string()));
    }
    // Repo IDs encode absolute checkout paths. Hash the scratch key so a long
    // checkout path cannot exceed the filesystem's single-component limit.
    if entry_id.starts_with("repo/") {
        return Ok(format!(
            "repo_{}",
            blake3::hash(entry_id.as_bytes()).to_hex()
        ));
    }
    let key = entry_id.replace('/', "_");
    #[cfg(windows)]
    if !crate::native_paths::windows_component_ok(&key) {
        return Err(RestoreError::InvalidEntryId(entry_id.to_owned()));
    }
    Ok(key)
}

/// Ensure every entry ID is valid and its derived filesystem path is unique.
/// This must run over the whole restore before any per-entry mutation begins.
pub fn validate_restore_entry_ids<'a>(
    entry_ids: impl IntoIterator<Item = &'a str>,
) -> Result<(), RestoreError> {
    let mut ids_by_key = BTreeMap::new();
    for entry_id in entry_ids {
        let key = restore_entry_key(entry_id)?;
        let comparison_key = crate::path_identity::filesystem_path_comparison_key(&key);
        if let Some(first) = ids_by_key.insert(comparison_key, entry_id) {
            return Err(RestoreError::EntryKeyCollision {
                key,
                first: first.to_string(),
                second: entry_id.to_string(),
            });
        }
    }
    Ok(())
}

pub(crate) fn validate_restore_item_paths<'a>(
    entry_id: &str,
    item_paths: impl IntoIterator<Item = &'a str>,
) -> Result<(), RestoreError> {
    let mut paths_by_key = BTreeMap::new();
    for item_path in item_paths {
        if !path_ok(item_path) {
            return Err(RestoreError::HostilePath(item_path.to_owned()));
        }

        // Compare the complete protocol path so separator placement remains part
        // of its identity. Tombstones participate because absence at one spelling
        // cannot coexist with a materialized alias on a folding filesystem. The
        // folded key is only a collision predicate.
        let comparison_key = crate::path_identity::filesystem_path_comparison_key(item_path);
        if let Some(first) = paths_by_key.insert(comparison_key, item_path) {
            return Err(RestoreError::ItemPathCollision {
                entry_id: entry_id.to_owned(),
                first: first.to_owned(),
                second: item_path.to_owned(),
            });
        }
    }
    for (key, path) in &paths_by_key {
        let mut prefix = key.as_str();
        while let Some((parent, _)) = prefix.rsplit_once('/') {
            if let Some(first) = paths_by_key.get(parent) {
                return Err(RestoreError::ItemPathCollision {
                    entry_id: entry_id.to_owned(),
                    first: (*first).to_owned(),
                    second: (*path).to_owned(),
                });
            }
            prefix = parent;
        }
    }
    Ok(())
}

fn validate_run_item_paths(entries: &[Entry]) -> Result<(), RestoreError> {
    // Protocol syntax is host independent and precedes host name restrictions.
    for entry in entries {
        for item in &entry.items {
            if !path_ok(&item.path) || (!cfg!(windows) && item.path.contains('\0')) {
                return Err(RestoreError::HostilePath(item.path.clone()));
            }
        }
    }
    #[cfg(windows)]
    {
        let offenses: Vec<_> = entries
            .iter()
            .flat_map(|entry| {
                entry
                    .items
                    .iter()
                    .filter(|item| {
                        !item
                            .path
                            .split('/')
                            .all(crate::native_paths::windows_component_ok)
                    })
                    .map(|item| format!("{}: {}", entry.entry_id, item.path))
            })
            .collect();
        if !offenses.is_empty() {
            return Err(RestoreError::HostilePath(offenses.join("; ")));
        }
    }
    Ok(())
}

fn one_child_beneath(root: &Path, child: &str) -> Option<PathBuf> {
    let relative = Path::new(child);
    let mut components = relative.components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Some(root.join(relative)),
        _ => None,
    }
}

/// Refuse when `base`, or any existing path from `base` down to `path`, is a
/// symbolic link. `path` is always computed by joining onto `base`. `symlink_metadata` is used so the check sees the link itself;
/// `metadata` would follow it and report the directory it points at.
///
/// `base` is the directory the caller handed restore (the work directory, a
/// backup directory, a materialization destination, or a live target). Its own
/// ancestors are not examined: they belong to the caller, and on macOS even
/// `/tmp` and `/var` are links. The walk stops at the first missing component,
/// or at one beneath a non-directory, because nothing there exists to be a
/// link; the later create reports that failure with its own error.
///
/// Both restore entrances (`materialize_selected` and `RestoreRun`) call this
/// before their first create or write beneath `base`, so they enforce one rule.
/// It narrows but does not close the race with a process that plants a link
/// between this check and the write.
fn refuse_symlinks_beneath(base: &Path, path: &Path) -> Result<(), RestoreError> {
    let rel = path
        .strip_prefix(base)
        .expect("restore computes every checked path beneath its base");
    let mut path = base.to_path_buf();
    let mut components = rel.components();
    loop {
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(RestoreError::SymlinkInPath {
                    link_target: fs::read_link(&path).ok(),
                    path,
                });
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(())
            }
            Err(source) => return Err(RestoreError::TargetRead { path, source }),
        }
        match components.next() {
            Some(component) => path.push(component),
            None => return Ok(()),
        }
    }
}

/// Check one manifest item's destination beneath `root` for links, then create
/// its private parent directories. Returns the destination path. Shared by both
/// entrances so an item can never be written through a link by either.
fn prepare_item_destination(root: &Path, item_path: &str) -> Result<PathBuf, RestoreError> {
    let dest = root.join(item_path);
    refuse_symlinks_beneath(root, &dest)?;
    if let Some(parent) = dest.parent() {
        crate::private_fs::create_dir_all(parent)?;
        set_private_dir(parent)?;
    }
    Ok(dest)
}

fn entry_child_root(root: &Path, entry_id: &str) -> Result<PathBuf, RestoreError> {
    let key = restore_entry_key(entry_id)?;
    one_child_beneath(root, &key).ok_or_else(|| RestoreError::InvalidEntryId(entry_id.to_string()))
}

#[cfg(unix)]
fn set_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_private_dir(path: &Path) -> std::io::Result<()> {
    crate::private_fs::protect_directory(path)
}

#[cfg(unix)]
fn set_private_file(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

/// Remove a file that failed partway through materialization, including I/O
/// failures. A verified file is the only one a caller may hand to install.
struct IncompleteFile<'a> {
    path: &'a Path,
    complete: bool,
}
impl Drop for IncompleteFile<'_> {
    fn drop(&mut self) {
        if !self.complete {
            let _ = crate::restore_fs::remove_file(self.path);
        }
    }
}

#[cfg(not(unix))]
fn set_private_file(path: &Path) -> std::io::Result<()> {
    cortexkit_lease::protect_file(path)
}

/// The object a non-page-db data reference reads from, the envelope type that
/// object was sealed under, and the byte range the item takes from it
/// (`None` length means the whole object). The envelope type is bound into
/// the AEAD, so fetching an object under the wrong type fails to open.
pub fn data_ref_parts(data: &DataRef) -> (&ObjRef, ObjectType, u64, Option<u64>) {
    match data {
        DataRef::Whole { obj } => (obj, ObjectType::Chunk, 0, None),
        DataRef::Slice { slab, offset, len } => (slab, ObjectType::Slab, *offset, Some(*len)),
    }
}

/// Fetch one object and check its plaintext length and BLAKE3 digest against
/// the reference that names it. Source errors are returned unchanged so a
/// caller can report why the object could not be read.
pub fn fetch_verified_object(
    source: &dyn ChunkSource,
    object: &ObjRef,
    object_type: ObjectType,
) -> Result<Vec<u8>, RestoreError> {
    let bytes = source.fetch(object, object_type)?;
    if bytes.len() as u64 != object.raw_len {
        return Err(RestoreError::ValidationFailed(format!(
            "object {}: plaintext is {} bytes, its reference records {}",
            hex_id(&object.object_id),
            bytes.len(),
            object.raw_len
        )));
    }
    if *blake3::hash(&bytes).as_bytes() != object.digest {
        return Err(RestoreError::ValidationFailed(format!(
            "object {}: plaintext digest does not match its reference",
            hex_id(&object.object_id)
        )));
    }
    Ok(bytes)
}

struct DataPiece {
    bytes: std::rc::Rc<Vec<u8>>,
    range: std::ops::Range<usize>,
}

impl std::ops::Deref for DataPiece {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[self.range.clone()]
    }
}

fn fetch_data_piece(
    source: &dyn ChunkSource,
    data: &DataRef,
    item_path: &str,
) -> Result<DataPiece, RestoreError> {
    let (object, object_type, offset, length) = data_ref_parts(data);
    // Restore collapses every unreadable or mismatched object into one error
    // (design §4.6); only a missing key epoch keeps its own variant.
    let bytes = match fetch_verified_object(source, object, object_type) {
        Ok(bytes) => bytes,
        Err(RestoreError::KeyUnavailable(epoch)) => {
            return Err(RestoreError::KeyUnavailable(epoch))
        }
        Err(_) => return Err(RestoreError::ObjectCorrupt(object.object_id)),
    };
    let range = data_piece_range(&bytes, offset, length, item_path)?;
    let end = offset as usize + range.len();
    Ok(DataPiece {
        bytes: std::rc::Rc::new(bytes),
        range: offset as usize..end,
    })
}

/// How many fetched slabs a restore keeps. Items are materialised grouped by
/// pack (see [`pack_grouped_order`]), so one would do; the few extra serve
/// multi-reference items between groups without holding a whole tree's
/// plaintext.
const SLAB_CACHE_CAPACITY: usize = 4;

/// Slabs already fetched and verified by this restore, most recent last. An
/// entry is found only by the exact reference it was verified against, so a
/// second reference naming the same object with a different digest or length
/// is fetched and checked on its own.
#[derive(Default)]
struct SlabCache {
    slabs: Vec<CachedSlab>,
}

struct CachedSlab {
    slab: ObjRef,
    bytes: std::rc::Rc<Vec<u8>>,
    /// Page slots of this copy already hashed and found to hold the digest
    /// recorded here. Many page-map rows can name one slot (every zeroed page
    /// of a database may share a single slot), so a restore hashes each slot
    /// of a cached slab once instead of once per row.
    #[cfg(feature = "capture-db")]
    verified_pages: BTreeMap<u16, [u8; 32]>,
}

impl SlabCache {
    /// The bytes `data` names, like [`fetch_data_piece`], except that a slice
    /// of a slab is cut from a cached copy of the slab when one is held.
    fn piece(
        &mut self,
        source: &dyn ChunkSource,
        data: &DataRef,
        item_path: &str,
    ) -> Result<DataPiece, RestoreError> {
        let DataRef::Slice { slab, offset, len } = data else {
            return fetch_data_piece(source, data, item_path);
        };
        let bytes = self.bytes(source, slab)?;
        let range = data_piece_range(&bytes, *offset, Some(*len), item_path)?;
        let end = *offset as usize + range.len();
        Ok(DataPiece {
            bytes,
            range: *offset as usize..end,
        })
    }

    fn bytes(
        &mut self,
        source: &dyn ChunkSource,
        slab: &ObjRef,
    ) -> Result<std::rc::Rc<Vec<u8>>, RestoreError> {
        Ok(std::rc::Rc::clone(&self.cached(source, slab)?.bytes))
    }

    /// The cached copy of `slab`, fetched and verified on a miss, and made the
    /// most recently used.
    fn cached(
        &mut self,
        source: &dyn ChunkSource,
        slab: &ObjRef,
    ) -> Result<&mut CachedSlab, RestoreError> {
        match self.slabs.iter().position(|cached| &cached.slab == slab) {
            Some(position) => {
                let hit = self.slabs.remove(position);
                self.slabs.push(hit);
            }
            None => {
                let bytes = match fetch_verified_object(source, slab, ObjectType::Slab) {
                    Ok(bytes) => std::rc::Rc::new(bytes),
                    Err(RestoreError::KeyUnavailable(epoch)) => {
                        return Err(RestoreError::KeyUnavailable(epoch))
                    }
                    Err(_) => return Err(RestoreError::ObjectCorrupt(slab.object_id)),
                };
                if self.slabs.len() == SLAB_CACHE_CAPACITY {
                    self.slabs.remove(0);
                }
                self.slabs.push(CachedSlab {
                    slab: slab.clone(),
                    bytes,
                    #[cfg(feature = "capture-db")]
                    verified_pages: BTreeMap::new(),
                });
            }
        }
        Ok(self
            .slabs
            .last_mut()
            .expect("the slab was just made the most recent entry"))
    }

    /// The bytes of the page `row` names in `slab`, checked against the row's
    /// digest. A slot of the cached copy already found to hold that digest is
    /// not hashed again; a row naming the same slot with another digest is
    /// checked, and refused, on its own.
    #[cfg(feature = "capture-db")]
    fn page(
        &mut self,
        source: &dyn ChunkSource,
        slab: &ObjRef,
        page_bytes: usize,
        row: &crate::capture_db::PageMapRow,
    ) -> Result<(std::rc::Rc<Vec<u8>>, std::ops::Range<usize>), RestoreError> {
        let cached = self.cached(source, slab)?;
        if cached.verified_pages.get(&row.offset) != Some(&row.page_digest) {
            crate::capture_db::verify_page_row(page_bytes, &cached.bytes, row)
                .map_err(RestoreError::PageMap)?;
            cached.verified_pages.insert(row.offset, row.page_digest);
        }
        let start = row.offset as usize * page_bytes;
        Ok((std::rc::Rc::clone(&cached.bytes), start..start + page_bytes))
    }
}

/// The order to materialise `items` in: manifest order, except that every
/// item whose data is one slice of a slab (a filetree pack member) is pulled
/// forward to the first item reading that slab. Each pack's members are then
/// written together, so the pack is fetched and decrypted once rather than
/// once per member, and the cache never has to hold more than a few packs.
/// Only the order changes: every item still gets every per-item check.
fn pack_grouped_order(items: &[crate::commit::Item]) -> Vec<usize> {
    let pack_of = |item: &crate::commit::Item| match item.data.as_slice() {
        [DataRef::Slice { slab, .. }] => Some(slab.object_id),
        _ => None,
    };
    let mut members: BTreeMap<[u8; 16], Vec<usize>> = BTreeMap::new();
    for (index, item) in items.iter().enumerate() {
        if let Some(pack) = pack_of(item) {
            members.entry(pack).or_default().push(index);
        }
    }
    let mut order = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        match pack_of(item) {
            Some(pack) => {
                if let Some(group) = members.remove(&pack) {
                    order.extend(group);
                }
            }
            None => order.push(index),
        }
    }
    order
}

/// The bytes an item takes from one object's plaintext, refusing a range that
/// does not lie inside the object.
fn data_piece_range<'a>(
    bytes: &'a [u8],
    offset: u64,
    length: Option<u64>,
    item_path: &str,
) -> Result<&'a [u8], RestoreError> {
    let start = usize::try_from(offset).map_err(|_| {
        RestoreError::ValidationFailed(format!("{item_path}: slice offset overflows"))
    })?;
    let end = match length {
        Some(length) => start
            .checked_add(usize::try_from(length).map_err(|_| {
                RestoreError::ValidationFailed(format!("{item_path}: slice length overflows"))
            })?)
            .ok_or_else(|| {
                RestoreError::ValidationFailed(format!("{item_path}: slice range overflows"))
            })?,
        None => bytes.len(),
    };
    bytes.get(start..end).ok_or_else(|| {
        RestoreError::ValidationFailed(format!("{item_path}: slice range is outside its object"))
    })
}

/// Only a single whole reference on a Db item names a page-map tip. Legacy
/// slab slices continue through the ordinary data-piece materializer.
///
/// The tip is sealed as a `PageMap` object, not a `Chunk`, so anything that
/// reads a manifest's data references must route an item this function
/// accepts through [`fetch_page_map`] rather than through [`data_ref_parts`].
#[cfg(feature = "capture-db")]
pub fn page_map_tip(item: &crate::commit::Item) -> Option<&ObjRef> {
    match (item.kind, item.data.as_slice()) {
        (crate::commit::ItemKind::Db, [DataRef::Whole { obj }]) => Some(obj),
        _ => None,
    }
}

/// Fetch a page-db map from its tip and materialize it. Materializing walks
/// the tip's `prev` chain and every row chunk, checking each object's
/// identity against the reference that names it.
#[cfg(feature = "capture-db")]
pub fn fetch_page_map(
    source: &dyn ChunkSource,
    tip_ref: &ObjRef,
) -> Result<crate::capture_db::MaterializedPageMap, RestoreError> {
    let missing_epoch = std::cell::Cell::new(None);
    let fetch_map = |obj: &ObjRef| -> Result<Vec<u8>, crate::capture_db::PageMapError> {
        source.fetch(obj, ObjectType::PageMap).map_err(|e| {
            if let RestoreError::KeyUnavailable(epoch) = e {
                missing_epoch.set(Some(epoch));
            }
            crate::capture_db::PageMapError::ChainBroken(format!("fetch map object: {e:?}"))
        })
    };
    crate::capture_db::materialize_page_map(tip_ref, &fetch_map).map_err(|error| {
        missing_epoch
            .get()
            .map_or(RestoreError::PageMap(error), RestoreError::KeyUnavailable)
    })
}

/// Fetch a page-db slab with the same reference checks used by restore's cache.
#[cfg(feature = "capture-db")]
pub fn fetch_page_slab(
    source: &dyn ChunkSource,
    slab: &crate::capture_db::SlabRef,
) -> Result<Vec<u8>, RestoreError> {
    fetch_verified_object(source, &slab.to_obj_ref(), ObjectType::Slab)
}

#[cfg(feature = "capture-db")]
pub fn restore_page_db(
    source: &dyn ChunkSource,
    tip_ref: &ObjRef,
    dest: &Path,
) -> Result<(), RestoreError> {
    restore_page_db_with_mode(source, tip_ref, dest, None).map(|_| ())
}

#[cfg(feature = "capture-db")]
fn restore_page_db_with_mode(
    source: &dyn ChunkSource,
    tip_ref: &ObjRef,
    dest: &Path,
    mode: Option<u16>,
) -> Result<PreparedNode, RestoreError> {
    let map = fetch_page_map(source, tip_ref)?;

    let page_bytes = map.header.page_bytes as usize;

    if let Some(parent) = dest.parent() {
        crate::private_fs::create_dir_all(parent)?;
        set_private_dir(parent)?;
    }

    let mut file =
        std::io::BufWriter::with_capacity(1024 * 1024, crate::private_fs::create_file(dest)?);
    set_private_file(dest)?;

    let mut slab_cache = SlabCache::default();

    let result = (|| -> Result<PreparedNode, RestoreError> {
        let mut hasher = blake3::Hasher::new();
        let mut bytes = 0u64;
        for idx in 0..map.header.page_count {
            let (row, slab_ref) = page_map_row(&map, idx)?;

            let (slab_bytes, page) =
                slab_cache.page(source, &slab_ref.to_obj_ref(), page_bytes, row)?;
            use std::io::Write as _;
            let page = &slab_bytes[page];
            hasher.update(page);
            bytes += page.len() as u64;
            file.write_all(page)?;
        }

        use std::io::Write as _;
        file.flush()?;
        if let Some(mode) = mode {
            set_item_mode(dest, mode)?;
        }
        crate::durability::flush_writer(file.get_ref())?;
        verify_page_db(dest)?;
        Ok(PreparedNode {
            digest: *hasher.finalize().as_bytes(),
            bytes,
            symlink: false,
        })
    })();
    if result.is_err() {
        drop(file);
        let _ = crate::restore_fs::remove_file(dest);
    }
    result
}

/// The row for page `idx` of a materialized map and the slab holding it. The
/// final map of a restorable database names a slab for every page, so a
/// missing page or a tombstone is refused.
#[cfg(feature = "capture-db")]
fn page_map_row(
    map: &crate::capture_db::MaterializedPageMap,
    idx: u32,
) -> Result<
    (
        &crate::capture_db::PageMapRow,
        &std::sync::Arc<crate::capture_db::SlabRef>,
    ),
    RestoreError,
> {
    let row = map.rows.get(&idx).ok_or_else(|| {
        RestoreError::PageMap(crate::capture_db::PageMapError::Incomplete(format!(
            "missing page {idx}"
        )))
    })?;
    let slab = row.slab.as_ref().ok_or_else(|| {
        RestoreError::PageMap(crate::capture_db::PageMapError::Incomplete(format!(
            "tombstone at page {idx} in final map"
        )))
    })?;
    Ok((row, slab))
}

/// One object a verification pass fetches and checks on its own.
#[derive(Debug, Clone)]
pub enum VerifyObject {
    /// A chunk, filetree pack or legacy slab that item bytes are read from
    /// directly, with every byte range the entry's items take from it.
    /// `item_path` is the first item's; each range names its own.
    Data {
        item_path: String,
        object: ObjRef,
        object_type: ObjectType,
        ranges: Vec<VerifyRange>,
    },
    /// A page-db slab and the page-map rows whose pages it holds.
    #[cfg(feature = "capture-db")]
    PageSlab {
        item_path: String,
        slab: std::sync::Arc<crate::capture_db::SlabRef>,
        page_bytes: u32,
        rows: Vec<crate::capture_db::PageMapRow>,
    },
}

impl VerifyObject {
    pub fn object_id(&self) -> [u8; 16] {
        match self {
            Self::Data { object, .. } => object.object_id,
            #[cfg(feature = "capture-db")]
            Self::PageSlab { slab, .. } => slab.object_id,
        }
    }

    pub fn item_path(&self) -> &str {
        match self {
            Self::Data { item_path, .. } => item_path,
            #[cfg(feature = "capture-db")]
            Self::PageSlab { item_path, .. } => item_path,
        }
    }
}

/// One byte range an item takes from a planned object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyRange {
    pub item_path: String,
    pub offset: u64,
    /// `None` means the rest of the object.
    pub length: Option<u64>,
    /// The item's digest and length, present only when this range is the
    /// item's only data and covers all of it. Then the range's bytes must hash
    /// to the item's digest: that is what proves a pack member's range is the
    /// file, since the pack's own digest covers every member at once. The
    /// range of a multi-reference item is only part of the item, so its bytes
    /// have no digest of their own to compare.
    pub item: Option<([u8; 32], u64)>,
}

/// A problem found while verifying one manifest entry: the item, the object
/// that could not be verified, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyFailure {
    pub item_path: String,
    pub object_id: [u8; 16],
    pub problem: String,
}

/// What verifying one manifest entry takes, once the page maps it names have
/// been fetched and checked.
#[derive(Debug, Default)]
pub struct EntryVerifyPlan {
    /// Every distinct object the entry's bytes are read from, in manifest
    /// order (page-db slabs in the order of the first page each holds).
    pub objects: Vec<VerifyObject>,
    /// Page-map objects (tips, predecessors and row chunks) fetched and
    /// checked while planning. A page map is always read in full: its rows
    /// are what name the slabs, so no slab can be checked without it.
    pub map_objects_checked: u64,
    /// Problems found while planning, such as a page map that did not
    /// materialize.
    pub failures: Vec<VerifyFailure>,
}

/// Plan the verification of one manifest entry by reading its data
/// references the same way restore does. A page-db item's single whole
/// reference is its page-map tip ([`page_map_tip`]); the map is fetched and
/// materialized here, and each slab it names becomes one object to check
/// against the page digests the map records for it. Every other reference is
/// a chunk or slab slice, checked against its own digest and ranges.
pub fn plan_entry_verification(entry: &Entry, source: &dyn ChunkSource) -> EntryVerifyPlan {
    let mut plan = EntryVerifyPlan::default();
    let mut data_positions: BTreeMap<[u8; 16], usize> = BTreeMap::new();
    for item in &entry.items {
        #[cfg(feature = "capture-db")]
        if let Some(tip) = page_map_tip(item) {
            plan_page_db_item(&mut plan, &item.path, tip, source);
            continue;
        }
        for data in &item.data {
            let (object, object_type, offset, length) = data_ref_parts(data);
            let covers_item = item.data.len() == 1
                && length.unwrap_or(object.raw_len.saturating_sub(offset)) == item.raw_len;
            let range = VerifyRange {
                item_path: item.path.clone(),
                offset,
                length,
                item: covers_item.then_some((item.digest, item.raw_len)),
            };
            match data_positions.get(&object.object_id) {
                Some(&position) => {
                    if let VerifyObject::Data {
                        object: first,
                        object_type: first_type,
                        ranges,
                        ..
                    } = &mut plan.objects[position]
                    {
                        if first != object || first_type != &object_type {
                            plan.failures.push(VerifyFailure {
                                item_path: item.path.clone(),
                                object_id: object.object_id,
                                problem: "conflicting authenticated references for one object id"
                                    .into(),
                            });
                            continue;
                        }
                        ranges.push(range);
                    }
                }
                None => {
                    data_positions.insert(object.object_id, plan.objects.len());
                    plan.objects.push(VerifyObject::Data {
                        item_path: item.path.clone(),
                        object: object.clone(),
                        object_type,
                        ranges: vec![range],
                    });
                }
            }
        }
    }
    plan
}

#[cfg(feature = "capture-db")]
fn plan_page_db_item(
    plan: &mut EntryVerifyPlan,
    item_path: &str,
    tip: &ObjRef,
    source: &dyn ChunkSource,
) {
    let map = match fetch_page_map(source, tip) {
        Ok(map) => map,
        Err(error) => {
            plan.failures.push(VerifyFailure {
                item_path: item_path.to_owned(),
                object_id: tip.object_id,
                problem: format!(
                    "page map did not materialize: {}",
                    describe_verify_error(&error)
                ),
            });
            return;
        }
    };
    plan.map_objects_checked += map.map_object_count;
    let mut slab_positions: BTreeMap<[u8; 16], usize> = BTreeMap::new();
    for idx in 0..map.header.page_count {
        let (row, slab) = match page_map_row(&map, idx) {
            Ok(found) => found,
            Err(error) => {
                plan.failures.push(VerifyFailure {
                    item_path: item_path.to_owned(),
                    object_id: tip.object_id,
                    problem: describe_verify_error(&error),
                });
                return;
            }
        };
        match slab_positions.get(&slab.object_id) {
            Some(&position) => {
                if let VerifyObject::PageSlab { rows, .. } = &mut plan.objects[position] {
                    rows.push(row.clone());
                }
            }
            None => {
                slab_positions.insert(slab.object_id, plan.objects.len());
                plan.objects.push(VerifyObject::PageSlab {
                    item_path: item_path.to_owned(),
                    slab: std::sync::Arc::clone(slab),
                    page_bytes: map.header.page_bytes,
                    rows: vec![row.clone()],
                });
            }
        }
    }
}

/// Fetch one planned object and check it: its length and digest against its
/// reference, then every byte range or page the entry takes from it. A range
/// that is all of an item is also hashed and compared with the item's digest.
/// The failure names the item whose range failed; a failure of the object as
/// a whole names the first item that reads it.
pub fn verify_object(source: &dyn ChunkSource, object: &VerifyObject) -> Result<(), VerifyFailure> {
    let failure = |item_path: &str, problem: String| VerifyFailure {
        item_path: item_path.to_owned(),
        object_id: object.object_id(),
        problem,
    };
    match object {
        VerifyObject::Data {
            item_path,
            object,
            object_type,
            ranges,
        } => {
            let bytes = fetch_verified_object(source, object, *object_type)
                .map_err(|error| failure(item_path, describe_verify_error(&error)))?;
            for range in ranges {
                let piece = data_piece_range(&bytes, range.offset, range.length, &range.item_path)
                    .map_err(|error| failure(&range.item_path, describe_verify_error(&error)))?;
                if let Some((digest, raw_len)) = range.item {
                    if piece.len() as u64 != raw_len || *blake3::hash(piece).as_bytes() != digest {
                        return Err(failure(
                            &range.item_path,
                            format!(
                                "{}: its range of object {} does not match the item's digest",
                                range.item_path,
                                hex_id(&object.object_id)
                            ),
                        ));
                    }
                }
            }
            Ok(())
        }
        #[cfg(feature = "capture-db")]
        VerifyObject::PageSlab {
            item_path,
            slab,
            page_bytes,
            rows,
        } => {
            let bytes = fetch_page_slab(source, slab)
                .map_err(|error| failure(item_path, describe_verify_error(&error)))?;
            // Rows that share a slot (every zeroed page of a database may name
            // one) need that slot hashed once: a slot already found to hold a
            // row's digest is not hashed again for the next row naming it.
            let mut verified: BTreeMap<u16, [u8; 32]> = BTreeMap::new();
            for row in rows {
                if verified.get(&row.offset) == Some(&row.page_digest) {
                    continue;
                }
                crate::capture_db::verify_page_row(*page_bytes as usize, &bytes, row)
                    .map_err(|error| failure(item_path, error.to_string()))?;
                verified.insert(row.offset, row.page_digest);
            }
            Ok(())
        }
    }
}

/// A verification failure in words an operator can act on.
pub fn describe_verify_error(error: &RestoreError) -> String {
    match error {
        RestoreError::ObjectCorrupt(_) => {
            "object could not be read or failed authenticated decryption".into()
        }
        RestoreError::KeyUnavailable(epoch) => format!("no key is held for key epoch {epoch}"),
        RestoreError::ValidationFailed(detail) => detail.clone(),
        RestoreError::Io(error) => error.to_string(),
        #[cfg(feature = "capture-db")]
        RestoreError::PageMap(error) => error.to_string(),
        other => format!("{other:?}"),
    }
}

/// Choose `count` of `len` positions spread evenly across the range: the
/// midpoint of each of `count` equal strides. The choice is deterministic, so
/// two runs over the same generation check the same objects, and it reaches
/// the start, middle and end of an entry rather than only its first objects.
pub fn spread_sample(len: usize, count: usize) -> Vec<usize> {
    if count >= len {
        return (0..len).collect();
    }
    (0..count)
        .map(|index| ((2 * index as u128 + 1) * len as u128 / (2 * count as u128)) as usize)
        .collect()
}

fn verify_page_db(path: &Path) -> Result<(), RestoreError> {
    #[cfg(feature = "capture-db")]
    {
        crate::capture_db::restored_integrity_check(path).map_err(|error| {
            RestoreError::ValidationFailed(format!(
                "{}: restored database failed integrity_check: {error:?}",
                path.display()
            ))
        })?;
        Ok(())
    }
    #[cfg(not(feature = "capture-db"))]
    {
        Err(RestoreError::ValidationFailed(format!(
            "{}: database restore requires the capture-db feature for integrity_check",
            path.display()
        )))
    }
}

/// Materialize selected manifest items into an engram-owned directory without
/// installing them into a live module tree. This is the shared preparation
/// primitive for cross-module restores: every byte is fetched through the
/// authenticated chunk source and checked against the manifest before an
/// owner receives the source path.
pub fn materialize_selected(
    entries: &[Entry],
    selected_paths: Option<&[String]>,
    source: &dyn ChunkSource,
    destination: &Path,
) -> Result<Vec<String>, RestoreError> {
    validate_run_item_paths(entries)?;
    if let Some(paths) = selected_paths {
        for path in paths {
            if !path_ok(path) || path.contains('\0') {
                return Err(RestoreError::HostilePath(path.clone()));
            }
        }
    }
    refuse_symlinks_beneath(destination, destination)?;
    match fs::symlink_metadata(destination) {
        Ok(metadata) if !metadata.is_dir() => {
            return Err(RestoreError::HostilePath(destination.display().to_string()));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(RestoreError::TargetRead {
                path: destination.to_path_buf(),
                source,
            })
        }
    }
    crate::private_fs::create_dir_all(destination)?;
    set_private_dir(destination)?;

    let wanted = selected_paths.map(|paths| {
        paths
            .iter()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>()
    });
    let mut copied = Vec::new();
    let mut slabs = SlabCache::default();
    for entry in entries {
        for index in pack_grouped_order(&entry.items) {
            let item = &entry.items[index];
            if wanted
                .as_ref()
                .is_some_and(|paths| !paths.contains(item.path.as_str()))
            {
                continue;
            }
            let dest = prepare_item_destination(destination, &item.path)?;
            match fs::metadata(&dest) {
                Ok(_) => {
                    return Err(RestoreError::ValidationFailed(format!(
                        "duplicate selected restore path '{}'",
                        item.path
                    )))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => return Err(RestoreError::TargetRead { path: dest, source }),
            }
            if item.kind == crate::commit::ItemKind::Tombstone {
                continue;
            }
            if item.kind == crate::commit::ItemKind::Symlink {
                // Cross-module owner sources are always ordinary files. A
                // symlink in a source tree could change meaning between the
                // materializer and the owner, so preserve only its target.
                crate::private_fs::write(&dest, item.symlink_target.as_bytes())?;
                set_private_file(&dest)?;
                copied.push(item.path.clone());
                continue;
            }

            #[cfg(feature = "capture-db")]
            if let Some(tip) = page_map_tip(item) {
                restore_page_db(source, tip, &dest)?;
                copied.push(item.path.clone());
                continue;
            }

            use std::io::Write as _;
            let mut incomplete = IncompleteFile {
                path: &dest,
                complete: false,
            };
            let mut file = crate::private_fs::create_file(&dest)?;
            set_private_file(&dest)?;
            let mut hasher = blake3::Hasher::new();
            let mut raw_len = 0u64;
            for data in &item.data {
                let piece = slabs.piece(source, data, &item.path)?;
                hasher.update(&piece);
                raw_len = raw_len.checked_add(piece.len() as u64).ok_or_else(|| {
                    RestoreError::ValidationFailed("restore length overflow".into())
                })?;
                file.write_all(&piece)?;
            }
            if raw_len != item.raw_len || *hasher.finalize().as_bytes() != item.digest {
                return Err(RestoreError::ValidationFailed(format!(
                    "{}: materialized item does not match its manifest digest",
                    item.path
                )));
            }
            crate::durability::flush_writer(&file)?;
            if item.kind == crate::commit::ItemKind::Db {
                verify_page_db(&dest)?;
            }
            incomplete.complete = true;
            copied.push(item.path.clone());
        }
    }
    if let Some(paths) = selected_paths {
        let copied_set = copied
            .iter()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        let missing = paths
            .iter()
            .filter(|path| !copied_set.contains(path.as_str()))
            .cloned()
            .collect::<Vec<_>>();
        if !missing.is_empty() {
            return Err(RestoreError::ValidationFailed(format!(
                "selected restore paths were not found: {missing:?}"
            )));
        }
    }
    copied.sort();
    Ok(copied)
}

/// Derive a private scratch sibling of a target, keeping both swap renames on
/// the target's filesystem. The run name must be a single ordinary component.
pub fn target_scratch_dir(target: &Path, run_name: &str) -> Result<PathBuf, RestoreError> {
    let parent = target.parent().ok_or_else(|| {
        RestoreError::ValidationFailed("restore target has no parent for sibling scratch".into())
    })?;
    let name = target.file_name().ok_or_else(|| {
        RestoreError::ValidationFailed("restore target has no name for sibling scratch".into())
    })?;
    if one_child_beneath(parent, run_name).is_none() {
        return Err(RestoreError::ValidationFailed(
            "unsafe scratch run name".into(),
        ));
    }
    let mut sibling = std::ffi::OsString::from(".");
    sibling.push(name);
    sibling.push(".engram-restore-");
    sibling.push(run_name);
    let scratch = parent.join(sibling);
    refuse_symlinks_beneath(parent, &scratch)?;
    Ok(scratch)
}

/// One restore run over filetree entries.
pub struct RestoreRun<'a> {
    /// Where entries install (entry_id → live root).
    pub targets: BTreeMap<String, PathBuf>,
    /// Legacy scratch root, used when an entry has no target-local location.
    pub work_dir: PathBuf,
    /// Scratch roots recorded in the restore journal for each target. Empty
    /// when scratch uses the older store-local layout.
    pub scratch_dirs: BTreeMap<String, PathBuf>,
    pub source: &'a dyn ChunkSource,
    /// COMMITTED keeps the pre-restore state: the undo dir moves to
    /// this directory (named per entry) instead of being deleted — a
    /// successful restore stays reversible until the caller's own
    /// retention drops the backup.
    pub retain_backup_dir: Option<PathBuf>,
    /// Even when normal backup retention is disabled, an undo tree that does
    /// not match the consented plan moves here instead of being deleted. When
    /// absent, the guarded tree remains in `work_dir/undo`.
    pub unconsented_backup_dir: Option<PathBuf>,
}

fn entry_temp_root(work_dir: &Path, entry_id: &str) -> Result<PathBuf, RestoreError> {
    entry_child_root(&work_dir.join("tmp"), entry_id)
}

/// Remove only one durably Prepared entry's decrypted temp tree.
///
/// The caller owns the journal-state check. Keeping the path calculation here
/// ensures boot-time reclamation cannot widen into the run's undo tree or a
/// sibling entry's temp tree.
pub fn reclaim_prepared_temp_root(
    work_dir: &Path,
    entry_id: &str,
) -> std::io::Result<Option<PathBuf>> {
    let invalid =
        |error| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{error:?}"));
    let temp = entry_temp_root(work_dir, entry_id).map_err(invalid)?;
    refuse_symlinks_beneath(work_dir, &temp).map_err(invalid)?;
    match remove_entry_path(&temp) {
        Ok(()) => Ok(Some(temp)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Resolve `root/name` for a per-run directory, where `name` must be exactly
/// one ordinary path component, and refuse when the result exists but is not a
/// real directory (a link or a file). `Ok(None)` means nothing is there.
fn per_run_dir(root: &Path, name: &str) -> Result<Option<PathBuf>, RestoreError> {
    let path = one_child_beneath(root, name).ok_or_else(|| {
        RestoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("restore run directory name '{name}' is not one path component"),
        ))
    })?;
    refuse_symlinks_beneath(root, &path)?;
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(path)),
        Ok(_) => Err(RestoreError::UnexpectedWorkContent { path }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(RestoreError::TargetRead { path, source }),
    }
}

/// Remove the work directory `restore_root/run_name` of a run whose entries
/// are all finished (Committed or RolledBack) and whose undo trees have been
/// retired. The caller owns that journal check; this function owns the
/// filesystem check, which is independent of it: the directory is removed
/// only when it contains nothing but an empty `tmp` and an empty `undo`
/// directory. Anything else -- an undo tree kept because it held data the
/// user did not consent to lose, a leftover temp tree, a link -- refuses with
/// `UnexpectedWorkContent` and nothing is deleted. Each directory is removed
/// with `remove_dir`, which fails on a non-empty directory, so a file that
/// appears between the check and the removal is never deleted either.
///
/// Returns the removed path, or `None` when there was no directory.
pub fn remove_finished_work_dir(
    restore_root: &Path,
    run_name: &str,
) -> Result<Option<PathBuf>, RestoreError> {
    let Some(work_dir) = per_run_dir(restore_root, run_name)? else {
        return Ok(None);
    };
    let mut children = Vec::new();
    for child in fs::read_dir(&work_dir)? {
        let child = child?;
        let path = child.path();
        let expected_name = matches!(child.file_name().to_str(), Some("tmp" | "undo"));
        let real_dir = fs::symlink_metadata(&path)?.is_dir();
        if !expected_name || !real_dir || fs::read_dir(&path)?.next().is_some() {
            return Err(RestoreError::UnexpectedWorkContent { path });
        }
        children.push(path);
    }
    for child in children {
        fs::remove_dir(&child)?;
    }
    fs::remove_dir(&work_dir)?;
    Ok(Some(work_dir))
}

/// Delete the pre-restore copy directory `backup_root/run_name` and all of
/// its contents. The caller decides that the copy has expired and that its
/// run is Committed; this function only enforces containment: `run_name` must
/// be a single path component, and neither `backup_root` nor the run's
/// directory may be a link. `remove_dir_all` does not follow links found
/// inside the tree, so nothing outside it is touched.
///
/// Returns the removed path, or `None` when there was no directory.
pub fn remove_pre_restore_copy(
    backup_root: &Path,
    run_name: &str,
) -> Result<Option<PathBuf>, RestoreError> {
    let Some(copy) = per_run_dir(backup_root, run_name)? else {
        return Ok(None);
    };
    crate::restore_fs::remove(&copy)?;
    Ok(Some(copy))
}

/// One planned file action, dry-run output (nothing was written).
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct PlannedChange {
    pub entry_id: String,
    pub path: String,
    pub action: PlannedAction,
    pub bytes: u64,
    /// Fingerprint of the live node's kind and bytes, so a file and symlink
    /// with the same text do not compare equal. `None` means it was absent.
    #[serde(default)]
    pub target_fingerprint: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedAction {
    /// Path absent at the target — restore adds it.
    Add,
    /// Path exists with DIFFERENT content — restore replaces it.
    Replace,
    /// Path exists only in the live tree — restore deletes it.
    Delete,
    /// Path exists byte-identical — restore rewrites the same bytes.
    Unchanged,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedUnconsentedData {
    pub entry_id: String,
    pub path: PathBuf,
    pub unconsented_paths: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallOutcome {
    pub retained_unconsented_data: Option<RetainedUnconsentedData>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryOutcome {
    /// Entries requiring operator inspection; their trees and journal are intact.
    pub ambiguous_entries: Vec<String>,
    pub rolled_back: Vec<String>,
    pub retained_unconsented_data: Vec<RetainedUnconsentedData>,
}

fn new_destructive_consequences(
    entry_id: &str,
    consented_plan: &[PlannedChange],
    current_plan: &[PlannedChange],
) -> Vec<PlannedChange> {
    let consented = consented_plan
        .iter()
        .filter(|change| change.entry_id == entry_id)
        .map(|change| (change.path.as_str(), change))
        .collect::<BTreeMap<_, _>>();
    let current = current_plan
        .iter()
        .map(|change| (change.path.as_str(), change))
        .collect::<BTreeMap<_, _>>();
    let mut consequences = current_plan
        .iter()
        .filter(|change| {
            matches!(
                change.action,
                PlannedAction::Replace | PlannedAction::Delete
            )
        })
        .filter(|change| {
            !consented.get(change.path.as_str()).is_some_and(|original| {
                original.action == change.action
                    && original.target_fingerprint == change.target_fingerprint
            })
        })
        .map(|change| (change.path.clone(), change.clone()))
        .collect::<BTreeMap<_, _>>();

    for original in consented.values().filter(|change| {
        matches!(
            change.action,
            PlannedAction::Replace | PlannedAction::Delete
        )
    }) {
        let target_still_exists = current
            .get(original.path.as_str())
            .is_some_and(|change| change.target_fingerprint.is_some());
        if !target_still_exists {
            consequences.insert(original.path.clone(), (*original).clone());
        }
    }

    consequences.into_values().collect()
}

#[derive(Clone, Copy)]
struct PathFingerprint {
    digest: [u8; 32],
    bytes: u64,
}

fn fingerprint_bytes(domain: &[u8], content: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(content);
    *hasher.finalize().as_bytes()
}

fn fingerprint_path(path: &Path) -> std::io::Result<Option<PathFingerprint>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let (domain, content) = if crate::native_paths::is_link(&metadata) {
        (
            b"symlink\0".as_slice(),
            fs::read_link(path)?.into_os_string().into_encoded_bytes(),
        )
    } else if metadata.is_file() {
        use std::io::Read as _;
        let mut file = fs::File::open(path)?;
        let mut buffer = [0u8; 64 * 1024];
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"file\0");
        let mut bytes = 0u64;
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
            bytes = bytes
                .checked_add(count as u64)
                .ok_or_else(|| std::io::Error::other("restore fingerprint length overflow"))?;
        }
        return Ok(Some(PathFingerprint {
            digest: *hasher.finalize().as_bytes(),
            bytes,
        }));
    } else {
        // Special nodes have no readable payload. Identify their kind and mode
        // without opening a FIFO or socket, which could block the restore.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            (b"node\0".as_slice(), metadata.mode().to_le_bytes().to_vec())
        }
        #[cfg(not(unix))]
        {
            (
                b"node\0".as_slice(),
                vec![
                    u8::from(metadata.is_dir()),
                    u8::from(metadata.permissions().readonly()),
                ],
            )
        }
    };
    Ok(Some(PathFingerprint {
        digest: fingerprint_bytes(domain, &content),
        bytes: content.len() as u64,
    }))
}

#[derive(Default)]
struct ChangedDirectories(BTreeSet<PathBuf>);

impl ChangedDirectories {
    fn parent(&mut self, path: &Path) {
        if let Some(parent) = path.parent() {
            self.0.insert(if parent.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                parent.to_path_buf()
            });
        }
    }

    fn renamed(&mut self, from: &Path, to: &Path) {
        self.parent(from);
        self.parent(to);
    }

    fn create_dir_all(&mut self, path: &Path) -> std::io::Result<()> {
        // Capture newly created entries before mkdir makes them indistinguishable
        // from existing ancestors, whose entries do not need a flush.
        for directory in path.ancestors() {
            if directory.exists() || directory.as_os_str().is_empty() {
                break;
            }
            self.parent(directory);
        }
        crate::private_fs::create_dir_all(path)
    }

    fn flush(&self) -> std::io::Result<()> {
        let mut directories: Vec<_> = self.0.iter().collect();
        directories.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
        for directory in directories {
            sync_directory(directory)?;
        }
        Ok(())
    }
}

fn sync_directory(directory: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    DIRECTORY_SYNCS.with(|calls| {
        if let Some(calls) = calls.borrow_mut().as_mut() {
            calls.push(directory.to_path_buf());
        }
    });
    crate::durability::directory_barrier(directory)?;
    #[cfg(test)]
    DIRECTORY_SYNC_OBSERVER.with(|observer| {
        if let Some(observer) = observer.borrow_mut().as_mut() {
            observer(directory);
        }
    });
    Ok(())
}

#[cfg(test)]
type DirectorySyncObserver = Box<dyn FnMut(&Path)>;

#[cfg(test)]
thread_local! {
    static DIRECTORY_SYNCS: std::cell::RefCell<Option<Vec<PathBuf>>> = const { std::cell::RefCell::new(None) };
    static DIRECTORY_SYNC_OBSERVER: std::cell::RefCell<Option<DirectorySyncObserver>> = const { std::cell::RefCell::new(None) };
}

fn sync_rename_parents(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut changed = ChangedDirectories::default();
    changed.renamed(from, to);
    changed.flush()
}

fn sync_prepared_directories(root: &Path, changed: &mut ChangedDirectories) -> std::io::Result<()> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        for entry in fs::read_dir(&directory)? {
            let path = entry?.path();
            if fs::symlink_metadata(&path)?.is_dir() {
                stack.push(path);
            }
        }
        changed.0.insert(directory);
    }
    // File contents are already synced. Persist changed entries child-first
    // before Prepared certifies the complete temp tree.
    changed.flush()
}

fn ensure_same_filesystem(prepared: &Path, live: &Path) -> Result<(), RestoreError> {
    #[cfg(unix)]
    {
        ensure_same_filesystem_using(prepared, live, |source, target| source == target)
    }
    #[cfg(windows)]
    {
        let mut ancestor = live;
        loop {
            match fs::symlink_metadata(ancestor) {
                Ok(_) => break,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    ancestor = ancestor.parent().ok_or_else(|| {
                        RestoreError::ValidationFailed(
                            "restore target has no existing ancestor".into(),
                        )
                    })?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        crate::volume_identity::ensure_same_filesystem_using(
            prepared,
            ancestor,
            crate::restore_windows::volume_name,
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (prepared, live);
        Ok(())
    }
}

#[cfg(unix)]
fn ensure_same_filesystem_using(
    prepared: &Path,
    live: &Path,
    same_device: impl Fn(u64, u64) -> bool,
) -> Result<(), RestoreError> {
    {
        use std::os::unix::fs::MetadataExt;
        let source_device = fs::metadata(prepared)?.dev();
        let mut ancestor = live;
        loop {
            match fs::symlink_metadata(ancestor) {
                Ok(metadata) => {
                    if !same_device(source_device, metadata.dev()) {
                        return Err(RestoreError::ValidationFailed("target-local sibling scratch could not be placed on the target filesystem; restore target and work directory must share a filesystem; no live data was parked".into()));
                    }
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    ancestor = ancestor.parent().ok_or_else(|| {
                        RestoreError::ValidationFailed(
                            "restore target has no existing ancestor".into(),
                        )
                    })?;
                }
                Err(error) => return Err(RestoreError::Io(error)),
            }
        }
    }
    Ok(())
}

fn set_item_mode(path: &Path, mode: u16) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Restore ordinary permission bits, never set-id privileges from data.
        fs::set_permissions(path, fs::Permissions::from_mode(u32::from(mode & 0o777)))?;
    }
    #[cfg(not(unix))]
    {
        crate::restore_fs::set_readonly(path, mode & 0o200 == 0)?;
    }
    Ok(())
}

fn fingerprint_key(root: &Path, path: &Path) -> Result<String, RestoreError> {
    crate::native_paths::protocol_path(path.strip_prefix(root).expect("walk stays below root"))
        .ok_or_else(|| {
            RestoreError::HostilePath(format!(
                "unrepresentable filesystem path: {}",
                path.display()
            ))
        })
}

fn fingerprint_tree(root: &Path) -> Result<BTreeMap<String, PathFingerprint>, RestoreError> {
    match fs::symlink_metadata(root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(source) => {
            return Err(RestoreError::TargetRead {
                path: root.into(),
                source,
            })
        }
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Err(RestoreError::TargetRead {
                path: root.into(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotADirectory,
                    "restore target is not a directory",
                ),
            })
        }
    }
    let mut nodes = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            // A symlink is a leaf even when its target is a directory. This also
            // prevents a manifest link to '.' from revisiting the prepared tree.
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.is_dir() && !crate::native_paths::is_link(&metadata) {
                stack.push(path.clone());
            }
            if let Some(fingerprint) =
                fingerprint_path(&path).map_err(|source| RestoreError::TargetRead {
                    path: path.clone(),
                    source,
                })?
            {
                nodes.insert(fingerprint_key(root, &path)?, fingerprint);
            }
        }
    }
    Ok(nodes)
}

fn fingerprint_entry(
    entry_id: &str,
    root: &Path,
) -> Result<BTreeMap<String, PathFingerprint>, RestoreError> {
    if let Some(basename) = crate::repo_backup::file_basename(entry_id) {
        match fs::symlink_metadata(root) {
            Ok(meta) if !meta.is_file() => {
                return Err(RestoreError::ValidationFailed(format!(
                    "{entry_id}: repo file target is not a regular file"
                )))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(source) => {
                return Err(RestoreError::TargetRead {
                    path: root.into(),
                    source,
                })
            }
            _ => {}
        }
        return fingerprint_path(root)
            .map(|fingerprint| {
                fingerprint
                    .into_iter()
                    .map(|f| (basename.clone(), f))
                    .collect()
            })
            .map_err(|source| RestoreError::TargetRead {
                path: root.into(),
                source,
            });
    }
    fingerprint_tree(root)
}

fn remove_entry_path(path: &Path) -> std::io::Result<()> {
    crate::restore_fs::remove(path)
}

fn preimage_mismatches(
    entry_id: &str,
    root: &Path,
    consented_plan: &[PlannedChange],
) -> Result<Vec<PlannedChange>, RestoreError> {
    let consented = consented_plan
        .iter()
        .filter(|change| change.entry_id == entry_id)
        .map(|change| (change.path.as_str(), change))
        .collect::<BTreeMap<_, _>>();
    let mut matched_present_paths = BTreeSet::new();
    let mut mismatches = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let file_basename = crate::repo_backup::file_basename(entry_id);
        let paths = if file_basename.is_some() && dir == root {
            vec![root.to_path_buf()]
        } else {
            fs::read_dir(&dir)?
                .map(|entry| entry.map(|e| e.path()))
                .collect::<Result<Vec<_>, _>>()?
        };
        for path in paths {
            let metadata = fs::symlink_metadata(&path)?;
            if file_basename.is_some() && !metadata.is_file() {
                return Err(RestoreError::ValidationFailed(format!(
                    "{entry_id}: parked repo file is not a regular file"
                )));
            }
            if metadata.is_dir() && !crate::native_paths::is_link(&metadata) {
                stack.push(path.clone());
            }
            let rel = if let Some(basename) = &file_basename {
                basename.clone()
            } else {
                fingerprint_key(root, &path)?
            };
            let Some(fingerprint) =
                fingerprint_path(&path).map_err(|source| RestoreError::TargetRead {
                    path: path.clone(),
                    source,
                })?
            else {
                continue;
            };
            let covered = consented
                .get(rel.as_str())
                .is_some_and(|change| change.target_fingerprint == Some(fingerprint.digest));
            if covered {
                matched_present_paths.insert(rel);
            } else {
                let mismatch = consented
                    .get(rel.as_str())
                    .map(|change| (*change).clone())
                    .unwrap_or(PlannedChange {
                        entry_id: entry_id.to_string(),
                        path: rel.clone(),
                        action: PlannedAction::Delete,
                        bytes: fingerprint.bytes,
                        target_fingerprint: Some(fingerprint.digest),
                    });
                mismatches.insert(rel, mismatch);
            }
        }
    }

    for change in consented
        .values()
        .filter(|change| change.target_fingerprint.is_some())
    {
        if !matched_present_paths.contains(change.path.as_str()) {
            mismatches.insert(change.path.clone(), (*change).clone());
        }
    }

    Ok(mismatches.into_values().collect())
}

impl RestoreRun<'_> {
    fn verify_prepared_entry(
        &self,
        entry_id: &str,
        preparation: &PreparedEntry,
    ) -> Result<(), RestoreError> {
        let tmp = self.temp_root(entry_id)?;
        refuse_symlinks_beneath(self.scratch_dir(entry_id), &tmp)?;
        let changed = |path: PathBuf| RestoreError::PreparedContentChanged {
            entry_id: entry_id.into(),
            path,
        };
        let mut found = BTreeSet::new();
        let basename = crate::repo_backup::file_basename(entry_id);
        let mut stack = vec![tmp.clone()];
        while let Some(path) = stack.pop() {
            let metadata = fs::symlink_metadata(&path).map_err(|_| changed(path.clone()))?;
            let symlink = crate::native_paths::is_link(&metadata);
            if metadata.is_dir() && !symlink && basename.is_none() {
                for child in fs::read_dir(&path)? {
                    stack.push(child?.path());
                }
                continue;
            }
            let rel = match &basename {
                Some(name) => name.clone(),
                None => fingerprint_key(&tmp, &path)?,
            };
            let expected = preparation
                .nodes
                .get(&rel)
                .ok_or_else(|| changed(path.clone()))?;
            if symlink != expected.symlink || (!symlink && !metadata.is_file()) {
                return Err(changed(path));
            }
            let (digest, bytes) = if symlink {
                let bytes = fs::read_link(&path)?.into_os_string().into_encoded_bytes();
                (*blake3::hash(&bytes).as_bytes(), bytes.len() as u64)
            } else {
                use std::io::Read as _;
                let mut file = fs::File::open(&path)?;
                let mut hasher = blake3::Hasher::new();
                let mut buffer = [0; 64 * 1024];
                let mut bytes = 0u64;
                loop {
                    let count = file.read(&mut buffer)?;
                    if count == 0 {
                        break;
                    }
                    hasher.update(&buffer[..count]);
                    bytes += count as u64;
                }
                (*hasher.finalize().as_bytes(), bytes)
            };
            if digest != expected.digest || bytes != expected.bytes {
                return Err(changed(path));
            }
            found.insert(rel);
        }
        if let Some(missing) = preparation.nodes.keys().find(|path| !found.contains(*path)) {
            return Err(changed(if basename.is_some() {
                tmp
            } else {
                tmp.join(missing)
            }));
        }
        Ok(())
    }

    /// Phase 1 — PREPARE: materialize + verify every entry into the
    /// temp tree. Only the entry's scratch directory is written. Placeholder
    /// rule: symlink items with absolute/../out-of-root targets
    /// materialize as placeholder FILES containing the target string;
    /// in-root relative links restore as links.
    pub fn prepare(
        &self,
        entries: &[Entry],
        journal: &mut dyn RestoreJournal,
    ) -> Result<Vec<String>, RestoreError> {
        validate_restore_entry_ids(entries.iter().map(|entry| entry.entry_id.as_str()))?;
        validate_run_item_paths(entries)?;
        for entry in entries {
            validate_restore_item_paths(
                &entry.entry_id,
                entry.items.iter().map(|item| item.path.as_str()),
            )?;
            if let Some(basename) = crate::repo_backup::file_basename(&entry.entry_id) {
                if entry.items.len() != 1
                    || entry.items[0].path != basename
                    || entry.items[0].kind != crate::commit::ItemKind::File
                {
                    return Err(RestoreError::ValidationFailed(format!(
                        "{}: repo file entry must contain exactly its declared file",
                        entry.entry_id
                    )));
                }
            }
        }

        let mut report = Vec::new();
        for entry in entries {
            let mut preparation = PreparedEntry::default();
            let tmp = self.temp_root(&entry.entry_id)?;
            refuse_symlinks_beneath(self.scratch_dir(&entry.entry_id), &tmp)?;
            let mut changed = ChangedDirectories::default();
            let file_root = crate::repo_backup::file_basename(&entry.entry_id).is_some();
            changed.create_dir_all(if file_root {
                tmp.parent().expect("temp entry has a parent")
            } else {
                &tmp
            })?;
            if self.scratch_dirs.contains_key(&entry.entry_id) {
                #[cfg(unix)]
                set_private_dir(self.scratch_dir(&entry.entry_id))?;
                // A scratch root can also contain retained originals. Verify
                // it without propagating a replacement DACL into those trees.
                #[cfg(windows)]
                crate::private_fs::verify_private(self.scratch_dir(&entry.entry_id))?;
            }
            // This private root prevents access to decrypted content while the
            // files beneath it receive the modes they will have after install.
            if !file_root {
                set_private_dir(&tmp)?;
            }
            let mut slabs = SlabCache::default();
            for index in pack_grouped_order(&entry.items) {
                let item = &entry.items[index];
                // Checked per item, not once up front: an earlier symlink item of
                // this same manifest may have just created a link on this path.
                let dest = if file_root {
                    tmp.clone()
                } else {
                    prepare_item_destination(&tmp, &item.path)?
                };
                if item.kind == crate::commit::ItemKind::Symlink {
                    let target = &item.symlink_target;
                    let escapes = target.starts_with('/')
                        || target.split('/').any(|s| s == "..")
                        || target.is_empty();
                    if escapes {
                        use std::io::Write as _;
                        let mut writer = crate::private_fs::create_file(&dest)?;
                        writer.write_all(target.as_bytes())?;
                        crate::durability::flush_writer(&writer)?;
                        report.push(format!(
                            "{}: symlink '{}' target escapes root; materialized as placeholder",
                            entry.entry_id, item.path
                        ));
                    } else {
                        #[cfg(unix)]
                        std::os::unix::fs::symlink(target, &dest)?;
                        // Non-unix has no symlink primitive here — never
                        // silently drop the item; materialize the target
                        // as a visible placeholder and report it (§11
                        // honesty; stage-1 fleet is unix, this is the
                        // safe degradation if ever run elsewhere).
                        #[cfg(not(unix))]
                        {
                            use std::io::Write as _;
                            let mut writer = crate::private_fs::create_file(&dest)?;
                            writer.write_all(target.as_bytes())?;
                            crate::durability::flush_writer(&writer)?;
                            report.push(format!(
                                "{}: symlink '{}' materialized as placeholder (no symlink support on this platform)",
                                entry.entry_id, item.path
                            ));
                        }
                    }
                    #[cfg(not(unix))]
                    set_item_mode(&dest, item.mode)?;
                    preparation.nodes.insert(
                        item.path.clone(),
                        PreparedNode {
                            digest: *blake3::hash(target.as_bytes()).as_bytes(),
                            bytes: target.len() as u64,
                            symlink: cfg!(unix) && !escapes,
                        },
                    );
                    continue;
                }
                if item.kind == crate::commit::ItemKind::Tombstone {
                    continue; // deliberate absence — nothing materializes
                }
                let dropped = item.mode & 0o7000;
                if dropped != 0 {
                    report.push(format!(
                        "{}: '{}' dropped privileged mode bits {dropped:05o}",
                        entry.entry_id, item.path
                    ));
                }
                #[cfg(feature = "capture-db")]
                if let Some(tip) = page_map_tip(item) {
                    let expected =
                        restore_page_db_with_mode(self.source, tip, &dest, Some(item.mode))?;
                    preparation.nodes.insert(item.path.clone(), expected);
                    continue;
                }
                // Stream chunk-by-chunk into the temp file with a
                // running item hash — never hold the whole item in
                // memory (a multi-GB whole-db restore stays flat: peak
                // is one chunk ≤ MAX_CHUNK). The write lands in the TEMP
                // tree, so a final digest mismatch aborts before any
                // install touches live data.
                use std::io::Write as _;
                let mut incomplete = IncompleteFile {
                    path: &dest,
                    complete: false,
                };
                let mut fh = crate::private_fs::create_file(&dest)?;
                set_private_file(&dest)?;
                let mut hasher = blake3::Hasher::new();
                let mut raw_len = 0u64;
                for data in &item.data {
                    let piece = match slabs.piece(self.source, data, &item.path) {
                        Ok(piece) => piece,
                        Err(error) => {
                            // Drop the partial temp file so no fetched prefix can
                            // ever be installed after a corrupt object or range.
                            drop(fh);
                            let _ = crate::restore_fs::remove_file(&dest);
                            return Err(error);
                        }
                    };
                    hasher.update(&piece);
                    raw_len = raw_len.checked_add(piece.len() as u64).ok_or_else(|| {
                        RestoreError::ValidationFailed("restore length overflow".into())
                    })?;
                    fh.write_all(&piece)?;
                }
                let digest = *hasher.finalize().as_bytes();
                if raw_len != item.raw_len || digest != item.digest {
                    // Drop the partial temp file — nothing was installed.
                    drop(fh);
                    let _ = crate::restore_fs::remove_file(&dest);
                    return Err(RestoreError::ValidationFailed(format!(
                        "{}: reassembled '{}' does not match its manifest digest",
                        entry.entry_id, item.path
                    )));
                }
                set_item_mode(&dest, item.mode)?;
                crate::durability::flush_writer(&fh)?;
                if item.kind == crate::commit::ItemKind::Db {
                    verify_page_db(&dest)?;
                }
                incomplete.complete = true;
                preparation.nodes.insert(
                    item.path.clone(),
                    PreparedNode {
                        digest,
                        bytes: raw_len,
                        symlink: false,
                    },
                );
            }
            sync_prepared_directories(
                if file_root {
                    tmp.parent().expect("temp entry has a parent")
                } else {
                    &tmp
                },
                &mut changed,
            )?;
            journal.record_preparation(&entry.entry_id, RestoreState::Prepared, preparation)?;
        }
        Ok(report)
    }

    /// Phase 2 — INSTALL + VALIDATE + COMMIT for one entry, driving
    /// the journal through the §9 states. `offline_validate` runs
    /// against the INSTALLED tree with the module stopped (the caller
    /// guarantees stoppedness; the hook must not observe lease state).
    pub fn install_entry(
        &self,
        entry_id: &str,
        consented_plan: &[PlannedChange],
        journal: &mut dyn RestoreJournal,
        offline_validate: &dyn Fn(&Path) -> Result<(), String>,
    ) -> Result<InstallOutcome, RestoreError> {
        self.install_entry_with_handoff(entry_id, consented_plan, journal, || {}, offline_validate)
    }

    /// The handoff runs after final plan validation and the Windows entry probe,
    /// but before durable Installing intent. A refusal keeps private prepared
    /// trees available for retry; only successfully installed trees leave temp.
    pub fn install_entry_with_handoff(
        &self,
        entry_id: &str,
        consented_plan: &[PlannedChange],
        journal: &mut dyn RestoreJournal,
        before_installing: impl FnOnce(),
        offline_validate: &dyn Fn(&Path) -> Result<(), String>,
    ) -> Result<InstallOutcome, RestoreError> {
        let tmp = self.temp_root(entry_id)?;
        let undo = self.undo_root(entry_id)?;
        let live = self
            .targets
            .get(entry_id)
            .ok_or_else(|| RestoreError::ValidationFailed(format!("{entry_id}: no target")))?
            .clone();

        // Revalidate while the live tree is still untouched. New destructive
        // consequences and disappeared Replace/Delete targets are both drift:
        // the current and consented destructive sets must agree on every target
        // that existed when the caller consented.
        // This scan catches plan drift before durable journal intent or parking;
        // late_write_before_revalidation_refuses_and_preserves_original_target
        // exercises a writer changing live after consent.
        let current_plan = self.plan_entry(entry_id)?;
        let consequences = new_destructive_consequences(entry_id, consented_plan, &current_plan);
        if !consequences.is_empty() {
            return Err(RestoreError::PlanChanged {
                entry_id: entry_id.to_string(),
                consequences,
            });
        }
        // Every path the install, commit, and rollback steps below create,
        // write, or rename into is checked for links here, while the journal
        // still says Prepared. A refusal at this point leaves the live tree
        // untouched and nothing for crash recovery to act on; a refusal after
        // Installing would leave recovery to repair a half-done swap.
        self.refuse_symlinks_on_install_paths(entry_id, &live)?;
        ensure_same_filesystem(&tmp, &live)?;
        if !undo.exists() {
            self.clear_absence_marker(entry_id)?;
        }
        if self.original_was_absent(entry_id)? {
            return Err(RestoreError::ValidationFailed(
                "existing absence metadata must be recovered before another install".into(),
            ));
        }
        #[cfg(windows)]
        if let Err((path, source)) = crate::restore_windows::probe(&live) {
            return Err(if source.raw_os_error() == Some(32) {
                RestoreError::TargetInUse {
                    path: live.clone(),
                    source,
                }
            } else {
                RestoreError::TargetRead { path, source }
            });
        }
        before_installing();

        // Hash the prepared bytes again only at the handoff boundary, using the
        // digest computed during materialization, never a later temp-tree scan.
        // A refusal precedes parking live and leaves Prepared available to retry.
        let preparation = journal.preparation(entry_id).ok_or_else(|| {
            RestoreError::PreparedExpectationMissing {
                entry_id: entry_id.to_string(),
            }
        })?;
        self.verify_prepared_entry(entry_id, &preparation)?;

        // INTENT BEFORE MUTATION (§9): record Installing while the
        // live tree is still untouched, so a crash ANYWHERE in the swap
        // window is observed and rolled back. Without this the window
        // sat at Prepared — which recover() skips — stranding the parked
        // prior state and leaving the live path empty (data loss).
        journal.record(entry_id, RestoreState::Installing)?;

        // If a swap fails, reconcile now while the owner is still stopped;
        // boot recovery is only the fallback for a process crash.
        let mut installed = false;
        let mut changed = ChangedDirectories::default();
        let swap = (|| -> Result<bool, RestoreError> {
            use crate::restore_fs as fs;
            // INSTALL: park the prior state, swap the temp tree in.
            if let Some(parent) = undo.parent() {
                changed.create_dir_all(parent)?;
            }
            let original_was_absent = match fs::metadata(&live) {
                Ok(metadata)
                    if (if crate::repo_backup::file_basename(entry_id).is_some() {
                        metadata.is_file()
                    } else {
                        metadata.is_dir()
                    }) =>
                {
                    fs::rename(&live, &undo)?;
                    changed.renamed(&live, &undo);
                    // Persist the parked original before replacing live: a power
                    // loss must not leave a durable new live tree without undo.
                    // Each batch flushes changed parents, never unchanged ancestors.
                    changed.flush()?;
                    changed.0.clear();
                    // A writer may change live during the handoff; hashing the
                    // parked preimage catches that before replacement begins
                    // (parked_preimage_refuses_nodes_outside_the_consented_plan).
                    let consequences = preimage_mismatches(entry_id, &undo, consented_plan)?;
                    if !consequences.is_empty() {
                        match fs::metadata(&live) {
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                fs::rename(&undo, &live)?;
                                changed.renamed(&undo, &live);
                                changed.flush()?;
                                journal.record(entry_id, RestoreState::RolledBack)?;
                                return Err(RestoreError::PlanChanged {
                                    entry_id: entry_id.to_string(),
                                    consequences,
                                });
                            }
                            Ok(_) => {
                                return Err(RestoreError::AmbiguousRollback {
                                    entry_id: entry_id.to_string(),
                                    live_path: live.clone(),
                                    undo_path: undo.clone(),
                                })
                            }
                            Err(source) => {
                                return Err(RestoreError::TargetRead {
                                    path: live.clone(),
                                    source,
                                })
                            }
                        }
                    }
                    false
                }
                Ok(_) => {
                    journal.record(entry_id, RestoreState::RolledBack)?;
                    return Err(RestoreError::TargetRead {
                        path: live.clone(),
                        source: std::io::Error::new(
                            std::io::ErrorKind::NotADirectory,
                            "restore target is not a directory",
                        ),
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let consequences = consented_plan
                        .iter()
                        .filter(|change| {
                            change.entry_id == entry_id && change.target_fingerprint.is_some()
                        })
                        .cloned()
                        .collect::<Vec<_>>();
                    if !consequences.is_empty() {
                        journal.record(entry_id, RestoreState::RolledBack)?;
                        return Err(RestoreError::PlanChanged {
                            entry_id: entry_id.to_string(),
                            consequences,
                        });
                    }
                    // A present original needs one atomic rename, but absence needs a
                    // directory plus its marker. Publish both with one atomic rename so
                    // observing `undo` always means the marker is complete.
                    let mut preparation = preparation.clone();
                    preparation.original_absent = true;
                    journal.record_preparation(entry_id, RestoreState::Installing, preparation)?;
                    self.publish_absent_undo(entry_id, |_| Ok(()))?;
                    true
                }
                Err(source) => {
                    return Err(RestoreError::TargetRead {
                        path: live.clone(),
                        source,
                    })
                }
            };
            if let Some(parent) = live.parent() {
                changed.create_dir_all(parent)?;
            }
            fs::rename(&tmp, &live)?;
            installed = true;
            #[cfg(windows)]
            crate::private_fs::reset_to_inherited(&live, true)?;
            changed.renamed(&tmp, &live);
            // Installed certifies both the parked original and installed tree.
            changed.flush()?;
            journal.record(entry_id, RestoreState::Installed)?;
            Ok(original_was_absent)
        })();
        let original_was_absent = match swap {
            Ok(absent) => absent,
            Err(error) => {
                self.rollback_entry_against_plan(entry_id, None, installed, journal)?;
                #[cfg(windows)]
                if let RestoreError::Io(source) = &error {
                    let sharing = source.raw_os_error() == Some(32)
                        || (source.raw_os_error() == Some(5)
                            && fs::symlink_metadata(&live).is_ok_and(|metadata| metadata.is_dir())
                            && crate::restore_windows::probe(&live)
                                .is_err_and(|(_, source)| source.raw_os_error() == Some(32)));
                    if sharing {
                        return Err(RestoreError::TargetInUse {
                            path: live,
                            source: std::io::Error::from_raw_os_error(32),
                        });
                    }
                }
                return Err(error);
            }
        };

        // VALIDATE (offline).
        match offline_validate(&live) {
            Ok(()) => {
                journal.record(entry_id, RestoreState::ValidatedOffline)?;
            }
            Err(why) => {
                self.rollback_entry_against_plan(entry_id, Some(consented_plan), true, journal)?;
                return Err(RestoreError::ValidationFailed(why));
            }
        }

        // COMMIT: the live tree now holds digest-verified, offline-validated
        // content, so the restore IS committed at this point and the journal
        // says so BEFORE the undo tree is retired. Recording it afterwards
        // left a window where a crash produced a committed-on-disk restore
        // with no undo tree and a journal still at ValidatedOffline: recovery
        // then took the (correct) refusal to touch a live tree with nothing
        // parked and stamped the entry RolledBack, so a journal-driven retry
        // would re-enter this block and destroy the retained pre-restore
        // backup -- the user's only copy of the original. Retiring the undo
        // tree is bookkeeping about where the backup lives, not part of the
        // restore's correctness, so it runs after the commit record and is
        // finished by recovery if it is interrupted.
        journal.record(entry_id, RestoreState::Committed)?;
        Ok(InstallOutcome {
            retained_unconsented_data: self.finish_commit(
                entry_id,
                Some(consented_plan),
                Some(original_was_absent),
            )?,
        })
    }

    fn publish_absent_undo(
        &self,
        entry_id: &str,
        after_marker_created: impl FnOnce(&Path) -> std::io::Result<()>,
    ) -> Result<(), RestoreError> {
        let undo = self.undo_root(entry_id)?;
        let incomplete = self.incomplete_absent_undo_root(entry_id)?;
        if incomplete.exists() {
            // This staging directory can only contain the absence marker, never
            // user data. A later attempt can safely replace one left by a crash.
            fs::remove_dir_all(&incomplete)?;
        }
        crate::private_fs::create_dir(&incomplete)?;
        let marker = self.absence_marker(entry_id)?;
        let marker_root = marker.parent().expect("absence marker has a parent");
        refuse_symlinks_beneath(self.scratch_dir(entry_id), &marker)?;
        let mut marker_directories = ChangedDirectories::default();
        marker_directories.create_dir_all(marker_root)?;
        let staged_marker = incomplete.join("marker");
        let mut marker_file = crate::private_fs::create_file(&staged_marker)?;
        after_marker_created(&incomplete)?;
        use std::io::Write as _;
        marker_file.write_all(b"1")?;
        crate::durability::flush_writer(&marker_file)?;
        drop(marker_file);
        // A visible marker is always complete, even if power is lost while
        // writing its staging file. It must be durable before undo is published.
        fs::rename(&staged_marker, &marker)?;
        marker_directories.0.insert(marker_root.to_path_buf());
        // Recovery treats visible undo as proof that the separate marker exists.
        // Persist marker creation before publishing undo, not merely at Installed.
        marker_directories.flush()?;
        // The marker records that the original live path did not exist. It is
        // outside the parked user tree so no user filename can authorize deleting
        // that tree. In this case undo is an empty directory, not a prior tree.
        // Its staging directory is a sibling of undo on the same filesystem;
        // publish undo only after the separate absence marker is durable.
        // The staging directory is empty. Its creation is persisted by the
        // rename-parent flush below; it has no child entries to flush itself.
        fs::rename(&incomplete, &undo)?;
        sync_rename_parents(&incomplete, &undo)?;
        Ok(())
    }

    /// Retire the undo tree for a committed entry. Configured backups retain it
    /// unconditionally. Without normal retention, delete it only when every
    /// displaced node still matches content covered by the consented plan.
    ///
    /// Idempotent, because it runs both at commit time and from recovery: an
    /// already-retired undo tree is a no-op. If safety retention cannot use its
    /// configured destination because it already exists, the undo tree remains
    /// reachable in the work directory and that exact path is reported.
    fn finish_commit(
        &self,
        entry_id: &str,
        consented_plan: Option<&[PlannedChange]>,
        original_was_absent: Option<bool>,
    ) -> Result<Option<RetainedUnconsentedData>, RestoreError> {
        let undo = self.undo_root(entry_id)?;
        // Boot recovery has not passed the install guard. Check the parked
        // tree's whole path before reading, retiring, or renaming anything.
        refuse_symlinks_beneath(self.scratch_dir(entry_id), &undo)?;
        let mut changed = ChangedDirectories::default();
        if !undo.exists() {
            // A crash can retire undo before removing its separate absence
            // marker. Committed recovery must finish that bookkeeping as well.
            self.clear_absence_marker(entry_id)?;
            return Ok(None);
        }
        if self.original_was_absent(entry_id)? {
            if fs::read_dir(&undo)?.next().transpose()?.is_some() {
                return Err(RestoreError::ValidationFailed("absence metadata contradicts a nonempty parked tree; preserved for operator inspection".into()));
            }
            remove_entry_path(&undo)?;
            sync_directory(undo.parent().expect("undo has a parent"))?;
            self.clear_absence_marker(entry_id)?;
            return Ok(None);
        }
        if let Some(dir) = &self.backup_dir(entry_id, false) {
            let kept = entry_child_root(dir, entry_id)?;
            // Install already checked this before Installing, but recovery
            // reaches here without install. A refusal leaves the undo tree
            // parked in the work directory, where it is never deleted.
            refuse_symlinks_beneath(dir, &kept)?;
            if let Some(parent) = kept.parent() {
                changed.create_dir_all(parent)?;
            }
            if kept.exists() {
                return Ok(Some(RetainedUnconsentedData {
                    entry_id: entry_id.into(),
                    path: undo,
                    unconsented_paths: Vec::new(),
                }));
            }
            crate::restore_fs::rename(&undo, &kept)?;
            changed.renamed(&undo, &kept);
            changed.flush()?;
            return Ok(None);
        }

        let unconsented_paths =
            self.unconsented_undo_paths(entry_id, consented_plan, original_was_absent)?;
        if unconsented_paths.is_empty() {
            remove_entry_path(&undo)?;
            changed.parent(&undo);
            changed.flush()?;
            return Ok(None);
        }

        let retained = if let Some(dir) = &self.backup_dir(entry_id, true) {
            let kept = entry_child_root(dir, entry_id)?;
            refuse_symlinks_beneath(dir, &kept)?;
            if kept.exists() {
                // Never make room by deleting one safety copy for another. The
                // still-journaled undo path remains durable and reportable.
                undo.clone()
            } else {
                if let Some(parent) = kept.parent() {
                    changed.create_dir_all(parent)?;
                }
                crate::restore_fs::rename(&undo, &kept)?;
                changed.renamed(&undo, &kept);
                changed.flush()?;
                kept
            }
        } else {
            undo
        };
        Ok(Some(RetainedUnconsentedData {
            entry_id: entry_id.to_string(),
            path: retained,
            unconsented_paths,
        }))
    }

    fn unconsented_undo_paths(
        &self,
        entry_id: &str,
        consented_plan: Option<&[PlannedChange]>,
        original_was_absent: Option<bool>,
    ) -> Result<Vec<String>, RestoreError> {
        if original_was_absent == Some(true) {
            return Ok(Vec::new());
        }
        let undo = self.undo_root(entry_id)?;
        // Offline validation is another mutation boundary. Re-scan before
        // retiring undo so newly unconsented content receives safety retention
        // (late_write_after_preimage_binding_is_retained_when_backups_disabled).
        let mismatches = preimage_mismatches(entry_id, &undo, consented_plan.unwrap_or_default())?;
        Ok(mismatches.into_iter().map(|change| change.path).collect())
    }

    /// Compare prepared and live leaf nodes without following directory links.
    pub fn plan_entry(&self, entry_id: &str) -> Result<Vec<PlannedChange>, RestoreError> {
        let tmp = self.temp_root(entry_id)?;
        let live = self
            .targets
            .get(entry_id)
            .ok_or_else(|| RestoreError::ValidationFailed(format!("{entry_id}: no target")))?;
        refuse_symlinks_beneath(live, live)?;
        refuse_symlinks_beneath(self.scratch_dir(entry_id), &tmp)?;
        let target_nodes = fingerprint_entry(entry_id, live)?;
        // Prepared plaintext can change after prepare returns, so planning
        // compares current disk bytes rather than trusting an old digest.
        let prepared_nodes = fingerprint_entry(entry_id, &tmp)?;
        let mut plan = Vec::new();
        for (path, staged) in &prepared_nodes {
            let target = target_nodes.get(path);
            let action = match target {
                None => PlannedAction::Add,
                Some(existing) if existing.digest == staged.digest => PlannedAction::Unchanged,
                Some(_) => PlannedAction::Replace,
            };
            plan.push(PlannedChange {
                entry_id: entry_id.to_string(),
                path: path.clone(),
                action,
                bytes: staged.bytes,
                target_fingerprint: target.map(|value| value.digest),
            });
        }
        for (path, target) in target_nodes {
            if !prepared_nodes.contains_key(&path) {
                plan.push(PlannedChange {
                    entry_id: entry_id.to_string(),
                    path,
                    action: PlannedAction::Delete,
                    bytes: target.bytes,
                    target_fingerprint: Some(target.digest),
                });
            }
        }
        plan.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(plan)
    }

    fn rollback_entry_against_plan(
        &self,
        entry_id: &str,
        consented_plan: Option<&[PlannedChange]>,
        installed_state_recorded: bool,
        journal: &mut dyn RestoreJournal,
    ) -> Result<(), RestoreError> {
        let undo = self.undo_root(entry_id)?;
        refuse_symlinks_beneath(self.scratch_dir(entry_id), &undo)?;
        let live = self
            .targets
            .get(entry_id)
            .ok_or_else(|| RestoreError::ValidationFailed(format!("{entry_id}: no target")))?;
        refuse_symlinks_beneath(live, live)?;
        match fs::metadata(&undo) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let state = journal.try_states()?.get(entry_id).copied();
                let installing =
                    state == Some(RestoreState::Installing) && !installed_state_recorded;
                let original_absent = journal
                    .preparation(entry_id)
                    .is_some_and(|p| p.original_absent);
                // Installing is recorded before the original live tree is moved
                // to undo. A live tree matching the recorded preimage is already
                // the rollback result; no rename or deletion is needed. Absence
                // also matches when the plan records no original and live is
                // still absent. A missing plan or unreadable live tree is no proof.
                let plan_preimage_matches = installing
                    && !original_absent
                    && consented_plan.is_some_and(|plan| {
                        if !plan.iter().any(|change| change.entry_id == entry_id) {
                            return false;
                        }
                        let recorded_present = plan.iter().any(|change| {
                            change.entry_id == entry_id && change.target_fingerprint.is_some()
                        });
                        match fs::symlink_metadata(live) {
                            Ok(_) if recorded_present => preimage_mismatches(entry_id, live, plan)
                                .is_ok_and(|mismatches| mismatches.is_empty()),
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                                !recorded_present
                            }
                            _ => false,
                        }
                    });
                let nothing_parked = state == Some(RestoreState::Prepared)
                    || (installing && (original_absent || plan_preimage_matches));
                if state == Some(RestoreState::RolledBack) {
                    return Ok(());
                }
                if !nothing_parked {
                    return Err(RestoreError::UndoUnavailable {
                        entry_id: entry_id.into(),
                        path: undo,
                    });
                }
                self.clear_absence_marker(entry_id)?;
                journal.record(entry_id, RestoreState::RolledBack)?;
                return Ok(());
            }
            Err(source) => return Err(RestoreError::TargetRead { path: undo, source }),
        }

        let original_was_recorded_absent = self.original_was_absent(entry_id)?;
        if original_was_recorded_absent && fs::read_dir(&undo)?.next().transpose()?.is_some() {
            return Err(RestoreError::AmbiguousRollback {
                entry_id: entry_id.into(),
                live_path: live.clone(),
                undo_path: undo,
            });
        }

        if !installed_state_recorded {
            // Absence metadata identifies the original, not the current live
            // tree: an owner could have recreated live before Installed. Without
            // proof of swap completion, preserve both rather than erase its work.
            match fs::metadata(live) {
                Ok(_) => {
                    return Err(RestoreError::AmbiguousRollback {
                        entry_id: entry_id.to_string(),
                        live_path: live.clone(),
                        undo_path: undo,
                    })
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(RestoreError::TargetRead {
                        path: live.clone(),
                        source,
                    })
                }
            }
        }

        if let Some(consented_plan) = consented_plan {
            let has_entry_plan = consented_plan
                .iter()
                .any(|change| change.entry_id == entry_id);
            let recorded_absence_contradicts_plan = original_was_recorded_absent
                && consented_plan.iter().any(|change| {
                    change.entry_id == entry_id && change.target_fingerprint.is_some()
                });
            let parked_tree_contradicts_plan = has_entry_plan
                && !original_was_recorded_absent
                && !preimage_mismatches(entry_id, &undo, consented_plan)?.is_empty();
            if recorded_absence_contradicts_plan || parked_tree_contradicts_plan {
                return Err(RestoreError::AmbiguousRollback {
                    entry_id: entry_id.to_string(),
                    live_path: live.clone(),
                    undo_path: undo,
                });
            }
        }

        // The marker or a plan-bound parked tree proves which pre-swap state to
        // restore. Only after that proof may rollback remove installed content.
        match fs::metadata(live) {
            Ok(_) => remove_entry_path(live)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(RestoreError::TargetRead {
                    path: live.clone(),
                    source,
                })
            }
        }
        if original_was_recorded_absent {
            fs::remove_dir_all(&undo)?;
            sync_rename_parents(&undo, live)?;
            self.clear_absence_marker(entry_id)?;
        } else {
            crate::restore_fs::rename(&undo, live)?;
            sync_rename_parents(&undo, live)?;
        }
        journal.record(entry_id, RestoreState::RolledBack)?;
        Ok(())
    }

    /// Crash recovery (§9): entries short of COMMITTED roll back only when the
    /// journal and filesystem prove which tree is installed. A committed entry
    /// is never rolled back,
    /// but an interrupted undo retirement is completed. A legacy run whose
    /// journal lacks a consented plan conservatively retains non-empty undo
    /// content rather than guessing that deletion is safe.
    pub fn recover(
        &self,
        consented_plan: &[PlannedChange],
        journal: &mut dyn RestoreJournal,
    ) -> Result<RecoveryOutcome, RestoreError> {
        let states = journal.try_states()?;
        validate_restore_entry_ids(states.keys().map(String::as_str))?;
        let mut outcome = RecoveryOutcome::default();
        let mut first_error = None;
        for (entry_id, state) in states {
            let result = (|| -> Result<(), RestoreError> {
                match state {
                    RestoreState::Installing => {
                        self.rollback_entry_against_plan(
                            &entry_id,
                            Some(consented_plan),
                            false,
                            journal,
                        )?;
                        outcome.rolled_back.push(entry_id.clone());
                    }
                    RestoreState::Installed | RestoreState::ValidatedOffline => {
                        self.rollback_entry_against_plan(
                            &entry_id,
                            Some(consented_plan),
                            true,
                            journal,
                        )?;
                        outcome.rolled_back.push(entry_id.clone());
                    }
                    RestoreState::Committed => {
                        if let Some(retained) =
                            self.finish_commit(&entry_id, Some(consented_plan), None)?
                        {
                            outcome.retained_unconsented_data.push(retained);
                        }
                    }
                    RestoreState::Prepared | RestoreState::RolledBack => {}
                }
                Ok(())
            })();
            match result {
                Err(RestoreError::AmbiguousRollback { .. }) => {
                    outcome.ambiguous_entries.push(entry_id)
                }
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
                Ok(()) => {}
            }
        }
        first_error.map_or(Ok(outcome), Err)
    }

    fn absence_marker(&self, entry_id: &str) -> Result<PathBuf, RestoreError> {
        entry_child_root(&self.scratch_dir(entry_id).join("absence"), entry_id)
    }

    fn original_was_absent(&self, entry_id: &str) -> Result<bool, RestoreError> {
        let marker = self.absence_marker(entry_id)?;
        refuse_symlinks_beneath(self.scratch_dir(entry_id), &marker)?;
        match fs::symlink_metadata(&marker) {
            Ok(metadata) if metadata.is_file() => {
                if fs::read(&marker)? != b"1" {
                    return Err(RestoreError::ValidationFailed(
                        "incomplete absence metadata; parked data was preserved".into(),
                    ));
                }
                Ok(true)
            }
            Ok(_) => Err(RestoreError::ValidationFailed(
                "absence metadata is not a file".into(),
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(source) => Err(RestoreError::TargetRead {
                path: self.absence_marker(entry_id)?,
                source,
            }),
        }
    }

    fn clear_absence_marker(&self, entry_id: &str) -> Result<(), RestoreError> {
        let marker = self.absence_marker(entry_id)?;
        refuse_symlinks_beneath(self.scratch_dir(entry_id), &marker)?;
        // Before undo publication the marker cannot describe parked user data.
        // Removing even a torn marker there is safe, and lets old interrupted
        // runs converge instead of permanently blocking future restores.
        let marker_present = if !self.undo_root(entry_id)?.exists() {
            match fs::symlink_metadata(&marker) {
                Ok(metadata) if metadata.is_file() => true,
                Ok(_) => {
                    return Err(RestoreError::ValidationFailed(
                        "absence metadata is not a file".into(),
                    ))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(error) => return Err(error.into()),
            }
        } else {
            self.original_was_absent(entry_id)?
        };
        if marker_present {
            fs::remove_file(&marker)?;
            let root = marker.parent().expect("absence marker has a parent");
            if fs::read_dir(root)?.next().is_none() {
                fs::remove_dir(root)?;
                sync_directory(root.parent().expect("marker directory has a parent"))?;
            } else {
                sync_directory(root)?;
            }
        }
        Ok(())
    }

    fn scratch_dir(&self, entry_id: &str) -> &Path {
        self.scratch_dirs
            .get(entry_id)
            .map_or(self.work_dir.as_path(), PathBuf::as_path)
    }

    /// Retain by rename in the store only when it shares the scratch device.
    /// Otherwise keep the copy beside the target, reachable through its journal.
    pub fn backup_dir(&self, entry_id: &str, safety: bool) -> Option<PathBuf> {
        // Recheck device placement on recovery as well as install: configured
        // storage can be remounted between them, and EXDEV must not lose undo.
        let configured = if safety {
            &self.unconsented_backup_dir
        } else {
            &self.retain_backup_dir
        };
        configured.as_ref().map(|dir| {
            let scratch = self.scratch_dir(entry_id);
            // An unreadable device is not evidence of same-device safety. The
            // default work directory needs this check just as an override does.
            if ensure_same_filesystem(scratch, dir).is_err() {
                scratch.join(if safety {
                    "restore-unconsented"
                } else {
                    "restore-backups"
                })
            } else {
                dir.clone()
            }
        })
    }

    fn temp_root(&self, entry_id: &str) -> Result<PathBuf, RestoreError> {
        entry_temp_root(self.scratch_dir(entry_id), entry_id)
    }

    /// Refuse links on every path one entry's install can write or rename into:
    /// the prepared tree it swaps in, the undo tree and its absence-marker
    /// staging sibling, each configured backup directory's per-entry child, and
    /// the live target itself. The live target's parent is the caller's chosen
    /// target root and is not examined.
    fn refuse_symlinks_on_install_paths(
        &self,
        entry_id: &str,
        live: &Path,
    ) -> Result<(), RestoreError> {
        refuse_symlinks_beneath(self.scratch_dir(entry_id), &self.temp_root(entry_id)?)?;
        refuse_symlinks_beneath(self.scratch_dir(entry_id), &self.undo_root(entry_id)?)?;
        refuse_symlinks_beneath(self.scratch_dir(entry_id), &self.absence_marker(entry_id)?)?;
        refuse_symlinks_beneath(
            self.scratch_dir(entry_id),
            &self.incomplete_absent_undo_root(entry_id)?,
        )?;
        for dir in [
            self.backup_dir(entry_id, false),
            self.backup_dir(entry_id, true),
        ]
        .into_iter()
        .flatten()
        {
            refuse_symlinks_beneath(&dir, &entry_child_root(&dir, entry_id)?)?;
        }
        refuse_symlinks_beneath(live, live)
    }
    pub(crate) fn undo_root(&self, entry_id: &str) -> Result<PathBuf, RestoreError> {
        entry_child_root(&self.scratch_dir(entry_id).join("undo"), entry_id)
    }

    fn incomplete_absent_undo_root(&self, entry_id: &str) -> Result<PathBuf, RestoreError> {
        let mut path = self.undo_root(entry_id)?.into_os_string();
        path.push(INCOMPLETE_ABSENT_UNDO_SUFFIX);
        Ok(PathBuf::from(path))
    }
}

#[cfg(test)]
#[path = "restore_native_tests.rs"]
mod native_tests;

#[cfg(test)]
#[path = "restore_install_tests.rs"]
mod install_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commit::{DataRef, Entry, Item, ItemKind, ObjRef};
    use std::collections::HashMap;

    #[derive(Default)]
    pub(super) struct MemJournal(
        pub(super) BTreeMap<String, RestoreState>,
        BTreeMap<String, PreparedEntry>,
    );
    impl From<BTreeMap<String, RestoreState>> for MemJournal {
        fn from(states: BTreeMap<String, RestoreState>) -> Self {
            Self(states, BTreeMap::new())
        }
    }
    impl MemJournal {
        pub(super) fn certify_absent(&mut self, entry_id: &str) {
            let mut preparation = self.preparation(entry_id).unwrap_or_default();
            preparation.original_absent = true;
            self.record_preparation(entry_id, RestoreState::Installing, preparation)
                .unwrap();
        }
    }
    impl RestoreJournal for MemJournal {
        fn preparation(&self, entry_id: &str) -> Option<PreparedEntry> {
            self.1.get(entry_id).cloned()
        }
        fn record_preparation(
            &mut self,
            entry_id: &str,
            state: RestoreState,
            preparation: PreparedEntry,
        ) -> Result<(), RestoreError> {
            self.1.insert(entry_id.into(), preparation);
            self.record(entry_id, state)
        }
        fn record(&mut self, entry_id: &str, state: RestoreState) -> Result<(), RestoreError> {
            self.0.insert(entry_id.to_string(), state);
            Ok(())
        }
        fn states(&self) -> BTreeMap<String, RestoreState> {
            self.0.clone()
        }
    }

    pub(super) struct MemSource(pub(super) HashMap<[u8; 16], Vec<u8>>);
    impl ChunkSource for MemSource {
        fn fetch(
            &self,
            object: &ObjRef,
            _object_type: ObjectType,
        ) -> Result<Vec<u8>, RestoreError> {
            self.0
                .get(&object.object_id)
                .cloned()
                .ok_or(RestoreError::ObjectCorrupt(object.object_id))
        }
    }

    struct PanicSource;
    impl ChunkSource for PanicSource {
        fn fetch(
            &self,
            _object: &ObjRef,
            _object_type: ObjectType,
        ) -> Result<Vec<u8>, RestoreError> {
            panic!("item-path collision preflight must run before source fetch")
        }
    }

    pub(super) fn tempdir(label: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "engram-restore-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    pub(super) fn item_for(
        path: &str,
        content: &[u8],
        object_id: [u8; 16],
    ) -> (Item, ([u8; 16], Vec<u8>)) {
        let digest = *blake3::hash(content).as_bytes();
        (
            Item {
                path: path.into(),
                kind: ItemKind::File,
                mode: 0o644,
                raw_len: content.len() as u64,
                digest,
                data: vec![DataRef::Whole {
                    obj: ObjRef {
                        object_id,
                        digest,
                        encoding_id: 1,
                        key_epoch: 0,
                        raw_len: content.len() as u64,
                        wire_len: content.len() as u64,
                        wire_b3: *blake3::hash(content).as_bytes(),
                    },
                }],
                symlink_target: String::new(),
            },
            (object_id, content.to_vec()),
        )
    }

    pub(super) fn entry(id: &str, items: Vec<Item>) -> Entry {
        Entry {
            entry_id: id.into(),
            adapter_version: 1,
            class: 2,
            capture_stamp: 1,
            cursor_authority: 0,
            items,
        }
    }

    fn run_setup(label: &str) -> (PathBuf, PathBuf, MemSource, Vec<Entry>) {
        let work = tempdir(&format!("{label}-work"));
        let live = tempdir(&format!("{label}-live")).join("configs");
        let (item, (oid, bytes)) = item_for("a.toml", b"alpha = 2\n", [1; 16]);
        let source = MemSource(HashMap::from([(oid, bytes)]));
        (work, live, source, vec![entry("configs/tree", vec![item])])
    }

    #[test]
    fn installing_before_absence_record_recovers_from_absent_preimage() {
        let (work, live, source, entries) = run_setup("before-absence-record");
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry("configs/tree").unwrap();
        assert!(!plan.is_empty());
        assert!(plan
            .iter()
            .all(|change| change.target_fingerprint.is_none()));
        assert!(!journal.preparation("configs/tree").unwrap().original_absent);
        journal
            .record("configs/tree", RestoreState::Installing)
            .unwrap();
        assert!(!run.undo_root("configs/tree").unwrap().exists());

        let outcome = run.recover(&plan, &mut journal).unwrap();
        assert_eq!(outcome.rolled_back, vec!["configs/tree"]);
        assert!(outcome.ambiguous_entries.is_empty());
        assert_eq!(journal.0["configs/tree"], RestoreState::RolledBack);
        assert!(
            matches!(fs::symlink_metadata(&live), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        );

        fs::create_dir_all(&live).unwrap();
        journal
            .record("configs/tree", RestoreState::Installing)
            .unwrap();
        assert!(matches!(
            run.recover(&plan, &mut journal),
            Err(RestoreError::UndoUnavailable { .. })
        ));
        assert_eq!(journal.0["configs/tree"], RestoreState::Installing);
        assert!(
            live.is_dir(),
            "even an unexpected empty live tree must be preserved"
        );
        fs::remove_dir(&live).unwrap();
        assert!(matches!(
            run.recover(&[], &mut journal),
            Err(RestoreError::UndoUnavailable { .. })
        ));
        for state in [RestoreState::Installed, RestoreState::ValidatedOffline] {
            journal.record("configs/tree", state).unwrap();
            assert!(matches!(
                run.recover(&plan, &mut journal),
                Err(RestoreError::UndoUnavailable { .. })
            ));
            assert_eq!(journal.0["configs/tree"], state);
        }
        fs::remove_dir_all(work).unwrap();
        fs::remove_dir_all(live.parent().unwrap()).unwrap();
    }

    #[test]
    fn installing_before_park_recovers_from_matching_live_preimage() {
        let (work, live, source, entries) = run_setup("before-park-preimage");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 1\n").unwrap();
        fs::write(live.join("owner-only"), b"preserve this too").unwrap();
        let before = fs::read(live.join("a.toml")).unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry("configs/tree").unwrap();
        assert!(!journal.preparation("configs/tree").unwrap().original_absent);
        journal
            .record("configs/tree", RestoreState::Installing)
            .unwrap();
        assert!(!run.undo_root("configs/tree").unwrap().exists());

        let outcome = run.recover(&plan, &mut journal).unwrap();
        assert_eq!(outcome.rolled_back, vec!["configs/tree"]);
        assert!(outcome.ambiguous_entries.is_empty());
        assert_eq!(journal.0["configs/tree"], RestoreState::RolledBack);
        assert_eq!(fs::read(live.join("a.toml")).unwrap(), before);
        assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"alpha = 1\n");
        assert_eq!(
            fs::read(live.join("owner-only")).unwrap(),
            b"preserve this too"
        );
        for state in [RestoreState::Installed, RestoreState::ValidatedOffline] {
            journal.record("configs/tree", state).unwrap();
            assert!(matches!(
                run.recover(&plan, &mut journal),
                Err(RestoreError::UndoUnavailable { .. })
            ));
            assert_eq!(journal.0["configs/tree"], state);
        }
        fs::remove_dir_all(work).unwrap();
        fs::remove_dir_all(live.parent().unwrap()).unwrap();
    }

    #[test]
    fn recovery_missing_undo_preserves_retryable_state() {
        for state in [
            RestoreState::Installing,
            RestoreState::Installed,
            RestoreState::ValidatedOffline,
        ] {
            let (work, live, source, entries) = run_setup("missing-undo");
            fs::create_dir_all(&live).unwrap();
            fs::write(live.join("a.toml"), b"original").unwrap();
            let run = RestoreRun {
                scratch_dirs: Default::default(),
                targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
                work_dir: work.clone(),
                source: &source,
                retain_backup_dir: None,
                unconsented_backup_dir: None,
            };
            let mut journal = MemJournal::default();
            run.prepare(&entries, &mut journal).unwrap();
            let plan = run.plan_entry("configs/tree").unwrap();
            let undo = run.undo_root("configs/tree").unwrap();
            fs::create_dir_all(undo.parent().unwrap()).unwrap();
            fs::rename(&live, &undo).unwrap();
            fs::rename(run.temp_root("configs/tree").unwrap(), &live).unwrap();
            journal.record("configs/tree", state).unwrap();
            let hidden = work.join("unreachable-original");
            fs::rename(&undo, &hidden).unwrap();
            let error = run.recover(&plan, &mut journal).unwrap_err();
            assert!(format!("{error:?}").contains("UndoUnavailable"));
            assert!(format!("{error:?}").contains(undo.to_str().unwrap()));
            assert_eq!(journal.0["configs/tree"], state);
            assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"alpha = 2\n");
            fs::rename(&hidden, &undo).unwrap();
            if state == RestoreState::Installing {
                assert_eq!(
                    run.recover(&plan, &mut journal).unwrap().ambiguous_entries,
                    vec!["configs/tree"]
                );
            } else {
                run.recover(&plan, &mut journal).unwrap();
                assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"original");
            }
            fs::remove_dir_all(&work).unwrap();
            fs::remove_dir_all(live.parent().unwrap()).unwrap();
        }
    }

    #[test]
    fn prepared_bytes_changed_before_install_refuses() {
        for original in [None, Some(b"original".as_slice())] {
            let (work, live, source, entries) = run_setup("prepared-drift");
            if let Some(bytes) = original {
                fs::create_dir_all(&live).unwrap();
                fs::write(live.join("a.toml"), bytes).unwrap();
            }
            let run = RestoreRun {
                scratch_dirs: Default::default(),
                targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
                work_dir: work.clone(),
                source: &source,
                retain_backup_dir: None,
                unconsented_backup_dir: None,
            };
            let mut journal = MemJournal::default();
            run.prepare(&entries, &mut journal).unwrap();
            // Corruption before planning must not become the trusted expectation.
            fs::write(
                run.temp_root("configs/tree").unwrap().join("a.toml"),
                b"tampered!\n",
            )
            .unwrap();
            let plan = run.plan_entry("configs/tree").unwrap();
            let error = run
                .install_entry("configs/tree", &plan, &mut journal, &|_| Ok(()))
                .unwrap_err();
            assert!(format!("{error:?}").contains("PreparedContentChanged"));
            assert_eq!(journal.0["configs/tree"], RestoreState::Prepared);
            assert_eq!(fs::read(live.join("a.toml")).ok().as_deref(), original);
            assert!(run.temp_root("configs/tree").unwrap().exists());
            fs::remove_dir_all(&work).unwrap();
            fs::remove_dir_all(live.parent().unwrap()).unwrap();
        }
    }

    #[test]
    fn prepared_expectation_missing_refuses_install() {
        let (work, live, source, entries) = run_setup("missing-expectation");
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        journal.1.clear();
        let plan = run.plan_entry("configs/tree").unwrap();
        assert!(matches!(
            run.install_entry("configs/tree", &plan, &mut journal, &|_| Ok(())),
            Err(RestoreError::PreparedExpectationMissing { .. })
        ));
        assert!(!live.exists());
        assert_eq!(journal.0["configs/tree"], RestoreState::Prepared);
        assert!(run.temp_root("configs/tree").unwrap().exists());
        fs::remove_dir_all(&work).unwrap();
        fs::remove_dir_all(live.parent().unwrap()).unwrap();
    }

    #[test]
    fn prepared_handoff_rechecks_length_paths_and_bytes() {
        for mutation in ["same-length", "truncate", "remove", "extra"] {
            let (work, live, source, entries) = run_setup("handoff-drift");
            fs::create_dir_all(&live).unwrap();
            fs::write(live.join("a.toml"), b"original").unwrap();
            let run = RestoreRun {
                scratch_dirs: Default::default(),
                targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
                work_dir: work.clone(),
                source: &source,
                retain_backup_dir: None,
                unconsented_backup_dir: None,
            };
            let mut journal = MemJournal::default();
            run.prepare(&entries, &mut journal).unwrap();
            let plan = run.plan_entry("configs/tree").unwrap();
            let tmp = run.temp_root("configs/tree").unwrap();
            let result = run.install_entry_with_handoff(
                "configs/tree",
                &plan,
                &mut journal,
                || match mutation {
                    "same-length" => fs::write(tmp.join("a.toml"), b"alpha = 3\n").unwrap(),
                    "truncate" => fs::write(tmp.join("a.toml"), b"short").unwrap(),
                    "remove" => fs::remove_file(tmp.join("a.toml")).unwrap(),
                    "extra" => fs::write(tmp.join("unexpected"), b"extra").unwrap(),
                    _ => unreachable!(),
                },
                &|_| Ok(()),
            );
            assert!(
                matches!(result, Err(RestoreError::PreparedContentChanged { .. })),
                "{mutation}: {result:?}"
            );
            assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"original");
            assert_eq!(journal.0["configs/tree"], RestoreState::Prepared);
            fs::remove_dir_all(&work).unwrap();
            fs::remove_dir_all(live.parent().unwrap()).unwrap();
        }
    }

    /// Run explicitly to measure the added pre-swap read/hash, separately from
    /// existing preparation, planning, preimage checks and durability work.
    #[cfg(feature = "capture-db")]
    #[test]
    #[ignore = "restore fingerprint cost measurement"]
    fn prepared_fingerprint_cost_measurement() {
        for large_db in [false, true] {
            let root = tempdir("fingerprint-cost");
            let (source, entries) = if large_db {
                let database = root.join("source.db");
                let conn = rusqlite::Connection::open(&database).unwrap();
                conn.execute_batch("CREATE TABLE payload(bytes BLOB); INSERT INTO payload VALUES(zeroblob(268435456));").unwrap();
                drop(conn);
                let bytes = fs::read(&database).unwrap();
                let mut item = item_for("large.db", &bytes, [1; 16]).0;
                item.kind = ItemKind::Db;
                item.data.clear();
                let mut objects = HashMap::new();
                for (index, chunk) in bytes.chunks(1024 * 1024).enumerate() {
                    let mut id = [0; 16];
                    id[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
                    let (part, object) = item_for("chunk", chunk, id);
                    item.data.extend(part.data);
                    objects.insert(object.0, object.1);
                }
                (MemSource(objects), vec![entry("db", vec![item])])
            } else {
                let bytes = vec![42; 4096];
                let items = (0..4096)
                    .map(|index| item_for(&format!("d{}/f{index}", index % 32), &bytes, [1; 16]).0)
                    .collect();
                (
                    MemSource(HashMap::from([([1; 16], bytes)])),
                    vec![entry("files", items)],
                )
            };
            let id = &entries[0].entry_id;
            let run = RestoreRun {
                scratch_dirs: Default::default(),
                targets: BTreeMap::from([(id.clone(), root.join("live"))]),
                work_dir: root.join("work"),
                source: &source,
                retain_backup_dir: None,
                unconsented_backup_dir: None,
            };
            let mut journal = MemJournal::default();
            let start = std::time::Instant::now();
            run.prepare(&entries, &mut journal).unwrap();
            let prepare_ms = start.elapsed().as_secs_f64() * 1000.0;
            let preparation = journal.preparation(id).unwrap();
            let plan = run.plan_entry(id).unwrap();
            let start = std::time::Instant::now();
            run.verify_prepared_entry(id, &preparation).unwrap();
            let recheck_ms = start.elapsed().as_secs_f64() * 1000.0;
            let start = std::time::Instant::now();
            let metadata_bytes = serde_json::to_vec(&preparation).unwrap().len();
            let encode_ms = start.elapsed().as_secs_f64() * 1000.0;
            let start = std::time::Instant::now();
            run.install_entry(id, &plan, &mut journal, &|_| Ok(()))
                .unwrap();
            eprintln!("RESTORE_RECHECK_COST case={id} files={} bytes={} prepare_ms={prepare_ms:.3} recheck_ms={recheck_ms:.3} encode_ms={encode_ms:.3} metadata_bytes={metadata_bytes} install_ms={:.3}",
                preparation.nodes.len(), preparation.nodes.values().map(|node| node.bytes).sum::<u64>(), start.elapsed().as_secs_f64() * 1000.0);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(feature = "capture-db")]
    #[test]
    fn verify_page_slab_refuses_wrong_reference_digest() {
        let bytes = vec![7u8; 4096];
        let (item, object) = item_for("db", &bytes, [9; 16]);
        let DataRef::Whole { obj } = &item.data[0] else {
            unreachable!()
        };
        let mut slab = crate::capture_db::SlabRef::from(obj.clone());
        slab.digest = [0; 32];
        let source = MemSource(HashMap::from([object]));
        let object = VerifyObject::PageSlab {
            item_path: "db".into(),
            slab: std::sync::Arc::new(slab),
            page_bytes: 4096,
            rows: vec![crate::capture_db::PageMapRow {
                page_index: 0,
                page_digest: *blake3::hash(&bytes).as_bytes(),
                slab: None,
                offset: 0,
            }],
        };
        let failure = verify_object(&source, &object).unwrap_err();
        assert!(failure.problem.contains("plaintext digest does not match"));
    }

    #[test]
    fn repo_file_root_swaps_as_file_retains_original_and_recovers() {
        let base = tempdir("repo-file");
        let live = base.join("tool.sh");
        let id = "repo/2f7265706f/file/746f6f6c2e7368";
        fs::write(&live, b"modified original").unwrap();
        let (item, (oid, bytes)) = item_for("tool.sh", b"backup bytes", [7; 16]);
        let source = MemSource(HashMap::from([(oid, bytes)]));
        let run = RestoreRun {
            targets: BTreeMap::from([(id.into(), live.clone())]),
            scratch_dirs: BTreeMap::new(),
            work_dir: base.join("scratch"),
            source: &source,
            retain_backup_dir: Some(base.join("copies")),
            unconsented_backup_dir: Some(base.join("safety")),
        };
        let entries = vec![entry(id, vec![item])];
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        assert!(
            run.temp_root(id).unwrap().is_file(),
            "repo file root must prepare as a file, not a wrapper"
        );
        let plan = run.plan_entry(id).unwrap();
        assert_eq!(plan[0].action, PlannedAction::Replace);
        run.install_entry(id, &plan, &mut journal, &|_| Ok(()))
            .unwrap();
        assert_eq!(fs::read(&live).unwrap(), b"backup bytes");
        let kept = entry_child_root(&base.join("copies"), id).unwrap();
        assert_eq!(fs::read(kept).unwrap(), b"modified original");

        // An interrupted file swap uses the same durable undo path as a tree.
        let run = RestoreRun {
            work_dir: base.join("recovery"),
            ..run
        };
        run.prepare(&entries, &mut journal).unwrap();
        let undo = run.undo_root(id).unwrap();
        let plan = run.plan_entry(id).unwrap();
        fs::create_dir_all(undo.parent().unwrap()).unwrap();
        fs::rename(&live, &undo).unwrap();
        fs::rename(run.temp_root(id).unwrap(), &live).unwrap();
        fs::write(&live, b"installed after crash").unwrap();
        journal.record(id, RestoreState::Installed).unwrap();
        run.recover(&plan, &mut journal).unwrap();
        assert_eq!(fs::read(&live).unwrap(), b"backup bytes");

        fs::remove_file(&live).unwrap();
        let run = RestoreRun {
            work_dir: base.join("absent"),
            retain_backup_dir: None,
            ..run
        };
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry(id).unwrap();
        run.install_entry(id, &plan, &mut journal, &|_| Ok(()))
            .unwrap();
        assert_eq!(fs::read(&live).unwrap(), b"backup bytes");
        let run = RestoreRun {
            work_dir: base.join("without-copy"),
            ..run
        };
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry(id).unwrap();
        run.install_entry(id, &plan, &mut journal, &|_| Ok(()))
            .unwrap();
        assert!(!run.undo_root(id).unwrap().exists());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn restore_paths_require_platform_independent_slash_only_canonical_form() {
        let legacy_path_ok = |path: &str| {
            !path.is_empty()
                && !path.starts_with('/')
                && !path
                    .split('/')
                    .any(|component| component == ".." || component.is_empty())
        };
        for path in [
            r"..\participant-1\secret.db",
            r"a\b",
            r"C:\x",
            r"\\server\share\x",
            "./x",
            "a/./b",
            "C:/x",
            "C:x",
        ] {
            assert!(
                legacy_path_ok(path),
                "precondition: the old predicate accepted '{path}'"
            );
            assert!(
                !validate_restore_path(path),
                "non-canonical path '{path}' must be refused on every host"
            );
        }

        for path in [
            "a",
            "a/b",
            "a/b/c.db",
            "root-file.txt",
            "wal/session.wal",
            "db",
        ] {
            assert!(
                validate_restore_path(path),
                "canonical capture path '{path}' must remain valid"
            );
        }
    }

    #[test]
    fn restore_entry_ids_are_canonical_and_derived_keys_are_injective() {
        for entry_id in ["", ".", "..", "/a", "a/", "a//b", "a/./b", r"a\b", "C:/a"] {
            assert!(
                matches!(
                    restore_entry_key(entry_id),
                    Err(RestoreError::InvalidEntryId(ref rejected)) if rejected == entry_id
                ),
                "unsafe entry ID '{entry_id}' must be refused"
            );
        }

        let live_ids = [
            "broca/session-wals",
            "broca/run-index",
            "broca/leases",
            "broca/request-dumps",
            "magic-context/context-db",
            "magic-context/module-store",
            "magic-context/embedding-models",
            "magic-context/rpc",
        ];
        validate_restore_entry_ids(live_ids).unwrap();
        assert_eq!(
            restore_entry_key("magic-context/context-db").unwrap(),
            "magic-context_context-db"
        );

        let collision = validate_restore_entry_ids(["a/b", "a_b"]).unwrap_err();
        assert!(matches!(
            collision,
            RestoreError::EntryKeyCollision {
                ref key,
                ref first,
                ref second,
            } if key == "a_b" && first == "a/b" && second == "a_b"
        ));
    }

    #[test]
    fn validate_restore_entry_ids_refuses_case_folded_path_collision() {
        assert_eq!(restore_entry_key("Case/Entry").unwrap(), "Case_Entry");
        assert_eq!(restore_entry_key("case/entry").unwrap(), "case_entry");

        let collision = validate_restore_entry_ids(["Case/Entry", "case/entry"]).unwrap_err();

        assert!(matches!(
            collision,
            RestoreError::EntryKeyCollision {
                ref key,
                ref first,
                ref second,
            } if key == "case_entry" && first == "Case/Entry" && second == "case/entry"
        ));
    }

    #[test]
    fn validate_restore_entry_ids_refuses_canonically_equivalent_path_collision() {
        let nfc = "caf\u{e9}/entry";
        let nfd = "cafe\u{301}/entry";
        assert_ne!(nfc, nfd, "the fixture must contain distinct Rust strings");
        assert_eq!(restore_entry_key(nfc).unwrap(), "caf\u{e9}_entry");
        assert_eq!(restore_entry_key(nfd).unwrap(), "cafe\u{301}_entry");

        let collision = validate_restore_entry_ids([nfc, nfd]).unwrap_err();

        assert!(matches!(
            collision,
            RestoreError::EntryKeyCollision {
                ref key,
                ref first,
                ref second,
            } if key == "cafe\u{301}_entry" && first == nfc && second == nfd
        ));
    }

    #[test]
    fn validate_restore_entry_ids_accepts_live_ids_and_prefix_neighbors() {
        validate_restore_entry_ids([
            "broca/session-wals",
            "broca/run-index",
            "broca/leases",
            "broca/request-dumps",
            "magic-context/context-db",
            "magic-context/module-store",
            "magic-context/embedding-models",
            "magic-context/rpc",
        ])
        .unwrap();
        validate_restore_entry_ids(["a/b", "a/bc"]).unwrap();
    }

    #[test]
    fn case_folded_item_paths_are_refused_before_fetch_or_journal_mutation() {
        let work = tempdir("case-item-collision");
        let (first_item, _) = item_for("Case.txt", b"first", [21; 16]);
        let (second_item, _) = item_for("case.txt", b"second", [22; 16]);
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::new(),
            work_dir: work.clone(),
            source: &PanicSource,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();

        let collision = run
            .prepare(
                &[entry("configs/tree", vec![first_item, second_item])],
                &mut journal,
            )
            .unwrap_err();

        assert!(matches!(
            collision,
            RestoreError::ItemPathCollision {
                ref entry_id,
                ref first,
                ref second,
            } if entry_id == "configs/tree" && first == "Case.txt" && second == "case.txt"
        ));
        assert!(
            !work.join("tmp").exists(),
            "collision refusal must precede temp-tree creation"
        );
        assert!(
            journal.0.is_empty(),
            "collision refusal must precede the Prepared journal row"
        );
    }

    #[test]
    fn canonically_equivalent_item_paths_are_refused_before_fetch_or_journal_mutation() {
        let work = tempdir("unicode-item-collision");
        let nfc = "docs/caf\u{e9}.txt";
        let nfd = "docs/cafe\u{301}.txt";
        assert_ne!(nfc, nfd, "the fixture must contain distinct Rust strings");
        let (first_item, _) = item_for(nfc, b"first", [23; 16]);
        let (second_item, _) = item_for(nfd, b"second", [24; 16]);
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::new(),
            work_dir: work.clone(),
            source: &PanicSource,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();

        let collision = run
            .prepare(
                &[entry("configs/tree", vec![first_item, second_item])],
                &mut journal,
            )
            .unwrap_err();

        assert!(matches!(
            collision,
            RestoreError::ItemPathCollision {
                ref entry_id,
                ref first,
                ref second,
            } if entry_id == "configs/tree" && first == nfc && second == nfd
        ));
        assert!(
            !work.join("tmp").exists(),
            "collision refusal must precede temp-tree creation"
        );
        assert!(
            journal.0.is_empty(),
            "collision refusal must precede the Prepared journal row"
        );
    }

    #[test]
    fn tombstone_paths_participate_in_item_collision_preflight() {
        let work = tempdir("tombstone-item-collision");
        let tombstone = Item {
            path: "Deleted.txt".into(),
            kind: ItemKind::Tombstone,
            mode: 0,
            raw_len: 0,
            digest: [0; 32],
            data: vec![],
            symlink_target: String::new(),
        };
        let (live_item, _) = item_for("deleted.txt", b"live", [25; 16]);
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::new(),
            work_dir: work.clone(),
            source: &PanicSource,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();

        let collision = run
            .prepare(
                &[entry("configs/tree", vec![tombstone, live_item])],
                &mut journal,
            )
            .unwrap_err();

        assert!(matches!(
            collision,
            RestoreError::ItemPathCollision {
                ref entry_id,
                ref first,
                ref second,
            } if entry_id == "configs/tree"
                && first == "Deleted.txt"
                && second == "deleted.txt"
        ));
        assert!(!work.join("tmp").exists());
        assert!(journal.0.is_empty());
    }

    #[test]
    fn restore_parks_and_flushes_original_before_replacing_live() {
        let work = tempdir("park-order-work");
        let live_parent = tempdir("park-order-live");
        let live = live_parent.join("tree");
        fs::create_dir(&live).unwrap();
        fs::write(live.join("f"), b"original").unwrap();
        let (item, (id, bytes)) = item_for("f", b"replacement", [0x72; 16]);
        let source = MemSource(HashMap::from([(id, bytes)]));
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("control".to_string(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&[entry("control", vec![item])], &mut journal)
            .unwrap();
        let undo = run.undo_root("control").unwrap();
        let undo_parent = undo.parent().unwrap().to_path_buf();
        let parked_flushes = std::rc::Rc::new(std::cell::RefCell::new(BTreeSet::new()));
        let observed = parked_flushes.clone();
        let observed_live = live.clone();
        let observed_parent = live_parent.clone();
        let observed_undo_parent = undo_parent.clone();
        DIRECTORY_SYNC_OBSERVER.with(|observer| {
            *observer.borrow_mut() = Some(Box::new(move |directory| {
                assert_eq!(
                    fs::read(undo.join("f")).ok().as_deref(),
                    Some(b"original".as_slice()),
                    "original must be parked before replacement"
                );
                if !observed_live.exists() {
                    observed.borrow_mut().insert(directory.to_path_buf());
                } else {
                    assert!(
                        observed.borrow().contains(&observed_parent)
                            && observed.borrow().contains(&observed_undo_parent),
                        "original must be flushed while live is absent, before replacement"
                    );
                }
            }));
        });
        struct ResetObserver;
        impl Drop for ResetObserver {
            fn drop(&mut self) {
                DIRECTORY_SYNC_OBSERVER.with(|observer| *observer.borrow_mut() = None);
            }
        }
        let reset = ResetObserver;
        run.install_entry(
            "control",
            &run.plan_entry("control").unwrap(),
            &mut journal,
            &|_| {
                // Installed has already flushed the replacement. Undo retirement
                // after validation is outside the park-before-replace contract.
                DIRECTORY_SYNC_OBSERVER.with(|observer| *observer.borrow_mut() = None);
                Ok(())
            },
        )
        .unwrap();
        drop(reset);
        assert!(
            parked_flushes.borrow().contains(&live_parent)
                && parked_flushes.borrow().contains(&undo_parent),
            "original must be flushed while live is absent"
        );
        assert_eq!(fs::read(live.join("f")).unwrap(), b"replacement");
    }

    #[test]
    fn restore_flushes_changed_directories_once_before_installed() {
        let work = tempdir("sync-count-work");
        let live_parent = tempdir("sync-count-live");
        let live = live_parent.join("tree");
        fs::create_dir(&live).unwrap();
        let mut items = Vec::new();
        let mut chunks = HashMap::new();
        for i in 0..700 {
            let (item, (id, bytes)) = item_for(&format!("d{}/f{i}", i % 10), b"new", [26; 16]);
            items.push(item);
            chunks.insert(id, bytes);
        }
        let source = MemSource(chunks);
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("control".to_string(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        struct SyncJournal {
            installed_parent: PathBuf,
            undo_parent: PathBuf,
            tmp_parent: PathBuf,
            preparation: Option<PreparedEntry>,
        }
        impl RestoreJournal for SyncJournal {
            fn preparation(&self, _: &str) -> Option<PreparedEntry> {
                self.preparation.clone()
            }
            fn record_preparation(
                &mut self,
                entry_id: &str,
                state: RestoreState,
                preparation: PreparedEntry,
            ) -> Result<(), RestoreError> {
                self.preparation = Some(preparation);
                self.record(entry_id, state)
            }
            fn states(&self) -> BTreeMap<String, RestoreState> {
                BTreeMap::new()
            }

            fn record(&mut self, _: &str, state: RestoreState) -> Result<(), RestoreError> {
                if state == RestoreState::Installing {
                    DIRECTORY_SYNCS.with(|calls| calls.borrow_mut().as_mut().unwrap().clear());
                }
                if state == RestoreState::Installed {
                    DIRECTORY_SYNCS.with(|calls| {
                        let calls = calls.borrow();
                        let calls = calls.as_ref().unwrap();
                        for parent in [&self.installed_parent, &self.undo_parent, &self.tmp_parent]
                        {
                            assert_eq!(
                                calls.iter().filter(|path| *path == parent).count(),
                                if parent == &self.installed_parent { 2 } else { 1 },
                                "Installed requires both durability batches for {parent:?}: {calls:?}"
                            );
                        }
                    });
                }
                Ok(())
            }
        }
        DIRECTORY_SYNCS.with(|calls| *calls.borrow_mut() = Some(Vec::new()));
        let mut journal = SyncJournal {
            preparation: None,
            installed_parent: live_parent.clone(),
            undo_parent: run
                .undo_root("control")
                .unwrap()
                .parent()
                .unwrap()
                .to_path_buf(),
            tmp_parent: run
                .temp_root("control")
                .unwrap()
                .parent()
                .unwrap()
                .to_path_buf(),
        };
        run.prepare(&[entry("control", items)], &mut journal)
            .unwrap();
        DIRECTORY_SYNCS.with(|calls| {
            let calls = calls.borrow();
            let calls = calls.as_ref().unwrap();
            assert!(calls.len() <= 14, "700 files in 10 directories: {calls:?}");
            assert_eq!(calls.iter().collect::<BTreeSet<_>>().len(), calls.len());
            assert!(calls.iter().all(|path| path.starts_with(&work)));
        });
        run.install_entry(
            "control",
            &run.plan_entry("control").unwrap(),
            &mut journal,
            &|_| Ok(()),
        )
        .unwrap();
        DIRECTORY_SYNCS.with(|calls| {
            let calls = calls.borrow_mut().take().unwrap();
            assert!(calls.len() <= 6, "install/cleanup: {calls:?}");
            assert!(calls
                .iter()
                .all(|path| path.starts_with(&work) || path == &live_parent));
        });
        assert_eq!(fs::read(live.join("d9/f699")).unwrap(), b"new");
    }

    #[test]
    fn absent_install_flushes_only_changed_directories() {
        let work = tempdir("absent-sync-work");
        let live_parent = tempdir("absent-sync-live");
        let live = live_parent.join("tree");
        let (item, (id, bytes)) = item_for("file", b"new", [26; 16]);
        let source = MemSource(HashMap::from([(id, bytes)]));
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("control".to_string(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&[entry("control", vec![item])], &mut journal)
            .unwrap();
        DIRECTORY_SYNCS.with(|calls| *calls.borrow_mut() = Some(Vec::new()));
        run.install_entry(
            "control",
            &run.plan_entry("control").unwrap(),
            &mut journal,
            &|_| Ok(()),
        )
        .unwrap();
        DIRECTORY_SYNCS.with(|calls| {
            let calls = calls.borrow_mut().take().unwrap();
            assert_eq!(
                calls.len(),
                8,
                "absence publication, swap and cleanup: {calls:?}"
            );
            assert!(
                !calls.contains(&run.incomplete_absent_undo_root("control").unwrap()),
                "empty staging directories have no entries to flush"
            );
            assert!(calls
                .iter()
                .all(|path| path.starts_with(&work) || path == &live_parent));
        });
        assert_eq!(journal.0["control"], RestoreState::Committed);
        assert_eq!(fs::read(live.join("file")).unwrap(), b"new");
    }

    #[test]
    fn many_entry_restore_never_flushes_unchanged_ancestors() {
        let work = tempdir("many-entry-sync-work");
        let live_parent = tempdir("many-entry-sync-live");
        let (item, (id, bytes)) = item_for("file", b"new", [26; 16]);
        let source = MemSource(HashMap::from([(id, bytes)]));
        let entries: Vec<_> = (0..700)
            .map(|i| entry(&format!("e{i}"), vec![item.clone()]))
            .collect();
        let targets = entries
            .iter()
            .map(|entry| {
                let live = live_parent.join(&entry.entry_id);
                fs::create_dir(&live).unwrap();
                (entry.entry_id.clone(), live)
            })
            .collect();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets,
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        DIRECTORY_SYNCS.with(|calls| *calls.borrow_mut() = Some(Vec::new()));
        run.prepare(&entries, &mut journal).unwrap();
        for entry in &entries {
            run.install_entry(
                &entry.entry_id,
                &run.plan_entry(&entry.entry_id).unwrap(),
                &mut journal,
                &|_| Ok(()),
            )
            .unwrap();
        }
        DIRECTORY_SYNCS.with(|calls| {
            let calls = calls.borrow_mut().take().unwrap();
            assert!(
                calls.len() <= 7 * entries.len() + 2,
                "{} directory flushes",
                calls.len()
            );
            assert!(calls
                .iter()
                .all(|path| path.starts_with(&work) || path == &live_parent));
        });
        assert!(journal
            .0
            .values()
            .all(|state| *state == RestoreState::Committed));
    }

    #[test]
    fn distinct_item_paths_restore_end_to_end() {
        let work = tempdir("distinct-item-paths-work");
        let live = tempdir("distinct-item-paths-live").join("tree");
        let fixtures = [
            ("a/b.txt", b"one".as_slice(), [26; 16]),
            ("a/bc.txt", b"two".as_slice(), [27; 16]),
            ("dir/x", b"three".as_slice(), [28; 16]),
            ("dir2/x", b"four".as_slice(), [29; 16]),
        ];
        let mut items = Vec::new();
        let mut chunks = HashMap::new();
        for (path, content, object_id) in fixtures {
            let (item, (object_id, bytes)) = item_for(path, content, object_id);
            items.push(item);
            chunks.insert(object_id, bytes);
        }
        let entries = [entry("prefix/control", items)];
        let source = MemSource(chunks);
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("prefix/control".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();

        run.prepare(&entries, &mut journal).unwrap();
        run.install_entry(
            "prefix/control",
            &run.plan_entry("prefix/control").unwrap(),
            &mut journal,
            &|_| Ok(()),
        )
        .unwrap();

        assert_eq!(journal.0["prefix/control"], RestoreState::Committed);
        assert_eq!(fs::read(live.join("a/b.txt")).unwrap(), b"one");
        assert_eq!(fs::read(live.join("a/bc.txt")).unwrap(), b"two");
        assert_eq!(fs::read(live.join("dir/x")).unwrap(), b"three");
        assert_eq!(fs::read(live.join("dir2/x")).unwrap(), b"four");
    }

    #[test]
    fn prepared_temp_reclaim_refuses_parent_key_and_preserves_sibling_undo() {
        let work = tempdir("prepared-parent-reclaim");
        let sibling_undo = work.join("undo/safe/original");
        fs::create_dir_all(sibling_undo.parent().unwrap()).unwrap();
        fs::write(&sibling_undo, b"only pre-restore copy").unwrap();
        fs::create_dir_all(work.join("tmp")).unwrap();

        let error = reclaim_prepared_temp_root(&work, "..").unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            fs::read(&sibling_undo).unwrap(),
            b"only pre-restore copy",
            "a hostile Prepared row must not delete a sibling's undo tree"
        );
        let _ = fs::remove_dir_all(work);
    }

    #[cfg(unix)]
    #[test]
    fn selected_materialization_directories_and_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let base = tempdir("selected-private");
        let root = base.join("work/participant");
        let (item, (oid, bytes)) = item_for("deep/nested/file", b"secret", [9; 16]);
        let source = MemSource(HashMap::from([(oid, bytes)]));
        materialize_selected(&[entry("e", vec![item])], None, &source, &root).unwrap();
        for path in [
            base.join("work"),
            root.clone(),
            root.join("deep"),
            root.join("deep/nested"),
        ] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        assert_eq!(
            fs::metadata(root.join("deep/nested/file"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn absent_undo_directories_and_marker_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let (base, live, source, _) = run_setup("private-absence");
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".into(), live)]),
            work_dir: base.join("restore/run"),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        crate::private_fs::create_dir_all(run.undo_root("configs/tree").unwrap().parent().unwrap())
            .unwrap();
        run.publish_absent_undo("configs/tree", |path| {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
            Ok(())
        })
        .unwrap();
        for path in [
            run.work_dir.clone(),
            run.work_dir.join("undo"),
            run.undo_root("configs/tree").unwrap(),
        ] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        let marker = run.absence_marker("configs/tree").unwrap();
        assert_eq!(
            fs::metadata(marker.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(marker).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn selected_materialization_verifies_and_copies_only_requested_items() {
        let root = tempdir("selected-materialization");
        let (item, (oid, bytes)) = item_for("wal/session.wal", b"wal-bytes", [9; 16]);
        let (other, (other_oid, other_bytes)) =
            item_for("state/mc.sqlite3", b"state-bytes", [8; 16]);
        let source = MemSource(HashMap::from([(oid, bytes), (other_oid, other_bytes)]));
        let entries = vec![entry("session", vec![item, other])];
        let copied =
            materialize_selected(&entries, Some(&["wal/session.wal".into()]), &source, &root)
                .unwrap();
        assert_eq!(copied, vec!["wal/session.wal"]);
        assert_eq!(
            fs::read(root.join("wal/session.wal")).unwrap(),
            b"wal-bytes"
        );
        assert!(!root.join("state/mc.sqlite3").exists());
        assert!(matches!(
            materialize_selected(
                &entries,
                Some(&["../escape".into()]),
                &source,
                &root.join("bad")
            ),
            Err(RestoreError::HostilePath(_))
        ));
    }

    #[cfg(unix)]
    fn symlink_plan_fixture(label: &str, target: &Path, manifest_link: bool) {
        let (work, live, source, mut entries) = run_setup(label);
        fs::create_dir_all(live.join("sub")).unwrap();
        fs::write(live.join("sub/f.txt"), b"original").unwrap();
        std::os::unix::fs::symlink(target, live.join("cur")).unwrap();
        if manifest_link {
            let mut link = entries[0].items[0].clone();
            link.path = "self".into();
            link.kind = ItemKind::Symlink;
            link.symlink_target = ".".into();
            link.data.clear();
            entries[0].items.push(link);
        }
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry("configs/tree").unwrap();
        let paths = plan
            .iter()
            .map(|change| change.path.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            paths,
            if manifest_link {
                vec!["a.toml", "cur", "self", "sub", "sub/f.txt"]
            } else {
                vec!["a.toml", "cur", "sub", "sub/f.txt"]
            }
        );
        run.install_entry("configs/tree", &plan, &mut journal, &|_| Ok(()))
            .unwrap();
        assert_eq!(journal.0["configs/tree"], RestoreState::Committed);
    }

    #[test]
    #[cfg(unix)]
    fn planner_does_not_walk_external_directory_symlink() {
        let outside = tempdir("external");
        fs::write(outside.join("private"), b"secret").unwrap();
        symlink_plan_fixture("external-link", &outside, false);
        assert_eq!(fs::read(outside.join("private")).unwrap(), b"secret");
    }

    #[test]
    #[cfg(unix)]
    fn restore_over_in_root_directory_symlink_succeeds() {
        symlink_plan_fixture("internal-link", Path::new("sub"), false);
    }

    #[test]
    #[cfg(unix)]
    fn manifest_self_link_is_a_single_plan_node() {
        symlink_plan_fixture("self-link", Path::new("sub"), true);
    }

    #[test]
    #[cfg(unix)]
    fn installed_file_honors_manifest_executable_mode() {
        use std::os::unix::fs::PermissionsExt;
        let (work, live, source, mut entries) = run_setup("executable-mode");
        entries[0].items[0].mode = 0o751;
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        run.install_entry(
            "configs/tree",
            &run.plan_entry("configs/tree").unwrap(),
            &mut journal,
            &|_| Ok(()),
        )
        .unwrap();
        assert_eq!(
            fs::metadata(live.join("a.toml"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o751
        );
    }

    #[test]
    #[cfg(unix)]
    fn privileged_manifest_mode_is_reported_and_restored_without_privileges() {
        use std::os::unix::fs::PermissionsExt;
        let (work, live, source, mut entries) = run_setup("privileged-mode");
        entries[0].items[0].mode = 0o4751;
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        let report = run.prepare(&entries, &mut journal).unwrap();
        assert_eq!(
            report,
            vec!["configs/tree: 'a.toml' dropped privileged mode bits 04000"]
        );
        run.install_entry(
            "configs/tree",
            &run.plan_entry("configs/tree").unwrap(),
            &mut journal,
            &|_| Ok(()),
        )
        .unwrap();
        assert_eq!(
            fs::metadata(live.join("a.toml"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o751
        );
    }

    #[test]
    fn vanished_prepared_tree_refuses_before_parking_live() {
        let (work, live, source, entries) = run_setup("failed-swap");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"original").unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry("configs/tree").unwrap();
        let error = run
            .install_entry_with_handoff(
                "configs/tree",
                &plan,
                &mut journal,
                || fs::remove_dir_all(run.temp_root("configs/tree").unwrap()).unwrap(),
                &|_| Ok(()),
            )
            .unwrap_err();
        assert!(matches!(error, RestoreError::PreparedContentChanged { .. }));
        assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"original");
        assert_eq!(journal.0["configs/tree"], RestoreState::Prepared);
        assert!(!run.undo_root("configs/tree").unwrap().exists());
    }

    #[test]
    fn ambiguous_recovery_reports_entry_and_continues_other_entries() {
        let (work, live, source, _) = run_setup("ambiguous-sibling");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("original"), b"keep live").unwrap();
        fs::create_dir_all(work.join("undo/configs_tree")).unwrap();
        fs::write(work.join("undo/configs_tree/original"), b"keep undo").unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([
                ("configs/tree".into(), live.clone()),
                ("other/tree".into(), live.with_extension("other")),
            ]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::from(BTreeMap::from([
            ("configs/tree".into(), RestoreState::Installing),
            ("other/tree".into(), RestoreState::Installing),
        ]));
        journal.certify_absent("other/tree");
        let outcome = run.recover(&[], &mut journal).unwrap();
        assert_eq!(outcome.rolled_back, vec!["other/tree"]);
        assert_eq!(outcome.ambiguous_entries, vec!["configs/tree"]);
        assert_eq!(journal.0["configs/tree"], RestoreState::Installing);
        assert_eq!(fs::read(live.join("original")).unwrap(), b"keep live");
        assert_eq!(
            fs::read(work.join("undo/configs_tree/original")).unwrap(),
            b"keep undo"
        );
    }

    #[cfg(unix)]
    struct SecondFilesystem {
        root: PathBuf,
        image_tool: Option<PathBuf>,
        command_timeout: std::time::Duration,
    }

    #[cfg(unix)]
    fn bounded_image_command(
        command: &mut std::process::Command,
        step: &str,
        timeout: std::time::Duration,
    ) -> Result<std::process::ExitStatus, String> {
        use std::os::unix::process::CommandExt;
        let mut child = command
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|error| format!("{step}: {error}"))?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                result => {
                    // SAFETY: this child was spawned into its own process group;
                    // the negative PID addresses only that group, not the tests.
                    let killed = unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                    let kill_error = (killed != 0).then(std::io::Error::last_os_error);
                    let reaped = child.wait();
                    return Err(match result {
                        Err(error) => format!("{step}: wait failed: {error}; kill={kill_error:?}; reap={reaped:?}"),
                        _ => format!("{step} timed out after {timeout:?}; process group killed; kill={kill_error:?}; reap={reaped:?}"),
                    });
                }
            }
        }
    }

    #[cfg(unix)]
    impl Drop for SecondFilesystem {
        fn drop(&mut self) {
            if let Some(tool) = &self.image_tool {
                let detached = bounded_image_command(
                    std::process::Command::new(tool)
                        .args(["detach", "-force"])
                        .arg(&self.root),
                    "hdiutil detach",
                    self.command_timeout,
                );
                let failure = match detached {
                    Ok(status) if status.success() => None,
                    Ok(status) => Some(format!("hdiutil detach failed: {status}")),
                    Err(error) => Some(error),
                };
                if let Some(error) = failure {
                    if std::thread::panicking() {
                        eprintln!("{error}");
                    } else {
                        panic!("{error}");
                    }
                }
            } else {
                let _ = fs::remove_dir_all(&self.root);
            }
        }
    }

    #[cfg(target_os = "macos")]
    fn second_filesystem_using(
        work: &Path,
        tool: &Path,
        timeout: std::time::Duration,
    ) -> Result<SecondFilesystem, String> {
        let image = work.join("second.dmg");
        let root = work.join("volume");
        fs::create_dir(&root).unwrap();
        let mut volume = SecondFilesystem {
            root,
            image_tool: None,
            command_timeout: timeout,
        };
        for args in [
            vec![
                "create",
                "-size",
                "32m",
                "-fs",
                "HFS+",
                "-volname",
                "EngramRestoreTest",
                "-ov",
            ],
            vec!["attach", "-nobrowse", "-mountpoint"],
        ] {
            let mut command = std::process::Command::new(tool);
            command.args(&args);
            if args[0] == "attach" {
                // Attach can mount the image before its command returns. Arm
                // cleanup before spawning so a failed or timed-out attach detaches too.
                volume.image_tool = Some(tool.to_path_buf());
                command.arg(&volume.root);
            }
            let step = format!("hdiutil {}", args[0]);
            let status = bounded_image_command(command.arg(&image), &step, timeout)?;
            if !status.success() {
                return Err(format!("{step} failed: {status}"));
            }
        }
        Ok(volume)
    }

    #[cfg(unix)]
    #[test]
    fn hdiutil_command_deadline_kills_and_reaps_the_child() {
        let work = tempdir("image-deadline");
        let pid_file = work.join("child-pid");
        let error = bounded_image_command(
            std::process::Command::new("sh")
                .arg("-c")
                .arg("echo $$ > \"$1\"; exec sleep 3")
                .arg("sh")
                .arg(&pid_file),
            "hdiutil create",
            std::time::Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(error.contains("hdiutil create timed out"), "{error}");
        let pid = fs::read_to_string(pid_file)
            .unwrap()
            .trim()
            .parse::<i32>()
            .unwrap();
        // SAFETY: signal zero only probes the child PID recorded by this fixture.
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
        fs::remove_dir_all(work).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn hdiutil_attach_timeout_runs_detach_guard_and_names_the_step() {
        use std::os::unix::fs::PermissionsExt;
        let work = tempdir("image-attach-deadline");
        let tool = work.join("fake-hdiutil");
        let log = work.join("steps");
        fs::write(&tool, format!(
            "#!/bin/sh\nprintf '%s\\n' \"$1\" >> '{}'\nif [ \"$1\" = attach ]; then exec sleep 3; fi\nexit 0\n", log.display()
        )).unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
        let error = match second_filesystem_using(&work, &tool, std::time::Duration::from_secs(1)) {
            Err(error) => error,
            Ok(_) => panic!("hdiutil attach did not respect its deadline"),
        };
        assert!(error.contains("hdiutil attach timed out"), "{error}");
        assert_eq!(fs::read_to_string(log).unwrap(), "create\nattach\ndetach\n");
        fs::remove_dir_all(work).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn hdiutil_detach_timeout_fails_with_a_named_step() {
        use std::os::unix::fs::PermissionsExt;
        let work = tempdir("image-detach-deadline");
        let tool = work.join("fake-hdiutil");
        fs::write(&tool, "#!/bin/sh\nexec sleep 3\n").unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o700)).unwrap();
        let volume = SecondFilesystem {
            root: work.join("volume"),
            image_tool: Some(tool),
            command_timeout: std::time::Duration::from_secs(1),
        };
        let panic = std::panic::catch_unwind(|| drop(volume)).unwrap_err();
        let message = panic.downcast_ref::<String>().unwrap();
        assert!(message.contains("hdiutil detach timed out"), "{message}");
        fs::remove_dir_all(work).unwrap();
    }

    #[cfg(unix)]
    fn second_filesystem(work: &Path) -> Option<SecondFilesystem> {
        use std::os::unix::fs::MetadataExt;
        #[cfg(target_os = "macos")]
        {
            let volume = second_filesystem_using(
                work,
                Path::new("hdiutil"),
                std::time::Duration::from_secs(60),
            )
            .unwrap_or_else(|error| panic!("second-filesystem restore: {error}"));
            assert_ne!(
                fs::metadata(work).unwrap().dev(),
                fs::metadata(&volume.root).unwrap().dev()
            );
            Some(volume)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let root = Path::new("/dev/shm").join(work.file_name().unwrap());
            if fs::metadata("/dev/shm")
                .is_ok_and(|metadata| metadata.dev() != fs::metadata(work).unwrap().dev())
                && crate::private_fs::create_dir(&root).is_ok()
            {
                Some(SecondFilesystem {
                    root,
                    image_tool: None,
                    command_timeout: std::time::Duration::from_secs(60),
                })
            } else {
                eprintln!("SKIP second-filesystem restore: writable tmpfs unavailable");
                None
            }
        }
    }

    #[test]
    #[cfg(unix)]
    fn target_sibling_restore_succeeds_on_second_filesystem() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (work, _, source, entries) = run_setup("second-filesystem");
        let Some(volume) = second_filesystem(&work) else {
            return;
        };
        let live = volume.root.join("target");
        fs::create_dir(&live).unwrap();
        fs::write(live.join("original"), b"pre-restore data").unwrap();
        let scratch = target_scratch_dir(&live, "run").unwrap();
        let run = RestoreRun {
            targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
            scratch_dirs: BTreeMap::from([("configs/tree".into(), scratch.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: Some(work.join("store-backup")),
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry("configs/tree").unwrap();
        run.install_entry("configs/tree", &plan, &mut journal, &|_| Ok(()))
            .unwrap();
        assert_eq!(journal.0["configs/tree"], RestoreState::Committed);
        assert_eq!(
            fs::metadata(&scratch).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&scratch).unwrap().dev(),
            fs::metadata(&live).unwrap().dev()
        );
        assert_eq!(
            fs::read(scratch.join("restore-backups/configs_tree/original")).unwrap(),
            b"pre-restore data"
        );
        assert!(!run.undo_root("configs/tree").unwrap().exists());
    }

    #[test]
    #[cfg(unix)]
    fn target_sibling_scratch_refuses_planted_symlink() {
        let (work, live, _, _) = run_setup("sibling-link");
        let scratch = target_scratch_dir(&live, "run").unwrap();
        std::os::unix::fs::symlink(&work, &scratch).unwrap();
        assert!(matches!(
            target_scratch_dir(&live, "run"),
            Err(RestoreError::SymlinkInPath { .. })
        ));
        fs::remove_file(scratch).unwrap();
        let linked_parent = work.join("linked-parent");
        std::os::unix::fs::symlink(live.parent().unwrap(), &linked_parent).unwrap();
        assert!(matches!(
            target_scratch_dir(&linked_parent.join("target"), "run"),
            Err(RestoreError::SymlinkInPath { .. })
        ));
    }

    #[test]
    #[cfg(unix)]
    fn filesystem_guard_injects_both_device_decisions_without_a_mount() {
        let (work, live, _, _) = run_setup("device-decisions");
        ensure_same_filesystem_using(&work, &live, |_, _| true).unwrap();
        assert!(
            matches!(ensure_same_filesystem_using(&work, &live, |_, _| false), Err(RestoreError::ValidationFailed(message)) if message.contains("target-local sibling scratch"))
        );
        assert!(!live.exists());
    }

    #[test]
    #[cfg(unix)]
    fn cross_filesystem_restore_is_refused_before_installing_or_parking() {
        use std::os::unix::fs::MetadataExt;
        let (work, _, source, entries) = run_setup("cross-filesystem");
        if fs::metadata(&work).unwrap().dev() == fs::metadata("/dev").unwrap().dev() {
            return; // No distinct mounted filesystem is available in this fixture.
        }
        let live = PathBuf::from("/dev").join(work.file_name().unwrap());
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let error = run
            .install_entry(
                "configs/tree",
                &run.plan_entry("configs/tree").unwrap(),
                &mut journal,
                &|_| Ok(()),
            )
            .unwrap_err();
        assert!(
            matches!(error, RestoreError::ValidationFailed(ref message) if message.contains("share a filesystem"))
        );
        assert_eq!(journal.0["configs/tree"], RestoreState::Prepared);
        assert!(!run.undo_root("configs/tree").unwrap().exists());
        assert!(!live.exists());
    }

    #[test]
    fn marker_named_user_file_survives_rollback() {
        let (work, live, source, entries) = run_setup("user-marker");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join(ABSENT_MARKER), b"user data").unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry("configs/tree").unwrap();
        let error = run
            .install_entry("configs/tree", &plan, &mut journal, &|_| {
                Err("invalid restored data".into())
            })
            .unwrap_err();
        assert!(matches!(error, RestoreError::ValidationFailed(_)));
        assert_eq!(fs::read(live.join(ABSENT_MARKER)).unwrap(), b"user data");
        assert_eq!(journal.0["configs/tree"], RestoreState::RolledBack);
    }

    #[test]
    fn absence_metadata_cannot_authorize_deleting_nonempty_undo() {
        let (work, live, source, entries) = run_setup("contradictory-absence");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"original").unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let undo = run.undo_root("configs/tree").unwrap();
        fs::create_dir_all(undo.parent().unwrap()).unwrap();
        fs::rename(&live, &undo).unwrap();
        fs::rename(run.temp_root("configs/tree").unwrap(), &live).unwrap();
        let marker = run.absence_marker("configs/tree").unwrap();
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        fs::write(marker, b"1").unwrap();
        journal
            .record("configs/tree", RestoreState::Installed)
            .unwrap();
        let outcome = run.recover(&[], &mut journal).unwrap();
        assert_eq!(outcome.ambiguous_entries, vec!["configs/tree"]);
        assert_eq!(fs::read(undo.join("a.toml")).unwrap(), b"original");
        assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"alpha = 2\n");
    }

    #[test]
    fn committed_absent_recovery_does_not_retain_metadata_as_user_data() {
        let (work, live, source, entries) = run_setup("absent-recovery-metadata");
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry("configs/tree").unwrap();
        fs::create_dir_all(run.undo_root("configs/tree").unwrap().parent().unwrap()).unwrap();
        run.publish_absent_undo("configs/tree", |_| Ok(())).unwrap();
        fs::rename(run.temp_root("configs/tree").unwrap(), &live).unwrap();
        journal
            .record("configs/tree", RestoreState::Committed)
            .unwrap();
        assert!(run
            .recover(&plan, &mut journal)
            .unwrap()
            .retained_unconsented_data
            .is_empty());
        assert!(!run.undo_root("configs/tree").unwrap().exists());
    }

    #[test]
    #[cfg(unix)]
    fn rename_parent_sync_propagates_fsync_failure() {
        // A character device opens successfully but cannot be fsynced. The
        // error therefore proves the sync primitive ran, not merely the open.
        let expected = fs::File::open("/dev/null").unwrap().sync_all().unwrap_err();
        let actual = sync_rename_parents(Path::new("/dev/null/from"), Path::new("/dev/null/to"))
            .unwrap_err();
        assert_eq!(actual.kind(), expected.kind());
    }

    #[test]
    fn streamed_fingerprint_matches_independent_domain_hash() {
        let dir = tempdir("streamed-fingerprint");
        let content = vec![17u8; 3 * 64 * 1024 + 7];
        let path = dir.join("large");
        fs::write(&path, &content).unwrap();
        let fingerprint = fingerprint_path(&path).unwrap().unwrap();
        assert_eq!(fingerprint.bytes, content.len() as u64);
        assert_eq!(fingerprint.digest, fingerprint_bytes(b"file\0", &content));
    }

    #[test]
    fn page_slab_cache_evicts_before_retaining_more_than_four_slabs() {
        let mut objects = HashMap::new();
        let mut refs = Vec::new();
        for id in 1..=6u8 {
            let bytes = vec![id; 64];
            let (item, _) = item_for("file", &bytes, [id; 16]);
            let DataRef::Whole { obj } = &item.data[0] else {
                unreachable!()
            };
            refs.push(obj.clone());
            objects.insert([id; 16], bytes);
        }
        let source = MemSource(objects);
        let mut cache = SlabCache::default();
        for obj in &refs {
            assert_eq!(
                cache.bytes(&source, obj).unwrap().as_slice(),
                &[obj.object_id[0]; 64]
            );
            assert!(cache.slabs.len() <= 4);
        }
        assert_eq!(cache.slabs[0].slab.object_id, [3; 16]);
        assert_eq!(cache.bytes(&source, &refs[0]).unwrap().as_slice(), &[1; 64]);
        assert_eq!(cache.slabs.len(), 4);
    }

    /// Many page-map rows may name one slot (a database's zeroed pages can
    /// share a single slot). The cache hashes such a slot once, yet a row
    /// naming it with another digest is still checked and refused.
    #[cfg(feature = "capture-db")]
    #[test]
    fn page_slab_cache_checks_a_shared_slot_once_per_digest() {
        let mut slab = vec![0u8; 2 * 4096];
        slab[4096..].fill(1);
        let (item, object) = item_for("slab", &slab, [7; 16]);
        let DataRef::Whole { obj } = &item.data[0] else {
            unreachable!()
        };
        let source = MemSource(HashMap::from([object]));
        let zeros = *blake3::hash(&slab[..4096]).as_bytes();
        let ones = *blake3::hash(&slab[4096..]).as_bytes();
        let row = |page_index, offset, page_digest| crate::capture_db::PageMapRow {
            page_index,
            page_digest,
            slab: None,
            offset,
        };
        let mut cache = SlabCache::default();
        for page in 0..3 {
            let (bytes, range) = cache
                .page(&source, obj, 4096, &row(page, 0, zeros))
                .unwrap();
            assert_eq!(&bytes[range], &slab[..4096]);
        }
        assert_eq!(
            cache.slabs[0].verified_pages,
            BTreeMap::from([(0, zeros)]),
            "three rows on one slot record one check"
        );
        assert!(matches!(
            cache.page(&source, obj, 4096, &row(3, 0, ones)),
            Err(RestoreError::PageMap(_))
        ));
        let (bytes, range) = cache.page(&source, obj, 4096, &row(4, 1, ones)).unwrap();
        assert_eq!(&bytes[range], &slab[4096..]);
        assert!(matches!(
            cache.page(&source, obj, 4096, &row(5, 2, zeros)),
            Err(RestoreError::PageMap(_))
        ));
    }

    #[test]
    fn full_restore_commits_and_drops_undo() {
        let (work, live, source, entries) = run_setup("commit");
        // Pre-existing live state that must be parked then dropped.
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 1\n").unwrap();

        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut j = MemJournal::default();
        let report = run.prepare(&entries, &mut j).unwrap();
        assert!(report.is_empty());
        run.install_entry(
            "configs/tree",
            &run.plan_entry("configs/tree").unwrap(),
            &mut j,
            &|_| Ok(()),
        )
        .unwrap();

        assert_eq!(j.0["configs/tree"], RestoreState::Committed);
        assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"alpha = 2\n");
        assert!(!work.join("undo").join("configs_tree").exists());
    }

    fn committed_run(label: &str, retain: Option<PathBuf>) -> PathBuf {
        let (work, live, source, entries) = run_setup(label);
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 1\n").unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live)]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: retain,
            unconsented_backup_dir: None,
        };
        let mut j = MemJournal::default();
        run.prepare(&entries, &mut j).unwrap();
        run.install_entry(
            "configs/tree",
            &run.plan_entry("configs/tree").unwrap(),
            &mut j,
            &|_| Ok(()),
        )
        .unwrap();
        assert_eq!(j.0["configs/tree"], RestoreState::Committed);
        work
    }

    fn split_run_dir(work: &Path) -> (PathBuf, String) {
        (
            work.parent().unwrap().to_path_buf(),
            work.file_name().unwrap().to_str().unwrap().to_string(),
        )
    }

    #[test]
    fn committed_run_leaves_no_work_directory() {
        let work = committed_run("workdir-clean", None);
        // A committed run leaves exactly the empty tmp and undo trees.
        assert!(work.join("tmp").is_dir() && work.join("undo").is_dir());
        let (root, name) = split_run_dir(&work);
        assert_eq!(
            remove_finished_work_dir(&root, &name).unwrap(),
            Some(work.clone())
        );
        assert!(!work.exists());
        // Idempotent: nothing to remove the second time.
        assert_eq!(remove_finished_work_dir(&root, &name).unwrap(), None);
    }

    #[test]
    fn finished_work_directory_with_unexpected_content_is_refused_intact() {
        let (root, name) = split_run_dir(&committed_run("workdir-kept-undo", None));
        let work = root.join(&name);
        let kept = work.join("undo").join("configs_tree");
        fs::create_dir_all(&kept).unwrap();
        fs::write(kept.join("only-copy"), b"x").unwrap();
        match remove_finished_work_dir(&root, &name) {
            Err(RestoreError::UnexpectedWorkContent { path }) => {
                assert_eq!(path, work.join("undo"))
            }
            other => panic!("expected refusal, got {other:?}"),
        }
        assert_eq!(fs::read(kept.join("only-copy")).unwrap(), b"x");

        fs::remove_dir_all(work.join("undo")).unwrap();
        fs::write(work.join("stray"), b"y").unwrap();
        assert!(matches!(
            remove_finished_work_dir(&root, &name),
            Err(RestoreError::UnexpectedWorkContent { .. })
        ));
        assert!(work.join("stray").exists());
    }

    #[cfg(unix)]
    #[test]
    fn per_run_removals_refuse_links_and_multi_component_names() {
        let root = tempdir("per-run-links");
        let outside = tempdir("per-run-outside");
        fs::write(outside.join("keep"), b"k").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("linked")).unwrap();
        assert!(matches!(
            remove_pre_restore_copy(&root, "linked"),
            Err(RestoreError::SymlinkInPath { .. })
        ));
        assert!(matches!(
            remove_finished_work_dir(&root, "linked"),
            Err(RestoreError::SymlinkInPath { .. })
        ));
        assert!(remove_pre_restore_copy(&root, "a/b").is_err());
        assert!(remove_pre_restore_copy(&root, "..").is_err());
        assert_eq!(fs::read(outside.join("keep")).unwrap(), b"k");
        assert!(fs::symlink_metadata(root.join("linked")).is_ok());
    }

    #[test]
    fn pre_restore_copy_removal_deletes_only_the_named_run() {
        let backups = tempdir("per-run-backups");
        let work = committed_run("copy-removal", Some(backups.join("run-a")));
        assert!(backups
            .join("run-a")
            .join("configs_tree")
            .join("a.toml")
            .exists());
        fs::create_dir_all(backups.join("run-b")).unwrap();
        assert_eq!(
            remove_pre_restore_copy(&backups, "run-a").unwrap(),
            Some(backups.join("run-a"))
        );
        assert!(!backups.join("run-a").exists());
        assert!(backups.join("run-b").is_dir());
        assert_eq!(remove_pre_restore_copy(&backups, "run-a").unwrap(), None);
        let (root, name) = split_run_dir(&work);
        assert!(remove_finished_work_dir(&root, &name).unwrap().is_some());
    }

    #[test]
    fn late_write_before_revalidation_refuses_and_preserves_original_target() {
        let (work, live, source, entries) = run_setup("late-before-revalidation");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 2\n").unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let consented_plan = run.plan_entry("configs/tree").unwrap();
        assert_eq!(consented_plan[0].action, PlannedAction::Unchanged);
        fs::write(live.join("late.txt"), b"written after planning").unwrap();

        let error = run
            .install_entry("configs/tree", &consented_plan, &mut journal, &|_| Ok(()))
            .expect_err("a new destructive consequence must refuse before Installing");

        assert!(matches!(
            error,
            RestoreError::PlanChanged {
                ref consequences,
                ..
            } if consequences.iter().any(|change| {
                change.path == "late.txt" && change.action == PlannedAction::Delete
            })
        ));
        assert_eq!(journal.0["configs/tree"], RestoreState::Prepared);
        assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"alpha = 2\n");
        assert_eq!(
            fs::read(live.join("late.txt")).unwrap(),
            b"written after planning",
            "refusal must leave the late file present and byte-exact in the original target"
        );
    }

    #[test]
    fn consented_replace_disappearance_is_refused_during_revalidation() {
        let (work, live, source, entries) = run_setup("replace-disappeared");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 1\n").unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let consented_plan = run.plan_entry("configs/tree").unwrap();
        assert_eq!(consented_plan[0].action, PlannedAction::Replace);
        fs::remove_dir_all(&live).unwrap();

        let error = run
            .install_entry("configs/tree", &consented_plan, &mut journal, &|_| Ok(()))
            .expect_err("a disappeared Replace target must be plan drift");

        assert!(matches!(
            error,
            RestoreError::PlanChanged {
                ref consequences,
                ..
            } if consequences.iter().any(|change| {
                change.path == "a.toml" && change.action == PlannedAction::Replace
            })
        ));
        assert_eq!(journal.0["configs/tree"], RestoreState::Prepared);
        assert!(
            !live.exists(),
            "refusal must not recreate the removed target"
        );
        assert_eq!(
            fs::read(work.join("tmp/configs_tree/a.toml")).unwrap(),
            b"alpha = 2\n",
            "refusal must leave the prepared replacement unswapped"
        );
        assert!(!work.join("undo/configs_tree").exists());
    }

    #[test]
    fn consented_delete_disappearance_is_refused_during_revalidation() {
        let (work, live, source, entries) = run_setup("delete-disappeared");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 1\n").unwrap();
        fs::write(live.join("obsolete.log"), b"consented delete").unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let consented_plan = run.plan_entry("configs/tree").unwrap();
        assert!(consented_plan.iter().any(|change| {
            change.path == "obsolete.log" && change.action == PlannedAction::Delete
        }));
        fs::remove_file(live.join("obsolete.log")).unwrap();

        let error = run
            .install_entry("configs/tree", &consented_plan, &mut journal, &|_| Ok(()))
            .expect_err("a disappeared Delete target must be plan drift");

        assert!(matches!(
            error,
            RestoreError::PlanChanged {
                ref consequences,
                ..
            } if consequences.iter().any(|change| {
                change.path == "obsolete.log" && change.action == PlannedAction::Delete
            })
        ));
        assert_eq!(journal.0["configs/tree"], RestoreState::Prepared);
        assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"alpha = 1\n");
        assert!(!live.join("obsolete.log").exists());
        assert!(work.join("tmp/configs_tree/a.toml").exists());
        assert!(!work.join("undo/configs_tree").exists());
    }

    #[test]
    fn disappearance_after_revalidation_does_not_publish_an_absence_marker() {
        let (work, live, source, entries) = run_setup("replace-raced-away");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 1\n").unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let consented_plan = run.plan_entry("configs/tree").unwrap();

        let error = run
            .install_entry_with_handoff(
                "configs/tree",
                &consented_plan,
                &mut journal,
                || fs::remove_dir_all(&live).unwrap(),
                &|_| Ok(()),
            )
            .expect_err("the parked preimage cannot claim a consented target was absent");

        assert!(matches!(error, RestoreError::PlanChanged { .. }));
        assert_eq!(journal.0["configs/tree"], RestoreState::RolledBack);
        assert!(!live.exists(), "refusal must preserve the owner's deletion");
        assert!(!work.join("undo/configs_tree").exists());
        assert!(work.join("tmp/configs_tree/a.toml").exists());
    }

    #[test]
    fn parked_preimage_requires_every_consented_present_node() {
        let (work, live, source, entries) = run_setup("parked-missing-node");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 1\n").unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let consented_plan = run.plan_entry("configs/tree").unwrap();

        let error = run
            .install_entry_with_handoff(
                "configs/tree",
                &consented_plan,
                &mut journal,
                || fs::remove_file(live.join("a.toml")).unwrap(),
                &|_| Ok(()),
            )
            .expect_err("every consented present node must be parked unchanged");

        assert!(matches!(error, RestoreError::PlanChanged { .. }));
        assert_eq!(journal.0["configs/tree"], RestoreState::RolledBack);
        assert!(live.is_dir());
        assert!(!live.join("a.toml").exists());
        assert!(!work.join("undo/configs_tree").exists());
        assert!(work.join("tmp/configs_tree/a.toml").exists());
    }

    #[test]
    fn parked_preimage_refuses_nodes_outside_the_consented_plan() {
        let (work, live, source, entries) = run_setup("parked-extra-node");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 1\n").unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let consented_plan = run.plan_entry("configs/tree").unwrap();

        let error = run
            .install_entry_with_handoff(
                "configs/tree",
                &consented_plan,
                &mut journal,
                || fs::write(live.join("late.txt"), b"late owner write").unwrap(),
                &|_| Ok(()),
            )
            .expect_err("every parked node must have been covered by consent");

        assert!(matches!(error, RestoreError::PlanChanged { .. }));
        assert_eq!(journal.0["configs/tree"], RestoreState::RolledBack);
        assert_eq!(
            fs::read(live.join("late.txt")).unwrap(),
            b"late owner write"
        );
        assert!(!work.join("undo/configs_tree").exists());
        assert!(work.join("tmp/configs_tree/a.toml").exists());
    }

    #[test]
    fn late_write_after_preimage_binding_is_retained_when_backups_disabled() {
        let (work, live, source, entries) = run_setup("late-after-binding");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 2\n").unwrap();
        let safety_backups = tempdir("late-safety-backups").join("restore-unconsented/run");
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: Some(safety_backups.clone()),
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let consented_plan = run.plan_entry("configs/tree").unwrap();
        assert_eq!(consented_plan[0].action, PlannedAction::Unchanged);

        let undo = run.undo_root("configs/tree").unwrap();
        fs::create_dir_all(undo.parent().unwrap()).unwrap();
        journal
            .record("configs/tree", RestoreState::Installing)
            .unwrap();
        fs::rename(&live, &undo).unwrap();
        assert!(preimage_mismatches("configs/tree", &undo, &consented_plan)
            .unwrap()
            .is_empty());
        fs::write(undo.join("late.txt"), b"raced after preimage binding").unwrap();
        fs::rename(run.temp_root("configs/tree").unwrap(), &live).unwrap();
        journal
            .record("configs/tree", RestoreState::Committed)
            .unwrap();

        let outcome = run.recover(&consented_plan, &mut journal).unwrap();
        assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"alpha = 2\n");
        let retained = outcome
            .retained_unconsented_data
            .into_iter()
            .next()
            .expect("the commit guard must retain a changed undo tree");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [safety_backups.parent().unwrap(), safety_backups.as_path()] {
                assert_eq!(
                    fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    0o700
                );
            }
        }
        assert_eq!(retained.path, safety_backups.join("configs_tree"));
        assert_eq!(retained.unconsented_paths, vec!["late.txt".to_string()]);
        assert_eq!(
            fs::read(retained.path.join("late.txt")).unwrap(),
            b"raced after preimage binding",
            "the late file must survive keep-backup-disabled commit with its contents intact"
        );
        assert!(!work.join("undo/configs_tree").exists());
    }

    #[test]
    fn unchanged_target_installs_without_safety_retention() {
        let (work, live, source, entries) = run_setup("unchanged-normal");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 2\n").unwrap();
        let safety_backups = tempdir("unchanged-safety-backups").join("restore-backups");
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: Some(safety_backups.clone()),
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let consented_plan = run.plan_entry("configs/tree").unwrap();
        assert_eq!(consented_plan[0].action, PlannedAction::Unchanged);

        let outcome = run
            .install_entry("configs/tree", &consented_plan, &mut journal, &|_| Ok(()))
            .unwrap();

        assert!(outcome.retained_unconsented_data.is_none());
        assert_eq!(journal.0["configs/tree"], RestoreState::Committed);
        assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"alpha = 2\n");
        assert!(!work.join("undo/configs_tree").exists());
        assert!(!safety_backups.exists());
    }

    #[test]
    fn present_original_rolls_back_to_original_content() {
        let (work, live, source, entries) = run_setup("rollback");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 1\n").unwrap();

        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut j = MemJournal::default();
        run.prepare(&entries, &mut j).unwrap();
        let err = run.install_entry(
            "configs/tree",
            &run.plan_entry("configs/tree").unwrap(),
            &mut j,
            &|_| Err("owner hook: no".into()),
        );
        assert!(matches!(err, Err(RestoreError::ValidationFailed(_))));
        assert_eq!(j.0["configs/tree"], RestoreState::RolledBack);
        // Prior state is back, byte-exact.
        assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"alpha = 1\n");
    }

    /// §9 journal-before-mutation: a crash ANYWHERE in the install
    /// window must not lose the pristine original. This drives the two
    /// dangerous sub-windows explicitly against the durable journal.
    #[test]
    fn crash_in_install_window_never_loses_original() {
        // Sub-window A: crash AFTER the Installing record but BEFORE the
        // live->undo rename (undo does not exist; live is pristine). The
        // recovery must touch nothing.
        {
            let (work, live, source, entries) = run_setup("win-a");
            fs::create_dir_all(&live).unwrap();
            fs::write(live.join("a.toml"), b"alpha = 1\n").unwrap();
            let run = RestoreRun {
                scratch_dirs: Default::default(),
                targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
                work_dir: work,
                source: &source,
                retain_backup_dir: None,
                unconsented_backup_dir: None,
            };
            let mut j = MemJournal::default();
            run.prepare(&entries, &mut j).unwrap();
            // Simulate the crash: only the intent landed, no rename ran.
            j.record("configs/tree", RestoreState::Installing).unwrap();
            // Missing undo cannot distinguish this window from unreachable
            // parked data, so preserve the original without a terminal record.
            assert!(matches!(
                run.recover(&[], &mut j),
                Err(RestoreError::UndoUnavailable { .. })
            ));
            assert_eq!(j.0["configs/tree"], RestoreState::Installing);
            assert_eq!(
                fs::read(live.join("a.toml")).unwrap(),
                b"alpha = 1\n",
                "pristine original must survive a pre-rename crash"
            );
        }
        // Sub-window B: crash AFTER live->undo rename but BEFORE the
        // Installed record (journal still at Installing; original parked
        // in undo, live path empty). Recovery restores from undo.
        {
            let (work, live, source, entries) = run_setup("win-b");
            fs::create_dir_all(&live).unwrap();
            fs::write(live.join("a.toml"), b"alpha = 1\n").unwrap();
            let run = RestoreRun {
                scratch_dirs: Default::default(),
                targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
                work_dir: work,
                source: &source,
                retain_backup_dir: None,
                unconsented_backup_dir: None,
            };
            let mut j = MemJournal::default();
            run.prepare(&entries, &mut j).unwrap();
            j.record("configs/tree", RestoreState::Installing).unwrap();
            // Simulate the partial mutation: original parked, live gone.
            let undo = run.undo_root("configs/tree").unwrap();
            fs::create_dir_all(undo.parent().unwrap()).unwrap();
            fs::rename(&live, &undo).unwrap();
            assert!(
                !live.exists(),
                "precondition: live path emptied by the swap"
            );
            let rolled = run.recover(&[], &mut j).unwrap();
            assert_eq!(rolled.rolled_back, vec!["configs/tree".to_string()]);
            assert_eq!(
                fs::read(live.join("a.toml")).unwrap(),
                b"alpha = 1\n",
                "parked original must be restored from undo"
            );
        }
    }

    #[test]
    fn installing_recovery_preserves_live_tree_when_swap_completion_is_ambiguous() {
        let (work, live, source, entries) = run_setup("installing-ambiguous-live");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 1\n").unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let consented_plan = run.plan_entry("configs/tree").unwrap();
        let undo = run.undo_root("configs/tree").unwrap();
        fs::create_dir_all(undo.parent().unwrap()).unwrap();
        journal
            .record("configs/tree", RestoreState::Installing)
            .unwrap();
        fs::rename(&live, &undo).unwrap();
        fs::rename(run.temp_root("configs/tree").unwrap(), &live).unwrap();
        fs::write(live.join("owner-write.log"), b"new data after restart").unwrap();

        let recovery = run.recover(&consented_plan, &mut journal);

        assert_eq!(recovery.unwrap().ambiguous_entries, vec!["configs/tree"]);
        assert_eq!(journal.0["configs/tree"], RestoreState::Installing);
        assert_eq!(
            fs::read(live.join("owner-write.log")).unwrap(),
            b"new data after restart"
        );
        assert_eq!(fs::read(undo.join("a.toml")).unwrap(), b"alpha = 1\n");
    }

    /// Streaming reassembly: a multi-chunk item restores byte-exact,
    /// and a corrupt chunk leaves NO partial file in the temp tree
    /// (nothing to install). The item is large enough that the old
    /// buffer-whole path would have held it all in memory.
    #[test]
    fn multi_chunk_streams_and_corrupt_leaves_no_partial() {
        let work = tempdir("stream-work");
        let live = tempdir("stream-live").join("configs");

        // Three chunks → one item; each a distinct object.
        let c0 = vec![0xA1u8; 300_000];
        let c1 = vec![0xB2u8; 300_000];
        let c2 = vec![0xC3u8; 137];
        let mut full = Vec::new();
        full.extend_from_slice(&c0);
        full.extend_from_slice(&c1);
        full.extend_from_slice(&c2);
        let item_digest = *blake3::hash(&full).as_bytes();
        let mk = |fill: u8, b: &[u8]| ObjRef {
            object_id: [fill; 16],
            digest: *blake3::hash(b).as_bytes(),
            encoding_id: 1,
            key_epoch: 0,
            raw_len: b.len() as u64,
            wire_len: b.len() as u64,
            wire_b3: [0; 32],
        };
        let item = Item {
            path: "big.bin".into(),
            kind: ItemKind::File,
            mode: 0o644,
            raw_len: full.len() as u64,
            digest: item_digest,
            data: vec![
                DataRef::Whole { obj: mk(1, &c0) },
                DataRef::Whole { obj: mk(2, &c1) },
                DataRef::Whole { obj: mk(3, &c2) },
            ],
            symlink_target: String::new(),
        };
        let good = MemSource(HashMap::from([
            ([1; 16], c0.clone()),
            ([2; 16], c1.clone()),
            ([3; 16], c2.clone()),
        ]));
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work.clone(),
            source: &good,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut j = MemJournal::default();
        run.prepare(&[entry("configs/tree", vec![item.clone()])], &mut j)
            .unwrap();
        run.install_entry(
            "configs/tree",
            &run.plan_entry("configs/tree").unwrap(),
            &mut j,
            &|_| Ok(()),
        )
        .unwrap();
        assert_eq!(fs::read(live.join("big.bin")).unwrap(), full);

        // Corrupt the middle chunk: the item aborts, no partial file.
        let work2 = tempdir("stream-work2");
        let mut bad_c1 = c1.clone();
        bad_c1[0] ^= 0xFF;
        let bad = MemSource(HashMap::from([
            ([1; 16], c0),
            ([2; 16], bad_c1),
            ([3; 16], c2),
        ]));
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), tempdir("s2-live"))]),
            work_dir: work2.clone(),
            source: &bad,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut j = MemJournal::default();
        let err = run.prepare(&[entry("configs/tree", vec![item])], &mut j);
        assert!(matches!(err, Err(RestoreError::ObjectCorrupt(_))));
        assert!(
            !work2
                .join("tmp")
                .join("configs_tree")
                .join("big.bin")
                .exists(),
            "a corrupt reassembly must leave no partial file"
        );
    }

    /// Crash between INSTALLED and COMMITTED: recovery rolls back.
    #[test]
    fn crash_recovery_rolls_back_installed_entries() {
        let (work, live, source, entries) = run_setup("crash");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 1\n").unwrap();

        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut j = MemJournal::default();
        run.prepare(&entries, &mut j).unwrap();

        // Simulate the crash: install manually without ever validating
        // (state stops at INSTALLED — the journal write precedes the
        // validation that never ran).
        let undo = run.undo_root("configs/tree").unwrap();
        fs::create_dir_all(undo.parent().unwrap()).unwrap();
        fs::rename(&live, &undo).unwrap();
        fs::rename(run.temp_root("configs/tree").unwrap(), &live).unwrap();
        j.record("configs/tree", RestoreState::Installed).unwrap();

        let rolled = run.recover(&[], &mut j).unwrap();
        assert_eq!(rolled.rolled_back, vec!["configs/tree".to_string()]);
        assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"alpha = 1\n");
    }

    #[test]
    fn ambiguous_absence_recovery_preserves_owner_writes_in_the_live_tree() {
        let (work, live, source, entries) = run_setup("ambiguous-absence-recovery");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"alpha = 1\n").unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let consented_plan = run.plan_entry("configs/tree").unwrap();
        assert_eq!(consented_plan[0].action, PlannedAction::Replace);

        fs::remove_dir_all(&live).unwrap();
        journal
            .record("configs/tree", RestoreState::Installing)
            .unwrap();
        fs::create_dir_all(run.undo_root("configs/tree").unwrap().parent().unwrap()).unwrap();
        run.publish_absent_undo("configs/tree", |_| Ok(())).unwrap();
        fs::rename(run.temp_root("configs/tree").unwrap(), &live).unwrap();
        journal
            .record("configs/tree", RestoreState::Installed)
            .unwrap();
        fs::write(live.join("owner-write.log"), b"written after the crash").unwrap();

        let recovery = run.recover(&consented_plan, &mut journal);

        assert_eq!(recovery.unwrap().ambiguous_entries, vec!["configs/tree"]);
        assert_eq!(journal.0["configs/tree"], RestoreState::Installed);
        assert_eq!(
            fs::read(live.join("owner-write.log")).unwrap(),
            b"written after the crash",
            "ambiguous rollback must retain owner data written into the installed tree"
        );
        assert_eq!(
            fs::read(live.join("a.toml")).unwrap(),
            b"alpha = 2\n",
            "refusing ambiguous rollback must leave the current live tree intact"
        );
        assert!(run.absence_marker("configs/tree").unwrap().exists());
    }

    /// F21: hostile manifest paths abort before any byte lands.
    #[test]
    fn hostile_paths_rejected() {
        let work = tempdir("hostile-work");
        let source = MemSource(HashMap::new());
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::new(),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        for bad in ["/etc/passwd", "../escape", "a/../../b", ""] {
            let mut item = item_for("x", b"y", [9; 16]).0;
            item.path = bad.into();
            let mut j = MemJournal::default();
            let r = run.prepare(&[entry("e", vec![item])], &mut j);
            assert!(
                matches!(r, Err(RestoreError::HostilePath(_))),
                "path '{bad}' must be rejected"
            );
        }
    }

    /// V25: an out-of-root symlink target becomes a placeholder file;
    /// an in-root one restores as a real symlink.
    #[test]
    fn symlink_placeholder_rule() {
        let work = tempdir("symlink-work");
        let live = tempdir("symlink-live").join("tree");
        let source = MemSource(HashMap::new());
        let mk_link = |path: &str, target: &str| Item {
            path: path.into(),
            kind: ItemKind::Symlink,
            mode: 0o777,
            raw_len: 0,
            digest: [0; 32],
            data: vec![],
            symlink_target: target.into(),
        };
        let entries = vec![entry(
            "e",
            vec![mk_link("evil", "/etc/passwd"), mk_link("fine", "a.toml")],
        )];
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("e".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut j = MemJournal::default();
        let report = run.prepare(&entries, &mut j).unwrap();
        assert!(
            report.iter().any(|message| message
                == "e: symlink 'evil' target escapes root; materialized as placeholder"),
            "escape reported: {report:?}"
        );
        #[cfg(unix)]
        assert_eq!(report.len(), 1, "escape reported: {report:?}");
        // Windows reports the in-root link too: both links are placeholders,
        // whereas Unix can create a real link for the in-root target.
        #[cfg(not(unix))]
        {
            assert_eq!(report.len(), 2, "every placeholder reported: {report:?}");
            assert!(report.iter().any(|message| message == "e: symlink 'fine' materialized as placeholder (no symlink support on this platform)"));
        }
        run.install_entry("e", &run.plan_entry("e").unwrap(), &mut j, &|_| Ok(()))
            .unwrap();

        let evil = live.join("evil");
        assert!(!evil.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&evil).unwrap(), b"/etc/passwd");
        #[cfg(unix)]
        assert!(live
            .join("fine")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink());
        #[cfg(not(unix))]
        {
            assert!(fs::symlink_metadata(live.join("fine")).unwrap().is_file());
            assert_eq!(fs::read(live.join("fine")).unwrap(), b"a.toml");
        }
    }

    #[test]
    fn crash_before_absent_marker_publication_leaves_live_path_absent() {
        let (work, live, source, entries) = run_setup("absent-marker-crash");
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut j = MemJournal::default();
        run.prepare(&entries, &mut j).unwrap();
        j.certify_absent("configs/tree");
        fs::create_dir_all(run.undo_root("configs/tree").unwrap().parent().unwrap()).unwrap();

        let interrupted = run.publish_absent_undo("configs/tree", |created| {
            assert!(created.is_dir());
            assert!(!created.join(ABSENT_MARKER).exists());
            Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "simulated crash before writing the absence marker",
            ))
        });
        assert!(matches!(
            interrupted.unwrap_err(),
            RestoreError::Io(error) if error.kind() == std::io::ErrorKind::Interrupted
        ));

        run.recover(&[], &mut j).unwrap();
        assert!(
            !live.exists(),
            "rollback must preserve an absent pre-restore target as absence"
        );
    }

    #[test]
    fn committed_absent_target_restore_keeps_restored_content_live() {
        let (work, live, source, entries) = run_setup("absent-commit");
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut j = MemJournal::default();
        run.prepare(&entries, &mut j).unwrap();

        // A crash after staging the marker but before publication leaves only
        // replaceable absence metadata, so the next install rebuilds it.
        let incomplete = run.incomplete_absent_undo_root("configs/tree").unwrap();
        fs::create_dir_all(&incomplete).unwrap();
        fs::write(incomplete.join(ABSENT_MARKER), b"1").unwrap();

        run.install_entry(
            "configs/tree",
            &run.plan_entry("configs/tree").unwrap(),
            &mut j,
            &|_| Ok(()),
        )
        .unwrap();

        assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"alpha = 2\n");
        assert!(!incomplete.exists());
    }

    /// Restoring into an ABSENT live root commits cleanly, and a
    /// rollback of that case deletes rather than restores.
    #[test]
    fn absent_prior_state_round_trips() {
        let (work, live, source, entries) = run_setup("absent");
        // live does NOT exist.
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut j = MemJournal::default();
        run.prepare(&entries, &mut j).unwrap();
        let consented_plan = run.plan_entry("configs/tree").unwrap();
        assert!(consented_plan
            .iter()
            .all(|change| change.target_fingerprint.is_none()));
        let err = run.install_entry("configs/tree", &consented_plan, &mut j, &|installed| {
            assert_eq!(fs::read(installed.join("a.toml")).unwrap(), b"alpha = 2\n");
            Err("hook: no".into())
        });
        assert!(matches!(err, Err(RestoreError::ValidationFailed(_))));
        assert_eq!(j.0["configs/tree"], RestoreState::RolledBack);
        assert!(!live.exists(), "rollback of an absent-before entry deletes");
    }
}

#[cfg(test)]
mod safety_tests {
    use super::tests::{entry, item_for, tempdir, MemJournal, MemSource};
    use super::*;
    use std::collections::HashMap;

    fn fixture(content: &[u8]) -> (MemSource, Vec<Entry>) {
        let (item, (oid, bytes)) = item_for("f", content, [1; 16]);
        (
            MemSource(HashMap::from([(oid, bytes)])),
            vec![entry("e", vec![item])],
        )
    }

    #[cfg(unix)]
    fn skip_root_permission_test() -> bool {
        // Root bypasses discretionary permission checks, so chmod cannot provoke denial.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root bypasses filesystem permission denial");
            return true;
        }
        false
    }

    #[cfg(unix)]
    struct UnreadablePathGuard {
        path: std::path::PathBuf,
        permissions: Option<std::fs::Permissions>,
    }

    #[cfg(unix)]
    impl UnreadablePathGuard {
        fn new(path: &std::path::Path) -> Self {
            use std::os::unix::fs::PermissionsExt;

            // SAFETY: geteuid has no preconditions and does not dereference pointers.
            assert_ne!(
                unsafe { libc::geteuid() },
                0,
                "permission tests require non-root"
            );
            let permissions = fs::metadata(path).unwrap().permissions();
            fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
            Self {
                path: path.to_path_buf(),
                permissions: Some(permissions),
            }
        }

        fn restore(&mut self) {
            if let Some(permissions) = self.permissions.take() {
                fs::set_permissions(&self.path, permissions).unwrap();
            }
        }
    }

    #[cfg(unix)]
    impl Drop for UnreadablePathGuard {
        fn drop(&mut self) {
            if let Some(permissions) = self.permissions.take() {
                let _ = fs::set_permissions(&self.path, permissions);
            }
        }
    }

    #[cfg(unix)]
    fn assert_target_read_permission_denied(error: RestoreError, expected_path: &Path) {
        match error {
            RestoreError::TargetRead { path, source } => {
                assert_eq!(path, expected_path);
                assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
                assert!(
                    source.raw_os_error().is_some(),
                    "the original OS metadata failure must remain available"
                );
            }
            other => panic!("unexpected restore error: {other:?}"),
        }
    }

    #[cfg(unix)]
    fn simulate_crash_after_install(
        run: &RestoreRun<'_>,
        entries: &[Entry],
        journal: &mut MemJournal,
    ) -> PathBuf {
        run.prepare(entries, journal).unwrap();
        let live = &run.targets["e"];
        let undo = run.undo_root("e").unwrap();
        fs::create_dir_all(undo.parent().unwrap()).unwrap();
        fs::rename(live, &undo).unwrap();
        fs::rename(run.temp_root("e").unwrap(), live).unwrap();
        journal.record("e", RestoreState::Installed).unwrap();
        undo
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_duplicate_destination_metadata_refuses_materialization() {
        if skip_root_permission_test() {
            return;
        }
        // The destination's presence is made unknowable by an unsearchable
        // parent directory. A symlink cannot be used for this: a link at an
        // item destination is refused as `SymlinkInPath` before any metadata
        // read, which `symlink_refusal_tests` covers.
        let (item, (oid, bytes)) = item_for("blocked/f", b"replacement", [1; 16]);
        let source = MemSource(HashMap::from([(oid, bytes)]));
        let entries = vec![entry("e", vec![item])];
        let destination = tempdir("duplicate-destination").join("selected");
        let blocked_parent = destination.join("blocked");
        fs::create_dir_all(&blocked_parent).unwrap();
        let duplicate = blocked_parent.join("f");
        let mut unreadable = UnreadablePathGuard::new(&blocked_parent);

        let error = materialize_selected(&entries, None, &source, &destination)
            .expect_err("unknown duplicate-destination metadata must refuse materialization");
        unreadable.restore();

        assert_target_read_permission_denied(error, &duplicate);
        assert!(
            fs::read_dir(&blocked_parent).unwrap().next().is_none(),
            "nothing may be written where the destination's presence is unknown"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_live_metadata_refuses_install_and_preserves_original_bytes() {
        if skip_root_permission_test() {
            return;
        }
        let original = b"precious original";
        let (source, entries) = fixture(b"replacement");
        let work = tempdir("unreadable-install-work");
        let live_parent = tempdir("unreadable-install-live");
        let live = live_parent.join("live");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("f"), original).unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("e".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry("e").unwrap();
        let mut unreadable = UnreadablePathGuard::new(&live_parent);

        let error = run
            .install_entry("e", &plan, &mut journal, &|_| Ok(()))
            .expect_err("unknown live metadata must refuse before the original is parked");
        unreadable.restore();

        // Planning first checks that the live target itself is not a symlink,
        // so the unreadable parent is reported at the live root rather than at
        // the first file beneath it.
        assert_target_read_permission_denied(error, &live);
        assert_eq!(fs::read(live.join("f")).unwrap(), original);
        assert_eq!(journal.0["e"], RestoreState::Prepared);
        assert!(run
            .recover(&plan, &mut journal)
            .unwrap()
            .rolled_back
            .is_empty());
        assert_eq!(journal.0["e"], RestoreState::Prepared);
        assert_eq!(
            fs::read(live.join("f")).unwrap(),
            original,
            "recovery after an install refusal must leave the original byte-exact"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_undo_metadata_refuses_then_recovery_restores_original_bytes() {
        if skip_root_permission_test() {
            return;
        }
        let original = b"original parked in undo";
        let (source, entries) = fixture(b"installed replacement");
        let work = tempdir("unreadable-undo-work");
        let live = tempdir("unreadable-undo-live").join("live");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("f"), original).unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("e".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        let undo = simulate_crash_after_install(&run, &entries, &mut journal);
        let mut unreadable = UnreadablePathGuard::new(undo.parent().unwrap());

        let error = run
            .recover(&[], &mut journal)
            .expect_err("unknown undo metadata must keep recovery pending");
        unreadable.restore();

        assert_target_read_permission_denied(error, &undo);
        assert_eq!(fs::read(undo.join("f")).unwrap(), original);
        assert_eq!(fs::read(live.join("f")).unwrap(), b"installed replacement");
        assert_eq!(
            run.recover(&[], &mut journal).unwrap().rolled_back,
            vec!["e".to_string()]
        );
        assert_eq!(journal.0["e"], RestoreState::RolledBack);
        assert_eq!(
            fs::read(live.join("f")).unwrap(),
            original,
            "a later recovery pass must restore the parked original byte-exact"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_rollback_live_metadata_refuses_then_recovery_converges() {
        if skip_root_permission_test() {
            return;
        }
        let original = b"original waiting in undo";
        let (source, entries) = fixture(b"installed replacement");
        let work = tempdir("unreadable-rollback-live-work");
        let live_parent = tempdir("unreadable-rollback-live");
        let live = live_parent.join("live");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("f"), original).unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("e".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        let undo = simulate_crash_after_install(&run, &entries, &mut journal);
        let mut unreadable = UnreadablePathGuard::new(&live_parent);

        let error = run
            .recover(&[], &mut journal)
            .expect_err("unknown live metadata must keep rollback pending");
        unreadable.restore();

        assert_target_read_permission_denied(error, &live);
        assert_eq!(fs::read(undo.join("f")).unwrap(), original);
        assert_eq!(fs::read(live.join("f")).unwrap(), b"installed replacement");
        assert_eq!(
            run.recover(&[], &mut journal).unwrap().rolled_back,
            vec!["e".to_string()]
        );
        assert_eq!(journal.0["e"], RestoreState::RolledBack);
        assert_eq!(
            fs::read(live.join("f")).unwrap(),
            original,
            "retrying rollback must replace the installed tree with the original"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_absence_marker_metadata_refuses_then_recovery_converges() {
        if skip_root_permission_test() {
            return;
        }
        let original = b"original behind unreadable undo";
        let (source, entries) = fixture(b"installed replacement");
        let work = tempdir("unreadable-marker-work");
        let live = tempdir("unreadable-marker-live").join("live");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("f"), original).unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("e".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        let undo = simulate_crash_after_install(&run, &entries, &mut journal);
        let marker = run.absence_marker("e").unwrap();
        fs::create_dir_all(marker.parent().unwrap()).unwrap();
        let mut unreadable = UnreadablePathGuard::new(marker.parent().unwrap());

        let error = run
            .recover(&[], &mut journal)
            .expect_err("unknown absence-marker metadata must keep rollback pending");
        unreadable.restore();

        assert_target_read_permission_denied(error, &marker);
        assert_eq!(
            fs::read(undo.join("f")).unwrap(),
            original,
            "refusal must leave the user's original parked safely"
        );
        assert_eq!(
            run.recover(&[], &mut journal).unwrap().rolled_back,
            vec!["e".to_string()]
        );
        assert_eq!(journal.0["e"], RestoreState::RolledBack);
        assert_eq!(
            fs::read(live.join("f")).unwrap(),
            original,
            "the next recovery pass must take the genuinely-absent marker branch"
        );
    }

    /// Prepared content is isolated by owner-only entry and parent directories.
    /// Files already carry their manifest modes because the prepared tree becomes
    /// the live tree at install, while retained backups hold the displaced original.
    #[cfg(unix)]
    #[test]
    fn prepared_tree_is_private_while_files_keep_manifest_modes() {
        use std::os::unix::fs::PermissionsExt;

        // A NESTED item, so the tmp-root chmod and the parent chmod are
        // distinguishable: for a flat item the parent IS the root and either one
        // alone would satisfy the assertion.
        let (nested_item, (nested_oid, nested_bytes)) =
            item_for("sub/deep/f", b"secret bytes", [7; 16]);
        let source = MemSource(HashMap::from([(nested_oid, nested_bytes)]));
        let entries = vec![entry("e", vec![nested_item])];
        let work = tempdir("private-work");
        let live = tempdir("private-live").join("live");
        let backups = tempdir("private-bak").join("backups");

        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("e".to_string(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: Some(backups.clone()),
            unconsented_backup_dir: None,
        };
        let mut j = MemJournal::default();
        run.prepare(&entries, &mut j).unwrap();

        let tmp = run.temp_root("e").unwrap();
        let dir_mode = fs::metadata(&tmp).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "the prepared tree holds decrypted content and must be owner-only, got {dir_mode:o}"
        );

        let nested_dir = tmp.join("sub").join("deep");
        let nested_mode = fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            nested_mode, 0o700,
            "intermediate directories created for an item path must be owner-only, got {nested_mode:o}"
        );

        let file = tmp.join("sub").join("deep").join("f");
        let file_mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            file_mode, 0o644,
            "files must keep manifest modes behind the private tree root, got {file_mode:o}"
        );

        // The retained backup is deliberately NOT asserted here, and that is a
        // real limit rather than an omission: it holds the displaced LIVE tree,
        // renamed, so its modes are the user's own and engram must not rewrite
        // them. What this fix owns is the decrypted material engram itself
        // creates. Measured: the backup lands at whatever the live target was,
        // 0755 in this fixture.
        run.install_entry("e", &run.plan_entry("e").unwrap(), &mut j, &|_| Ok(()))
            .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn committed_restore_containers_are_private_and_parked_modes_survive() {
        use std::os::unix::fs::PermissionsExt;
        let (source, entries) = fixture(b"new bytes");
        let base = tempdir("private-containers");
        let live = base.join("live");
        fs::create_dir(&live).unwrap();
        fs::write(live.join("f"), b"precious original").unwrap();
        fs::set_permissions(live.join("f"), fs::Permissions::from_mode(0o644)).unwrap();
        let work = base.join("restore/run");
        let backups = base.join("restore-backups/run");
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("e".into(), live)]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: Some(backups.clone()),
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        run.install_entry("e", &run.plan_entry("e").unwrap(), &mut journal, &|_| {
            assert_eq!(
                fs::metadata(work.join("undo"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            Ok(())
        })
        .unwrap();
        for path in [
            base.join("restore"),
            work.clone(),
            work.join("tmp"),
            work.join("undo"),
            base.join("restore-backups"),
            backups.clone(),
        ] {
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o700,
                "{}",
                path.display()
            );
        }
        assert_eq!(
            fs::metadata(backups.join("e/f"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(journal.0["e"], RestoreState::Committed);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn retained_backup_survives_commit() {
        let (source, entries) = fixture(b"new bytes");
        let work = tempdir("retain-work");
        let live = tempdir("retain-live").join("live");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("f"), b"precious original").unwrap();
        let backups = tempdir("retain-bak").join("backups");

        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("e".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: Some(backups.clone()),
            unconsented_backup_dir: None,
        };
        let mut j = MemJournal::default();
        run.prepare(&entries, &mut j).unwrap();
        run.install_entry("e", &run.plan_entry("e").unwrap(), &mut j, &|_| Ok(()))
            .unwrap();

        assert_eq!(fs::read(live.join("f")).unwrap(), b"new bytes");
        assert_eq!(
            fs::read(backups.join("e").join("f")).unwrap(),
            b"precious original",
            "pre-restore state retained after successful commit"
        );
        assert_eq!(j.0["e"], RestoreState::Committed);
    }

    /// A crash in the commit phase -- after the live tree holds validated
    /// content but before the undo tree is retired -- must be recovered as a
    /// COMPLETED restore, not rolled back, and must not cost the retained
    /// pre-restore backup.
    ///
    /// The retirement is what recovery finishes. If the journal recorded the
    /// commit only after retiring the tree, this state read as
    /// ValidatedOffline with nothing parked: rollback correctly refused to
    /// touch the live tree but stamped the entry RolledBack, and a
    /// journal-driven retry then re-entered the commit block and deleted the
    /// kept original.
    #[test]
    fn commit_phase_crash_recovers_as_committed_and_keeps_the_backup() {
        let (source, entries) = fixture(b"new bytes");
        let work = tempdir("commit-crash-work");
        let live = tempdir("commit-crash-live").join("live");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("f"), b"precious original").unwrap();
        let backups = tempdir("commit-crash-bak").join("backups");

        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("e".to_string(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: Some(backups.clone()),
            unconsented_backup_dir: None,
        };
        let mut j = MemJournal::default();
        run.prepare(&entries, &mut j).unwrap();
        run.install_entry("e", &run.plan_entry("e").unwrap(), &mut j, &|_| Ok(()))
            .unwrap();
        assert_eq!(j.0["e"], RestoreState::Committed);

        // Reconstruct the crash window: the commit is recorded and the live
        // tree is installed, but the undo tree is still parked because the
        // process died before retiring it.
        let undo = work.join("undo").join("e");
        let kept = backups.join("e");
        fs::rename(&kept, &undo).unwrap();
        assert!(undo.exists() && !kept.exists());

        let rolled = run.recover(&[], &mut j).unwrap();
        assert!(
            rolled.rolled_back.is_empty(),
            "a committed entry is never rolled back: {rolled:?}"
        );
        assert_eq!(j.0["e"], RestoreState::Committed);
        assert_eq!(
            fs::read(live.join("f")).unwrap(),
            b"new bytes",
            "the validated restore stays live"
        );
        assert_eq!(
            fs::read(kept.join("f")).unwrap(),
            b"precious original",
            "recovery finishes the retirement, keeping the pre-restore backup"
        );
        assert!(!undo.exists(), "the undo tree is not left stranded");

        // Recovery is idempotent: a second pass with the tree already retired
        // is a no-op rather than an error or a lost backup.
        assert!(run.recover(&[], &mut j).unwrap().rolled_back.is_empty());
        assert_eq!(fs::read(kept.join("f")).unwrap(), b"precious original");
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_existing_target_refuses_to_plan_as_add() {
        if skip_root_permission_test() {
            return;
        }
        let original = b"precious original";
        let (source, entries) = fixture(b"replacement");
        let work = tempdir("unreadable-plan-work");
        let live = tempdir("unreadable-plan-live").join("live");
        fs::create_dir_all(&live).unwrap();
        let target = live.join("f");
        fs::write(&target, original).unwrap();

        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("e".to_string(), live)]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let mut unreadable = UnreadablePathGuard::new(&target);

        let error = run
            .plan_entry("e")
            .expect_err("an unreadable existing target has no honest planned action");
        unreadable.restore();

        match error {
            RestoreError::TargetRead { path, source } => {
                assert_eq!(path, target);
                assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
                assert!(
                    source.raw_os_error().is_some(),
                    "the original OS read failure must remain available"
                );
            }
            other => panic!("unexpected planning error: {other:?}"),
        }
        assert_eq!(fs::read(&target).unwrap(), original);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_live_tree_metadata_refuses_to_skip_delete_planning() {
        if skip_root_permission_test() {
            return;
        }
        let source = MemSource(HashMap::new());
        let entries = vec![entry("e", vec![])];
        let work = tempdir("unreadable-tree-plan-work");
        let live_parent = tempdir("unreadable-tree-plan-live");
        let live = live_parent.join("live");
        fs::create_dir_all(&live).unwrap();
        let live_only = live.join("extra");
        fs::write(&live_only, b"user-only bytes").unwrap();

        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("e".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let mut unreadable = UnreadablePathGuard::new(&live_parent);

        let error = run
            .plan_entry("e")
            .expect_err("unknown live-tree metadata cannot mean no deletions");
        unreadable.restore();

        match error {
            RestoreError::TargetRead { path, source } => {
                assert_eq!(path, live);
                assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
                assert!(
                    source.raw_os_error().is_some(),
                    "the original metadata failure must remain available"
                );
            }
            other => panic!("unexpected planning error: {other:?}"),
        }
        assert_eq!(fs::read(&live_only).unwrap(), b"user-only bytes");
    }

    #[test]
    fn non_directory_live_target_is_refused_with_its_path_and_reason() {
        let source = MemSource(HashMap::new());
        let entries = vec![entry("e", vec![])];
        let work = tempdir("non-directory-plan-work");
        let live = tempdir("non-directory-plan-live").join("live");
        fs::write(&live, b"not a tree").unwrap();

        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("e".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();

        match run.plan_entry("e").unwrap_err() {
            RestoreError::TargetRead { path, source } => {
                assert_eq!(path, live);
                assert_eq!(source.kind(), std::io::ErrorKind::NotADirectory);
            }
            other => panic!("unexpected planning error: {other:?}"),
        }
    }

    /// plan_entry reports add/replace/delete/unchanged without touching the
    /// live tree.
    #[test]
    fn dry_run_plan_reports_and_writes_nothing() {
        let (source, entries) = fixture(b"same bytes");
        let work = tempdir("plan-work");
        let live = tempdir("plan-live").join("live");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("f"), b"same bytes").unwrap();
        fs::write(live.join("extra"), b"kept").unwrap();

        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("e".to_string(), live.clone())]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut j = MemJournal::default();
        run.prepare(&entries, &mut j).unwrap();
        let plan = run.plan_entry("e").unwrap();
        assert_eq!(
            plan,
            vec![
                PlannedChange {
                    entry_id: "e".into(),
                    path: "extra".into(),
                    action: PlannedAction::Delete,
                    bytes: 4,
                    target_fingerprint: Some(fingerprint_bytes(b"file\0", b"kept")),
                },
                PlannedChange {
                    entry_id: "e".into(),
                    path: "f".into(),
                    action: PlannedAction::Unchanged,
                    bytes: 10,
                    target_fingerprint: Some(fingerprint_bytes(b"file\0", b"same bytes")),
                },
            ]
        );

        // Preparing and planning report the pending deletion but do not apply it.
        assert_eq!(fs::read(live.join("f")).unwrap(), b"same bytes");
        assert_eq!(fs::read(live.join("extra")).unwrap(), b"kept");

        // Drift in the backed-up path changes only that path's action; the
        // live-only path remains an explicitly reported deletion.
        fs::write(live.join("f"), b"drifted").unwrap();
        let plan = run.plan_entry("e").unwrap();
        assert_eq!(plan[0].action, PlannedAction::Delete);
        assert_eq!(plan[1].action, PlannedAction::Replace);

        // Absent target means the backed-up path is only an addition.
        fs::remove_dir_all(&live).unwrap();
        let plan = run.plan_entry("e").unwrap();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].action, PlannedAction::Add);
    }
}

/// Every path restore computes and then creates, writes, or renames into is
/// probed with a link to a directory and a link to a file, because the two
/// escape through different calls: a directory link is followed by
/// `create_dir_all` and `rename`, a file link by `File::create` and `fs::write`.
/// Each case asserts the typed refusal naming the link and that the directory
/// the link points into is byte-for-byte unchanged.
#[cfg(all(test, unix))]
mod symlink_refusal_tests {
    use super::tests::{entry, item_for, MemJournal, MemSource};
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::symlink;

    /// `tests::tempdir` names directories by process and clock, and this
    /// clock's resolution lets parallel tests collide; a counter keeps every
    /// directory in this module distinct.
    fn tempdir(label: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        super::tests::tempdir(&format!("{label}-{n}"))
    }

    const ENTRY: &str = "configs/tree";
    const KEY: &str = "configs_tree";
    const ITEM: &str = "sub/a.toml";
    const LIVE_BYTES: &[u8] = b"original live bytes";

    #[derive(Clone, Copy)]
    enum Link {
        Dir,
        File,
    }

    /// A directory outside every restore tree, with the recorded state that
    /// must survive a refused restore.
    struct Victim {
        dir: PathBuf,
        link_target: PathBuf,
        before: BTreeMap<PathBuf, Option<Vec<u8>>>,
    }

    /// Directories map to `None`, files to their bytes, links to their target
    /// text. Links are never followed, so the walk stays inside `dir`.
    fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        let mut out = BTreeMap::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(current) = stack.pop() {
            let metadata = fs::symlink_metadata(&current).unwrap();
            let rel = current.strip_prefix(dir).unwrap().to_path_buf();
            if metadata.file_type().is_symlink() {
                let target = fs::read_link(&current).unwrap();
                out.insert(rel, Some(target.into_os_string().into_encoded_bytes()));
            } else if metadata.is_dir() {
                out.insert(rel, None);
                for child in fs::read_dir(&current).unwrap() {
                    stack.push(child.unwrap().path());
                }
            } else {
                out.insert(rel, Some(fs::read(&current).unwrap()));
            }
        }
        out
    }

    /// Replace whatever is at `link` with a link into a fresh victim directory.
    fn plant(link: &Path, kind: Link) -> Victim {
        let dir = tempdir("symlink-victim");
        fs::write(dir.join("sentinel"), b"victim bytes").unwrap();
        fs::create_dir_all(dir.join("nested")).unwrap();
        fs::write(dir.join("nested/inner"), b"inner bytes").unwrap();
        match fs::symlink_metadata(link) {
            Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(link).unwrap(),
            Ok(_) => fs::remove_file(link).unwrap(),
            Err(_) => fs::create_dir_all(link.parent().unwrap()).unwrap(),
        }
        let link_target = match kind {
            Link::Dir => dir.clone(),
            Link::File => dir.join("sentinel"),
        };
        symlink(&link_target, link).unwrap();
        Victim {
            before: snapshot(&dir),
            dir,
            link_target,
        }
    }

    fn assert_refused<T: std::fmt::Debug>(
        result: Result<T, RestoreError>,
        link: &Path,
        victim: &Victim,
    ) {
        match result {
            Err(RestoreError::SymlinkInPath { path, link_target }) => {
                assert_eq!(path, link, "the refusal must name the planted link");
                assert_eq!(link_target.as_deref(), Some(victim.link_target.as_path()));
            }
            other => panic!(
                "expected SymlinkInPath at {}, got {other:?}",
                link.display()
            ),
        }
        assert_eq!(
            snapshot(&victim.dir),
            victim.before,
            "nothing may be written through the link"
        );
    }

    fn fixture() -> (MemSource, Vec<Entry>) {
        let (item, (oid, bytes)) = item_for(ITEM, b"restored plaintext", [7; 16]);
        (
            MemSource(HashMap::from([(oid, bytes)])),
            vec![entry(ENTRY, vec![item])],
        )
    }

    fn prepare_refuses(kind: Link, position: impl Fn(&Path) -> PathBuf) {
        let work = tempdir("symlink-prepare-work");
        let live = tempdir("symlink-prepare-live").join("configs");
        let (source, entries) = fixture();
        let link = position(&work);
        let victim = plant(&link, kind);
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([(ENTRY.to_string(), live)]),
            work_dir: work,
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        assert_refused(run.prepare(&entries, &mut journal), &link, &victim);
        assert!(journal.0.is_empty(), "a refused prepare journals nothing");
    }

    fn materialize_refuses(kind: Link, position: impl Fn(&Path) -> PathBuf) {
        let destination = tempdir("symlink-materialize").join("participant-0");
        let (source, entries) = fixture();
        let link = position(&destination);
        let victim = plant(&link, kind);
        assert_refused(
            materialize_selected(&entries, None, &source, &destination),
            &link,
            &victim,
        );
    }

    struct Paths {
        work: PathBuf,
        live: PathBuf,
        backups: PathBuf,
    }

    #[derive(Clone, Copy)]
    struct Setup {
        live_present: bool,
        retain: bool,
        unconsented: bool,
    }

    const LIVE: Setup = Setup {
        live_present: true,
        retain: false,
        unconsented: false,
    };

    /// Prepare and plan normally, then plant the link and install. The refusal
    /// must come before `Installing` is journaled, so the live tree is intact
    /// and crash recovery has nothing to act on.
    fn install_refuses(kind: Link, setup: Setup, position: impl Fn(&Paths) -> PathBuf) {
        let paths = Paths {
            work: tempdir("symlink-install-work"),
            live: tempdir("symlink-install-live").join("configs"),
            backups: tempdir("symlink-install-data").join("restore-backups"),
        };
        if setup.live_present {
            fs::create_dir_all(paths.live.join("sub")).unwrap();
            fs::write(paths.live.join(ITEM), LIVE_BYTES).unwrap();
        }
        let (source, entries) = fixture();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([(ENTRY.to_string(), paths.live.clone())]),
            work_dir: paths.work.clone(),
            source: &source,
            retain_backup_dir: setup.retain.then(|| paths.backups.clone()),
            unconsented_backup_dir: setup.unconsented.then(|| paths.backups.clone()),
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry(ENTRY).unwrap();

        let link = position(&paths);
        let victim = plant(&link, kind);
        assert_refused(
            run.install_entry(ENTRY, &plan, &mut journal, &|_| Ok(())),
            &link,
            &victim,
        );
        assert_eq!(
            journal.0.get(ENTRY),
            Some(&RestoreState::Prepared),
            "the refusal must precede the Installing record"
        );
        if setup.live_present && link != paths.live {
            assert_eq!(fs::read(paths.live.join(ITEM)).unwrap(), LIVE_BYTES);
        }
    }

    /// A Committed row whose undo tree is still parked: recovery finishes the
    /// commit by moving the undo tree into the backup directory. A link there
    /// is refused and the undo tree stays where it is.
    fn recovery_refuses(kind: Link, retain: bool) {
        let work = tempdir("symlink-recover-work");
        let live = tempdir("symlink-recover-live").join("configs");
        let backups = tempdir("symlink-recover-data").join("restore-backups");
        let undo_file = work.join("undo").join(KEY).join("parked");
        fs::create_dir_all(undo_file.parent().unwrap()).unwrap();
        fs::write(&undo_file, b"only pre-restore copy").unwrap();
        let (source, _) = fixture();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([(ENTRY.to_string(), live)]),
            work_dir: work,
            source: &source,
            retain_backup_dir: retain.then(|| backups.clone()),
            unconsented_backup_dir: (!retain).then(|| backups.clone()),
        };
        let victim = plant(&backups, kind);
        let mut journal = MemJournal::from(BTreeMap::from([(
            ENTRY.to_string(),
            RestoreState::Committed,
        )]));
        assert_refused(run.recover(&[], &mut journal), &backups, &victim);
        assert_eq!(fs::read(&undo_file).unwrap(), b"only pre-restore copy");
    }

    macro_rules! both_link_kinds {
        ($dir_test:ident, $file_test:ident, $scenario:expr) => {
            #[test]
            fn $dir_test() {
                ($scenario)(Link::Dir)
            }
            #[test]
            fn $file_test() {
                ($scenario)(Link::File)
            }
        };
    }

    // RestoreRun::prepare: the work directory's temp tree and every item path.
    both_link_kinds!(
        prepare_refuses_dir_link_at_work_tmp,
        prepare_refuses_file_link_at_work_tmp,
        |kind| prepare_refuses(kind, |work| work.join("tmp"))
    );
    both_link_kinds!(
        prepare_refuses_dir_link_at_entry_temp_root,
        prepare_refuses_file_link_at_entry_temp_root,
        |kind| prepare_refuses(kind, |work| work.join("tmp").join(KEY))
    );
    both_link_kinds!(
        prepare_refuses_dir_link_at_item_parent,
        prepare_refuses_file_link_at_item_parent,
        |kind| prepare_refuses(kind, |work| work.join("tmp").join(KEY).join("sub"))
    );
    both_link_kinds!(
        prepare_refuses_dir_link_at_item_file,
        prepare_refuses_file_link_at_item_file,
        |kind| prepare_refuses(kind, |work| work.join("tmp").join(KEY).join(ITEM))
    );

    // materialize_selected: the destination root and every item path.
    both_link_kinds!(
        materialize_refuses_dir_link_at_destination_root,
        materialize_refuses_file_link_at_destination_root,
        |kind| materialize_refuses(kind, |dest| dest.to_path_buf())
    );
    both_link_kinds!(
        materialize_refuses_dir_link_at_item_parent,
        materialize_refuses_file_link_at_item_parent,
        |kind| materialize_refuses(kind, |dest| dest.join("sub"))
    );
    both_link_kinds!(
        materialize_refuses_dir_link_at_item_file,
        materialize_refuses_file_link_at_item_file,
        |kind| materialize_refuses(kind, |dest| dest.join(ITEM))
    );

    // RestoreRun::install_entry: every path the swap, commit, and rollback use.
    both_link_kinds!(
        install_refuses_dir_link_at_work_undo,
        install_refuses_file_link_at_work_undo,
        |kind| install_refuses(kind, LIVE, |p| p.work.join("undo"))
    );
    both_link_kinds!(
        install_refuses_dir_link_at_entry_undo_root,
        install_refuses_file_link_at_entry_undo_root,
        |kind| install_refuses(kind, LIVE, |p| p.work.join("undo").join(KEY))
    );
    both_link_kinds!(
        install_refuses_dir_link_at_absent_marker_staging,
        install_refuses_file_link_at_absent_marker_staging,
        |kind| install_refuses(
            kind,
            Setup {
                live_present: false,
                ..LIVE
            },
            |p| p
                .work
                .join("undo")
                .join(format!("{KEY}{INCOMPLETE_ABSENT_UNDO_SUFFIX}"))
        )
    );
    both_link_kinds!(
        install_refuses_dir_link_at_prepared_temp_root,
        install_refuses_file_link_at_prepared_temp_root,
        |kind| install_refuses(kind, LIVE, |p| p.work.join("tmp").join(KEY))
    );
    both_link_kinds!(
        install_refuses_dir_link_at_live_target,
        install_refuses_file_link_at_live_target,
        |kind| install_refuses(kind, LIVE, |p| p.live.clone())
    );
    both_link_kinds!(
        install_refuses_dir_link_at_retained_backup_dir,
        install_refuses_file_link_at_retained_backup_dir,
        |kind| install_refuses(
            kind,
            Setup {
                retain: true,
                ..LIVE
            },
            |p| p.backups.clone()
        )
    );
    both_link_kinds!(
        install_refuses_dir_link_at_retained_backup_entry,
        install_refuses_file_link_at_retained_backup_entry,
        |kind| install_refuses(
            kind,
            Setup {
                retain: true,
                ..LIVE
            },
            |p| p.backups.join(KEY)
        )
    );
    both_link_kinds!(
        install_refuses_dir_link_at_unconsented_backup_dir,
        install_refuses_file_link_at_unconsented_backup_dir,
        |kind| install_refuses(
            kind,
            Setup {
                unconsented: true,
                ..LIVE
            },
            |p| p.backups.clone()
        )
    );
    both_link_kinds!(
        install_refuses_dir_link_at_unconsented_backup_entry,
        install_refuses_file_link_at_unconsented_backup_entry,
        |kind| install_refuses(
            kind,
            Setup {
                unconsented: true,
                ..LIVE
            },
            |p| p.backups.join(KEY)
        )
    );

    // Recovery completing an interrupted commit into a backup directory.
    both_link_kinds!(
        recovery_refuses_dir_link_at_retained_backup_dir,
        recovery_refuses_file_link_at_retained_backup_dir,
        |kind| recovery_refuses(kind, true)
    );
    both_link_kinds!(
        recovery_refuses_dir_link_at_unconsented_backup_dir,
        recovery_refuses_file_link_at_unconsented_backup_dir,
        |kind| recovery_refuses(kind, false)
    );
}

#[cfg(test)]
mod regression_capture_restore {
    use super::tests::{tempdir, MemJournal, MemSource};
    use super::*;

    fn run<'a>(work: &Path, source: &'a MemSource) -> RestoreRun<'a> {
        RestoreRun {
            work_dir: work.to_path_buf(),
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([
                ("e".into(), work.join("live")),
                ("z".into(), work.join("live-z")),
            ]),
            source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        }
    }

    #[test]
    fn journal_failure_before_install_leaves_live_untouched() {
        struct FailJournal;
        impl RestoreJournal for FailJournal {
            fn preparation(&self, _: &str) -> Option<PreparedEntry> {
                Some(PreparedEntry {
                    nodes: BTreeMap::from([(
                        "new".into(),
                        PreparedNode {
                            digest: *blake3::hash(b"restored").as_bytes(),
                            bytes: 8,
                            symlink: false,
                        },
                    )]),
                    original_absent: false,
                })
            }
            fn record_preparation(
                &mut self,
                entry_id: &str,
                state: RestoreState,
                _: PreparedEntry,
            ) -> Result<(), RestoreError> {
                self.record(entry_id, state)
            }
            fn record(&mut self, _: &str, state: RestoreState) -> Result<(), RestoreError> {
                if state == RestoreState::Installing {
                    return Err(RestoreError::JournalWrite(std::io::Error::other(
                        "journal unavailable",
                    )));
                }
                Ok(())
            }
            fn states(&self) -> BTreeMap<String, RestoreState> {
                BTreeMap::new()
            }
        }
        let work = tempdir("journal-failure");
        let source = MemSource(Default::default());
        let run = run(&work, &source);
        fs::create_dir_all(work.join("live")).unwrap();
        fs::write(work.join("live/old"), b"original").unwrap();
        fs::create_dir_all(work.join("tmp/e")).unwrap();
        fs::write(work.join("tmp/e/new"), b"restored").unwrap();
        let plan = run.plan_entry("e").unwrap();
        assert!(run
            .install_entry("e", &plan, &mut FailJournal, &|_| Ok(()))
            .is_err());
        assert_eq!(fs::read(work.join("live/old")).unwrap(), b"original");
        assert!(!work.join("undo/e").exists());
        fs::remove_dir_all(work).unwrap();
    }

    #[test]
    fn selected_digest_mismatch_removes_partial_file() {
        let root = tempdir("selected-bad-digest");
        let (mut item, object) = super::tests::item_for("f", b"content", [9; 16]);
        item.digest = [99; 32];
        let source = MemSource(std::collections::HashMap::from([object]));
        assert!(materialize_selected(
            &[super::tests::entry("e", vec![item])],
            None,
            &source,
            &root
        )
        .is_err());
        assert!(!root.join("f").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn verification_refuses_conflicting_references_for_one_object_id() {
        let (first, object) = super::tests::item_for("a", b"content", [9; 16]);
        let mut second = first.clone();
        second.path = "b".into();
        let DataRef::Whole { obj } = &mut second.data[0] else {
            unreachable!()
        };
        obj.digest = [99; 32];
        let entry = super::tests::entry("e", vec![first, second]);
        let source = MemSource(std::collections::HashMap::from([object]));
        let plan = plan_entry_verification(&entry, &source);
        assert_eq!(plan.failures.len(), 1);
    }

    #[test]
    fn prefix_conflicting_items_are_rejected() {
        assert!(validate_restore_item_paths("e", ["a/b", "a"]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn prepared_reclaim_refuses_symlinked_tmp() {
        let work = tempdir("reclaim-link");
        let outside = tempdir("reclaim-outside");
        fs::create_dir(outside.join("e")).unwrap();
        fs::write(outside.join("e/only-copy"), b"secret").unwrap();
        std::os::unix::fs::symlink(&outside, work.join("tmp")).unwrap();
        assert!(reclaim_prepared_temp_root(&work, "e").is_err());
        assert_eq!(fs::read(outside.join("e/only-copy")).unwrap(), b"secret");
        fs::remove_dir_all(work).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rollback_recovery_refuses_symlinked_undo_parent() {
        let work = tempdir("recover-undo-link");
        let outside = tempdir("recover-undo-victim");
        let source = MemSource(Default::default());
        let run = run(&work, &source);
        fs::create_dir_all(outside.join("e")).unwrap();
        fs::write(outside.join("e/only-copy"), b"external").unwrap();
        std::os::unix::fs::symlink(&outside, work.join("undo")).unwrap();
        let mut journal = MemJournal::from(BTreeMap::from([("e".into(), RestoreState::Installed)]));
        assert!(matches!(
            run.recover(&[], &mut journal),
            Err(RestoreError::SymlinkInPath { .. })
        ));
        assert_eq!(fs::read(outside.join("e/only-copy")).unwrap(), b"external");
        assert!(!work.join("live").exists());
        fs::remove_dir_all(work).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn committed_recovery_clears_marker_after_undo_retirement_crash() {
        let work = tempdir("retired-absence");
        let source = MemSource(Default::default());
        let run = run(&work, &source);
        fs::create_dir_all(work.join("absence")).unwrap();
        fs::write(work.join("absence/e"), b"1").unwrap();
        // Crash after removing undo but before clearing the separately durable marker.
        let mut journal = MemJournal::from(BTreeMap::from([("e".into(), RestoreState::Committed)]));
        run.recover(&[], &mut journal).unwrap();
        assert!(!work.join("absence/e").exists());
        fs::remove_dir_all(work).unwrap();
    }

    #[cfg(feature = "capture-db")]
    #[test]
    fn page_map_fetch_preserves_key_unavailable() {
        struct MissingKey;
        impl ChunkSource for MissingKey {
            fn fetch(&self, _: &ObjRef, _: ObjectType) -> Result<Vec<u8>, RestoreError> {
                Err(RestoreError::KeyUnavailable(7))
            }
        }
        let (item, _) = super::tests::item_for("db", b"x", [1; 16]);
        let (tip, _, _, _) = data_ref_parts(&item.data[0]);
        assert!(matches!(
            fetch_page_map(&MissingKey, tip),
            Err(RestoreError::KeyUnavailable(7))
        ));
    }

    #[test]
    fn recovery_discards_torn_marker_before_undo_publication() {
        let work = tempdir("torn-marker");
        let source = MemSource(Default::default());
        let run = run(&work, &source);
        fs::create_dir_all(work.join("absence")).unwrap();
        fs::write(work.join("absence/e"), b"").unwrap();
        // Crash after create/truncate of the marker, before writing its byte
        // or publishing undo. Nothing has replaced the original live path.
        let mut journal =
            MemJournal::from(BTreeMap::from([("e".into(), RestoreState::Installing)]));
        journal.certify_absent("e");
        run.recover(&[], &mut journal).unwrap();
        assert!(!work.join("absence/e").exists());
        fs::remove_dir_all(work).unwrap();
    }

    #[test]
    fn crash_after_absence_marker_create_exposes_no_torn_marker_and_can_retry() {
        let work = tempdir("marker-create-crash");
        let source = MemSource(Default::default());
        let run = run(&work, &source);
        fs::create_dir_all(work.join("undo")).unwrap();
        fs::create_dir_all(work.join("tmp/e")).unwrap();
        fs::write(work.join("tmp/e/new"), b"restored").unwrap();
        let mut journal =
            MemJournal::from(BTreeMap::from([("e".into(), RestoreState::Installing)]));
        journal
            .record_preparation(
                "e",
                RestoreState::Installing,
                PreparedEntry {
                    nodes: BTreeMap::from([(
                        "new".into(),
                        PreparedNode {
                            digest: *blake3::hash(b"restored").as_bytes(),
                            bytes: 8,
                            symlink: false,
                        },
                    )]),
                    original_absent: true,
                },
            )
            .unwrap();
        let error = run.publish_absent_undo("e", |staged| {
            // Process loss after create/truncate, before the marker byte is written.
            assert_eq!(fs::metadata(staged.join("marker")).unwrap().len(), 0);
            assert!(!work.join("absence/e").exists());
            Err(std::io::Error::other("crash after marker create"))
        });
        assert!(error.is_err());
        assert!(!work.join("undo/e").exists());
        run.recover(&[], &mut journal).unwrap();
        let plan = run.plan_entry("e").unwrap();
        run.install_entry("e", &plan, &mut journal, &|_| Ok(()))
            .unwrap();
        assert_eq!(fs::read(work.join("live/new")).unwrap(), b"restored");
        assert!(!work.join("absence/e").exists());
        fs::remove_dir_all(work).unwrap();
    }

    #[test]
    fn recovery_attempts_later_entries_after_io_failure() {
        let work = tempdir("recover-all");
        let source = MemSource(Default::default());
        let run = run(&work, &source);
        fs::create_dir_all(work.join("absence/e")).unwrap();
        fs::create_dir_all(work.join("undo/e")).unwrap();
        fs::create_dir_all(work.join("undo/z")).unwrap();
        fs::write(work.join("undo/z/original"), b"old").unwrap();
        let mut journal = MemJournal::from(BTreeMap::from([
            ("e".into(), RestoreState::Installed),
            ("z".into(), RestoreState::Installed),
        ]));
        assert!(run.recover(&[], &mut journal).is_err());
        assert_eq!(fs::read(work.join("live-z/original")).unwrap(), b"old");
        fs::remove_dir_all(work).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn plans_include_sockets_and_empty_directory_modes() {
        use std::os::unix::fs::PermissionsExt;
        // A short absolute root keeps the socket path under the platform's
        // socket-name limit. On macOS `/tmp` is a symlink to `/private/tmp`,
        // so name the real directory there; Linux has no `/private`.
        let tmp_root = if cfg!(target_os = "macos") {
            "/private/tmp"
        } else {
            "/tmp"
        };
        let work = PathBuf::from(format!("{tmp_root}/eg-s-{}", std::process::id()));
        fs::create_dir_all(&work).unwrap();
        let source = MemSource(Default::default());
        let run = run(&work, &source);
        fs::create_dir_all(work.join("live/empty")).unwrap();
        fs::set_permissions(work.join("live/empty"), fs::Permissions::from_mode(0o750)).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(work.join("live/socket")).unwrap();
        let plan = run.plan_entry("e").unwrap();
        assert!(plan
            .iter()
            .any(|c| c.path == "socket" && c.action == PlannedAction::Delete));
        assert!(plan
            .iter()
            .any(|c| c.path == "empty" && c.action == PlannedAction::Delete));
        fs::remove_dir_all(work).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn directory_mode_changes_are_destructive_plan_nodes() {
        use std::os::unix::fs::PermissionsExt;
        let work = tempdir("directory-mode");
        let source = MemSource(Default::default());
        let run = run(&work, &source);
        fs::create_dir_all(work.join("live/empty")).unwrap();
        fs::create_dir_all(work.join("tmp/e/empty")).unwrap();
        fs::set_permissions(work.join("live/empty"), fs::Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(work.join("tmp/e/empty"), fs::Permissions::from_mode(0o700)).unwrap();
        let plan = run.plan_entry("e").unwrap();
        assert!(plan
            .iter()
            .any(|c| c.path == "empty" && c.action == PlannedAction::Replace));
        fs::remove_dir_all(work).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_live_names_are_refused_without_lossy_collisions() {
        use std::os::unix::ffi::OsStringExt;
        let work = tempdir("native-name");
        let source = MemSource(Default::default());
        let run = run(&work, &source);
        fs::create_dir_all(work.join("live")).unwrap();
        let invalid = work
            .join("live")
            .join(std::ffi::OsString::from_vec(vec![0xff]));
        assert!(matches!(
            fingerprint_key(&work.join("live"), &invalid),
            Err(RestoreError::HostilePath(_))
        ));
        match fs::write(&invalid, b"original") {
            Ok(()) => {
                assert!(matches!(
                    run.plan_entry("e"),
                    Err(RestoreError::HostilePath(_))
                ));
                assert_eq!(fs::read(invalid).unwrap(), b"original");
            }
            // APFS rejects invalid UTF-8 filenames at creation. The native-path
            // conversion above still exercises the refusal needed on other Unix filesystems.
            Err(error) => assert_eq!(error.raw_os_error(), Some(92), "{error}"),
        }
        fs::remove_dir_all(work).unwrap();
    }

    #[test]
    fn committed_recovery_never_replaces_an_existing_kept_backup() {
        let work = tempdir("existing-kept");
        let source = MemSource(Default::default());
        let mut run = run(&work, &source);
        run.retain_backup_dir = Some(work.join("kept"));
        fs::create_dir_all(work.join("kept/e")).unwrap();
        fs::write(work.join("kept/e/first"), b"first original").unwrap();
        fs::create_dir_all(work.join("undo/e")).unwrap();
        fs::write(work.join("undo/e/second"), b"second original").unwrap();
        let mut journal = MemJournal::from(BTreeMap::from([("e".into(), RestoreState::Committed)]));
        let outcome = run.recover(&[], &mut journal).unwrap();
        assert_eq!(
            outcome.retained_unconsented_data[0].path,
            work.join("undo/e")
        );
        assert_eq!(
            fs::read(work.join("kept/e/first")).unwrap(),
            b"first original"
        );
        assert_eq!(
            fs::read(work.join("undo/e/second")).unwrap(),
            b"second original"
        );
        fs::remove_dir_all(work).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn backup_placement_stat_failure_keeps_work_local_even_without_override() {
        let work = tempdir("backup-stat");
        let source = MemSource(Default::default());
        let mut run = run(&work.join("unreadable-or-removed"), &source);
        run.retain_backup_dir = Some(work.join("configured"));
        assert_eq!(
            run.backup_dir("e", false),
            Some(run.work_dir.join("restore-backups"))
        );
        fs::remove_dir_all(work).unwrap();
    }
}
