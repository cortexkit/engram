//! SQLite database capture mechanisms.
//!
//! WholeDb uses the online backup API, verifies the copied image, then applies
//! content-defined chunking. PageDb reads pager-resolved pages through
//! `sqlite_dbpage` on a `mode=ro` WAL connection, verifies the assembled image,
//! and seals position-addressed whole regions. Both paths keep plaintext only
//! in a private staging subdirectory and delete it before returning. Both back
//! up the database's free leaf pages as zeros, so bytes of rows a module
//! deleted, which SQLite leaves in freed pages, never reach a backup.
//!
//! A PageDb entry can also name tables whose rows are never backed up
//! (`exclude_tables` in the catalog). Inside the same read transaction, the
//! capture plans and walks those tables' b-trees (`crate::page_exclude`) and
//! backs up a masked image instead: each excluded b-tree's root as an empty
//! leaf, its other pages as free zero pages, and a rebuilt freelist and page 1.
//! The masked image is itself a valid database file, so a restore needs no
//! extra step.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, OpenFlags};

use crate::commit::ObjRef;
use crate::dedup::DedupMap;
use crate::envelope::{Encoding, ObjectType};
use crate::private_fs::hex;
pub use crate::reference_budget::PageDbClosureCap;
use crate::restore::{DatabaseFinding, RestoreCheckProgress};
use crate::staging::{
    CapEscalationStatus, CaptureCost, ChunkRef, PageDbExclusionStatus, PageDbStatus, StageError,
    StagedItem, Staging,
};
use closed::ClosedDatabase;
pub use map_leaves::page_map_objects_estimate;
use map_leaves::{LeafBudget, LeafPacker, SlabNumbers};

mod closed;
mod map_leaves;
#[cfg(any(test, feature = "test-support"))]
pub use closed::while_reading;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageMapKind {
    Base,
    Patch,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PageMapHeader {
    pub format_version: u16,
    pub kind: PageMapKind,
    pub entry_id: String,
    pub page_bytes: u32,
    pub page_count: u32,
    pub seq: u32,
    pub prev: Option<ObjRef>,
    pub chunks: Vec<ObjRef>,
    /// Full references for the slab object ids used by this map's binary rows.
    pub slabs: Vec<SlabRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SlabRef {
    pub object_id: [u8; 16],
    pub digest: [u8; 32],
    pub encoding_id: u8,
    pub key_epoch: u32,
    pub raw_len: u64,
    pub wire_len: u64,
    pub wire_b3: [u8; 32],
}

/// A sealed slab's reference, as `Staging::seal_slab` returns it.
impl From<ObjRef> for SlabRef {
    fn from(object: ObjRef) -> Self {
        SlabRef {
            object_id: object.object_id,
            digest: object.digest,
            encoding_id: object.encoding_id,
            key_epoch: object.key_epoch,
            raw_len: object.raw_len,
            wire_len: object.wire_len,
            wire_b3: object.wire_b3,
        }
    }
}

impl SlabRef {
    pub fn to_obj_ref(&self) -> ObjRef {
        ObjRef {
            object_id: self.object_id,
            digest: self.digest,
            encoding_id: self.encoding_id,
            key_epoch: self.key_epoch,
            raw_len: self.raw_len,
            wire_len: self.wire_len,
            wire_b3: self.wire_b3,
        }
    }
}

/// One page of a page map.
///
/// `slab` is shared: a slab holds up to 1,024 pages, and every row naming it
/// points at one allocation instead of carrying its own copy of the 104-byte
/// reference. At 1.65 million pages that is the difference between about
/// 150 and 48 bytes a row, and a head map is held (sometimes twice) for the
/// whole of a capture. Equality still compares the reference's contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageMapRow {
    pub page_index: u32,
    pub page_digest: [u8; 32],
    pub slab: Option<Arc<SlabRef>>,
    pub offset: u16,
}

pub const PAGE_MAP_FORMAT_VERSION: u16 = 3;
const LEGACY_PAGE_MAP_FORMAT_VERSION: u16 = 2;
pub const PAGE_MAP_ROW_BYTES: usize = PageMapRowWire::WIDTH;
const PAGE_MAP_HEADER_LEN_BYTES: usize = 4;

struct PageMapRowWire;

impl PageMapRowWire {
    // Fixed row layout, with little-endian integers:
    //  0..4  page index (u32)
    //  4..36 page digest ([u8; 32])
    // 36..52 slab object id ([u8; 16])
    // 52..56 page offset within the slab (u32; u32::MAX means tombstone)
    // The encoder and decoder both use these offsets so the wire layout has one
    // authoritative spelling.
    const PAGE_INDEX: usize = 0;
    const PAGE_DIGEST: usize = 4;
    const SLAB_OBJECT_ID: usize = 36;
    const OFFSET: usize = 52;
    const WIDTH: usize = 56;
    const TOMBSTONE_OFFSET: u32 = u32::MAX;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageMap {
    pub header: PageMapHeader,
    pub rows: Vec<PageMapRow>,
}

fn slab_refs_by_id(slabs: &[SlabRef]) -> Result<HashMap<[u8; 16], &SlabRef>, PageMapError> {
    let mut refs = HashMap::with_capacity(slabs.len());
    for slab in slabs {
        if let Some(existing) = refs.insert(slab.object_id, slab) {
            if existing != slab {
                return Err(PageMapError::ChainBroken(format!(
                    "conflicting slab references for {}",
                    hex(&slab.object_id)
                )));
            }
        }
    }
    Ok(refs)
}

fn collect_page_map_slab_refs(rows: &[PageMapRow]) -> Result<Vec<SlabRef>, PageMapError> {
    let mut refs = BTreeMap::new();
    for row in rows {
        let Some(slab) = &row.slab else {
            continue;
        };
        if let Some(existing) = refs.insert(slab.object_id, slab.clone()) {
            if existing != *slab {
                return Err(PageMapError::ChainBroken(format!(
                    "conflicting slab references for {}",
                    hex(&slab.object_id)
                )));
            }
        }
    }
    Ok(refs.into_values().map(Arc::unwrap_or_clone).collect())
}

#[cfg(test)]
fn encode_page_map_rows(rows: &[PageMapRow], slabs: &[SlabRef]) -> Result<Vec<u8>, PageMapError> {
    encode_page_map_row_iter(rows.iter(), slabs)
}

#[cfg(test)]
fn encode_page_map_row_iter<'r>(
    rows: impl ExactSizeIterator<Item = &'r PageMapRow>,
    slabs: &[SlabRef],
) -> Result<Vec<u8>, PageMapError> {
    let mut encoded = Vec::new();
    encode_page_map_row_iter_into(rows, slabs, &mut encoded)?;
    Ok(encoded)
}

/// Append the wire rows to `out`, so a caller that frames them (the cache
/// body) does not hold a second copy of a map-sized buffer.
fn encode_page_map_row_iter_into<'r>(
    rows: impl ExactSizeIterator<Item = &'r PageMapRow>,
    slabs: &[SlabRef],
    out: &mut Vec<u8>,
) -> Result<(), PageMapError> {
    let refs = slab_refs_by_id(slabs)?;
    let encoded_len = rows
        .len()
        .checked_mul(PageMapRowWire::WIDTH)
        .ok_or_else(|| PageMapError::InternalSizeBound("row byte length overflow".into()))?;
    let start = out.len();
    let end = start
        .checked_add(encoded_len)
        .ok_or_else(|| PageMapError::InternalSizeBound("framed row byte length overflow".into()))?;
    out.resize(end, 0);
    for (row, wire) in rows.zip(out[start..].as_chunks_mut::<{ PageMapRowWire::WIDTH }>().0) {
        wire[PageMapRowWire::PAGE_INDEX..PageMapRowWire::PAGE_DIGEST]
            .copy_from_slice(&row.page_index.to_le_bytes());
        wire[PageMapRowWire::PAGE_DIGEST..PageMapRowWire::SLAB_OBJECT_ID]
            .copy_from_slice(&row.page_digest);
        let offset = match &row.slab {
            Some(slab) => {
                let Some(header_slab) = refs.get(&slab.object_id) else {
                    return Err(PageMapError::ChainBroken(format!(
                        "row {} names slab {} absent from the map header",
                        row.page_index,
                        hex(&slab.object_id)
                    )));
                };
                if **header_slab != **slab {
                    return Err(PageMapError::ChainBroken(format!(
                        "row {} disagrees with the map header for slab {}",
                        row.page_index,
                        hex(&slab.object_id)
                    )));
                }
                wire[PageMapRowWire::SLAB_OBJECT_ID..PageMapRowWire::OFFSET]
                    .copy_from_slice(&slab.object_id);
                u32::from(row.offset)
            }
            None => PageMapRowWire::TOMBSTONE_OFFSET,
        };
        wire[PageMapRowWire::OFFSET..PageMapRowWire::WIDTH].copy_from_slice(&offset.to_le_bytes());
    }
    Ok(())
}

fn decode_page_map_rows(bytes: &[u8], slabs: &[SlabRef]) -> Result<Vec<PageMapRow>, PageMapError> {
    if !bytes.len().is_multiple_of(PageMapRowWire::WIDTH) {
        return Err(PageMapError::ChainBroken(format!(
            "binary row bytes {} are not a multiple of {}",
            bytes.len(),
            PageMapRowWire::WIDTH
        )));
    }
    // One shared reference per slab, cloned (a pointer copy) into its rows.
    let refs: HashMap<[u8; 16], Arc<SlabRef>> = slab_refs_by_id(slabs)?
        .into_iter()
        .map(|(id, slab)| (id, Arc::new(slab.clone())))
        .collect();
    let mut rows = Vec::with_capacity(bytes.len() / PageMapRowWire::WIDTH);
    for wire in bytes.as_chunks::<{ PageMapRowWire::WIDTH }>().0 {
        let page_index = u32::from_le_bytes(
            wire[PageMapRowWire::PAGE_INDEX..PageMapRowWire::PAGE_DIGEST]
                .try_into()
                .expect("page-index width is fixed"),
        );
        let page_digest = wire[PageMapRowWire::PAGE_DIGEST..PageMapRowWire::SLAB_OBJECT_ID]
            .try_into()
            .expect("page-digest width is fixed");
        let object_id: [u8; 16] = wire[PageMapRowWire::SLAB_OBJECT_ID..PageMapRowWire::OFFSET]
            .try_into()
            .expect("slab-id width is fixed");
        let offset = u32::from_le_bytes(
            wire[PageMapRowWire::OFFSET..PageMapRowWire::WIDTH]
                .try_into()
                .expect("offset width is fixed"),
        );
        let (slab, offset) = if offset == PageMapRowWire::TOMBSTONE_OFFSET {
            if object_id != [0; 16] {
                return Err(PageMapError::ChainBroken(format!(
                    "tombstone row {page_index} has a nonzero slab object id"
                )));
            }
            (None, 0)
        } else {
            let slab = refs.get(&object_id).ok_or_else(|| {
                PageMapError::ChainBroken(format!(
                    "row {page_index} names slab {} absent from the map header",
                    hex(&object_id)
                ))
            })?;
            let offset = u16::try_from(offset).map_err(|_| {
                PageMapError::ChainBroken(format!(
                    "row {page_index} slab offset {offset} exceeds u16"
                ))
            })?;
            (Some(Arc::clone(slab)), offset)
        };
        rows.push(PageMapRow {
            page_index,
            page_digest,
            slab,
            offset,
        });
    }
    Ok(rows)
}

impl PageMap {
    /// Encodes a length-prefixed JSON header followed by fixed-width binary rows.
    /// JSON is retained for the one-per-map header because its readability is
    /// useful and its cost is amortized across all rows.
    pub fn encode(&self) -> Result<Vec<u8>, PageMapError> {
        let mut wire_header = self.header.clone();
        if wire_header.slabs.is_empty() && self.rows.iter().any(|row| row.slab.is_some()) {
            wire_header.slabs = collect_page_map_slab_refs(&self.rows)?;
        }
        let header = serde_json::to_vec(&wire_header)
            .map_err(|e| PageMapError::ChainBroken(format!("encode pagemap header: {e}")))?;
        let header_len = u32::try_from(header.len())
            .map_err(|_| PageMapError::InternalSizeBound("header exceeds u32".into()))?;
        let mut encoded = Vec::with_capacity(
            PAGE_MAP_HEADER_LEN_BYTES
                + header.len()
                + self.rows.len().saturating_mul(PAGE_MAP_ROW_BYTES),
        );
        encoded.extend_from_slice(&header_len.to_le_bytes());
        encoded.extend_from_slice(&header);
        encode_page_map_row_iter_into(self.rows.iter(), &wire_header.slabs, &mut encoded)?;
        Ok(encoded)
    }

    /// True when `bytes` begins with a header length that fits the object and
    /// is followed by a JSON header, i.e. the version-2/3 binary layout.
    fn has_binary_framing(bytes: &[u8]) -> bool {
        let Some(len) = bytes.get(..PAGE_MAP_HEADER_LEN_BYTES) else {
            return false;
        };
        let header_len = u32::from_le_bytes(len.try_into().expect("length width is fixed"));
        (header_len as usize)
            .checked_add(PAGE_MAP_HEADER_LEN_BYTES)
            .is_some_and(|end| end <= bytes.len())
            && bytes.get(PAGE_MAP_HEADER_LEN_BYTES) == Some(&b'{')
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PageMapError> {
        // Version 1 was all JSON. It was never published, but recognize its
        // header so an old map is refused by version rather than mis-parsed.
        //
        // A leading `{` alone does not identify it: the binary format starts
        // with the header length as a little-endian u32, and any header whose
        // length is 123 mod 256 starts with 0x7B, which is `{`. Header lengths
        // vary with the digests of the objects a header names, so about one
        // map object in 256 hit this and was refused as corrupt. The binary
        // framing is checked first: its JSON header begins right after the
        // four length bytes and ends inside the object. A version-1 object
        // cannot pass that check, because its first four bytes (`{"he`) read
        // as a length of about 1.7 GB.
        if bytes.first() == Some(&b'{') && !Self::has_binary_framing(bytes) {
            #[derive(serde::Deserialize)]
            struct LegacyMapVersion {
                header: LegacyHeaderVersion,
            }
            #[derive(serde::Deserialize)]
            struct LegacyHeaderVersion {
                format_version: u16,
            }
            let legacy: LegacyMapVersion = serde_json::from_slice(bytes).map_err(|e| {
                PageMapError::ChainBroken(format!("decode legacy pagemap header: {e}"))
            })?;
            return Err(PageMapError::UnsupportedFormatVersion(
                legacy.header.format_version,
            ));
        }
        if bytes.len() < PAGE_MAP_HEADER_LEN_BYTES {
            return Err(PageMapError::ChainBroken(
                "decode pagemap: missing header length".into(),
            ));
        }
        let header_len = u32::from_le_bytes(
            bytes[..PAGE_MAP_HEADER_LEN_BYTES]
                .try_into()
                .expect("header-length width is fixed"),
        ) as usize;
        let header_end = PAGE_MAP_HEADER_LEN_BYTES
            .checked_add(header_len)
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| {
                PageMapError::ChainBroken(format!(
                    "decode pagemap: header length {header_len} exceeds object length {}",
                    bytes.len()
                ))
            })?;
        let header: PageMapHeader =
            serde_json::from_slice(&bytes[PAGE_MAP_HEADER_LEN_BYTES..header_end])
                .map_err(|e| PageMapError::ChainBroken(format!("decode pagemap header: {e}")))?;
        if header.format_version != LEGACY_PAGE_MAP_FORMAT_VERSION
            && header.format_version != PAGE_MAP_FORMAT_VERSION
        {
            return Err(PageMapError::UnsupportedFormatVersion(
                header.format_version,
            ));
        }
        let rows = decode_page_map_rows(&bytes[header_end..], &header.slabs)?;
        Ok(Self { header, rows })
    }
}

// A Worker sweep stored 1.25 MiB but disconnected at 6, 12 and 16 MiB (79% headroom).
// Reserve 32 bytes for the raw prefix and AEAD tag; sealing enforces this budget.
pub(crate) const PAGE_MAP_CHUNK_PLAINTEXT_BUDGET: usize = 5 * 1024 * 1024 / 4 - 32;
// Production accepted 1,310,763 wire bytes but disconnected at 6,291,499.
const _: () = assert!(
    PAGE_MAP_CHUNK_PLAINTEXT_BUDGET as u64 + 32 + crate::fmt::OBJECT_HEADER_LEN as u64
        <= crate::envelope::EDGE_OBJECT_WIRE_LIMIT
);
#[cfg(test)]
#[test]
fn emitted_pagemap_budget_stays_below_edge_seal_ceiling() {
    let unpadded_ct = PAGE_MAP_CHUNK_PLAINTEXT_BUDGET as u64 + 32;
    let bucket = crate::envelope::bucket_ct_len_for(ObjectType::PageMap, unpadded_ct)
        .expect("PageMap emission must fit a sealable edge bucket");
    assert!(
        bucket + crate::fmt::OBJECT_HEADER_LEN as u64 <= crate::envelope::EDGE_OBJECT_WIRE_LIMIT
    );
}

#[cfg(test)]
const PAGE_MAP_MAX_EMITTED_WIRE_BYTES: u64 =
    5 * 1024 * 1024 / 4 + crate::fmt::OBJECT_HEADER_LEN as u64;

// An index object names at most 64 children: at most 30,252 plaintext bytes
// with a 24-byte entry id.
const PAGE_MAP_FANOUT: usize = 64;

/// Move the rows of a map that does not fit one object into leaves, sealed in
/// page order, and name them from the returned root, through index objects
/// when there are more than [`PAGE_MAP_FANOUT`]. A map that fits is returned
/// as it is. [`map_leaves`] decides where a leaf ends.
fn split_page_map(
    mut map: PageMap,
    mut seal: impl FnMut(&[u8]) -> Result<ObjRef, DbCaptureError>,
) -> Result<PageMap, DbCaptureError> {
    let budget = PAGE_MAP_CHUNK_PLAINTEXT_BUDGET;
    let leaves = map_leaves::leaf_row_counts(
        &map.rows,
        LeafBudget::new(&map.header.entry_id, map.header.page_bytes),
    );
    if leaves.len() <= 1 {
        return Ok(map);
    }

    map.header.slabs.clear();
    let mut child = PageMap {
        header: map.header.clone(),
        rows: Vec::new(),
    };
    child.header.prev = None;
    let mut rows = std::mem::take(&mut map.rows).into_iter();
    for count in leaves {
        child.rows = rows.by_ref().take(count).collect();
        let encoded = child.encode()?;
        if encoded.len() > budget {
            return Err(PageMapError::InternalSizeBound("leaf exceeds budget".into()).into());
        }
        map.header.chunks.push(seal(&encoded)?);
    }
    child.rows.clear();
    while map.header.chunks.len() > PAGE_MAP_FANOUT {
        let mut parents = Vec::new();
        for refs in map.header.chunks.chunks(PAGE_MAP_FANOUT) {
            child.header.chunks = refs.to_vec();
            let encoded = child.encode()?;
            if encoded.len() > budget {
                return Err(PageMapError::InternalSizeBound("index exceeds budget".into()).into());
            }
            parents.push(seal(&encoded)?);
        }
        map.header.chunks = parents;
    }
    if map.encode()?.len() > budget {
        return Err(PageMapError::InternalSizeBound("chunked root exceeds budget".into()).into());
    }
    Ok(map)
}

/// Run the writer's map splitter without requiring a staging writer.
#[cfg(feature = "test-support")]
pub fn split_page_map_for_diagnostics(
    map: PageMap,
    seal: impl FnMut(&[u8]) -> Result<ObjRef, DbCaptureError>,
) -> Result<PageMap, DbCaptureError> {
    split_page_map(map, seal)
}

#[cfg(test)]
thread_local! {
    static PAGE_MAP_TEST_CLOSURE_LIMIT: std::cell::Cell<u64> = const { std::cell::Cell::new(crate::staging::GENERATION_CLOSURE_LIMIT) };
}

fn check_page_map_closure(counts: &BTreeMap<String, u64>) -> Result<(), DbCaptureError> {
    let limit = crate::staging::GENERATION_CLOSURE_LIMIT;
    #[cfg(test)]
    let limit = PAGE_MAP_TEST_CLOSURE_LIMIT.with(|test_limit| limit.min(test_limit.get()));
    crate::staging::generation_closure_within(counts, limit)?;
    Ok(())
}

fn project_page_map_closure(
    entry_id: &str,
    pages: u64,
    page_bytes: u32,
) -> Result<(), DbCaptureError> {
    let budget = LeafBudget::new(entry_id, page_bytes);
    // A new Base map can discard every old slab and map. Before reading pages,
    // reject only if no capture of this entry could fit the object limit: a
    // Base map plus at least one slab. How many slabs and map leaves the
    // content needs is known only after the sweep, which checks the exact
    // projection.
    check_page_map_closure(&BTreeMap::from([(
        entry_id.to_string(),
        page_db_closure_floor(pages, budget),
    )]))?;

    // Distinct slabs and oversized entry ids can exceed the plaintext budget.
    // Check a leaf and an index with maximum-width references before scanning
    // or staging pages, so an impossible map is refused without staging its
    // database.
    if !budget.holds_widest_minimum_leaf() {
        return Err(PageMapError::InternalSizeBound("projected leaf exceeds budget".into()).into());
    }
    let reference = map_leaves::widest_slab_ref().to_obj_ref();
    let root = PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Patch,
            entry_id: entry_id.into(),
            page_bytes,
            page_count: u32::MAX,
            seq: 30,
            prev: Some(reference.clone()),
            chunks: vec![reference; PAGE_MAP_FANOUT],
            slabs: Vec::new(),
        },
        rows: Vec::new(),
    };
    if root.encode()?.len() > PAGE_MAP_CHUNK_PLAINTEXT_BUDGET {
        return Err(PageMapError::InternalSizeBound("projected root exceeds budget".into()).into());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PageMapError {
    #[error("{0}")]
    ReadUnavailable(crate::restore::ObjectReadError),
    #[error("page_map_chain_broken: {0}")]
    ChainBroken(String),
    #[error("page_map_incomplete: {0}")]
    Incomplete(String),
    #[error("page_map_row_out_of_range: {0}")]
    RowOutOfRange(String),
    #[error("page_digest_mismatch: {0}")]
    DigestMismatch(String),
    #[error("page_map_chain_broken: unknown format_version {0}")]
    UnsupportedFormatVersion(u16),
    #[error("page_map_internal_size_bound: {0}")]
    InternalSizeBound(String),
}

#[derive(Debug, Clone)]
pub struct MaterializedPageMap {
    pub tip_ref: ObjRef,
    pub header: PageMapHeader,
    pub rows: BTreeMap<u32, PageMapRow>,
    /// Distinct roots and row chunks fetched across the entire chain.
    pub map_object_count: u64,
    /// Authenticated roots and row chunks needed to retain a predecessor chain.
    pub map_objects: Vec<ObjRef>,
}

#[derive(Debug)]
pub enum DbCaptureError {
    InvariantViolation(String),
    Open(String),
    Backup(String),
    PageSweep(String),
    PageMap(PageMapError),
    GenerationClosureOverCap(crate::staging::GenerationClosureOverCap),
    /// A PageDb read transaction lets writers continue only in WAL mode;
    /// rollback-journal modes can block the owner's writer for the whole sweep.
    UnsupportedJournalMode(String),
    /// integrity_check did not return "ok" — the snapshot is discarded.
    IntegrityFailed(String),
    /// Engram's private copy of a database could not be written or read back,
    /// which says nothing about the module's database.
    Snapshot(String),
    /// The entry's `exclude_tables` cannot be masked in this snapshot (for
    /// example, a kept table has a foreign key into an excluded one). Nothing
    /// was staged: backing the database up unmasked would copy rows the module
    /// declared must never be backed up.
    ExclusionRefused {
        tables: Vec<String>,
        refusal: crate::page_exclude::ExcludeRefusal,
    },
    Stage(StageError),
    Io(std::io::Error),
    PlaintextSnapshotCleanupFailed {
        snapshot_dir: PathBuf,
        source: std::io::Error,
    },
    CaptureAndCleanupFailed {
        capture: Box<DbCaptureError>,
        cleanup: Box<DbCaptureError>,
    },
}

impl From<std::io::Error> for DbCaptureError {
    fn from(e: std::io::Error) -> Self {
        DbCaptureError::Io(e)
    }
}
impl From<StageError> for DbCaptureError {
    fn from(e: StageError) -> Self {
        DbCaptureError::Stage(e)
    }
}
impl From<PageMapError> for DbCaptureError {
    fn from(e: PageMapError) -> Self {
        DbCaptureError::PageMap(e)
    }
}
impl From<crate::staging::GenerationClosureOverCap> for DbCaptureError {
    fn from(e: crate::staging::GenerationClosureOverCap) -> Self {
        DbCaptureError::GenerationClosureOverCap(e)
    }
}

fn source_mode(source_db: &Path) -> Result<u16, DbCaptureError> {
    fs::metadata(source_db)
        .map(|metadata| crate::staging::captured_mode(&metadata))
        .map_err(|error| DbCaptureError::Open(format!("read the source's permissions: {error}")))
}

/// Snapshot `source_db` with the backup API into `dest` (a fresh file
/// in a 0700 dir). The whole database is copied in one step so another
/// connection cannot commit between steps and restart the backup. In WAL mode,
/// the source's writers remain unblocked because the backup holds a snapshot;
/// only checkpointing is deferred for the sub-second copy duration of WholeDb
/// stores. Multi-gigabyte stores use PageDb instead. In rollback-journal mode,
/// the copy holds a SHARED lock and blocks writers for its duration, which is
/// preferable to an unbounded restart storm. Acquiring the read transaction
/// retries every 50ms when busy/locked, bounded by `max_wall`.
///
/// A database that its module closed is copied from the file alone and refused
/// if the module opens it meanwhile (see [`closed`]). One that lost its `-wal`
/// without being closed is refused, too.
fn snapshot_db(source_db: &Path, dest: &Path, max_wall: Duration) -> Result<(), DbCaptureError> {
    let closed = ClosedDatabase::find(source_db)?;
    let src = match &closed {
        Some(closed) => closed.open()?,
        None => {
            require_wal_companion(source_db).map_err(DbCaptureError::Open)?;
            Connection::open_with_flags(
                source_db,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| DbCaptureError::Open(format!("open source read-only: {e}")))?
        }
    };
    src.busy_timeout(Duration::ZERO)
        .map_err(|e| DbCaptureError::Open(format!("disable source busy timeout: {e}")))?;
    // SQLite inherits the database mode for its journal files.
    crate::private_fs::open_options()
        .create_new(true)
        .open(dest)?;
    // The private file now exists. Give SQLite the verbatim Windows path so
    // it has room for its journal suffix even under a long data directory.
    #[cfg(windows)]
    let dest = fs::canonicalize(dest)?;
    let mut dst = Connection::open(dest)
        .map_err(|e| DbCaptureError::Snapshot(format!("open snapshot dest: {e}")))?;
    #[cfg(any(test, feature = "test-support"))]
    while_reading::reached(&src);
    copy_whole(&src, &mut dst, max_wall)?;
    closed.map_or(Ok(()), |closed| closed.still_closed())
}

/// The one-step copy of [`snapshot_db`].
fn copy_whole(
    src: &Connection,
    dst: &mut Connection,
    max_wall: Duration,
) -> Result<(), DbCaptureError> {
    let backup = Backup::new(src, dst).map_err(|e| DbCaptureError::Backup(format!("init: {e}")))?;
    let deadline = std::time::Instant::now() + max_wall;
    loop {
        match backup.step(-1).map_err(|e| {
            // One call reads the source and writes the copy, so only the
            // error code says which of the two failed.
            if copy_failed(&e) {
                DbCaptureError::Snapshot(format!("step: {e}"))
            } else {
                DbCaptureError::Backup(format!("step: {e}"))
            }
        })? {
            StepResult::Done => break,
            StepResult::Busy | StepResult::Locked => {
                if std::time::Instant::now() >= deadline {
                    return Err(DbCaptureError::Backup(
                        "source stayed busy past the capture deadline".into(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            // A one-step backup cannot return More. StepResult is also
            // non-exhaustive, so refuse both More and any future variant.
            other => {
                return Err(DbCaptureError::Backup(format!(
                    "unexpected backup step result: {other:?}"
                )))
            }
        }
    }
    Ok(())
}

/// Whether an error of a database copy is about writing the copy: the disk is
/// full, or a write, truncate or sync of a file failed. The source is only ever
/// read.
fn copy_failed(error: &rusqlite::Error) -> bool {
    use rusqlite::ffi;
    error.sqlite_error().is_some_and(|error| {
        matches!(
            error.code,
            rusqlite::ErrorCode::DiskFull | rusqlite::ErrorCode::OutOfMemory
        ) || matches!(
            error.extended_code,
            ffi::SQLITE_IOERR_WRITE
                | ffi::SQLITE_IOERR_FSYNC
                | ffi::SQLITE_IOERR_DIR_FSYNC
                | ffi::SQLITE_IOERR_TRUNCATE
                | ffi::SQLITE_IOERR_NOMEM
        )
    })
}

/// Run `PRAGMA integrity_check` on the finished snapshot before chunking it.
pub(crate) fn integrity_check(db: &Path) -> Result<(), DbCaptureError> {
    // Reopen the snapshot with the same spelling used by snapshot_db.
    #[cfg(windows)]
    let db = fs::canonicalize(db)?;
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| DbCaptureError::Snapshot(format!("open snapshot for check: {e}")))?;
    let result: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(|e| DbCaptureError::IntegrityFailed(format!("check query: {e}")))?;
    if result != "ok" {
        return Err(DbCaptureError::IntegrityFailed(result));
    }
    Ok(())
}

/// `PRAGMA integrity_check` on a database file restore has just written.
///
/// The file is opened `immutable=1`, so SQLite reads it without locking and
/// creates no `-wal` or `-shm` beside it. A plain read-only open of a file whose
/// header declares WAL (every restored database, since capture reads WAL
/// sources) leaves an empty `-wal` and a `-shm` behind, and restore would then
/// install those with the database. Nothing else writes a freshly restored file,
/// so treating it as unchangeable does not weaken the check. It also checks the
/// file alone: a `-wal` already beside it is ignored rather than read.
///
/// `None` means that SQLite calls the database sound.
pub(crate) fn restored_database_finding(
    db: &Path,
    progress: Option<&RestoreCheckProgress>,
) -> Option<DatabaseFinding> {
    let (checked, detail) = match closed::open_file_alone(db) {
        Err(error) => (false, format!("{error:?}")),
        Ok(mut conn) => {
            if let Some(progress) = progress.cloned() {
                // This connection only runs integrity_check. A failure to
                // attach the optional observer must not change its verdict.
                let _ = conn.progress_handler(
                    1_000,
                    Some(move || {
                        progress.advance();
                        false
                    }),
                );
            }
            match conn.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0)) {
                Ok(result) if result == "ok" => return None,
                Ok(result) => (true, result),
                Err(error) => (shows_damage(&error), error.to_string()),
            }
        }
    };
    // One line is enough to recognise the problem. The rest can be long.
    let first = detail
        .lines()
        .find(|line| !line.is_empty() && !line.starts_with("***"))
        .unwrap_or("integrity_check gave no answer");
    Some(DatabaseFinding {
        checked,
        detail: first.chars().take(200).collect(),
    })
}

/// Whether a failed check says that the file is damaged. Every other failure is
/// the check's own: this build lacks something the database uses, or the disk
/// could not be read.
fn shows_damage(error: &rusqlite::Error) -> bool {
    use rusqlite::ErrorCode::{DatabaseCorrupt, NotADatabase};
    // A schema that names something this build lacks is also reported as
    // corrupt, with the missing thing in the message.
    let message = error.to_string();
    let lacks_something = [
        "no such function",
        "no such module",
        "no such collation",
        "no such tokenizer",
        "unknown tokenizer",
    ]
    .iter()
    .any(|missing| message.contains(missing));
    !lacks_something
        && matches!(
            error.sqlite_error_code(),
            Some(DatabaseCorrupt | NotADatabase)
        )
}

fn remove_plaintext_snapshot_dir(snapshot_dir: &Path) -> Result<(), DbCaptureError> {
    match fs::remove_dir_all(snapshot_dir) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(DbCaptureError::PlaintextSnapshotCleanupFailed {
            snapshot_dir: snapshot_dir.to_path_buf(),
            source,
        }),
    }
}

#[derive(Debug)]
pub struct PageDbCapture {
    pub items: Vec<StagedItem>,
    pub status: PageDbStatus,
    pub dead_slabs: BTreeSet<[u8; 16]>,
    pub capture_cost: CaptureCost,
    /// Wall time from BEGIN through COMMIT. Packing, sealing, integrity check,
    /// and plaintext cleanup all occur after this interval.
    pub read_transaction_hold: Duration,
    /// Swept digests used by slab packing and exposed to capture benchmarks.
    /// Never serialized into the region manifest or journal.
    pub page_digests: Vec<[u8; 32]>,
    pub map_tip: ObjRef,
    pub slabs_sealed: Vec<SlabRef>,
    /// What table exclusion did, when the entry declares `exclude_tables`.
    pub exclusion: Option<PageDbExclusionStatus>,
    /// What the redundancy repack rule found and selected (all zero without a
    /// head). In memory only: never written to the journal.
    pub redundancy: RedundancyEffect,
}

fn sqlite_read_only_uri(path: &Path) -> Result<String, DbCaptureError> {
    sqlite_uri(path, "mode=ro")
}

/// A `file:` URI for `path` carrying the given query parameters.
fn sqlite_uri(path: &Path, query: &str) -> Result<String, DbCaptureError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut encoded = String::with_capacity(absolute.as_os_str().as_encoded_bytes().len() + 16);
    for byte in absolute.as_os_str().as_encoded_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b':' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(*byte as char)
            }
            byte => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    Ok(format!("file:{encoded}?{query}"))
}

/// Open with URI processing and `mode=ro`. The open flags are intentionally
/// read-write-capable so the URI guard is the property that makes every SQLite
/// write surface, including the writable dbpage vtab, engine-enforced read-only.
fn open_page_source(path: &Path) -> Result<Connection, DbCaptureError> {
    require_wal_companion(path).map_err(DbCaptureError::PageSweep)?;
    Connection::open_with_flags(
        sqlite_read_only_uri(path)?,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| DbCaptureError::Open(format!("open PageDb source mode=ro: {error}")))
}

/// A PageDb source's current page count and page size, without reading any
/// page. A database without its `-wal` is refused as capture refuses it, unless
/// its module closed it.
pub fn page_db_geometry(path: &Path) -> Result<(u64, u32), DbCaptureError> {
    read_page_geometry(&closed::open_for_a_look(path)?)
}

fn read_page_geometry(connection: &Connection) -> Result<(u64, u32), DbCaptureError> {
    let read = |pragma: &str| -> Result<i64, DbCaptureError> {
        connection
            .query_row(&format!("PRAGMA main.{pragma}"), [], |row| row.get(0))
            .map_err(|error| DbCaptureError::PageSweep(format!("read {pragma}: {error}")))
    };
    let page_size = read("page_size")?;
    let page_count = read("page_count")?;
    let page_size = u32::try_from(page_size)
        .ok()
        .filter(|size| size.is_power_of_two() && (512..=65_536).contains(size))
        .ok_or_else(|| DbCaptureError::PageSweep(format!("invalid page_size {page_size}")))?;
    let page_count = u64::try_from(page_count)
        .map_err(|_| DbCaptureError::PageSweep(format!("invalid page_count {page_count}")))?;
    Ok((page_count, page_size))
}

/// True when the database header declares the WAL file format.
///
/// Byte 18 is the write version: 2 means WAL, 1 means rollback journal. Read from
/// the file so the companion check can run before any connection is opened --
/// opening is what creates the companion the check looks for.
fn header_declares_wal(path: &Path) -> bool {
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut header = [0u8; 19];
    use std::io::Read;
    file.read_exact(&mut header).is_ok() && header[18] == 2
}

/// Refuse a WAL database without its `-wal`, once it is clear that its module
/// didn't close it. This has to happen before opening it: SQLite would read it at its last
/// checkpoint without an error, and create the companion.
fn require_wal_companion(path: &Path) -> Result<(), String> {
    if header_declares_wal(path) && !wal_companion_present(path) {
        return Err(format!(
            "{}: the -wal companion is absent, so this database would be read at its last \
             checkpoint and silently omit every commit after it",
            path.display()
        ));
    }
    Ok(())
}

/// True when the `-wal` companion of a WAL database is present.
///
/// The `-shm` is deliberately not required: it is a rebuildable index over the
/// `-wal`, and SQLite recreates it. Measured on the bundled build: main+wal reads
/// correctly, main+shm reads stale. The `-wal` is the load-bearing companion.
pub fn wal_companion_present(path: &Path) -> bool {
    closed::companion(path, "-wal").exists()
}

/// The envelope encoding new page-db slabs are sealed with: the same Zstd
/// encoding (and so the same compression level, fixed in `envelope::seal`)
/// that chunks use. Database pages compress well: sampled production stores
/// seal to between a quarter and a half of their raw size.
///
/// Slabs written before this was Zstd are Raw, and a head map keeps naming
/// them until their pages change, so every reader opens a slab under the
/// encoding its reference records rather than under this constant.
///
/// A slab that does not compress (random or already-encrypted pages) can
/// fill the 4 MiB raw cap. Its sealed worst case fits the same edge object
/// limit as a full CDC chunk.
pub const SLAB_ENCODING: Encoding = Encoding::Zstd;

/// Packing up to 1,024 pages fills the Slab's 4 MiB raw cap at 4 KiB per
/// page; the sealed worst case equals the edge object limit. Measurements
/// on production head maps showed fewer closure objects at the same upload
/// volume than the historical 256-page target.
const SLAB_TARGET_PAGES: usize = 1024;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static SLAB_ENCODING_OVERRIDE: std::cell::Cell<Option<Encoding>> =
        const { std::cell::Cell::new(None) };
}

/// Seal every page-db slab created on this thread inside `f` with `encoding`
/// instead of [`SLAB_ENCODING`]. Tests use it to write heads the way
/// production wrote them before slabs were compressed (Raw), so a capture
/// that mixes old Raw slabs with new Zstd ones can be exercised.
#[cfg(any(test, feature = "test-support"))]
pub fn with_slab_encoding<R>(encoding: Encoding, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<Encoding>);
    impl Drop for Restore {
        fn drop(&mut self) {
            SLAB_ENCODING_OVERRIDE.with(|cell| cell.set(self.0));
        }
    }
    let _restore = Restore(SLAB_ENCODING_OVERRIDE.with(|cell| cell.replace(Some(encoding))));
    f()
}

pub(crate) fn slab_encoding() -> Encoding {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(encoding) = SLAB_ENCODING_OVERRIDE.with(|cell| cell.get()) {
        return encoding;
    }
    SLAB_ENCODING
}

/// The envelope encoding a reference records, refusing an unknown value.
fn recorded_encoding(object: &ObjRef) -> Result<Encoding, PageMapError> {
    Encoding::from_u8(object.encoding_id).ok_or_else(|| {
        PageMapError::ChainBroken(format!(
            "object {} records unknown encoding {}",
            hex(&object.object_id),
            object.encoding_id
        ))
    })
}

pub fn slab_pages_for(page_bytes: usize) -> usize {
    if page_bytes == 0 {
        return SLAB_TARGET_PAGES;
    }
    (4 * 1024 * 1024 / page_bytes).min(SLAB_TARGET_PAGES)
}

pub fn verify_page_row(
    page_bytes: usize,
    slab_plaintext: &[u8],
    row: &PageMapRow,
) -> Result<(), PageMapError> {
    let offset = row.offset as usize;
    let slab_len = slab_plaintext.len();
    if offset.saturating_mul(page_bytes).saturating_add(page_bytes) > slab_len {
        return Err(PageMapError::RowOutOfRange(format!(
            "offset {} at page_bytes {} exceeds slab length {}",
            row.offset, page_bytes, slab_len
        )));
    }
    let slice = &slab_plaintext[offset * page_bytes..(offset + 1) * page_bytes];
    let computed_digest = *blake3::hash(slice).as_bytes();
    if computed_digest != row.page_digest {
        return Err(PageMapError::DigestMismatch(format!(
            "page {} digest mismatch: expected {:?}, got {:?}",
            row.page_index, row.page_digest, computed_digest
        )));
    }
    Ok(())
}

pub(crate) trait PageMapReader {
    fn fetch(&self, object: &ObjRef) -> Result<Vec<u8>, PageMapError>;

    fn chunks<'a>(
        &'a self,
        siblings: &'a [ObjRef],
    ) -> impl Iterator<Item = Result<Rc<Vec<u8>>, PageMapError>> + 'a;
}

struct SerialMapReader<'a>(&'a dyn Fn(&ObjRef) -> Result<Vec<u8>, PageMapError>);

impl PageMapReader for SerialMapReader<'_> {
    fn fetch(&self, object: &ObjRef) -> Result<Vec<u8>, PageMapError> {
        self.0(object)
    }

    fn chunks<'a>(
        &'a self,
        siblings: &'a [ObjRef],
    ) -> impl Iterator<Item = Result<Rc<Vec<u8>>, PageMapError>> + 'a {
        siblings.iter().map(|child| self.fetch(child).map(Rc::new))
    }
}

/// Apply one logical map's rows, in wire order, on top of the older maps of
/// its chain. Every writer since format version 2 emits one row per page,
/// sorted by page index, and splits a large map into leaves in that order, so
/// rows must strictly increase across the whole map (`last` carries the
/// previous page index from leaf to leaf). A repeated page inside one map would
/// otherwise let a later row silently replace an earlier claim. Overrides
/// between maps of the chain are the point of a Patch and stay allowed.
fn apply_map_rows(
    rows_map: &mut BTreeMap<u32, PageMapRow>,
    last: &mut Option<u32>,
    seq: u32,
    rows: Vec<PageMapRow>,
) -> Result<(), PageMapError> {
    for row in rows {
        if last.is_some_and(|last| last >= row.page_index) {
            return Err(PageMapError::ChainBroken(format!(
                "page map seq {seq} repeats or reorders page {}",
                row.page_index
            )));
        }
        *last = Some(row.page_index);
        if row.slab.is_none() {
            rows_map.remove(&row.page_index);
        } else {
            rows_map.insert(row.page_index, row);
        }
    }
    Ok(())
}

/// Walk a chunk tree depth first and hand each validated leaf's rows to
/// `apply` as soon as the leaf is decoded, so no map-sized row list is built.
fn read_page_map_tree(
    bytes: &[u8],
    root: &PageMapHeader,
    reader: &impl PageMapReader,
    objects: &mut BTreeMap<[u8; 16], ObjRef>,
    apply: &mut dyn FnMut(Vec<PageMapRow>) -> Result<(), PageMapError>,
    depth: usize,
) -> Result<(), PageMapError> {
    if depth > 8 {
        return Err(PageMapError::ChainBroken("chunk tree too deep".into()));
    }
    let node = PageMap::decode(bytes)?;
    if node.header.format_version != PAGE_MAP_FORMAT_VERSION
        || node.header.entry_id != root.entry_id
        || node.header.page_bytes != root.page_bytes
        || node.header.page_count != root.page_count
        || node.header.kind != root.kind
        || node.header.seq != root.seq
        || node.header.prev.is_some()
        || (!node.header.chunks.is_empty() && !node.rows.is_empty())
    {
        return Err(PageMapError::ChainBroken(
            "chunk header disagrees with root".into(),
        ));
    }
    apply(node.rows)?;
    let mut reads = reader.chunks(&node.header.chunks);
    for child in &node.header.chunks {
        if objects.insert(child.object_id, child.clone()).is_some() {
            return Err(PageMapError::ChainBroken("duplicate chunk or cycle".into()));
        }
        let child_bytes = reads.next().expect("one read per chunk")?;
        read_page_map_tree(&child_bytes, root, reader, objects, apply, depth + 1)?;
    }
    Ok(())
}

pub fn materialize_page_map(
    tip_ref: &ObjRef,
    fetch_map: &dyn Fn(&ObjRef) -> Result<Vec<u8>, PageMapError>,
) -> Result<MaterializedPageMap, PageMapError> {
    materialize_page_map_onto(tip_ref, fetch_map, None)
}

/// Materialise `tip_ref`, reusing `known` when it is an ancestor on the chain.
///
/// The walk from the tip toward the Base stops at the first `prev` whose object
/// id AND content digest equal `known.tip_ref`; the rows fetched on the way are
/// applied on top of `known.rows`. A day's Patch on top of the cached previous
/// head therefore costs one map object, not the whole chain back to the Base.
/// When the walk reaches a Base first (a new Base was emitted, or `known` is
/// not an ancestor at all), `known` is ignored and the result is exactly what
/// `materialize_page_map` returns. The chain rules (seq continuity, one entry,
/// one page size, walk length at most 31 counting the known part) and the
/// totality check are the same in both cases.
pub fn materialize_page_map_onto(
    tip_ref: &ObjRef,
    fetch_map: &dyn Fn(&ObjRef) -> Result<Vec<u8>, PageMapError>,
    known: Option<MaterializedPageMap>,
) -> Result<MaterializedPageMap, PageMapError> {
    materialize_page_map_with_reader(tip_ref, &SerialMapReader(fetch_map), known)
}

pub(crate) fn materialize_page_map_with_reader(
    tip_ref: &ObjRef,
    reader: &impl PageMapReader,
    mut known: Option<MaterializedPageMap>,
) -> Result<MaterializedPageMap, PageMapError> {
    let is_known = |reference: &ObjRef| {
        known.as_ref().is_some_and(|known| {
            known.tip_ref.object_id == reference.object_id
                && known.tip_ref.digest == reference.digest
        })
    };
    if is_known(tip_ref) {
        return Ok(known.take().expect("matched known map"));
    }
    let mut chain = Vec::new();
    let mut current_ref = tip_ref.clone();
    let mut visited = BTreeSet::new();
    let mut map_objects = BTreeMap::new();
    let mut anchored = false;

    loop {
        if !visited.insert(current_ref.object_id) {
            return Err(PageMapError::ChainBroken(
                "cycle detected in page map chain".to_string(),
            ));
        }
        map_objects.insert(current_ref.object_id, current_ref.clone());
        let bytes = reader.fetch(&current_ref)?;
        let map = PageMap::decode(&bytes)?;
        chain.push(map);
        if chain.len() > 31 {
            return Err(PageMapError::ChainBroken(
                "walk length exceeds 31".to_string(),
            ));
        }

        let latest = chain.last().unwrap();
        if latest.header.format_version != LEGACY_PAGE_MAP_FORMAT_VERSION
            && latest.header.format_version != PAGE_MAP_FORMAT_VERSION
        {
            return Err(PageMapError::UnsupportedFormatVersion(
                latest.header.format_version,
            ));
        }
        match latest.header.kind {
            PageMapKind::Base => {
                if latest.header.prev.is_some() || latest.header.seq != 0 {
                    return Err(PageMapError::ChainBroken(
                        "Base map must have prev == None and seq == 0".to_string(),
                    ));
                }
                break;
            }
            PageMapKind::Patch => {
                let Some(prev_ref) = &latest.header.prev else {
                    return Err(PageMapError::ChainBroken(
                        "Patch map must have prev != None".to_string(),
                    ));
                };
                if is_known(prev_ref) {
                    anchored = true;
                    break;
                }
                current_ref = prev_ref.clone();
            }
        }
    }

    let tip = &chain[0];
    for i in 0..chain.len() {
        let curr = &chain[i];
        if curr.header.entry_id != tip.header.entry_id {
            return Err(PageMapError::ChainBroken(format!(
                "entry_id mismatch: expected {}, got {}",
                tip.header.entry_id, curr.header.entry_id
            )));
        }
        if curr.header.page_bytes != tip.header.page_bytes {
            return Err(PageMapError::ChainBroken(format!(
                "page_bytes mismatch: expected {}, got {}",
                tip.header.page_bytes, curr.header.page_bytes
            )));
        }
        if i + 1 < chain.len() {
            let prev = &chain[i + 1];
            if Some(curr.header.seq) != prev.header.seq.checked_add(1) {
                return Err(PageMapError::ChainBroken(format!(
                    "seq discontinuity: curr {} != prev {} + 1",
                    curr.header.seq, prev.header.seq
                )));
            }
        }
    }

    if let Some(known) = known.as_ref().filter(|_| anchored) {
        let oldest = chain.last().expect("the walk fetched at least the tip");
        if oldest.header.entry_id != known.header.entry_id
            || oldest.header.page_bytes != known.header.page_bytes
            || Some(oldest.header.seq) != known.header.seq.checked_add(1)
        {
            return Err(PageMapError::ChainBroken(format!(
                "patch seq {} for {} does not continue the known map seq {} for {}",
                oldest.header.seq, oldest.header.entry_id, known.header.seq, known.header.entry_id
            )));
        }
        if chain.len() + known.header.seq as usize + 1 > 31 {
            return Err(PageMapError::ChainBroken(
                "walk length exceeds 31".to_string(),
            ));
        }
        for object in &known.map_objects {
            map_objects.insert(object.object_id, object.clone());
        }
    }

    let tip_header = tip.header.clone();
    let mut rows_map: BTreeMap<u32, PageMapRow> = known
        .take()
        .filter(|_| anchored)
        .map(|known| known.rows)
        .unwrap_or_default();
    // Oldest map first, so each newer map's rows override older ones. Rows are
    // applied leaf by leaf and inline rows are moved, so no second map-sized
    // row list is held; on any error the partial `rows_map` is dropped.
    for mut map in chain.into_iter().rev() {
        // Writers move every row of a chunked map into its leaves, so a root
        // with both would have one of the two sets silently ignored.
        if !map.header.chunks.is_empty() && !map.rows.is_empty() {
            return Err(PageMapError::ChainBroken(format!(
                "page map seq {} has both chunks and inline rows",
                map.header.seq
            )));
        }
        let seq = map.header.seq;
        let mut last = None;
        let mut apply = |rows| apply_map_rows(&mut rows_map, &mut last, seq, rows);
        if map.header.chunks.is_empty() {
            apply(std::mem::take(&mut map.rows))?;
            continue;
        }
        let mut reads = reader.chunks(&map.header.chunks);
        for chunk_ref in &map.header.chunks {
            map_objects.insert(chunk_ref.object_id, chunk_ref.clone());
            let chunk_bytes = reads.next().expect("one read per chunk")?;
            if map.header.format_version == LEGACY_PAGE_MAP_FORMAT_VERSION {
                apply(decode_page_map_rows(&chunk_bytes, &map.header.slabs)?)?;
            } else {
                read_page_map_tree(
                    &chunk_bytes,
                    &map.header,
                    reader,
                    &mut map_objects,
                    &mut apply,
                    0,
                )?;
            }
        }
    }

    let expected_count = tip_header.page_count as usize;
    if rows_map.len() != expected_count {
        return Err(PageMapError::Incomplete(format!(
            "page count mismatch: expected {}, got {}",
            expected_count,
            rows_map.len()
        )));
    }
    // A sorted map with exactly page_count distinct nonnegative indices and no
    // index beyond page_count is total; a second lookup per page adds no proof.
    if let Some((&max_idx, _)) = rows_map.iter().next_back() {
        if max_idx >= tip_header.page_count {
            return Err(PageMapError::Incomplete(format!(
                "stray high row at index {max_idx} >= page_count {}",
                tip_header.page_count
            )));
        }
    }

    Ok(MaterializedPageMap {
        tip_ref: tip_ref.clone(),
        header: tip_header,
        rows: rows_map,
        map_object_count: map_objects.len() as u64,
        map_objects: map_objects.into_values().collect(),
    })
}

#[derive(Debug, Clone, Default)]
pub struct RepackSelection {
    pub selected_slabs: BTreeSet<[u8; 16]>,
    /// Slabs added by the page-version age rule, after the `2C` selection.
    pub age_rule_slabs: usize,
    /// Live pages (rows) of selected slabs that leave their slot (dirty
    /// pages are not counted: they are written whatever the selection). A
    /// moved page lands in another head slot holding its digest when one
    /// survives, otherwise in its digest's slot in a new slab.
    pub moved_pages: usize,
    pub predicate_reached: bool,
    /// Slabs the new map names: survivors, slabs kept alive by a reused
    /// page, and the new slabs this capture writes.
    pub l_after_projected: usize,
    /// Objects this capture adds to the generation closure with this
    /// selection: every slab the new map names plus every page-map object on
    /// its chain, counted the way the generation closure gate counts them.
    pub projected_closure: u64,
    /// The same projection for the selection the ordinary repack rules alone
    /// make (the `2C` rule, the page-version age rule and the redundancy
    /// rule, in that order).
    pub unescalated_closure: u64,
    /// Whether the ordinary rules left the closure over its target, so cap
    /// escalation acted: it took a Base, repacked more slabs, or both.
    pub escalated: bool,
    /// Slabs selected only because of cap escalation.
    pub escalation_slabs: usize,
    /// Pages (rows) that name a new slab only because of cap escalation: live
    /// pages moved out of escalated slabs, plus changed pages that could have
    /// been reused from one of them. Pages that share one new slot each count.
    pub escalation_pages: usize,
    /// Whether the capture must emit a Base map rather than a Patch.
    pub is_base: bool,
    /// What the redundancy rule found and selected.
    pub redundancy: RedundancyEffect,
}

/// The redundancy rule's effect on one capture's plan (see
/// [`plan_repack_selection_with_age`]). Kept in memory and logged only; it is
/// not part of the journal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RedundancyEffect {
    /// Surviving head slabs whose live slots mostly hold content that
    /// another surviving slab also holds, or that repeats inside the slab.
    pub candidates: usize,
    /// Candidates the rule selected.
    pub slabs: usize,
    /// Projected closure with the slabs the `2C` and age rules selected.
    pub closure_before: u64,
    /// Projected closure once the rule's slabs are selected too; equal to
    /// `closure_before` when it selected none.
    pub closure_after: u64,
    /// The smallest closure any run of candidates reached, whether or not
    /// the rule fired; equal to `closure_before` when none shrank it.
    pub best_closure: u64,
    /// Objects the rule had to save to fire.
    pub minimum_saving: u64,
    /// Whether the rule selected its best run.
    pub fired: bool,
}

/// A superseded page version may remain in the newest backup for 14 days.
pub const PAGE_VERSION_MAX_AGE_MS: u64 = 14 * 24 * 60 * 60 * 1000;

/// Durable first observations of dead slab slots, and this capture's clock.
#[derive(Clone, Copy)]
pub struct PageVersionAge<'a> {
    pub death_times: &'a BTreeMap<[u8; 16], u64>,
    pub capture_time_ms: u64,
}

/// Slabs with unreferenced physical slots in a materialized head. Multiple
/// pages may reference the same offset, so row counts cannot measure death.
pub fn dead_page_slabs(map: &MaterializedPageMap) -> BTreeSet<[u8; 16]> {
    dead_slabs_from_rows(map.rows.values(), map.header.page_bytes)
}

fn dead_slabs_from_rows<'a>(
    rows: impl Iterator<Item = &'a PageMapRow>,
    page_bytes: u32,
) -> BTreeSet<[u8; 16]> {
    let mut slots: BTreeMap<[u8; 16], (u64, BTreeSet<u16>)> = BTreeMap::new();
    for row in rows {
        if let Some(slab) = &row.slab {
            slots
                .entry(slab.object_id)
                .or_insert_with(|| (slab.raw_len / u64::from(page_bytes), BTreeSet::new()))
                .1
                .insert(row.offset);
        }
    }
    slots
        .into_iter()
        .filter_map(|(id, (total, live))| ((live.len() as u64) < total).then_some(id))
        .collect()
}

/// Check the rows that name a slab this capture sealed, which no head row can
/// vouch for: every offset lies inside its slab, each slot carries one
/// digest, and every slot is named (a new slab is written only with slots
/// some page needs). A stale or misassigned stream slot would otherwise
/// surface only at restore.
fn check_new_slab_rows(
    rows: &[PageMapRow],
    sealed_slabs: &[SlabRef],
    page_size: usize,
) -> Result<(), DbCaptureError> {
    let slots: HashMap<[u8; 16], u64> = sealed_slabs
        .iter()
        .map(|slab| (slab.object_id, slab.raw_len / page_size as u64))
        .collect();
    let mut slot_digests: HashMap<([u8; 16], u16), [u8; 32]> = HashMap::new();
    for row in rows {
        let Some(slab) = &row.slab else { continue };
        let Some(&slab_slots) = slots.get(&slab.object_id) else {
            continue;
        };
        if u64::from(row.offset) >= slab_slots {
            return Err(DbCaptureError::InvariantViolation(format!(
                "page {} names slot {} of new slab {} with {slab_slots} slots",
                row.page_index,
                row.offset,
                hex(&slab.object_id)
            )));
        }
        let digest = slot_digests
            .entry((slab.object_id, row.offset))
            .or_insert(row.page_digest);
        if *digest != row.page_digest {
            return Err(DbCaptureError::InvariantViolation(format!(
                "slot {} of new slab {} is named with two digests",
                row.offset,
                hex(&slab.object_id)
            )));
        }
    }
    let mut named: HashMap<[u8; 16], u64> = HashMap::new();
    for (slab, _) in slot_digests.keys() {
        *named.entry(*slab).or_insert(0) += 1;
    }
    for (slab, slab_slots) in slots {
        let named = named.get(&slab).copied().unwrap_or(0);
        if named != slab_slots {
            return Err(DbCaptureError::InvariantViolation(format!(
                "new slab {} names {named} of its {slab_slots} slots",
                hex(&slab)
            )));
        }
    }
    Ok(())
}

/// What a PageDb entry of `page_count` pages is expected to take when every
/// page needs its own slot: `C = ceil(page_count / slab_pages)` new slabs named
/// by a Base map with no predecessor chain.
///
/// It is a guess for entries whose pages have not been read: pages that share
/// content take fewer slabs, and the map's object count is an estimate
/// ([`page_map_objects_estimate`]). It must not decide a refusal.
pub fn page_db_geometric_closure(page_count: u64, page_bytes: u32) -> u64 {
    page_count.div_ceil(slab_pages_for(page_bytes as usize) as u64)
        + 1
        + page_map_objects_estimate(page_count)
}

/// The closure of a PageDb entry once every page is rewritten: one slot per
/// distinct page digest, in page order, packed into full slabs and one short
/// tail, named by a Base map with no predecessor chain. `page_digests` are the
/// digests of the entry's pages in page order.
///
/// It is exact: a capture without a head emits exactly this, and cap
/// escalation reaches exactly this when it selects every slab.
pub fn page_db_content_minimum(entry_id: &str, page_digests: &[[u8; 32]], page_bytes: u32) -> u64 {
    #[cfg(test)]
    CONTENT_MINIMUM_CALLS.with(|count| count.set(count.get() + 1));
    let slab_pages = slab_pages_for(page_bytes as usize);
    let (slots, map_objects) = map_leaves::consolidated_layout(
        page_digests,
        slab_pages,
        LeafBudget::new(entry_id, page_bytes),
    );
    slots.div_ceil(slab_pages) as u64 + 1 + map_objects
}

#[cfg(test)]
thread_local! {
    static CONTENT_MINIMUM_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A floor of [`page_db_content_minimum`] that needs no page read: a Base map
/// and, when the entry has any page, at least one slab.
fn page_db_closure_floor(page_count: u64, budget: LeafBudget) -> u64 {
    u64::from(page_count > 0) + 1 + budget.least_objects(page_count)
}

/// Rows of the head that stay in their own slab when no slab is selected:
/// pages below `new_page_count` whose digest did not change, counted per slab.
/// The capture and its closure model both derive head reuse from this, so the
/// two always rank head slabs the same way.
fn surviving_head_rows(
    head: &MaterializedPageMap,
    dirty_indices: &BTreeSet<u32>,
    new_page_count: u32,
) -> BTreeMap<[u8; 16], usize> {
    let mut live_after: BTreeMap<[u8; 16], usize> = BTreeMap::new();
    for (&idx, row) in head.rows.range(..new_page_count) {
        if dirty_indices.contains(&idx) {
            continue;
        }
        if let Some(slab) = &row.slab {
            *live_after.entry(slab.object_id).or_insert(0) += 1;
        }
    }
    live_after
}

/// Every head slot holding each digest, one per slab, best first: the holder
/// inventory both the closure model and the capture resolve pages against.
///
/// A page whose own slot is not kept (it changed, or its slab is repacked)
/// takes the first holder whose slab is not selected. Slabs that keep pages
/// of their own come first, the densest (most surviving rows) first, so the
/// page lands in a slab the new map names anyway rather than reviving a slab
/// whose own pages are all gone. Ties keep head page order, and within a slab
/// the first row in page order supplies the offset.
///
/// The holders sit in one flat vector sorted by digest, so the holders of a
/// digest are one contiguous run found by binary search. A head of millions
/// of mostly distinct pages then costs one record per distinct (digest, slab)
/// pair, with no allocation per digest and no hash table over every page.
/// The planner and the capture share one inventory, built once per capture.
struct HeadSlotHolders {
    /// Surviving rows per slab ([`surviving_head_rows`]): the density the
    /// holders of each digest are ranked by.
    live_after: BTreeMap<[u8; 16], usize>,
    /// Sorted by digest; within a digest, best first.
    holders: Vec<SlotHolder>,
}

struct SlotHolder {
    digest: [u8; 32],
    slab: Arc<SlabRef>,
    /// Page index of the first head row naming this digest in this slab.
    /// Equally dense slabs keep the order of these pages.
    first_page: u32,
    /// Offset of that first row.
    offset: u16,
}

impl HeadSlotHolders {
    fn new(head: &MaterializedPageMap, dirty_indices: &BTreeSet<u32>, new_page_count: u32) -> Self {
        let live_after = surviving_head_rows(head, dirty_indices, new_page_count);
        let mut holders = Vec::with_capacity(head.rows.len());
        for (&page, row) in &head.rows {
            if let Some(slab) = &row.slab {
                holders.push(SlotHolder {
                    digest: row.page_digest,
                    slab: Arc::clone(slab),
                    first_page: page,
                    offset: row.offset,
                });
            }
        }
        // Rows naming one digest in one slab end up adjacent, earliest page
        // first, so keeping the first of each pair keeps the row whose offset
        // the capture uses. Duplicates can only occur within one digest's
        // run, so no set over all pairs is needed. Page indexes are distinct,
        // so the unstable sort has no ties to reorder.
        holders.sort_unstable_by(|a, b| {
            a.digest
                .cmp(&b.digest)
                .then_with(|| a.slab.object_id.cmp(&b.slab.object_id))
                .then(a.first_page.cmp(&b.first_page))
        });
        holders.dedup_by(|later, earlier| {
            later.digest == earlier.digest && later.slab.object_id == earlier.slab.object_id
        });
        if holders.len() < holders.capacity() / 2 {
            holders.shrink_to_fit();
        }
        // Rank each digest's holders: densest slab first, then head page order.
        let mut start = 0;
        while start < holders.len() {
            let digest = holders[start].digest;
            let run = holders[start..]
                .iter()
                .take_while(|holder| holder.digest == digest)
                .count();
            if run > 1 {
                holders[start..start + run].sort_unstable_by_key(|holder| {
                    (
                        Reverse(live_after.get(&holder.slab.object_id).copied().unwrap_or(0)),
                        holder.first_page,
                    )
                });
            }
            start += run;
        }
        HeadSlotHolders {
            live_after,
            holders,
        }
    }

    /// Positions in `holders` of the head slots holding `digest`, best first;
    /// empty when the head holds no slot with it.
    fn range_of(&self, digest: &[u8; 32]) -> std::ops::Range<usize> {
        let start = self
            .holders
            .partition_point(|holder| holder.digest < *digest);
        let run = self.holders[start..].partition_point(|holder| holder.digest == *digest);
        start..start + run
    }

    /// The slab of the `chosen`-th holder in `candidates`, if there is one.
    fn candidate(&self, candidates: &std::ops::Range<usize>, chosen: usize) -> Option<[u8; 16]> {
        let position = candidates.start + chosen;
        (position < candidates.end).then(|| self.holders[position].slab.object_id)
    }

    /// The head slot a page with `digest` reuses when it leaves its own slot:
    /// the best holder whose slab is not selected.
    fn first_unselected(
        &self,
        digest: &[u8; 32],
        selected: &BTreeSet<[u8; 16]>,
    ) -> Option<(Arc<SlabRef>, u16)> {
        self.holders[self.range_of(digest)]
            .iter()
            .find(|holder| !selected.contains(&holder.slab.object_id))
            .map(|holder| (Arc::clone(&holder.slab), holder.offset))
    }
}

/// The holder inventory as a map from digest to holders, built row by row.
/// Tests compare [`HeadSlotHolders`] against it: same holders, same order,
/// same offsets and the same shared slab references.
#[cfg(test)]
fn head_slot_holders(
    head: &MaterializedPageMap,
    live_after: &BTreeMap<[u8; 16], usize>,
) -> HashMap<[u8; 32], Vec<(Arc<SlabRef>, u16)>> {
    let mut holders: HashMap<[u8; 32], Vec<(Arc<SlabRef>, u16)>> = HashMap::new();
    let mut seen: HashSet<([u8; 32], [u8; 16])> = HashSet::new();
    for row in head.rows.values() {
        if let Some(slab) = &row.slab {
            if seen.insert((row.page_digest, slab.object_id)) {
                holders
                    .entry(row.page_digest)
                    .or_default()
                    .push((Arc::clone(slab), row.offset));
            }
        }
    }
    for slabs in holders.values_mut() {
        if slabs.len() > 1 {
            // A stable sort keeps head page order among equally dense slabs.
            slabs.sort_by_key(|(slab, _)| {
                std::cmp::Reverse(live_after.get(&slab.object_id).copied().unwrap_or(0))
            });
        }
    }
    holders
}

/// The pages of a capture that share one digest and are written somewhere
/// other than their own head slot (changed pages, and pages moved out of a
/// selected slab), and the head slabs that hold that digest, best first (see
/// [`HeadSlotHolders`]).
#[derive(Clone)]
struct DigestGroup {
    pages: usize,
    /// Where the digest's holders sit in the shared [`HeadSlotHolders`].
    candidates: std::ops::Range<usize>,
    /// Index of the candidate currently chosen, counted from the start of
    /// `candidates`; `candidates.len()` when every candidate is selected and
    /// the digest takes one slot in a new slab.
    chosen: usize,
}

/// Count of what one PageDb capture adds to the generation closure, maintained
/// while slabs are added to the repack selection.
///
/// Slabs are counted exactly after every selection. Map objects are not: how
/// many rows a leaf holds depends on which slabs its rows name, so an exact
/// count takes a walk over every page of the database. The model walks only
/// when asked ([`Self::count_map_objects`]) and moves on from the last count by
/// estimate, so the rules may steer by a projection at any time, but one that
/// is reported or checked against a hard limit must follow a count.
///
/// It mirrors the capture step for step. A non-dirty page stays in its slab
/// unless the slab is selected. Every other page (dirty, or moved out of a
/// selected slab) takes the first unselected head slab holding its digest,
/// otherwise its digest's one slot in the new slabs; the new slots are cut
/// into full slabs plus one short tail. A slab whose every old page changed
/// can still be named again through a reused page, so it is counted
/// ("revived") while any page chooses it.
///
/// Pages are accounted once per digest group: adding pages to a group adds
/// them to its current choice, and a group is re-chosen only when the slab it
/// chose is selected. New slots are counted per group, not per page.
///
/// Selecting a slab cannot be undone, so a rule that wants to try a selection
/// before committing to it runs it on a clone: the model is deterministic, so
/// replaying the same selections on the original reaches the same state.
#[derive(Clone)]
struct CaptureClosureModel<'a> {
    head: &'a MaterializedPageMap,
    slab_pages: usize,
    new_page_count: usize,
    page_bytes_changed: bool,
    /// Surviving rows per slab (rows, not slots).
    live_after: BTreeMap<[u8; 16], usize>,
    /// Distinct offsets the surviving rows of each slab name: the slab's live
    /// slots. Many rows can share one slot, so this is what a slab's
    /// occupancy is measured in.
    live_slots: HashMap<[u8; 16], usize>,
    /// The surviving rows of each slab grouped by digest, so selecting a slab
    /// moves its pages without rescanning the head.
    survivor_digests: HashMap<[u8; 16], Vec<([u8; 32], usize)>>,
    /// Head slabs holding each digest, in the order the capture prefers them.
    /// Shared, not owned, so a trial clone of the model does not copy it.
    holders: &'a HeadSlotHolders,
    dirty: usize,
    tombstones: usize,
    groups: Vec<DigestGroup>,
    group_of: HashMap<[u8; 32], usize>,
    choosers: HashMap<[u8; 16], Vec<usize>>,
    chosen_pages: HashMap<[u8; 16], usize>,
    /// Slots the new slabs hold: one per digest group with no unselected
    /// head holder (plus, without swept digests, one per dirty page).
    stream_slots: usize,
    /// Pages (rows) that name a slot in a new slab.
    stream_pages: usize,
    /// Chosen slabs with no surviving page of their own.
    revived: usize,
    selected: BTreeSet<[u8; 16]>,
    survivors: usize,
    /// Rows that leave their head slot without changing: the surviving rows
    /// of selected slabs, plus any unchanged page the head names no slab for.
    moved: usize,
    /// Set when the redundancy rule selected slabs, or cap escalation chose
    /// to drop the predecessor maps: the capture then emits a Base whatever
    /// the other Base conditions say.
    force_base: bool,
    dirty_indices: &'a BTreeSet<u32>,
    page_digests: Option<&'a [[u8; 32]]>,
    leaf_budget: LeafBudget,
    map_cost: MapCost,
}

/// The map objects a capture seals besides the root, as last counted.
#[derive(Debug, Clone, Copy)]
struct MapCost {
    /// Objects of a Base map. Selecting more slabs packs rows into fewer
    /// slabs, so this hardly changes with the selection, and mostly shrinks.
    base: u64,
    /// Rows of the Patch when it was counted, and its objects.
    patch_rows: usize,
    patch: u64,
    /// How many slabs were selected at the count. Slabs are never unselected,
    /// so an equal number means the same selection. `None` before the first
    /// count, when the figures are estimates from row counts alone.
    counted_at: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
struct ClosureProjection {
    slabs: usize,
    map_objects: u64,
    /// Pages (rows) that name a slot in a new slab.
    stream_pages: usize,
    is_base: bool,
}

impl ClosureProjection {
    fn total(&self) -> u64 {
        self.slabs as u64 + self.map_objects
    }
}

impl<'a> CaptureClosureModel<'a> {
    /// `holders` must be built from the same head, dirty pages and page
    /// count, so the model ranks holders exactly as the capture resolves them.
    #[allow(clippy::too_many_arguments)]
    fn new(
        head: &'a MaterializedPageMap,
        holders: &'a HeadSlotHolders,
        dirty_indices: &'a BTreeSet<u32>,
        page_digests: Option<&'a [[u8; 32]]>,
        new_page_count: u32,
        page_bytes: u32,
        slab_pages: usize,
        leaf_budget: LeafBudget,
    ) -> Self {
        let live_after = holders.live_after.clone();
        debug_assert_eq!(
            live_after,
            surviving_head_rows(head, dirty_indices, new_page_count)
        );
        let mut survivor_counts: HashMap<([u8; 16], [u8; 32]), usize> = HashMap::new();
        // One bit per offset of each slab named by a surviving row.
        let mut slot_bits: HashMap<[u8; 16], Vec<u64>> = HashMap::new();
        let mut orphans: Vec<[u8; 32]> = Vec::new();
        let mut tombstones = 0;
        for (&idx, row) in &head.rows {
            if idx >= new_page_count {
                // The emitted Patch carries a tombstone only for a row that
                // names a slab.
                tombstones += usize::from(row.slab.is_some());
                continue;
            }
            if dirty_indices.contains(&idx) {
                continue;
            }
            match &row.slab {
                Some(slab) => {
                    *survivor_counts
                        .entry((slab.object_id, row.page_digest))
                        .or_insert(0) += 1;
                    let bits = slot_bits.entry(slab.object_id).or_default();
                    let word = usize::from(row.offset) / 64;
                    if bits.len() <= word {
                        bits.resize(word + 1, 0);
                    }
                    bits[word] |= 1 << (row.offset % 64);
                }
                // An unchanged page the head names no slab for cannot stay
                // where it is; the capture resolves it like a moved page.
                None => orphans.push(row.page_digest),
            }
        }
        let mut survivor_digests: HashMap<[u8; 16], Vec<([u8; 32], usize)>> = HashMap::new();
        for ((slab, digest), rows) in survivor_counts {
            survivor_digests
                .entry(slab)
                .or_default()
                .push((digest, rows));
        }
        let mut model = CaptureClosureModel {
            head,
            slab_pages,
            new_page_count: new_page_count as usize,
            page_bytes_changed: head.header.page_bytes != page_bytes,
            survivors: live_after.len(),
            live_after,
            live_slots: slot_bits
                .into_iter()
                .map(|(slab, bits)| {
                    let slots = bits.iter().map(|word| word.count_ones() as usize).sum();
                    (slab, slots)
                })
                .collect(),
            survivor_digests,
            holders,
            dirty: dirty_indices.len(),
            tombstones,
            groups: Vec::new(),
            group_of: HashMap::new(),
            choosers: HashMap::new(),
            chosen_pages: HashMap::new(),
            stream_slots: 0,
            stream_pages: 0,
            revived: 0,
            selected: BTreeSet::new(),
            moved: 0,
            force_base: false,
            dirty_indices,
            page_digests,
            leaf_budget,
            map_cost: MapCost {
                base: page_map_objects_estimate(u64::from(new_page_count)),
                patch_rows: 0,
                patch: 0,
                counted_at: None,
            },
        };
        for digest in orphans {
            model.moved += 1;
            model.add_pages(digest, 1);
        }
        match page_digests {
            Some(page_digests) => {
                for &idx in dirty_indices {
                    model.add_pages(page_digests[idx as usize], 1);
                }
            }
            // Without the swept digests no reuse among dirty pages can be
            // predicted, so each dirty page is counted as its own new slot
            // (an estimate from above for slots; a reuse that would revive a
            // head slab is not foreseen). Moved pages are still grouped:
            // their digests are the head's.
            None => {
                model.stream_slots += model.dirty;
                model.stream_pages += model.dirty;
            }
        }
        model
    }

    /// Add `pages` pages with `digest` to its group: onto the group's current
    /// choice when the group exists, otherwise into a new group, which then
    /// makes its first choice.
    fn add_pages(&mut self, digest: [u8; 32], pages: usize) {
        if let Some(&group) = self.group_of.get(&digest) {
            let entry = &mut self.groups[group];
            entry.pages += pages;
            match self.holders.candidate(&entry.candidates, entry.chosen) {
                Some(slab) => {
                    *self
                        .chosen_pages
                        .get_mut(&slab)
                        .expect("a group's chosen slab has its pages counted") += pages;
                }
                None => self.stream_pages += pages,
            }
            return;
        }
        let group = self.groups.len();
        self.groups.push(DigestGroup {
            pages,
            candidates: self.holders.range_of(&digest),
            chosen: 0,
        });
        self.group_of.insert(digest, group);
        self.choose(group);
    }

    /// Point `group` at its first unselected candidate, or give its digest a
    /// slot in the new slabs when there is none. Called once when the group
    /// is created and again only after the slab it chose is selected, so each
    /// group is counted in exactly one place.
    fn choose(&mut self, group: usize) {
        let holders = self.holders;
        let entry = &mut self.groups[group];
        while holders
            .candidate(&entry.candidates, entry.chosen)
            .is_some_and(|slab| self.selected.contains(&slab))
        {
            entry.chosen += 1;
        }
        let pages = entry.pages;
        let Some(slab) = holders.candidate(&entry.candidates, entry.chosen) else {
            self.stream_slots += 1;
            self.stream_pages += pages;
            return;
        };
        let chosen = self.chosen_pages.entry(slab).or_insert(0);
        if *chosen == 0 && !self.live_after.contains_key(&slab) {
            self.revived += 1;
        }
        *chosen += pages;
        self.choosers.entry(slab).or_default().push(group);
    }

    fn select(&mut self, slab: [u8; 16]) {
        if !self.selected.insert(slab) {
            return;
        }
        if let Some(&live) = self.live_after.get(&slab) {
            self.survivors -= 1;
            self.moved += live;
        }
        if self.chosen_pages.remove(&slab).is_some() && !self.live_after.contains_key(&slab) {
            self.revived -= 1;
        }
        // Re-choose the groups that chose this slab before adding the moved
        // pages, so a moved page whose digest group chose this slab follows
        // the group to its next choice.
        for group in self.choosers.remove(&slab).unwrap_or_default() {
            self.choose(group);
        }
        for (digest, rows) in self.survivor_digests.remove(&slab).unwrap_or_default() {
            self.add_pages(digest, rows);
        }
    }

    /// Rows the new map carries: every page for a Base; for a Patch, every
    /// dirty page, every moved page, and a tombstone per page past the end.
    /// These are rows, not slots: pages that share one slot still each carry
    /// a row.
    fn changed_rows(&self) -> usize {
        self.dirty + self.moved + self.tombstones
    }

    /// The capture's own Base rule, which counts dirty pages only. A capture
    /// that repacks (any rule selected a slab, or escalation fired) also
    /// takes a Base when its changed rows (dirty plus moved) reach half the
    /// file: a Patch that rewrites most rows costs as many map objects as a
    /// Base and keeps the whole predecessor chain in the closure as well.
    /// This matters for any rule, because one slot can carry millions of
    /// rows: repacking the slab that holds it moves them all.
    ///
    /// `force_base` takes a Base below that share. The redundancy rule sets it
    /// whenever it fires. Cap escalation sets it when dropping the predecessor
    /// maps is the cheaper way to fit the target (see [`escalate`]).
    fn is_base(&self, escalated: bool) -> bool {
        self.head.header.seq >= 30
            || self.dirty >= self.new_page_count / 2
            || self.page_bytes_changed
            || self.force_base
            || ((escalated || !self.selected.is_empty())
                && self.changed_rows() >= self.new_page_count / 2)
    }

    fn project(&self, escalated: bool) -> ClosureProjection {
        self.project_as(self.is_base(escalated))
    }

    /// The projection for a capture that emits a Base when `is_base` is set
    /// and a Patch otherwise. Its slabs are exact, and so are its map objects
    /// when [`Self::count_map_objects`] ran since the last selection.
    fn project_as(&self, is_base: bool) -> ClosureProjection {
        let changed_rows = self.changed_rows();
        let map_objects = if is_base {
            1 + self.map_cost.base
        } else if changed_rows == 0 {
            // A Patch with no row would repeat the head, so the capture names
            // the head map itself and adds no root.
            self.head.map_object_count
        } else {
            let estimate = |rows: usize| page_map_objects_estimate(rows as u64);
            let grown = estimate(changed_rows).saturating_sub(estimate(self.map_cost.patch_rows));
            1 + self.head.map_object_count + self.map_cost.patch + grown
        };
        ClosureProjection {
            slabs: self.survivors + self.revived + self.stream_slots.div_ceil(self.slab_pages),
            map_objects,
            stream_pages: self.stream_pages,
            is_base,
        }
    }

    /// Count the map objects of the current selection exactly, for a Base and
    /// for a Patch, by packing the rows the capture would emit.
    ///
    /// Every page is assigned the way the capture assigns it: its own head
    /// slot if it keeps one, otherwise what its digest group chose, where a
    /// group without a head slot takes the next new slot when its first page
    /// is met. Does nothing if this selection is already counted, or without
    /// the swept digests, which leave the assignment unknown.
    fn count_map_objects(&mut self) {
        let Some(page_digests) = self.page_digests else {
            return;
        };
        if self.map_cost.counted_at == Some(self.selected.len()) {
            return;
        }
        let mut base = LeafPacker::new(self.leaf_budget);
        let mut patch = LeafPacker::new(self.leaf_budget);
        let mut numbers = SlabNumbers::default();
        // By slab number: whether the slab is selected for repacking.
        let mut repacked: Vec<bool> = Vec::new();
        // By digest group: the new slot its pages share, once assigned.
        let mut new_slot: Vec<Option<u32>> = vec![None; self.groups.len()];
        // The numbers of the new slabs, in the order the capture fills them.
        let mut new_slabs: Vec<u32> = Vec::new();
        let mut slots = 0u32;
        let mut patch_rows = 0;
        let mut dirty = self.dirty_indices.iter().peekable();
        let mut head_rows = self.head.rows.iter().peekable();
        for index in 0..self.new_page_count as u32 {
            let changed = dirty.next_if(|&&page| page == index).is_some();
            let row = head_rows.next_if(|&(&page, _)| page == index);
            let own = row
                .filter(|_| !changed)
                .and_then(|(_, row)| row.slab.as_ref());
            if let Some(slab) = own {
                let (number, assigned) = numbers.of(&slab.object_id);
                if assigned {
                    repacked.push(self.selected.contains(&slab.object_id));
                }
                if !repacked[number as usize] {
                    base.push(Some(number));
                    continue;
                }
            }
            let group = self.group_of[&page_digests[index as usize]];
            let entry = &self.groups[group];
            let number = match self.holders.candidate(&entry.candidates, entry.chosen) {
                Some(slab) => {
                    let (number, assigned) = numbers.of(&slab);
                    if assigned {
                        repacked.push(false);
                    }
                    number
                }
                None => {
                    let slot = *new_slot[group].get_or_insert_with(|| {
                        slots += 1;
                        slots - 1
                    });
                    let slab = slot as usize / self.slab_pages;
                    if slab == new_slabs.len() {
                        new_slabs.push(numbers.unsealed());
                        repacked.push(false);
                    }
                    new_slabs[slab]
                }
            };
            base.push(Some(number));
            patch.push(Some(number));
            patch_rows += 1;
        }
        // Pages past the new end: a Patch retires those that name a slab.
        for (_, row) in head_rows {
            if row.slab.is_some() {
                patch.push(None);
                patch_rows += 1;
            }
        }
        debug_assert_eq!(patch_rows, self.changed_rows());
        self.map_cost = MapCost {
            base: base.objects(),
            patch_rows,
            patch: patch.objects(),
            counted_at: Some(self.selected.len()),
        };
    }
}

/// Choose the slabs one capture repacks.
///
/// First the `2C` rule, then the page-version age rule, then the redundancy
/// rule (see [`plan_repack_selection_with_age`] for the last two).
///
/// The `2C` rule counts slots, not rows, because one slot can carry many
/// rows. `C` is the fewest slabs the capture's content needs (one slot per
/// distinct page digest), and a slab is under half when its surviving rows
/// name fewer than half a full slab of distinct slots. While more than `2C`
/// slabs survive, under-half slabs are tried emptiest first, and the rule
/// keeps the shortest run of them after which the projection names fewer
/// slabs than survive now and a closure no larger than with no selection.
/// When no run does both, it selects nothing.
///
/// Then cap escalation, only when `closure_target` is given and the
/// projected closure exceeds it. It can shrink the closure in two ways: emit
/// a Base, which drops every predecessor map and moves no page, or repack
/// more slabs, which copies their live pages. It takes whichever mix uploads
/// less (see [`escalate`]). With everything selected the projection is
/// [`page_db_content_minimum`]; the caller checks a projection still over
/// target against its hard limit and refuses the capture above it.
///
/// `page_digests` are the swept digests of the capture, indexed by page; with
/// them the projection is exact, because it resolves every changed and moved
/// page the way the capture will (own slot, head holder, then one new slot per
/// distinct digest). Without them each dirty page is counted as its own new
/// slot, `C` counts one slot per page, and the map objects are estimated.
pub fn plan_repack_selection(
    head_map: &MaterializedPageMap,
    dirty_indices: &BTreeSet<u32>,
    page_digests: Option<&[[u8; 32]]>,
    new_page_count: u32,
    page_bytes: u32,
    slab_pages: usize,
    closure_target: Option<u64>,
) -> RepackSelection {
    plan_repack_selection_with_age(
        head_map,
        dirty_indices,
        page_digests,
        new_page_count,
        page_bytes,
        slab_pages,
        closure_target,
        PageVersionAge {
            death_times: &BTreeMap::new(),
            capture_time_ms: 0,
        },
    )
}

/// The ordinary repack planner plus a deterministic page-version age rule and
/// the redundancy rule. Missing death times never trigger age repacking; the
/// store starts their observation window when it records the capture's new
/// head.
///
/// The redundancy rule sheds head slabs whose slots mostly hold content kept
/// elsewhere. A writer that gave every page its own slot left slabs full of
/// copies of one page (the zero page above all); every slot is referenced, so
/// neither the `2C` rule nor the age rule ever frees them. See
/// [`select_redundant_slabs`].
#[allow(clippy::too_many_arguments)]
pub fn plan_repack_selection_with_age(
    head_map: &MaterializedPageMap,
    dirty_indices: &BTreeSet<u32>,
    page_digests: Option<&[[u8; 32]]>,
    new_page_count: u32,
    page_bytes: u32,
    slab_pages: usize,
    closure_target: Option<u64>,
    age: PageVersionAge<'_>,
) -> RepackSelection {
    let holders = HeadSlotHolders::new(head_map, dirty_indices, new_page_count);
    plan_repack_selection_with_holders(
        head_map,
        &holders,
        dirty_indices,
        page_digests,
        new_page_count,
        page_bytes,
        slab_pages,
        closure_target.map(|target| PageDbClosureCap {
            target,
            limit: u64::MAX,
        }),
        age,
        LeafBudget::new(&head_map.header.entry_id, page_bytes),
    )
}

/// [`plan_repack_selection_with_age`] over a holder inventory the caller
/// built from the same head, dirty pages and page count, so a capture can
/// keep the one inventory for resolving its pages afterwards.
#[allow(clippy::too_many_arguments)]
fn plan_repack_selection_with_holders(
    head_map: &MaterializedPageMap,
    holders: &HeadSlotHolders,
    dirty_indices: &BTreeSet<u32>,
    page_digests: Option<&[[u8; 32]]>,
    new_page_count: u32,
    page_bytes: u32,
    slab_pages: usize,
    cap: Option<PageDbClosureCap>,
    age: PageVersionAge<'_>,
    leaf_budget: LeafBudget,
) -> RepackSelection {
    let mut model = CaptureClosureModel::new(
        head_map,
        holders,
        dirty_indices,
        page_digests,
        new_page_count,
        page_bytes,
        slab_pages,
        leaf_budget,
    );

    let predicate_reached = select_two_c(&mut model, page_digests);

    // Reuse can only reference slots already live in the head, so a dead
    // head slot cannot revive during this capture. Exclude every expired
    // dead slab, even one with no projected survivors: cap escalation can
    // otherwise revive it as a fallback reuse candidate later. Excluding a
    // slab with no surviving rows costs no additional live-page copies.
    let before_age = model.selected.len();
    if !age.death_times.is_empty() {
        for slab in dead_page_slabs(head_map) {
            if age.death_times.get(&slab).is_some_and(|&death| {
                age.capture_time_ms
                    .checked_sub(death)
                    .is_some_and(|elapsed| elapsed >= PAGE_VERSION_MAX_AGE_MS)
            }) {
                model.select(slab);
            }
        }
    }
    let age_rule_slabs = model.selected.len() - before_age;

    let redundancy = select_redundant_slabs(&mut model);

    model.count_map_objects();
    let unescalated = model.project(false);
    let rule_slabs = model.selected.len();
    let mut escalated = false;
    if let Some(cap) = cap.filter(|cap| unescalated.total() > cap.target) {
        escalated = true;
        escalate_to_cap(&mut model, cap, page_bytes);
    }

    let projection = model.project(escalated);
    RepackSelection {
        age_rule_slabs,
        escalation_slabs: model.selected.len() - rule_slabs,
        // Rows, not slots: the pages escalation sent to new slabs.
        escalation_pages: projection.stream_pages - unescalated.stream_pages,
        selected_slabs: model.selected,
        moved_pages: model.moved,
        predicate_reached,
        l_after_projected: projection.slabs,
        projected_closure: projection.total(),
        unescalated_closure: unescalated.total(),
        escalated,
        is_base: projection.is_base,
        redundancy,
    }
}

/// The order cap escalation repacks slabs in: surviving slabs, cheapest
/// first, then slabs named only through reuse. The order depends only on the
/// model's state, so a Base and a Patch walk the same one.
struct EscalationOrder {
    survivors: std::vec::IntoIter<[u8; 16]>,
}

impl EscalationOrder {
    fn new(model: &CaptureClosureModel<'_>) -> Self {
        // Each surviving slab costs its live pages plus any changed pages
        // that would have been reused from it.
        let mut survivors: Vec<(usize, [u8; 16])> = model
            .live_after
            .iter()
            .filter(|(slab, _)| !model.selected.contains(*slab))
            .map(|(&slab, &live)| {
                (
                    live + model.chosen_pages.get(&slab).copied().unwrap_or(0),
                    slab,
                )
            })
            .collect();
        survivors.sort_unstable();
        let survivors: Vec<[u8; 16]> = survivors.into_iter().map(|(_, slab)| slab).collect();
        EscalationOrder {
            survivors: survivors.into_iter(),
        }
    }

    /// Select the next slab; false when none is left.
    fn select_next(&mut self, model: &mut CaptureClosureModel<'_>) -> bool {
        let next = self.survivors.next().or_else(|| {
            // Excluding a slab named only through reuse sends its pages to
            // their next candidate, which may revive another slab. The
            // cheapest is therefore looked up afresh at every step: a static
            // order could repack a slab that has become expensive.
            model
                .chosen_pages
                .iter()
                .filter(|(slab, _)| !model.live_after.contains_key(*slab))
                .min_by_key(|(slab, pages)| (**pages, **slab))
                .map(|(slab, _)| *slab)
        });
        let Some(next) = next else { return false };
        model.select(next);
        true
    }
}

/// How many times escalation may correct its estimate of the map objects
/// before it stops trying to save uploads and repacks everything.
const ESCALATION_ROUNDS: usize = 4;

/// Escalate towards `cap.target`, and leave the map objects counted exactly.
///
/// [`escalate`] steers by an estimate of the map objects, so the closure it
/// ends with can miss the target by a few objects. That is fine for the
/// target, which only shares out spare room. The limit is hard, and a capture
/// over it is refused. So while the exact count is over the limit, escalation
/// goes on from that count, and finally selects every slab: a capture is then
/// refused only if its content minimum does not fit.
fn escalate_to_cap(model: &mut CaptureClosureModel<'_>, cap: PageDbClosureCap, page_bytes: u32) {
    for _ in 0..ESCALATION_ROUNDS {
        let anything_left = escalate(model, cap.target, page_bytes);
        model.count_map_objects();
        if !anything_left || model.project(true).total() <= cap.limit {
            return;
        }
    }
    let mut order = EscalationOrder::new(model);
    while order.select_next(model) {}
    model.force_base = true;
    model.count_map_objects();
}

/// Bring the projected closure down to `target` for the fewest uploaded bytes.
/// Returns false when every slab is selected and the target is still missed.
///
/// Two plans can do it, and both repack slabs in the same order
/// ([`EscalationOrder`]):
/// - the Base plan drops every predecessor map from the closure and repacks
///   slabs only while that is not enough. It uploads a whole new page map,
///   [`PAGE_MAP_ROW_BYTES`] per page of the database, plus the pages it moves;
/// - the Patch plan keeps the chain and only repacks. It uploads the pages it
///   moves.
///
/// A 4 KiB page costs some seventy times its map row, so for an entry with a
/// long chain the Base is usually cheaper by far. The Patch wins when the entry is
/// only a few nearly empty slabs over; a tie goes to it, because it leaves the
/// published maps in use. The changed pages and their rows are uploaded by
/// both plans and left out of the comparison.
///
/// Both plans are walked together. If the Patch fits no later than the Base,
/// it has moved no more pages and needs no new map, so it wins. Otherwise,
/// from the point where the Base fits, the Patch may still move as many bytes
/// as the Base map takes. That trial runs on a clone, the only one alive, and
/// ends when the bytes are spent or the moved rows make the Patch a Base by
/// themselves.
///
/// When the capture is a Base whatever escalation does, the two plans are one
/// and the walk stops where it fits. When nothing fits, every slab is
/// selected, and the projection is [`page_db_content_minimum`].
fn escalate(model: &mut CaptureClosureModel<'_>, target: u64, page_bytes: u32) -> bool {
    let mut order = EscalationOrder::new(model);
    loop {
        if model.project(true).total() <= target {
            return true;
        }
        if model.project_as(true).total() <= target {
            break;
        }
        if !order.select_next(model) {
            model.force_base = true;
            return false;
        }
    }

    let base_map_bytes = model.new_page_count as u64 * PAGE_MAP_ROW_BYTES as u64;
    let mut patch = model.clone();
    while order.select_next(&mut patch) {
        let extra_pages = (patch.stream_pages - model.stream_pages) as u64;
        let extra_bytes = extra_pages * u64::from(page_bytes);
        let projection = patch.project(true);
        if projection.is_base || extra_bytes > base_map_bytes {
            break;
        }
        if projection.total() <= target {
            *model = patch;
            return true;
        }
        if extra_bytes == base_map_bytes {
            break;
        }
    }
    model.force_base = true;
    true
}

/// The `2C` rule, counted in slots. Returns whether it fired.
///
/// Progress proof. Let `l` be the slabs that survive before any selection.
/// The rule tries the under-half slabs in one fixed order on a clone of the
/// model and keeps the shortest run whose projection names fewer than `l`
/// slabs (survivors, revived slabs and new slabs together) and a closure no
/// larger than the projection with nothing selected; when no run does both,
/// it keeps none. Therefore:
/// - it terminates: each under-half slab is tried at most once;
/// - it does not grow the closure beyond the error of the map estimate: the
///   projection with nothing selected is exact, and a run changes only the
///   estimated map objects and the exactly counted slabs;
/// - it makes progress: when it fires, the capture names at most `l - 1`
///   slabs, and those are what the next capture finds surviving. Without new
///   fragmentation the rule can fire only until at most `2C` slabs survive
///   or no run of under-half slabs can shrink the count.
fn select_two_c(model: &mut CaptureClosureModel<'_>, page_digests: Option<&[[u8; 32]]>) -> bool {
    let slab_pages = model.slab_pages;
    let l = model.live_after.len();
    // `C` is at most one slot per page, so the distinct count is needed only
    // when that bound does not already decide.
    let fires = l > 2 * model.new_page_count.div_ceil(slab_pages)
        || page_digests.is_some_and(|digests| {
            let distinct = digests.iter().collect::<HashSet<_>>().len();
            l > 2 * distinct.div_ceil(slab_pages)
        });
    if !fires {
        return false;
    }
    let half = slab_pages / 2;
    let mut under_half: Vec<(usize, [u8; 16])> = model
        .live_slots
        .iter()
        .filter(|(_, &slots)| slots < half)
        .map(|(&slab, &slots)| (slots, slab))
        .collect();
    if under_half.is_empty() {
        return false;
    }
    under_half.sort_unstable();
    model.count_map_objects();
    let unselected = model.project(false).total();
    let mut probe = model.clone();
    let mut keep = None;
    for (tried, (_, slab)) in under_half.iter().enumerate() {
        probe.select(*slab);
        let projection = probe.project(false);
        if projection.slabs < l && projection.total() <= unselected {
            keep = Some(tried + 1);
            break;
        }
    }
    let Some(keep) = keep else {
        return false;
    };
    for (_, slab) in &under_half[..keep] {
        model.select(*slab);
    }
    true
}

/// The smallest closure saving, in objects, for which the redundancy rule
/// fires.
///
/// The rule optimises object count, but a capture where it fires always
/// takes a Base, which uploads the whole page map again: about
/// `rows × PAGE_MAP_ROW_BYTES` (56) bytes, some 160 MB for an entry of 2.86
/// million pages. A saving of a fraction of a percent is not worth that, and
/// could recur on later nights for further small gains. The floor is 256
/// objects, independent of slab size, and the share keeps the bar
/// proportional for entries whose closure runs to tens of thousands. Both
/// are judgement calls: raising them trades closure headroom for upload.
const REDUNDANCY_MIN_SAVED_OBJECTS: u64 = 256;
/// The smallest saving as a share, in percent, of the entry's projected
/// closure before the rule. See [`REDUNDANCY_MIN_SAVED_OBJECTS`].
const REDUNDANCY_MIN_SAVED_PERCENT: u64 = 2;

#[cfg(test)]
thread_local! {
    /// Replaces [`redundancy_minimum_saving`] in tests whose fixtures are
    /// far smaller than the entries the thresholds are set for.
    static REDUNDANCY_TEST_MIN_SAVED: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Log what the redundancy rule did in a capture that had candidates: what it
/// selected, the projected closure before and after, and, when it did not
/// fire, how much its best run would have saved and how much it had to.
fn log_redundancy(entry_id: &str, effect: &RedundancyEffect) {
    if effect.fired {
        tracing::debug!(
            entry_id,
            n_parts = effect.slabs,
            n_objects_before = effect.closure_before,
            n_objects_after = effect.closure_after,
            "a database's stored parts that mostly repeat other parts are written again"
        );
    } else {
        tracing::debug!(
            entry_id,
            n_objects_before = effect.closure_before,
            n_objects_saved = effect.closure_before - effect.best_closure,
            n_objects_needed = effect.minimum_saving,
            "a database's stored parts are kept, because writing them again would save too little"
        );
    }
}

/// Objects the redundancy rule must save, against a closure of
/// `closure_before` objects without it, before it fires.
fn redundancy_minimum_saving(closure_before: u64) -> u64 {
    #[cfg(test)]
    if let Some(minimum) = REDUNDANCY_TEST_MIN_SAVED.get() {
        return minimum;
    }
    REDUNDANCY_MIN_SAVED_OBJECTS.max(
        closure_before
            .saturating_mul(REDUNDANCY_MIN_SAVED_PERCENT)
            .div_ceil(100),
    )
}

/// The redundancy rule: select surviving head slabs whose slots mostly hold
/// content the new map can find elsewhere.
///
/// For each surviving, unselected slab, a digest its surviving rows carry is
/// "unique" when no other surviving, unselected slab carries it. Holders are
/// counted per distinct (digest, slab): a slab holding 256 copies of the zero
/// page is one holder. Selecting a slab frees it whole and costs at most one
/// new slot per unique digest (pages with other digests move to another
/// holder), so a slab is a candidate when its unique digests are fewer than
/// half its live slots. A slab of copies held elsewhere has none; a slab of
/// mostly zero pages and a few pages of its own has a few.
///
/// Candidates are taken fewest unique digests first (ties by slab id). Each
/// selection lowers the holder counts of its digests, so a slab's unique
/// count is recomputed when it comes up; a slab whose count rose is queued
/// again or, once it is no longer a candidate, dropped. The last holder of a
/// digest is selected only while that digest counts as unique for it, so its
/// pages take a new slot (or a slot of a head slab with no survivors, which
/// the model counts as revived); a page is never left without a slot.
///
/// The selections are tried on a clone of the model that emits a Base, and
/// the projection is recorded after each, on from an exact count of the map
/// objects before the first one. The rule keeps the run with
/// the smallest closure among those that name fewer slabs than before it and
/// a smaller closure (ties keep the shorter run), then replays that run on
/// the model and forces the Base there too. So the rule does not grow the
/// closure, a bad candidate costs only the candidates after it, and the
/// projection that justified the selection is that of the Base the capture
/// emits, up to the small change its map objects see from repacking.
///
/// The best run is kept only when it saves at least
/// [`redundancy_minimum_saving`] objects; otherwise the rule selects nothing
/// and the effect records what it would have saved.
fn select_redundant_slabs(model: &mut CaptureClosureModel<'_>) -> RedundancyEffect {
    let effect = |before: ClosureProjection, candidates: usize| RedundancyEffect {
        candidates,
        slabs: 0,
        closure_before: before.total(),
        closure_after: before.total(),
        best_closure: before.total(),
        minimum_saving: redundancy_minimum_saving(before.total()),
        fired: false,
    };
    let mut holders: HashMap<[u8; 32], usize> = HashMap::new();
    for digests in model.survivor_digests.values() {
        for (digest, _) in digests {
            *holders.entry(*digest).or_insert(0) += 1;
        }
    }
    let survivor_digests = &model.survivor_digests;
    let live_slots = &model.live_slots;
    let unique = |slab: &[u8; 16], holders: &HashMap<[u8; 32], usize>| {
        survivor_digests[slab]
            .iter()
            .filter(|(digest, _)| holders[digest] == 1)
            .count()
    };
    let is_candidate = |slab: &[u8; 16], unique: usize| 2 * unique < live_slots[slab];
    let mut queue: BinaryHeap<Reverse<(usize, [u8; 16])>> = survivor_digests
        .keys()
        .filter_map(|slab| {
            let unique = unique(slab, &holders);
            is_candidate(slab, unique).then_some(Reverse((unique, *slab)))
        })
        .collect();
    if queue.is_empty() {
        return effect(model.project(false), 0);
    }

    // What the rule may save has to be measured against exact map counts: an
    // estimate can be off by more objects than the smallest saving it accepts.
    let mut probe = model.clone();
    probe.count_map_objects();
    let counted = probe.map_cost;
    let before = probe.project(false);
    let mut effect = effect(before, queue.len());
    probe.force_base = true;
    let mut order: Vec<[u8; 16]> = Vec::new();
    let mut best = (before.total(), 0);
    while let Some(Reverse((queued, slab))) = queue.pop() {
        // Unique counts only rise as other slabs are selected, so a slab
        // whose count still matches its queue key is the true next one.
        let now = unique(&slab, &holders);
        if now != queued {
            if is_candidate(&slab, now) {
                queue.push(Reverse((now, slab)));
            }
            continue;
        }
        for (digest, _) in &survivor_digests[&slab] {
            *holders
                .get_mut(digest)
                .expect("every surviving digest has its holders counted") -= 1;
        }
        probe.select(slab);
        order.push(slab);
        let projection = probe.project(false);
        if projection.slabs < before.slabs && projection.total() < best.0 {
            best = (projection.total(), order.len());
        }
    }

    model.map_cost = counted;
    let (closure, keep) = best;
    effect.best_closure = closure;
    if keep == 0 || before.total() - closure < effect.minimum_saving {
        return effect;
    }
    for slab in &order[..keep] {
        model.select(*slab);
    }
    model.force_base = true;
    effect.fired = true;
    effect.slabs = keep;
    effect.closure_after = model.project(false).total();
    // The model is deterministic: the same selections from the same state
    // project the same closure.
    debug_assert_eq!(effect.closure_after, closure);
    effect
}

pub fn audit_map_closure(
    tip_ref: &ObjRef,
    declared_closure: &HashSet<[u8; 16]>,
    fetch_map: &dyn Fn(&ObjRef) -> Result<Vec<u8>, PageMapError>,
) -> Result<(), PageMapError> {
    let checked_fetch = |obj: &ObjRef| {
        if !declared_closure.contains(&obj.object_id) {
            return Err(PageMapError::Incomplete(format!(
                "map object {} is not in declared closure",
                hex(&obj.object_id)
            )));
        }
        fetch_map(obj)
    };
    let map = materialize_page_map(tip_ref, &checked_fetch)?;
    for (&idx, row) in &map.rows {
        if let Some(slab) = &row.slab {
            if !declared_closure.contains(&slab.object_id) {
                return Err(PageMapError::Incomplete(format!(
                    "slab {} at page index {} is not in declared closure",
                    hex(&slab.object_id),
                    idx
                )));
            }
        }
    }
    Ok(())
}

/// Identity of one cached head page map.
///
/// The parts are the entry, the published manifest that was the device's head
/// when the map was cached, and the content digest of the map tip that manifest
/// names for the entry. The digest matters because the manifest id alone does
/// not pin the map's content (two attempts from one head share a `seq`, and a
/// cache file can outlive the head it was written for). A later head that names
/// the same tip has the same map: the daemon compares the tip and keeps the
/// file, so the manifest here can be an older one.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PageMapCacheKey {
    pub entry_id: String,
    pub head_manifest_id: [u8; 16],
    pub tip_digest: [u8; 32],
}

/// The on-disk cache of materialised head page maps, one file per entry.
///
/// Files live under `dir` and are named by a hash of the entry id. The rows
/// (page digests of the source database) are sealed with the given base key,
/// like every other byte engram keeps on disk; only the cache key sits in a
/// small plaintext prefix so a lookup can miss without decrypting tens of MB.
/// The key is repeated inside the sealed body and re-checked after opening, so
/// an edited prefix cannot make one map answer for another.
///
/// Writers must only store maps materialised from PUBLISHED map objects of a
/// head that has landed; the cache itself cannot tell, and a map naming an
/// unpublished slab would make the next capture reuse an object the cloud
/// never received.
pub struct PageMapCache<'a> {
    pub dir: PathBuf,
    pub bmk: &'a [u8; 32],
    pub account_id: [u8; 16],
    pub keyset_id: [u8; 16],
}

const PAGE_MAP_CACHE_VERSION: u16 = 1;

/// Plaintext bytes sealed per envelope of a cache file.
///
/// The cache body is sealed as `ObjectType::PageMap`, and the envelope's
/// bucket table for that type stops at the edge upload ceiling (about 5 MiB of
/// ciphertext) even though the type's read-side `wire_cap` is 16 MiB. A piece
/// sized from `wire_cap` therefore seals only while the whole body is under
/// about 5 MiB, i.e. maps under roughly 90,000 pages; anything larger fails
/// with `OverCap` on its first piece. The published map's emission budget is
/// known to seal (see `emitted_pagemap_budget_stays_below_edge_seal_ceiling`),
/// so the cache uses the same size. A 1.65-million-page map is about 90 MiB of
/// rows, or roughly 75 pieces.
const PAGE_MAP_CACHE_CHUNK_PLAINTEXT_BUDGET: usize = PAGE_MAP_CHUNK_PLAINTEXT_BUDGET;

/// Plaintext prefix of a cache file: the lookup key plus what is needed to
/// open and check the sealed body that follows it.
#[derive(serde::Serialize, serde::Deserialize)]
struct PageMapCacheFileHeader {
    version: u16,
    head_manifest_id: [u8; 16],
    tip_digest: [u8; 32],
    seal_object_id: [u8; 16],
    body_digest: [u8; 32],
    chunk_wire_lens: Vec<u64>,
}

/// JSON header of the sealed body; the fixed-width rows follow it.
#[derive(serde::Serialize, serde::Deserialize)]
struct PageMapCacheBodyHeader {
    key: PageMapCacheKey,
    tip_ref: ObjRef,
    header: PageMapHeader,
    map_object_count: u64,
    map_objects: Vec<ObjRef>,
    slabs: Vec<SlabRef>,
}

/// The outcome of the most recent attempt to write one entry's cached map.
///
/// Kept beside the cache file so a cache that never writes is visible on a
/// status surface, not only in a log line: every capture then rebuilds the
/// head map from map objects, which is slower and can fetch from the cloud,
/// and nothing else would show it. `consecutive_failures` counts failed writes
/// since the last success, so "fails every time" reads as a growing number.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PageMapCacheWriteOutcome {
    pub written: bool,
    pub at_unix: u64,
    /// Why the write failed; `None` when it succeeded.
    pub error: Option<String>,
    pub consecutive_failures: u64,
}

fn page_map_cache_file_stem(entry_id: &str) -> String {
    hex(&blake3::hash(entry_id.as_bytes()).as_bytes()[..16])
}

impl PageMapCache<'_> {
    fn path(&self, entry_id: &str) -> PathBuf {
        self.dir
            .join(format!("{}.pagemap", page_map_cache_file_stem(entry_id)))
    }

    fn outcome_path(dir: &Path, entry_id: &str) -> PathBuf {
        dir.join(format!(
            "{}.outcome.json",
            page_map_cache_file_stem(entry_id)
        ))
    }

    /// The cache files in `dir`, maps and outcome records alike, that belong to
    /// no entry in `used`. Files are named by a hash of the entry id, so a stale
    /// one can only be recognised by comparing it with every id still in use.
    /// Anything not named like a cache file is left out.
    pub fn unused_files<'e>(
        dir: &Path,
        used: impl IntoIterator<Item = &'e str>,
    ) -> std::io::Result<Vec<PathBuf>> {
        let used: HashSet<String> = used.into_iter().map(page_map_cache_file_stem).collect();
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        };
        let mut unused = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(stem) = name.to_str().and_then(|name| {
                name.strip_suffix(".pagemap")
                    .or_else(|| name.strip_suffix(".outcome.json"))
            }) else {
                continue;
            };
            let is_stem = stem.len() == 32
                && stem
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
            if is_stem && !used.contains(stem) && entry.file_type()?.is_file() {
                unused.push(entry.path());
            }
        }
        Ok(unused)
    }

    /// The last recorded write outcome for `entry_id` in the cache directory
    /// `dir`, or `None` if no write was ever attempted there. Needs no key:
    /// the record holds no map content.
    pub fn last_write_outcome(dir: &Path, entry_id: &str) -> Option<PageMapCacheWriteOutcome> {
        serde_json::from_slice(&fs::read(Self::outcome_path(dir, entry_id)).ok()?).ok()
    }

    /// Record the outcome of a write. Best effort: failing to record must not
    /// turn a successful cache write into an error, and a failed write is
    /// already being reported to the caller.
    fn record_write_outcome(&self, entry_id: &str, result: &Result<(), String>) {
        let previous_failures = Self::last_write_outcome(&self.dir, entry_id)
            .filter(|outcome| !outcome.written)
            .map_or(0, |outcome| outcome.consecutive_failures);
        let outcome = PageMapCacheWriteOutcome {
            written: result.is_ok(),
            at_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs()),
            error: result.as_ref().err().cloned(),
            consecutive_failures: if result.is_ok() {
                0
            } else {
                previous_failures + 1
            },
        };
        let Ok(bytes) = serde_json::to_vec(&outcome) else {
            return;
        };
        if crate::private_fs::create_dir_all(&self.dir).is_err() {
            return;
        }
        let path = Self::outcome_path(&self.dir, entry_id);
        let temporary = path.with_extension("json.tmp");
        if crate::private_fs::write(&temporary, bytes).is_err()
            || fs::rename(&temporary, &path).is_err()
        {
            let _ = fs::remove_file(&temporary);
        }
    }

    fn context(&self, seal_object_id: [u8; 16]) -> crate::envelope::ObjectContext {
        crate::envelope::ObjectContext {
            account_id: self.account_id,
            keyset_id: self.keyset_id,
            object_id: seal_object_id,
            object_type: ObjectType::PageMap,
            key_epoch: 0,
            encoding: Encoding::Raw,
        }
    }

    /// The plaintext prefix of the cache file for `entry_id`, and the file
    /// positioned at the sealed body. Reading only the prefix matters: a
    /// production-sized body is about 90 MiB, and a key lookup needs none of it.
    fn read_header(&self, entry_id: &str) -> Option<(PageMapCacheFileHeader, fs::File)> {
        let mut file = fs::File::open(self.path(entry_id)).ok()?;
        let mut len = [0u8; 4];
        file.read_exact(&mut len).ok()?;
        // The prefix is a small JSON object; a length beyond this is a
        // corrupt file, not a reason to allocate.
        let header_len = u32::from_le_bytes(len) as usize;
        if header_len > 1024 * 1024 {
            return None;
        }
        let mut header = vec![0u8; header_len];
        file.read_exact(&mut header).ok()?;
        let header: PageMapCacheFileHeader = serde_json::from_slice(&header).ok()?;
        if header.version != PAGE_MAP_CACHE_VERSION {
            return None;
        }
        Some((header, file))
    }

    /// The key of the map currently cached for `entry_id`, read from the
    /// plaintext prefix only.
    pub fn peek_key(&self, entry_id: &str) -> Option<PageMapCacheKey> {
        let (header, _) = self.read_header(entry_id)?;
        Some(PageMapCacheKey {
            entry_id: entry_id.to_string(),
            head_manifest_id: header.head_manifest_id,
            tip_digest: header.tip_digest,
        })
    }

    /// The cached map for exactly `key`, or `None` on any miss: absent file,
    /// a different head or tip, or a file that does not open and verify. A
    /// miss is always safe; the caller rebuilds from map objects.
    pub fn load(&self, key: &PageMapCacheKey) -> Option<MaterializedPageMap> {
        let (file_key, map) = self.load_any(&key.entry_id)?;
        (file_key == *key).then_some(map)
    }

    /// Whatever map is cached for `entry_id`, with its key. Used as a known
    /// ancestor by `materialize_page_map_onto`, which checks by object id and
    /// digest that it really is one before using any of its rows.
    pub fn load_any(&self, entry_id: &str) -> Option<(PageMapCacheKey, MaterializedPageMap)> {
        let (header, mut file) = self.read_header(entry_id)?;
        let context = self.context(header.seal_object_id);
        // Open the sealed pieces one at a time straight from the file, so the
        // whole sealed body is never held beside the opened one.
        let mut body = Vec::new();
        let mut wire = Vec::new();
        for len in &header.chunk_wire_lens {
            if *len > crate::envelope::wire_cap(ObjectType::PageMap) {
                return None;
            }
            wire.resize(usize::try_from(*len).ok()?, 0);
            file.read_exact(&mut wire).ok()?;
            body.extend_from_slice(&crate::envelope::open(self.bmk, &context, &wire).ok()?);
        }
        drop(wire);
        // Trailing bytes after the last piece mean the file is not the one
        // the prefix describes.
        if file.read(&mut [0u8; 1]).ok()? != 0
            || *blake3::hash(&body).as_bytes() != header.body_digest
        {
            return None;
        }
        drop(file);
        let body_header_len = u32::from_le_bytes(body.get(..4)?.try_into().ok()?) as usize;
        let body_header_end = 4usize.checked_add(body_header_len)?;
        let body_header: PageMapCacheBodyHeader =
            serde_json::from_slice(body.get(4..body_header_end)?).ok()?;
        let key = body_header.key;
        if key.entry_id != entry_id
            || key.head_manifest_id != header.head_manifest_id
            || key.tip_digest != header.tip_digest
            || body_header.tip_ref.digest != key.tip_digest
            || body_header.header.entry_id != entry_id
        {
            return None;
        }
        let rows = decode_page_map_rows(&body[body_header_end..], &body_header.slabs).ok()?;
        drop(body);
        if rows.len() != body_header.header.page_count as usize {
            return None;
        }
        // Cache writers emit the materialized map in index order. Enforcing
        // that total order rejects duplicates, holes and tombstones without
        // allocating another database-sized set beside the decoded rows.
        for (index, row) in rows.iter().enumerate() {
            if row.slab.is_none() || row.page_index as usize != index {
                return None;
            }
        }
        let rows = rows
            .into_iter()
            .map(|row| (row.page_index, row))
            .collect::<BTreeMap<_, _>>();
        Some((
            key,
            MaterializedPageMap {
                tip_ref: body_header.tip_ref,
                header: body_header.header,
                rows,
                map_object_count: body_header.map_object_count,
                map_objects: body_header.map_objects,
            },
        ))
    }

    /// Replace the cached map for `key.entry_id`. The file is written beside
    /// its final name and renamed over it, so a crash leaves the old map or the
    /// new one, never a torn file that could be mistaken for either.
    ///
    /// Every attempt, successful or not, is recorded for
    /// [`PageMapCache::last_write_outcome`].
    pub fn store(&self, key: &PageMapCacheKey, map: &MaterializedPageMap) -> Result<(), String> {
        let result = self.store_file(key, map);
        self.record_write_outcome(&key.entry_id, &result);
        result
    }

    fn store_file(&self, key: &PageMapCacheKey, map: &MaterializedPageMap) -> Result<(), String> {
        if map.header.entry_id != key.entry_id || map.tip_ref.digest != key.tip_digest {
            return Err(format!(
                "refusing to cache a map for {} under a key for {}: the key must name the \
                 tip the map was materialised from",
                map.header.entry_id, key.entry_id
            ));
        }
        let mut slabs = BTreeMap::new();
        for row in map.rows.values() {
            if let Some(slab) = &row.slab {
                slabs
                    .entry(slab.object_id)
                    .or_insert_with(|| SlabRef::clone(slab));
            }
        }
        let slabs: Vec<SlabRef> = slabs.into_values().collect();
        let body_header = serde_json::to_vec(&PageMapCacheBodyHeader {
            key: key.clone(),
            tip_ref: map.tip_ref.clone(),
            header: map.header.clone(),
            map_object_count: map.map_object_count,
            map_objects: map.map_objects.clone(),
            slabs: slabs.clone(),
        })
        .map_err(|error| format!("encode cache header: {error}"))?;
        let mut body = Vec::with_capacity(
            4 + body_header.len() + map.rows.len().saturating_mul(PAGE_MAP_ROW_BYTES),
        );
        body.extend_from_slice(&(body_header.len() as u32).to_le_bytes());
        body.extend_from_slice(&body_header);
        encode_page_map_row_iter_into(map.rows.values(), &slabs, &mut body)
            .map_err(|error| format!("encode cache rows: {error}"))?;

        let mut seal_object_id = [0u8; 16];
        getrandom::getrandom(&mut seal_object_id).map_err(|error| error.to_string())?;
        let context = self.context(seal_object_id);
        let mut file_header = PageMapCacheFileHeader {
            version: PAGE_MAP_CACHE_VERSION,
            head_manifest_id: key.head_manifest_id,
            tip_digest: key.tip_digest,
            seal_object_id,
            body_digest: [255; 32],
            chunk_wire_lens: vec![
                u64::MAX;
                body.len().div_ceil(PAGE_MAP_CACHE_CHUNK_PLAINTEXT_BUDGET)
            ],
        };
        // Reserve the largest JSON prefix before streaming ciphertext directly
        // to disk. JSON permits trailing whitespace, so the final prefix can be
        // padded without moving a database-sized encrypted body in memory.
        let reserved = serde_json::to_vec(&file_header)
            .map_err(|error| error.to_string())?
            .len();

        crate::private_fs::create_dir_all(&self.dir)
            .map_err(|error| format!("create cache dir: {error}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
                .map_err(|error| format!("restrict cache dir: {error}"))?;
        }
        let path = self.path(&key.entry_id);
        let temporary = path.with_extension("pagemap.tmp");
        match fs::remove_file(&temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.to_string()),
        }
        let write = || -> Result<(), String> {
            crate::durability::replace(&temporary, &path, |file| {
                (|| -> Result<(), String> {
                    file.seek(SeekFrom::Start(4 + reserved as u64))
                        .map_err(|e| e.to_string())?;
                    file_header.chunk_wire_lens.clear();
                    let mut hasher = blake3::Hasher::new();
                    for piece in body.chunks(PAGE_MAP_CACHE_CHUNK_PLAINTEXT_BUDGET) {
                        hasher.update(piece);
                        let mut nonce = [0; 24];
                        getrandom::getrandom(&mut nonce).map_err(|e| e.to_string())?;
                        let wire = crate::envelope::seal(self.bmk, &context, &nonce, piece)
                            .map_err(|e| format!("seal cache chunk: {e:?}"))?;
                        file_header.chunk_wire_lens.push(wire.len() as u64);
                        file.write_all(&wire).map_err(|e| e.to_string())?;
                    }
                    file_header.body_digest = *hasher.finalize().as_bytes();
                    let mut prefix = serde_json::to_vec(&file_header).map_err(|e| e.to_string())?;
                    if prefix.len() > reserved {
                        return Err("cache prefix exceeded reservation".into());
                    }
                    prefix.resize(reserved, b' ');
                    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
                    file.write_all(&(reserved as u32).to_le_bytes())
                        .map_err(|e| e.to_string())?;
                    file.write_all(&prefix).map_err(|e| e.to_string())?;
                    Ok(())
                })()
                .map_err(std::io::Error::other)
            })
            .map_err(|e| e.to_string())
        };
        let mut write = write;
        write().map_err(|error| {
            let _ = fs::remove_file(&temporary);
            format!("write cache file {}: {error}", path.display())
        })
    }
}

// Free pages are backed up as zeros.
//
// SQLite leaves a deleted row's bytes in the page that held it when the page
// joins the freelist (unless `secure_delete` is on), so copying free pages as
// they are would carry data a module deleted into every backup until the
// module compacts its file. The freelist is a chain of trunk pages; each trunk
// names the next trunk and a list of leaf pages. SQLite never reads a leaf's
// contents (it overwrites a leaf when it reuses it), so a leaf can be backed
// up as zeros and the restored database is still valid. Trunk pages hold the
// list itself and are always copied exactly.

/// Offset in page 1 of the first freelist trunk page number.
const FREELIST_TRUNK_OFFSET: usize = 32;
/// Offset in page 1 of the total number of freelist pages, trunks and leaves.
const FREELIST_COUNT_OFFSET: usize = 36;
/// Offset in page 1 of the bytes reserved at the end of every page.
const RESERVED_BYTES_OFFSET: usize = 20;

/// A test's edit to one page the freelist walk reads, given its page number.
#[cfg(test)]
type PageTamper = Box<dyn Fn(u32, &mut Vec<u8>)>;

#[cfg(test)]
thread_local! {
    /// Lets a test alter each page the freelist walk reads, before the walk
    /// interprets it, to present an inconsistent freelist without corrupting
    /// the database file itself.
    static FREELIST_TAMPER: std::cell::RefCell<Option<PageTamper>> =
        const { std::cell::RefCell::new(None) };
}

fn be_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

/// The free leaf pages of one database snapshot, as 0-based page indexes
/// (page number - 1), found by walking the freelist that page 1 names.
///
/// `read_page` returns the bytes of a page by its 1-based page number and must
/// read the same snapshot `page_count` describes. The outer error is a failed
/// read. The inner `Err` is the reason the walk does not add up (the header's
/// count disagrees with what the chain holds, a page number is outside the
/// database, a page appears twice, or a trunk's leaf count cannot fit its
/// page); the caller then zeroes nothing, because zeroing a page that is not
/// really free would corrupt every restore of this capture, while copying a
/// free page only keeps its old bytes until the next capture.
fn free_leaf_pages(
    page_count: u64,
    page_size: usize,
    read_page: &mut dyn FnMut(u32) -> Result<Vec<u8>, DbCaptureError>,
) -> Result<Result<BTreeSet<u32>, String>, DbCaptureError> {
    let mut read = |page_number: u32| -> Result<Vec<u8>, DbCaptureError> {
        #[allow(unused_mut)]
        let mut page = read_page(page_number)?;
        #[cfg(test)]
        FREELIST_TAMPER.with(|tamper| {
            if let Some(tamper) = tamper.borrow().as_ref() {
                tamper(page_number, &mut page);
            }
        });
        Ok(page)
    };
    if page_count == 0 {
        return Ok(Ok(BTreeSet::new()));
    }
    let first = read(1)?;
    if first.len() != page_size || page_size < 512 {
        return Ok(Err(format!(
            "page 1 is {} bytes, expected {page_size}",
            first.len()
        )));
    }
    let usable = page_size - usize::from(first[RESERVED_BYTES_OFFSET]);
    // SQLite refuses databases whose usable page size is below 480 bytes.
    if usable < 480 {
        return Ok(Err(format!(
            "usable page size {usable} is below SQLite's minimum"
        )));
    }
    let expected = u64::from(be_u32(&first, FREELIST_COUNT_OFFSET));
    let max_leaves = usable / 4 - 2;
    // The page holding the file-locking bytes at offset 1 GiB is never used
    // by SQLite, so it cannot be free either.
    let lock_page = 0x4000_0000u64 / page_size as u64 + 1;
    let in_range =
        |page: u32| page >= 2 && u64::from(page) <= page_count && u64::from(page) != lock_page;

    let mut seen = HashSet::new();
    let mut leaves = BTreeSet::new();
    let mut trunks = 0u64;
    let mut trunk = be_u32(&first, FREELIST_TRUNK_OFFSET);
    while trunk != 0 {
        if !in_range(trunk) {
            return Ok(Err(format!(
                "trunk page {trunk} is outside the database's {page_count} pages"
            )));
        }
        if !seen.insert(trunk) {
            return Ok(Err(format!(
                "trunk page {trunk} appears twice, so the trunk chain loops"
            )));
        }
        trunks += 1;
        let page = read(trunk)?;
        if page.len() != page_size {
            return Ok(Err(format!(
                "trunk page {trunk} is {} bytes, expected {page_size}",
                page.len()
            )));
        }
        let count = be_u32(&page, 4) as usize;
        if count > max_leaves {
            return Ok(Err(format!(
                "trunk page {trunk} claims {count} leaves, more than the {max_leaves} it can hold"
            )));
        }
        for slot in 0..count {
            let leaf = be_u32(&page, 8 + 4 * slot);
            if !in_range(leaf) {
                return Ok(Err(format!(
                    "leaf page {leaf} on trunk {trunk} is outside the database's {page_count} pages"
                )));
            }
            if !seen.insert(leaf) {
                return Ok(Err(format!(
                    "leaf page {leaf} on trunk {trunk} appears twice in the freelist"
                )));
            }
            leaves.insert(leaf - 1);
        }
        // Bound the walk by the header's count so a corrupt chain cannot run
        // through every page of a large database before being refused.
        if seen.len() as u64 > expected {
            break;
        }
        trunk = be_u32(&page, 0);
    }
    if seen.len() as u64 != expected {
        return Ok(Err(format!(
            "page 1 counts {expected} free pages but the chain holds {trunks} trunks and {} leaves",
            leaves.len()
        )));
    }
    Ok(Ok(leaves))
}

/// Free leaves of the PageDb source, read inside the capture's read
/// transaction through the pager view so they describe exactly the snapshot
/// the sweep reads. An inconsistent freelist yields an empty set and one log
/// line naming the entry and the reason.
fn page_db_free_leaves(
    transaction: &rusqlite::Transaction<'_>,
    entry_id: &str,
    page_count: usize,
    page_size: usize,
) -> Result<BTreeSet<u32>, DbCaptureError> {
    let mut statement = transaction
        .prepare("SELECT data FROM sqlite_dbpage WHERE pgno = ?1")
        .map_err(|e| DbCaptureError::PageSweep(format!("prepare freelist read: {e}")))?;
    let mut read_page = |page_number: u32| -> Result<Vec<u8>, DbCaptureError> {
        statement
            .query_row([page_number], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|e| {
                DbCaptureError::PageSweep(format!("read freelist page {page_number}: {e}"))
            })
    };
    Ok(
        match free_leaf_pages(page_count as u64, page_size, &mut read_page)? {
            Ok(leaves) => leaves,
            Err(reason) => {
                tracing::warn!(
                    entry_id,
                    detail = %reason,
                    "free pages of a database are backed up as they are, not zeroed, because its \
                    list of free pages is not usable"
                );
                BTreeSet::new()
            }
        },
    )
}

/// Zero the free leaf pages of a WholeDb snapshot file in place, returning
/// how many were zeroed. The snapshot is engram's own private copy, so editing
/// it never touches the module's database. An inconsistent freelist, or a
/// snapshot that is not a single self-contained file, zeroes nothing and logs
/// one line naming the entry and the reason.
fn zero_snapshot_free_leaves(entry_id: &str, snapshot: &Path) -> Result<u64, DbCaptureError> {
    let refuse = |reason: String| {
        tracing::warn!(
            entry_id,
            detail = %reason,
            "free pages of a database are backed up as they are, not zeroed, because its list of \
            free pages is not usable"
        );
        Ok(0)
    };
    // With a write-ahead log beside it the file alone is not the snapshot,
    // and its freelist could be stale.
    let mut wal = snapshot.as_os_str().to_os_string();
    wal.push("-wal");
    if Path::new(&wal).exists() {
        return refuse("the snapshot still has a write-ahead log beside it".into());
    }
    let mut file = crate::private_fs::open_options()
        .read(true)
        .write(true)
        .open(snapshot)?;
    let mut header = [0u8; 100];
    if file.read_exact(&mut header).is_err() {
        return refuse("the snapshot is shorter than a database header".into());
    }
    // Bytes 16-17 hold the page size; the value 1 stands for 65536.
    let page_size = match u16::from_be_bytes([header[16], header[17]]) {
        1 => 65_536usize,
        size => usize::from(size),
    };
    if !page_size.is_power_of_two() || !(512..=65_536).contains(&page_size) {
        return refuse(format!("the header's page size {page_size} is invalid"));
    }
    let length = file.metadata()?.len();
    if length % page_size as u64 != 0 {
        return refuse(format!(
            "the snapshot's {length} bytes are not a whole number of {page_size}-byte pages"
        ));
    }
    let page_count = length / page_size as u64;
    let mut read_page = |page_number: u32| -> Result<Vec<u8>, DbCaptureError> {
        let mut page = vec![0u8; page_size];
        file.seek(SeekFrom::Start(
            (u64::from(page_number) - 1) * page_size as u64,
        ))?;
        file.read_exact(&mut page)?;
        Ok(page)
    };
    let leaves = match free_leaf_pages(page_count, page_size, &mut read_page)? {
        Ok(leaves) => leaves,
        Err(reason) => return refuse(format!("the freelist does not add up: {reason}")),
    };
    let zeros = vec![0u8; page_size];
    for &index in &leaves {
        file.seek(SeekFrom::Start(u64::from(index) * page_size as u64))?;
        file.write_all(&zeros)?;
    }
    file.flush()?;
    Ok(leaves.len() as u64)
}

/// One page whose backed-up content is not the snapshot's.
#[derive(Debug)]
enum PageOverride {
    /// An all-zero page: a free leaf.
    Zero,
    /// Explicit bytes and their digest: page 1, an emptied b-tree root, or a
    /// rebuilt freelist trunk.
    Bytes(Vec<u8>, [u8; 32]),
}

/// The pages a PageDb capture backs up with content other than the
/// snapshot's, keyed by 0-based page index (page number - 1). Without table
/// exclusion these are the free leaves, backed up as zeros. With it, they are
/// every page of the masked image (`crate::page_exclude::MaskedImage`).
///
/// The sweep digests and the spool copies a page through the same lookup
/// ([`PageOverrides::get`]), so the digest that change detection compares is
/// always the digest of the bytes that are sealed. A masked page whose
/// override does not change between captures therefore reads as unchanged,
/// however much the excluded table behind it churned.
#[derive(Debug)]
struct PageOverrides {
    pages: BTreeMap<u32, PageOverride>,
    zeros: Vec<u8>,
    zero_digest: [u8; 32],
}

impl PageOverrides {
    fn new(page_size: usize) -> Self {
        let zeros = vec![0u8; page_size];
        let zero_digest = *blake3::hash(&zeros).as_bytes();
        Self {
            pages: BTreeMap::new(),
            zeros,
            zero_digest,
        }
    }

    /// Free leaves (0-based indexes), each backed up as zeros.
    fn free_leaves(leaves: &BTreeSet<u32>, page_size: usize) -> Self {
        let mut overrides = Self::new(page_size);
        overrides
            .pages
            .extend(leaves.iter().map(|&index| (index, PageOverride::Zero)));
        overrides
    }

    /// Every page of a masked image (keyed by 1-based page number).
    fn masked(image: crate::page_exclude::MaskedImage, page_size: usize) -> Self {
        let mut overrides = Self::new(page_size);
        for (number, page) in image.pages {
            let page = match page {
                crate::page_exclude::MaskedPage::Zero => PageOverride::Zero,
                crate::page_exclude::MaskedPage::Bytes(bytes) => {
                    let digest = *blake3::hash(&bytes).as_bytes();
                    PageOverride::Bytes(bytes, digest)
                }
            };
            overrides.pages.insert(number - 1, page);
        }
        overrides
    }

    /// The bytes backed up for page `index` instead of the snapshot's, and
    /// their digest; `None` when the snapshot's page is backed up as it is.
    fn get(&self, index: u32) -> Option<(&[u8], &[u8; 32])> {
        match self.pages.get(&index)? {
            PageOverride::Zero => Some((&self.zeros, &self.zero_digest)),
            PageOverride::Bytes(bytes, digest) => Some((bytes, digest)),
        }
    }

    /// Whether page `index` is backed up as an override rather than read from
    /// the snapshot. Defined through [`PageOverrides::get`], so the spool's
    /// choice between reading and overriding can never disagree with it.
    fn contains(&self, index: u32) -> bool {
        self.get(index).is_some()
    }

    /// How many pages are backed up as zeros.
    fn zeroed(&self) -> usize {
        self.pages
            .values()
            .filter(|page| matches!(page, PageOverride::Zero))
            .count()
    }
}

/// Plan and mask `exclude_tables` inside `transaction`, the capture's read
/// transaction, so the masked image describes exactly the snapshot the sweep
/// reads. The b-trees to empty are resolved from this snapshot's own schema,
/// so an index a module added since the last capture is found by name of its
/// table, not from any list kept between captures.
fn mask_page_db(
    connection: &Connection,
    exclude_tables: &[String],
) -> Result<crate::page_exclude::MaskedExclusion, DbCaptureError> {
    let names: Vec<&str> = exclude_tables.iter().map(String::as_str).collect();
    crate::page_exclude::mask_connection(connection, &names).map_err(|refusal| {
        DbCaptureError::ExclusionRefused {
            tables: exclude_tables.to_vec(),
            refusal,
        }
    })
}

/// What the exclusion did, as the journal and `backup.status` record it.
fn exclusion_status(
    exclude_tables: &[String],
    plan: &crate::page_exclude::ExclusionPlan,
    image: &crate::page_exclude::MaskedImage,
) -> PageDbExclusionStatus {
    PageDbExclusionStatus {
        tables: exclude_tables.to_vec(),
        trees: plan.trees.iter().map(|tree| tree.name.clone()).collect(),
        tree_pages: image.tree_pages,
        free_pages: image.free_after,
        trunks: image.trunks,
        warnings: plan.warnings.iter().map(ToString::to_string).collect(),
    }
}

/// Check a PageDb source's `exclude_tables` against the live database, read
/// only, the way capture will: plan the exclusion from the current schema and
/// walk every b-tree it would empty. Used by the catalog pre-flight so a
/// refusal is visible before the next capture skips the entry. A database
/// without its `-wal` is refused as capture refuses it, unless its module
/// closed it.
pub fn check_page_db_exclusion(
    path: &Path,
    exclude_tables: &[String],
) -> Result<crate::page_exclude::MaskedExclusion, DbCaptureError> {
    let mut connection = closed::open_for_a_look(path)?;
    let transaction = connection
        .transaction()
        .map_err(|error| DbCaptureError::PageSweep(format!("BEGIN read transaction: {error}")))?;
    let masked = mask_page_db(&transaction, exclude_tables)?;
    transaction
        .commit()
        .map_err(|error| DbCaptureError::PageSweep(format!("COMMIT read transaction: {error}")))?;
    Ok(masked)
}

/// Hash a pager-consistent view without copying each page out of SQLite's row.
///
/// A page in `overrides` (free leaves, or the pages of a masked image) is
/// digested as the bytes capture backs up for it; the snapshot's bytes for it
/// are not hashed.
fn sweep_page_digests(
    transaction: &rusqlite::Transaction<'_>,
    page_count: usize,
    page_size: usize,
    head_map: Option<&MaterializedPageMap>,
    overrides: &PageOverrides,
) -> Result<(Vec<[u8; 32]>, BTreeSet<u32>), DbCaptureError> {
    let mut digests = Vec::with_capacity(page_count);
    let mut dirty = BTreeSet::new();
    let mut statement = transaction
        .prepare("SELECT pgno, data FROM sqlite_dbpage ORDER BY pgno")
        .map_err(|e| DbCaptureError::PageSweep(format!("prepare dbpage sweep: {e}")))?;
    let mut rows = statement
        .query([])
        .map_err(|e| DbCaptureError::PageSweep(format!("query dbpage sweep: {e}")))?;
    let mut expected_page = 1i64;
    while let Some(row) = rows
        .next()
        .map_err(|e| DbCaptureError::PageSweep(format!("read dbpage row: {e}")))?
    {
        let number: i64 = row
            .get(0)
            .map_err(|e| DbCaptureError::PageSweep(format!("read page number: {e}")))?;
        #[cfg(any(test, feature = "test-support"))]
        if number == 2 {
            while_reading::reached(transaction);
        }
        let page = row
            .get_ref(1)
            .and_then(|v| v.as_blob().map_err(Into::into))
            .map_err(|e| DbCaptureError::PageSweep(format!("read page bytes: {e}")))?;
        if number != expected_page || page.len() != page_size {
            return Err(DbCaptureError::PageSweep(format!(
                "dbpage shape mismatch: expected page {expected_page} of {page_size} bytes, got {number} of {} bytes", page.len()
            )));
        }
        let index = u32::try_from(number - 1)
            .map_err(|e| DbCaptureError::PageSweep(format!("page number {number}: {e}")))?;
        let digest = match overrides.get(index) {
            Some((_, digest)) => *digest,
            None => *blake3::hash(page).as_bytes(),
        };
        digests.push(digest);
        if head_map
            .filter(|h| index < h.header.page_count)
            .and_then(|h| h.rows.get(&index))
            .map(|r| r.page_digest)
            != Some(digest)
        {
            dirty.insert(index);
        }
        expected_page += 1;
    }
    if digests.len() != page_count {
        return Err(DbCaptureError::PageSweep(format!(
            "dbpage count mismatch: PRAGMA reported {page_count}, sweep returned {}",
            digests.len()
        )));
    }
    Ok((digests, dirty))
}

// What the last spool on this thread did: SQLite VM steps of the copy
// statement, pages selected, their contiguous ranges, and pages written to
// the spool file.
#[cfg(test)]
thread_local! {
    static SPOOL_WORK: std::cell::Cell<(i32, usize, usize, usize)> = const { std::cell::Cell::new((0, 0, 0, 0)) };
}

/// Number of runs of consecutive page indices in `pages`; zero when empty.
fn contiguous_ranges(pages: &BTreeSet<u32>) -> usize {
    usize::from(!pages.is_empty())
        + pages
            .iter()
            .zip(pages.iter().skip(1))
            .filter(|(a, b)| **b != **a + 1)
            .count()
}

/// Copy the selected pages that are read from the snapshot while the same
/// read transaction is held, and return the copy positioned at its start.
///
/// The pages are written one after another in ascending page order. Sealing
/// visits pages in that order and reads every copied page exactly once, so it
/// needs no offsets. Writing each page at its offset in the database instead
/// would leave a hole for every gap, and each hole costs a flush and a seek
/// while the owner's database is held open.
///
/// A selected page in `overrides` (a free leaf, or a page of a masked image)
/// is neither read nor spooled: sealing takes its bytes from `overrides`,
/// which outlives the transaction. A database whose excluded tables or free
/// pages are most of the file therefore spools only the pages it reads.
fn spool_page_ranges(
    transaction: &rusqlite::Transaction<'_>,
    path: &Path,
    selected: &BTreeSet<u32>,
    page_size: usize,
    overrides: &PageOverrides,
) -> Result<std::io::BufReader<fs::File>, DbCaptureError> {
    let file = crate::private_fs::open_options()
        .create_new(true)
        .read(true)
        .write(true)
        .open(path)?;
    let mut file = std::io::BufWriter::with_capacity(1024 * 1024, file);
    #[cfg(test)]
    let mut spooled = 0usize;
    // sqlite_dbpage seeks only for pgno equality. A BETWEEN query scans the
    // entire database, so repeating it for dirty ranges costs ranges × pages.
    let mut statement = transaction
        .prepare("SELECT pgno, data FROM sqlite_dbpage WHERE pgno = ?1")
        .map_err(|e| DbCaptureError::PageSweep(format!("prepare dbpage copy: {e}")))?;
    for &index in selected.iter().filter(|&&index| !overrides.contains(index)) {
        let expected_page = i64::from(index) + 1;
        let mut rows = statement
            .query([expected_page])
            .map_err(|e| DbCaptureError::PageSweep(format!("query dbpage copy: {e}")))?;
        while let Some(row) = rows
            .next()
            .map_err(|e| DbCaptureError::PageSweep(format!("read copy row: {e}")))?
        {
            let number: i64 = row
                .get(0)
                .map_err(|e| DbCaptureError::PageSweep(format!("read copy pgno: {e}")))?;
            if number != expected_page {
                return Err(DbCaptureError::PageSweep(format!(
                    "dbpage copy expected page {expected_page}, got {number}"
                )));
            }
            let page = row
                .get_ref(1)
                .and_then(|v| v.as_blob().map_err(Into::into))
                .map_err(|e| DbCaptureError::PageSweep(format!("read copy page bytes: {e}")))?;
            if page.len() != page_size {
                return Err(DbCaptureError::PageSweep(format!(
                    "dbpage copy of page {expected_page} has {} bytes, expected {page_size}",
                    page.len()
                )));
            }
            file.write_all(page)?;
            #[cfg(test)]
            {
                spooled += 1;
            }
        }
    }
    #[cfg(test)]
    SPOOL_WORK.set((
        statement.get_status(rusqlite::StatementStatus::VmStep),
        selected.len(),
        contiguous_ranges(selected),
        spooled,
    ));
    let mut file = file.into_inner().map_err(|e| e.into_error())?;
    file.rewind()?;
    Ok(std::io::BufReader::with_capacity(1024 * 1024, file))
}

/// A slot this capture already wrote for a digest: in a sealed slab, or at an
/// offset of the slab still being filled.
enum StreamSlot {
    Sealed(Arc<SlabRef>, u16),
    Pending(u16),
}

// Publication fences belong to the authenticated Expected-Head CAS, not a
// local page-map cache. A local prev comparison cannot fence another publisher.
impl Staging<'_> {
    /// Seal the slab being filled and name it in `final_rows` for every row
    /// waiting on one of its slots. Each digest those rows carry turns from a
    /// pending slot into a sealed one in `stream_index`, so a later page with
    /// the same digest names this slab directly. A slab is sealed only when it
    /// holds a slot; rows without bytes, or bytes without rows, are a writer
    /// defect.
    #[allow(clippy::too_many_arguments)]
    fn flush_page_slab(
        &self,
        bytes: &mut Vec<u8>,
        rows: &mut Vec<(u32, u16, [u8; 32])>,
        stream_index: &mut HashMap<[u8; 32], StreamSlot>,
        page_size: usize,
        final_rows: &mut Vec<PageMapRow>,
        sealed_slabs: &mut Vec<SlabRef>,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
    ) -> Result<(), DbCaptureError> {
        if rows.is_empty() && bytes.is_empty() {
            return Ok(());
        }
        if rows.is_empty() || bytes.is_empty() || !bytes.len().is_multiple_of(page_size) {
            return Err(DbCaptureError::InvariantViolation(format!(
                "page slab flush with {} rows and {} bytes",
                rows.len(),
                bytes.len()
            )));
        }
        let slots = bytes.len() / page_size;
        let slab = Arc::new(SlabRef::from(self.seal_slab(bytes, mint_object_id)?));
        final_rows.reserve(rows.len());
        for (page_index, offset, page_digest) in rows.drain(..) {
            let sealed = match stream_index.get_mut(&page_digest) {
                Some(entry) => match entry {
                    StreamSlot::Pending(pending) => {
                        let held = *pending == offset && usize::from(offset) < slots;
                        if held {
                            *entry = StreamSlot::Sealed(Arc::clone(&slab), offset);
                        }
                        held
                    }
                    // A digest the slab's rows carry more than once was
                    // rewritten by its first row.
                    StreamSlot::Sealed(sealed, sealed_offset) => {
                        Arc::ptr_eq(sealed, &slab) && *sealed_offset == offset
                    }
                },
                None => false,
            };
            if !sealed {
                return Err(DbCaptureError::InvariantViolation(format!(
                    "page {page_index} waits on slot {offset} of a slab of {slots} slots that \
                     does not hold its digest"
                )));
            }
            final_rows.push(PageMapRow {
                page_index,
                page_digest,
                slab: Some(slab.clone()),
                offset,
            });
        }
        sealed_slabs.push(SlabRef::clone(&slab));
        bytes.clear();
        Ok(())
    }

    pub fn materialize_head_map(
        &self,
        tip_ref: &ObjRef,
    ) -> Result<MaterializedPageMap, PageMapError> {
        let fetch_map = |obj: &ObjRef| -> Result<Vec<u8>, PageMapError> {
            let path = self.dir.join(hex(&obj.object_id));
            let wire = fs::read(&path).map_err(|e| {
                PageMapError::ChainBroken(format!("read map {}: {e}", hex(&obj.object_id)))
            })?;
            let ctx = crate::envelope::ObjectContext {
                account_id: self.account_id,
                keyset_id: self.keyset_id,
                object_id: obj.object_id,
                object_type: ObjectType::PageMap,
                key_epoch: self.key_epoch,
                encoding: recorded_encoding(obj)?,
            };
            crate::envelope::open(self.bmk, &ctx, &wire).map_err(|e| {
                PageMapError::ChainBroken(format!("open map {}: {e:?}", hex(&obj.object_id)))
            })
        };
        materialize_page_map(tip_ref, &fetch_map)
    }

    pub fn capture_page_db(
        &self,
        entry_id: &str,
        source_db: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        head_map: Option<&MaterializedPageMap>,
    ) -> Result<PageDbCapture, DbCaptureError> {
        self.capture_page_db_within(entry_id, source_db, mint_object_id, head_map, None)
    }

    /// [`Staging::capture_page_db`] under a share of the generation closure.
    ///
    /// After the first sweep (when the dirty set is known) and before any
    /// page is copied or sealed, the repack selection is extended until the
    /// entry's projected closure is at most `cap.target` (cap escalation), and
    /// the capture is refused with `DbCaptureError::GenerationClosureOverCap` if
    /// even its fully consolidated closure exceeds `cap.limit`. `None` applies
    /// only the ordinary `2C` repack rule.
    pub fn capture_page_db_within(
        &self,
        entry_id: &str,
        source_db: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        head_map: Option<&MaterializedPageMap>,
        cap: Option<PageDbClosureCap>,
    ) -> Result<PageDbCapture, DbCaptureError> {
        self.capture_page_db_excluding(entry_id, source_db, mint_object_id, head_map, cap, &[])
    }

    /// [`Staging::capture_page_db_within`] with the rows of `exclude_tables`
    /// left out of the backup (the entry's `exclude_tables`; empty for none).
    ///
    /// The capture backs up a masked image of the snapshot: every b-tree of
    /// those tables emptied, its pages freed, and the freelist rebuilt.
    /// Resolving those b-trees from the schema and walking their pages happen
    /// inside the same read transaction that digests and copies the pages, so
    /// the mask describes exactly the snapshot that is backed up.
    /// If this snapshot cannot be masked (see
    /// [`crate::page_exclude::ExcludeRefusal`]), nothing is staged and the
    /// capture returns [`DbCaptureError::ExclusionRefused`].
    pub fn capture_page_db_excluding(
        &self,
        entry_id: &str,
        source_db: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        head_map: Option<&MaterializedPageMap>,
        cap: Option<PageDbClosureCap>,
        exclude_tables: &[String],
    ) -> Result<PageDbCapture, DbCaptureError> {
        self.capture_page_db_excluding_with_age(
            entry_id,
            source_db,
            mint_object_id,
            head_map,
            cap,
            exclude_tables,
            PageVersionAge {
                death_times: &BTreeMap::new(),
                capture_time_ms: 0,
            },
        )
    }

    /// Capture with durable dead-slot observations and an explicit clock for
    /// the page-version age rule. Other capture entry points have no history.
    #[allow(clippy::too_many_arguments)]
    pub fn capture_page_db_excluding_with_age(
        &self,
        entry_id: &str,
        source_db: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        head_map: Option<&MaterializedPageMap>,
        cap: Option<PageDbClosureCap>,
        exclude_tables: &[String],
        age: PageVersionAge<'_>,
    ) -> Result<PageDbCapture, DbCaptureError> {
        let snapshot_dir = self.dir.join("snapshot");
        let closed = ClosedDatabase::find(source_db)?;

        let result = (|| {
            let mut connection = match &closed {
                // Its header declares WAL, but SQLite opens no log here and
                // would report another mode.
                Some(closed) => closed.open()?,
                None => {
                    let connection = open_page_source(source_db)?;
                    let journal_mode: String = connection
                        .query_row("PRAGMA main.journal_mode", [], |row| row.get(0))
                        .map_err(|error| {
                            DbCaptureError::PageSweep(format!("read journal_mode: {error}"))
                        })?;
                    if !journal_mode.eq_ignore_ascii_case("wal") {
                        return Err(DbCaptureError::UnsupportedJournalMode(journal_mode));
                    }
                    connection
                }
            };

            // Both clocks start together so the wall-clock bounds and the
            // measured hold describe the same interval, whatever the scheduler
            // does between these lines and BEGIN.
            let hold_started = Instant::now();
            let read_began = SystemTime::now();
            let transaction = connection.transaction().map_err(|error| {
                DbCaptureError::PageSweep(format!("BEGIN read transaction: {error}"))
            })?;
            let (page_count, page_size) = read_page_geometry(&transaction)?;
            let page_count = usize::try_from(page_count)
                .map_err(|_| DbCaptureError::PageSweep("page_count overflows host size".into()))?;
            let page_size = page_size as usize;
            let slab_pages = slab_pages_for(page_size);
            project_page_map_closure(entry_id, page_count as u64, page_size as u32)?;
            crate::private_fs::create_dir_all(&snapshot_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&snapshot_dir, fs::Permissions::from_mode(0o700))?;
            }

            // Without exclusions the free leaves are backed up as zeros. With
            // them, the masked image's rebuilt freelist covers the old one too.
            let (overrides, exclusion) = if exclude_tables.is_empty() {
                let free_leaves =
                    page_db_free_leaves(&transaction, entry_id, page_count, page_size)?;
                (PageOverrides::free_leaves(&free_leaves, page_size), None)
            } else {
                let (plan, image) = mask_page_db(&transaction, exclude_tables)?;
                let status = exclusion_status(exclude_tables, &plan, &image);
                (PageOverrides::masked(image, page_size), Some(status))
            };
            let (page_digests, dirty_indices) =
                sweep_page_digests(&transaction, page_count, page_size, head_map, &overrides)?;

            // One holder inventory serves both the planner and the page
            // resolution below, so both rank head holders identically and the
            // head is indexed once.
            let head_holders =
                head_map.map(|head| HeadSlotHolders::new(head, &dirty_indices, page_count as u32));
            let repack = match (head_map, &head_holders) {
                (Some(head), Some(holders)) => plan_repack_selection_with_holders(
                    head,
                    holders,
                    &dirty_indices,
                    Some(&page_digests),
                    page_count as u32,
                    page_size as u32,
                    slab_pages,
                    cap,
                    age,
                    LeafBudget::new(entry_id, page_size as u32),
                ),
                _ => RepackSelection::default(),
            };
            if repack.redundancy.candidates > 0 {
                log_redundancy(entry_id, &repack.redundancy);
            }
            // Without a head every page goes into new slabs under a Base map,
            // one slot per distinct digest: the entry's content minimum, which
            // no selection can change.
            let projected_closure = match head_map {
                Some(_) => repack.projected_closure,
                None => page_db_content_minimum(entry_id, &page_digests, page_size as u32),
            };
            let unescalated_closure = match head_map {
                Some(_) => repack.unescalated_closure,
                None => projected_closure,
            };
            check_page_map_closure(&BTreeMap::from([(entry_id.to_string(), projected_closure)]))?;
            if let Some(cap) = cap {
                if projected_closure > cap.limit {
                    return Err(DbCaptureError::GenerationClosureOverCap(
                        crate::staging::GenerationClosureOverCap {
                            used: projected_closure,
                            limit: cap.limit,
                            top_consumers: vec![crate::staging::ClosureConsumer {
                                entry_id: entry_id.to_string(),
                                objects: projected_closure,
                            }],
                            detail: format!(
                                "page-db entry {entry_id} needs {projected_closure} closure objects \
                                 even fully consolidated, and {} remain for it after the \
                                 generation's other entries",
                                cap.limit
                            ),
                        },
                    ));
                }
            }

            let mut pages_to_copy = BTreeSet::new();
            for &idx in &dirty_indices {
                pages_to_copy.insert(idx);
            }
            if let Some(head) = head_map {
                for (&idx, row) in head.rows.range(..page_count as u32) {
                    // Pages leaving a selected slab, and any unchanged page the
                    // head names no slab for, may need their bytes written.
                    let leaves_slot = row
                        .slab
                        .as_ref()
                        .is_none_or(|slab| repack.selected_slabs.contains(&slab.object_id));
                    if leaves_slot {
                        pages_to_copy.insert(idx);
                    }
                }
            }

            let selected_pages = pages_to_copy.len() as u32;
            let selected_ranges = contiguous_ranges(&pages_to_copy) as u32;
            // Resolve pages that cannot keep their own slot in page order, the
            // same order used to assign slots during sealing. A retained head
            // slot needs no bytes, and only the first page of a new digest
            // needs to be copied (or read from the overrides).
            let mut retained_slots = HashMap::new();
            {
                let mut resolved_digests = HashSet::new();
                pages_to_copy.retain(|&index| {
                    let digest = &page_digests[index as usize];
                    if !resolved_digests.insert(digest) {
                        return false;
                    }
                    if let Some(slot) = head_holders.as_ref().and_then(|holders| {
                        holders.first_unselected(digest, &repack.selected_slabs)
                    }) {
                        retained_slots.insert(digest, slot);
                        false
                    } else {
                        true
                    }
                });
            }
            let representatives = pages_to_copy;
            drop(head_holders);

            // Spool just the representatives before releasing the SQLite read
            // transaction, without retaining a database-sized plaintext heap.
            let mut copied_pages = spool_page_ranges(
                &transaction,
                &snapshot_dir.join("pages"),
                &representatives,
                page_size,
                &overrides,
            )?;
            let spooled_pages = representatives
                .iter()
                .filter(|&&idx| !overrides.contains(idx))
                .count();

            transaction.commit().map_err(|error| {
                DbCaptureError::PageSweep(format!("COMMIT read transaction: {error}"))
            })?;
            if let Some(closed) = &closed {
                closed.still_closed()?;
            }
            let read_transaction_hold = hold_started.elapsed();
            let read_ended = SystemTime::now();

            // Pages without their own slot use the retained slot chosen before
            // the spool, or a new slot shared by all pages with the same digest.
            let mut stream_index: HashMap<[u8; 32], StreamSlot> = HashMap::new();

            let mut final_rows: Vec<PageMapRow> = Vec::with_capacity(page_count);
            let mut sealed_slabs: Vec<SlabRef> = Vec::new();

            let mut current_slab_bytes: Vec<u8> = Vec::new();
            // Rows waiting on a slot of the slab being filled. Rows that name
            // a slot of an already sealed slab go straight to `final_rows`.
            let mut current_slab_rows: Vec<(u32, u16, [u8; 32])> = Vec::new();

            let mut reused_slabs_set = BTreeSet::new();
            for idx in 0..page_count as u32 {
                let digest = page_digests[idx as usize];
                let own_slot = if dirty_indices.contains(&idx) {
                    None
                } else {
                    head_map
                        .and_then(|head| head.rows.get(&idx))
                        .and_then(|row| {
                            row.slab
                                .as_ref()
                                .filter(|slab| !repack.selected_slabs.contains(&slab.object_id))
                                .map(|slab| (slab.clone(), row.offset))
                        })
                };
                if let Some((slab, offset)) =
                    own_slot.or_else(|| retained_slots.get(&digest).cloned())
                {
                    reused_slabs_set.insert(slab.object_id);
                    final_rows.push(PageMapRow {
                        page_index: idx,
                        page_digest: digest,
                        slab: Some(slab),
                        offset,
                    });
                    continue;
                }
                match stream_index.get(&digest) {
                    Some(StreamSlot::Sealed(slab, offset)) => {
                        final_rows.push(PageMapRow {
                            page_index: idx,
                            page_digest: digest,
                            slab: Some(Arc::clone(slab)),
                            offset: *offset,
                        });
                        continue;
                    }
                    Some(StreamSlot::Pending(offset)) => {
                        current_slab_rows.push((idx, *offset, digest));
                        continue;
                    }
                    None => {}
                }
                // A new slot: its offset is the slot count before the append,
                // and the slab is sealed once its slot count reaches
                // `slab_pages`, so every offset is below `slab_pages` (at most
                // the target) whatever number of rows shares a slot.
                let start = current_slab_bytes.len();
                if !representatives.contains(&idx) {
                    return Err(DbCaptureError::InvariantViolation(format!(
                        "no bytes selected for the new slab slot at page {idx}"
                    )));
                }
                let slot = u16::try_from(start / page_size)
                    .ok()
                    .filter(|&slot| usize::from(slot) < slab_pages)
                    .ok_or_else(|| {
                        DbCaptureError::InvariantViolation(format!(
                            "page slab already holds {} slots of {slab_pages}",
                            start / page_size
                        ))
                    })?;
                match overrides.get(idx) {
                    Some((bytes, _)) => current_slab_bytes.extend_from_slice(bytes),
                    None => {
                        // The next copied page is this one: both run through the
                        // representatives in ascending order. The digest check
                        // below refuses the page if that ever stops being true.
                        current_slab_bytes.resize(start + page_size, 0);
                        copied_pages.read_exact(&mut current_slab_bytes[start..])?;
                    }
                }
                if current_slab_bytes.len() != start + page_size
                    || *blake3::hash(&current_slab_bytes[start..]).as_bytes() != digest
                {
                    return Err(PageMapError::DigestMismatch(format!("spooled page {idx}")).into());
                }
                current_slab_rows.push((idx, slot, digest));
                stream_index.insert(digest, StreamSlot::Pending(slot));
                if current_slab_bytes.len() / page_size == slab_pages {
                    self.flush_page_slab(
                        &mut current_slab_bytes,
                        &mut current_slab_rows,
                        &mut stream_index,
                        page_size,
                        &mut final_rows,
                        &mut sealed_slabs,
                        mint_object_id,
                    )?;
                }
            }
            self.flush_page_slab(
                &mut current_slab_bytes,
                &mut current_slab_rows,
                &mut stream_index,
                page_size,
                &mut final_rows,
                &mut sealed_slabs,
                mint_object_id,
            )?;
            final_rows.sort_by_key(|r| r.page_index);
            check_new_slab_rows(&final_rows, &sealed_slabs, page_size)?;

            if let Some(head) = head_map {
                let head_positions: HashMap<_, _> = head
                    .rows
                    .values()
                    .filter_map(|row| {
                        row.slab
                            .as_ref()
                            .map(|slab| ((slab.object_id, row.offset), row.page_digest))
                    })
                    .collect();
                let new_slabs: HashSet<_> = sealed_slabs.iter().map(|s| s.object_id).collect();
                for row in &final_rows {
                    if let Some(slab) = &row.slab {
                        if !new_slabs.contains(&slab.object_id) {
                            let Some(digest) = head_positions.get(&(slab.object_id, row.offset))
                            else {
                                return Err(DbCaptureError::InvariantViolation(format!(
                                    "Reuse check failed: no head map row names slab {} at offset {}",
                                    hex(&slab.object_id), row.offset
                                )));
                            };
                            if *digest != row.page_digest {
                                return Err(DbCaptureError::InvariantViolation(format!(
                                    "Reuse check failed: head map row digest mismatch at page {}",
                                    row.page_index
                                )));
                            }
                        }
                    }
                }
            }

            for row in &final_rows {
                if let Some(slab) = &row.slab {
                    if repack.selected_slabs.contains(&slab.object_id) {
                        return Err(DbCaptureError::InvariantViolation(
                            "row names a selected repack slab".into(),
                        ));
                    }
                }
            }
            let mut final_live_slabs = BTreeSet::new();
            for row in &final_rows {
                if let Some(slab) = &row.slab {
                    final_live_slabs.insert(slab.object_id);
                }
            }
            for selected in &repack.selected_slabs {
                if final_live_slabs.contains(selected) {
                    return Err(DbCaptureError::InvariantViolation(
                        "selected slab was not killed".into(),
                    ));
                }
            }

            let mut patch_rows = Vec::new();
            let dead_slabs = dead_slabs_from_rows(final_rows.iter(), page_size as u32);
            // The selection decided the map kind, so the closure it projected
            // and the map emitted here count the same objects.
            let is_base = match head_map {
                None => true,
                Some(_) => repack.is_base,
            };

            let mut live_slabs = BTreeMap::new();
            for row in &final_rows {
                if let Some(slab) = &row.slab {
                    live_slabs
                        .entry(slab.object_id)
                        .or_insert_with(|| slab.clone());
                }
            }
            let (kind, seq, prev, rows_to_emit, map_reused) = if is_base {
                (
                    PageMapKind::Base,
                    0,
                    None,
                    std::mem::take(&mut final_rows),
                    false,
                )
            } else {
                let head = head_map.unwrap();
                for row in &final_rows {
                    let was_same = head
                        .rows
                        .get(&row.page_index)
                        .map(|hr| {
                            hr.page_digest == row.page_digest
                                && hr.slab.as_ref().map(|s| s.object_id)
                                    == row.slab.as_ref().map(|s| s.object_id)
                                && hr.offset == row.offset
                        })
                        .unwrap_or(false);
                    if !was_same {
                        patch_rows.push(row.clone());
                    }
                }
                for (&idx, old_row) in &head.rows {
                    if idx >= page_count as u32 && old_row.slab.is_some() {
                        patch_rows.push(PageMapRow {
                            page_index: idx,
                            page_digest: [0u8; 32],
                            slab: None,
                            offset: 0,
                        });
                    }
                }
                patch_rows.sort_by_key(|r| r.page_index);
                if patch_rows.is_empty() {
                    (
                        head.header.kind,
                        head.header.seq,
                        head.header.prev.clone(),
                        Vec::new(),
                        true,
                    )
                } else {
                    (
                        PageMapKind::Patch,
                        head.header.seq.checked_add(1).ok_or_else(|| {
                            PageMapError::ChainBroken("capture sequence overflow".into())
                        })?,
                        Some(head.tip_ref.clone()),
                        patch_rows,
                        false,
                    )
                }
            };

            let total_slabs_count = final_live_slabs.len() as u64;
            let (map_tip, emitted_maps) = if map_reused {
                (head_map.unwrap().tip_ref.clone(), Vec::new())
            } else {
                let map_slabs = collect_page_map_slab_refs(&rows_to_emit)?;
                let map = PageMap {
                    header: PageMapHeader {
                        format_version: PAGE_MAP_FORMAT_VERSION,
                        kind,
                        entry_id: entry_id.to_string(),
                        page_bytes: page_size as u32,
                        page_count: page_count as u32,
                        seq,
                        prev,
                        chunks: Vec::new(),
                        slabs: map_slabs,
                    },
                    rows: rows_to_emit,
                };

                let mut emitted_maps = Vec::new();
                let map = split_page_map(map, |chunk| {
                    let obj = self.seal_pagemap(chunk, mint_object_id)?;
                    emitted_maps.push(obj.clone());
                    Ok(obj)
                })?;
                let map_plaintext = map.encode()?;
                let map_tip = self.seal_pagemap(&map_plaintext, mint_object_id)?;
                (map_tip, emitted_maps)
            };
            let total_map_objects = if map_reused {
                head_map.unwrap().map_object_count
            } else {
                1 + emitted_maps.len() as u64
                    + if is_base {
                        0
                    } else {
                        head_map.unwrap().map_object_count
                    }
            };
            let closure_objects = total_slabs_count + total_map_objects;
            // The planner chose the selection, and the caller granted its share,
            // against the projection. Both directions of a difference are a
            // defect: an under-projection could exceed the share unseen, and an
            // over-projection could have refused or escalated a capture that fit.
            if closure_objects != projected_closure {
                return Err(DbCaptureError::InvariantViolation(format!(
                    "page-db entry {entry_id} projected {projected_closure} closure objects \
                     but its map names {closure_objects}"
                )));
            }
            let mut entries_counts = BTreeMap::new();
            entries_counts.insert(entry_id.to_string(), closure_objects);
            check_page_map_closure(&entries_counts)?;
            // The share was granted against the projection; a larger real
            // closure would mean the projection miscounted, and the generation
            // gate would refuse the whole capture later. Refuse it here instead,
            // naming the entry.
            if let Some(cap) = cap {
                if closure_objects > cap.limit {
                    return Err(DbCaptureError::GenerationClosureOverCap(
                        crate::staging::GenerationClosureOverCap {
                            used: closure_objects,
                            limit: cap.limit,
                            top_consumers: vec![crate::staging::ClosureConsumer {
                                entry_id: entry_id.to_string(),
                                objects: closure_objects,
                            }],
                            detail: format!(
                                "page-db entry {entry_id} projected {projected_closure} closure \
                                 objects but its map names {closure_objects}"
                            ),
                        },
                    ));
                }
            }

            let reference = |obj: &ObjRef, object_type, staged_locally| ChunkRef {
                object_type,
                object_id: obj.object_id,
                digest: obj.digest,
                raw_len: obj.raw_len,
                encoding_id: obj.encoding_id,
                key_epoch: obj.key_epoch,
                slice: None,
                wire_len: Some(obj.wire_len),
                wire_b3: Some(obj.wire_b3),
                staged_locally,
            };
            let mut closure_only: Vec<_> = emitted_maps
                .iter()
                .map(|obj| reference(obj, ObjectType::PageMap, true))
                .collect();
            if !is_base {
                closure_only.extend(
                    head_map
                        .unwrap()
                        .map_objects
                        .iter()
                        .filter(|obj| obj.object_id != map_tip.object_id)
                        .map(|obj| reference(obj, ObjectType::PageMap, false)),
                );
            }
            let new_slabs: HashSet<_> = sealed_slabs.iter().map(|slab| slab.object_id).collect();
            closure_only.extend(live_slabs.values().map(|slab| {
                reference(
                    &slab.to_obj_ref(),
                    ObjectType::Slab,
                    new_slabs.contains(&slab.object_id),
                )
            }));
            let staged_item = StagedItem {
                path: entry_id.to_string(),
                mode: source_mode(source_db)?,
                raw_len: (page_count as u64) * (page_size as u64),
                digest: map_tip.digest,
                is_db: true,
                chunks: vec![reference(&map_tip, ObjectType::PageMap, !map_reused)],
                closure_only,
            };

            let capture_cost = CaptureCost::from_staged_items(
                std::slice::from_ref(&staged_item),
                spooled_pages as u64 * page_size as u64,
            );

            let status = PageDbStatus {
                page_count: page_count as u32,
                seq,
                is_base,
                slabs_written: sealed_slabs.len(),
                slabs_reused: reused_slabs_set.len(),
                repacked_slabs: repack.selected_slabs.len(),
                age_repacked_slabs: repack.age_rule_slabs,
                oldest_dead_page_version_age_days: dead_slabs
                    .iter()
                    .map(|slab| {
                        age.death_times
                            .get(slab)
                            .copied()
                            .unwrap_or(age.capture_time_ms)
                    })
                    .min()
                    .map(|death| age.capture_time_ms.saturating_sub(death) / (24 * 60 * 60 * 1000)),
                // Set by the caller, which knows where the head map came from.
                head_map_source: None,
                closure_objects,
                cap_escalation: cap.map(|cap| CapEscalationStatus {
                    target: cap.target,
                    limit: cap.limit,
                    unescalated_closure,
                    projected_closure,
                    fired: repack.escalated,
                    slabs_repacked: repack.escalation_slabs,
                    pages_moved: repack.escalation_pages,
                }),
                selected_pages,
                selected_ranges,
                zeroed_pages: overrides.zeroed() as u32,
                read_transaction_hold,
                read_began: Some(read_began),
                read_ended: Some(read_ended),
            };

            Ok(PageDbCapture {
                items: vec![staged_item],
                status,
                dead_slabs,
                capture_cost,
                read_transaction_hold,
                page_digests,
                map_tip,
                slabs_sealed: sealed_slabs,
                exclusion,
                redundancy: repack.redundancy,
            })
        })();

        // A database that changes while it is read can look damaged, or as if
        // its tables couldn't be left out. The cause is what gets reported. An
        // error of writing the backup stays as it is, whatever the module does.
        let result = match (&closed, result) {
            (Some(closed), Err(error)) if error.is_source_fault() => {
                Err(closed.still_closed().err().unwrap_or(error))
            }
            (_, result) => result,
        };
        let cleanup = remove_plaintext_snapshot_dir(&snapshot_dir);
        match (result, cleanup) {
            (Ok(capture), Ok(())) => Ok(capture),
            (Err(capture), Ok(())) => Err(capture),
            (Ok(_), Err(cleanup)) => Err(cleanup),
            (Err(capture), Err(cleanup)) => Err(DbCaptureError::CaptureAndCleanupFailed {
                capture: Box::new(capture),
                cleanup: Box::new(cleanup),
            }),
        }
    }

    /// Capture one WholeDb entry: snapshot → integrity check → chunk +
    /// seal via the normal staging path → DELETE the plaintext
    /// snapshot (delete-after-seal; the 0700 subdir is removed
    /// before returning, success or error).
    pub fn capture_whole_db(
        &self,
        // Names the entry in the log line; the caller assigns entries, while a
        // WholeDb item's path is always the single database filename.
        entry_id: &str,
        source_db: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
    ) -> Result<Vec<StagedItem>, DbCaptureError> {
        crate::private_fs::create_dir_all(&self.dir)?;
        let snap_dir = self.dir.join("snapshot");
        crate::private_fs::create_dir_all(&snap_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&snap_dir, fs::Permissions::from_mode(0o700))?;
        }

        let result = (|| {
            let snap = snap_dir.join("db-snapshot");
            snapshot_db(source_db, &snap, crate::staging::CAPTURE_HOLD_DEADLINE)?;
            // Zero before the integrity check, so the check covers the image
            // that is actually chunked and uploaded.
            let zeroed = zero_snapshot_free_leaves(entry_id, &snap)?;
            integrity_check(&snap)?;
            let mut item = self.stage_file(&snap, mint_object_id, dedup)?;
            item.mode = source_mode(source_db)?;
            tracing::debug!(
                entry_id,
                n_zeroed_pages = zeroed,
                "copied a whole database for the backup"
            );
            Ok(vec![item])
        })();

        let cleanup = remove_plaintext_snapshot_dir(&snap_dir);
        match (result, cleanup) {
            (Ok(items), Ok(())) => Ok(items),
            (Err(capture), Ok(())) => Err(capture),
            (Ok(_), Err(cleanup)) => Err(cleanup),
            // The capture error explains the discarded work; the cleanup error
            // warns that the decrypted database may still be on disk.
            (Err(capture), Err(cleanup)) => Err(DbCaptureError::CaptureAndCleanupFailed {
                capture: Box::new(capture),
                cleanup: Box::new(cleanup),
            }),
        }
    }
}

#[cfg(test)]
#[path = "capture_db/tests/mod.rs"]
mod tests;
