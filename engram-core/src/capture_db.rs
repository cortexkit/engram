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
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, OpenFlags};

use crate::commit::ObjRef;
use crate::dedup::DedupMap;
use crate::envelope::{Encoding, ObjectType};
use crate::private_fs::hex;
pub use crate::reference_budget::PageDbClosureCap;
use crate::staging::{
    CapEscalationStatus, CaptureCost, ChunkRef, PageDbExclusionStatus, PageDbStatus, StageError,
    StagedItem, Staging,
};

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
/// `slab` is shared: a slab holds up to 256 pages, and every row naming it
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

// The production-Worker sweep stored a 1.25 MiB ciphertext object while 6,
// 12, and 16 MiB objects lost the connection. Emit PageMaps in the largest
// demonstrated-safe class, retaining 4.75 MiB (79%) below the first failure.
// The 32 bytes are the raw envelope's plaintext prefix and AEAD tag. Every
// map object the writer seals is planned within this budget, so sealing
// refuses anything larger as a writer defect.
pub(crate) const PAGE_MAP_CHUNK_PLAINTEXT_BUDGET: usize = 5 * 1024 * 1024 / 4 - 32;
// The emitter stays below the seal ceiling: a 1,310,763-byte upload succeeded
// in production, while a 6,291,499-byte upload lost the connection.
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

// Limit leaves to 2048 rows and indexes to 64 children so neither dictionaries
// nor child lists grow without bound. With a 24-byte entry id, worst-case JSON
// references give at most 1,063,532 plaintext bytes for a leaf (including rows)
// and 30,252 for an index, below the 1.25 MiB emission budget. Larger entry ids
// are checked in the pre-staging projection.
const PAGE_MAP_LEAF_ROWS: usize = 2048;
const PAGE_MAP_FANOUT: usize = 64;
fn split_page_map(
    mut map: PageMap,
    mut seal: impl FnMut(&[u8]) -> Result<ObjRef, DbCaptureError>,
) -> Result<PageMap, DbCaptureError> {
    let budget = PAGE_MAP_CHUNK_PLAINTEXT_BUDGET;
    // This preflight encode is bounded to a leaf, not the whole database. It
    // validates an inline root before any child objects can be staged.
    if map.rows.len() <= PAGE_MAP_LEAF_ROWS && map.encode()?.len() <= budget {
        return Ok(map);
    }

    map.header.slabs.clear();
    let mut child = PageMap {
        header: map.header.clone(),
        rows: Vec::new(),
    };
    child.header.prev = None;
    for rows in map.rows.chunks(PAGE_MAP_LEAF_ROWS) {
        child.rows = rows.to_vec();
        let encoded = child.encode()?;
        if encoded.len() > budget {
            return Err(PageMapError::InternalSizeBound("leaf exceeds budget".into()).into());
        }
        map.header.chunks.push(seal(&encoded)?);
    }
    map.rows.clear();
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
    let slab = SlabRef {
        object_id: [255; 16],
        digest: [255; 32],
        encoding_id: u8::MAX,
        key_epoch: u32::MAX,
        raw_len: u64::MAX,
        wire_len: u64::MAX,
        wire_b3: [255; 32],
    };
    let budget = PAGE_MAP_CHUNK_PLAINTEXT_BUDGET;
    // A new Base map can discard every old slab and map. Before reading pages,
    // reject only if no capture of this entry could fit the object limit: a
    // Base map plus at least one slab. How many slabs the content needs is
    // known only after the sweep, which checks the exact projection.
    check_page_map_closure(&BTreeMap::from([(
        entry_id.to_string(),
        page_db_closure_floor(pages),
    )]))?;

    // Distinct slabs and oversized entry ids can exceed the plaintext budget.
    // Validate a leaf with maximum-width references before scanning or staging
    // pages, so an impossible map is refused without staging its database.
    let root = PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Patch,
            entry_id: entry_id.into(),
            page_bytes,
            page_count: u32::MAX,
            seq: 30,
            prev: Some(slab.to_obj_ref()),
            chunks: vec![slab.to_obj_ref(); PAGE_MAP_FANOUT],
            slabs: Vec::new(),
        },
        rows: Vec::new(),
    };
    let mut leaf = root.clone();
    leaf.header.chunks.clear();
    leaf.header.slabs = vec![slab; PAGE_MAP_LEAF_ROWS];
    if leaf.encode()?.len() + PAGE_MAP_LEAF_ROWS * PAGE_MAP_ROW_BYTES > budget {
        return Err(PageMapError::InternalSizeBound("projected leaf exceeds budget".into()).into());
    }
    if root.encode()?.len() > budget {
        return Err(PageMapError::InternalSizeBound("projected root exceeds budget".into()).into());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PageMapError {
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

/// Snapshot `source_db` with the backup API into `dest` (a fresh file
/// in a 0700 dir). The whole database is copied in one step so another
/// connection cannot commit between steps and restart the backup. In WAL mode,
/// the source's writers remain unblocked because the backup holds a snapshot;
/// only checkpointing is deferred for the sub-second copy duration of WholeDb
/// stores. Multi-gigabyte stores use PageDb instead. In rollback-journal mode,
/// the copy holds a SHARED lock and blocks writers for its duration, which is
/// preferable to an unbounded restart storm. Acquiring the read transaction
/// retries every 50ms when busy/locked, bounded by `max_wall`.
fn snapshot_db(source_db: &Path, dest: &Path, max_wall: Duration) -> Result<(), DbCaptureError> {
    let src = Connection::open_with_flags(
        source_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| DbCaptureError::Open(format!("open source read-only: {e}")))?;
    src.busy_timeout(Duration::ZERO)
        .map_err(|e| DbCaptureError::Open(format!("disable source busy timeout: {e}")))?;
    // SQLite inherits the database mode for its journal files.
    crate::private_fs::open_options()
        .create_new(true)
        .open(dest)?;
    let mut dst = Connection::open(dest)
        .map_err(|e| DbCaptureError::Open(format!("open snapshot dest: {e}")))?;

    let backup =
        Backup::new(&src, &mut dst).map_err(|e| DbCaptureError::Backup(format!("init: {e}")))?;
    let deadline = std::time::Instant::now() + max_wall;
    loop {
        match backup
            .step(-1)
            .map_err(|e| DbCaptureError::Backup(format!("step: {e}")))?
        {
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

/// `PRAGMA integrity_check` on the finished snapshot (§8.2 MUST).
pub(crate) fn integrity_check(db: &Path) -> Result<(), DbCaptureError> {
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| DbCaptureError::Open(format!("open snapshot for check: {e}")))?;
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
pub(crate) fn restored_integrity_check(db: &Path) -> Result<(), DbCaptureError> {
    let conn = Connection::open_with_flags(
        sqlite_uri(db, "mode=ro&immutable=1")?,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| DbCaptureError::Open(format!("open restored database for check: {e}")))?;
    let result: String = conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .map_err(|e| DbCaptureError::IntegrityFailed(format!("check query: {e}")))?;
    if result != "ok" {
        return Err(DbCaptureError::IntegrityFailed(result));
    }
    Ok(())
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
    Connection::open_with_flags(
        sqlite_read_only_uri(path)?,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| DbCaptureError::Open(format!("open PageDb source mode=ro: {error}")))
}

/// A PageDb source's current page count and page size, read through the same
/// `mode=ro` connection capture uses, without reading any page.
///
/// A WAL database whose `-wal` companion is absent is refused before opening,
/// exactly as capture refuses it: opening could create the companion and hide
/// the condition from the capture that follows.
pub fn page_db_geometry(path: &Path) -> Result<(u64, u32), DbCaptureError> {
    if header_declares_wal(path) && !wal_companion_present(path) {
        return Err(DbCaptureError::PageSweep(format!(
            "{}: the -wal companion is absent",
            path.display()
        )));
    }
    let connection = open_page_source(path)?;
    read_page_geometry(&connection)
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

/// True when the `-wal` companion of a WAL database is present.
///
/// The `-shm` is deliberately not required: it is a rebuildable index over the
/// `-wal`, and SQLite recreates it. Measured on the bundled build: main+wal reads
/// correctly, main+shm reads stale. The `-wal` is the load-bearing companion.
fn wal_companion_present(path: &Path) -> bool {
    let mut name = path.as_os_str().to_os_string();
    name.push("-wal");
    Path::new(&name).exists()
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
/// A slab that does not compress (random or already-encrypted pages) costs
/// what it did as Raw: a full 256 x 4 KiB slab plus the envelope's 32 bytes
/// of prefix and tag is just over 1 MiB of ciphertext, so it pads to the next
/// bucket, 1.25 MiB. Slabs stay at 256 pages because the repack arithmetic
/// and closure bounds in `CLOUD_PLANE_V2_PAGEMAP.md` are derived from it.
pub const SLAB_ENCODING: Encoding = Encoding::Zstd;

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
        return 256;
    }
    (4 * 1024 * 1024 / page_bytes).min(256)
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

fn read_page_map_tree(
    bytes: &[u8],
    root: &PageMapHeader,
    fetch: &dyn Fn(&ObjRef) -> Result<Vec<u8>, PageMapError>,
    objects: &mut BTreeMap<[u8; 16], ObjRef>,
    rows: &mut Vec<PageMapRow>,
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
    rows.extend(node.rows);
    for child in node.header.chunks {
        if objects.insert(child.object_id, child.clone()).is_some() {
            return Err(PageMapError::ChainBroken("duplicate chunk or cycle".into()));
        }
        read_page_map_tree(&fetch(&child)?, root, fetch, objects, rows, depth + 1)?;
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
        let bytes = fetch_map(&current_ref)?;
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

    let mut rows_map: BTreeMap<u32, PageMapRow> = known
        .take()
        .filter(|_| anchored)
        .map(|known| known.rows)
        .unwrap_or_default();
    for map in chain.iter().rev() {
        let rows = if !map.header.chunks.is_empty() {
            let mut chunk_rows = Vec::new();
            for chunk_ref in &map.header.chunks {
                map_objects.insert(chunk_ref.object_id, chunk_ref.clone());
                let chunk_bytes = fetch_map(chunk_ref)?;
                if map.header.format_version == LEGACY_PAGE_MAP_FORMAT_VERSION {
                    chunk_rows.extend(decode_page_map_rows(&chunk_bytes, &map.header.slabs)?);
                } else {
                    read_page_map_tree(
                        &chunk_bytes,
                        &map.header,
                        fetch_map,
                        &mut map_objects,
                        &mut chunk_rows,
                        0,
                    )?;
                }
            }
            chunk_rows
        } else {
            map.rows.clone()
        };

        for row in rows {
            if row.slab.is_none() {
                rows_map.remove(&row.page_index);
            } else {
                rows_map.insert(row.page_index, row);
            }
        }
    }

    let expected_count = tip.header.page_count as usize;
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
        if max_idx >= tip.header.page_count {
            return Err(PageMapError::Incomplete(format!(
                "stray high row at index {max_idx} >= page_count {}",
                tip.header.page_count
            )));
        }
    }

    Ok(MaterializedPageMap {
        tip_ref: tip_ref.clone(),
        header: tip.header.clone(),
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
    /// Whether the selection was extended past the `2C` rule to meet a
    /// closure target (cap escalation).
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

/// Objects `split_page_map` seals for a map of `rows` rows besides the root
/// the capture seals last: none when the rows fit one object, otherwise one
/// leaf per `PAGE_MAP_LEAF_ROWS` rows plus the index levels above them.
///
/// A map of at most `PAGE_MAP_LEAF_ROWS` rows always fits one object, because
/// `project_page_map_closure` refuses (before any page is read) an entry whose
/// widest possible leaf of that many rows would exceed the object budget.
pub fn page_map_split_objects(rows: u64) -> u64 {
    if rows <= PAGE_MAP_LEAF_ROWS as u64 {
        return 0;
    }
    let mut level = rows.div_ceil(PAGE_MAP_LEAF_ROWS as u64);
    let mut objects = level;
    while level > PAGE_MAP_FANOUT as u64 {
        level = level.div_ceil(PAGE_MAP_FANOUT as u64);
        objects += level;
    }
    objects
}

/// The closure of a PageDb entry of `page_count` pages when every page takes
/// its own slot: `C = ceil(page_count / SLAB_PAGES)` new slabs named by a Base
/// map (a root plus its split objects), with no predecessor chain.
///
/// A capture writes one slot per distinct page digest, so this is an upper
/// bound of the smallest closure the entry can have
/// ([`page_db_content_minimum`]); the two are equal only when no two pages
/// share content. It remains in use where an upper bound is the safe answer
/// before any page has been read, such as the closure reserves of entries not
/// yet captured.
pub fn page_db_geometric_closure(page_count: u64, page_bytes: u32) -> u64 {
    page_count.div_ceil(slab_pages_for(page_bytes as usize) as u64)
        + 1
        + page_map_split_objects(page_count)
}

/// The smallest closure a PageDb entry can have once its pages are known:
/// one slot per distinct page digest (`distinct_pages`), packed into full
/// slabs and one short tail, named by a Base map of `page_count` rows with no
/// predecessor chain. A capture without a head emits exactly this, and cap
/// escalation reaches exactly this when it selects every slab.
pub fn page_db_content_minimum(distinct_pages: u64, page_count: u64, page_bytes: u32) -> u64 {
    distinct_pages.div_ceil(slab_pages_for(page_bytes as usize) as u64)
        + 1
        + page_map_split_objects(page_count)
}

/// A floor of [`page_db_content_minimum`] that needs no page read: a Base map
/// and, when the entry has any page, at least one slab.
fn page_db_closure_floor(page_count: u64) -> u64 {
    u64::from(page_count > 0) + 1 + page_map_split_objects(page_count)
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

/// Exact count of what one PageDb capture adds to the generation closure,
/// maintained while slabs are added to the repack selection.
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
    /// Set when the redundancy rule selected slabs: the capture then emits a
    /// Base whatever the other Base conditions say.
    force_base: bool,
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
    fn new(
        head: &'a MaterializedPageMap,
        holders: &'a HeadSlotHolders,
        dirty_indices: &BTreeSet<u32>,
        page_digests: Option<&[[u8; 32]]>,
        new_page_count: u32,
        page_bytes: u32,
        slab_pages: usize,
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

    /// The capture's own Base rule (`CLOUD_PLANE_V2_PAGEMAP.md` §2), which
    /// counts dirty pages only. A capture that repacks (any rule selected a
    /// slab, or escalation fired) also takes a Base when its changed rows
    /// (dirty plus moved) reach half the file, the rule as the spec states it:
    /// a Patch that rewrites most rows costs as many map objects as a Base and
    /// keeps the whole predecessor chain in the closure as well. This matters
    /// for any rule, because one slot can carry millions of rows: repacking
    /// the slab that holds it moves them all. A capture whose redundancy rule
    /// fired always takes a Base (`force_base`).
    fn is_base(&self, escalated: bool) -> bool {
        self.head.header.seq >= 30
            || self.dirty >= self.new_page_count / 2
            || self.page_bytes_changed
            || self.force_base
            || ((escalated || !self.selected.is_empty())
                && self.changed_rows() >= self.new_page_count / 2)
    }

    fn project(&self, escalated: bool) -> ClosureProjection {
        let is_base = self.is_base(escalated);
        let changed_rows = self.changed_rows();
        let map_objects = if is_base {
            1 + page_map_split_objects(self.new_page_count as u64)
        } else if changed_rows == 0 {
            // A Patch with no row would repeat the head, so the capture names
            // the head map itself and adds no root.
            self.head.map_object_count
        } else {
            1 + self.head.map_object_count + page_map_split_objects(changed_rows as u64)
        };
        ClosureProjection {
            slabs: self.survivors + self.revived + self.stream_slots.div_ceil(self.slab_pages),
            map_objects,
            stream_pages: self.stream_pages,
            is_base,
        }
    }
}
/// Choose the slabs one capture repacks (`CLOUD_PLANE_V2_PAGEMAP.md` §4).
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
/// projected closure exceeds it: keep selecting surviving slabs, fewest pages
/// to move first, and then slabs kept alive only by reused pages, until the
/// projection fits or nothing is left to select. With everything selected the
/// projection is [`page_db_content_minimum`]; the caller checks a projection
/// still over target against its hard limit and refuses the capture above it.
///
/// `page_digests` are the swept digests of the capture, indexed by page; with
/// them the projection is exact, because it resolves every changed and moved
/// page the way the capture will (own slot, head holder, then one new slot per
/// distinct digest). Without them each dirty page is counted as its own new
/// slot, and `C` counts one slot per page.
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
        closure_target,
        age,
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
    closure_target: Option<u64>,
    age: PageVersionAge<'_>,
) -> RepackSelection {
    let mut model = CaptureClosureModel::new(
        head_map,
        holders,
        dirty_indices,
        page_digests,
        new_page_count,
        page_bytes,
        slab_pages,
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

    let unescalated = model.project(false);
    let rule_slabs = model.selected.len();
    let mut escalated = false;
    if let Some(target) = closure_target.filter(|&target| unescalated.total() > target) {
        escalated = true;
        // Surviving slabs first, cheapest first: each costs its live pages
        // plus any changed pages that would have been reused from it.
        let mut survivors: Vec<([u8; 16], usize)> = model
            .live_after
            .iter()
            .filter(|(slab, _)| !model.selected.contains(*slab))
            .map(|(&slab, &live)| {
                (
                    slab,
                    live + model.chosen_pages.get(&slab).copied().unwrap_or(0),
                )
            })
            .collect();
        survivors.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        for (slab, _) in survivors {
            if model.project(true).total() <= target {
                break;
            }
            model.select(slab);
        }
        // Then slabs named only through reuse. Excluding one sends its
        // reusing pages to their next candidate, which may revive another
        // slab, so the cheapest is re-chosen after every step.
        while model.project(true).total() > target {
            // Excluding a reuse-only slab changes which candidate serves each
            // digest. Re-evaluate the minimum after that dependency changes;
            // a static sorted order could repack a now-expensive revived slab.
            let next = model
                .chosen_pages
                .iter()
                .filter(|(slab, _)| !model.live_after.contains_key(*slab))
                .min_by_key(|(slab, pages)| (**pages, **slab))
                .map(|(slab, _)| *slab);
            let Some(next) = next else { break };
            model.select(next);
        }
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

/// The `2C` rule, counted in slots. Returns whether it fired.
///
/// Progress proof. Let `l` be the slabs that survive before any selection.
/// The rule tries the under-half slabs in one fixed order on a clone of the
/// model and keeps the shortest run whose exact projection names fewer than
/// `l` slabs (survivors, revived slabs and new slabs together) and a closure
/// no larger than the projection with nothing selected; when no run does
/// both, it keeps none. Therefore:
/// - it terminates: each under-half slab is tried at most once;
/// - it never grows the closure: a kept run is no larger by construction,
///   and the projection is exactly what the capture emits;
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
/// could recur on later nights for further small gains. The floor is a full
/// slab's worth of slots in objects, and the share keeps the bar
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

/// The log line a capture prints when the redundancy rule had candidates:
/// what it selected, the projected closure before and after, and, when it
/// did not fire, why.
fn redundancy_log_line(entry_id: &str, effect: &RedundancyEffect) -> String {
    let mut line = format!(
        "engram: page-db capture {entry_id} redundancy_slabs={} projected_before={} \
         projected_after={} fired={}",
        effect.slabs, effect.closure_before, effect.closure_after, effect.fired
    );
    if !effect.fired {
        let saving = effect.closure_before - effect.best_closure;
        if saving == 0 {
            line.push_str(" reason=\"no run of candidates shrinks the closure\"");
        } else {
            line.push_str(&format!(
                " reason=\"best run saves {saving} objects, below the minimum of {}\"",
                effect.minimum_saving
            ));
        }
    }
    line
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
/// the exact projection is recorded after each. The rule keeps the run with
/// the smallest closure among those that name fewer slabs than before it and
/// a smaller closure (ties keep the shorter run), then replays that run on
/// the model and forces the Base there too. So the rule never grows the
/// closure, a bad candidate costs only the candidates after it, and the
/// projection that justified the selection is the Base the capture emits.
///
/// The best run is kept only when it saves at least
/// [`redundancy_minimum_saving`] objects; otherwise the rule selects nothing
/// and the effect records what it would have saved.
fn select_redundant_slabs(model: &mut CaptureClosureModel<'_>) -> RedundancyEffect {
    let before = model.project(false);
    let mut effect = RedundancyEffect {
        candidates: 0,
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
    effect.candidates = queue.len();
    if queue.is_empty() {
        return effect;
    }

    let mut probe = model.clone();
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
/// A cached map is valid for a capture only when all three parts match the
/// head the capture is about to patch: the entry, the published manifest that
/// is the device's head, and the content digest of the map tip that manifest
/// names for the entry. The digest matters because the manifest id alone does
/// not pin the map's content (two attempts from one head share a `seq`, and a
/// cache file can outlive the head it was written for).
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
                eprintln!(
                    "engram: page-db capture {entry_id}: free pages copied as they are, not \
                     zeroed, because the freelist does not add up: {reason}"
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
        eprintln!(
            "engram: whole-db capture {entry_id}: free pages copied as they are, not zeroed, \
             because {reason}"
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
/// refusal is visible before the next capture skips the entry. A WAL database
/// whose `-wal` companion is absent is refused before opening, as capture
/// refuses it.
pub fn check_page_db_exclusion(
    path: &Path,
    exclude_tables: &[String],
) -> Result<crate::page_exclude::MaskedExclusion, DbCaptureError> {
    if header_declares_wal(path) && !wal_companion_present(path) {
        return Err(DbCaptureError::PageSweep(format!(
            "{}: the -wal companion is absent",
            path.display()
        )));
    }
    let mut connection = open_page_source(path)?;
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
    let mut expected_page = 1u64;
    while let Some(row) = rows
        .next()
        .map_err(|e| DbCaptureError::PageSweep(format!("read dbpage row: {e}")))?
    {
        let number: u64 = row
            .get(0)
            .map_err(|e| DbCaptureError::PageSweep(format!("read page number: {e}")))?;
        let page = row
            .get_ref(1)
            .and_then(|v| v.as_blob().map_err(Into::into))
            .map_err(|e| DbCaptureError::PageSweep(format!("read page bytes: {e}")))?;
        if number != expected_page || page.len() != page_size {
            return Err(DbCaptureError::PageSweep(format!(
                "dbpage shape mismatch: expected page {expected_page} of {page_size} bytes, got {number} of {} bytes", page.len()
            )));
        }
        let index = (number - 1) as u32;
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
/// read transaction is held. Sparse logical offsets let sealing read by page
/// index without a second offset map.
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
    let mut next_offset = 0;
    #[cfg(test)]
    let mut spooled = 0usize;
    // sqlite_dbpage seeks only for pgno equality. A BETWEEN query scans the
    // entire database, so repeating it for dirty ranges costs ranges × pages.
    let mut statement = transaction
        .prepare("SELECT pgno, data FROM sqlite_dbpage WHERE pgno = ?1")
        .map_err(|e| DbCaptureError::PageSweep(format!("prepare dbpage copy: {e}")))?;
    for &index in selected.iter().filter(|&&index| !overrides.contains(index)) {
        let mut rows = statement
            .query([u64::from(index) + 1])
            .map_err(|e| DbCaptureError::PageSweep(format!("query dbpage copy: {e}")))?;
        while let Some(row) = rows
            .next()
            .map_err(|e| DbCaptureError::PageSweep(format!("read copy row: {e}")))?
        {
            let number: u64 = row
                .get(0)
                .map_err(|e| DbCaptureError::PageSweep(format!("read copy pgno: {e}")))?;
            let page = row
                .get_ref(1)
                .and_then(|v| v.as_blob().map_err(Into::into))
                .map_err(|e| DbCaptureError::PageSweep(format!("read copy page bytes: {e}")))?;
            let offset = (number - 1) * page_size as u64;
            if offset != next_offset {
                file.seek(SeekFrom::Start(offset))?;
            }
            file.write_all(page)?;
            next_offset = offset + page_size as u64;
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
    file.flush()?;
    Ok(std::io::BufReader::with_capacity(
        1024 * 1024,
        file.into_inner().map_err(|e| e.into_error())?,
    ))
}

fn seek_spooled_page<R: Read + Seek>(
    reader: &mut std::io::BufReader<R>,
    file_offset: u64,
    next_read_offset: u64,
) -> std::io::Result<()> {
    if file_offset == next_read_offset {
        return Ok(());
    }
    // Keep read-ahead across forward gaps, including skipped duplicate or
    // overridden pages. The first read and backward moves use absolute seeks.
    match file_offset
        .checked_sub(next_read_offset)
        .and_then(|delta| i64::try_from(delta).ok())
    {
        Some(delta) => reader.seek_relative(delta),
        None => reader.seek(SeekFrom::Start(file_offset)).map(|_| ()),
    }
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

        let result = (|| {
            if header_declares_wal(source_db) && !wal_companion_present(source_db) {
                return Err(DbCaptureError::PageSweep(format!(
                    "{}: the -wal companion is absent, so this database would be read at its \
                     last checkpoint and silently omit every commit after it",
                    source_db.display()
                )));
            }

            let mut connection = open_page_source(source_db)?;
            let journal_mode: String = connection
                .query_row("PRAGMA main.journal_mode", [], |row| row.get(0))
                .map_err(|error| {
                    DbCaptureError::PageSweep(format!("read journal_mode: {error}"))
                })?;
            if !journal_mode.eq_ignore_ascii_case("wal") {
                return Err(DbCaptureError::UnsupportedJournalMode(journal_mode));
            }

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
                    cap.map(|cap| cap.target),
                    age,
                ),
                _ => RepackSelection::default(),
            };
            if repack.redundancy.candidates > 0 {
                eprintln!("{}", redundancy_log_line(entry_id, &repack.redundancy));
            }
            // Without a head every page goes into new slabs under a Base map,
            // one slot per distinct digest: the entry's content minimum, which
            // no selection can change.
            let projected_closure = match head_map {
                Some(_) => repack.projected_closure,
                None => {
                    let distinct = page_digests.iter().collect::<HashSet<_>>().len();
                    page_db_content_minimum(distinct as u64, page_count as u64, page_size as u32)
                }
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

            // Spool the selected pages to private disk storage so sealing happens
            // after COMMIT without retaining a database-sized plaintext heap.
            let mut copied_pages = spool_page_ranges(
                &transaction,
                &snapshot_dir.join("pages"),
                &pages_to_copy,
                page_size,
                &overrides,
            )?;
            let spooled_pages = pages_to_copy
                .iter()
                .filter(|&&idx| !overrides.contains(idx))
                .count();

            transaction.commit().map_err(|error| {
                DbCaptureError::PageSweep(format!("COMMIT read transaction: {error}"))
            })?;
            let read_transaction_hold = hold_started.elapsed();
            let read_ended = SystemTime::now();

            // Every page whose own head slot is not kept resolves, in order, to
            // the first unselected head slab holding its digest
            // (`head_holders`, the inventory the closure model ranked), then
            // to a slot this capture already wrote for the digest
            // (`stream_index`), and only then to a new slot. A digest with an
            // unselected head holder never reaches the stream, so the two
            // never disagree.
            let mut stream_index: HashMap<[u8; 32], StreamSlot> = HashMap::new();

            let mut final_rows: Vec<PageMapRow> = Vec::with_capacity(page_count);
            let mut sealed_slabs: Vec<SlabRef> = Vec::new();

            let mut current_slab_bytes: Vec<u8> = Vec::new();
            // Rows waiting on a slot of the slab being filled. Rows that name
            // a slot of an already sealed slab go straight to `final_rows`.
            let mut current_slab_rows: Vec<(u32, u16, [u8; 32])> = Vec::new();

            let mut reused_slabs_set = BTreeSet::new();
            let mut next_read_offset = u64::MAX;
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
                if let Some((slab, offset)) = own_slot.or_else(|| {
                    head_holders.as_ref().and_then(|holders| {
                        holders.first_unselected(&digest, &repack.selected_slabs)
                    })
                }) {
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
                // 256) whatever number of rows shares a slot.
                let start = current_slab_bytes.len();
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
                        let file_offset = idx as u64 * page_size as u64;
                        seek_spooled_page(&mut copied_pages, file_offset, next_read_offset)?;
                        current_slab_bytes.resize(start + page_size, 0);
                        copied_pages.read_exact(&mut current_slab_bytes[start..])?;
                        next_read_offset = file_offset + page_size as u64;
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
            // Every page is resolved: release the holder inventory before
            // the validation below builds its own head-sized indexes.
            drop(head_holders);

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
                mode: crate::staging::captured_mode(&fs::metadata(source_db)?),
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
                selected_pages: pages_to_copy.len() as u32,
                selected_ranges: contiguous_ranges(&pages_to_copy) as u32,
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
    /// snapshot (§7: delete-after-seal; the 0700 subdir is removed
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
            item.mode = crate::staging::captured_mode(&fs::metadata(source_db)?);
            eprintln!("engram: whole-db capture {entry_id} zeroed={zeroed}");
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
mod tests {
    use super::*;
    use crate::chunker::FIXED_CHUNK;
    use crate::dedup::{DedupMap, MapRow};
    #[cfg(unix)]
    use crate::staging::StageError;
    use crate::staging::{CaptureRoots, Staging};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    };
    use std::thread;

    fn tempdir(label: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "engram-dbcap-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn sparse_spool_retains_read_ahead_and_page_bytes() {
        struct CountedFile {
            file: fs::File,
            bytes: usize,
            reads: usize,
        }
        impl Read for CountedFile {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                let len = self.file.read(bytes)?;
                self.bytes += len;
                self.reads += 1;
                Ok(len)
            }
        }
        impl Seek for CountedFile {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                self.file.seek(pos)
            }
        }

        let dir = tempdir("sparse-read-ahead");
        let path = dir.join("pages");
        let page_size = 4096;
        let capacity = 1024 * 1024;
        // Holes stand for unselected pages. Both short and beyond-buffer gaps
        // occur, and the second pass also checks backward and contiguous moves.
        let selected = [1u64, 3, 7, 8, 31, 127, 257, 261, 511, 800];
        let mut file = fs::File::create(&path).unwrap();
        file.set_len(1024 * page_size).unwrap();
        for index in selected {
            file.seek(SeekFrom::Start(index * page_size)).unwrap();
            file.write_all(&vec![index as u8; page_size as usize])
                .unwrap();
        }
        drop(file);
        let mut reader = std::io::BufReader::with_capacity(
            capacity,
            CountedFile {
                file: fs::File::open(&path).unwrap(),
                bytes: 0,
                reads: 0,
            },
        );
        let mut next = u64::MAX;
        let mut page = vec![0; page_size as usize];
        for index in selected {
            let offset = index * page_size;
            seek_spooled_page(&mut reader, offset, next).unwrap();
            reader.read_exact(&mut page).unwrap();
            next = offset + page_size;
            assert_eq!(page, vec![index as u8; page_size as usize]);
        }
        assert!(reader.get_ref().bytes <= 4 * capacity);
        assert!(reader.get_ref().reads <= 4);
        for index in [7, 8, 1, 800] {
            let offset = index * page_size;
            seek_spooled_page(&mut reader, offset, next).unwrap();
            reader.read_exact(&mut page).unwrap();
            next = offset + page_size;
            assert_eq!(page, vec![index as u8; page_size as usize]);
        }
        seek_spooled_page(&mut reader, 1024 * page_size, next).unwrap();
        assert_eq!(
            reader.read_exact(&mut page).unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        drop(reader);
        fs::remove_dir_all(dir).unwrap();
    }

    fn make_db(path: &Path, rows: u32) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL);",
        )
        .unwrap();
        for i in 0..rows {
            conn.execute("INSERT INTO t (v) VALUES (?1)", [format!("row-{i}")])
                .unwrap();
        }
    }

    /// A database large enough that content-defined chunking produces several
    /// chunks (CDC targets ~1 MiB), for tests that must observe per-chunk
    /// behaviour rather than a single whole-file chunk.
    fn make_large_db(path: &Path) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
        )
        .unwrap();
        let mut value = vec![0u8; 4096];
        let mut x = 0x9E3779B9u32;
        for byte in value.iter_mut() {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            *byte = (x >> 24) as u8;
        }
        let tx = conn.unchecked_transaction().unwrap();
        for _ in 0..2048 {
            tx.execute("INSERT INTO t (v) VALUES (?1)", [&value])
                .unwrap();
        }
        tx.commit().unwrap();
    }

    fn make_hot_backup_db(path: &Path, rows: u32) -> (i64, u32) {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "PRAGMA page_size=4096;
                 PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
            )
            .unwrap();
        let value = vec![0xA5; 3072];
        let transaction = connection.unchecked_transaction().unwrap();
        for _ in 0..rows {
            transaction
                .execute("INSERT INTO t (v) VALUES (?1)", [&value])
                .unwrap();
        }
        transaction.commit().unwrap();
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        let page_count = connection
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();
        (i64::from(rows), page_count)
    }

    struct HotWriter {
        stop: Arc<AtomicBool>,
        committed_counts: Arc<Mutex<Vec<i64>>>,
        join: Option<thread::JoinHandle<()>>,
    }

    impl Drop for HotWriter {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(join) = self.join.take() {
                crate::join_test_thread(join).expect("hot writer thread panicked");
            }
        }
    }

    fn start_hot_writer(path: PathBuf, initial_count: i64) -> HotWriter {
        let stop = Arc::new(AtomicBool::new(false));
        let committed_counts = Arc::new(Mutex::new(vec![initial_count]));
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let thread_stop = Arc::clone(&stop);
        let thread_counts = Arc::clone(&committed_counts);
        let join = thread::spawn(move || {
            let connection = Connection::open(path).unwrap();
            connection
                .execute_batch(
                    "PRAGMA journal_mode=WAL;
                     PRAGMA synchronous=OFF;
                     PRAGMA wal_autocheckpoint=0;",
                )
                .unwrap();
            let mut next_id = initial_count + 1;
            while !thread_stop.load(Ordering::Acquire) {
                connection
                    .execute(
                        "INSERT INTO t (id, v) VALUES (?1, ?2)",
                        (next_id, b"writer".as_slice()),
                    )
                    .unwrap();
                thread_counts.lock().unwrap().push(next_id);
                let _ = ready_tx.try_send(());
                next_id += 1;
                thread::sleep(Duration::from_millis(1));
            }
        });
        ready_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("hot writer did not commit its first row");
        HotWriter {
            stop,
            committed_counts,
            join: Some(join),
        }
    }

    fn staging<'a>(bmk: &'a [u8; 32], dir: &Path) -> Staging<'a> {
        Staging {
            bmk,
            chunker_bmk_epoch0: bmk,
            account_id: [0xA1; 16],
            keyset_id: [0xB2; 16],
            key_epoch: 0,
            dir: dir.to_path_buf(),
        }
    }

    fn seq_ids() -> impl FnMut() -> [u8; 16] {
        let mut n: u128 = 0;
        move || {
            n += 1;
            n.to_le_bytes()
        }
    }

    fn make_page_db(path: &Path, row_count: u32) -> Connection {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "PRAGMA page_size=4096;
                 PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
            )
            .unwrap();
        let transaction = connection.unchecked_transaction().unwrap();
        for id in 0..row_count {
            let mut value = vec![0u8; 960];
            value[..4].copy_from_slice(&id.to_le_bytes());
            for (index, byte) in value[4..].iter_mut().enumerate() {
                *byte = id.wrapping_mul(31).wrapping_add(index as u32) as u8;
            }
            transaction
                .execute("INSERT INTO t (id, v) VALUES (?1, ?2)", (id, value))
                .unwrap();
        }
        transaction.commit().unwrap();
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        connection
    }

    fn make_chunking_db(path: &Path, rows: u32) -> Connection {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "PRAGMA page_size=512; PRAGMA journal_mode=WAL;
            PRAGMA wal_autocheckpoint=0; CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB);",
            )
            .unwrap();
        let tx = connection.unchecked_transaction().unwrap();
        {
            let mut insert = tx
                .prepare("INSERT INTO t VALUES (?1, zeroblob(400))")
                .unwrap();
            for id in 0..rows {
                insert.execute([id]).unwrap();
            }
        }
        tx.commit().unwrap();
        connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        connection
    }

    fn fetch_staged_map(st: &Staging<'_>, obj: &ObjRef) -> Result<Vec<u8>, PageMapError> {
        let ctx = crate::envelope::ObjectContext {
            account_id: st.account_id,
            keyset_id: st.keyset_id,
            object_id: obj.object_id,
            object_type: ObjectType::PageMap,
            key_epoch: st.key_epoch,
            encoding: Encoding::from_u8(obj.encoding_id).unwrap(),
        };
        let wire = fs::read(st.dir.join(hex(&obj.object_id))).unwrap();
        assert!(wire.len() as u64 <= crate::envelope::wire_cap(ObjectType::PageMap));
        crate::envelope::open(st.bmk, &ctx, &wire)
            .map_err(|e| PageMapError::ChainBroken(format!("{e:?}")))
    }

    struct StagedPageSource<'a>(&'a Staging<'a>);

    impl crate::restore::ChunkSource for StagedPageSource<'_> {
        fn fetch(
            &self,
            obj: &ObjRef,
            object_type: ObjectType,
        ) -> Result<Vec<u8>, crate::restore::RestoreError> {
            let ctx = crate::envelope::ObjectContext {
                account_id: self.0.account_id,
                keyset_id: self.0.keyset_id,
                object_id: obj.object_id,
                object_type,
                key_epoch: self.0.key_epoch,
                encoding: Encoding::from_u8(obj.encoding_id)
                    .ok_or(crate::restore::RestoreError::ObjectCorrupt(obj.object_id))?,
            };
            let wire = fs::read(self.0.dir.join(hex(&obj.object_id)))?;
            crate::envelope::open(self.0.bmk, &ctx, &wire)
                .map_err(|_| crate::restore::RestoreError::ObjectCorrupt(obj.object_id))
        }
    }

    fn assert_restored_image(st: &Staging<'_>, tip: &ObjRef, expected: &[u8], dest: &Path) {
        crate::restore::restore_page_db(&StagedPageSource(st), tip, dest).unwrap();
        let restored = fs::read(dest).unwrap();
        assert_eq!(restored.len(), expected.len());
        assert!(
            restored == expected,
            "restored database differs from checkpointed source"
        );
    }

    fn publication_split(capture: &PageDbCapture) -> crate::publish::DedupSplit {
        let journal = crate::staging::Journal {
            entries: BTreeMap::from([("db".into(), capture.items.clone())]),
            ..Default::default()
        };
        crate::publish::journal_to_entries(&journal, &crate::dedup::DedupMap::default(), 0, 0)
            .unwrap()
    }

    fn scattered_page_db_capture(rows: u32, stride: u32, verify_restore: bool) -> (i32, usize) {
        let tmp = tempdir("scattered-copy");
        let db = tmp.join("live.db");
        let connection = make_page_db(&db, rows);
        let st = staging(&[0x73; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let first = st.capture_page_db("db", &db, &mut ids, None).unwrap();
        let head = materialize_page_map(&first.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
        connection
            .execute("UPDATE t SET v = zeroblob(960) WHERE id % ?1 = 0", [stride])
            .unwrap();
        // Leave the updates in the WAL: the capture must copy the reader's
        // committed view, not just bytes in the last checkpointed database file.
        SPOOL_WORK.set((0, 0, 0, 0));
        let started = Instant::now();
        let patch = st
            .capture_page_db("db", &db, &mut ids, Some(&head))
            .unwrap();
        let elapsed = started.elapsed();
        let (steps, selected, ranges, _) = SPOOL_WORK.get();
        eprintln!(
            "SQLite {}: {} pages, {} bytes, {selected} selected in {ranges} ranges, \
             {steps} copy VM steps, capture {elapsed:?}, read transaction {:?}",
            rusqlite::version(),
            patch.page_digests.len(),
            patch.page_digests.len() * 4096,
            patch.read_transaction_hold,
        );
        assert!(
            ranges >= 400,
            "fixture must exercise hundreds of disjoint copy ranges: {ranges}"
        );
        if verify_restore {
            connection
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
                .unwrap();
            assert_restored_image(
                &st,
                &patch.map_tip,
                &fs::read(&db).unwrap(),
                &tmp.join("restored.db"),
            );
        }
        drop(connection);
        fs::remove_dir_all(tmp).unwrap();
        (steps, selected)
    }

    #[test]
    fn page_db_scattered_copy_has_linear_vm_work_and_restores_exact_bytes() {
        let (steps, selected) = scattered_page_db_capture(16_384, 28, true);
        assert!(
            i64::from(steps) <= 32 * selected as i64 + 100,
            "dbpage copy must use linear VM work: {steps} steps for {selected} selected pages"
        );
    }

    #[test]
    #[ignore = "1 GiB capture timing fixture; run explicitly with --ignored --nocapture"]
    fn page_db_scattered_copy_one_gib_timing() {
        scattered_page_db_capture(1_048_576, 2_048, false);
    }

    #[test]
    fn page_db_barrier_requires_indirect_slab() {
        let tmp = tempdir("indirect-barrier");
        let db = tmp.join("live.db");
        let _conn = make_chunking_db(&db, 100);
        let st = staging(&[0x60; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let capture = st.capture_page_db("db", &db, &mut ids, None).unwrap();
        let journal = crate::staging::Journal {
            entries: BTreeMap::from([("db".into(), capture.items)]),
            complete: true,
            ..Default::default()
        };
        fs::remove_file(st.dir.join(hex(&capture.slabs_sealed[0].object_id))).unwrap();
        assert!(
            matches!(st.write_journal(&journal, &mut ids, &[]), Err(crate::staging::StageError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound),
            "missing indirect slab must prevent STAGED"
        );
        drop(_conn);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn page_db_restore_entry_points_agree() {
        struct Journal;
        impl crate::restore::RestoreJournal for Journal {
            fn preparation(&self, _: &str) -> Option<crate::restore::PreparedEntry> {
                None
            }
            fn record_preparation(
                &mut self,
                entry_id: &str,
                state: crate::restore::RestoreState,
                _: crate::restore::PreparedEntry,
            ) -> Result<(), crate::restore::RestoreError> {
                self.record(entry_id, state)
            }

            fn record(
                &mut self,
                _: &str,
                _: crate::restore::RestoreState,
            ) -> Result<(), crate::restore::RestoreError> {
                Ok(())
            }
            fn states(&self) -> BTreeMap<String, crate::restore::RestoreState> {
                BTreeMap::new()
            }
        }
        let tmp = tempdir("restore-entry-points");
        let db = tmp.join("live.db");
        let _conn = make_chunking_db(&db, 100);
        let st = staging(&[0x60; 32], &tmp.join("stage"));
        let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
        let split = publication_split(&capture);
        let source = StagedPageSource(&st);
        crate::restore::materialize_selected(&split.entries, None, &source, &tmp.join("selected"))
            .expect("materialize_selected must restore the PageDb manifest");
        let run = crate::restore::RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::new(),
            work_dir: tmp.join("run"),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        run.prepare(&split.entries, &mut Journal)
            .expect("RestoreRun::prepare must restore the same PageDb manifest");
        let selected = fs::read(tmp.join("selected/db")).unwrap();
        let prepared = fs::read(tmp.join("run/tmp/db/db")).unwrap();
        assert_eq!(
            selected, prepared,
            "materialize_selected and RestoreRun::prepare disagree"
        );
        assert_eq!(prepared, fs::read(db).unwrap());
        drop(_conn);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn page_db_publication_type_truth() {
        let tmp = tempdir("publication-types");
        let db = tmp.join("live.db");
        // Keep the fixture above 5 MiB after fixed-width rows replaced JSON.
        let _conn = make_chunking_db(&db, 100_000);
        let st = staging(&[0x61; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let capture = st.capture_page_db("db", &db, &mut ids, None).unwrap();
        let mut split = publication_split(&capture);
        let file = st
            .stage_stream(
                &mut &b"filetree bytes"[..],
                &mut ids,
                &crate::chunker::Gear::derive(&[0; 32]),
                None,
            )
            .unwrap();
        let journal = crate::staging::Journal {
            entries: BTreeMap::from([("file".into(), vec![file])]),
            ..Default::default()
        };
        let files =
            crate::publish::journal_to_entries(&journal, &crate::dedup::DedupMap::default(), 0, 0)
                .unwrap();
        split.entries.extend(files.entries);
        split.closure.extend(files.closure);
        let declaration = crate::publish::publication_declaration(&split, &[0; 32]).unwrap();
        let head = materialize_page_map(&capture.map_tip, &|obj| fetch_staged_map(&st, obj))
            .unwrap_or_else(|error| panic!("materialize the staged head map: {error}"));
        assert!(head.map_objects.len() > 2);
        assert!(head
            .map_objects
            .iter()
            .all(|obj| obj.wire_len <= PAGE_MAP_MAX_EMITTED_WIRE_BYTES));
        for claim in &declaration.closure {
            let wire = fs::read(st.dir.join(hex(&claim.object_id))).unwrap();
            assert_eq!(
                claim.object_type,
                crate::envelope::parse_header(&wire).unwrap().object_type as u8,
                "sealed type for {:?}",
                claim.object_id
            );
        }
        assert_eq!(split.entries[0].items[0].data.len(), 1);
        assert_eq!(
            capture.capture_cost.local_bytes_written,
            head.map_objects.iter().map(|r| r.wire_len).sum::<u64>()
                + capture.slabs_sealed.iter().map(|r| r.wire_len).sum::<u64>()
                + u64::from(capture.status.page_count) * u64::from(head.header.page_bytes),
            "capture cost includes the plaintext page spool, sealed slabs and map chunks"
        );
        assert_eq!(
            declaration
                .entries
                .iter()
                .map(|e| e.object_count)
                .sum::<u64>(),
            (head.map_objects.len() + capture.slabs_sealed.len() + 1) as u64
        );
        eprintln!(
            "PageDb fixture: manifest=1, maps={}, slabs={}, support={}",
            head.map_objects.len(),
            capture.slabs_sealed.len(),
            head.map_objects.len() + capture.slabs_sealed.len()
        );
        if let Ok(oracle) = std::env::var("ENGRAM_JOURNAL_COUNT") {
            let mut journal = journal;
            journal.entries.insert("db".into(), capture.items.clone());
            journal.complete = true;
            st.write_journal(&journal, &mut ids, &[]).unwrap();
            let keystore = tmp.join("fixture-keystore.json");
            fs::write(
                &keystore,
                serde_json::to_vec(&serde_json::json!({
                    "account_id": st.account_id, "keyset_id": st.keyset_id, "bmks": [[0, st.bmk]]
                }))
                .unwrap(),
            )
            .unwrap();
            let output = std::process::Command::new(oracle)
                .arg(&st.dir)
                .arg(keystore)
                .output()
                .unwrap();
            assert!(output.status.success());
            let stdout = String::from_utf8(output.stdout).unwrap();
            eprintln!("{stdout}");
            assert!(stdout.contains("staged but claimed by nothing:          0"));
        }
        drop(_conn);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn page_db_publication_slab_membership_and_reuse() {
        let tmp = tempdir("publication-slabs");
        let db = tmp.join("live.db");
        let conn = make_chunking_db(&db, 100);
        let st = staging(&[0x62; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let first = st.capture_page_db("db", &db, &mut ids, None).unwrap();
        let head = materialize_page_map(&first.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
        conn.execute_batch(
            "UPDATE t SET v = zeroblob(399) WHERE id = 5; PRAGMA wal_checkpoint(TRUNCATE)",
        )
        .unwrap();
        let patch = st
            .capture_page_db("db", &db, &mut ids, Some(&head))
            .unwrap();
        let split = publication_split(&patch);
        let declaration = crate::publish::publication_declaration(&split, &[0; 32]).unwrap();
        let live = materialize_page_map(&patch.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
        for slab in live.rows.values().filter_map(|row| row.slab.as_ref()) {
            assert!(
                declaration
                    .closure
                    .iter()
                    .any(|c| c.object_id == slab.object_id),
                "missing slab {}",
                hex(&slab.object_id)
            );
        }
        let reused: Vec<_> = patch.items[0]
            .closure_only
            .iter()
            .filter(|r| r.object_type == ObjectType::Slab && !r.staged_locally)
            .collect();
        assert!(!reused.is_empty());
        for reference in reused {
            assert!(split.pin_ids.contains(&reference.object_id));
            assert!(!split.upload_ids.contains(&reference.object_id));
        }
        for reference in &head.map_objects {
            assert!(split.pin_ids.contains(&reference.object_id));
        }
        let count = crate::staging::entry_closure(&patch.items)
            .map(|r| r.object_id)
            .collect::<BTreeSet<_>>()
            .len();
        assert_eq!(count, declaration.support.len(), "generationClosure parity");
        drop(conn);
        fs::remove_dir_all(tmp).unwrap();
    }

    /// The page indices whose bytes differ between two images of the same
    /// database, computed from the files themselves rather than the capture.
    fn changed_pages(before: &[u8], after: &[u8], page_size: usize) -> BTreeSet<u32> {
        assert_eq!(
            before.len(),
            after.len(),
            "fixture must not grow the database"
        );
        before
            .chunks(page_size)
            .zip(after.chunks(page_size))
            .enumerate()
            .filter(|(_, (a, b))| a != b)
            .map(|(index, _)| index as u32)
            .collect()
    }

    #[test]
    fn page_db_status_reports_selected_pages_ranges_and_read_hold() {
        let tmp = tempdir("capture-stats");
        let db = tmp.join("live.db");
        let connection = make_page_db(&db, 64);
        let st = staging(&[0x64; 32], &tmp.join("stage"));
        let mut ids = seq_ids();

        let base_image = fs::read(&db).unwrap();
        let total_pages = (base_image.len() / 4096) as u32;
        assert!(total_pages >= 8, "fixture too small: {total_pages} pages");
        let base_capture_started = SystemTime::now();
        let base = st.capture_page_db("db", &db, &mut ids, None).unwrap();
        let base_capture_finished = SystemTime::now();
        assert_page_db_read_times(base.status, base_capture_started, base_capture_finished);
        assert_eq!(base.status.page_count, total_pages);
        // A Base copies every page, which is one run.
        assert_eq!(base.status.selected_pages, total_pages);
        assert_eq!(base.status.selected_ranges, 1);
        assert!(base.status.read_transaction_hold > Duration::ZERO);
        assert_eq!(
            base.status.read_transaction_hold,
            base.read_transaction_hold
        );

        // Statuses saved before the timestamp fields existed leave them absent.
        let mut old_status = serde_json::to_value(base.status).unwrap();
        let old_fields = old_status.as_object_mut().unwrap();
        assert!(old_fields.remove("read_began").is_some());
        assert!(old_fields.remove("read_ended").is_some());
        let old_status: PageDbStatus = serde_json::from_value(old_status).unwrap();
        assert_eq!(old_status.read_began, None);
        assert_eq!(old_status.read_ended, None);

        // Rewrite two rows far apart so the changed pages are not adjacent.
        let head = materialize_page_map(&base.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
        connection
            .execute_batch(
                "UPDATE t SET v = zeroblob(960) WHERE id IN (1, 60);
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )
            .unwrap();
        let expected = changed_pages(&base_image, &fs::read(&db).unwrap(), 4096);
        let expected_ranges = contiguous_ranges(&expected) as u32;
        assert!(
            expected_ranges >= 2,
            "updates must touch separate pages: {expected:?}"
        );

        let patch_capture_started = SystemTime::now();
        let patch = st
            .capture_page_db("db", &db, &mut ids, Some(&head))
            .unwrap();
        let patch_capture_finished = SystemTime::now();
        assert_page_db_read_times(patch.status, patch_capture_started, patch_capture_finished);
        assert!(!patch.status.is_base);
        assert_eq!(
            patch.status.repacked_slabs, 0,
            "no repack, so only changed pages are copied"
        );
        assert_eq!(patch.status.page_count, total_pages);
        assert_eq!(patch.status.selected_pages, expected.len() as u32);
        assert_eq!(patch.status.selected_ranges, expected_ranges);
        assert!(patch.status.read_transaction_hold > Duration::ZERO);
        assert_eq!(
            patch.status.read_transaction_hold,
            patch.read_transaction_hold
        );
        drop(connection);
        fs::remove_dir_all(tmp).unwrap();
    }

    fn assert_page_db_read_times(
        status: PageDbStatus,
        capture_started: SystemTime,
        capture_finished: SystemTime,
    ) {
        let read_began = status.read_began.expect("capture records read BEGIN time");
        let read_ended = status.read_ended.expect("capture records read COMMIT time");
        assert!(capture_started <= read_began);
        assert!(read_began <= read_ended);
        assert!(read_ended <= capture_finished);

        let wall_hold = read_ended.duration_since(read_began).unwrap();
        let recorded_hold = status.read_transaction_hold;
        let difference = wall_hold.abs_diff(recorded_hold);
        assert!(
            difference <= Duration::from_millis(2),
            "read timestamps must match read transaction hold: wall={wall_hold:?}, hold={recorded_hold:?}"
        );
    }

    /// What a full slab of 256 pages of 4 KiB costs on the wire when sealed
    /// Raw: 1 MiB of pages plus the envelope's 32-byte prefix and tag is just
    /// over the 1 MiB bucket, so it pads to 1.25 MiB, plus the 43-byte header.
    const RAW_FULL_SLAB_WIRE_BYTES: u64 = 1_310_763;

    #[test]
    fn page_db_slabs_are_sealed_zstd_well_below_the_raw_size_and_restore_byte_exactly() {
        let full_slab_raw = 256 * 4096u64;
        assert_eq!(
            crate::envelope::bucket_ct_len(full_slab_raw + 32).unwrap()
                + crate::fmt::OBJECT_HEADER_LEN as u64,
            RAW_FULL_SLAB_WIRE_BYTES
        );
        let tmp = tempdir("zstd-slabs");
        let db = tmp.join("live.db");
        let _conn = make_page_db(&db, 2_000);
        let st = staging(&[0x63; 32], &tmp.join("stage"));
        let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
        let full_slabs = capture
            .slabs_sealed
            .iter()
            .filter(|slab| slab.raw_len == full_slab_raw)
            .count();
        assert!(full_slabs > 0, "the fixture fills at least one slab");
        for slab in &capture.slabs_sealed {
            // Size first: sealing Raw again must fail on the size a full slab
            // costs, not only on the recorded encoding.
            if slab.raw_len == full_slab_raw {
                assert!(
                    slab.wire_len * 4 <= RAW_FULL_SLAB_WIRE_BYTES,
                    "a full compressible slab seals to {} bytes, not well below the Raw {}",
                    slab.wire_len,
                    RAW_FULL_SLAB_WIRE_BYTES
                );
            }
            let wire = fs::read(st.dir.join(hex(&slab.object_id))).unwrap();
            assert_eq!(wire.len() as u64, slab.wire_len);
            assert_eq!(
                crate::envelope::parse_header(&wire).unwrap().encoding,
                Encoding::Zstd
            );
            assert_eq!(slab.encoding_id, Encoding::Zstd as u8);
        }
        let expected = fs::read(&db).unwrap();
        assert_restored_image(&st, &capture.map_tip, &expected, &tmp.join("restored.db"));
        drop(_conn);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn a_patch_over_a_head_of_raw_slabs_adds_zstd_slabs_and_restores_byte_exactly() {
        let tmp = tempdir("mixed-slab-encodings");
        let db = tmp.join("live.db");
        let conn = make_page_db(&db, 2_000);
        let st = staging(&[0x64; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        // Every slab in production heads was sealed Raw before slabs were
        // compressed; the head here is written the same way.
        let base = with_slab_encoding(Encoding::Raw, || {
            st.capture_page_db("db", &db, &mut ids, None)
        })
        .unwrap();
        assert!(base
            .slabs_sealed
            .iter()
            .all(|slab| slab.encoding_id == Encoding::Raw as u8));
        let head = st.materialize_head_map(&base.map_tip).unwrap();

        conn.execute_batch(
            "UPDATE t SET v = zeroblob(960) WHERE id IN (5, 1500);
             INSERT INTO t (id, v) VALUES (5000, zeroblob(960));
             PRAGMA wal_checkpoint(TRUNCATE);",
        )
        .unwrap();
        let patch = st
            .capture_page_db("db", &db, &mut ids, Some(&head))
            .unwrap();
        assert!(!patch.status.is_base);
        assert!(!patch.slabs_sealed.is_empty());
        assert!(patch
            .slabs_sealed
            .iter()
            .all(|slab| slab.encoding_id == Encoding::Zstd as u8));

        // The patched map names reused Raw slabs and new Zstd slabs together.
        let live = st.materialize_head_map(&patch.map_tip).unwrap();
        let encodings: BTreeSet<u8> = live
            .rows
            .values()
            .filter_map(|row| row.slab.as_ref())
            .map(|slab| slab.encoding_id)
            .collect();
        assert_eq!(
            encodings,
            BTreeSet::from([Encoding::Raw as u8, Encoding::Zstd as u8])
        );

        let expected = fs::read(&db).unwrap();
        assert_restored_image(&st, &patch.map_tip, &expected, &tmp.join("restored.db"));
        drop(conn);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn capture_scratch_and_page_map_cache_are_private() {
        use std::os::unix::fs::PermissionsExt;
        fn mode(path: &Path) -> u32 {
            fs::metadata(path).unwrap().permissions().mode() & 0o777
        }
        let tmp = tempdir("private-db");
        let db = tmp.join("live.db");
        let _conn = make_page_db(&db, 50);
        let bmk = [0x64; 32];
        let st = staging(&bmk, &tmp.join("staging/generation"));
        let mut ids = seq_ids();
        let mut page_mints = 0;
        let capture = st
            .capture_page_db(
                "db",
                &db,
                &mut || {
                    page_mints += 1;
                    assert_eq!(mode(&st.dir.join("snapshot")), 0o700);
                    assert_eq!(mode(&st.dir.join("snapshot/pages")), 0o600);
                    ids()
                },
                None,
            )
            .unwrap();
        assert!(page_mints > 0);
        let mut whole_mints = 0;
        st.capture_whole_db(
            "db",
            &db,
            &mut || {
                whole_mints += 1;
                assert_eq!(mode(&st.dir.join("snapshot")), 0o700);
                assert_eq!(mode(&st.dir.join("snapshot/db-snapshot")), 0o600);
                ids()
            },
            None,
        )
        .unwrap();
        assert!(whole_mints > 0);
        assert_eq!(mode(&tmp.join("staging")), 0o700);
        assert_eq!(mode(&st.dir), 0o700);
        let map = st.materialize_head_map(&capture.map_tip).unwrap();
        let cache = PageMapCache {
            dir: tmp.join("cache/page-map-cache"),
            bmk: &bmk,
            account_id: st.account_id,
            keyset_id: st.keyset_id,
        };
        let key = PageMapCacheKey {
            entry_id: "db".into(),
            head_manifest_id: [7; 16],
            tip_digest: capture.map_tip.digest,
        };
        cache.store(&key, &map).unwrap();
        assert_eq!(mode(&tmp.join("cache")), 0o700);
        assert_eq!(mode(&cache.dir), 0o700);
        assert_eq!(mode(&cache.path("db")), 0o600);
        assert_eq!(mode(&PageMapCache::outcome_path(&cache.dir, "db")), 0o600);
        assert!(cache.load(&key).is_some());
        assert!(
            PageMapCache::last_write_outcome(&cache.dir, "db")
                .unwrap()
                .written
        );
        let destination = tmp.join("restore/deep/restored.db");
        crate::restore::restore_page_db(&StagedPageSource(&st), &capture.map_tip, &destination)
            .unwrap();
        assert_eq!(mode(&tmp.join("restore")), 0o700);
        assert_eq!(mode(&tmp.join("restore/deep")), 0o700);
        assert_eq!(mode(&destination), 0o600);
        drop(_conn);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn cache_rejects_duplicate_indices_and_tombstones() {
        let tmp = tempdir("bad-cache-rows");
        let bmk = [42; 32];
        let cache = PageMapCache {
            dir: tmp.join("cache"),
            bmk: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
        };
        let map = shape_map(2);
        let tip = map.header.slabs[0].to_obj_ref();
        let key = PageMapCacheKey {
            entry_id: map.header.entry_id.clone(),
            head_manifest_id: [3; 16],
            tip_digest: tip.digest,
        };
        for tombstone in [false, true] {
            let mut rows: BTreeMap<_, _> = map
                .rows
                .iter()
                .cloned()
                .map(|r| (r.page_index, r))
                .collect();
            if tombstone {
                rows.get_mut(&1).unwrap().slab = None;
            } else {
                rows.get_mut(&1).unwrap().page_index = 0;
            }
            let materialized = MaterializedPageMap {
                tip_ref: tip.clone(),
                header: map.header.clone(),
                rows,
                map_object_count: 1,
                map_objects: vec![tip.clone()],
            };
            cache.store(&key, &materialized).unwrap();
            assert!(
                cache.load_any(&key.entry_id).is_none(),
                "tombstone={tombstone}"
            );
        }
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn decoded_sequence_overflow_is_rejected_without_panicking() {
        let base = shape_map(1);
        let tip = base.header.slabs[0].to_obj_ref();
        let mut known = MaterializedPageMap {
            tip_ref: tip.clone(),
            header: base.header.clone(),
            rows: base
                .rows
                .iter()
                .cloned()
                .map(|r| (r.page_index, r))
                .collect(),
            map_object_count: 1,
            map_objects: vec![tip.clone()],
        };
        known.header.seq = u32::MAX;
        let mut patch = base;
        patch.header.kind = PageMapKind::Patch;
        patch.header.seq = 0;
        patch.header.prev = Some(tip.clone());
        let bytes = patch.encode().unwrap();
        let mut patch_tip = tip;
        patch_tip.object_id = [19; 16];
        assert!(
            materialize_page_map_onto(&patch_tip, &|_| Ok(bytes.clone()), Some(known)).is_err()
        );
    }

    #[test]
    fn page_restore_removes_partial_file_after_slab_failure() {
        struct FailSlabs<'a>(&'a Staging<'a>);
        impl crate::restore::ChunkSource for FailSlabs<'_> {
            fn fetch(
                &self,
                obj: &ObjRef,
                kind: ObjectType,
            ) -> Result<Vec<u8>, crate::restore::RestoreError> {
                if kind == ObjectType::Slab {
                    return Err(crate::restore::RestoreError::ObjectCorrupt(obj.object_id));
                }
                crate::restore::ChunkSource::fetch(&StagedPageSource(self.0), obj, kind)
            }
        }
        let tmp = tempdir("partial-page-restore");
        let db = tmp.join("live.db");
        let _conn = make_page_db(&db, 50);
        let st = staging(&[42; 32], &tmp.join("stage"));
        let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
        let dest = tmp.join("partial.db");
        assert!(crate::restore::restore_page_db(&FailSlabs(&st), &capture.map_tip, &dest).is_err());
        assert!(!dest.exists());
        drop(_conn);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn page_db_cost_includes_spooled_page_bytes() {
        let tmp = tempdir("page-cost");
        let db = tmp.join("live.db");
        let _conn = make_page_db(&db, 50);
        let st = staging(&[42; 32], &tmp.join("stage"));
        let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
        let sealed_bytes: u64 = fs::read_dir(&st.dir)
            .unwrap()
            .map(|e| e.unwrap().metadata().unwrap().len())
            .sum();
        assert_eq!(
            capture.capture_cost.local_bytes_written,
            capture.items[0].raw_len + sealed_bytes
        );
        drop(_conn);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn inconsistent_head_reuse_is_a_typed_invariant_error_not_a_panic() {
        let tmp = tempdir("reuse-invariant");
        let db = tmp.join("live.db");
        let _conn = make_page_db(&db, 50);
        let st = staging(&[42; 32], &tmp.join("stage"));
        let mut mint = seq_ids();
        let base = st.capture_page_db("db", &db, &mut mint, None).unwrap();
        let mut head = st.materialize_head_map(&base.map_tip).unwrap();
        let second_offset = head.rows[&1].offset;
        head.rows.get_mut(&0).unwrap().offset = second_offset;
        assert!(matches!(
            st.capture_page_db("db", &db, &mut mint, Some(&head)),
            Err(DbCaptureError::InvariantViolation(_))
        ));
        drop(_conn);
        fs::remove_dir_all(tmp).unwrap();
    }

    fn shape_map(pages: u32) -> PageMap {
        let rows = (0..pages)
            .map(|index| {
                let mut object_id = [255; 16];
                object_id[..4].copy_from_slice(&(index / 256).to_le_bytes());
                PageMapRow {
                    page_index: index,
                    page_digest: *blake3::hash(&index.to_le_bytes()).as_bytes(),
                    slab: Some(std::sync::Arc::new(SlabRef {
                        object_id,
                        digest: [255; 32],
                        encoding_id: u8::MAX,
                        key_epoch: u32::MAX,
                        raw_len: u64::MAX,
                        wire_len: u64::MAX,
                        wire_b3: [255; 32],
                    })),
                    offset: (index % 256) as u16,
                }
            })
            .collect::<Vec<_>>();
        PageMap {
            header: PageMapHeader {
                format_version: PAGE_MAP_FORMAT_VERSION,
                kind: PageMapKind::Base,
                entry_id: "magic-context/context-db".into(),
                page_bytes: 4096,
                page_count: pages,
                seq: 0,
                prev: None,
                chunks: Vec::new(),
                slabs: collect_page_map_slab_refs(&rows).unwrap(),
            },
            rows,
        }
    }

    #[test]
    fn legacy_production_projection_size_breakdown() {
        let mut map = shape_map(1);
        let mut slab = SlabRef::clone(map.rows[0].slab.as_ref().unwrap());
        slab.object_id = [255; 16];
        map.rows.clear();
        map.header.kind = PageMapKind::Patch;
        map.header.seq = 30;
        map.header.page_count = u32::MAX;
        map.header.prev = Some(slab.to_obj_ref());
        map.header.slabs = vec![slab.clone(); 1_481_794_usize.div_ceil(256)];
        map.header.chunks = vec![slab.to_obj_ref(); 64];
        let total = map.encode().unwrap().len();
        map.header.slabs.clear();
        let without_slabs = map.encode().unwrap().len();
        map.header.chunks.clear();
        let fixed = map.encode().unwrap().len();
        assert_eq!(
            (total, total - without_slabs, without_slabs - fixed, fixed),
            (2_710_558, 2_680_306, 29_631, 621)
        );
    }

    #[test]
    fn production_shape_plans_emits_and_materializes() {
        project_page_map_closure("magic-context/context-db", 1_481_794, 4096).unwrap();
        let tmp = tempdir("production-shape");
        let st = staging(&[0x65; 32], &tmp.join("stage"));
        fs::create_dir_all(&st.dir).unwrap();
        let mut ids = seq_ids();
        let mut emitted = Vec::new();
        let root = split_page_map(shape_map(1_481_794), |bytes| {
            assert!(bytes.len() <= PAGE_MAP_CHUNK_PLAINTEXT_BUDGET);
            let obj = st.seal_pagemap(bytes, &mut ids)?;
            assert!(obj.wire_len <= PAGE_MAP_MAX_EMITTED_WIRE_BYTES);
            emitted.push(obj.clone());
            Ok(obj)
        })
        .unwrap();
        assert!(root.header.slabs.is_empty());
        assert!(root.encode().unwrap().len() <= 30_252);
        let tip = st.seal_pagemap(&root.encode().unwrap(), &mut ids).unwrap();
        assert!(tip.wire_len <= PAGE_MAP_MAX_EMITTED_WIRE_BYTES);
        let materialized = materialize_page_map(&tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
        assert_eq!(materialized.map_object_count, emitted.len() as u64 + 1);
        assert_eq!(materialized.rows.len(), 1_481_794);
        for (index, row) in materialized.rows {
            assert_eq!(row.page_index, index);
            assert_eq!(
                row.page_digest,
                *blake3::hash(&index.to_le_bytes()).as_bytes()
            );
            assert_eq!(row.offset, (index % 256) as u16);
            let mut expected_id = [255; 16];
            expected_id[..4].copy_from_slice(&(index / 256).to_le_bytes());
            assert_eq!(
                *row.slab.unwrap(),
                SlabRef {
                    object_id: expected_id,
                    digest: [255; 32],
                    encoding_id: u8::MAX,
                    key_epoch: u32::MAX,
                    raw_len: u64::MAX,
                    wire_len: u64::MAX,
                    wire_b3: [255; 32],
                }
            );
        }
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn root_size_is_bounded_across_scale() {
        let mut sizes = Vec::new();
        for pages in [131_072, 1_481_794] {
            let root = split_page_map(shape_map(pages), |bytes| {
                let mut obj = shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref();
                obj.raw_len = bytes.len() as u64;
                Ok(obj)
            })
            .unwrap();
            sizes.push(root.encode().unwrap().len());
        }
        eprintln!("root scale: {} -> {} bytes", sizes[0], sizes[1]);
        assert!(sizes[0] <= 30_252 && sizes[1] <= 30_252);
        assert!(sizes[1] <= sizes[0] * 2);
    }

    #[test]
    fn dead_slots_count_distinct_offsets_and_short_slab_length() {
        let mut map = shape_map(3);
        for row in &mut map.rows {
            Arc::make_mut(row.slab.as_mut().unwrap()).raw_len = 3 * 4096;
        }
        let id = map.rows[0].slab.as_ref().unwrap().object_id;
        let mut head = MaterializedPageMap {
            header: map.header,
            rows: map.rows.into_iter().map(|r| (r.page_index, r)).collect(),
            tip_ref: shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref(),
            map_objects: Vec::new(),
            map_object_count: 1,
        };
        assert!(
            dead_page_slabs(&head).is_empty(),
            "short tail is fully live"
        );
        head.rows.get_mut(&2).unwrap().offset = 1;
        assert_eq!(dead_page_slabs(&head), BTreeSet::from([id]));
    }

    #[test]
    fn page_version_age_repack_boundary_and_live_slots() {
        let mut map = shape_map(768);
        for row in &mut map.rows {
            Arc::make_mut(row.slab.as_mut().unwrap()).raw_len = 256 * 4096;
        }
        let ids: Vec<_> = [0, 256, 512]
            .map(|i| map.rows[i].slab.as_ref().unwrap().object_id)
            .into();
        // The first two slabs each have one dead slot; the third is full.
        map.rows
            .retain(|row| row.page_index != 0 && row.page_index != 256);
        let head = MaterializedPageMap {
            header: map.header,
            rows: map.rows.into_iter().map(|r| (r.page_index, r)).collect(),
            tip_ref: shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref(),
            map_objects: Vec::new(),
            map_object_count: 1,
        };
        let fourteen_days_ms = 1_209_600_000;
        assert_eq!(PAGE_VERSION_MAX_AGE_MS, fourteen_days_ms);
        let now = 2 * fourteen_days_ms;
        let deaths = BTreeMap::from([
            (ids[0], now - fourteen_days_ms - 1),
            (ids[1], now - fourteen_days_ms + 1),
            (ids[2], 0),
        ]);
        let selection = plan_repack_selection_with_age(
            &head,
            &BTreeSet::new(),
            None,
            768,
            4096,
            256,
            None,
            PageVersionAge {
                death_times: &deaths,
                capture_time_ms: now,
            },
        );
        assert_eq!(selection.selected_slabs, BTreeSet::from([ids[0]]));
        assert_eq!(selection.age_rule_slabs, 1);
        assert_eq!(selection.moved_pages, 255);
    }

    #[test]
    fn page_version_age_excludes_cap_escalation_reuse_fallbacks() {
        let mut map = shape_map(6);
        let live = map.rows[0].slab.as_ref().unwrap().object_id;
        let expired = [42; 16];
        let digests = [map.rows[0].page_digest, map.rows[1].page_digest];
        for row in &mut map.rows {
            let slab = Arc::make_mut(row.slab.as_mut().unwrap());
            slab.raw_len = 4 * 4096;
            if row.page_index >= 4 {
                slab.object_id = expired;
                row.offset = (row.page_index - 4) as u16;
                row.page_digest = digests[row.offset as usize];
            }
        }
        let mut swept: Vec<_> = map.rows.iter().map(|row| row.page_digest).collect();
        swept.swap(4, 5);
        let head = MaterializedPageMap {
            header: map.header,
            rows: map.rows.into_iter().map(|r| (r.page_index, r)).collect(),
            tip_ref: shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref(),
            map_objects: Vec::new(),
            map_object_count: 10,
        };
        // Both changed pages initially reuse the full slab. Consolidating it
        // to shed the long map chain must not fall back into the expired slab.
        let selection = plan_repack_selection_with_age(
            &head,
            &BTreeSet::from([4, 5]),
            Some(&swept),
            6,
            4096,
            4,
            Some(4),
            PageVersionAge {
                death_times: &BTreeMap::from([(expired, 0)]),
                capture_time_ms: PAGE_VERSION_MAX_AGE_MS,
            },
        );
        assert_eq!(selection.selected_slabs, BTreeSet::from([live, expired]));
        assert_eq!(selection.age_rule_slabs, 1);
        assert_eq!(selection.escalation_slabs, 1);
        assert!(selection.escalated);
        // Six pages but four distinct digests (the changed pages repeat pages
        // 0 and 1), so the closure is one new slab of four slots plus the one
        // object of the new page map: escalation rewrites the map as a Base,
        // and a map this small is a single unsplit object.
        assert_eq!(selection.projected_closure, 2);
    }

    #[test]
    fn fragmented_head_projection_admits_repacking() {
        let mut map = shape_map(126_000);
        for (index, row) in map.rows.iter_mut().enumerate() {
            let slab = std::sync::Arc::make_mut(row.slab.as_mut().unwrap());
            slab.object_id[..4].copy_from_slice(&((index % 65_000) as u32).to_le_bytes());
        }
        let head = MaterializedPageMap {
            header: map.header,
            rows: map.rows.into_iter().map(|r| (r.page_index, r)).collect(),
            tip_ref: shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref(),
            map_objects: Vec::new(),
            map_object_count: 1,
        };
        assert_eq!(
            head.rows
                .values()
                .map(|r| r.slab.as_ref().unwrap().object_id)
                .collect::<BTreeSet<_>>()
                .len(),
            65_000
        );
        assert_eq!(page_db_geometric_closure(126_000, 4096), 556);
        project_page_map_closure("db", 126_000, 4096).unwrap();
        let selection = plan_repack_selection(
            &head,
            &BTreeSet::new(),
            None,
            126_000,
            4096,
            slab_pages_for(4096),
            Some(556),
        );
        assert_eq!(selection.projected_closure, 556);
        assert_eq!(selection.selected_slabs.len(), 65_000);
    }

    #[test]
    fn impossible_map_refused_in_projection() {
        assert!(matches!(
            project_page_map_closure("db", u32::MAX as u64, 4096),
            Err(DbCaptureError::GenerationClosureOverCap(_))
        ));
        assert!(matches!(
            project_page_map_closure(&"x".repeat(PAGE_MAP_CHUNK_PLAINTEXT_BUDGET), 1, 4096),
            Err(DbCaptureError::PageMap(PageMapError::InternalSizeBound(_)))
        ));
    }

    #[test]
    fn chunked_map_real_threshold_round_trip_and_patch() {
        let tmp = tempdir("chunked-map");
        let db = tmp.join("live.db");
        let conn = make_chunking_db(&db, 300_000);
        let st = staging(&[0x63; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let capture = st.capture_page_db("db", &db, &mut ids, None).unwrap();
        let fetch = |obj: &ObjRef| fetch_staged_map(&st, obj);
        let root = PageMap::decode(&fetch(&capture.map_tip).unwrap()).unwrap();
        assert!(root.rows.is_empty());
        assert!(
            root.header.chunks.len() >= 2,
            "production-size map must exercise the measured emission boundary"
        );
        let closure: HashSet<_> = capture
            .items
            .iter()
            .flat_map(|i| i.chunks.iter().chain(&i.closure_only))
            .map(|c| c.object_id)
            .chain(capture.slabs_sealed.iter().map(|s| s.object_id))
            .collect();
        for chunk in &root.header.chunks {
            assert!(closure.contains(&chunk.object_id));
            assert!(
                chunk.wire_len <= PAGE_MAP_MAX_EMITTED_WIRE_BYTES,
                "PageMap chunk {} bytes exceeded the measured-safe emission size {}",
                chunk.wire_len,
                PAGE_MAP_MAX_EMITTED_WIRE_BYTES
            );
            let _ = fetch(chunk).unwrap();
        }
        audit_map_closure(&capture.map_tip, &closure, &fetch).unwrap();
        let head = materialize_page_map(&capture.map_tip, &fetch).unwrap();
        assert!(head.map_object_count > 1 + root.header.chunks.len() as u64);
        let direct = fs::read(&db).unwrap();
        assert_eq!(head.rows.len(), direct.len() / 512);
        assert_restored_image(&st, &capture.map_tip, &direct, &tmp.join("restore/base.db"));
        for (idx, page) in direct.as_chunks::<512>().0.iter().enumerate() {
            assert_eq!(
                head.rows[&(idx as u32)].page_digest,
                *blake3::hash(page).as_bytes()
            );
        }
        let encoded_bytes: usize = head.map_objects.iter().map(|c| c.raw_len as usize).sum();
        assert!(encoded_bytes > head.rows.len() * PAGE_MAP_ROW_BYTES);
        assert!(encoded_bytes > 16 * 1024 * 1024);
        eprintln!(
            "chunked fixture: {} pages, {} binary row bytes, {} chunks",
            head.rows.len(),
            encoded_bytes,
            root.header.chunks.len()
        );
        drop(capture);
        conn.execute(
            "UPDATE t SET v = zeroblob(399) WHERE id IN (100, 200, 300)",
            [],
        )
        .unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        let patch = st
            .capture_page_db("db", &db, &mut ids, Some(&head))
            .unwrap();
        let tip = PageMap::decode(&fetch(&patch.map_tip).unwrap()).unwrap();
        assert_eq!(tip.header.kind, PageMapKind::Patch);
        assert!(tip.header.chunks.is_empty());
        assert_eq!(tip.header.prev.as_ref(), Some(&head.tip_ref));
        let materialized = materialize_page_map(&patch.map_tip, &fetch).unwrap();
        assert_eq!(materialized.map_object_count, head.map_object_count + 1);
        let direct = fs::read(&db).unwrap();
        assert_eq!(materialized.rows.len(), direct.len() / 512);
        assert_restored_image(&st, &patch.map_tip, &direct, &tmp.join("restore/patch.db"));
        for (idx, page) in direct.as_chunks::<512>().0.iter().enumerate() {
            assert_eq!(
                materialized.rows[&(idx as u32)].page_digest,
                *blake3::hash(page).as_bytes()
            );
        }
        drop(conn);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn sealing_a_page_map_object_above_the_emission_budget_is_refused() {
        let tmp = tempdir("seal-budget");
        fs::create_dir_all(tmp.join("stage")).unwrap();
        let st = staging(&[0x65; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let at_budget = vec![0u8; PAGE_MAP_CHUNK_PLAINTEXT_BUDGET];
        st.seal_pagemap(&at_budget, &mut ids)
            .expect("an object exactly at the emission budget seals");
        let over = vec![0u8; PAGE_MAP_CHUNK_PLAINTEXT_BUDGET + 1];
        assert!(
            matches!(
                st.seal_pagemap(&over, &mut ids),
                Err(crate::staging::StageError::PageMap(
                    PageMapError::InternalSizeBound(_)
                ))
            ),
            "one byte over the emission budget must be refused by name"
        );
    }

    #[test]
    fn chunked_map_closure_refuses_before_staging() {
        let tmp = tempdir("chunked-planning");
        let db = tmp.join("live.db");
        let conn = make_chunking_db(&db, 300_000);
        let pages: u64 = conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap();
        // The fixed-width rows alone exceed this fixture's single-map capacity,
        // so this assertion does not depend on the projected map count.
        assert!(pages * PAGE_MAP_ROW_BYTES as u64 > PAGE_MAP_CHUNK_PLAINTEXT_BUDGET as u64);
        let st = staging(&[0x64; 32], &tmp.join("stage"));
        let limit = pages.div_ceil(slab_pages_for(512) as u64) + 1;
        PAGE_MAP_TEST_CLOSURE_LIMIT.with(|l| l.set(limit));
        let result = st.capture_page_db("db", &db, &mut seq_ids(), None);
        PAGE_MAP_TEST_CLOSURE_LIMIT.with(|l| l.set(crate::staging::GENERATION_CLOSURE_LIMIT));
        assert!(
            matches!(result, Err(DbCaptureError::GenerationClosureOverCap(_))),
            "{result:?}"
        );
        assert!(!st.dir.exists() || fs::read_dir(&st.dir).unwrap().next().is_none());
        drop(conn);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn chunked_map_audit_requires_ancestor_chunk() {
        let tmp = tempdir("chunked-audit");
        let st = staging(&[0x65; 32], &tmp.join("stage"));
        fs::create_dir_all(&st.dir).unwrap();
        let mut ids = seq_ids();
        let slab = SlabRef::from(st.seal_slab(&[0; 512], &mut ids).unwrap());
        let row = PageMapRow {
            page_index: 0,
            page_digest: *blake3::hash(&[0; 512]).as_bytes(),
            slab: Some(Arc::new(slab.clone())),
            offset: 0,
        };
        let chunk_bytes =
            encode_page_map_rows(std::slice::from_ref(&row), std::slice::from_ref(&slab)).unwrap();
        let chunk = st.seal_pagemap(&chunk_bytes, &mut ids).unwrap();
        let mut root = PageMap {
            header: PageMapHeader {
                format_version: PAGE_MAP_FORMAT_VERSION,
                kind: PageMapKind::Base,
                entry_id: "db".into(),
                page_bytes: 512,
                page_count: 1,
                seq: 0,
                prev: None,
                chunks: vec![chunk.clone()],
                slabs: vec![slab.clone()],
            },
            rows: vec![],
        };
        // Raw row chunks belong to version 2; keep exercising old-map reads.
        root.header.format_version = 2;
        let base = st.seal_pagemap(&root.encode().unwrap(), &mut ids).unwrap();
        root.header.kind = PageMapKind::Patch;
        root.header.seq = 1;
        root.header.prev = Some(base.clone());
        root.header.chunks.clear();
        let tip = st.seal_pagemap(&root.encode().unwrap(), &mut ids).unwrap();
        let fetch = |obj: &ObjRef| fetch_staged_map(&st, obj);
        let mut closure = HashSet::from([
            tip.object_id,
            base.object_id,
            chunk.object_id,
            slab.object_id,
        ]);
        audit_map_closure(&tip, &closure, &fetch).unwrap();
        closure.remove(&chunk.object_id);
        assert!(
            matches!(audit_map_closure(&tip, &closure, &fetch), Err(PageMapError::Incomplete(message)) if message.contains(&hex(&chunk.object_id)))
        );
        fs::remove_dir_all(tmp).unwrap();
    }

    #[cfg(unix)]
    fn verify_snapshot_then_deny_cleanup(staging: &Staging<'_>) {
        use std::os::unix::fs::PermissionsExt;

        let snapshot_dir = staging.dir.join("snapshot");
        let snapshot = snapshot_dir.join("db-snapshot");
        let connection = Connection::open_with_flags(&snapshot, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("the completed snapshot must be readable before cleanup is denied");
        let integrity: String = connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .expect("the completed snapshot must pass its integrity check");
        assert_eq!(integrity, "ok");
        drop(connection);

        fs::write(snapshot_dir.join("marker"), b"plaintext remains").unwrap();
        fs::set_permissions(&snapshot_dir, fs::Permissions::from_mode(0o500)).unwrap();
    }

    #[test]
    fn absent_snapshot_directory_already_satisfies_cleanup() {
        let tmp = tempdir("cleanup-not-found");
        let absent = tmp.join("snapshot");

        remove_plaintext_snapshot_dir(&absent)
            .expect("an already-absent snapshot must not fail capture cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_failure_refuses_success_and_names_plaintext_snapshot_cleanup() {
        // Root bypasses discretionary permission checks, so chmod cannot provoke denial.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root bypasses filesystem permission denial");
            return;
        }
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempdir("cleanup-denied");
        let db = tmp.join("live.db");
        make_db(&db, 500);
        let st = staging(&[0x61; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let mut denied = false;
        let error = st
            .capture_whole_db(
                "mod/db",
                &db,
                &mut || {
                    if !denied {
                        // capture_whole_db requests this object ID after its integrity
                        // check. Verify again before denying deletion so cleanup acts
                        // on a complete snapshot rather than partial output.
                        verify_snapshot_then_deny_cleanup(&st);
                        denied = true;
                    }
                    ids()
                },
                None,
            )
            .expect_err("cleanup failure must prevent a successful capture result");

        assert!(
            matches!(
                &error,
                DbCaptureError::PlaintextSnapshotCleanupFailed { source, .. }
                    if source.kind() == std::io::ErrorKind::PermissionDenied
            ),
            "cleanup refusal must preserve its permission error, got {error:?}"
        );
        let report = format!("{error:?}");
        assert!(
            report.contains("PlaintextSnapshotCleanupFailed"),
            "the operator-visible error must name plaintext snapshot cleanup: {report}"
        );
        assert!(st.dir.join("snapshot/db-snapshot").exists());
        assert!(st.dir.join("snapshot/marker").exists());

        fs::set_permissions(st.dir.join("snapshot"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(tmp).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn staging_and_cleanup_failures_are_both_returned() {
        // Root bypasses discretionary permission checks, so chmod cannot provoke denial.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root bypasses filesystem permission denial");
            return;
        }
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempdir("capture-and-cleanup-fail");
        let db = tmp.join("live.db");
        make_db(&db, 500);
        let st = staging(&[0x62; 32], &tmp.join("stage"));
        let object_id = [0xEE; 16];
        let object_path = st.dir.join("ee".repeat(16));
        let mut armed = false;
        let error = st
            .capture_whole_db(
                "mod/db",
                &db,
                &mut || {
                    if !armed {
                        verify_snapshot_then_deny_cleanup(&st);
                        fs::create_dir(&object_path).unwrap();
                        armed = true;
                    }
                    object_id
                },
                None,
            )
            .expect_err("staging and cleanup must both fail");

        match &error {
            DbCaptureError::CaptureAndCleanupFailed { capture, cleanup } => {
                assert!(
                    matches!(capture.as_ref(), DbCaptureError::Stage(StageError::Io(_))),
                    "the staging failure must be retained: {capture:?}"
                );
                assert!(
                    matches!(
                        cleanup.as_ref(),
                        DbCaptureError::PlaintextSnapshotCleanupFailed { source, .. }
                            if source.kind() == std::io::ErrorKind::PermissionDenied
                    ),
                    "the cleanup failure must be retained: {cleanup:?}"
                );
            }
            other => panic!("both failures must be represented together, got {other:?}"),
        }
        let report = format!("{error:?}");
        assert!(report.contains("Stage"));
        assert!(report.contains("PlaintextSnapshotCleanupFailed"));

        fs::set_permissions(st.dir.join("snapshot"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(tmp).unwrap();
    }

    /// Snapshot a live WAL-mode DB, verify the staged chunks reassemble
    /// into a valid SQLite file with the same rows, and prove no
    /// plaintext snapshot (and no row text) survives in staging.
    #[test]
    fn whole_db_capture_roundtrip_and_cleanup() {
        let tmp = tempdir("roundtrip");
        let db = tmp.join("live.db");
        make_db(&db, 500);

        let bmk = [5u8; 32];
        let st = staging(&bmk, &tmp.join("stage"));
        let mut ids = seq_ids();
        let items = st.capture_whole_db("mod/db", &db, &mut ids, None).unwrap();
        assert_eq!(items.len(), 1);

        // The plaintext snapshot dir is gone.
        assert!(!st.dir.join("snapshot").exists());

        // No plaintext row content anywhere in staging.
        for f in fs::read_dir(&st.dir).unwrap() {
            let bytes = fs::read(f.unwrap().path()).unwrap();
            assert!(
                !bytes.windows(6).any(|w| w == b"row-42"),
                "plaintext DB content leaked into staging"
            );
        }

        // Reassemble → valid DB with the same content.
        let mut reassembled = Vec::new();
        for c in &items[0].chunks {
            reassembled.extend_from_slice(&st.read_chunk(c).unwrap());
        }
        let restored = tmp.join("restored.db");
        fs::write(&restored, &reassembled).unwrap();
        let conn = Connection::open(&restored).unwrap();
        let n: u32 = conn
            .query_row("SELECT COUNT(*) FROM t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 500);
        let ok: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ok, "ok");
    }

    #[cfg(unix)]
    #[test]
    fn whole_db_intermediate_symlink_is_refused_before_staging_external_bytes() {
        use std::os::unix::fs::symlink;

        let tmp = tempdir("intermediate-link");
        let src = tmp.join("src");
        fs::create_dir_all(src.join("a")).unwrap();
        let target = tempdir("intermediate-link-target");
        make_db(&target.join("external.db"), 25);
        symlink(&target, src.join("a/link")).unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"dbmod","entries":[
                {"entry_id":"dbmod/db","class":"portable","mechanism":"whole-db","path":"a/link/external.db"}
            ]}"#,
        )
        .unwrap();
        let stage_dir = tmp.join("stage");
        let bmk = [0x51; 32];
        let st = staging(&bmk, &stage_dir);
        let minted = std::cell::Cell::new(0u128);
        let mut ids = || {
            let next = minted.get() + 1;
            minted.set(next);
            next.to_le_bytes()
        };

        let error = st
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
            .expect_err("an intermediate database symlink must stop the generation");
        assert!(
            matches!(error, StageError::SymlinkRoot(ref path) if path == &src.join("a/link")),
            "the refusal must identify the offending component, got {error:?}"
        );
        assert_eq!(minted.get(), 0, "the external database must not be sealed");
        assert_eq!(
            fs::read_dir(stage_dir).unwrap().count(),
            0,
            "the external database must not produce staged ciphertext"
        );
    }

    #[cfg(unix)]
    #[test]
    fn whole_db_terminal_symlink_is_refused_before_staging_external_bytes() {
        use std::os::unix::fs::symlink;

        let tmp = tempdir("terminal-link");
        let src = tmp.join("src");
        fs::create_dir_all(&src).unwrap();
        let target = tempdir("terminal-link-target").join("external.db");
        make_db(&target, 25);
        symlink(&target, src.join("state.db")).unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"dbmod","entries":[
                {"entry_id":"dbmod/db","class":"portable","mechanism":"whole-db","path":"state.db"}
            ]}"#,
        )
        .unwrap();
        let stage_dir = tmp.join("stage");
        let bmk = [0x52; 32];
        let st = staging(&bmk, &stage_dir);
        let minted = std::cell::Cell::new(0u128);
        let mut ids = || {
            let next = minted.get() + 1;
            minted.set(next);
            next.to_le_bytes()
        };

        let error = st
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
            .expect_err("a terminal database symlink must stop the generation");
        assert!(
            matches!(error, StageError::SymlinkRoot(ref path) if path == &src.join("state.db")),
            "the refusal must identify the symlink root, got {error:?}"
        );
        assert_eq!(minted.get(), 0, "the external database must not be sealed");
        assert_eq!(
            fs::read_dir(stage_dir).unwrap().count(),
            0,
            "the external database must not produce staged ciphertext"
        );
    }

    #[test]
    fn whole_db_real_components_capture_and_pass_integrity_check() {
        let tmp = tempdir("real-components");
        let src = tmp.join("src");
        fs::create_dir_all(src.join("real/nested")).unwrap();
        make_db(&src.join("real/nested/state.db"), 75);
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"dbmod","entries":[
                {"entry_id":"dbmod/db","class":"portable","mechanism":"whole-db","path":"real/nested/state.db"}
            ]}"#,
        )
        .unwrap();
        let bmk = [0x53; 32];
        let st = staging(&bmk, &tmp.join("stage"));

        let journal = st
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut seq_ids(), None)
            .unwrap();
        let mut database = Vec::new();
        for chunk in &journal.entries["dbmod/db"][0].chunks {
            database.extend_from_slice(&st.read_chunk(chunk).unwrap());
        }
        let restored = tmp.join("restored.db");
        fs::write(&restored, database).unwrap();
        let connection = Connection::open(restored).unwrap();
        let rows: u32 = connection
            .query_row("SELECT COUNT(*) FROM t", [], |row| row.get(0))
            .unwrap();
        let integrity: String = connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 75);
        assert_eq!(integrity, "ok");
    }

    #[test]
    fn one_step_snapshot_is_point_in_time_under_continuous_commits() {
        let tmp = tempdir("point-in-time");
        let source = tmp.join("source.db");
        let snapshot = tmp.join("snapshot.db");
        let (initial_count, _) = make_hot_backup_db(&source, 3_000);
        let writer = start_hot_writer(source.clone(), initial_count);
        let committed_counts = Arc::clone(&writer.committed_counts);

        snapshot_db(&source, &snapshot, Duration::from_secs(10)).unwrap();
        drop(writer);

        integrity_check(&snapshot).unwrap();
        let connection =
            Connection::open_with_flags(&snapshot, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let (row_count, max_rowid): (i64, Option<i64>) = connection
            .query_row("SELECT COUNT(*), MAX(id) FROM t", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!(
            max_rowid,
            Some(row_count),
            "the snapshot must contain a contiguous committed prefix"
        );
        assert!(
            committed_counts.lock().unwrap().contains(&row_count),
            "snapshot row count {row_count} was never observed after a writer commit"
        );
    }

    #[test]
    fn one_step_snapshot_finishes_under_continuous_commits() {
        let tmp = tempdir("continuous-liveness");
        let source = tmp.join("source.db");
        let snapshot = tmp.join("snapshot.db");
        let (initial_count, page_count) = make_hot_backup_db(&source, 8_192);
        assert!(
            page_count >= 2_000,
            "liveness fixture has only {page_count} pages"
        );
        let writer = start_hot_writer(source.clone(), initial_count);
        let (result_tx, result_rx) = mpsc::sync_channel(1);
        let snapshot_thread = thread::spawn(move || {
            let result = snapshot_db(&source, &snapshot, Duration::from_secs(10));
            let _ = result_tx.send(result);
        });

        let outcome = result_rx.recv_timeout(Duration::from_secs(10));
        drop(writer);
        match outcome {
            Ok(result) => {
                crate::join_test_thread(snapshot_thread).unwrap();
                result.expect("snapshot returned an error before the liveness deadline");
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                drop(snapshot_thread);
                panic!("snapshot did not return within 10 s under continuous commits");
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                crate::join_test_thread(snapshot_thread).unwrap();
                panic!("snapshot thread disconnected without returning a result");
            }
        }
    }

    #[test]
    fn snapshot_busy_retry_stops_at_capture_deadline() {
        let tmp = tempdir("busy-deadline");
        let source = tmp.join("source.db");
        let snapshot = tmp.join("snapshot.db");
        let setup = Connection::open(&source).unwrap();
        setup
            .execute_batch(
                "PRAGMA journal_mode=DELETE;
                 CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL);
                 INSERT INTO t (v) VALUES ('held');",
            )
            .unwrap();
        drop(setup);

        let blocker = Connection::open(&source).unwrap();
        blocker
            .execute_batch("PRAGMA busy_timeout=0; BEGIN EXCLUSIVE;")
            .unwrap();
        let max_wall = Duration::from_millis(250);
        let (result_tx, result_rx) = mpsc::sync_channel(1);
        let snapshot_thread = thread::spawn(move || {
            let result = snapshot_db(&source, &snapshot, max_wall);
            let _ = result_tx.send(result);
        });

        let outcome = result_rx.recv_timeout(max_wall + Duration::from_secs(2));
        // Keep the exclusive transaction held until the snapshot reports its
        // refusal. The deadline only bounds a hang; the error and this ordering
        // prove that capture did not succeed by waiting for the lock's release.
        blocker.execute_batch("ROLLBACK;").unwrap();
        match outcome {
            Ok(Err(DbCaptureError::Backup(message))) => {
                crate::join_test_thread(snapshot_thread).unwrap();
                assert_eq!(message, "source stayed busy past the capture deadline");
            }
            Ok(other) => {
                crate::join_test_thread(snapshot_thread).unwrap();
                panic!("busy snapshot returned an unexpected result: {other:?}");
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                drop(snapshot_thread);
                panic!("busy snapshot did not return within 2 s of its capture deadline");
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                crate::join_test_thread(snapshot_thread).unwrap();
                panic!("busy snapshot thread disconnected without returning a result");
            }
        }
    }

    /// §8.2: capture works while a writer holds the live DB (WAL mode
    /// readers don't block) and never touches the live -wal/-shm.
    #[test]
    fn captures_while_live_writer_holds_db() {
        let tmp = tempdir("live");
        let db = tmp.join("live.db");
        make_db(&db, 100);

        // Keep a writer connection open with an ongoing (committed)
        // write load — the WAL stays hot.
        let writer = Connection::open(&db).unwrap();
        writer
            .execute("INSERT INTO t (v) VALUES ('held-open')", [])
            .unwrap();

        let wal_mtime_before = fs::metadata(tmp.join("live.db-wal")).ok().map(|m| m.len());

        let bmk = [6u8; 32];
        let st = staging(&bmk, &tmp.join("stage"));
        let items = st
            .capture_whole_db("mod/db", &db, &mut seq_ids(), None)
            .unwrap();
        assert!(!items.is_empty());

        // The live WAL file was not truncated/deleted by the capture.
        let wal_mtime_after = fs::metadata(tmp.join("live.db-wal")).ok().map(|m| m.len());
        assert_eq!(wal_mtime_before.is_some(), wal_mtime_after.is_some());
        drop(writer);
    }

    /// The STAGED barrier covers WholeDb chunks too. A whole-db capture
    /// routed through `capture_filetrees` (the production path) leaves
    /// every sealed chunk present and decryptable on disk, with the on
    /// disk chunk set exactly matching the journal's references and the
    /// journal committed last. WholeDb seals via `stage_file`, and its
    /// chunks land in the journal identically to filetree chunks, so the
    /// single barrier in `capture_filetrees` fsyncs them. Fsync ordering
    /// is reasoning-level (see the filetree barrier test in
    /// tests/staging_pipeline.rs); this asserts the observable
    /// consequences.
    #[test]
    fn whole_db_chunks_are_covered_by_the_staged_barrier() {
        let tmp = tempdir("barrier");
        let src = tmp.join("src");
        fs::create_dir_all(&src).unwrap();
        make_db(&src.join("state.db"), 200);

        let bmk = [8u8; 32];
        let st = staging(&bmk, &tmp.join("stage"));
        let descriptor = r#"{"schema_version":1,"module_id":"dbmod","entries":[
            {"entry_id":"dbmod/db","class":"portable","mechanism":"whole-db","path":"state.db"}
        ]}"#;
        let p = crate::catalog::plan(descriptor).unwrap();
        let journal = st
            .capture_filetrees(
                &p,
                crate::staging::CaptureRoots::data(&src),
                &mut seq_ids(),
                None,
            )
            .unwrap();
        assert!(journal.complete);

        let items = &journal.entries["dbmod/db"];
        assert_eq!(items.len(), 1);
        assert!(!items[0].chunks.is_empty());

        // Every sealed chunk is present on disk and decrypts byte-exact.
        let mut referenced = std::collections::BTreeSet::new();
        for c in &items[0].chunks {
            let bytes = st.read_chunk(c).unwrap();
            assert_eq!(bytes.len() as u64, c.raw_len);
            referenced.insert(
                c.object_id
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
            );
        }
        // On-disk chunk files are exactly the referenced set (the
        // journal files are the commit marker, not chunks; the plaintext
        // snapshot subdir was deleted by capture_whole_db).
        let mut on_disk = std::collections::BTreeSet::new();
        for e in fs::read_dir(&st.dir).unwrap() {
            let name = e.unwrap().file_name().to_string_lossy().into_owned();
            if name == "journal.bin" || name == "journal.id" {
                continue;
            }
            on_disk.insert(name);
        }
        assert_eq!(on_disk, referenced, "barrier fsync set == staged chunk set");

        // Journal committed last; resume accepts.
        assert_eq!(st.resume().unwrap(), journal);
    }

    /// WholeDb and Filetree retain content-defined chunking. PageDb is a
    /// separate mechanism whose fixed SQLite pages are packed into slabs.
    #[test]
    fn wholedb_and_filetree_routing_remain_content_defined() {
        let tmp = tempdir("routing");
        let src = tmp.join("src");
        fs::create_dir_all(src.join("tree")).unwrap();
        let mut x = 31u64;
        let filetree_bytes: Vec<u8> = (0..(8 * FIXED_CHUNK + 17))
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        fs::write(src.join("tree/data.bin"), filetree_bytes).unwrap();
        make_db(&src.join("state.db"), 50_000);

        let descriptor = r#"{"schema_version":1,"module_id":"mixed","entries":[
            {"entry_id":"mixed/tree","class":"portable","mechanism":"filetree","path":"tree"},
            {"entry_id":"mixed/db","class":"portable","mechanism":"whole-db","path":"state.db"}
        ]}"#;
        let st = staging(&[0x44; 32], &tmp.join("stage"));
        let journal = st
            .capture_filetrees(
                &crate::catalog::plan(descriptor).unwrap(),
                crate::staging::CaptureRoots::data(&src),
                &mut seq_ids(),
                None,
            )
            .unwrap();
        let filetree = &journal.entries["mixed/tree"][0];
        assert!(
            filetree.chunks.len() > 1,
            "CDC routing test needs more than one filetree chunk"
        );
        assert!(
            filetree
                .chunks
                .iter()
                .any(|chunk| chunk.raw_len != FIXED_CHUNK as u64),
            "filetree chunks must retain content-defined sizes"
        );

        let database = &journal.entries["mixed/db"][0];
        assert!(
            database.chunks.len() > 1,
            "routing test needs more than one database chunk"
        );
        // The decisive assertion: a fixed policy would make every chunk but
        // the tail exactly FIXED_CHUNK, so a single differing interior length
        // proves the database took the content-defined path.
        assert!(
            database
                .chunks
                .iter()
                .take(database.chunks.len() - 1)
                .any(|chunk| chunk.raw_len != FIXED_CHUNK as u64),
            "database chunks must be content-defined, not fixed-size"
        );
    }

    /// A warm map hit skips sealing every whole-database chunk; this captures
    /// the unchanged database a second time.
    #[test]
    fn whole_db_capture_reuses_warm_dedup_map() {
        let tmp = tempdir("fixed-dedup");
        let db = tmp.join("live.db");
        make_large_db(&db);
        let bmk = [0x45; 32];
        let first_staging = staging(&bmk, &tmp.join("first"));
        let first = first_staging
            .capture_whole_db("mod/db", &db, &mut seq_ids(), None)
            .unwrap();
        assert!(first[0].chunks.len() > 1);

        let mut map = DedupMap::default();
        for chunk in &first[0].chunks {
            map.insert(
                chunk.digest,
                MapRow {
                    object_id: chunk.object_id,
                    encoding_id: 1,
                    key_epoch: 0,
                    raw_len: chunk.raw_len,
                    slice: None,
                    wire_len: chunk.wire_len,
                    wire_b3: chunk.wire_b3,
                },
            );
        }
        let second_staging = staging(&bmk, &tmp.join("second"));
        let mut minted = 0;
        let second = second_staging
            .capture_whole_db(
                "mod/db",
                &db,
                &mut || {
                    minted += 1;
                    [minted; 16]
                },
                Some(&map),
            )
            .unwrap();
        assert_eq!(minted, 0, "warm map hits must seal no chunks");
        assert!(second[0].chunks.iter().all(|chunk| !chunk.staged_locally));
    }

    #[test]
    fn page_db_source_mode_ro_enforces_read_only_dbpage() {
        let tmp = tempdir("mode-ro");
        let database = tmp.join("live.db");
        let _writer = make_page_db(&database, 100);
        let connection = open_page_source(&database).unwrap();
        let error = connection
            .execute(
                "UPDATE sqlite_dbpage SET data = zeroblob(4096) WHERE pgno = 2",
                [],
            )
            .expect_err("mode=ro must make the otherwise-writable dbpage vtab read-only");
        assert!(
            matches!(
                error,
                rusqlite::Error::SqliteFailure(ref failure, _)
                    if failure.code == rusqlite::ErrorCode::ReadOnly
            ),
            "dbpage write must be refused by SQLite's read-only engine state: {error:?}"
        );
    }

    /// A WAL database missing its `-wal` does not fail to open on the bundled
    /// SQLite -- it opens, passes `integrity_check`, and returns only what had
    /// been checkpointed. Capture must refuse it on the filesystem, because the
    /// connection will never object.
    ///
    /// Two arms over one database so the only variable is whether the companion
    /// is present. The intact arm is the control: a guard that refused
    /// unconditionally would satisfy the refusal arm alone.
    #[test]
    fn page_db_refuses_a_database_whose_wal_companion_is_absent() {
        let tmp = tempdir("wal-companion-refusal");
        let database = tmp.join("live.db");
        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t (id INTEGER PRIMARY KEY);")
            .unwrap();
        for id in 1..=50 {
            connection
                .execute("INSERT INTO t VALUES (?1)", [id])
                .unwrap();
        }

        // The copy shape: main file only, taken while the writer holds the WAL.
        let orphan = tmp.join("orphan.db");
        std::fs::copy(&database, &orphan).unwrap();

        // Precondition in its own copy: opening a companion-less database creates a
        // -wal, so proving staleness on the file under test would create exactly the
        // companion the guard looks for. The probe copy is discarded.
        let probe = tmp.join("probe.db");
        std::fs::copy(&database, &probe).unwrap();
        {
            let stale = Connection::open_with_flags(
                sqlite_read_only_uri(&probe).unwrap(),
                OpenFlags::SQLITE_OPEN_READ_WRITE
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .expect("the bundled SQLite opens a companion-less WAL database rather than refusing");
            let seen: i64 = stale
                .query_row("SELECT COUNT(*) FROM t", [], |row| row.get(0))
                .unwrap_or(0);
            assert!(
                seen < 50,
                "the fixture must produce a SHORT read, or the refusal guards nothing; saw {seen}"
            );
        }

        let staging = staging(&[0x73; 32], &tmp.join("stage"));
        let outcome = staging.capture_page_db("mod/db", &orphan, &mut seq_ids(), None);
        let error = match outcome {
            Err(error) => error,
            Ok(capture) => panic!(
                "a database without its -wal companion must be refused; capture returned {:?}",
                capture.status
            ),
        };
        let text = format!("{error:?}");
        assert!(
            text.contains("-wal companion is absent"),
            "the refusal must name the companion, got: {text}"
        );

        // Control: the same database WITH its companion must not be refused for
        // this reason.
        let ok = staging.capture_page_db("mod/db", &database, &mut seq_ids(), None);
        assert!(
            !format!("{ok:?}").contains("-wal companion is absent"),
            "a database holding its companion must not trip the guard: {ok:?}"
        );
        drop(connection);
    }

    #[test]
    fn page_db_refuses_rollback_journal_before_sweeping() {
        let tmp = tempdir("rollback-refusal");
        let database = tmp.join("live.db");
        let connection = Connection::open(&database).unwrap();
        connection
            .execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY);")
            .unwrap();
        drop(connection);
        let staging = staging(&[0x71; 32], &tmp.join("stage"));
        let error = staging
            .capture_page_db("mod/db", &database, &mut seq_ids(), None)
            .expect_err("rollback-journal databases must never hold a PageDb read transaction");
        assert!(matches!(
            error,
            DbCaptureError::UnsupportedJournalMode(ref mode) if mode.eq_ignore_ascii_case("delete")
        ));
        assert!(!staging.dir.join("snapshot").exists());
    }

    /// A corrupted source fails the integrity gate and leaves no
    /// snapshot residue.
    #[test]
    fn corrupt_source_fails_integrity_and_cleans_up() {
        let tmp = tempdir("corrupt");
        let db = tmp.join("live.db");
        make_db(&db, 50);
        // Truncate the DB mid-file: valid header, torn pages.
        let bytes = fs::read(&db).unwrap();
        fs::write(&db, &bytes[..bytes.len() / 2]).unwrap();
        let _ = fs::remove_file(tmp.join("live.db-wal"));
        let _ = fs::remove_file(tmp.join("live.db-shm"));

        let bmk = [7u8; 32];
        let st = staging(&bmk, &tmp.join("stage"));
        let result = st.capture_whole_db("mod/db", &db, &mut seq_ids(), None);
        assert!(
            matches!(
                result,
                Err(DbCaptureError::IntegrityFailed(_))
                    | Err(DbCaptureError::Backup(_))
                    | Err(DbCaptureError::Open(_))
            ),
            "torn DB must fail capture"
        );
        assert!(
            !st.dir.join("snapshot").exists(),
            "no plaintext residue on failure"
        );
    }

    /// Bytes of a deleted row that must never reach a backup.
    const DELETED_MARKER: &[u8] = b"engram-deleted-row-marker-5f1c";

    fn holds(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    /// A WAL database whose free pages still hold rows deleted from `gone`,
    /// each carrying [`DELETED_MARKER`].
    ///
    /// The marker sits deep in each 12 KB value, past the part SQLite keeps
    /// in the table's own pages, so it only ever lives in overflow pages, and
    /// every one of those becomes a free leaf when its row is deleted. Two
    /// `keep` rows are deleted first so the freelist already has a trunk page
    /// without the marker when `gone` is emptied: SQLite starts a new trunk
    /// only when the freelist is empty or its trunk is full, so every page
    /// `gone` frees becomes a leaf. `secure_delete` is off, as it is by
    /// default, so the freed pages keep their bytes. With
    /// `checkpoint_after_delete` false the deletes are still in the WAL.
    fn make_deleted_marker_db(path: &Path, checkpoint_after_delete: bool) -> Connection {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "PRAGMA page_size=4096;
                 PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;
                 PRAGMA secure_delete=OFF;
                 CREATE TABLE keep (id INTEGER PRIMARY KEY, v BLOB NOT NULL);
                 CREATE TABLE gone (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
            )
            .unwrap();
        let transaction = connection.unchecked_transaction().unwrap();
        for _ in 0..40 {
            transaction
                .execute("INSERT INTO keep (v) VALUES (?1)", [vec![b'K'; 6000]])
                .unwrap();
        }
        let mut value = vec![b'x'; 12_000];
        for offset in [5000, 9000] {
            value[offset..offset + DELETED_MARKER.len()].copy_from_slice(DELETED_MARKER);
        }
        for _ in 0..120 {
            transaction
                .execute("INSERT INTO gone (v) VALUES (?1)", [&value])
                .unwrap();
        }
        transaction.commit().unwrap();
        connection
            .execute_batch(
                "PRAGMA wal_checkpoint(TRUNCATE);
                 DELETE FROM keep WHERE id <= 2;
                 DELETE FROM gone WHERE id > 0;",
            )
            .unwrap();
        if checkpoint_after_delete {
            connection
                .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        connection
    }

    /// Every page of the database as its connection sees it, WAL included.
    fn dbpage_pages(connection: &Connection) -> Vec<Vec<u8>> {
        let mut statement = connection
            .prepare("SELECT data FROM sqlite_dbpage ORDER BY pgno")
            .unwrap();
        let pages = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        pages
    }

    /// Page numbers SQLite's `dbstat` view places in some table or index.
    /// Every other page of these fixtures is on the freelist. This oracle is
    /// independent of the freelist walk under test.
    fn btree_pages(connection: &Connection) -> BTreeSet<u32> {
        let mut statement = connection
            .prepare("SELECT DISTINCT pageno FROM dbstat")
            .unwrap();
        let pages = statement
            .query_map([], |row| row.get::<_, u32>(0))
            .unwrap()
            .collect::<Result<BTreeSet<_>, _>>()
            .unwrap();
        pages
    }

    fn freelist_count(connection: &Connection) -> u32 {
        connection
            .query_row("PRAGMA freelist_count", [], |row| row.get(0))
            .unwrap()
    }

    /// The freelist walk over a live connection's pager view.
    fn walk_free_leaves(connection: &Connection) -> Result<BTreeSet<u32>, String> {
        let (page_count, page_size) = read_page_geometry(connection).unwrap();
        free_leaf_pages(page_count, page_size as usize, &mut |page_number| {
            Ok(connection
                .query_row(
                    "SELECT data FROM sqlite_dbpage WHERE pgno = ?1",
                    [page_number],
                    |row| row.get(0),
                )
                .unwrap())
        })
        .unwrap()
    }

    /// Clears the freelist tamper hook when dropped, even if the test panics.
    struct FreelistTamper;

    impl Drop for FreelistTamper {
        fn drop(&mut self) {
            FREELIST_TAMPER.with(|tamper| tamper.borrow_mut().take());
        }
    }

    fn tamper_freelist(tamper: impl Fn(u32, &mut Vec<u8>) + 'static) -> FreelistTamper {
        FREELIST_TAMPER.with(|slot| *slot.borrow_mut() = Some(Box::new(tamper)));
        FreelistTamper
    }

    fn add_to_be_u32(bytes: &mut [u8], offset: usize, delta: i64) {
        let value = i64::from(be_u32(bytes, offset)) + delta;
        bytes[offset..offset + 4].copy_from_slice(&(value as u32).to_be_bytes());
    }

    /// A restored database holds none of the deleted rows, is valid, keeps the
    /// source's freelist, and differs from the source only in free pages, which
    /// it holds as zeros.
    ///
    /// The online-backup API behind WholeDb rewrites header fields of page 1
    /// (such as the change counter), so with `header_rewritten` page 1 is
    /// compared only on the freelist fields this change depends on.
    fn assert_restored_without_deleted_rows(
        restored: &Path,
        source: &Connection,
        header_rewritten: bool,
    ) {
        let bytes = fs::read(restored).unwrap();
        assert!(
            !holds(&bytes, DELETED_MARKER),
            "a deleted row's bytes survive in the restored database"
        );
        let in_btrees = btree_pages(source);
        let source_pages = dbpage_pages(source);
        assert_eq!(bytes.len(), source_pages.len() * 4096);
        for (index, (restored_page, source_page)) in
            bytes.chunks(4096).zip(&source_pages).enumerate()
        {
            if index == 0 && header_rewritten {
                let freelist_fields = FREELIST_TRUNK_OFFSET..FREELIST_COUNT_OFFSET + 4;
                assert_eq!(
                    restored_page[freelist_fields.clone()],
                    source_page[freelist_fields]
                );
                continue;
            }
            if restored_page != source_page.as_slice() {
                let page_number = index as u32 + 1;
                assert!(
                    !in_btrees.contains(&page_number),
                    "page {page_number} belongs to a table but was not restored exactly"
                );
                assert!(
                    restored_page.iter().all(|byte| *byte == 0),
                    "free page {page_number} was restored as neither its own bytes nor zeros"
                );
            }
        }
        let connection = Connection::open(restored).unwrap();
        let check: String = connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(check, "ok");
        assert_eq!(freelist_count(&connection), freelist_count(source));
        let kept: u32 = connection
            .query_row("SELECT COUNT(*) FROM keep", [], |row| row.get(0))
            .unwrap();
        assert_eq!(kept, 38);
    }

    fn page_db_restore_holds_no_deleted_rows(checkpoint_after_delete: bool) {
        let tmp = tempdir("deleted-rows");
        let db = tmp.join("live.db");
        let source = make_deleted_marker_db(&db, checkpoint_after_delete);
        // The deleted rows' bytes are still in the source, both in its file
        // and in the pager view a capture reads.
        assert!(holds(&fs::read(&db).unwrap(), DELETED_MARKER));
        assert!(holds(&dbpage_pages(&source).concat(), DELETED_MARKER));
        let st = staging(&[0x74; 32], &tmp.join("stage"));
        let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
        let restored = tmp.join("restored.db");
        crate::restore::restore_page_db(&StagedPageSource(&st), &capture.map_tip, &restored)
            .unwrap();
        assert_restored_without_deleted_rows(&restored, &source, false);
        // The fixture's freelist has a single trunk, so every other free
        // page is a leaf.
        assert_eq!(capture.status.zeroed_pages, freelist_count(&source) - 1);
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn page_db_restore_holds_no_deleted_rows_while_the_deletes_are_in_the_wal() {
        page_db_restore_holds_no_deleted_rows(false);
    }

    #[test]
    fn page_db_restore_holds_no_deleted_rows_after_a_checkpoint() {
        page_db_restore_holds_no_deleted_rows(true);
    }

    fn reassemble_whole_db(st: &Staging<'_>, items: &[StagedItem], dest: &Path) {
        assert_eq!(items.len(), 1);
        let mut bytes = Vec::new();
        for chunk in &items[0].chunks {
            bytes.extend_from_slice(&st.read_chunk(chunk).unwrap());
        }
        fs::write(dest, bytes).unwrap();
    }

    #[test]
    fn whole_db_restore_holds_no_deleted_rows() {
        let tmp = tempdir("whole-deleted-rows");
        let db = tmp.join("live.db");
        let source = make_deleted_marker_db(&db, false);
        assert!(holds(&dbpage_pages(&source).concat(), DELETED_MARKER));
        let st = staging(&[0x75; 32], &tmp.join("stage"));
        let items = st
            .capture_whole_db("mod/db", &db, &mut seq_ids(), None)
            .unwrap();
        let restored = tmp.join("restored.db");
        reassemble_whole_db(&st, &items, &restored);
        assert_restored_without_deleted_rows(&restored, &source, true);
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn free_page_churn_uploads_no_new_slabs_for_pages_that_stay_free() {
        let tmp = tempdir("free-churn");
        let db = tmp.join("live.db");
        let source = make_deleted_marker_db(&db, true);
        let st = staging(&[0x76; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let leaves_before = walk_free_leaves(&source).unwrap();
        let pages_before = dbpage_pages(&source);
        let first = st.capture_page_db("db", &db, &mut ids, None).unwrap();
        let head = materialize_page_map(&first.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();

        // New rows take their pages from the freelist and deleting them frees
        // those pages again, now holding these rows' bytes.
        let transaction = source.unchecked_transaction().unwrap();
        for _ in 0..60 {
            transaction
                .execute("INSERT INTO gone (v) VALUES (?1)", [vec![b'y'; 12_000]])
                .unwrap();
        }
        transaction.commit().unwrap();
        source.execute("DELETE FROM gone WHERE id > 0", []).unwrap();

        let leaves_after = walk_free_leaves(&source).unwrap();
        let pages_after = dbpage_pages(&source);
        let stayed_free: BTreeSet<u32> =
            leaves_before.intersection(&leaves_after).copied().collect();
        assert!(
            stayed_free
                .iter()
                .any(|&index| pages_before[index as usize] != pages_after[index as usize]),
            "the fixture must change the bytes of pages that stay free"
        );

        let second = st
            .capture_page_db("db", &db, &mut ids, Some(&head))
            .unwrap();
        assert!(!second.status.is_base);
        assert_eq!(second.status.repacked_slabs, 0);
        let map = materialize_page_map(&second.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
        let new_slabs: HashSet<_> = second.slabs_sealed.iter().map(|s| s.object_id).collect();
        for index in &stayed_free {
            let row = &map.rows[index];
            assert!(
                !new_slabs.contains(&row.slab.as_ref().unwrap().object_id),
                "page {} stayed free but was uploaded again",
                index + 1
            );
        }
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn an_inconsistent_freelist_zeroes_nothing_and_restores_the_source_exactly() {
        let tmp = tempdir("freelist-fail-safe");
        let db = tmp.join("live.db");
        let source = make_deleted_marker_db(&db, true);
        // Page 1 claims one more free page than the chain holds.
        let _tamper = tamper_freelist(|page_number, bytes| {
            if page_number == 1 {
                add_to_be_u32(bytes, FREELIST_COUNT_OFFSET, 1);
            }
        });
        let st = staging(&[0x77; 32], &tmp.join("stage"));
        let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
        assert_eq!(
            capture.status.zeroed_pages, 0,
            "an inconsistent freelist must zero nothing"
        );
        let restored = tmp.join("restored.db");
        crate::restore::restore_page_db(&StagedPageSource(&st), &capture.map_tip, &restored)
            .unwrap();
        assert!(
            fs::read(&restored).unwrap() == fs::read(&db).unwrap(),
            "a capture that zeroed nothing must restore the source byte for byte"
        );

        // WholeDb falls back the same way: the deleted rows' bytes are kept.
        let items = st
            .capture_whole_db("mod/db", &db, &mut seq_ids(), None)
            .unwrap();
        let whole = tmp.join("whole.db");
        reassemble_whole_db(&st, &items, &whole);
        assert!(holds(&fs::read(&whole).unwrap(), DELETED_MARKER));
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    #[test]
    fn the_freelist_walk_refuses_every_inconsistency() {
        let tmp = tempdir("freelist-walk");
        let db = tmp.join("live.db");
        let source = make_deleted_marker_db(&db, true);
        let leaves = walk_free_leaves(&source).unwrap();
        assert_eq!(leaves.len() as u32, freelist_count(&source) - 1);
        let (page_count, _) = read_page_geometry(&source).unwrap();
        let page_count = page_count as i64;
        let first_page = dbpage_pages(&source).swap_remove(0);
        let trunk = be_u32(&first_page, FREELIST_TRUNK_OFFSET);

        type Tamper = PageTamper;
        let on_trunk = |edit: fn(&mut Vec<u8>)| -> Tamper {
            Box::new(move |page_number, bytes| {
                if page_number == trunk {
                    edit(bytes)
                }
            })
        };
        let cases: Vec<(&str, Tamper, &str)> = vec![
            (
                "header counts one page too many",
                Box::new(|page_number, bytes: &mut Vec<u8>| {
                    if page_number == 1 {
                        add_to_be_u32(bytes, FREELIST_COUNT_OFFSET, 1);
                    }
                }),
                "counts",
            ),
            (
                "header counts one page too few",
                Box::new(|page_number, bytes: &mut Vec<u8>| {
                    if page_number == 1 {
                        add_to_be_u32(bytes, FREELIST_COUNT_OFFSET, -1);
                    }
                }),
                "counts",
            ),
            (
                "trunk chain loops",
                Box::new(move |page_number, bytes: &mut Vec<u8>| {
                    if page_number == trunk {
                        bytes[0..4].copy_from_slice(&trunk.to_be_bytes());
                    }
                }),
                "loops",
            ),
            (
                "leaf past the end of the database",
                Box::new(move |page_number, bytes: &mut Vec<u8>| {
                    if page_number == trunk {
                        bytes[8..12].copy_from_slice(&((page_count + 1) as u32).to_be_bytes());
                    }
                }),
                "outside",
            ),
            (
                "leaf names page 1",
                on_trunk(|bytes| bytes[8..12].copy_from_slice(&1u32.to_be_bytes())),
                "outside",
            ),
            (
                "leaf repeats",
                on_trunk(|bytes| {
                    let first = bytes[8..12].to_vec();
                    bytes[12..16].copy_from_slice(&first);
                }),
                "twice",
            ),
            (
                "trunk claims more leaves than fit",
                on_trunk(|bytes| bytes[4..8].copy_from_slice(&2000u32.to_be_bytes())),
                "can hold",
            ),
        ];
        for (name, tamper, expected) in cases {
            let _tamper = tamper_freelist(tamper);
            let reason = walk_free_leaves(&source).expect_err(name);
            assert!(
                reason.contains(expected),
                "{name}: refusal {reason:?} does not say {expected:?}"
            );
        }
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    /// Bytes a capture's items would upload: every distinct object staged by
    /// this capture, at its sealed size.
    fn staged_upload_bytes(items: &[StagedItem]) -> u64 {
        let mut objects = HashMap::new();
        for chunk in items
            .iter()
            .flat_map(|item| item.chunks.iter().chain(&item.closure_only))
            .filter(|chunk| chunk.staged_locally)
        {
            objects.insert(chunk.object_id, chunk.wire_len.unwrap_or(chunk.raw_len));
        }
        objects.values().sum()
    }

    /// Text shaped like a module's stored messages: words from a small
    /// vocabulary, so it compresses about as well as real rows do.
    fn message_text(seed: &mut u64, bytes: usize) -> String {
        const WORDS: &[&str] = &[
            "the",
            "session",
            "context",
            "tool",
            "result",
            "agent",
            "file",
            "error",
            "memory",
            "connection",
            "revoked",
            "request",
            "response",
            "token",
            "page",
            "database",
            "capture",
            "restore",
            "engram",
            "plexus",
            "module",
            "value",
        ];
        let mut text = String::with_capacity(bytes + 16);
        while text.len() < bytes {
            *seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            text.push_str(WORDS[(*seed >> 33) as usize % WORDS.len()]);
            text.push_str(if (*seed >> 20).is_multiple_of(11) {
                "; "
            } else {
                " "
            });
            // Now and then a unique hex token, standing in for the ids and hashes
            // real rows carry, which do not compress.
            if (*seed >> 13).is_multiple_of(7) {
                text.push_str(&format!("{:x} ", *seed >> 16));
            }
        }
        text
    }

    /// One capture with or without free-page zeroing. Zeroing is turned off
    /// through the test hook by raising page 1's free-page count by one, so
    /// the freelist walk finds fewer pages than the header claims and the
    /// capture falls back to copying every page exactly as captures did
    /// before zeroing existed. Prints the zeroed
    /// pages, the capture times and the upload sizes of a Base capture, of a
    /// Patch after free-page churn, and of a WholeDb capture.
    fn measure_free_page_zeroing(db: &Path, stage: &Path, zero: bool) {
        let _tamper = (!zero).then(|| {
            tamper_freelist(|page_number, bytes| {
                if page_number == 1 {
                    add_to_be_u32(bytes, FREELIST_COUNT_OFFSET, 1);
                }
            })
        });
        let label = if zero { "new (zeroed)" } else { "old (copied)" };
        let st = staging(&[0x78; 32], stage);
        let mut ids = seq_ids();
        let started = Instant::now();
        let base = st.capture_page_db("db", db, &mut ids, None).unwrap();
        let base_time = started.elapsed();
        let head = materialize_page_map(&base.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();

        // Churn: rows written then deleted, as a session store does daily.
        let connection = Connection::open(db).unwrap();
        let mut seed = 0xC0FFEE;
        let transaction = connection.unchecked_transaction().unwrap();
        for session in 0..20_000 {
            transaction
                .execute(
                    "INSERT INTO messages (session, body) VALUES (?1, ?2)",
                    (1_000_000 + session, message_text(&mut seed, 3000)),
                )
                .unwrap();
        }
        transaction.commit().unwrap();
        connection
            .execute("DELETE FROM messages WHERE session >= 1000000", [])
            .unwrap();
        drop(connection);

        let started = Instant::now();
        let patch = st.capture_page_db("db", db, &mut ids, Some(&head)).unwrap();
        let patch_time = started.elapsed();
        let started = Instant::now();
        let whole = st.capture_whole_db("whole", db, &mut ids, None).unwrap();
        let whole_time = started.elapsed();
        eprintln!(
            "{label}: pages={} zeroed={} | base {base_time:?} upload={} bytes | \
             churn patch {patch_time:?} slabs_written={} upload={} bytes | \
             whole-db {whole_time:?} upload={} bytes",
            base.status.page_count,
            base.status.zeroed_pages,
            staged_upload_bytes(&base.items),
            patch.status.slabs_written,
            staged_upload_bytes(&patch.items),
            staged_upload_bytes(&whole),
        );
    }

    #[test]
    #[ignore = "about 1 GiB delete-churn measurement; run explicitly with --ignored --nocapture"]
    fn free_page_zeroing_one_gib_measurement() {
        let tmp = tempdir("free-page-measurement");
        let built = tmp.join("built.db");
        let connection = Connection::open(&built).unwrap();
        connection
            .execute_batch(
                "PRAGMA page_size=4096;
                 PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE messages (id INTEGER PRIMARY KEY, session INTEGER NOT NULL,
                     body TEXT NOT NULL);
                 CREATE INDEX messages_session ON messages (session);",
            )
            .unwrap();
        let mut seed = 0x5EED;
        let started = Instant::now();
        // About 1.1 GiB of rows, then 40% of them deleted across the whole
        // file, modelling the file a store is left with after it purges old
        // sessions without compacting.
        let transaction = connection.unchecked_transaction().unwrap();
        for row in 0..380_000u32 {
            let bytes = 1500 + (row as usize * 7919) % 4500;
            transaction
                .execute(
                    "INSERT INTO messages (session, body) VALUES (?1, ?2)",
                    (row / 40, message_text(&mut seed, bytes)),
                )
                .unwrap();
        }
        transaction.commit().unwrap();
        connection
            .execute_batch(
                "DELETE FROM messages WHERE session % 5 IN (1, 3);
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )
            .unwrap();
        let file_bytes = fs::metadata(&built).unwrap().len();
        eprintln!(
            "built {file_bytes} bytes, {} free pages, in {:?}",
            freelist_count(&connection),
            started.elapsed()
        );
        drop(connection);
        for zero in [false, true] {
            let db = tmp.join("measured.db");
            fs::copy(&built, &db).unwrap();
            // Page-db capture refuses a WAL database without its -wal file,
            // because it could not see commits not yet checkpointed. The copy
            // has none: SQLite deletes it when the last connection closes. A
            // read through a connection recreates it, and keeping that
            // connection open keeps it present while the captures run.
            let keeper = Connection::open(&db).unwrap();
            keeper
                .query_row("SELECT COUNT(*) FROM messages", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap();
            let stage = tmp.join("stage");
            measure_free_page_zeroing(&db, &stage, zero);
            drop(keeper);
            fs::remove_dir_all(&stage).unwrap();
            for suffix in ["", "-wal", "-shm"] {
                let _ = fs::remove_file(tmp.join(format!("measured.db{suffix}")));
            }
        }
        fs::remove_dir_all(tmp).unwrap();
    }

    // ---- Restoring a database over a directory that holds SQLite companions ----
    //
    // SQLite replays a `-wal` onto whichever database file it next opens beside
    // it; nothing in the WAL ties it to that file's contents. A database entry
    // restores into its own entry directory, and install swaps that whole
    // directory, so the old database's `-wal`, `-shm` and `-journal` are parked
    // in undo together with the old database file and come back with it on
    // rollback. These tests pin that, plus that restore itself leaves no
    // companions beside the database it writes.

    struct RecordingJournal(
        BTreeMap<String, crate::restore::RestoreState>,
        BTreeMap<String, crate::restore::PreparedEntry>,
    );

    impl crate::restore::RestoreJournal for RecordingJournal {
        fn preparation(&self, entry_id: &str) -> Option<crate::restore::PreparedEntry> {
            self.1.get(entry_id).cloned()
        }
        fn record_preparation(
            &mut self,
            entry_id: &str,
            state: crate::restore::RestoreState,
            preparation: crate::restore::PreparedEntry,
        ) -> Result<(), crate::restore::RestoreError> {
            self.1.insert(entry_id.into(), preparation);
            self.record(entry_id, state)
        }

        fn record(
            &mut self,
            entry_id: &str,
            state: crate::restore::RestoreState,
        ) -> Result<(), crate::restore::RestoreError> {
            self.0.insert(entry_id.into(), state);
            Ok(())
        }
        fn states(&self) -> BTreeMap<String, crate::restore::RestoreState> {
            self.0.clone()
        }
    }

    fn dump_rows(connection: &Connection) -> Vec<(i64, Vec<u8>)> {
        let mut statement = connection
            .prepare("SELECT id, v FROM t ORDER BY id")
            .unwrap();
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    }

    fn directory_bytes(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.file_name().into_string().unwrap(),
                    fs::read(entry.path()).unwrap(),
                )
            })
            .collect()
    }

    /// A backed-up database whose live directory still holds a `-wal` with
    /// frames committed after the backup, as a clean module stop often leaves
    /// it.
    struct LeftoverWal {
        tmp: PathBuf,
        /// The entry directory: the restore target of entry `db`.
        live: PathBuf,
        staging: Staging<'static>,
        entries: Vec<crate::commit::Entry>,
        /// Every row as the backup captured it.
        backed_up: Vec<(i64, Vec<u8>)>,
    }

    impl LeftoverWal {
        fn new(label: &str) -> Self {
            let tmp = tempdir(label);
            let live = tmp.join("target").join("db");
            fs::create_dir_all(&live).unwrap();
            // Entry `db` has one PageDb item whose path is the entry id, so the
            // database installs at `<entry directory>/db`.
            let db = live.join("db");
            let writer = make_page_db(&db, 50);
            let staging = staging(&[0x62; 32], &tmp.join("stage"));
            let capture = staging
                .capture_page_db("db", &db, &mut seq_ids(), None)
                .unwrap();
            let entries = publication_split(&capture).entries;
            let backed_up = dump_rows(&writer);

            // While another connection is open, closing the writer neither
            // checkpoints nor deletes the WAL, and a read-only connection can
            // do neither when it closes last. The WAL keeps the new frames.
            let reader =
                Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            reader
                .query_row("SELECT COUNT(*) FROM t", [], |row| row.get::<_, i64>(0))
                .unwrap();
            for id in 1_000..1_010u32 {
                writer
                    .execute("INSERT INTO t (id, v) VALUES (?1, zeroblob(16))", [id])
                    .unwrap();
            }
            drop(writer);
            drop(reader);
            assert!(
                fs::metadata(live.join("db-wal")).unwrap().len() > 0,
                "fixture: the live directory must keep a non-empty -wal"
            );
            // The leftover WAL is load-bearing: opening a copy of the live
            // directory shows the rows written after the backup.
            let probe = tmp.join("probe");
            fs::create_dir_all(&probe).unwrap();
            for (name, bytes) in directory_bytes(&live) {
                fs::write(probe.join(name), bytes).unwrap();
            }
            let probed = Connection::open(probe.join("db")).unwrap();
            assert_eq!(dump_rows(&probed).len(), backed_up.len() + 10);
            drop(probed);

            Self {
                tmp,
                live,
                staging,
                entries,
                backed_up,
            }
        }

        fn run<'a>(&self, source: &'a StagedPageSource<'a>) -> crate::restore::RestoreRun<'a> {
            crate::restore::RestoreRun {
                scratch_dirs: Default::default(),
                targets: BTreeMap::from([("db".to_string(), self.live.clone())]),
                work_dir: self.tmp.join("run"),
                source,
                retain_backup_dir: None,
                unconsented_backup_dir: None,
            }
        }
    }

    #[test]
    fn pagedb_prepared_assembled_bytes_changed_refuses_install() {
        let fixture = LeftoverWal::new("prepared-pagedb-drift");
        let before = directory_bytes(&fixture.live);
        let source = StagedPageSource(&fixture.staging);
        let run = fixture.run(&source);
        let mut journal = RecordingJournal(BTreeMap::new(), BTreeMap::new());
        run.prepare(&fixture.entries, &mut journal).unwrap();
        let prepared = fixture.tmp.join("run/tmp/db/db");
        let mut bytes = fs::read(&prepared).unwrap();
        // The SQLite user-version field changes bytes without invalidating the
        // database, so structural validation alone would accept this mutation.
        bytes[63] ^= 1;
        fs::write(&prepared, &bytes).unwrap();
        restored_integrity_check(&prepared).unwrap();
        let plan = run.plan_entry("db").unwrap();
        let result = run.install_entry("db", &plan, &mut journal, &|_| Ok(()));
        assert!(
            matches!(
                result,
                Err(crate::restore::RestoreError::PreparedContentChanged { .. })
            ),
            "{result:?}"
        );
        assert_eq!(directory_bytes(&fixture.live), before);
        assert_eq!(journal.0["db"], crate::restore::RestoreState::Prepared);
        fs::remove_dir_all(&fixture.tmp).unwrap();
    }

    #[test]
    fn in_place_database_restore_parks_the_old_wal_with_the_old_database() {
        let fixture = LeftoverWal::new("leftover-wal");
        let source = StagedPageSource(&fixture.staging);
        let run = fixture.run(&source);
        let mut journal = RecordingJournal(BTreeMap::new(), BTreeMap::new());
        run.prepare(&fixture.entries, &mut journal).unwrap();
        let plan = run.plan_entry("db").unwrap();
        run.install_entry("db", &plan, &mut journal, &|_| Ok(()))
            .unwrap();
        assert_eq!(journal.0["db"], crate::restore::RestoreState::Committed);
        // Listed before opening: opening the database creates its own -wal.
        let installed = directory_bytes(&fixture.live)
            .into_keys()
            .collect::<Vec<_>>();

        let restored = Connection::open(fixture.live.join("db")).unwrap();
        assert!(
            dump_rows(&restored) == fixture.backed_up,
            "the restored database shows rows written after the backup: an old -wal was replayed onto it"
        );
        let check: String = restored
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .unwrap();
        assert_eq!(check, "ok");
        assert_eq!(
            installed,
            ["db"],
            "only the restored database may be installed, with no -wal, -shm or -journal beside it"
        );
        drop(restored);
        fs::remove_dir_all(&fixture.tmp).unwrap();
    }

    #[test]
    fn failed_database_restore_puts_the_database_and_its_companions_back_byte_identical() {
        let fixture = LeftoverWal::new("leftover-wal-rollback");
        // A rollback journal beside the database is parked too, and must
        // come back byte-identical with the database, -wal and -shm.
        fs::write(fixture.live.join("db-journal"), b"rollback journal bytes").unwrap();
        let before = directory_bytes(&fixture.live);
        assert_eq!(
            before.keys().collect::<Vec<_>>(),
            ["db", "db-journal", "db-shm", "db-wal"]
        );
        let source = StagedPageSource(&fixture.staging);
        let run = fixture.run(&source);
        let mut journal = RecordingJournal(BTreeMap::new(), BTreeMap::new());
        run.prepare(&fixture.entries, &mut journal).unwrap();
        let plan = run.plan_entry("db").unwrap();

        let error = run
            .install_entry("db", &plan, &mut journal, &|installed| {
                // The swap ran: the old companions are parked, not beside the
                // restored database.
                assert!(!installed.join("db-wal").exists());
                Err("offline validation rejected the restored database".into())
            })
            .unwrap_err();

        assert!(matches!(
            error,
            crate::restore::RestoreError::ValidationFailed(_)
        ));
        assert_eq!(journal.0["db"], crate::restore::RestoreState::RolledBack);
        assert!(
            directory_bytes(&fixture.live) == before,
            "rollback must return the database and every companion byte-identical"
        );
        fs::remove_dir_all(&fixture.tmp).unwrap();
    }

    #[test]
    fn recovery_after_a_crash_between_parking_and_swap_returns_the_companions() {
        let fixture = LeftoverWal::new("leftover-wal-recovery");
        fs::write(fixture.live.join("db-journal"), b"rollback journal bytes").unwrap();
        let before = directory_bytes(&fixture.live);
        let source = StagedPageSource(&fixture.staging);
        let run = fixture.run(&source);
        let mut journal = RecordingJournal(BTreeMap::new(), BTreeMap::new());
        run.prepare(&fixture.entries, &mut journal).unwrap();
        let plan = run.plan_entry("db").unwrap();
        // Simulate a crash inside install: the Installing intent is durable
        // and the old entry directory, companions included, has been parked,
        // but the restored directory has not been swapped in.
        journal
            .0
            .insert("db".into(), crate::restore::RestoreState::Installing);
        let undo = run.undo_root("db").unwrap();
        fs::create_dir_all(undo.parent().unwrap()).unwrap();
        fs::rename(&fixture.live, &undo).unwrap();
        assert!(!fixture.live.exists());

        let recovery = run.recover(&plan, &mut journal).unwrap();

        assert_eq!(recovery.rolled_back, ["db"]);
        assert_eq!(journal.0["db"], crate::restore::RestoreState::RolledBack);
        assert!(
            directory_bytes(&fixture.live) == before,
            "recovery must return the database and every companion byte-identical"
        );
        fs::remove_dir_all(&fixture.tmp).unwrap();
    }

    /// Restore writes only the database file. Its header still declares WAL
    /// (bytes 18 and 19 are 2), because capture reads WAL sources and copies page
    /// 1 as it is. The file is a complete database on its own and opens without
    /// any `-wal`.
    #[test]
    fn restoring_a_database_leaves_no_sqlite_companions_beside_it() {
        let tmp = tempdir("restore-no-companions");
        let db = tmp.join("source.db");
        let source_connection = make_page_db(&db, 100);
        let st = staging(&[0x63; 32], &tmp.join("stage"));
        let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
        let entries = publication_split(&capture).entries;
        let source = StagedPageSource(&st);

        let selected = tmp.join("selected");
        crate::restore::materialize_selected(&entries, None, &source, &selected).unwrap();
        assert_eq!(
            directory_bytes(&selected).into_keys().collect::<Vec<_>>(),
            ["db"],
            "materialization must leave only the restored database"
        );
        let run = crate::restore::RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("db".to_string(), tmp.join("target").join("db"))]),
            work_dir: tmp.join("run"),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        run.prepare(
            &entries,
            &mut RecordingJournal(BTreeMap::new(), BTreeMap::new()),
        )
        .unwrap();
        // The prepared tree of entry `db`, which install swaps in whole.
        let prepared = tmp.join("run").join("tmp").join("db");
        assert_eq!(
            directory_bytes(&prepared).into_keys().collect::<Vec<_>>(),
            ["db"],
            "the prepared entry must hold only the restored database"
        );

        let image = fs::read(selected.join("db")).unwrap();
        assert_eq!(
            image[18..20],
            [2, 2],
            "a restored page-db image declares WAL"
        );
        let opened = Connection::open(selected.join("db")).unwrap();
        assert_eq!(dump_rows(&opened), dump_rows(&source_connection));
        drop(opened);

        // WholeDb copies through the online backup API, which also keeps the
        // source's WAL header.
        let whole_staging = staging(&[0x63; 32], &tmp.join("whole-stage"));
        let whole = whole_staging
            .capture_whole_db("whole", &db, &mut seq_ids(), None)
            .unwrap();
        let whole_image = tmp.join("whole.db");
        reassemble_whole_db(&whole_staging, &whole, &whole_image);
        assert_eq!(
            fs::read(&whole_image).unwrap()[18..20],
            [2, 2],
            "a WholeDb snapshot declares WAL"
        );
        let opened = Connection::open(&whole_image).unwrap();
        assert_eq!(dump_rows(&opened), dump_rows(&source_connection));
        drop(opened);
        drop(source_connection);
        fs::remove_dir_all(tmp).unwrap();
    }

    /// A WAL database with automatic checkpoints off, so the captures below
    /// read most rows through the pager from the log. `state` is kept;
    /// `log` (a rowid table with a foreign key into `state`, two explicit
    /// indexes and overflow rows in both the table and an index) and `seen`
    /// (a WITHOUT ROWID table with a secondary index and overflow keys) are
    /// the tables the entry excludes.
    fn make_exclusion_db(path: &Path) -> Connection {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "PRAGMA page_size=4096;
                 PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE state(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, body BLOB);
                 CREATE TABLE log(id INTEGER PRIMARY KEY, state_id INTEGER REFERENCES state(id),
                                  at INTEGER, msg TEXT);
                 CREATE INDEX log_at ON log(at);
                 CREATE INDEX log_msg ON log(msg);
                 CREATE TABLE seen(key TEXT PRIMARY KEY, n INTEGER) WITHOUT ROWID;
                 CREATE INDEX seen_n ON seen(n);",
            )
            .unwrap();
        let transaction = connection.unchecked_transaction().unwrap();
        for id in 0..300i64 {
            // Every fifteenth kept row spills into overflow pages.
            let body = if id % 15 == 0 {
                vec![id as u8; 9_000]
            } else {
                vec![id as u8; 40]
            };
            transaction
                .execute(
                    "INSERT INTO state(id, name, body) VALUES (?1, ?2, ?3)",
                    (id, format!("state-{id}"), body),
                )
                .unwrap();
        }
        for id in 0..20_000i64 {
            let msg = if id % 700 == 0 {
                format!("{id}-{}", "m".repeat(6_000))
            } else {
                format!("log line {id} of a module that writes a lot of them")
            };
            transaction
                .execute(
                    "INSERT INTO log(id, state_id, at, msg) VALUES (?1, ?2, ?3, ?4)",
                    (id, id % 300, id * 7, msg),
                )
                .unwrap();
        }
        for n in 0..3_000i64 {
            let key = if n % 300 == 0 {
                format!("{n}-{}", "k".repeat(5_000))
            } else {
                format!("seen-key-{n:08}")
            };
            transaction
                .execute("INSERT INTO seen(key, n) VALUES (?1, ?2)", (key, n))
                .unwrap();
        }
        transaction.commit().unwrap();
        connection
    }

    const EXCLUDED: [&str; 2] = ["log", "seen"];

    fn excluded_tables() -> Vec<String> {
        EXCLUDED.iter().map(|table| table.to_string()).collect()
    }

    type StateRow = (i64, String, Option<Vec<u8>>);

    fn state_rows(connection: &Connection) -> Vec<StateRow> {
        let mut statement = connection
            .prepare("SELECT id, name, body FROM state NOT INDEXED ORDER BY id")
            .unwrap();
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        rows
    }

    /// Open a restored masked image with stock SQLite and check that it is
    /// a sound database: integrity_check ok, no foreign key violations, the
    /// excluded tables empty and still writable, and the kept table equal to
    /// `expected_state` row for row.
    fn assert_masked_restore(restored: &Path, expected_state: &[StateRow]) {
        let connection = Connection::open(restored).unwrap();
        let integrity = |connection: &Connection| -> Vec<String> {
            let mut statement = connection.prepare("PRAGMA integrity_check").unwrap();
            let rows = statement
                .query_map([], |row| row.get(0))
                .unwrap()
                .collect::<Result<Vec<String>, _>>()
                .unwrap();
            rows
        };
        let report = integrity(&connection);
        assert_eq!(
            report,
            ["ok"],
            "the restored masked database fails integrity_check: {report:?}"
        );
        let violations: i64 = connection
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(violations, 0, "foreign_key_check reports violations");
        for table in EXCLUDED {
            let rows: i64 = connection
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(rows, 0, "excluded table {table} restored with rows");
        }
        assert_eq!(state_rows(&connection), expected_state);
        connection
            .execute_batch(
                "INSERT INTO log(state_id, at, msg) VALUES (1, 1, 'after restore');
                 INSERT INTO seen(key, n) VALUES ('after restore', 1);",
            )
            .unwrap();
        assert_eq!(integrity(&connection), ["ok"], "writes after the restore");
    }

    /// Page numbers `dbstat` places in a b-tree of a kept table or index (or
    /// the schema), read from the live source.
    fn kept_btree_pages(connection: &Connection, excluded_trees: &[String]) -> BTreeSet<u32> {
        let mut statement = connection
            .prepare("SELECT DISTINCT pageno, name FROM dbstat")
            .unwrap();
        let pages = statement
            .query_map([], |row| {
                Ok((row.get::<_, u32>(0)?, row.get::<_, String>(1)?))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        pages
            .into_iter()
            .filter(|(_, name)| !excluded_trees.contains(name))
            .map(|(page, _)| page)
            .collect()
    }

    /// The whole table-exclusion path through PageDb capture: the restored
    /// image is a sound database with the excluded tables empty and the kept
    /// table intact; a second capture after heavy churn in the excluded
    /// tables and light churn in the kept one seals only the kept churn plus
    /// a few rewritten freelist pages; and an index added to an excluded
    /// table between the captures is found and emptied from the schema.
    #[test]
    fn page_db_exclusion_backs_up_a_sound_database_and_uploads_only_kept_churn() {
        let tmp = tempdir("exclude-tables");
        let db = tmp.join("live.db");
        let source = make_exclusion_db(&db);
        let st = staging(&[0x78; 32], &tmp.join("stage"));
        let mut ids = seq_ids();

        let first = st
            .capture_page_db_excluding("db", &db, &mut ids, None, None, &excluded_tables())
            .unwrap();
        // The restored image is checked first: integrity_check is the oracle
        // that does not depend on what the capture says it did.
        let restored = tmp.join("first.db");
        crate::restore::restore_page_db(&StagedPageSource(&st), &first.map_tip, &restored).unwrap();
        assert_masked_restore(&restored, &state_rows(&source));
        let exclusion = first.exclusion.clone().expect("exclusion status");
        assert_eq!(exclusion.tables, EXCLUDED);
        let mut trees = exclusion.trees.clone();
        trees.sort();
        assert_eq!(trees, ["log", "log_at", "log_msg", "seen", "seen_n"]);
        assert!(exclusion.warnings.is_empty(), "{:?}", exclusion.warnings);
        assert!(exclusion.tree_pages > 300, "{exclusion:?}");
        // Every freed tree page is a zero leaf except the few that became
        // freelist trunks; the five roots stay as empty leaves.
        assert!(
            first.status.zeroed_pages as u64 + 5 + exclusion.trunks >= exclusion.tree_pages,
            "zeroed {} {exclusion:?}",
            first.status.zeroed_pages
        );

        let head = materialize_page_map(&first.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
        let pages_before = dbpage_pages(&source);

        // Heavy churn inside the excluded tables, a new index on one of
        // them, and two small updates to the kept table.
        source
            .execute_batch(
                "UPDATE log SET msg = msg || ' (rewritten)' WHERE id % 2 = 0;
                 INSERT INTO log(state_id, at, msg)
                   SELECT id % 300, id, 'more log ' || id FROM log WHERE id < 3000;
                 DELETE FROM seen WHERE n % 3 = 0;
                 CREATE INDEX log_state ON log(state_id);
                 UPDATE state SET body = x'0102' WHERE id IN (7, 151);",
            )
            .unwrap();
        let pages_after = dbpage_pages(&source);
        let changed = |pages: &BTreeSet<u32>| {
            pages
                .iter()
                .filter(|&&page| {
                    pages_before.get(page as usize - 1) != pages_after.get(page as usize - 1)
                })
                .count()
        };
        let all_pages: BTreeSet<u32> = (1..=pages_after.len() as u32).collect();
        let raw_changed = changed(&all_pages);
        // Kept pages are read after the churn: a page that left a kept tree
        // is free now and backed up as zeros, which the head already holds.
        let excluded_after: Vec<String> = exclusion
            .trees
            .iter()
            .cloned()
            .chain(["log_state".to_string()])
            .collect();
        let kept_changed = changed(&kept_btree_pages(&source, &excluded_after));
        assert!(
            raw_changed > 200,
            "the churn must rewrite many pages for the comparison to mean anything: {raw_changed}"
        );

        let second = st
            .capture_page_db_excluding("db", &db, &mut ids, Some(&head), None, &excluded_tables())
            .unwrap();
        let mut trees = second.exclusion.clone().unwrap().trees;
        trees.sort();
        assert_eq!(
            trees,
            ["log", "log_at", "log_msg", "log_state", "seen", "seen_n"],
            "an index added to an excluded table is emptied without any declaration"
        );
        assert!(!second.status.is_base);
        assert_eq!(second.status.repacked_slabs, 0);
        let map = materialize_page_map(&second.map_tip, &|obj| fetch_staged_map(&st, obj)).unwrap();
        let new_slabs: HashSet<_> = second.slabs_sealed.iter().map(|s| s.object_id).collect();
        let sealed_pages = map
            .rows
            .values()
            .filter(|row| {
                row.slab
                    .as_ref()
                    .is_some_and(|slab| new_slabs.contains(&slab.object_id))
            })
            .count();
        // The kept churn, plus page 1 and the freelist trunks whose buckets
        // gained or lost free pages.
        eprintln!(
            "exclusion churn: sealed {sealed_pages} pages, kept changed {kept_changed}, raw \
             changed {raw_changed}"
        );
        assert!(
            sealed_pages <= kept_changed + 6,
            "the second capture sealed {sealed_pages} pages for {kept_changed} changed kept pages \
             ({raw_changed} pages changed in the raw file)"
        );
        let restored = tmp.join("second.db");
        crate::restore::restore_page_db(&StagedPageSource(&st), &second.map_tip, &restored)
            .unwrap();
        assert_masked_restore(&restored, &state_rows(&source));
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    /// A snapshot whose exclude_tables cannot be masked stages nothing and
    /// names the refusal, rather than backing the excluded rows up.
    #[test]
    fn a_refused_exclusion_stages_nothing_and_names_the_refusal() {
        let tmp = tempdir("exclude-refused");
        let db = tmp.join("live.db");
        let source = make_exclusion_db(&db);
        // A kept table pointing into an excluded one would restore holding
        // references to rows that are gone.
        source
            .execute_batch(
                "CREATE TABLE pinned(id INTEGER PRIMARY KEY, log_id INTEGER REFERENCES log(id));",
            )
            .unwrap();
        let st = staging(&[0x79; 32], &tmp.join("stage"));
        let refused = st
            .capture_page_db_excluding("db", &db, &mut seq_ids(), None, None, &excluded_tables())
            .expect_err("a foreign key into an excluded table is refused");
        match refused {
            DbCaptureError::ExclusionRefused { tables, refusal } => {
                assert_eq!(tables, EXCLUDED);
                assert_eq!(
                    refusal,
                    crate::page_exclude::ExcludeRefusal::ForeignKeyIntoExcluded {
                        child: "pinned".into(),
                        parent: "log".into(),
                    }
                );
            }
            other => panic!("expected an exclusion refusal, got {other:?}"),
        }
        let staged = fs::read_dir(tmp.join("stage"))
            .map(|entries| entries.count())
            .unwrap_or(0);
        assert_eq!(staged, 0, "a refused capture stages nothing");
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    /// Add two kept tables of `uniq_rows` and `dup_rows` rows, inserted in
    /// turn so their pages interleave through the file. Every `uniq` row is
    /// 900 distinct bytes, so its pages are distinct. Every `dup` row holds the
    /// same 6,000-byte blob: SQLite keeps 1,911 bytes of it in the leaf cell and
    /// spills the other 4,092 into exactly one overflow page whose next-page
    /// pointer is zero, so each `dup` row adds one more copy of the same
    /// non-zero page.
    fn add_duplicate_pages(connection: &Connection, uniq_rows: u32, dup_rows: u32) {
        connection
            .execute_batch(
                "CREATE TABLE uniq(id INTEGER PRIMARY KEY, body BLOB NOT NULL);
                 CREATE TABLE dup(id INTEGER PRIMARY KEY, body BLOB NOT NULL);",
            )
            .unwrap();
        let shared: Vec<u8> = (0..6_000u32).map(|i| (i % 251) as u8 | 1).collect();
        let transaction = connection.unchecked_transaction().unwrap();
        for id in 0..uniq_rows.max(dup_rows) {
            if id < uniq_rows {
                let mut body = vec![0u8; 900];
                blake3::Hasher::new()
                    .update(&id.to_le_bytes())
                    .finalize_xof()
                    .fill(&mut body);
                transaction
                    .execute("INSERT INTO uniq(id, body) VALUES (?1, ?2)", (id, body))
                    .unwrap();
            }
            if id < dup_rows {
                transaction
                    .execute("INSERT INTO dup(id, body) VALUES (?1, ?2)", (id, &shared))
                    .unwrap();
            }
        }
        transaction.commit().unwrap();
    }

    /// The pages a PageDb capture of `path` backs up, worked out without the
    /// capture: the snapshot's pages with every free leaf zeroed or, under
    /// `exclude_tables`, with the masked image's pages in place.
    fn backed_up_pages(
        connection: &Connection,
        path: &Path,
        exclude_tables: &[String],
    ) -> Vec<Vec<u8>> {
        let mut pages = dbpage_pages(connection);
        let page_size = pages[0].len();
        if exclude_tables.is_empty() {
            for leaf in walk_free_leaves(connection).unwrap() {
                pages[leaf as usize] = vec![0; page_size];
            }
        } else {
            let (_, image) = check_page_db_exclusion(path, exclude_tables).unwrap();
            for (number, page) in image.pages {
                pages[number as usize - 1] = match page {
                    crate::page_exclude::MaskedPage::Zero => vec![0; page_size],
                    crate::page_exclude::MaskedPage::Bytes(bytes) => bytes,
                };
            }
        }
        pages
    }

    fn distinct_pages(pages: &[Vec<u8>]) -> usize {
        pages
            .iter()
            .map(|page| *blake3::hash(page).as_bytes())
            .collect::<HashSet<_>>()
            .len()
    }

    /// The closure of a capture that writes one slot per distinct page of
    /// 4 KiB into full slabs and a short tail, named by a Base map.
    fn dedup_minimum(distinct: usize, page_count: usize) -> u64 {
        (distinct as u64).div_ceil(slab_pages_for(4096) as u64)
            + 1
            + page_map_split_objects(page_count as u64)
    }

    /// The closure when every page of 4 KiB takes its own slot.
    fn one_slot_per_page(page_count: usize) -> u64 {
        (page_count as u64).div_ceil(slab_pages_for(4096) as u64)
            + 1
            + page_map_split_objects(page_count as u64)
    }

    /// Check the rows of `map` that name a slab in `sealed` (the capture's new
    /// slabs of 4 KiB pages): every offset lies inside its slab, each slot
    /// holds one digest, all such rows of one digest name the same slot, and
    /// every slot is named. Returns the number of new slots.
    fn assert_one_slot_per_digest(map: &MaterializedPageMap, sealed: &[SlabRef]) -> usize {
        let slots: HashMap<[u8; 16], u64> = sealed
            .iter()
            .map(|slab| (slab.object_id, slab.raw_len / 4096))
            .collect();
        let mut digest_slot: HashMap<[u8; 32], ([u8; 16], u16)> = HashMap::new();
        let mut slot_digest: HashMap<([u8; 16], u16), [u8; 32]> = HashMap::new();
        for row in map.rows.values() {
            let Some(slab) = &row.slab else { continue };
            let Some(&count) = slots.get(&slab.object_id) else {
                continue;
            };
            assert!(
                u64::from(row.offset) < count,
                "page {} names slot {} of a new slab of {count} slots",
                row.page_index,
                row.offset
            );
            let slot = (slab.object_id, row.offset);
            assert_eq!(
                *digest_slot.entry(row.page_digest).or_insert(slot),
                slot,
                "page {} repeats a digest in a second new slot",
                row.page_index
            );
            assert_eq!(
                *slot_digest.entry(slot).or_insert(row.page_digest),
                row.page_digest,
                "page {} names a new slot holding another digest",
                row.page_index
            );
        }
        assert_eq!(
            slot_digest.len() as u64,
            slots.values().sum::<u64>(),
            "every slot of a new slab is named"
        );
        slot_digest.len()
    }

    fn staged_map(st: &Staging<'_>, tip: &ObjRef) -> MaterializedPageMap {
        materialize_page_map(tip, &|obj| fetch_staged_map(st, obj)).unwrap()
    }

    /// A capture with no head writes one slot per distinct page: the zero
    /// pages of excluded tables and free leaves share one slot, the repeated
    /// overflow pages share another, inside the slab being filled and from
    /// slabs already sealed. It restores byte for byte, and an ordinary
    /// capture after it reads the deduplicated head and patches it.
    #[test]
    fn no_head_capture_dedups_zero_and_duplicate_pages_and_restores_byte_identically() {
        let tmp = tempdir("dedup-no-head");
        let db = tmp.join("live.db");
        let source = make_exclusion_db(&db);
        add_duplicate_pages(&source, 600, 600);
        source
            .execute("DELETE FROM uniq WHERE id % 5 = 0", [])
            .unwrap();
        let expected = backed_up_pages(&source, &db, &excluded_tables());
        let page_count = expected.len();
        let distinct = distinct_pages(&expected);
        let zero = vec![0u8; 4096];
        let zeros = expected.iter().filter(|page| **page == zero).count();
        let repeated = page_count - zeros - (distinct - 1);
        assert!(
            zeros > 300 && repeated >= 500 && distinct > 256,
            "the fixture needs many zero pages, many repeated non-zero pages and more than \
             one slab of content: {zeros} zero, {repeated} repeated, {distinct} distinct of \
             {page_count}"
        );
        assert!(dedup_minimum(distinct, page_count) < one_slot_per_page(page_count));

        let st = staging(&[0x7a; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let first = st
            .capture_page_db_excluding("db", &db, &mut ids, None, None, &excluded_tables())
            .unwrap();
        assert!(first.status.is_base);
        assert_eq!(first.status.slabs_written, distinct.div_ceil(256));
        assert_eq!(
            first.status.closure_objects,
            dedup_minimum(distinct, page_count)
        );
        let map = staged_map(&st, &first.map_tip);
        assert_eq!(
            assert_one_slot_per_digest(&map, &first.slabs_sealed),
            distinct
        );
        assert!(
            dead_page_slabs(&map).is_empty(),
            "slots shared by many rows leave no slot of a new slab dead"
        );
        // Some page after the start of the second slab names a slot of the
        // first: a duplicate found in a slab sealed before it was met.
        let slab_rows = |slab: [u8; 16]| {
            map.rows
                .values()
                .filter(move |row| row.slab.as_ref().unwrap().object_id == slab)
        };
        let second_starts = slab_rows(first.slabs_sealed[1].object_id)
            .map(|row| row.page_index)
            .min()
            .unwrap();
        assert!(
            slab_rows(first.slabs_sealed[0].object_id).any(|row| row.page_index > second_starts)
        );
        // And inside the slab being filled, several rows share one slot.
        assert!(slab_rows(first.slabs_sealed[0].object_id).count() > 256);

        let restored = tmp.join("first.db");
        assert_restored_image(&st, &first.map_tip, &expected.concat(), &restored);
        assert_masked_restore(&restored, &state_rows(&source));

        // An ordinary capture over the deduplicated head: some shared rows
        // get content of their own, and some distinct rows take the shared
        // blob, whose page the head already holds once.
        let mut counts: HashMap<[u8; 32], usize> = HashMap::new();
        for page in expected.iter().filter(|page| **page != zero) {
            *counts.entry(*blake3::hash(page).as_bytes()).or_insert(0) += 1;
        }
        let shared = counts.into_iter().max_by_key(|(_, n)| *n).unwrap().0;
        let shared_slot = map
            .rows
            .values()
            .find(|row| row.page_digest == shared)
            .map(|row| (row.slab.as_ref().unwrap().object_id, row.offset))
            .unwrap();
        source
            .execute_batch(
                "UPDATE dup SET body = randomblob(6000) WHERE id % 50 = 1;
                 UPDATE uniq SET body = (SELECT body FROM dup WHERE id = 2) WHERE id % 97 = 3;",
            )
            .unwrap();
        let before = expected;
        let expected = backed_up_pages(&source, &db, &excluded_tables());
        let holds_shared = |pages: &[Vec<u8>], index: usize| {
            pages
                .get(index)
                .is_some_and(|page| *blake3::hash(page).as_bytes() == shared)
        };
        let shared_pages = (0..expected.len())
            .filter(|&index| holds_shared(&expected, index))
            .count();
        assert!(
            (0..expected.len())
                .any(|index| holds_shared(&expected, index) && !holds_shared(&before, index)),
            "some page must newly take the shared content"
        );
        let second = st
            .capture_page_db_excluding("db", &db, &mut ids, Some(&map), None, &excluded_tables())
            .unwrap();
        assert!(!second.status.is_base);
        let patched = staged_map(&st, &second.map_tip);
        assert_one_slot_per_digest(&patched, &second.slabs_sealed);
        let shared_rows: Vec<_> = patched
            .rows
            .values()
            .filter(|row| row.page_digest == shared)
            .collect();
        assert_eq!(shared_rows.len(), shared_pages);
        assert!(shared_rows
            .iter()
            .all(|row| (row.slab.as_ref().unwrap().object_id, row.offset) == shared_slot));
        assert_restored_image(
            &st,
            &second.map_tip,
            &expected.concat(),
            &tmp.join("second.db"),
        );
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    /// A small WAL database of fewer pages than one slab holds, most of them
    /// copies of one overflow page.
    fn make_small_duplicate_db(path: &Path) -> Connection {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "PRAGMA page_size=4096;
                 PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;",
            )
            .unwrap();
        add_duplicate_pages(&connection, 0, 60);
        connection
    }

    #[test]
    fn duplicates_inside_the_unsealed_slab_share_one_slot() {
        let tmp = tempdir("dedup-unsealed");
        let db = tmp.join("live.db");
        let source = make_small_duplicate_db(&db);
        let expected = backed_up_pages(&source, &db, &[]);
        let distinct = distinct_pages(&expected);
        assert!(expected.len() < 256 && distinct + 50 < expected.len());
        let st = staging(&[0x7b; 32], &tmp.join("stage"));
        let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
        assert_eq!(capture.slabs_sealed.len(), 1, "one short slab");
        assert_eq!(capture.slabs_sealed[0].raw_len, distinct as u64 * 4096);
        let map = staged_map(&st, &capture.map_tip);
        assert_eq!(
            assert_one_slot_per_digest(&map, &capture.slabs_sealed),
            distinct
        );
        assert_restored_image(
            &st,
            &capture.map_tip,
            &expected.concat(),
            &tmp.join("restored.db"),
        );
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    /// A capture under a cap only a full repack can meet selects every head
    /// slab, and the pages it moves out of them share slots with each other
    /// and with the changed pages: the closure is the content minimum.
    #[test]
    fn pressured_full_repack_dedups_moved_and_dirty_pages() {
        let tmp = tempdir("dedup-repack");
        let db = tmp.join("live.db");
        let source = make_page_db(&db, 2_000);
        add_duplicate_pages(&source, 0, 80);
        source
            .execute("DELETE FROM t WHERE id BETWEEN 400 AND 900", [])
            .unwrap();
        let st = staging(&[0x7c; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let first = st.capture_page_db("db", &db, &mut ids, None).unwrap();
        let head = staged_map(&st, &first.map_tip);
        let head_slabs: BTreeSet<_> = head
            .rows
            .values()
            .map(|row| row.slab.as_ref().unwrap().object_id)
            .collect();

        // More free pages (copies of the head's zero slot) and scattered
        // changes of distinct content.
        source
            .execute_batch(
                "DELETE FROM t WHERE id BETWEEN 1200 AND 1500;
                 UPDATE t SET v = randomblob(960) WHERE id % 25 = 0;",
            )
            .unwrap();
        let expected = backed_up_pages(&source, &db, &[]);
        let page_count = expected.len();
        let distinct = distinct_pages(&expected);
        let minimum = dedup_minimum(distinct, page_count);
        assert!(
            minimum < one_slot_per_page(page_count),
            "{distinct} distinct of {page_count}"
        );

        let second = st
            .capture_page_db_within(
                "db",
                &db,
                &mut ids,
                Some(&head),
                Some(PageDbClosureCap {
                    target: 1,
                    limit: minimum,
                }),
            )
            .unwrap();
        assert!(second.status.is_base);
        assert_eq!(second.status.repacked_slabs, head_slabs.len());
        assert_eq!(second.status.closure_objects, minimum);
        assert_eq!(second.status.slabs_written, distinct.div_ceil(256));
        let escalation = second.status.cap_escalation.unwrap();
        assert!(escalation.fired);
        assert_eq!(escalation.projected_closure, minimum);
        let map = staged_map(&st, &second.map_tip);
        assert_eq!(
            assert_one_slot_per_digest(&map, &second.slabs_sealed),
            distinct
        );
        assert_restored_image(
            &st,
            &second.map_tip,
            &expected.concat(),
            &tmp.join("restored.db"),
        );
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    /// Pages backed up as overrides (free leaves, the pages of a masked
    /// image) are never written to the spool: sealing takes their bytes from
    /// the overrides. `selected_pages` still counts every page the capture
    /// selected.
    #[test]
    fn override_pages_are_not_spooled() {
        let tmp = tempdir("dedup-spool");
        let db = tmp.join("live.db");
        let source = make_exclusion_db(&db);
        let (_, image) = check_page_db_exclusion(&db, &excluded_tables()).unwrap();
        let overrides = image.pages.len();
        let page_count = dbpage_pages(&source).len();
        assert!(overrides > 300, "{overrides} masked pages");
        let st = staging(&[0x7e; 32], &tmp.join("stage"));
        SPOOL_WORK.set((0, 0, 0, 0));
        let capture = st
            .capture_page_db_excluding("db", &db, &mut seq_ids(), None, None, &excluded_tables())
            .unwrap();
        let (_, selected, _, spooled) = SPOOL_WORK.get();
        assert_eq!(selected, page_count);
        assert_eq!(spooled, page_count - overrides);
        assert_eq!(capture.status.selected_pages as usize, page_count);

        // Without exclusion the overrides are the free leaves.
        let free = tmp.join("free.db");
        let freed = make_deleted_marker_db(&free, true);
        let leaves = walk_free_leaves(&freed).unwrap().len();
        assert!(leaves > 100, "{leaves} free leaves");
        let pages = dbpage_pages(&freed).len();
        SPOOL_WORK.set((0, 0, 0, 0));
        st.capture_page_db("free", &free, &mut seq_ids(), None)
            .unwrap();
        let (_, selected, _, spooled) = SPOOL_WORK.get();
        assert_eq!((selected, spooled), (pages, pages - leaves));
        drop(source);
        drop(freed);
        fs::remove_dir_all(tmp).unwrap();
    }

    /// Verifying a deduplicated entry checks every row, hashing a shared
    /// slot once, and still refuses a row that names the shared slot with
    /// another digest, or a slab whose bytes were damaged.
    #[test]
    fn verify_of_a_deduped_entry_passes_and_fails_on_a_corrupted_shared_slot() {
        let tmp = tempdir("dedup-verify");
        let db = tmp.join("live.db");
        let source = make_small_duplicate_db(&db);
        let st = staging(&[0x7f; 32], &tmp.join("stage"));
        let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
        let entries = publication_split(&capture).entries;
        let staged = StagedPageSource(&st);
        let mut plan = crate::restore::plan_entry_verification(&entries[0], &staged);
        assert!(plan.failures.is_empty(), "{:?}", plan.failures);
        assert_eq!(plan.objects.len(), 1);
        crate::restore::verify_object(&staged, &plan.objects[0]).unwrap();

        let crate::restore::VerifyObject::PageSlab { rows, slab, .. } = &mut plan.objects[0] else {
            panic!("a page-db entry plans page slabs");
        };
        let slab = Arc::clone(slab);
        let mut per_slot: HashMap<u16, usize> = HashMap::new();
        for row in rows.iter() {
            *per_slot.entry(row.offset).or_insert(0) += 1;
        }
        let (&shared, &named) = per_slot.iter().max_by_key(|(_, n)| **n).unwrap();
        assert!(named >= 60, "{named} rows on the shared slot");
        let last = rows.iter().rposition(|row| row.offset == shared).unwrap();
        rows[last].page_digest = [0xEE; 32];
        let refused = crate::restore::verify_object(&staged, &plan.objects[0]).unwrap_err();
        assert!(
            refused.problem.contains("digest mismatch"),
            "{}",
            refused.problem
        );

        // A damaged slab fails verification and restore.
        let plan = crate::restore::plan_entry_verification(&entries[0], &staged);
        let path = st.dir.join(hex(&slab.object_id));
        let mut wire = fs::read(&path).unwrap();
        let middle = wire.len() / 2;
        wire[middle] ^= 0x40;
        fs::write(&path, wire).unwrap();
        assert!(crate::restore::verify_object(&staged, &plan.objects[0]).is_err());
        assert!(crate::restore::restore_page_db(
            &staged,
            &capture.map_tip,
            &tmp.join("restored.db")
        )
        .is_err());
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    /// A small deterministic generator for the randomised heads below.
    struct Xorshift(u64);

    impl Xorshift {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % bound as u64) as usize
        }
    }

    /// The closure model projects exactly what the capture emits, over random
    /// heads (changed, unchanged, orphaned and past-the-end rows, slots shared
    /// by several rows, dead slots, map chains of several objects), and
    /// random selections: the `2C` rule (repacking under-half slabs while more
    /// than twice the needed slabs stay live), the age rule (repacking slabs
    /// with a slot dead for 14 days) and cap escalation.
    /// The capture itself refuses a projection that differs from emission;
    /// the test also recounts the staged closure independently.
    #[test]
    fn model_matches_emission_on_random_heads() {
        let tmp = tempdir("dedup-model");
        let db = tmp.join("live.db");
        let source = make_page_db(&db, 1_200);
        add_duplicate_pages(&source, 0, 60);
        source
            .execute("DELETE FROM t WHERE id BETWEEN 300 AND 500", [])
            .unwrap();
        let current: Vec<[u8; 32]> = backed_up_pages(&source, &db, &[])
            .iter()
            .map(|page| *blake3::hash(page).as_bytes())
            .collect();
        let n = current.len();
        let st = staging(&[0x80; 32], &tmp.join("stage"));
        let mut ids = seq_ids();

        // A capture with nothing changed and nothing selected names the head
        // map itself: no new root, the head's chain and slabs only.
        let first = st.capture_page_db("db", &db, &mut ids, None).unwrap();
        let head = staged_map(&st, &first.map_tip);
        let unchanged = st
            .capture_page_db_within(
                "db",
                &db,
                &mut ids,
                Some(&head),
                Some(PageDbClosureCap {
                    target: u64::MAX,
                    limit: u64::MAX,
                }),
            )
            .unwrap();
        assert_eq!(unchanged.map_tip.object_id, first.map_tip.object_id);
        assert_eq!(unchanged.status.slabs_written, 0);
        assert_eq!(
            unchanged.status.closure_objects,
            first.status.closure_objects
        );
        assert_eq!(
            unchanged.status.cap_escalation.unwrap().projected_closure,
            unchanged.status.closure_objects
        );

        let tip = shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref();
        let mut rng = Xorshift(0x243F_6A88_85A3_08D3);
        let (mut escalated, mut aged, mut bases, mut patches, mut written) = (0, 0, 0, 0, 0);
        for case in 0..64u8 {
            let head_pages = (n + rng.below(17)).saturating_sub(8).max(1);
            let slab_count = (2 + rng.below(10)).max(head_pages.div_ceil(256) + 1);
            let fresh: Vec<[u8; 32]> = (0..4u8)
                .map(|k| {
                    let mut digest = [0xC0; 32];
                    digest[0] = case;
                    digest[1] = k;
                    digest
                })
                .collect();
            let keep = [100, 97, 70, 30][rng.below(4)];
            let orphans = [0, 2][rng.below(2)];
            let mut slots: Vec<Vec<[u8; 32]>> = vec![Vec::new(); slab_count];
            // Each head row: page index, digest, and (slab, offset) or none.
            type PlacedRow = (u32, [u8; 32], Option<(usize, u16)>);
            let mut placed: Vec<PlacedRow> = Vec::new();
            for index in 0..head_pages {
                let digest = if index < n && rng.below(100) < keep {
                    current[index]
                } else if rng.below(2) == 0 {
                    current[rng.below(n)]
                } else {
                    fresh[rng.below(fresh.len())]
                };
                let slot = if rng.below(100) < orphans {
                    None
                } else {
                    let mut slab = rng.below(slab_count);
                    let existing = slots[slab].iter().position(|held| *held == digest);
                    let offset = match existing {
                        Some(offset) if rng.below(2) == 0 => offset,
                        _ => {
                            while slots[slab].len() >= 256 {
                                slab = (slab + 1) % slab_count;
                            }
                            slots[slab].push(digest);
                            slots[slab].len() - 1
                        }
                    };
                    Some((slab, offset as u16))
                };
                placed.push((index as u32, digest, slot));
            }
            let refs: Vec<Arc<SlabRef>> = (0..slab_count)
                .map(|slab| {
                    let mut object_id = [0xEE; 16];
                    object_id[0] = slab as u8;
                    object_id[1] = case;
                    let dead = rng.below(3);
                    Arc::new(SlabRef {
                        object_id,
                        digest: [0x5A; 32],
                        encoding_id: 0,
                        key_epoch: 0,
                        raw_len: ((slots[slab].len() + dead).max(1) * 4096) as u64,
                        wire_len: 1,
                        wire_b3: [0; 32],
                    })
                })
                .collect();
            let rows: Vec<PageMapRow> = placed
                .into_iter()
                .map(|(page_index, page_digest, slot)| PageMapRow {
                    page_index,
                    page_digest,
                    slab: slot.map(|(slab, _)| Arc::clone(&refs[slab])),
                    offset: slot.map_or(0, |(_, offset)| offset),
                })
                .collect();
            let seq = [0, 1, 7, 29, 30][rng.below(5)];
            let map_object_count = 1 + rng.below(5) as u64;
            let map_objects = std::iter::once(tip.clone())
                .chain((1..map_object_count).map(|k| {
                    let mut chained = tip.clone();
                    chained.object_id = [0xDD; 16];
                    chained.object_id[0] = case;
                    chained.object_id[1] = k as u8;
                    chained
                }))
                .collect();
            let head = MaterializedPageMap {
                header: PageMapHeader {
                    format_version: PAGE_MAP_FORMAT_VERSION,
                    kind: if seq == 0 {
                        PageMapKind::Base
                    } else {
                        PageMapKind::Patch
                    },
                    entry_id: "db".into(),
                    page_bytes: 4096,
                    page_count: head_pages as u32,
                    seq,
                    prev: None,
                    chunks: Vec::new(),
                    slabs: collect_page_map_slab_refs(&rows).unwrap(),
                },
                rows: rows.into_iter().map(|row| (row.page_index, row)).collect(),
                tip_ref: tip.clone(),
                map_objects,
                map_object_count,
            };
            let deaths: BTreeMap<[u8; 16], u64> = refs
                .iter()
                .filter(|_| rng.below(3) == 0)
                .map(|slab| (slab.object_id, 0))
                .collect();
            let cap = match rng.below(3) {
                0 => None,
                _ => Some(PageDbClosureCap {
                    target: 1 + rng.below(30) as u64,
                    limit: u64::MAX,
                }),
            };
            let capture = st
                .capture_page_db_excluding_with_age(
                    "db",
                    &db,
                    &mut ids,
                    Some(&head),
                    cap,
                    &[],
                    PageVersionAge {
                        death_times: &deaths,
                        capture_time_ms: PAGE_VERSION_MAX_AGE_MS,
                    },
                )
                .unwrap_or_else(|error| panic!("case {case}: {error:?}"));
            let status = &capture.status;
            if let Some(escalation) = &status.cap_escalation {
                assert_eq!(
                    escalation.projected_closure, status.closure_objects,
                    "case {case}"
                );
                escalated += usize::from(escalation.fired);
            }
            let item = &capture.items[0];
            let staged: HashSet<[u8; 16]> = item
                .chunks
                .iter()
                .chain(&item.closure_only)
                .map(|chunk| chunk.object_id)
                .collect();
            assert_eq!(staged.len() as u64, status.closure_objects, "case {case}");
            aged += usize::from(status.age_repacked_slabs > 0);
            bases += usize::from(status.is_base);
            patches += usize::from(!status.is_base && capture.map_tip != head.tip_ref);
            written += usize::from(status.slabs_written > 0);
        }
        // The cases must reach every branch of the model (the unchanged
        // capture above covers the reused map).
        assert!(
            escalated > 0 && aged > 0 && bases > 0 && patches > 0 && written > 0,
            "escalated {escalated}, aged {aged}, bases {bases}, patches {patches}, slabs \
             written {written}"
        );
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    /// The flat holder inventory names, for every digest, the same holders
    /// in the same order, with the same offsets and the same shared slab
    /// references, as the row-by-row map it replaced, and resolves a page to
    /// the same head slot under any selection. The random heads repeat
    /// digests within and across slabs, hold the zero page many times, carry
    /// rows with no slab, rows past the new end and dirty rows, leave some
    /// slabs with no surviving row, and give many slabs equal density, so
    /// head page order decides between them. Slab ids are random, so their
    /// order differs from page order. Rows of one slab sometimes carry their
    /// own copy of its reference, so the test also sees which row supplied
    /// the reference a holder keeps.
    #[test]
    fn head_slot_holders_match_row_by_row_inventory() {
        let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15);
        let zero = *blake3::hash(&[0u8; 4096]).as_bytes();
        let tip = shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref();
        let (mut multi, mut ties, mut within_slab, mut unselected_differs) = (0, 0, 0, 0);
        for case in 0..300u32 {
            let pages = 1 + rng.below(600);
            let slab_count = 1 + rng.below(12);
            let pool = 1 + rng.below(pages);
            let refs: Vec<Arc<SlabRef>> = (0..slab_count)
                .map(|slab| {
                    let mut object_id = [0x3C; 16];
                    object_id[0] = rng.below(256) as u8;
                    object_id[1] = slab as u8;
                    Arc::new(SlabRef {
                        object_id,
                        digest: [0x5A; 32],
                        encoding_id: 0,
                        key_epoch: 0,
                        raw_len: 256 * 4096,
                        wire_len: 1,
                        wire_b3: [0; 32],
                    })
                })
                .collect();
            let mut rows = BTreeMap::new();
            let mut pairs: HashMap<([u8; 32], [u8; 16]), usize> = HashMap::new();
            for index in 0..pages as u32 {
                // Gaps in the head's page indexes.
                if rng.below(20) == 0 {
                    continue;
                }
                let page_digest = if rng.below(7) == 0 {
                    zero
                } else {
                    let k = rng.below(pool) as u32;
                    *blake3::hash(&[case.to_le_bytes(), k.to_le_bytes()].concat()).as_bytes()
                };
                let slab = (rng.below(30) != 0).then(|| {
                    let shared = &refs[rng.below(slab_count)];
                    if rng.below(2) == 0 {
                        Arc::clone(shared)
                    } else {
                        Arc::new(SlabRef::clone(shared))
                    }
                });
                if let Some(slab) = &slab {
                    *pairs.entry((page_digest, slab.object_id)).or_insert(0) += 1;
                }
                rows.insert(
                    index,
                    PageMapRow {
                        page_index: index,
                        page_digest,
                        slab,
                        offset: rng.below(256) as u16,
                    },
                );
            }
            within_slab += pairs.values().filter(|&&rows| rows > 1).count();
            let head = MaterializedPageMap {
                header: PageMapHeader {
                    format_version: PAGE_MAP_FORMAT_VERSION,
                    kind: PageMapKind::Base,
                    entry_id: "db".into(),
                    page_bytes: 4096,
                    page_count: pages as u32,
                    seq: 0,
                    prev: None,
                    chunks: Vec::new(),
                    slabs: Vec::new(),
                },
                rows,
                tip_ref: tip.clone(),
                map_objects: Vec::new(),
                map_object_count: 1,
            };
            let dirty_share = rng.below(100);
            let dirty: BTreeSet<u32> = (0..pages as u32)
                .filter(|_| rng.below(100) < dirty_share)
                .collect();
            let new_page_count = (pages + rng.below(40)).saturating_sub(20) as u32;

            let live_after = surviving_head_rows(&head, &dirty, new_page_count);
            let expected = head_slot_holders(&head, &live_after);
            let inventory = HeadSlotHolders::new(&head, &dirty, new_page_count);
            assert_eq!(inventory.live_after, live_after, "case {case}");
            assert_eq!(
                inventory.holders.len(),
                expected.values().map(Vec::len).sum::<usize>(),
                "case {case}"
            );
            for (digest, holders) in &expected {
                let got = &inventory.holders[inventory.range_of(digest)];
                assert_eq!(got.len(), holders.len(), "case {case}");
                for (got, (slab, offset)) in got.iter().zip(holders) {
                    assert!(
                        Arc::ptr_eq(&got.slab, slab),
                        "case {case}: holder order or reference differs"
                    );
                    assert_eq!(got.offset, *offset, "case {case}");
                }
                if holders.len() > 1 {
                    multi += 1;
                    let density = |slab: &Arc<SlabRef>| live_after.get(&slab.object_id);
                    ties += usize::from(
                        holders
                            .windows(2)
                            .any(|pair| density(&pair[0].0) == density(&pair[1].0)),
                    );
                }
            }
            assert!(inventory.range_of(&[0xAB; 32]).is_empty());

            for _ in 0..4 {
                let selected: BTreeSet<[u8; 16]> = refs
                    .iter()
                    .filter(|_| rng.below(3) == 0)
                    .map(|slab| slab.object_id)
                    .collect();
                for (digest, holders) in &expected {
                    let want = holders
                        .iter()
                        .find(|(slab, _)| !selected.contains(&slab.object_id));
                    let got = inventory.first_unselected(digest, &selected);
                    match (want, &got) {
                        (None, None) => {}
                        (Some((slab, offset)), Some((got_slab, got_offset))) => {
                            assert!(Arc::ptr_eq(slab, got_slab), "case {case}");
                            assert_eq!(offset, got_offset, "case {case}");
                            unselected_differs += usize::from(!Arc::ptr_eq(slab, &holders[0].0));
                        }
                        _ => panic!("case {case}: one inventory found a holder, the other none"),
                    }
                }
            }
        }
        // The heads must exercise what the order depends on.
        assert!(
            multi > 0 && ties > 0 && within_slab > 0 && unselected_differs > 0,
            "multi {multi}, ties {ties}, within slab {within_slab}, selection skips \
             {unselected_differs}"
        );
    }

    /// Lets the redundancy rule fire on any saving while the guard lives. The
    /// fixtures here are far smaller than the entries its thresholds are set
    /// for, so with the real thresholds it would never fire.
    struct AnyRedundancySaving;

    impl AnyRedundancySaving {
        fn new() -> Self {
            REDUNDANCY_TEST_MIN_SAVED.set(Some(1));
            AnyRedundancySaving
        }
    }

    impl Drop for AnyRedundancySaving {
        fn drop(&mut self) {
            REDUNDANCY_TEST_MIN_SAVED.set(None);
        }
    }

    /// Seal a head the way the writer before slot deduplication left it:
    /// every page takes its own slot. `layout[i]` lists the pages whose bytes
    /// fill slab `i`, slot by slot, and `dead[i]` more slots follow that no
    /// row names. The head is a sealed Base, so a capture can patch it and the
    /// result restores like one over a published head.
    fn seal_old_writer_head(
        st: &Staging<'_>,
        ids: &mut dyn FnMut() -> [u8; 16],
        pages: &[Vec<u8>],
        layout: &[Vec<usize>],
        dead: &[usize],
    ) -> MaterializedPageMap {
        fs::create_dir_all(&st.dir).unwrap();
        let mut rows = Vec::with_capacity(pages.len());
        for (slab, members) in layout.iter().enumerate() {
            let mut bytes: Vec<u8> = members
                .iter()
                .flat_map(|&page| pages[page].iter().copied())
                .collect();
            for slot in 0..dead.get(slab).copied().unwrap_or(0) {
                let mut unnamed = vec![0xA5u8; 4096];
                unnamed[..4].copy_from_slice(&(slab as u16).to_le_bytes().repeat(2));
                unnamed[4] = slot as u8;
                bytes.extend_from_slice(&unnamed);
            }
            let slab_ref = Arc::new(SlabRef::from(st.seal_slab(&bytes, &mut *ids).unwrap()));
            for (offset, &page) in members.iter().enumerate() {
                rows.push(PageMapRow {
                    page_index: page as u32,
                    page_digest: *blake3::hash(&pages[page]).as_bytes(),
                    slab: Some(Arc::clone(&slab_ref)),
                    offset: offset as u16,
                });
            }
        }
        rows.sort_by_key(|row| row.page_index);
        assert_eq!(rows.len(), pages.len(), "the layout names every page once");
        let map = PageMap {
            header: PageMapHeader {
                format_version: PAGE_MAP_FORMAT_VERSION,
                kind: PageMapKind::Base,
                entry_id: "db".into(),
                page_bytes: 4096,
                page_count: pages.len() as u32,
                seq: 0,
                prev: None,
                chunks: Vec::new(),
                slabs: collect_page_map_slab_refs(&rows).unwrap(),
            },
            rows,
        };
        let root = split_page_map(map, |chunk| Ok(st.seal_pagemap(chunk, &mut *ids)?)).unwrap();
        let tip = st.seal_pagemap(&root.encode().unwrap(), &mut *ids).unwrap();
        staged_map(st, &tip)
    }

    /// A head from the writer that gave every page its own slot holds slabs
    /// of nothing but zero pages. One capture repacks every slab whose zero
    /// slots another slab also holds, takes a Base, and lands on the entry's
    /// content minimum (one slot per distinct page); it restores byte for
    /// byte, and the next capture finds nothing left to repack.
    #[test]
    fn bloated_head_shrinks_to_content_minimum_in_one_capture() {
        let tmp = tempdir("redundancy-shrink");
        let _any_saving = AnyRedundancySaving::new();
        let db = tmp.join("live.db");
        let source = make_page_db(&db, 3_000);
        source.execute("DELETE FROM t WHERE id >= 300", []).unwrap();
        let pages = backed_up_pages(&source, &db, &[]);
        let zero = vec![0u8; 4096];
        let (zeros, content): (Vec<usize>, Vec<usize>) =
            (0..pages.len()).partition(|&page| pages[page] == zero);
        let distinct = distinct_pages(&pages);
        assert_eq!(
            distinct,
            content.len() + 1,
            "every non-zero page is distinct"
        );

        // Content slabs in page order, the last one filled up with zero
        // pages, then slabs of zero pages only, one slot per page.
        let mut layout: Vec<Vec<usize>> = content.chunks(256).map(<[usize]>::to_vec).collect();
        let padded = content.len() % 256 != 0;
        let mut zeros = zeros.into_iter();
        let tail = layout.last_mut().unwrap();
        while tail.len() < 256 {
            let Some(page) = zeros.next() else { break };
            tail.push(page);
        }
        let zeros: Vec<usize> = zeros.collect();
        let zero_slabs = zeros.len().div_ceil(256);
        layout.extend(zeros.chunks(256).map(<[usize]>::to_vec));
        assert!(zero_slabs >= 2, "{zero_slabs} slabs of zero pages only");

        let st = staging(&[0x81; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let head = seal_old_writer_head(&st, &mut ids, &pages, &layout, &[]);
        let minimum = dedup_minimum(distinct, pages.len());
        assert!(layout.len() as u64 + 1 > minimum);

        let shrunk = st
            .capture_page_db("db", &db, &mut ids, Some(&head))
            .unwrap();
        assert!(shrunk.status.is_base);
        // When the last content slab holds zero pages, every zero-only slab
        // goes; otherwise one of them keeps the zero page.
        assert_eq!(
            shrunk.status.repacked_slabs,
            if padded { zero_slabs } else { zero_slabs - 1 }
        );
        assert_eq!(shrunk.status.slabs_written, 0);
        assert_eq!(shrunk.status.closure_objects, minimum);
        assert_restored_image(
            &st,
            &shrunk.map_tip,
            &pages.concat(),
            &tmp.join("shrunk.db"),
        );

        let next = st
            .capture_page_db("db", &db, &mut ids, Some(&staged_map(&st, &shrunk.map_tip)))
            .unwrap();
        assert_eq!(next.status.repacked_slabs, 0);
        assert_eq!(next.status.slabs_written, 0);
        assert_eq!(next.status.closure_objects, minimum);
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    /// The old writer's slabs in page order, where free pages sit between
    /// content pages: every slab mixes zero pages with content of its own.
    /// Each such slab is a candidate (its own content fills fewer than half
    /// its slots), so the rule can try them all. It keeps the selection with
    /// the smallest exact projection, which here is the content minimum, and
    /// the capture emits exactly that projection.
    #[test]
    fn mixed_old_writer_slabs_shrink_to_the_projected_minimum() {
        let tmp = tempdir("redundancy-mixed");
        let _any_saving = AnyRedundancySaving::new();
        let db = tmp.join("live.db");
        let source = make_page_db(&db, 2_400);
        source
            .execute("DELETE FROM t WHERE (id / 48) % 3 != 0", [])
            .unwrap();
        let pages = backed_up_pages(&source, &db, &[]);
        let zero = vec![0u8; 4096];
        let distinct = distinct_pages(&pages);
        let slabs = pages.len().div_ceil(256);
        let order: Vec<usize> = (0..pages.len()).collect();
        let layout: Vec<Vec<usize>> = order
            .chunks(pages.len().div_ceil(slabs))
            .map(<[usize]>::to_vec)
            .collect();
        for slab in &layout {
            let own = slab.iter().filter(|&&page| pages[page] != zero).count();
            assert!(
                own > 0 && 2 * (own + 1) < slab.len(),
                "each slab mixes zero pages with fewer than half its slots of content: \
                 {own} of {}",
                slab.len()
            );
        }
        let st = staging(&[0x82; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let head = seal_old_writer_head(&st, &mut ids, &pages, &layout, &[]);

        let shrunk = st
            .capture_page_db("db", &db, &mut ids, Some(&head))
            .unwrap();
        let effect = shrunk.redundancy;
        assert_eq!(effect.candidates, layout.len());
        assert_eq!(effect.closure_before, layout.len() as u64 + 1);
        assert!(shrunk.status.is_base);
        assert_eq!(shrunk.status.repacked_slabs, effect.slabs);
        assert_eq!(shrunk.status.closure_objects, effect.closure_after);
        assert_eq!(
            shrunk.status.closure_objects,
            dedup_minimum(distinct, pages.len())
        );
        let item = &shrunk.items[0];
        let staged: HashSet<[u8; 16]> = item
            .chunks
            .iter()
            .chain(&item.closure_only)
            .map(|chunk| chunk.object_id)
            .collect();
        assert_eq!(staged.len() as u64, shrunk.status.closure_objects);
        assert_restored_image(
            &st,
            &shrunk.map_tip,
            &pages.concat(),
            &tmp.join("shrunk.db"),
        );
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    fn placeholder_slab(id: u8, slots: usize) -> Arc<SlabRef> {
        Arc::new(SlabRef {
            object_id: [id; 16],
            digest: [0x5A; 32],
            encoding_id: 0,
            key_epoch: 0,
            raw_len: (slots * 4096) as u64,
            wire_len: 1,
            wire_b3: [0; 32],
        })
    }

    /// A Base head naming `rows`, with a placeholder tip: enough to plan and
    /// capture against, not to restore.
    fn placeholder_head(rows: Vec<PageMapRow>) -> MaterializedPageMap {
        let tip = shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref();
        MaterializedPageMap {
            header: PageMapHeader {
                format_version: PAGE_MAP_FORMAT_VERSION,
                kind: PageMapKind::Base,
                entry_id: "db".into(),
                page_bytes: 4096,
                page_count: rows.len() as u32,
                seq: 0,
                prev: None,
                chunks: Vec::new(),
                slabs: collect_page_map_slab_refs(&rows).unwrap(),
            },
            rows: rows.into_iter().map(|row| (row.page_index, row)).collect(),
            tip_ref: tip.clone(),
            map_objects: vec![tip],
            map_object_count: 1,
        }
    }

    /// Holders are counted per slab, so a slab of 256 copies of the zero page
    /// is one holder, never its own spare. The rule keeps a digest's last
    /// holder unless moving it shrinks the closure: with no new slab being
    /// written, it never does.
    #[test]
    fn the_only_holder_of_a_digest_keeps_it() {
        let _any_saving = AnyRedundancySaving::new();
        let zero = *blake3::hash(&[0u8; 4096]).as_bytes();
        let content = |page: usize| {
            let mut digest = [0xC3; 32];
            digest[..8].copy_from_slice(&(page as u64).to_le_bytes());
            digest
        };
        // Slabs in page order, each slot named by one page.
        let head_of = |slabs: &[(u8, Vec<[u8; 32]>)]| {
            let mut rows = Vec::new();
            for (id, slots) in slabs {
                let slab = placeholder_slab(*id, slots.len());
                for (offset, digest) in slots.iter().enumerate() {
                    rows.push(PageMapRow {
                        page_index: rows.len() as u32,
                        page_digest: *digest,
                        slab: Some(Arc::clone(&slab)),
                        offset: offset as u16,
                    });
                }
            }
            placeholder_head(rows)
        };
        let plan = |head: &MaterializedPageMap| {
            let digests: Vec<[u8; 32]> = head.rows.values().map(|row| row.page_digest).collect();
            plan_repack_selection(
                head,
                &BTreeSet::new(),
                Some(&digests),
                digests.len() as u32,
                4096,
                256,
                None,
            )
        };

        // One slab of zero pages, the only holder of the zero page: moving it
        // would cost a new slab for the one it frees.
        let alone = head_of(&[
            (0xA, vec![zero; 256]),
            (0xC1, (0..256).map(content).collect()),
            (0xC2, (256..512).map(content).collect()),
        ]);
        let selection = plan(&alone);
        assert_eq!(selection.redundancy.candidates, 1);
        assert_eq!(selection.redundancy.slabs, 0);
        assert!(selection.selected_slabs.is_empty());
        assert!(!selection.is_base);
        assert_eq!(selection.projected_closure, 3 + 1);

        // Two holders of the zero page. B holds nothing else and goes; then A
        // is the last holder of the zero page and the only one of its first
        // page, and moving both would again cost a new slab, so A stays.
        let mut mixed = vec![content(1_000)];
        mixed.extend([zero; 255]);
        let shared = head_of(&[
            (0xA, mixed),
            (0xB, vec![zero; 256]),
            (0xC1, (0..256).map(content).collect()),
        ]);
        let selection = plan(&shared);
        assert_eq!(selection.redundancy.candidates, 2);
        assert_eq!(selection.selected_slabs, BTreeSet::from([[0xB; 16]]));
        assert!(selection.is_base);
        assert_eq!(selection.l_after_projected, 2);
        assert_eq!(selection.redundancy.closure_before, 3 + 1);
        assert_eq!(selection.projected_closure, 2 + 1);
        assert_eq!(selection.redundancy.closure_after, 2 + 1);
    }

    /// One slot can carry most of a file's rows, like the zero page of a
    /// deduplicated head. When the age rule or the `2C` rule repacks the slab
    /// holding it, all those rows move, and the capture takes a Base rather
    /// than a Patch rewriting most of the map.
    #[test]
    fn age_and_two_c_rules_repacking_a_shared_slot_take_a_base() {
        let tmp = tempdir("redundancy-shared-base");
        let db = tmp.join("live.db");
        let source = make_page_db(&db, 2_000);
        source.execute("DELETE FROM t WHERE id >= 400", []).unwrap();
        let digests: Vec<[u8; 32]> = backed_up_pages(&source, &db, &[])
            .iter()
            .map(|page| *blake3::hash(page).as_bytes())
            .collect();
        let zero = *blake3::hash(&[0u8; 4096]).as_bytes();
        let (zeros, content): (Vec<usize>, Vec<usize>) =
            (0..digests.len()).partition(|&page| digests[page] == zero);
        assert!(2 * zeros.len() >= digests.len() && content.len() > 40);
        // Slab 0x01 holds the zero page in slot 0, named by every zero page,
        // and ten content pages; the other content pages fill `rest`.
        let rows_for = |shared: &Arc<SlabRef>, rest: &[Arc<SlabRef>], per_slab: usize| {
            let mut rows: Vec<PageMapRow> = zeros
                .iter()
                .map(|&page| PageMapRow {
                    page_index: page as u32,
                    page_digest: zero,
                    slab: Some(Arc::clone(shared)),
                    offset: 0,
                })
                .collect();
            for (k, &page) in content.iter().enumerate() {
                let (slab, offset) = match k.checked_sub(10) {
                    None => (Arc::clone(shared), k + 1),
                    Some(k) => (Arc::clone(&rest[k / per_slab]), k % per_slab),
                };
                rows.push(PageMapRow {
                    page_index: page as u32,
                    page_digest: digests[page],
                    slab: Some(slab),
                    offset: offset as u16,
                });
            }
            rows.sort_by_key(|row| row.page_index);
            rows
        };
        let names_shared = |capture: &PageDbCapture, st: &Staging<'_>| {
            staged_map(st, &capture.map_tip)
                .rows
                .values()
                .any(|row| row.slab.as_ref().unwrap().object_id == [0x01; 16])
        };
        let st = staging(&[0x83; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let rest_len = content.len() - 10;

        // The age rule: the shared slab has one slot dead for 14 days. The
        // rest of the content is one slab, so with two slabs against one
        // needed the `2C` rule stays out.
        let head = placeholder_head(rows_for(
            &placeholder_slab(0x01, 12),
            &[placeholder_slab(0x02, rest_len)],
            rest_len,
        ));
        let aged = st
            .capture_page_db_excluding_with_age(
                "db",
                &db,
                &mut ids,
                Some(&head),
                None,
                &[],
                PageVersionAge {
                    death_times: &BTreeMap::from([([0x01; 16], 0)]),
                    capture_time_ms: PAGE_VERSION_MAX_AGE_MS,
                },
            )
            .unwrap();
        assert_eq!(aged.status.age_repacked_slabs, 1);
        assert_eq!(aged.status.repacked_slabs, 1);
        assert!(aged.status.is_base);
        assert!(!names_shared(&aged, &st));

        // The `2C` rule: no dead slot, but the rest of the content spread
        // over slabs of 30 slots, more than twice the one slab it needs. The
        // shared slab has fewer live slots than half a slab, however many
        // rows name them.
        let rest: Vec<Arc<SlabRef>> = (0..rest_len.div_ceil(30))
            .map(|k| placeholder_slab(0x10 + k as u8, 30.min(rest_len - 30 * k)))
            .collect();
        let head = placeholder_head(rows_for(&placeholder_slab(0x01, 11), &rest, 30));
        let packed = st
            .capture_page_db("db", &db, &mut ids, Some(&head))
            .unwrap();
        assert_eq!(packed.status.age_repacked_slabs, 0);
        assert!(packed.status.repacked_slabs >= 1);
        assert!(packed.status.is_base);
        assert!(!names_shared(&packed, &st));
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    /// Random heads from the writer that gave every page its own slot: slabs
    /// in page order, zero pages apart from content, or shuffled; full or
    /// shorter slabs; slots dead long enough for the age rule; pages changed
    /// since; captures with and without a cap. The capture itself refuses
    /// when the closure its planner projected differs from the closure it
    /// emits, and this test also recounts the staged closure independently. The redundancy rule never grows the closure and takes a Base
    /// whenever it selects, and every capture restores byte for byte.
    #[test]
    fn redundancy_rule_on_random_old_writer_heads() {
        let tmp = tempdir("redundancy-random");
        let _any_saving = AnyRedundancySaving::new();
        let db = tmp.join("live.db");
        let source = make_page_db(&db, 1_600);
        source
            .execute("DELETE FROM t WHERE id BETWEEN 300 AND 1100", [])
            .unwrap();
        let before = backed_up_pages(&source, &db, &[]);
        source
            .execute_batch(
                "UPDATE t SET v = randomblob(960) WHERE id % 9 = 0;
                 DELETE FROM t WHERE id BETWEEN 1300 AND 1400;",
            )
            .unwrap();
        let current = backed_up_pages(&source, &db, &[]);
        let minimum = dedup_minimum(distinct_pages(&current), current.len());
        let zero = vec![0u8; 4096];
        let st = staging(&[0x84; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15);
        let (mut fired, mut quiet, mut patches) = (0, 0, 0);
        for case in 0..24 {
            let keep = [100, 90, 60][rng.below(3)];
            let pages: Vec<Vec<u8>> = (0..before.len())
                .map(|page| match current.get(page) {
                    Some(now) if rng.below(100) < keep => now.clone(),
                    _ => before[page].clone(),
                })
                .collect();
            let mut order: Vec<usize> = (0..pages.len()).collect();
            match rng.below(3) {
                0 => {}
                1 => order.sort_by_key(|&page| pages[page] == zero),
                _ => {
                    for i in (1..order.len()).rev() {
                        order.swap(i, rng.below(i + 1));
                    }
                }
            }
            let slab_len = [256, 256, 128, 64][rng.below(4)];
            let layout: Vec<Vec<usize>> = order.chunks(slab_len).map(<[usize]>::to_vec).collect();
            let dead: Vec<usize> = layout
                .iter()
                .map(|_| [0, 0, 0, 1, 2][rng.below(5)])
                .collect();
            let head = seal_old_writer_head(&st, &mut ids, &pages, &layout, &dead);
            let deaths: BTreeMap<[u8; 16], u64> = head
                .rows
                .values()
                .map(|row| row.slab.as_ref().unwrap().object_id)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter(|_| rng.below(3) == 0)
                .map(|slab| (slab, 0))
                .collect();
            let cap = match rng.below(3) {
                0 => Some(PageDbClosureCap {
                    target: 1 + rng.below(20) as u64,
                    limit: u64::MAX,
                }),
                _ => None,
            };
            let capture = st
                .capture_page_db_excluding_with_age(
                    "db",
                    &db,
                    &mut ids,
                    Some(&head),
                    cap,
                    &[],
                    PageVersionAge {
                        death_times: &deaths,
                        capture_time_ms: PAGE_VERSION_MAX_AGE_MS,
                    },
                )
                .unwrap_or_else(|error| panic!("case {case}: {error:?}"));
            let status = &capture.status;
            let item = &capture.items[0];
            let staged: HashSet<[u8; 16]> = item
                .chunks
                .iter()
                .chain(&item.closure_only)
                .map(|chunk| chunk.object_id)
                .collect();
            assert_eq!(staged.len() as u64, status.closure_objects, "case {case}");
            let effect = capture.redundancy;
            assert!(
                effect.closure_after <= effect.closure_before,
                "case {case}: {effect:?}"
            );
            if effect.slabs > 0 {
                assert!(effect.closure_after < effect.closure_before, "case {case}");
                assert!(status.is_base, "case {case}");
                fired += 1;
            } else {
                quiet += 1;
            }
            if !status
                .cap_escalation
                .is_some_and(|escalation| escalation.fired)
            {
                assert_eq!(status.closure_objects, effect.closure_after, "case {case}");
            }
            assert!(status.closure_objects >= minimum, "case {case}");
            patches += usize::from(!status.is_base);
            assert_restored_image(
                &st,
                &capture.map_tip,
                &current.concat(),
                &tmp.join(format!("case-{case}.db")),
            );

            // The next night, with nothing changed, the rule finds no run
            // of candidates that shrinks the closure further: once it has
            // fired, one capture has converged.
            let next = st
                .capture_page_db(
                    "db",
                    &db,
                    &mut ids,
                    Some(&staged_map(&st, &capture.map_tip)),
                )
                .unwrap_or_else(|error| panic!("case {case}, next night: {error:?}"));
            assert!(
                !(effect.fired && next.redundancy.fired),
                "case {case}: the next night fires again: {:?} after {effect:?}",
                next.redundancy
            );
        }
        assert!(
            fired > 0 && quiet > 0 && patches > 0,
            "fired {fired}, quiet {quiet}, patches {patches}"
        );
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    fn numbered_slab(number: usize, slots: usize) -> Arc<SlabRef> {
        let mut object_id = [0x77; 16];
        object_id[..8].copy_from_slice(&(number as u64).to_le_bytes());
        Arc::new(SlabRef {
            object_id,
            digest: [0x5A; 32],
            encoding_id: 0,
            key_epoch: 0,
            raw_len: (slots * 4096) as u64,
            wire_len: 1,
            wire_b3: [0; 32],
        })
    }

    /// A capture where the redundancy rule fires always takes a Base, which
    /// uploads the whole page map again, so the rule fires only for a saving
    /// of at least `max(256, 2%)` objects. One object below the bar it selects
    /// nothing and the capture emits a Patch; at the bar it fires and emits a
    /// Base.
    #[test]
    fn redundancy_rule_fires_only_for_a_saving_worth_a_base() {
        assert_eq!(redundancy_minimum_saving(1_000), 256);
        assert_eq!(redundancy_minimum_saving(12_800), 256);
        assert_eq!(redundancy_minimum_saving(12_801), 257);
        assert_eq!(redundancy_minimum_saving(100_000), 2_000);

        let tmp = tempdir("redundancy-threshold");
        let db = tmp.join("live.db");
        let source = make_page_db(&db, 2_000);
        source.execute("DELETE FROM t WHERE id >= 600", []).unwrap();
        let digests: Vec<[u8; 32]> = backed_up_pages(&source, &db, &[])
            .iter()
            .map(|page| *blake3::hash(page).as_bytes())
            .collect();
        let zero = *blake3::hash(&[0u8; 4096]).as_bytes();
        let (zeros, content): (Vec<usize>, Vec<usize>) =
            (0..digests.len()).partition(|&page| digests[page] == zero);
        assert!(
            zeros.len() > 300 && content.len() > 1,
            "{} zero pages, {} content pages",
            zeros.len(),
            content.len()
        );
        // `single` zero pages each in a slab of one slot, the other zero
        // pages in one slab, the content pages in slabs of 256. The first
        // content page's head digest is stale, so it changed and opens a new
        // slab, and the capture is a Patch unless the redundancy rule fires.
        let head_for = |single: usize| {
            let rest = numbered_slab(1_000_000, zeros.len() - single);
            let mut rows: Vec<PageMapRow> = zeros
                .iter()
                .enumerate()
                .map(|(k, &page)| {
                    let (slab, offset) = match k.checked_sub(single) {
                        None => (numbered_slab(k, 1), 0),
                        Some(offset) => (Arc::clone(&rest), offset),
                    };
                    PageMapRow {
                        page_index: page as u32,
                        page_digest: zero,
                        slab: Some(slab),
                        offset: offset as u16,
                    }
                })
                .collect();
            for (k, &page) in content.iter().enumerate() {
                rows.push(PageMapRow {
                    page_index: page as u32,
                    page_digest: if k == 0 { [0xEE; 32] } else { digests[page] },
                    slab: Some(numbered_slab(
                        2_000_000 + k / 256,
                        256.min(content.len() - k / 256 * 256),
                    )),
                    offset: (k % 256) as u16,
                });
            }
            rows.sort_by_key(|row| row.page_index);
            placeholder_head(rows)
        };
        let saving = |single: usize| {
            let head = head_for(single);
            let effect = plan_repack_selection(
                &head,
                &BTreeSet::from([content[0] as u32]),
                Some(&digests),
                digests.len() as u32,
                4096,
                256,
                None,
            )
            .redundancy;
            assert_eq!(effect.minimum_saving, 256);
            effect.closure_before - effect.best_closure
        };
        // Each zero slab of one slot more is one slab more to shed.
        let below = (1..zeros.len())
            .find(|&single| saving(single) == 255)
            .expect("some head saves one object less than the minimum");
        assert_eq!(saving(below + 1), 256);

        let st = staging(&[0x85; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        for (single, fires) in [(below, false), (below + 1, true)] {
            let capture = st
                .capture_page_db("db", &db, &mut ids, Some(&head_for(single)))
                .unwrap();
            let effect = capture.redundancy;
            let line = redundancy_log_line("db", &effect);
            assert!(line.contains(&format!("fired={fires}")), "{line}");
            assert_eq!(effect.fired, fires);
            if fires {
                assert!(effect.slabs > 0);
                // The `2C` rule (more slabs survive than twice the content
                // needs) also repacks a couple of the one-slot slabs.
                assert!(capture.status.repacked_slabs >= effect.slabs);
                assert!(capture.status.is_base);
                assert_eq!(capture.status.closure_objects, effect.best_closure);
                assert_eq!(effect.closure_after, effect.best_closure);
            } else {
                assert!(
                    line.contains(
                        "reason=\"best run saves 255 objects, below the minimum of 256\""
                    ),
                    "{line}"
                );
                assert_eq!(effect.slabs, 0);
                assert_eq!(effect.closure_after, effect.closure_before);
                assert!(!capture.status.is_base);
                assert_eq!(capture.status.seq, 1, "a Patch on the head");
                assert_eq!(capture.status.closure_objects, effect.closure_before);
            }
        }
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }

    /// A head shaped like the bloated production entries, over two nights:
    /// slabs of one slot per zero page holding a few unique pages each, beside
    /// slabs where unique pages fill half the slots or more. The first night
    /// repacks the mostly-zero slabs into dense new ones. The half-full slabs
    /// are no candidates (moving one writes a new slot for most of the slab it
    /// frees), so they stay, and the second night finds nothing more to shed.
    #[test]
    fn mostly_zero_slabs_with_a_few_unique_pages_converge_in_one_night() {
        let _any_saving = AnyRedundancySaving::new();
        let tmp = tempdir("redundancy-two-nights");
        let db = tmp.join("live.db");
        let source = make_page_db(&db, 10_000);
        source
            .execute("DELETE FROM t WHERE (id / 40) % 4 != 0", [])
            .unwrap();
        let digests: Vec<[u8; 32]> = backed_up_pages(&source, &db, &[])
            .iter()
            .map(|page| *blake3::hash(page).as_bytes())
            .collect();
        let zero = *blake3::hash(&[0u8; 4096]).as_bytes();
        let (zeros, content): (Vec<usize>, Vec<usize>) =
            (0..digests.len()).partition(|&page| digests[page] == zero);
        // Unique pages per slab, the rest of each slab zero pages; the
        // fourth, seventh and tenth of every ten are half full or more.
        let pattern = [8, 20, 4, 150, 30, 12, 180, 40, 6, 140];
        let (mut z, mut c) = (0, 0);
        let mut layout: Vec<Vec<usize>> = Vec::new();
        while z < zeros.len() || c < content.len() {
            let unique = pattern[layout.len() % pattern.len()];
            let mut slab = Vec::new();
            while slab.len() < unique && c < content.len() {
                slab.push(content[c]);
                c += 1;
            }
            while slab.len() < 256 && z < zeros.len() {
                slab.push(zeros[z]);
                z += 1;
            }
            while slab.len() < 256 && c < content.len() {
                slab.push(content[c]);
                c += 1;
            }
            layout.push(slab);
        }
        let half_full: BTreeSet<[u8; 16]> = layout
            .iter()
            .enumerate()
            .filter(|(_, slab)| {
                2 * slab.iter().filter(|&&page| digests[page] != zero).count() >= slab.len()
            })
            .map(|(number, slab)| numbered_slab(number, slab.len()).object_id)
            .collect();
        let mut rows = Vec::new();
        for (number, slab) in layout.iter().enumerate() {
            let slab_ref = numbered_slab(number, slab.len());
            for (offset, &page) in slab.iter().enumerate() {
                rows.push(PageMapRow {
                    page_index: page as u32,
                    page_digest: digests[page],
                    slab: Some(Arc::clone(&slab_ref)),
                    offset: offset as u16,
                });
            }
        }
        rows.sort_by_key(|row| row.page_index);
        let head = placeholder_head(rows);
        let distinct = digests.iter().collect::<HashSet<_>>().len();
        let minimum = dedup_minimum(distinct, digests.len());

        let st = staging(&[0x86; 32], &tmp.join("stage"));
        let mut ids = seq_ids();
        let first = st
            .capture_page_db("db", &db, &mut ids, Some(&head))
            .unwrap();
        let first_map = staged_map(&st, &first.map_tip);
        let second = st
            .capture_page_db("db", &db, &mut ids, Some(&first_map))
            .unwrap();
        eprintln!(
            "two nights: {} head slabs ({} half full or more), content minimum {minimum}; \
             first night {:?}, closure {}; second night {:?}, closure {}",
            layout.len(),
            half_full.len(),
            first.redundancy,
            first.status.closure_objects,
            second.redundancy,
            second.status.closure_objects
        );
        assert!(first.redundancy.fired);
        assert!(first.status.closure_objects < first.redundancy.closure_before);
        let kept: BTreeSet<[u8; 16]> = first_map
            .rows
            .values()
            .map(|row| row.slab.as_ref().unwrap().object_id)
            .filter(|slab| half_full.contains(slab))
            .collect();
        assert_eq!(kept, half_full, "the half-full slabs stay");
        assert!(!second.redundancy.fired);
        assert_eq!(
            second.redundancy.best_closure,
            second.redundancy.closure_before
        );
        assert_eq!(second.status.closure_objects, first.status.closure_objects);
        drop(source);
        fs::remove_dir_all(tmp).unwrap();
    }
}
