//! Pieced index: a small signed root manifest plus sealed index pieces.
//!
//! An unpieced manifest holds every entry and every item in one sealed
//! object, and a large fleet's index outgrows the edge upload limit. A root
//! whose header sets [`PIECED_INDEX`] instead carries per-entry metadata and a
//! table of index pieces, and the items live in the pieces. The root keeps the
//! unpieced manifest's framing, header and signature; its body is the pieced
//! root body below, bound by the header's `entries_hash`, so the signature
//! covers every piece row and every per-entry field. `state_root` keeps its
//! definition over the full entries.
//!
//! Root body, canonical little-endian:
//!
//! ```text
//! u8  layout version (1)
//! u32 piece count, then one 101-byte ObjRef row per piece
//! u32 entry count, then per entry, sorted by entry id with no duplicates:
//!     entry id, u32 adapter_version, u8 class, u64 capture_stamp,
//!     u8 cursor_authority, u8 payload variant (0), u32 item count,
//!     u32 span count, then per span:
//!         u32 piece index, u32 first item, u32 item count
//! ```
//!
//! Piece plaintext:
//!
//! ```text
//! u32 segment count, then per segment:
//!     entry id, u32 first item, u32 item count, then that many items
//! ```
//!
//! Pieces hold only entry ids and items, never capture stamps or other
//! per-entry metadata, so a piece whose items did not change between captures
//! has identical bytes and digest and can be reused. Every piece holds items
//! of one group only: one repo checkout, or one module.

use super::*;
use crate::envelope::ObjectType;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Header feature bit: the manifest body is a pieced root.
pub const PIECED_INDEX: u64 = 1;

/// Domain-separation context of [`piece_digest`].
pub const CTX_INDEX_PIECE: &str = "engram/v1/index-piece";

/// The only pieced root layout this build reads and writes.
pub const PIECED_ROOT_LAYOUT_VERSION: u8 = 1;

/// Largest piece plaintext the packer emits. It equals the page map chunk
/// budget: a Raw seal of this many bytes is a 1,310,720-byte ciphertext and a
/// 1,310,763-byte wire, the largest object size the production edge has
/// already accepted.
pub const INDEX_PIECE_PLAINTEXT_BUDGET: usize = 5 * 1024 * 1024 / 4 - 32;

/// Largest sealed piece wire: the budget above plus the 16-byte plaintext
/// prefix, the 16-byte AEAD tag and the object header.
pub const INDEX_PIECE_WIRE_LIMIT: u64 =
    INDEX_PIECE_PLAINTEXT_BUDGET as u64 + 32 + crate::fmt::OBJECT_HEADER_LEN as u64;

#[cfg(feature = "capture-db")]
const _: () =
    assert!(INDEX_PIECE_PLAINTEXT_BUDGET == crate::capture_db::PAGE_MAP_CHUNK_PLAINTEXT_BUDGET);
const _: () = assert!(INDEX_PIECE_WIRE_LIMIT <= crate::envelope::EDGE_OBJECT_WIRE_LIMIT);

/// Cap on every count in the root and piece tables (pieces, entries, spans
/// per entry, segments per piece), matching the legacy entry-count bound.
const PIECED_COUNT_CAP: usize = 1 << 20;

/// Preallocation cap for decoded lists, so a short body that advertises a
/// huge count fails on its missing bytes rather than on an allocation.
const DECODE_PREALLOCATION_CAP: usize = 4096;

/// A run of one entry's items stored in one piece.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PieceSpan {
    /// Position of the piece in the root's piece table.
    pub piece: u32,
    pub first_item: u32,
    pub item_count: u32,
}

/// One entry of a pieced root: the entry's metadata and where its items are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootEntry {
    pub entry_id: String,
    pub adapter_version: u32,
    pub class: u8,
    pub capture_stamp: u64,
    pub cursor_authority: u8,
    pub item_count: u32,
    /// In item order; together they cover `0..item_count` exactly. An entry
    /// with no items has no spans.
    pub spans: Vec<PieceSpan>,
}

/// The decoded body of a pieced root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PiecedRoot {
    /// One row per piece, in packing order. `digest` is [`piece_digest`] and
    /// `raw_len` the piece plaintext length; the other fields describe the
    /// sealed piece.
    pub pieces: Vec<ObjRef>,
    pub entries: Vec<RootEntry>,
}

/// One entry's run of items inside a decoded piece.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PieceSegment {
    pub entry_id: String,
    pub first_item: u32,
    pub items: Vec<Item>,
}

/// A decoded piece plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexPiece {
    pub segments: Vec<PieceSegment>,
}

/// The packer's output: piece plaintexts in packing order and the root entry
/// table whose spans name them by that order. The caller seals the pieces and
/// supplies their rows to build the [`PiecedRoot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedIndex {
    pub pieces: Vec<Vec<u8>>,
    pub entries: Vec<RootEntry>,
}

impl PackedIndex {
    /// Attach the sealed rows, one per piece in the same order.
    pub fn into_root(self, rows: Vec<ObjRef>) -> Result<PiecedRoot, &'static str> {
        if rows.len() != self.pieces.len() {
            return Err("pieced_root_row_count_mismatch");
        }
        Ok(PiecedRoot {
            pieces: rows,
            entries: self.entries,
        })
    }
}

/// Typed refusals of the pieced writer. No variant drops entries: the whole
/// index is refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PiecedIndexError {
    /// A legacy body bound or ordering rule failed; carries the same code
    /// the unpieced encoder returns.
    #[error("{0}")]
    BodyLimit(&'static str),
    /// One item does not fit even in an empty piece.
    #[error(
        "index_item_over_piece_budget: entry {entry_id} item {item} needs {needed} bytes, budget {budget}"
    )]
    ItemOverPieceBudget {
        entry_id: String,
        item: u32,
        needed: usize,
        budget: usize,
    },
    /// A piece plaintext or sealed wire exceeds the piece bound.
    #[error("index_piece_over_wire_bound: size {size} limit {limit}")]
    PieceOverWireBound { size: u64, limit: u64 },
    /// The envelope refused to seal a piece.
    #[error("index_piece_seal_failed: {0}")]
    Seal(crate::envelope::EnvelopeError),
}

impl PiecedIndexError {
    /// Stable machine-readable code for the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::BodyLimit(code) => code,
            Self::ItemOverPieceBudget { .. } => "index_item_over_piece_budget",
            Self::PieceOverWireBound { .. } => "index_piece_over_wire_bound",
            Self::Seal(_) => "index_piece_seal_failed",
        }
    }
}

/// BLAKE3 over [`CTX_INDEX_PIECE`] followed by the piece plaintext.
pub fn piece_digest(plaintext: &[u8]) -> [u8; 32] {
    ctx_hash(CTX_INDEX_PIECE, plaintext)
}

/// The reference a piece row contributes to a manifest's reference walk.
pub fn index_piece_ref(row: &ObjRef) -> ManifestRef {
    ManifestRef {
        object_id: row.object_id,
        object_type: ObjectType::IndexPiece,
        digest: row.digest,
        encoding_id: row.encoding_id,
        key_epoch: row.key_epoch,
        raw_len: row.raw_len,
    }
}

/// Packing group of an entry id. Repo entries (`repo/<checkout>/...`) group
/// by checkout; every other entry groups by its module, the text before the
/// first `/`.
pub fn pieced_group_key(entry_id: &str) -> (bool, &str) {
    match entry_id.strip_prefix("repo/") {
        Some(rest) => (true, rest.split('/').next().unwrap_or(rest)),
        None => (false, entry_id.split('/').next().unwrap_or(entry_id)),
    }
}

/// Encoded length of a segment header: entry id string, first item, count.
fn segment_header_len(entry_id: &str) -> usize {
    4 + entry_id.len() + 4 + 4
}

/// Piece-plaintext length of an empty piece: its segment count.
const PIECE_PREFIX_LEN: usize = 4;

/// Pack entries into pieces with the production budget.
pub fn pack_index(entries: &[Entry]) -> Result<PackedIndex, PiecedIndexError> {
    pack_index_with_budget(entries, INDEX_PIECE_PLAINTEXT_BUDGET)
}

/// Pack entries into pieces of at most `budget` plaintext bytes. Production
/// uses [`pack_index`]; a smaller budget lets tests split pieces with small
/// fixtures.
///
/// Entries must be sorted by entry id with no duplicates and satisfy every
/// legacy body bound. Groups are taken in order of their smallest entry id
/// and entries within a group in entry-id order; a piece never holds two
/// groups. An entry without items gets no span and no segment. An entry's
/// whole segment goes into the open piece when it fits, else into a new piece
/// when it fits an empty one; otherwise its items are added one at a time,
/// starting a new segment in a new piece whenever the next item does not fit.
pub fn pack_index_with_budget(
    entries: &[Entry],
    budget: usize,
) -> Result<PackedIndex, PiecedIndexError> {
    validate_body_limits(entries).map_err(PiecedIndexError::BodyLimit)?;
    if !entries.windows(2).all(|w| w[0].entry_id < w[1].entry_id) {
        return Err(PiecedIndexError::BodyLimit(
            "manifest_entries_not_canonical",
        ));
    }

    let mut group_index: BTreeMap<(bool, &str), usize> = BTreeMap::new();
    let mut groups: Vec<Vec<usize>> = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let group = *group_index
            .entry(pieced_group_key(&entry.entry_id))
            .or_insert_with(|| {
                groups.push(Vec::new());
                groups.len() - 1
            });
        groups[group].push(index);
    }

    // Each entry's items encoded once; `offsets[k]..offsets[k + 1]` is item k.
    struct EncodedItems {
        bytes: Vec<u8>,
        offsets: Vec<usize>,
    }
    struct PiecePlan {
        // (entry index, first item, item count)
        segments: Vec<(usize, u32, u32)>,
        len: usize,
    }
    let mut encoded: Vec<Option<EncodedItems>> = Vec::with_capacity(entries.len());
    let mut plans: Vec<PiecePlan> = Vec::new();
    let mut spans: Vec<Vec<PieceSpan>> = vec![Vec::new(); entries.len()];

    for (index, entry) in entries.iter().enumerate() {
        if entry.items.is_empty() {
            encoded.push(None);
            continue;
        }
        let mut e = Enc::default();
        let mut offsets = Vec::with_capacity(entry.items.len() + 1);
        for item in &entry.items {
            offsets.push(e.0.len());
            enc_item(&mut e, item);
        }
        offsets.push(e.0.len());
        debug_assert_eq!(index, encoded.len());
        encoded.push(Some(EncodedItems {
            bytes: e.0,
            offsets,
        }));
    }

    for group in &groups {
        let mut open: Option<usize> = None;
        for &index in group {
            let entry = &entries[index];
            let Some(items) = &encoded[index] else {
                continue;
            };
            let header = segment_header_len(&entry.entry_id);
            let segment_len = header + items.bytes.len();
            let count = entry.items.len() as u32;
            if let Some(piece) = open.filter(|&p| plans[p].len + segment_len <= budget) {
                plans[piece].segments.push((index, 0, count));
                plans[piece].len += segment_len;
                spans[index].push(PieceSpan {
                    piece: piece as u32,
                    first_item: 0,
                    item_count: count,
                });
                continue;
            }
            if PIECE_PREFIX_LEN + segment_len <= budget {
                plans.push(PiecePlan {
                    segments: vec![(index, 0, count)],
                    len: PIECE_PREFIX_LEN + segment_len,
                });
                open = Some(plans.len() - 1);
                spans[index].push(PieceSpan {
                    piece: (plans.len() - 1) as u32,
                    first_item: 0,
                    item_count: count,
                });
                continue;
            }
            // Split the entry item by item. `current` is the segment being
            // filled: (piece, first item, item count).
            let mut current: Option<(usize, u32, u32)> = None;
            for k in 0..entry.items.len() {
                let item_len = items.offsets[k + 1] - items.offsets[k];
                if let Some((piece, _, count)) = current.as_mut() {
                    if plans[*piece].len + item_len <= budget {
                        plans[*piece].len += item_len;
                        *count += 1;
                        continue;
                    }
                }
                if let Some((piece, first, count)) = current.take() {
                    plans[piece].segments.push((index, first, count));
                    spans[index].push(PieceSpan {
                        piece: piece as u32,
                        first_item: first,
                        item_count: count,
                    });
                }
                let piece = match open.filter(|&p| plans[p].len + header + item_len <= budget) {
                    Some(piece) => piece,
                    None => {
                        let needed = PIECE_PREFIX_LEN + header + item_len;
                        if needed > budget {
                            return Err(PiecedIndexError::ItemOverPieceBudget {
                                entry_id: entry.entry_id.clone(),
                                item: k as u32,
                                needed,
                                budget,
                            });
                        }
                        plans.push(PiecePlan {
                            segments: Vec::new(),
                            len: PIECE_PREFIX_LEN,
                        });
                        plans.len() - 1
                    }
                };
                plans[piece].len += header + item_len;
                current = Some((piece, k as u32, 1));
                open = Some(piece);
            }
            if let Some((piece, first, count)) = current {
                plans[piece].segments.push((index, first, count));
                spans[index].push(PieceSpan {
                    piece: piece as u32,
                    first_item: first,
                    item_count: count,
                });
            }
        }
    }

    let mut pieces = Vec::with_capacity(plans.len());
    for plan in &plans {
        let mut e = Enc(Vec::with_capacity(plan.len));
        e.u32(plan.segments.len() as u32);
        for &(index, first, count) in &plan.segments {
            let items = encoded[index]
                .as_ref()
                .expect("only entries with items are planned");
            e.bytes(entries[index].entry_id.as_bytes());
            e.u32(first);
            e.u32(count);
            let start = items.offsets[first as usize];
            let end = items.offsets[(first + count) as usize];
            e.bytes_fixed(&items.bytes[start..end]);
        }
        debug_assert_eq!(e.0.len(), plan.len);
        if e.0.len() > budget {
            return Err(PiecedIndexError::PieceOverWireBound {
                size: e.0.len() as u64,
                limit: budget as u64,
            });
        }
        pieces.push(e.0);
    }

    let root_entries = entries
        .iter()
        .zip(spans)
        .map(|(entry, spans)| RootEntry {
            entry_id: entry.entry_id.clone(),
            adapter_version: entry.adapter_version,
            class: entry.class,
            capture_stamp: entry.capture_stamp,
            cursor_authority: entry.cursor_authority,
            item_count: entry.items.len() as u32,
            spans,
        })
        .collect();
    Ok(PackedIndex {
        pieces,
        entries: root_entries,
    })
}

/// Check the root tables describe one consistent layout: every span has at
/// least one item and names a piece in the table; each entry's spans, in
/// order, cover `0..item_count` with no gap or overlap (so an entry without
/// items has no spans); and every piece row is named by some span.
fn root_layout_is_valid(root: &PiecedRoot) -> bool {
    let mut named = vec![false; root.pieces.len()];
    for entry in &root.entries {
        let mut next: u64 = 0;
        for span in &entry.spans {
            let Some(slot) = named.get_mut(span.piece as usize) else {
                return false;
            };
            if span.item_count == 0 || u64::from(span.first_item) != next {
                return false;
            }
            *slot = true;
            next += u64::from(span.item_count);
        }
        if next != u64::from(entry.item_count) {
            return false;
        }
    }
    named.into_iter().all(|named| named)
}

/// Encode a pieced root body. Refuses tables the decoder would refuse:
/// counts over their caps, entry ids over 4,096 bytes, entries not sorted and
/// unique by id, and any inconsistent layout.
pub fn encode_pieced_root(root: &PiecedRoot) -> Result<Vec<u8>, &'static str> {
    if root.pieces.len() > PIECED_COUNT_CAP {
        return Err("pieced_root_piece_count_over_cap");
    }
    if root.entries.len() > PIECED_COUNT_CAP {
        return Err("manifest_entry_count_over_cap");
    }
    for entry in &root.entries {
        if entry.entry_id.len() > super::MANIFEST_STRING_BYTES {
            return Err("manifest_string_over_cap");
        }
        if entry.item_count as usize > 1 << 20 {
            return Err("manifest_item_count_over_cap");
        }
        if entry.spans.len() > PIECED_COUNT_CAP {
            return Err("pieced_root_span_count_over_cap");
        }
    }
    if !root
        .entries
        .windows(2)
        .all(|w| w[0].entry_id < w[1].entry_id)
    {
        return Err("manifest_entries_not_canonical");
    }
    if !root_layout_is_valid(root) {
        return Err("pieced_root_layout_invalid");
    }
    let mut e = Enc::default();
    e.u8(PIECED_ROOT_LAYOUT_VERSION);
    e.u32(root.pieces.len() as u32);
    for row in &root.pieces {
        enc_objref(&mut e, row);
    }
    e.u32(root.entries.len() as u32);
    for entry in &root.entries {
        e.bytes(entry.entry_id.as_bytes());
        e.u32(entry.adapter_version);
        e.u8(entry.class);
        e.u64(entry.capture_stamp);
        e.u8(entry.cursor_authority);
        e.u8(0); // payload variant: 0 = FullSnapshot
        e.u32(entry.item_count);
        e.u32(entry.spans.len() as u32);
        for span in &entry.spans {
            e.u32(span.piece);
            e.u32(span.first_item);
            e.u32(span.item_count);
        }
    }
    Ok(e.0)
}

fn decode_root_tables(bytes: &[u8]) -> Option<PiecedRoot> {
    let mut c = decode::Cursor::new(bytes);
    if c.u8()? != PIECED_ROOT_LAYOUT_VERSION {
        return None;
    }
    let piece_count = c.u32()? as usize;
    if piece_count > PIECED_COUNT_CAP {
        return None;
    }
    let mut pieces = Vec::with_capacity(piece_count.min(DECODE_PREALLOCATION_CAP));
    for _ in 0..piece_count {
        pieces.push(decode::objref(&mut c)?);
    }
    let entry_count = c.u32()? as usize;
    if entry_count > PIECED_COUNT_CAP {
        return None;
    }
    let mut entries = Vec::with_capacity(entry_count.min(DECODE_PREALLOCATION_CAP));
    for _ in 0..entry_count {
        let entry_id = c.string()?;
        let adapter_version = c.u32()?;
        let class = c.u8()?;
        let capture_stamp = c.u64()?;
        let cursor_authority = c.u8()?;
        if c.u8()? != 0 {
            return None; // payload variant 1 (DeltaRef) is reserved
        }
        let item_count = c.u32()?;
        if item_count as usize > 1 << 20 {
            return None;
        }
        let span_count = c.u32()? as usize;
        if span_count > PIECED_COUNT_CAP {
            return None;
        }
        let mut spans = Vec::with_capacity(span_count.min(DECODE_PREALLOCATION_CAP));
        for _ in 0..span_count {
            spans.push(PieceSpan {
                piece: c.u32()?,
                first_item: c.u32()?,
                item_count: c.u32()?,
            });
        }
        entries.push(RootEntry {
            entry_id,
            adapter_version,
            class,
            capture_stamp,
            cursor_authority,
            item_count,
            spans,
        });
    }
    if !c.done() {
        return None;
    }
    Some(PiecedRoot { pieces, entries })
}

/// Decode and validate a pieced root body. Truncated, over-cap or trailing
/// input is `Malformed`; entries out of order or duplicated are
/// `NonCanonicalBody`; inconsistent tables are `PieceLayoutMismatch`.
pub fn decode_pieced_root(bytes: &[u8]) -> Result<PiecedRoot, ManifestResolveError> {
    let root = decode_root_tables(bytes).ok_or(ManifestResolveError::Malformed)?;
    if !root
        .entries
        .windows(2)
        .all(|w| w[0].entry_id < w[1].entry_id)
    {
        return Err(ManifestResolveError::NonCanonicalBody);
    }
    if !root_layout_is_valid(&root) {
        return Err(ManifestResolveError::PieceLayoutMismatch);
    }
    Ok(root)
}

/// Encode a decoded piece back to its plaintext.
pub fn encode_index_piece(piece: &IndexPiece) -> Vec<u8> {
    let mut e = Enc::default();
    e.u32(piece.segments.len() as u32);
    for segment in &piece.segments {
        e.bytes(segment.entry_id.as_bytes());
        e.u32(segment.first_item);
        e.u32(segment.items.len() as u32);
        for item in &segment.items {
            enc_item(&mut e, item);
        }
    }
    e.0
}

/// Decode a piece plaintext. Truncated, over-cap or trailing input is
/// `Malformed`. Whether the segments match the root is checked separately by
/// [`check_piece_layout`].
pub fn decode_index_piece(bytes: &[u8]) -> Result<IndexPiece, ManifestResolveError> {
    fn parse(bytes: &[u8]) -> Option<IndexPiece> {
        let mut c = decode::Cursor::new(bytes);
        let segment_count = c.u32()? as usize;
        if segment_count > PIECED_COUNT_CAP {
            return None;
        }
        let mut segments = Vec::with_capacity(segment_count.min(DECODE_PREALLOCATION_CAP));
        for _ in 0..segment_count {
            let entry_id = c.string()?;
            let first_item = c.u32()?;
            let item_count = c.u32()? as usize;
            if item_count > 1 << 20 {
                return None;
            }
            let mut items = Vec::with_capacity(item_count.min(DECODE_PREALLOCATION_CAP));
            for _ in 0..item_count {
                items.push(decode::item(&mut c)?);
            }
            segments.push(PieceSegment {
                entry_id,
                first_item,
                items,
            });
        }
        c.done().then_some(IndexPiece { segments })
    }
    parse(bytes).ok_or(ManifestResolveError::Malformed)
}

/// A span as a piece's segment must reproduce it: the entry's position in
/// the root, the span's position among that entry's spans, and the span.
type ExpectedSegment = (usize, usize, PieceSpan);

/// For each piece, the spans that name it, in (entry id, first item) order:
/// the order its segments must have.
fn expected_segments(root: &PiecedRoot) -> Vec<Vec<ExpectedSegment>> {
    let mut expected = vec![Vec::new(); root.pieces.len()];
    for (index, entry) in root.entries.iter().enumerate() {
        for (position, span) in entry.spans.iter().enumerate() {
            if let Some(list) = expected.get_mut(span.piece as usize) {
                list.push((index, position, *span));
            }
        }
    }
    expected
}

fn segments_match(root: &PiecedRoot, expected: &[ExpectedSegment], piece: &IndexPiece) -> bool {
    piece.segments.len() == expected.len()
        && piece
            .segments
            .iter()
            .zip(expected)
            .all(|(segment, (index, _, span))| {
                segment.entry_id == root.entries[*index].entry_id
                    && segment.first_item == span.first_item
                    && segment.items.len() == span.item_count as usize
            })
}

/// Check that a piece's segments are exactly the spans naming it, in
/// (entry id, first item) order, with no extra, missing or duplicate segment.
pub fn check_piece_layout(
    root: &PiecedRoot,
    piece_index: u32,
    piece: &IndexPiece,
) -> Result<(), ManifestResolveError> {
    let mut expected = Vec::new();
    for (index, entry) in root.entries.iter().enumerate() {
        for (position, span) in entry.spans.iter().enumerate() {
            if span.piece == piece_index {
                expected.push((index, position, *span));
            }
        }
    }
    if segments_match(root, &expected, piece) {
        Ok(())
    } else {
        Err(ManifestResolveError::PieceLayoutMismatch)
    }
}

/// Rebuild every entry of a validated root from all of its decoded pieces,
/// given in piece-table order. Each piece's segments must match the spans
/// naming it. The caller compares `state_root` of the result with the header.
pub fn assemble_entries(
    root: &PiecedRoot,
    pieces: Vec<IndexPiece>,
) -> Result<Vec<Entry>, ManifestResolveError> {
    if pieces.len() != root.pieces.len() || !root_layout_is_valid(root) {
        return Err(ManifestResolveError::PieceLayoutMismatch);
    }
    let expected = expected_segments(root);
    // Per entry, the items of each span, indexed by the span's position.
    let mut runs: Vec<Vec<Option<Vec<Item>>>> = root
        .entries
        .iter()
        .map(|entry| vec![None; entry.spans.len()])
        .collect();
    for (piece, expected) in pieces.into_iter().zip(&expected) {
        if !segments_match(root, expected, &piece) {
            return Err(ManifestResolveError::PieceLayoutMismatch);
        }
        for (segment, (index, position, _)) in piece.segments.into_iter().zip(expected) {
            runs[*index][*position] = Some(segment.items);
        }
    }
    root.entries
        .iter()
        .zip(runs)
        .map(|(entry, runs)| {
            let mut items = Vec::with_capacity(entry.item_count as usize);
            for run in runs {
                items.extend(run.ok_or(ManifestResolveError::PieceLayoutMismatch)?);
            }
            Ok(Entry {
                entry_id: entry.entry_id.clone(),
                adapter_version: entry.adapter_version,
                class: entry.class,
                capture_stamp: entry.capture_stamp,
                cursor_authority: entry.cursor_authority,
                items,
            })
        })
        .collect()
}

/// True when the root's entry table describes exactly these entries: same
/// ids in the same order, same metadata and item counts.
fn root_describes(root: &PiecedRoot, entries: &[Entry]) -> bool {
    root.entries.len() == entries.len()
        && root.entries.iter().zip(entries).all(|(r, e)| {
            r.entry_id == e.entry_id
                && r.adapter_version == e.adapter_version
                && r.class == e.class
                && r.capture_stamp == e.capture_stamp
                && r.cursor_authority == e.cursor_authority
                && r.item_count as usize == e.items.len()
        })
}

impl SignedCommit {
    /// Sign a pieced root. `entries` are the full entries the root and its
    /// pieces were packed from: `state_root` is computed over them, and
    /// `entries_hash` over the root body. Sets [`PIECED_INDEX`].
    pub fn build_pieced(
        mut header: CommitHeader,
        entries: &[Entry],
        root: &PiecedRoot,
        key: &SigningKey,
    ) -> Result<Self, &'static str> {
        validate_body_limits(entries)?;
        if !root_describes(root, entries) {
            return Err("pieced_root_entries_mismatch");
        }
        let body = encode_pieced_root(root)?;
        header.fmt_features |= PIECED_INDEX;
        header.entries_hash = entries_hash(&body);
        header.state_root = state_root(entries);
        let digest = ctx_hash(CTX_COMMIT, &encode_header(&header)?);
        let sig = key.sign(&digest).to_bytes();
        Ok(Self { header, sig })
    }

    /// Stored root plaintext `{header, sig, body}` with the pieced root body.
    pub fn to_pieced_root_plaintext(&self, root: &PiecedRoot) -> Result<Vec<u8>, &'static str> {
        if self.header.fmt_features & PIECED_INDEX == 0 {
            return Err("manifest_pieced_root_without_bit");
        }
        let hb = encode_header(&self.header)?;
        let mut e = Enc::default();
        e.bytes(&hb);
        e.bytes_fixed(&self.sig);
        e.bytes(&encode_pieced_root(root)?);
        Ok(e.0)
    }
}

/// An authenticated pieced root: header, signature and validated tables.
/// `references` holds the header's references and one `IndexPiece`
/// reference per piece row; payload references exist only in the pieces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedRoot {
    pub commit: SignedCommit,
    pub root: PiecedRoot,
    pub references: Vec<ManifestRef>,
    authentication: RootAuthentication,
}

impl AuthenticatedRoot {
    /// The exact key that verified the manifest signature.
    pub fn signer_key(&self) -> &ed25519_dalek::VerifyingKey {
        &self.authentication.signer
    }
}

/// Authenticate a pieced root (header, signature, expected CommitRef fields,
/// control head, `entries_hash` and feature bits), then decode and validate
/// its tables. A manifest without the [`PIECED_INDEX`] bit is refused as malformed here.
pub fn verify_pieced_root_plaintext(
    plaintext: &[u8],
    expected: &CommitRef,
    expected_control_head: Option<[u8; 32]>,
    authorized_keys: &[VerifyingKey],
) -> Result<AuthenticatedRoot, ManifestResolveError> {
    let AuthenticatedParts {
        header,
        authentication,
        body,
    } = authenticate_manifest(plaintext, expected, expected_control_head, authorized_keys)?;
    if header.fmt_features & PIECED_INDEX == 0 {
        return Err(ManifestResolveError::Malformed);
    }
    let root = decode_pieced_root(body)?;
    if encode_pieced_root(&root).map_err(|_| ManifestResolveError::NonCanonicalBody)? != body {
        return Err(ManifestResolveError::NonCanonicalBody);
    }
    let commit = SignedCommit {
        header,
        sig: authentication.signature,
    };
    let mut references = Vec::new();
    visit_refs(&commit, &root.pieces, &[], |reference| {
        references.push(reference)
    })?;
    check_reference_conflicts(&references)?;
    Ok(AuthenticatedRoot {
        commit,
        root,
        references,
        authentication,
    })
}

/// A sealed piece and the root row describing it.
#[cfg(feature = "client")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedIndexPiece {
    pub row: ObjRef,
    pub wire: Vec<u8>,
}

/// Seal one piece plaintext as an `IndexPiece` object. The piece is Zstd when
/// the compressed payload is no longer than the plaintext and Raw otherwise,
/// so its ciphertext never exceeds the Raw seal of a full budget. A plaintext
/// over [`INDEX_PIECE_PLAINTEXT_BUDGET`] or a wire over
/// [`INDEX_PIECE_WIRE_LIMIT`] is refused, never emitted.
#[cfg(feature = "client")]
pub fn seal_index_piece(
    bmk: &[u8; 32],
    account_id: [u8; 16],
    keyset_id: [u8; 16],
    key_epoch: u32,
    object_id: [u8; 16],
    nonce: &[u8; 24],
    plaintext: &[u8],
) -> Result<SealedIndexPiece, PiecedIndexError> {
    use crate::envelope::{Encoding, ObjectContext};
    if plaintext.len() > INDEX_PIECE_PLAINTEXT_BUDGET {
        return Err(PiecedIndexError::PieceOverWireBound {
            size: plaintext.len() as u64,
            limit: INDEX_PIECE_PLAINTEXT_BUDGET as u64,
        });
    }
    let context = ObjectContext {
        account_id,
        keyset_id,
        key_epoch,
        object_type: ObjectType::IndexPiece,
        object_id,
        encoding: Encoding::Raw,
    };
    let (encoding, wire) = crate::envelope::seal_smallest(bmk, context, nonce, plaintext)
        .map_err(PiecedIndexError::Seal)?;
    if wire.len() as u64 > INDEX_PIECE_WIRE_LIMIT {
        return Err(PiecedIndexError::PieceOverWireBound {
            size: wire.len() as u64,
            limit: INDEX_PIECE_WIRE_LIMIT,
        });
    }
    Ok(SealedIndexPiece {
        row: ObjRef {
            object_id,
            digest: piece_digest(plaintext),
            encoding_id: encoding as u8,
            key_epoch,
            raw_len: plaintext.len() as u64,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        },
        wire,
    })
}

/// The authenticated root of either body format: the header, signature and
/// validated tables that `entries_hash` binds. An unpieced root carries its
/// entries; a pieced root carries its piece rows and entry table, and its
/// items arrive later through [`load_entries`]. Readers authenticate once
/// through [`verify_manifest_root_plaintext`] (or its object and chain
/// variants) and then load with a caller-supplied piece source and
/// [`Selection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticatedManifest {
    /// A root without the [`PIECED_INDEX`] bit: entries are already present,
    /// with their `state_root` and reference conflicts checked. Loaders trust
    /// those checks, so build this only through the verify functions.
    Unpieced(VerifiedManifest),
    /// A root with the [`PIECED_INDEX`] bit: items live in index pieces.
    Pieced(AuthenticatedRoot),
}

impl AuthenticatedManifest {
    /// The signed header all formats share.
    pub fn commit(&self) -> &SignedCommit {
        match self {
            Self::Unpieced(verified) => &verified.commit,
            Self::Pieced(authenticated) => &authenticated.commit,
        }
    }

    /// The exact key that verified this manifest, not just a key authorized
    /// at the same control head.
    pub fn signer_key(&self) -> &ed25519_dalek::VerifyingKey {
        match self {
            Self::Unpieced(verified) => &verified.authentication.signer,
            Self::Pieced(authenticated) => authenticated.signer_key(),
        }
    }

    /// The source binding uses the verified object reference and signed
    /// header. Do not bind a source to a commit edited after authentication.
    #[cfg(feature = "client")]
    pub(crate) fn source_binding_object_id(&self) -> Option<[u8; 16]> {
        let authentication = match self {
            Self::Unpieced(verified) => &verified.authentication,
            Self::Pieced(authenticated) => &authenticated.authentication,
        };
        let commit = self.commit();
        (commit.sig == authentication.signature
            && commit.commit_hash() == authentication.commit_hash)
            .then_some(authentication.object_id)
    }

    /// The piece rows of a pieced root, in packing order. Unpieced roots
    /// have no pieces, so reuse lookup over this slice finds nothing.
    pub fn piece_rows(&self) -> &[ObjRef] {
        match self {
            Self::Unpieced(_) => &[],
            Self::Pieced(authenticated) => &authenticated.root.pieces,
        }
    }

    /// Entry ids in root-table order.
    pub fn entry_ids(&self) -> Vec<&str> {
        match self {
            Self::Unpieced(verified) => verified
                .entries
                .iter()
                .map(|e| e.entry_id.as_str())
                .collect(),
            Self::Pieced(authenticated) => authenticated
                .root
                .entries
                .iter()
                .map(|e| e.entry_id.as_str())
                .collect(),
        }
    }

    /// When the data of each entry was read, in Unix microseconds. A backup made
    /// before carried entries kept their time names its own for all of them.
    pub fn read_times(&self) -> std::collections::BTreeMap<String, u64> {
        match self {
            Self::Unpieced(verified) => verified
                .entries
                .iter()
                .map(|e| (e.entry_id.clone(), e.capture_stamp))
                .collect(),
            Self::Pieced(authenticated) => authenticated
                .root
                .entries
                .iter()
                .map(|e| (e.entry_id.clone(), e.capture_stamp))
                .collect(),
        }
    }

    /// The entries whose data is older than the backup, each with the time at
    /// which it was read, in Unix milliseconds. The root has no time of its own,
    /// so the backup's is the newest one of an entry: if the backup read no entry
    /// at all, none of them stands out here.
    pub fn entries_read_earlier(&self) -> std::collections::BTreeMap<String, u64> {
        let mut times = self.read_times();
        let made = times.values().max().copied().unwrap_or(0);
        times.retain(|_, read_at| *read_at < made);
        for read_at in times.values_mut() {
            *read_at /= 1_000;
        }
        times
    }
}

/// Authenticate either body format and return its authenticated root. The
/// header, signature, expected `CommitRef` fields, control head,
/// `entries_hash` and feature-bit checks are shared; only the body decoding
/// differs. Pieced roots additionally validate their tables
/// (`PieceLayoutMismatch`); unpieced roots additionally check `state_root`
/// and reference conflicts.
pub fn verify_manifest_root_plaintext(
    plaintext: &[u8],
    expected: &CommitRef,
    expected_control_head: Option<[u8; 32]>,
    authorized_keys: &[ed25519_dalek::VerifyingKey],
) -> Result<AuthenticatedManifest, ManifestResolveError> {
    let AuthenticatedParts {
        header,
        authentication,
        body,
    } = authenticate_manifest(plaintext, expected, expected_control_head, authorized_keys)?;
    let commit = SignedCommit {
        header,
        sig: authentication.signature,
    };
    let header = &commit.header;
    if header.fmt_features & PIECED_INDEX != 0 {
        let root = decode_pieced_root(body)?;
        if encode_pieced_root(&root).map_err(|_| ManifestResolveError::NonCanonicalBody)? != body {
            return Err(ManifestResolveError::NonCanonicalBody);
        }
        let mut references = Vec::new();
        visit_refs(&commit, &root.pieces, &[], |reference| {
            references.push(reference);
        })?;
        check_reference_conflicts(&references)?;
        Ok(AuthenticatedManifest::Pieced(AuthenticatedRoot {
            commit,
            root,
            references,
            authentication,
        }))
    } else {
        let entries = decode_body(body).ok_or(ManifestResolveError::Malformed)?;
        // The strict decoder reads only fixed-width fields, tags with a fixed set of valid values, and
        // length-checked UTF-8, and refuses trailing bytes, so decoding is
        // one-to-one except for the two rules the encoder adds: entry ids
        // strictly increasing, and the body limits. Checking those directly
        // proves the body canonical without re-encoding it.
        if !entries.windows(2).all(|w| w[0].entry_id < w[1].entry_id)
            || validate_body_limits(&entries).is_err()
        {
            return Err(ManifestResolveError::NonCanonicalBody);
        }
        if state_root(&entries) != header.state_root {
            return Err(ManifestResolveError::StateRootMismatch);
        }
        let mut references = Vec::new();
        visit_refs(&commit, &[], &entries, |reference| {
            references.push(reference);
        })?;
        check_reference_conflicts(&references)?;
        Ok(AuthenticatedManifest::Unpieced(VerifiedManifest {
            commit,
            entries,
            references,
            authentication,
        }))
    }
}

/// Object-id-bound variant of [`verify_manifest_root_plaintext`].
pub fn verify_manifest_root_object(
    object_id: [u8; 16],
    plaintext: &[u8],
    expected: &CommitRef,
    expected_control_head: Option<[u8; 32]>,
    authorized_keys: &[ed25519_dalek::VerifyingKey],
) -> Result<AuthenticatedManifest, ManifestResolveError> {
    if object_id != expected.object_id {
        return Err(ManifestResolveError::ObjectIdMismatch);
    }
    verify_manifest_root_plaintext(plaintext, expected, expected_control_head, authorized_keys)
}

/// Chain-bound variant of [`verify_manifest_root_plaintext`]. The control
/// chain is supplied by the caller after its own transport and full-chain
/// verification.
pub fn verify_manifest_root_plaintext_at_chain(
    plaintext: &[u8],
    expected: &CommitRef,
    expected_control_head: Option<[u8; 32]>,
    chain: &[crate::control::ControlRecord],
) -> Result<AuthenticatedManifest, ManifestResolveError> {
    let verifier =
        ManifestVerifier::new(chain).map_err(|_| ManifestResolveError::ControlHeadNotFound)?;
    verifier.verify_root_plaintext(plaintext, expected, expected_control_head)
}

/// Object-id- and chain-bound variant of [`verify_manifest_root_plaintext`].
pub fn verify_manifest_root_object_at_chain(
    object_id: [u8; 16],
    plaintext: &[u8],
    expected: &CommitRef,
    expected_control_head: Option<[u8; 32]>,
    chain: &[crate::control::ControlRecord],
) -> Result<AuthenticatedManifest, ManifestResolveError> {
    if object_id != expected.object_id {
        return Err(ManifestResolveError::ObjectIdMismatch);
    }
    verify_manifest_root_plaintext_at_chain(plaintext, expected, expected_control_head, chain)
}

/// Which entries [`load_entries`] rebuilds. `All` rebuilds every entry and
/// checks `state_root`; a subset naming every entry id in the root table is
/// treated exactly as `All`, so no caller can skip that check by naming
/// every entry. Any other subset fetches only the pieces its entries' spans
/// name and returns only those entries, without a `state_root` check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    All,
    Subset(BTreeSet<String>),
}

impl Selection {
    /// The entry ids this selection names. `All` names every id in the root.
    #[cfg(feature = "client")]
    fn wanted_ids(&self, root_ids: &[&str]) -> BTreeSet<String> {
        match self {
            Self::All => root_ids.iter().map(|s| s.to_string()).collect(),
            Self::Subset(ids) => ids.clone(),
        }
    }
}

/// The keys [`load_entries`] opens pieces with. Each piece row names its own
/// key epoch: a piece reused across a rotation was sealed under an older
/// epoch's base key, so the loader looks the row's epoch up in `bmks` (the
/// same epoch-keyed list the keystore keeps). The account and keyset are
/// shared by every piece of the manifest being loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PieceKeys {
    pub bmks: BTreeMap<u32, [u8; 32]>,
    pub account_id: [u8; 16],
    pub keyset_id: [u8; 16],
}

impl PieceKeys {
    /// Copy the keys directly into their drop guard rather than collecting
    /// an intermediate buffer of unguarded keys.
    pub fn from_bmks(account_id: [u8; 16], keyset_id: [u8; 16], bmks: &[(u32, [u8; 32])]) -> Self {
        let mut keys = Self {
            account_id,
            keyset_id,
            bmks: BTreeMap::new(),
        };
        for (epoch, bmk) in bmks {
            keys.bmks
                .entry(*epoch)
                .or_insert([0; 32])
                .copy_from_slice(bmk);
        }
        keys
    }
}

impl ZeroizeOnDrop for PieceKeys {}

impl Drop for PieceKeys {
    fn drop(&mut self) {
        for bmk in self.bmks.values_mut() {
            bmk.zeroize();
        }
        #[cfg(all(test, feature = "client"))]
        PIECE_KEY_WIPE.with(|observed| {
            if observed.take().is_some() {
                observed.set(Some(
                    !self.bmks.is_empty() && self.bmks.values().all(|bmk| *bmk == [0; 32]),
                ));
            }
        });
    }
}

#[cfg(all(test, feature = "client"))]
thread_local! {
    static PIECE_KEY_WIPE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

#[cfg(all(test, feature = "client"))]
#[test]
fn piece_key_map_is_wiped_when_loading_entries_returns_an_error() {
    let header = CommitHeader {
        fmt_features: 0,
        writer_device_id: [1; 16],
        writer_device_seq: 1,
        control_head: [2; 32],
        parents: vec![],
        key_epoch: 0,
        entries_hash: [0; 32],
        state_root: [0; 32],
        checkpoint: false,
        checkpoint_anchors: vec![],
        header_archives: vec![],
    };
    let key = SigningKey::from_bytes(&[3; 32]);
    let commit = SignedCommit::build(header, &[], &key).unwrap();
    let root = verify_manifest_root_plaintext(
        &commit.to_manifest_plaintext(&[]).unwrap(),
        &CommitRef {
            object_id: [0; 16],
            commit_hash: commit.commit_hash(),
            key_epoch: commit.header.key_epoch,
            encoding_id: 0,
        },
        None,
        &[key.verifying_key()],
    )
    .unwrap();
    let load = || -> Result<(), ManifestResolveError> {
        fn assert_zeroizes_on_drop<T: ZeroizeOnDrop>(_: &T) {}
        let keys = PieceKeys::from_bmks([4; 16], [5; 16], &[(0, [42; 32]), (1, [43; 32])]);
        assert_zeroizes_on_drop(&keys);
        PIECE_KEY_WIPE.with(|observed| observed.set(Some(false)));
        load_entries(
            &root,
            &keys,
            |_| unreachable!("the requested entry is absent"),
            Selection::Subset(["missing/entry".into()].into()),
        )?;
        Ok(())
    };
    assert!(matches!(load(), Err(ManifestResolveError::Malformed)));
    assert_eq!(PIECE_KEY_WIPE.with(std::cell::Cell::take), Some(true));
}

/// The loaded entries of one [`load_entries`] call: the shape of
/// [`VerifiedManifest`] plus any verified piece wires explicitly retained by
/// the caller. Unpieced roots have no piece wires.
/// Nothing is returned on any error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedManifest {
    pub commit: SignedCommit,
    pub entries: Vec<Entry>,
    pub references: Vec<ManifestRef>,
    pub piece_wires: BTreeMap<[u8; 16], Vec<u8>>,
    #[cfg(feature = "client")]
    selected_pieces: Vec<([u8; 16], u64)>,
}

#[cfg(feature = "client")]
impl LoadedManifest {
    /// Object IDs and wire lengths of the pieces opened for this selection.
    /// `references` also lists the other pieces, without their wire lengths.
    pub fn selected_pieces(&self) -> &[([u8; 16], u64)] {
        &self.selected_pieces
    }
}

#[cfg(feature = "client")]
pub type PieceReadResult = Result<Option<Vec<u8>>, ManifestResolveError>;

#[cfg(feature = "client")]
#[derive(Clone, Copy)]
pub struct PieceLoadOptions {
    pub width: usize,
    pub keep_piece_wires: bool,
}

/// Load entries through the authenticated path: fetch, presence, wire
/// binding, key lookup, open, digest and layout are checked in that order,
/// with the matching typed refusal for each step. Each piece opens with the
/// base key for its own row epoch, so a piece reused across a rotation still
/// opens; a row whose epoch has no key refuses `PieceKeyUnavailable`, never
/// `PieceOpenFailed`. Only the pieces the selection names are fetched; a
/// selection that names every entry is treated exactly as [`Selection::All`],
/// including the `state_root` check.
///
/// The fetcher returns `Ok(Some(wire))` for a present piece, `Ok(None)`
/// when the object is absent from every source the caller reads, and
/// `Err(detail)` for any other local, transport, auth or pin failure. An
/// absent piece is `PieceMissing`; a failed fetch is never reported as
/// missing.
///
/// After the pieces pass, the loader rebuilds the selected entries, checks
/// `state_root` for full selections, walks header, all piece rows and the
/// returned entries for [`ManifestResolveError::ConflictingReference`], and
/// returns the entries with their references.
#[cfg(feature = "client")]
pub fn load_entries<'a>(
    authenticated: impl AuthenticatedInput<'a>,
    keys: &PieceKeys,
    mut fetch_piece: impl FnMut([u8; 16]) -> Result<Option<Vec<u8>>, String>,
    selection: Selection,
) -> Result<LoadedManifest, ManifestResolveError> {
    load_entries_batched(
        authenticated,
        keys,
        |ids| {
            ids.iter()
                .map(|&id| fetch_piece(id).map_err(ManifestResolveError::PieceFetchFailed))
                .collect()
        },
        selection,
        PieceLoadOptions {
            width: 1,
            keep_piece_wires: false,
        },
    )
}

/// How a loader receives an [`AuthenticatedManifest`]: by reference, when the
/// caller keeps using it (unpieced entries are then cloned into the result),
/// or by value, when it does not (they are moved).
pub trait AuthenticatedInput<'a> {
    fn into_cow(self) -> std::borrow::Cow<'a, AuthenticatedManifest>;
}

impl<'a> AuthenticatedInput<'a> for &'a AuthenticatedManifest {
    fn into_cow(self) -> std::borrow::Cow<'a, AuthenticatedManifest> {
        std::borrow::Cow::Borrowed(self)
    }
}

impl AuthenticatedInput<'static> for AuthenticatedManifest {
    fn into_cow(self) -> std::borrow::Cow<'static, AuthenticatedManifest> {
        std::borrow::Cow::Owned(self)
    }
}

/// Return the selected entries of an unpieced manifest.
///
/// [`verify_manifest_root_plaintext`] already checked this manifest's
/// `state_root` and walked every reference for conflicts, and an
/// [`AuthenticatedManifest::Unpieced`] value is only produced there. A full
/// selection therefore returns exactly the verified entries and references;
/// repeating the root hash and the walk would only redo that work. A partial
/// selection walks just its own entries: their references are a subset of the
/// verified, conflict-free set.
#[cfg(feature = "client")]
fn load_unpieced(
    verified: std::borrow::Cow<'_, VerifiedManifest>,
    selection: Selection,
) -> Result<LoadedManifest, ManifestResolveError> {
    let root_ids: Vec<&str> = verified
        .entries
        .iter()
        .map(|e| e.entry_id.as_str())
        .collect();
    let root_set: BTreeSet<String> = root_ids.iter().map(|s| s.to_string()).collect();
    let wanted = selection.wanted_ids(&root_ids);
    if !wanted.is_subset(&root_set) {
        return Err(ManifestResolveError::Malformed);
    }
    let full = wanted == root_set;
    if full {
        let VerifiedManifest {
            commit,
            entries,
            references,
            ..
        } = verified.into_owned();
        return Ok(LoadedManifest {
            commit,
            entries,
            references,
            piece_wires: BTreeMap::new(),
            selected_pieces: Vec::new(),
        });
    }
    let (commit, entries): (SignedCommit, Vec<Entry>) = match verified {
        std::borrow::Cow::Owned(verified) => (
            verified.commit,
            verified
                .entries
                .into_iter()
                .filter(|e| wanted.contains(&e.entry_id))
                .collect(),
        ),
        std::borrow::Cow::Borrowed(verified) => (
            verified.commit.clone(),
            verified
                .entries
                .iter()
                .filter(|e| wanted.contains(&e.entry_id))
                .cloned()
                .collect(),
        ),
    };
    let mut references = Vec::new();
    visit_refs(&commit, &[], &entries, |reference| {
        references.push(reference);
    })?;
    Ok(LoadedManifest {
        commit,
        entries,
        references,
        piece_wires: BTreeMap::new(),
        selected_pieces: Vec::new(),
    })
}

/// Check one fetched piece against its root row and open it. Returns the piece's
/// wire and its plaintext.
#[cfg(feature = "client")]
fn open_piece(
    row: &ObjRef,
    keys: &PieceKeys,
    fetched: PieceReadResult,
) -> Result<(Vec<u8>, Vec<u8>), ManifestResolveError> {
    let id = row.object_id;
    let wire = fetched?.ok_or(ManifestResolveError::PieceMissing(id))?;
    if wire.len() as u64 != row.wire_len || *blake3::hash(&wire).as_bytes() != row.wire_b3 {
        return Err(ManifestResolveError::PieceWireMismatch(id));
    }
    let encoding = crate::envelope::Encoding::from_u8(row.encoding_id)
        .ok_or(ManifestResolveError::PieceOpenFailed(id))?;
    let bmk = keys
        .bmks
        .get(&row.key_epoch)
        .ok_or(ManifestResolveError::PieceKeyUnavailable(row.key_epoch))?;
    let context = crate::envelope::ObjectContext {
        account_id: keys.account_id,
        keyset_id: keys.keyset_id,
        key_epoch: row.key_epoch,
        object_type: ObjectType::IndexPiece,
        object_id: id,
        encoding,
    };
    let plaintext = crate::envelope::open(bmk, &context, &wire)
        .map_err(|_| ManifestResolveError::PieceOpenFailed(id))?;
    if plaintext.len() as u64 != row.raw_len || piece_digest(&plaintext) != row.digest {
        return Err(ManifestResolveError::PieceDigestMismatch(id));
    }
    Ok((wire, plaintext))
}

/// The pieces of `rows` that are missing or damaged. The loader stops at the
/// first one, so a check that wants all of them asks here about the rows after
/// it. A piece that could not be read is left out, since it may be intact.
#[cfg(feature = "client")]
pub fn damaged_pieces(
    rows: &[ObjRef],
    keys: &PieceKeys,
    mut fetch_pieces: impl FnMut(&[[u8; 16]]) -> Vec<PieceReadResult>,
    width: usize,
) -> Vec<[u8; 16]> {
    let mut damaged = Vec::new();
    for batch in rows.chunks(width.clamp(1, 8)) {
        let ids: Vec<_> = batch.iter().map(|row| row.object_id).collect();
        for (row, fetched) in batch.iter().zip(fetch_pieces(&ids)) {
            damaged.extend(
                open_piece(row, keys, fetched)
                    .err()
                    .and_then(|error| error.damaged_piece()),
            );
        }
    }
    damaged
}

/// Like [`load_entries`], reading bounded windows of independent pieces. A
/// fetch returns one result per input ID, in that order. Authentication and
/// the first refusal are still in root-table order.
#[cfg(feature = "client")]
pub fn load_entries_batched<'a>(
    authenticated: impl AuthenticatedInput<'a>,
    keys: &PieceKeys,
    mut fetch_pieces: impl FnMut(&[[u8; 16]]) -> Vec<PieceReadResult>,
    selection: Selection,
    options: PieceLoadOptions,
) -> Result<LoadedManifest, ManifestResolveError> {
    use std::borrow::Cow;
    match authenticated.into_cow() {
        Cow::Owned(AuthenticatedManifest::Unpieced(verified)) => {
            load_unpieced(Cow::Owned(verified), selection)
        }
        Cow::Borrowed(AuthenticatedManifest::Unpieced(verified)) => {
            load_unpieced(Cow::Borrowed(verified), selection)
        }
        authenticated => {
            let AuthenticatedManifest::Pieced(authenticated) = &*authenticated else {
                unreachable!("unpieced manifests are handled above");
            };
            let root = &authenticated.root;
            let root_ids: Vec<&str> = root.entries.iter().map(|e| e.entry_id.as_str()).collect();
            let root_set: BTreeSet<String> = root_ids.iter().map(|s| s.to_string()).collect();
            let wanted = selection.wanted_ids(&root_ids);
            if !wanted.is_subset(&root_set) {
                return Err(ManifestResolveError::Malformed);
            }
            let full = wanted == root_set;
            // Entry indexes the selection names, in root-table order.
            let wanted_indexes: Vec<usize> = root
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| wanted.contains(&e.entry_id))
                .map(|(i, _)| i)
                .collect();
            // Piece indexes those entries' spans name, in table order.
            let mut needed = vec![false; root.pieces.len()];
            for &index in &wanted_indexes {
                for span in &root.entries[index].spans {
                    needed[span.piece as usize] = true;
                }
            }
            let needed: Vec<_> = needed
                .iter()
                .enumerate()
                .filter_map(|(index, needed)| needed.then_some(index))
                .collect();
            let expected = expected_segments(root);
            let mut runs = vec![None; root.entries.len()];
            for &index in &wanted_indexes {
                runs[index] = Some(vec![None; root.entries[index].spans.len()]);
            }
            let mut wires: BTreeMap<[u8; 16], Vec<u8>> = BTreeMap::new();
            for batch in needed.chunks(options.width.clamp(1, 8)) {
                let ids: Vec<_> = batch
                    .iter()
                    .map(|&index| root.pieces[index].object_id)
                    .collect();
                let results = fetch_pieces(&ids);
                assert_eq!(
                    results.len(),
                    ids.len(),
                    "one result per index piece request"
                );
                for (&piece_index, wire) in batch.iter().zip(results) {
                    let row = &root.pieces[piece_index];
                    let (wire, plaintext) = open_piece(row, keys, wire)?;
                    let piece = decode_index_piece(&plaintext)?;
                    let segments = &expected[piece_index];
                    if !segments_match(root, segments, &piece) {
                        return Err(ManifestResolveError::PieceLayoutMismatch);
                    }
                    for (segment, (index, position, _)) in piece.segments.into_iter().zip(segments)
                    {
                        if let Some(spans) = &mut runs[*index] {
                            spans[*position] = Some(segment.items);
                        }
                    }
                    if options.keep_piece_wires {
                        wires.insert(row.object_id, wire);
                    }
                }
            }
            let mut entries = Vec::with_capacity(wanted_indexes.len());
            for index in wanted_indexes {
                let root_entry = &root.entries[index];
                let mut items = Vec::with_capacity(root_entry.item_count as usize);
                for span in runs[index].take().expect("selected entry") {
                    items.extend(span.ok_or(ManifestResolveError::PieceLayoutMismatch)?);
                }
                if items.len() as u32 != root_entry.item_count {
                    return Err(ManifestResolveError::PieceLayoutMismatch);
                }
                entries.push(Entry {
                    entry_id: root_entry.entry_id.clone(),
                    adapter_version: root_entry.adapter_version,
                    class: root_entry.class,
                    capture_stamp: root_entry.capture_stamp,
                    cursor_authority: root_entry.cursor_authority,
                    items,
                });
            }
            if full && state_root(&entries) != authenticated.commit.header.state_root {
                return Err(ManifestResolveError::StateRootMismatch);
            }
            if crate::commit::validate_body_limits(&entries).is_err() {
                return Err(ManifestResolveError::Malformed);
            }
            let mut references = Vec::new();
            visit_refs(&authenticated.commit, &root.pieces, &entries, |reference| {
                references.push(reference)
            })?;
            check_reference_conflicts(&references)?;
            Ok(LoadedManifest {
                commit: authenticated.commit.clone(),
                entries,
                references,
                piece_wires: wires,
                selected_pieces: needed
                    .into_iter()
                    .map(|index| (root.pieces[index].object_id, root.pieces[index].wire_len))
                    .collect(),
            })
        }
    }
}

#[cfg(all(test, feature = "client"))]
mod sealing_tests {
    use super::*;
    use crate::envelope::{self, Encoding, ObjectContext};

    #[test]
    fn pieced_seal_compresses_once_and_matches_legacy_wire() {
        let piece = include_bytes!("../../tests/vectors/pieced_index_piece_0.bin");
        let mut noise = vec![0; INDEX_PIECE_PLAINTEXT_BUDGET];
        blake3::Hasher::new()
            .update(b"noise")
            .finalize_xof()
            .fill(&mut noise);
        let tie = (1..64)
            .map(|len| vec![b'a'; len])
            .find(|raw| zstd::bulk::compress(raw, 12).unwrap().len() == raw.len())
            .expect("a repeated short string has equal raw and encoded lengths");
        for (raw, expected_encoding) in [
            (&piece[..], Encoding::Zstd),
            (&noise[..], Encoding::Raw),
            (&tie[..], Encoding::Zstd),
        ] {
            // The former writer compressed at 12 to select an encoding, then
            // sealed the original plaintext again with that encoding.
            let compressed = zstd::bulk::compress(raw, 12).unwrap();
            let encoding = if compressed.len() <= raw.len() {
                Encoding::Zstd
            } else {
                Encoding::Raw
            };
            assert_eq!(encoding, expected_encoding);
            let context = ObjectContext {
                account_id: [7; 16],
                keyset_id: [9; 16],
                key_epoch: 4,
                object_type: ObjectType::IndexPiece,
                object_id: [0x31; 16],
                encoding,
            };
            let legacy = envelope::seal(&[3; 32], &context, &[5; 24], raw).unwrap();
            let before = envelope::compression_count();
            let sealed =
                seal_index_piece(&[3; 32], [7; 16], [9; 16], 4, [0x31; 16], &[5; 24], raw).unwrap();
            assert_eq!(envelope::compression_count() - before, 1);
            assert_eq!(sealed.wire, legacy);
            assert_eq!(sealed.row.encoding_id, expected_encoding as u8);
            assert_eq!(sealed.row.digest, piece_digest(raw));
            assert_eq!(sealed.row.raw_len, raw.len() as u64);
            assert_eq!(sealed.row.wire_len, legacy.len() as u64);
            assert_eq!(sealed.row.wire_b3, *blake3::hash(&legacy).as_bytes());
            assert_eq!(
                envelope::open(&[3; 32], &context, &sealed.wire).unwrap(),
                raw
            );
            assert!(sealed.row.wire_len <= INDEX_PIECE_WIRE_LIMIT);
            if expected_encoding == Encoding::Raw {
                assert_eq!(sealed.row.wire_len, INDEX_PIECE_WIRE_LIMIT);
            }
        }
        assert!(matches!(
            seal_index_piece(
                &[3; 32],
                [7; 16],
                [9; 16],
                4,
                [0x31; 16],
                &[5; 24],
                &vec![0; INDEX_PIECE_PLAINTEXT_BUDGET + 1]
            ),
            Err(PiecedIndexError::PieceOverWireBound { .. })
        ));
    }
}
