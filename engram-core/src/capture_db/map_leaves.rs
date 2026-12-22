//! How page-map rows are packed into leaf objects, and how many objects that
//! takes.
//!
//! A leaf is filled up to the byte budget of one map object. What a row costs
//! depends on its neighbours: 56 bytes for the row, plus a reference of some
//! 460 bytes to its slab when no earlier row of the leaf named that slab. So
//! the number of leaves is a property of which slab each row names, not of the
//! row count, and three different figures exist. They must not be mixed up:
//!
//! - [`LeafPacker`] gives the exact count for a known assignment of rows to
//!   slabs. Only this may be reported as a projection or refuse a capture.
//! - [`LeafBudget::least_objects`] is a proven lower bound for a row count.
//!   It may refuse, because no assignment can take fewer objects.
//! - [`page_map_objects_estimate`] is what a map of that many rows usually
//!   takes. It is no bound in either direction and only steers choices.
//!
//! All of them count the objects a map takes besides its root.

use super::{
    PageMap, PageMapHeader, PageMapKind, PageMapRow, SlabRef, PAGE_MAP_CHUNK_PLAINTEXT_BUDGET,
    PAGE_MAP_FANOUT, PAGE_MAP_FORMAT_VERSION, PAGE_MAP_ROW_BYTES,
};
use std::collections::HashMap;

/// A leaf holds at least this many rows whatever slabs they name, because a
/// database whose widest leaf of this size would not fit is refused before any
/// page is read (`project_page_map_closure`). Writers used to close every leaf
/// at this count, so a map never takes more leaves than it did then.
pub(super) const PAGE_MAP_MIN_LEAF_ROWS: usize = 2048;

/// The widest a slab reference can be in a map header, with its separator.
///
/// The references are JSON, so their length depends on the digits of their
/// hashes and sizes, and a slab that is not sealed yet has neither. Charging
/// every reference its widest form lets the planner count, before anything is
/// sealed, exactly the leaves the capture will emit.
pub(super) const SLAB_REF_MAX_BYTES: usize = 463;

/// Rows a leaf of a large, fragmented database holds: 21,900 to 23,000 in
/// simulated databases shaped like the largest production ones.
const TYPICAL_LEAF_ROWS: u64 = 22_000;

#[cfg(test)]
thread_local! {
    /// Replaces the byte budget of a leaf, so small test databases split.
    pub(super) static TEST_LEAF_BYTES: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// The bytes one map object may hold, and what its header takes of them before
/// any slab reference.
#[derive(Debug, Clone, Copy)]
pub(super) struct LeafBudget {
    header: usize,
    limit: usize,
}

impl LeafBudget {
    /// The header is charged at its widest, including a predecessor reference
    /// that only a root carries, so the same budget decides whether a small
    /// map fits its root without any leaf.
    pub(super) fn new(entry_id: &str, page_bytes: u32) -> Self {
        let widest = PageMap {
            header: PageMapHeader {
                format_version: PAGE_MAP_FORMAT_VERSION,
                kind: PageMapKind::Patch,
                entry_id: entry_id.into(),
                page_bytes,
                page_count: u32::MAX,
                seq: u32::MAX,
                prev: Some(widest_slab_ref().to_obj_ref()),
                chunks: Vec::new(),
                slabs: Vec::new(),
            },
            rows: Vec::new(),
        };
        let limit = PAGE_MAP_CHUNK_PLAINTEXT_BUDGET;
        #[cfg(test)]
        let limit = TEST_LEAF_BYTES.get().unwrap_or(limit);
        LeafBudget {
            header: widest
                .encode()
                .expect("a map header without rows always encodes")
                .len(),
            limit,
        }
    }

    /// Whether [`PAGE_MAP_MIN_LEAF_ROWS`] rows that all name different slabs
    /// fit one object.
    pub(super) fn holds_widest_minimum_leaf(&self) -> bool {
        self.header + PAGE_MAP_MIN_LEAF_ROWS * (PAGE_MAP_ROW_BYTES + SLAB_REF_MAX_BYTES)
            <= PAGE_MAP_CHUNK_PLAINTEXT_BUDGET
    }

    /// The fewest objects a map of `rows` rows can take besides its root: the
    /// rows alone, as if no leaf had to name any slab.
    pub(super) fn least_objects(&self, rows: u64) -> u64 {
        let most_rows = (self.limit.saturating_sub(self.header) / PAGE_MAP_ROW_BYTES).max(1);
        objects_for_leaves(rows.div_ceil(most_rows as u64))
    }
}

pub(super) fn widest_slab_ref() -> SlabRef {
    SlabRef {
        object_id: [255; 16],
        digest: [255; 32],
        encoding_id: u8::MAX,
        key_epoch: u32::MAX,
        raw_len: u64::MAX,
        wire_len: u64::MAX,
        wire_b3: [255; 32],
    }
}

/// Objects a map of `leaves` leaves takes besides its root. Rows that fit one
/// leaf are written into the root itself.
pub(super) fn objects_for_leaves(leaves: u64) -> u64 {
    if leaves <= 1 {
        return 0;
    }
    let mut level = leaves;
    let mut objects = level;
    while level > PAGE_MAP_FANOUT as u64 {
        level = level.div_ceil(PAGE_MAP_FANOUT as u64);
        objects += level;
    }
    objects
}

/// The objects a map of `rows` rows usually takes besides its root. A guess for
/// maps whose slabs are not known yet; see the module documentation for why
/// it must not decide a refusal.
pub fn page_map_objects_estimate(rows: u64) -> u64 {
    objects_for_leaves(rows.div_ceil(TYPICAL_LEAF_ROWS))
}

/// Packs rows into leaves in the order they are pushed, closing a leaf only
/// when the next row does not fit. The writer and the planner both count with
/// this, so they cannot disagree about where a leaf ends.
///
/// Slabs are numbered by the caller, densely from zero, in any order.
pub(super) struct LeafPacker {
    budget: LeafBudget,
    /// Bytes charged to the open leaf.
    used: usize,
    leaves: u32,
    /// For each slab number, the last leaf (counted from one) that names it.
    named_in: Vec<u32>,
}

impl LeafPacker {
    pub(super) fn new(budget: LeafBudget) -> Self {
        LeafPacker {
            budget,
            used: 0,
            leaves: 0,
            named_in: Vec::new(),
        }
    }

    /// Add a row naming `slab` (`None` for a tombstone). Returns whether the
    /// row starts a new leaf. A leaf always takes at least one row.
    pub(super) fn push(&mut self, slab: Option<u32>) -> bool {
        let slab = slab.map(|slab| slab as usize);
        if let Some(slab) = slab {
            if self.named_in.len() <= slab {
                self.named_in.resize(slab + 1, 0);
            }
        }
        let names_new_slab = slab.is_some_and(|slab| self.named_in[slab] != self.leaves);
        let cost = PAGE_MAP_ROW_BYTES + usize::from(names_new_slab) * SLAB_REF_MAX_BYTES;
        let starts_leaf = self.leaves == 0 || self.used + cost > self.budget.limit;
        if starts_leaf {
            self.leaves += 1;
            self.used = self.budget.header
                + PAGE_MAP_ROW_BYTES
                + usize::from(slab.is_some()) * SLAB_REF_MAX_BYTES;
        } else {
            self.used += cost;
        }
        if let Some(slab) = slab {
            self.named_in[slab] = self.leaves;
        }
        starts_leaf
    }

    /// Objects the pushed rows take besides the root.
    pub(super) fn objects(&self) -> u64 {
        objects_for_leaves(u64::from(self.leaves))
    }
}

/// Numbers slabs densely in the order they are first seen.
#[derive(Default)]
pub(super) struct SlabNumbers {
    numbers: HashMap<[u8; 16], u32>,
    next: u32,
    /// The slab seen last. Neighbouring pages often share a slab.
    last: Option<([u8; 16], u32)>,
}

impl SlabNumbers {
    /// The number of `slab`, and whether it was just assigned.
    pub(super) fn of(&mut self, slab: &[u8; 16]) -> (u32, bool) {
        if let Some((last, number)) = &self.last {
            if last == slab {
                return (*number, false);
            }
        }
        let next = self.next;
        let number = *self.numbers.entry(*slab).or_insert(next);
        let assigned = number == next;
        self.next += u32::from(assigned);
        self.last = Some((*slab, number));
        (number, assigned)
    }

    /// A number for a slab that has no object id yet.
    pub(super) fn unsealed(&mut self) -> u32 {
        self.next += 1;
        self.next - 1
    }
}

/// The number of rows in each leaf of `rows`, in order.
pub(super) fn leaf_row_counts(rows: &[PageMapRow], budget: LeafBudget) -> Vec<usize> {
    let mut packer = LeafPacker::new(budget);
    let mut numbers = SlabNumbers::default();
    let mut counts = Vec::new();
    for row in rows {
        let slab = row.slab.as_ref().map(|slab| numbers.of(&slab.object_id).0);
        if packer.push(slab) {
            counts.push(0);
        }
        *counts.last_mut().expect("the first row starts a leaf") += 1;
    }
    counts
}

/// The slots and map objects of a capture that writes every distinct page of
/// `page_digests` once, in page order, into new slabs of `slab_pages` slots
/// under a Base map: the entry's content minimum.
pub(super) fn consolidated_layout(
    page_digests: &[[u8; 32]],
    slab_pages: usize,
    budget: LeafBudget,
) -> (usize, u64) {
    let mut slots: HashMap<&[u8; 32], u32> = HashMap::new();
    let mut packer = LeafPacker::new(budget);
    for digest in page_digests {
        let next = slots.len() as u32;
        let slot = *slots.entry(digest).or_insert(next);
        packer.push(Some(slot / slab_pages as u32));
    }
    (slots.len(), packer.objects())
}
