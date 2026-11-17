//! In-memory emission accounting; rule selection always comes from capture_db.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use engram_core::capture_db::{
    dead_page_slabs, plan_repack_selection_with_age, split_page_map_for_diagnostics,
    MaterializedPageMap, PageMap, PageMapKind, PageMapRow, PageVersionAge, SlabRef,
};
use engram_core::commit::ObjRef;
use engram_core::envelope::{bucket_ct_len_for, Encoding, ObjectType};
use engram_core::fmt::OBJECT_HEADER_LEN;

use super::Result;

pub const DAY_MS: u64 = 86_400_000;

#[derive(Debug)]
pub struct Night {
    pub objects: usize,
    pub new_slabs: usize,
    pub repacked: usize,
    pub age_slabs: usize,
    pub redundancy_slabs: usize,
    pub slab_raw_bytes: u64,
    pub slab_wire_bytes: u64,
    pub map_wire_bytes: u64,
    pub is_base: bool,
    pub closure: u64,
    pub oversized_slabs: usize,
}

// The RNG is deliberately fixed across targets and platforms, including range
// sampling, so a difference in repack decisions cannot change the churn trace.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Logical contiguous runs in the supplied head that share a slab.
pub fn layout(head: &MaterializedPageMap) -> Vec<u32> {
    let mut ends = vec![0; head.header.page_count as usize];
    let mut end = head.header.page_count;
    let mut next_slab = None;
    for (&index, row) in head.rows.iter().rev() {
        let slab = row.slab.as_ref().map(|s| s.object_id);
        if slab != next_slab {
            end = index + 1;
        }
        ends[index as usize] = end;
        next_slab = slab;
    }
    ends
}

pub fn churn(ends: &[u32], count: usize, mean: f64, rng: &mut Rng) -> BTreeSet<u32> {
    let mut dirty = BTreeSet::new();
    // Geometric lengths have the requested mean before truncation at a slab
    // boundary or at the nightly budget. Starts are uniform over logical pages.
    let mut misses = 0;
    while dirty.len() < count && misses < ends.len() {
        let start = rng.below(ends.len());
        let length = if mean == 1.0 {
            1
        } else {
            let u = (rng.next() >> 11) as f64 / (1u64 << 53) as f64;
            (((-u).ln_1p() / (-1.0 / mean).ln_1p())
                .floor()
                .min(ends.len() as f64)) as usize
                + 1
        };
        let end = (start.saturating_add(length)).min(ends[start] as usize);
        let before = dirty.len();
        for index in start..end {
            dirty.insert(index as u32);
            if dirty.len() == count {
                break;
            }
        }
        misses = if dirty.len() == before { misses + 1 } else { 0 };
    }
    // Near 100% churn repeated overlap is expensive. Finish with one rotated
    // scan; it preserves the exact unique-page budget without unbounded retries.
    if dirty.len() < count {
        let start = rng.below(ends.len());
        for offset in 0..ends.len() {
            dirty.insert(((start + offset) % ends.len()) as u32);
            if dirty.len() == count {
                break;
            }
        }
    }
    dirty
}

pub fn digests(head: &MaterializedPageMap, dirty: &BTreeSet<u32>, night: u64) -> Vec<[u8; 32]> {
    head.rows
        .iter()
        .map(|(&index, row)| {
            if dirty.contains(&index) {
                let mut hash = blake3::Hasher::new();
                hash.update(b"slab-target-sim/new-version");
                hash.update(head.header.entry_id.as_bytes());
                hash.update(&night.to_le_bytes());
                hash.update(&index.to_le_bytes());
                *hash.finalize().as_bytes()
            } else {
                row.page_digest
            }
        })
        .collect()
}

pub struct Simulation {
    pub head: MaterializedPageMap,
    pub deaths: BTreeMap<[u8; 16], u64>,
    next_id: u64,
    ids: BTreeSet<[u8; 16]>,
}

impl Simulation {
    pub fn new(head: MaterializedPageMap, deaths: BTreeMap<[u8; 16], u64>) -> Self {
        let ids = head
            .rows
            .values()
            .filter_map(|r| r.slab.as_ref().map(|s| s.object_id))
            .chain(head.map_objects.iter().map(|r| r.object_id))
            .chain([head.tip_ref.object_id])
            .collect();
        Self {
            head,
            deaths,
            next_id: 0,
            ids,
        }
    }

    fn reference(
        &mut self,
        digest: [u8; 32],
        raw_len: u64,
        wire_len: u64,
        encoding: Encoding,
    ) -> ObjRef {
        // Namespace synthetic references away from every authenticated input
        // object, even if a test uses a simple counter to mint its real ids.
        let object_id = loop {
            let mut hash = blake3::Hasher::new();
            hash.update(b"slab-target-sim/object");
            hash.update(&self.next_id.to_le_bytes());
            self.next_id += 1;
            let id = hash.finalize().as_bytes()[..16].try_into().unwrap();
            if self.ids.insert(id) {
                break id;
            }
        };
        ObjRef {
            object_id,
            digest,
            encoding_id: encoding as u8,
            key_epoch: self.head.tip_ref.key_epoch,
            raw_len,
            wire_len,
            wire_b3: digest,
        }
    }

    fn map_reference(&mut self, bytes: &[u8]) -> ObjRef {
        let wire = bucket_ct_len_for(ObjectType::PageMap, bytes.len() as u64 + 32)
            .expect("writer's map splitter guarantees a sealable raw map")
            + OBJECT_HEADER_LEN as u64;
        self.reference(
            *blake3::hash(bytes).as_bytes(),
            bytes.len() as u64,
            wire,
            Encoding::Raw,
        )
    }

    pub fn step(
        &mut self,
        dirty: &BTreeSet<u32>,
        digests: &[[u8; 32]],
        slab_pages: usize,
        wire_ratio: f64,
        time_ms: u64,
    ) -> Result<Night> {
        let plan = plan_repack_selection_with_age(
            &self.head,
            dirty,
            Some(digests),
            self.head.header.page_count,
            self.head.header.page_bytes,
            slab_pages,
            None,
            PageVersionAge {
                death_times: &self.deaths,
                capture_time_ms: time_ms,
            },
        );
        let mut live = BTreeMap::<_, usize>::new();
        for (&index, row) in &self.head.rows {
            if !dirty.contains(&index) {
                if let Some(slab) = &row.slab {
                    *live.entry(slab.object_id).or_default() += 1;
                }
            }
        }
        // Reproduce emission's holder order: most surviving rows, then first
        // logical page. The actual repack choice above is never reimplemented.
        let mut holders = HashMap::new();
        for (&index, row) in &self.head.rows {
            if let Some(slab) = row
                .slab
                .as_ref()
                .filter(|s| !plan.selected_slabs.contains(&s.object_id))
            {
                let rank = (
                    Reverse(live.get(&slab.object_id).copied().unwrap_or(0)),
                    index,
                );
                let holder = holders
                    .entry(row.page_digest)
                    .or_insert((rank, row.clone()));
                if rank < holder.0 {
                    *holder = (rank, row.clone());
                }
            }
        }
        let mut rows = BTreeMap::new();
        let mut pending = BTreeMap::new();
        let mut stream = HashMap::new();
        for (index, &digest) in digests.iter().enumerate() {
            let index = index as u32;
            let own = self.head.rows.get(&index).filter(|row| {
                !dirty.contains(&index)
                    && row
                        .slab
                        .as_ref()
                        .is_some_and(|s| !plan.selected_slabs.contains(&s.object_id))
            });
            if let Some(row) = own.or_else(|| holders.get(&digest).map(|(_, row)| row)) {
                let mut row = row.clone();
                row.page_index = index;
                row.page_digest = digest;
                rows.insert(index, row);
            } else {
                let next = stream.len();
                let slot = *stream.entry(digest).or_insert(next);
                pending.insert(index, (digest, slot));
            }
        }
        let slots = stream.len();
        let page_bytes = u64::from(self.head.header.page_bytes);
        let mut slabs = Vec::new();
        for start in (0..slots).step_by(slab_pages) {
            let raw = (slots - start).min(slab_pages) as u64 * page_bytes;
            let wire = (raw as f64 * wire_ratio).ceil() as u64;
            let digest = *blake3::hash(&self.next_id.to_le_bytes()).as_bytes();
            slabs.push(Arc::new(SlabRef::from(self.reference(
                digest,
                raw,
                wire,
                Encoding::Zstd,
            ))));
        }
        for (index, (digest, slot)) in pending {
            rows.insert(
                index,
                PageMapRow {
                    page_index: index,
                    page_digest: digest,
                    slab: Some(Arc::clone(&slabs[slot / slab_pages])),
                    offset: (slot % slab_pages) as u16,
                },
            );
        }
        let changed: Vec<_> = rows
            .values()
            .filter(|row| self.head.rows.get(&row.page_index) != Some(row))
            .cloned()
            .collect();
        let mut maps = Vec::new();
        let mut header = self.head.header.clone();
        let mut tip = self.head.tip_ref.clone();
        if plan.is_base || !changed.is_empty() {
            header.kind = if plan.is_base {
                PageMapKind::Base
            } else {
                PageMapKind::Patch
            };
            header.seq = if plan.is_base { 0 } else { header.seq + 1 };
            header.prev = (!plan.is_base).then(|| self.head.tip_ref.clone());
            header.slabs.clear();
            header.chunks.clear();
            let emitted_rows = if plan.is_base {
                rows.values().cloned().collect()
            } else {
                changed
            };
            let map = split_page_map_for_diagnostics(
                PageMap {
                    header: header.clone(),
                    rows: emitted_rows,
                },
                |bytes| {
                    let reference = self.map_reference(bytes);
                    maps.push(reference.clone());
                    Ok(reference)
                },
            )
            .map_err(|error| format!("split simulated map: {error:?}"))?;
            tip = self.map_reference(&map.encode()?);
            maps.push(tip.clone());
            header = map.header;
        }
        let map_wire_bytes = maps.iter().map(|r| r.wire_len).sum();
        let map_object_count = maps.len() as u64
            + if plan.is_base {
                0
            } else {
                self.head.map_object_count
            };
        let live_slabs: BTreeSet<_> = rows
            .values()
            .filter_map(|r| r.slab.as_ref().map(|s| s.object_id))
            .collect();
        let closure = live_slabs.len() as u64 + map_object_count;
        if closure != plan.projected_closure {
            return Err(format!(
                "emission model closure {closure} != real planner {}",
                plan.projected_closure
            )
            .into());
        }
        let night = Night {
            objects: slabs.len() + maps.len(),
            new_slabs: slabs.len(),
            repacked: plan.selected_slabs.len(),
            age_slabs: plan.age_rule_slabs,
            redundancy_slabs: plan.redundancy.slabs,
            slab_raw_bytes: slots as u64 * page_bytes,
            slab_wire_bytes: slabs.iter().map(|s| s.wire_len).sum(),
            map_wire_bytes,
            is_base: plan.is_base,
            closure,
            oversized_slabs: slabs
                .iter()
                .filter(|s| s.wire_len > engram_core::envelope::EDGE_OBJECT_WIRE_LIMIT)
                .count(),
        };
        if !plan.is_base {
            maps.append(&mut self.head.map_objects);
        }
        self.head = MaterializedPageMap {
            tip_ref: tip,
            header,
            rows,
            map_object_count,
            map_objects: maps,
        };
        let dead = dead_page_slabs(&self.head);
        self.deaths.retain(|slab, _| dead.contains(slab));
        for slab in dead {
            self.deaths.entry(slab).or_insert(time_ms);
        }
        Ok(night)
    }
}
