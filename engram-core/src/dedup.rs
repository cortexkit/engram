//! Local dedup map (design §5.3): the digest → object reference cache.
//!
//! Content addressing exists ONLY client-side. This map is a CACHE:
//! rebuildable at any time by walking the account's decrypted manifest
//! DAG, so losing it costs duplicate uploads, never correctness. Two
//! devices racing on identical content upload duplicates under distinct
//! ids — both valid, quota budgets the slack.
//!
//! Reuse discipline: a map hit turns a chunk into a PIN-SET member of
//! the publication intent rather than an upload. Whether the pinned
//! object still exists is verified SERVER-SIDE at reservation time (the
//! DO refuses pins on quarantined/deleted/unknown objects), forcing
//! re-upload NOW rather than a dangling manifest later — the map never
//! has to be right, only helpful.
//!
//! At rest the map is one envelope-sealed object under the INDEX role
//! (same at-rest posture as the staging journal): it names plaintext
//! digests, which must not sit readable on disk.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::str::FromStr;

use crate::commit::{DataRef, Entry, ItemKind, ObjRef};
use crate::envelope::{open, seal, Encoding, ObjectContext, ObjectType};
use crate::staging::StageError;

pub const PAGE_DB_GEOMETRY_VERSION: u32 = 1;

/// Content rows and PageDb region rows remain separate because their keys and
/// geometry attestations have different meanings.
#[derive(Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DedupMap {
    /// Whole-object and legacy page-to-slab rows, keyed by plaintext digest.
    pub rows: BTreeMap<String, MapRow>,
    /// Position-addressed PageDb rows. Only a published manifest may populate
    /// this table; rebuilding replaces it instead of merging prior rows.
    #[serde(default)]
    pub region_rows: BTreeMap<RegionMapKey, RegionMapRow>,
    /// Published PageDb entries that are not region-shaped must migrate with a
    /// reported full upload. Keeping this separate prevents legacy page rows
    /// from being interpreted as region rows.
    #[serde(default)]
    pub cold_page_db_entries: BTreeMap<String, RegionColdReason>,
}

/// The durable identity of a PageDb region. Region byte size is recoverable
/// from a region manifest without fetching SQLite bytes; page size is not.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RegionMapKey {
    pub entry_id: String,
    pub geometry_version: u32,
    pub region_bytes: u64,
    pub region_index: u64,
}

impl fmt::Display for RegionMapKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}:{}:{}:{}",
            self.geometry_version, self.region_bytes, self.region_index, self.entry_id
        )
    }
}

impl FromStr for RegionMapKey {
    type Err = String;

    fn from_str(encoded: &str) -> Result<Self, Self::Err> {
        let mut fields = encoded.splitn(4, ':');
        let geometry_version = fields
            .next()
            .ok_or_else(|| "missing geometry version".to_string())?
            .parse()
            .map_err(|_| "invalid geometry version".to_string())?;
        let region_bytes = fields
            .next()
            .ok_or_else(|| "missing region size".to_string())?
            .parse()
            .map_err(|_| "invalid region size".to_string())?;
        let region_index = fields
            .next()
            .ok_or_else(|| "missing region index".to_string())?
            .parse()
            .map_err(|_| "invalid region index".to_string())?;
        let entry_id = fields
            .next()
            .filter(|entry| !entry.is_empty())
            .ok_or_else(|| "missing entry id".to_string())?
            .to_string();
        Ok(Self {
            entry_id,
            geometry_version,
            region_bytes,
            region_index,
        })
    }
}

impl serde::Serialize for RegionMapKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> serde::Deserialize<'de> for RegionMapKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let encoded = <String as serde::Deserialize>::deserialize(deserializer)?;
        encoded.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RegionMapRow {
    /// BLAKE3 over exactly this region's plaintext bytes. For region objects it
    /// must equal `object.digest`; position never enters either digest.
    pub region_digest: [u8; 32],
    pub object: ObjRef,
    #[serde(default)]
    pub wire_len: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionColdReason {
    Migration,
    NonConforming,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegionGeometry {
    pub geometry_version: u32,
    pub region_bytes: u64,
    pub region_count: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RegionWarmReport {
    pub region_entries: usize,
    pub migration_entries: usize,
    pub non_conforming_entries: usize,
}

/// Why rows were not carried forward, reported so a filter that kept nothing
/// and one that kept everything cannot both look like success.
///
/// The reasons are separate because they mean different things: `not_in_head`
/// is the normal steady-state case (slabs the head stopped naming), while
/// `geometry_mismatch` is corruption -- a row whose length contradicts its own
/// page digest -- and a rising count there is a defect, not churn.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CarryForward {
    pub not_slice: usize,
    pub not_in_head: usize,
    pub geometry_mismatch: usize,
}

impl CarryForward {
    pub fn discarded(&self) -> usize {
        self.not_slice + self.not_in_head + self.geometry_mismatch
    }
}

/// The page offsets one PageDb run covers, in slab coordinates.
///
/// SHARED BY THE INSERT LOOP AND THE COVERAGE PREDICATE ON PURPOSE. Those two
/// must agree about a run's geometry -- the predicate decides a fetch is
/// unnecessary and the loop decides what a fetch records -- and two copies of
/// one definition drift the moment either is edited. There is nothing to drift
/// from when both read the same function.
///
/// `None` on overflow, which the callers turn into their own typed refusals.
fn run_page_offsets(offset: u64, len: u64, page_size: usize) -> Option<Vec<u64>> {
    if page_size == 0 || len == 0 || !(len).is_multiple_of(page_size as u64) {
        return None;
    }
    let count = (len / page_size as u64) as usize;
    let mut offsets = Vec::with_capacity(count);
    for index in 0..count {
        offsets.push(offset.checked_add(index as u64 * page_size as u64)?);
    }
    Some(offsets)
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MapSlice {
    /// Digest of the complete slab plaintext. The map key is the page digest,
    /// so slice rows must carry both digests to authenticate a future reference.
    ///
    /// WRITE-PATH INVARIANT, load-bearing for `carry_forward_head_slabs`: a
    /// `MapSlice` exists only if `validate_slab` ran on the bytes it describes,
    /// in the rebuild that wrote it. There is exactly one production
    /// construction site (`warm_page_db_slices`) and it sits after that check.
    ///
    /// This is what lets a carried-forward row skip a fetch: the row witnesses
    /// that these bytes hashed to this digest, and content addressing means a
    /// digest the head manifest also names cannot refer to different bytes.
    /// Re-fetching to re-validate would re-prove a fact the row already holds.
    /// A second construction site that skipped validation would silently
    /// convert that inheritance into an assumption.
    pub slab_digest: [u8; 32],
    pub offset: u64,
    pub len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MapRow {
    pub object_id: [u8; 16],
    pub encoding_id: u8,
    pub key_epoch: u32,
    /// Complete object plaintext length: chunk length for legacy/whole rows,
    /// slab length for slice rows.
    pub raw_len: u64,
    /// Absent means a legacy whole-object row. That meaning never changes when
    /// slabs exist: WholeDb/Filetree may reuse it as a Chunk, while PageDb only
    /// considers rows with an authenticated slice location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice: Option<MapSlice>,
    /// Wire size learned when this object was published locally. Legacy map
    /// rows omit it; a generation using such a row cannot claim complete
    /// saturation accounting until the object is observed again.
    #[serde(default)]
    pub wire_len: Option<u64>,
}

/// Slab retirement is intentionally absent. A future compactor must first
/// drain or invalidate every staged-but-unpublished generation that names the
/// slab, publish the replacement head, and remove all page rows naming the old
/// slab before it can become GC-eligible. Pinning a retired slab must be a hard
/// failure. Adding a retirement path without that ordered protocol creates a
/// manifest that can publish successfully and become unrestorable after GC.
fn hexd(d: &[u8; 32]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn validate_slab(slab: &ObjRef, bytes: &[u8], path: &str) -> Result<(), String> {
    if bytes.len() as u64 != slab.raw_len || *blake3::hash(bytes).as_bytes() != slab.digest {
        return Err(format!("{path}: PageDb slab failed authentication"));
    }
    Ok(())
}

fn slab_range<'a>(bytes: &'a [u8], offset: u64, len: u64, path: &str) -> Result<&'a [u8], String> {
    let start = usize::try_from(offset).map_err(|_| format!("{path}: slice offset overflows"))?;
    let length = usize::try_from(len).map_err(|_| format!("{path}: slice length overflows"))?;
    let end = start
        .checked_add(length)
        .ok_or_else(|| format!("{path}: slice range overflows"))?;
    bytes
        .get(start..end)
        .ok_or_else(|| format!("{path}: slice range is outside its slab"))
}

fn sqlite_page_size(first_run: &[u8]) -> Option<usize> {
    let header = first_run.get(..100)?;
    if header.get(..16)? != b"SQLite format 3\0" {
        return None;
    }
    let encoded = u16::from_be_bytes([header[16], header[17]]);
    let page_size = if encoded == 1 {
        65_536
    } else {
        encoded as usize
    };
    (page_size.is_power_of_two() && (512..=65_536).contains(&page_size)).then_some(page_size)
}

impl DedupMap {
    pub fn lookup(&self, digest: &[u8; 32]) -> Option<&MapRow> {
        self.rows.get(&hexd(digest))
    }

    pub fn insert(&mut self, digest: [u8; 32], row: MapRow) {
        self.rows.insert(hexd(&digest), row);
    }

    /// Return one entry's established geometry only when its rows are complete,
    /// contiguous, and internally authenticate the whole region objects.
    pub fn region_geometry(
        &self,
        entry_id: &str,
    ) -> Result<Option<RegionGeometry>, RegionColdReason> {
        if let Some(reason) = self.cold_page_db_entries.get(entry_id) {
            return Err(*reason);
        }

        let mut matching = self
            .region_rows
            .iter()
            .filter(|(key, _)| key.entry_id == entry_id)
            .peekable();
        let Some((first_key, _)) = matching.peek().copied() else {
            return Ok(None);
        };
        if first_key.geometry_version != PAGE_DB_GEOMETRY_VERSION || first_key.region_bytes == 0 {
            return Err(RegionColdReason::NonConforming);
        }
        let geometry_version = first_key.geometry_version;
        let region_bytes = first_key.region_bytes;
        let mut expected_index = 0u64;
        let mut previous: Option<&RegionMapRow> = None;
        for (key, row) in matching {
            if key.geometry_version != geometry_version
                || key.region_bytes != region_bytes
                || key.region_index != expected_index
                || row.region_digest != row.object.digest
                || row.object.raw_len == 0
                || row.object.raw_len > region_bytes
            {
                return Err(RegionColdReason::NonConforming);
            }
            if previous.is_some_and(|prior| prior.object.raw_len != region_bytes) {
                return Err(RegionColdReason::NonConforming);
            }
            previous = Some(row);
            expected_index = expected_index
                .checked_add(1)
                .ok_or(RegionColdReason::NonConforming)?;
        }
        Ok(Some(RegionGeometry {
            geometry_version,
            region_bytes,
            region_count: expected_index,
        }))
    }

    pub fn region_row(
        &self,
        entry_id: &str,
        geometry_version: u32,
        region_bytes: u64,
        region_index: u64,
    ) -> Option<&RegionMapRow> {
        self.region_rows.get(&RegionMapKey {
            entry_id: entry_id.to_string(),
            geometry_version,
            region_bytes,
            region_index,
        })
    }

    /// Rebuild PageDb region rows from exactly one decoded published manifest.
    /// Whole region objects carry their region digest directly in `ObjRef`, so
    /// this path performs no object fetch, decryption, or page hashing.
    pub fn warm_page_db_regions(&mut self, entries: &[Entry]) -> RegionWarmReport {
        self.region_rows.clear();
        self.cold_page_db_entries.clear();
        let mut report = RegionWarmReport::default();

        for entry in entries {
            let db_items = entry
                .items
                .iter()
                .filter(|item| item.kind == ItemKind::Db)
                .collect::<Vec<_>>();
            if db_items.is_empty() {
                continue;
            }
            if db_items.len() != 1 {
                self.cold_page_db_entries
                    .insert(entry.entry_id.clone(), RegionColdReason::NonConforming);
                report.non_conforming_entries += 1;
                continue;
            }
            let item = db_items[0];
            let has_slices = item
                .data
                .iter()
                .any(|data| matches!(data, DataRef::Slice { .. }));
            let objects = item
                .data
                .iter()
                .map(|data| match data {
                    DataRef::Whole { obj } => Some(obj),
                    DataRef::Slice { .. } => None,
                })
                .collect::<Option<Vec<_>>>();
            let Some(objects) = objects else {
                self.cold_page_db_entries.insert(
                    entry.entry_id.clone(),
                    if has_slices {
                        RegionColdReason::Migration
                    } else {
                        RegionColdReason::NonConforming
                    },
                );
                report.migration_entries += usize::from(has_slices);
                report.non_conforming_entries += usize::from(!has_slices);
                continue;
            };
            let Some(first) = objects.first() else {
                self.cold_page_db_entries
                    .insert(entry.entry_id.clone(), RegionColdReason::NonConforming);
                report.non_conforming_entries += 1;
                continue;
            };
            let region_bytes = first.raw_len;
            let shape_is_valid = region_bytes > 0
                && objects.iter().enumerate().all(|(index, object)| {
                    object.raw_len > 0
                        && object.raw_len <= region_bytes
                        && (index + 1 == objects.len() || object.raw_len == region_bytes)
                })
                && objects
                    .iter()
                    .try_fold(0u64, |sum, object| sum.checked_add(object.raw_len))
                    == Some(item.raw_len)
                && item.raw_len.div_ceil(region_bytes) == objects.len() as u64;
            if !shape_is_valid {
                self.cold_page_db_entries
                    .insert(entry.entry_id.clone(), RegionColdReason::NonConforming);
                report.non_conforming_entries += 1;
                continue;
            }

            for (region_index, object) in objects.into_iter().enumerate() {
                self.region_rows.insert(
                    RegionMapKey {
                        entry_id: entry.entry_id.clone(),
                        geometry_version: PAGE_DB_GEOMETRY_VERSION,
                        region_bytes,
                        region_index: region_index as u64,
                    },
                    RegionMapRow {
                        region_digest: object.digest,
                        object: object.clone(),
                        wire_len: None,
                    },
                );
            }
            report.region_entries += 1;
        }
        report
    }

    /// Warm the map from decrypted manifest entries (§5.3: rebuildable
    /// by walking the DAG). Later epochs never overwrite earlier rows —
    /// any live object is equally reusable and stability wins.
    pub fn warm_from_entries(&mut self, entries: &[Entry]) {
        for entry in entries {
            for item in &entry.items {
                for d in &item.data {
                    if let DataRef::Whole { obj } = d {
                        self.rows.entry(hexd(&obj.digest)).or_insert(MapRow {
                            object_id: obj.object_id,
                            encoding_id: obj.encoding_id,
                            key_epoch: obj.key_epoch,
                            raw_len: obj.raw_len,
                            slice: None,
                            wire_len: None,
                        });
                    }
                    // A manifest Slice carries the slab digest, not the page
                    // digest used as the map key. Production rebuilds MUST also
                    // call `warm_page_db_slices`, which authenticates and hashes
                    // the referenced slab ranges; guessing the key here would
                    // poison the next generation.
                }
            }
        }
    }

    /// Attach wire lengths for objects present in the retained staging copy of
    /// a newly published generation. The manifest supplies object identity but
    /// not ciphertext length, so the local upload inventory is the independent
    /// source for this metric.
    pub fn set_wire_lengths(&mut self, lengths: &std::collections::HashMap<[u8; 16], u64>) {
        for row in self.rows.values_mut() {
            if let Some(length) = lengths.get(&row.object_id) {
                row.wire_len = Some(*length);
            }
        }
        for row in self.region_rows.values_mut() {
            if let Some(length) = lengths.get(&row.object.object_id) {
                row.wire_len = Some(*length);
            }
        }
    }

    pub fn known_wire_lengths(&self) -> std::collections::HashMap<[u8; 16], u64> {
        self.rows
            .values()
            .filter_map(|row| row.wire_len.map(|length| (row.object_id, length)))
            .chain(
                self.region_rows
                    .values()
                    .filter_map(|row| row.wire_len.map(|length| (row.object.object_id, length))),
            )
            .collect()
    }

    pub fn to_objref(&self, digest: &[u8; 32]) -> Option<ObjRef> {
        self.lookup(digest).and_then(|r| {
            r.slice.is_none().then_some(ObjRef {
                object_id: r.object_id,
                digest: *digest,
                encoding_id: r.encoding_id,
                key_epoch: r.key_epoch,
                raw_len: r.raw_len,
            })
        })
    }

    /// Resolve a page digest only when the row explicitly names a slab slice.
    /// Legacy whole rows remain whole rows and are deliberately ignored here.
    pub fn to_slice(&self, digest: &[u8; 32]) -> Option<(ObjRef, u64, u64, Option<u64>)> {
        let row = self.lookup(digest)?;
        let slice = row.slice.as_ref()?;
        slice
            .offset
            .checked_add(slice.len)
            .filter(|end| *end <= row.raw_len)?;
        Some((
            ObjRef {
                object_id: row.object_id,
                digest: slice.slab_digest,
                encoding_id: row.encoding_id,
                key_epoch: row.key_epoch,
                raw_len: row.raw_len,
            },
            slice.offset,
            slice.len,
            row.wire_len,
        ))
    }

    /// Carry forward page rows whose slab is still named by the head manifest,
    /// so a rebuild fetches only the slabs it does not already hold.
    ///
    /// The dedup map is reset to published truth on every capture, which for
    /// PageDb means re-fetching every referenced slab to re-hash its pages --
    /// a measured 26-31 minutes per capture on a two-database account, paid
    /// again every hour for slabs whose bytes cannot have changed.
    ///
    /// CONTENT ADDRESSING IS WHAT MAKES THIS SAFE. A row's `slab_digest` is the
    /// slab's plaintext digest and the head manifest names the same digest, so
    /// a digest present in both cannot refer to different bytes.
    ///
    /// AND IT PRESERVES THE RESET'S PURPOSE ON THE RESET'S OWN TERMS. The reset
    /// exists so a failed publish cannot poison the next capture with object
    /// ids the cloud never received; a slab minted by the capture that failed
    /// is absent from the PUBLISHED head's manifest, so its rows fail this
    /// filter. Reset-to-published-truth is achieved BY the filter rather than
    /// by discarding everything.
    ///
    /// Returns the number of rows discarded, which the caller reports: a filter
    /// that silently kept nothing and one that silently kept everything both
    /// look like success from outside.
    ///
    /// VOUCHING RULE, the filter's second invariant: a row is carried only if
    /// its geometry is consistent with its own key. A page digest is BLAKE3
    /// over the complete page bytes -- and only complete pages are ever hashed
    /// (`chunks_exact` drops a short tail, and a run whose length is not a
    /// whole number of pages is refused before that) -- so equal digest implies
    /// equal bytes implies equal length. LENGTH IS A FUNCTION OF THE DIGEST,
    /// not an independent fact, which makes a row whose recorded length
    /// disagrees with its item's page size corruption by construction rather
    /// than a page shared at two sizes.
    ///
    /// Refusing such a row HERE is what keeps `or_insert` correct downstream:
    /// first-writer-wins is the right rule among rows this rebuild
    /// authenticated, and it is the wrong rule if a stale carried row can be
    /// the incumbent a fresh one defers to. Every admitted row is vouched, so
    /// the fresh path never has to overwrite one.
    pub fn carry_forward_head_slabs(
        &mut self,
        prior: &DedupMap,
        head_slabs: &[[u8; 32]],
        page_size: u64,
    ) -> CarryForward {
        let live: std::collections::BTreeSet<[u8; 32]> = head_slabs.iter().copied().collect();
        let mut report = CarryForward::default();
        for (key, row) in &prior.rows {
            let Some(slice) = row.slice.as_ref() else {
                // A whole-object row carries no slab, so it cannot be
                // authenticated against the head's slab set here.
                report.not_slice += 1;
                continue;
            };
            if !live.contains(&slice.slab_digest) {
                report.not_in_head += 1;
                continue;
            }
            if page_size != 0 && slice.len != page_size {
                report.geometry_mismatch += 1;
                continue;
            }
            self.rows.entry(key.clone()).or_insert_with(|| row.clone());
        }
        report
    }

    /// Warm page rows from authenticated slab plaintext referenced by published
    /// PageDb manifests. This is the normal post-publish/reset path; without it,
    /// every second capture would silently degrade to a full re-upload.
    pub fn warm_page_db_slices(
        &mut self,
        entries: &[Entry],
        mut resolve: impl FnMut(&ObjRef) -> Option<Vec<u8>>,
    ) -> Result<(), String> {
        // Coverage index over the rows ALREADY present -- carried forward from
        // the persisted map by `carry_forward_head_slabs`, whose filter has
        // already proven each one's slab is named by this head. A run every one
        // of whose page offsets is covered here needs no bytes: the row
        // witnesses that those bytes hashed to that slab digest, and content
        // addressing means the head naming the same digest cannot mean
        // different bytes. Skipping the fetch therefore skips `validate_slab`
        // over a fact the row already holds, rather than skipping a check.
        //
        // Keyed (slab_digest, offset) -> len so geometry drift reads as
        // NOT covered: a row at the right offset with a different length is a
        // different page and must fall through to the resolve path.
        let covered: std::collections::BTreeMap<([u8; 32], u64), u64> = self
            .rows
            .values()
            .filter_map(|row| {
                row.slice
                    .as_ref()
                    .map(|slice| ((slice.slab_digest, slice.offset), slice.len))
            })
            .collect();
        let run_is_covered = |slab: &ObjRef, offsets: &[u64], page_size: usize| {
            // The length comparison is DEFENCE IN DEPTH and deliberately
            // untestable by mutation: `carry_forward_head_slabs` refuses any row
            // whose length disagrees with the item's page size, so no admitted
            // row can fail this check and removing it reddens nothing. It is
            // kept because it costs one comparison and would catch a filter
            // bug -- the guard whose failure is silent is exactly the one worth
            // keeping, and a future reader must not delete it as redundant
            // after finding no test that covers it.
            offsets
                .iter()
                .all(|offset| covered.get(&(slab.digest, *offset)) == Some(&(page_size as u64)))
        };
        for entry in entries {
            for item in &entry.items {
                if item.kind != ItemKind::Db || item.raw_len == 0 {
                    continue;
                }
                // PAGE SIZE WITHOUT BYTES, when the carried rows can supply it.
                // The stored `len` on a slice row IS the page size, so a fully
                // covered item never has to decrypt a slab just to learn its
                // geometry -- which is what made the first resolve
                // unconditional and the whole fetch unavoidable.
                //
                // A MIXED set refuses to derive rather than picking one: SQLite
                // guarantees a single page size per database, so disagreement
                // means corruption or a future migration, and both want today's
                // path (resolve, read the header) rather than a guess.
                let item_slabs: std::collections::BTreeSet<[u8; 32]> = item
                    .data
                    .iter()
                    .filter_map(|data| match data {
                        DataRef::Slice { slab, .. } => Some(slab.digest),
                        DataRef::Whole { .. } => None,
                    })
                    .collect();
                let mut carried_lens: std::collections::BTreeSet<u64> = Default::default();
                for ((slab_digest, _), len) in &covered {
                    if item_slabs.contains(slab_digest) {
                        carried_lens.insert(*len);
                    }
                }
                let carried_page_size = if carried_lens.len() == 1 {
                    carried_lens.iter().next().copied()
                } else {
                    None
                };

                let first = item
                    .data
                    .first()
                    .ok_or_else(|| format!("{}: PageDb item has no data", item.path))?;
                let (first_slab, first_offset, first_len) = match first {
                    DataRef::Slice { slab, offset, len } => (slab, *offset, *len),
                    DataRef::Whole { .. } => {
                        return Err(format!(
                            "{}: PageDb item starts with a whole object",
                            item.path
                        ))
                    }
                };

                // Resolve the first slab ONLY when the carried rows cannot
                // supply the geometry or do not cover the first run. Every
                // other path below is unchanged, so an item with no carried
                // rows behaves exactly as it does today.
                let mut cached_slab: Option<([u8; 16], Vec<u8>)> = None;
                let page_size = match carried_page_size {
                    Some(size) if size > 0 && size <= usize::MAX as u64 => {
                        let size = size as usize;
                        let offsets =
                            run_page_offsets(first_offset, first_len, size).ok_or_else(|| {
                                format!("{}: PageDb run is not page-aligned", item.path)
                            })?;
                        if run_is_covered(first_slab, &offsets, size) {
                            size
                        } else {
                            let bytes = resolve(first_slab).ok_or_else(|| {
                                format!("{}: PageDb slab is unavailable", item.path)
                            })?;
                            validate_slab(first_slab, &bytes, &item.path)?;
                            let piece = slab_range(&bytes, first_offset, first_len, &item.path)?;
                            let size = sqlite_page_size(piece).ok_or_else(|| {
                                format!("{}: invalid SQLite page header", item.path)
                            })?;
                            cached_slab = Some((first_slab.object_id, bytes));
                            size
                        }
                    }
                    _ => {
                        let bytes = resolve(first_slab)
                            .ok_or_else(|| format!("{}: PageDb slab is unavailable", item.path))?;
                        validate_slab(first_slab, &bytes, &item.path)?;
                        let piece = slab_range(&bytes, first_offset, first_len, &item.path)?;
                        let size = sqlite_page_size(piece)
                            .ok_or_else(|| format!("{}: invalid SQLite page header", item.path))?;
                        cached_slab = Some((first_slab.object_id, bytes));
                        size
                    }
                };
                if item.raw_len % page_size as u64 != 0 {
                    return Err(format!(
                        "{}: database length is not page-aligned",
                        item.path
                    ));
                }

                for data in &item.data {
                    let DataRef::Slice { slab, offset, len } = data else {
                        return Err(format!(
                            "{}: PageDb item contains a whole object",
                            item.path
                        ));
                    };
                    if *len == 0 || *len % page_size as u64 != 0 {
                        return Err(format!("{}: PageDb run is not page-aligned", item.path));
                    }
                    // Same walk the coverage predicate uses, so a run this loop
                    // records and a run that predicate calls covered are the
                    // same set by construction.
                    let offsets = run_page_offsets(*offset, *len, page_size)
                        .ok_or_else(|| format!("{}: PageDb page offset overflow", item.path))?;
                    // THE FETCH THIS FIX EXISTS TO SKIP. Every page of this run
                    // is already witnessed by a carried row naming this slab,
                    // so there is nothing the bytes could tell us.
                    if run_is_covered(slab, &offsets, page_size) {
                        continue;
                    }
                    if cached_slab
                        .as_ref()
                        .is_none_or(|(object_id, _)| *object_id != slab.object_id)
                    {
                        cached_slab = Some((
                            slab.object_id,
                            resolve(slab).ok_or_else(|| {
                                format!("{}: PageDb slab is unavailable", item.path)
                            })?,
                        ));
                    }
                    let bytes = &cached_slab.as_ref().expect("cache populated").1;
                    validate_slab(slab, bytes, &item.path)?;
                    let piece = slab_range(bytes, *offset, *len, &item.path)?;
                    for (page, page_offset) in piece.chunks_exact(page_size).zip(offsets) {
                        let page_digest = *blake3::hash(page).as_bytes();
                        self.rows.entry(hexd(&page_digest)).or_insert(MapRow {
                            object_id: slab.object_id,
                            encoding_id: slab.encoding_id,
                            key_epoch: slab.key_epoch,
                            raw_len: slab.raw_len,
                            slice: Some(MapSlice {
                                slab_digest: slab.digest,
                                offset: page_offset,
                                len: page_size as u64,
                            }),
                            wire_len: None,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Persist encrypted under the INDEX role (one sealed object +
    /// id file, same two-file pattern as the staging journal).
    pub fn save(
        &self,
        bmk: &[u8; 32],
        account_id: [u8; 16],
        keyset_id: [u8; 16],
        key_epoch: u32,
        dir: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
    ) -> Result<(), StageError> {
        fs::create_dir_all(dir)?;
        let body = serde_json::to_vec(self).expect("map serializes");
        let object_id = mint_object_id();
        let ctx = ObjectContext {
            account_id,
            keyset_id,
            object_id,
            object_type: ObjectType::DedupMap,
            key_epoch,
            encoding: Encoding::Zstd,
        };
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).expect("OS CSPRNG");
        let wire = seal(bmk, &ctx, &nonce, &body)?;
        let mut fh = fs::File::create(dir.join("dedup.bin"))?;
        fh.write_all(&wire)?;
        fh.sync_all()?;
        let mut fh = fs::File::create(dir.join("dedup.id"))?;
        fh.write_all(&object_id)?;
        fh.sync_all()?;
        Ok(())
    }

    /// Load; a missing, unreadable, or tampered map is an EMPTY map —
    /// it is a cache, and fail-open-to-empty costs duplicate uploads,
    /// never correctness (§5.3).
    pub fn load(
        bmk: &[u8; 32],
        account_id: [u8; 16],
        keyset_id: [u8; 16],
        key_epoch: u32,
        dir: &Path,
    ) -> Self {
        let load_inner = || -> Result<Self, StageError> {
            let id_bytes = fs::read(dir.join("dedup.id"))?;
            let object_id: [u8; 16] = id_bytes.try_into().map_err(|_| StageError::Incomplete)?;
            let wire = fs::read(dir.join("dedup.bin"))?;
            let ctx = ObjectContext {
                account_id,
                keyset_id,
                object_id,
                object_type: ObjectType::DedupMap,
                key_epoch,
                encoding: Encoding::Zstd,
            };
            let body = open(bmk, &ctx, &wire)?;
            serde_json::from_slice(&body).map_err(|_| StageError::Incomplete)
        };
        load_inner().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commit::{Item, ItemKind};

    fn row(fill: u8) -> MapRow {
        MapRow {
            object_id: [fill; 16],
            encoding_id: 1,
            key_epoch: 0,
            raw_len: 100,
            slice: None,
            wire_len: None,
        }
    }

    fn tempdir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "engram-dedup-test-{}-{}",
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
    fn encrypted_roundtrip() {
        let dir = tempdir();
        let bmk = [9u8; 32];
        let mut m = DedupMap::default();
        m.insert([1; 32], row(2));
        let mut ids = || [0xAB; 16];
        m.save(&bmk, [1; 16], [2; 16], 0, &dir, &mut ids).unwrap();
        let loaded = DedupMap::load(&bmk, [1; 16], [2; 16], 0, &dir);
        assert_eq!(loaded, m);
        // No plaintext digest hex on disk.
        let bytes = fs::read(dir.join("dedup.bin")).unwrap();
        let needle = hexd(&[1; 32]);
        assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_bytes()));
    }

    /// Cache discipline: tamper (or wrong key) loads as EMPTY, never an
    /// error — duplicate uploads, not broken publication.
    #[test]
    fn tampered_or_missing_map_is_empty() {
        let dir = tempdir();
        let bmk = [9u8; 32];
        let mut m = DedupMap::default();
        m.insert([1; 32], row(2));
        let mut ids = || [0xAB; 16];
        m.save(&bmk, [1; 16], [2; 16], 0, &dir, &mut ids).unwrap();

        let mut bytes = fs::read(dir.join("dedup.bin")).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 1;
        fs::write(dir.join("dedup.bin"), &bytes).unwrap();
        assert_eq!(
            DedupMap::load(&bmk, [1; 16], [2; 16], 0, &dir),
            DedupMap::default()
        );
        assert_eq!(
            DedupMap::load(&bmk, [1; 16], [2; 16], 0, &tempdir()),
            DedupMap::default()
        );
    }

    #[test]
    fn legacy_row_without_slice_remains_a_whole_chunk() {
        let legacy = serde_json::json!({
            "rows": {
                hexd(&[7; 32]): {
                    "object_id": vec![9; 16],
                    "encoding_id": 1,
                    "key_epoch": 3,
                    "raw_len": 4096
                }
            }
        });
        let map: DedupMap = serde_json::from_value(legacy).unwrap();
        let row = map.lookup(&[7; 32]).unwrap();
        assert!(row.slice.is_none());
        assert_eq!(map.to_objref(&[7; 32]).unwrap().object_id, [9; 16]);
        assert!(
            map.to_slice(&[7; 32]).is_none(),
            "PageDb must not reinterpret a legacy Chunk as a slab interior"
        );
    }

    #[test]
    fn published_slice_rows_warm_from_authenticated_page_bytes() {
        let mut slab_bytes = vec![0u8; 8192];
        slab_bytes[..16].copy_from_slice(b"SQLite format 3\0");
        slab_bytes[16..18].copy_from_slice(&4096u16.to_be_bytes());
        let slab = ObjRef {
            object_id: [0xA5; 16],
            digest: *blake3::hash(&slab_bytes).as_bytes(),
            encoding_id: 1,
            key_epoch: 2,
            raw_len: slab_bytes.len() as u64,
        };
        let entries = vec![Entry {
            entry_id: "mod/db".into(),
            adapter_version: 1,
            class: 2,
            capture_stamp: 1,
            cursor_authority: 0,
            items: vec![Item {
                path: "db".into(),
                kind: ItemKind::Db,
                mode: 0o600,
                raw_len: slab_bytes.len() as u64,
                digest: *blake3::hash(&slab_bytes).as_bytes(),
                data: vec![DataRef::Slice {
                    slab: slab.clone(),
                    offset: 0,
                    len: slab_bytes.len() as u64,
                }],
                symlink_target: String::new(),
            }],
        }];
        let first_digest = *blake3::hash(&slab_bytes[..4096]).as_bytes();
        let second_digest = *blake3::hash(&slab_bytes[4096..]).as_bytes();
        let mut map = DedupMap::default();
        map.warm_page_db_slices(&entries, |_| Some(slab_bytes.clone()))
            .unwrap();
        assert_eq!(map.to_slice(&first_digest).unwrap().1, 0);
        assert_eq!(map.to_slice(&second_digest).unwrap().1, 4096);
        assert!(map.to_objref(&first_digest).is_none());

        let mut corrupt = slab_bytes.clone();
        corrupt[100] ^= 1;
        let mut refused = DedupMap::default();
        assert!(refused
            .warm_page_db_slices(&entries, |_| Some(corrupt.clone()))
            .is_err());
        assert!(refused.rows.is_empty());
    }

    /// The carry-forward filter exists to ELIMINATE FETCHES, so the test
    /// counts them.
    ///
    /// An earlier wiring of this fix passed every property test I had planned
    /// -- rows present, map correct, poison prevention intact -- while calling
    /// `resolve` for every slab exactly as before. The verdict was right and
    /// the effect was absent, so the effect gets its own assertion.
    #[test]
    fn a_fully_covered_rebuild_fetches_nothing() {
        let mut slab_bytes = vec![0u8; 8192];
        slab_bytes[..16].copy_from_slice(b"SQLite format 3\0");
        slab_bytes[16..18].copy_from_slice(&4096u16.to_be_bytes());
        let slab = ObjRef {
            object_id: [0xA5; 16],
            digest: *blake3::hash(&slab_bytes).as_bytes(),
            encoding_id: 1,
            key_epoch: 2,
            raw_len: slab_bytes.len() as u64,
        };
        let entries = vec![Entry {
            entry_id: "mod/db".into(),
            adapter_version: 1,
            class: 2,
            capture_stamp: 1,
            cursor_authority: 0,
            items: vec![Item {
                path: "db".into(),
                kind: ItemKind::Db,
                mode: 0o600,
                raw_len: slab_bytes.len() as u64,
                digest: *blake3::hash(&slab_bytes).as_bytes(),
                data: vec![DataRef::Slice {
                    slab: slab.clone(),
                    offset: 0,
                    len: slab_bytes.len() as u64,
                }],
                symlink_target: String::new(),
            }],
        }];

        // A prior map built by the REAL path, so the carried rows are exactly
        // what a previous rebuild would have written -- not a hand-made set
        // that could encode the coverage predicate's own assumptions.
        let mut prior = DedupMap::default();
        let mut prior_fetches = 0usize;
        prior
            .warm_page_db_slices(&entries, |_| {
                prior_fetches += 1;
                Some(slab_bytes.clone())
            })
            .unwrap();
        assert!(
            prior_fetches > 0,
            "CONTROL: the first rebuild must fetch, or the saving below is \
             measured against a path that never fetched"
        );

        // ARM 1: everything the head names is carried -> zero fetches.
        let mut warm = DedupMap::default();
        let report = warm.carry_forward_head_slabs(&prior, &[slab.digest], 4096);
        assert_eq!(
            report.discarded(),
            0,
            "every prior row's slab is named by this head and its geometry matches"
        );
        let mut fetches = 0usize;
        warm.warm_page_db_slices(&entries, |_| {
            fetches += 1;
            Some(slab_bytes.clone())
        })
        .unwrap();
        assert_eq!(
            fetches, 0,
            "THE EFFECT THIS FIX EXISTS FOR: a fully covered rebuild must not \
             fetch a single slab"
        );
        // and the map is still correct
        let first_digest = *blake3::hash(&slab_bytes[..4096]).as_bytes();
        let second_digest = *blake3::hash(&slab_bytes[4096..]).as_bytes();
        assert_eq!(warm.to_slice(&first_digest).unwrap().1, 0);
        assert_eq!(warm.to_slice(&second_digest).unwrap().1, 4096);

        // ARM 2: POISON PREVENTION. A slab this capture minted is absent from
        // the published head, so its rows must be discarded -- otherwise the
        // filter reintroduces the failure the unconditional reset prevents.
        let mut poisoned = DedupMap::default();
        let report = poisoned.carry_forward_head_slabs(&prior, &[[0xEE; 32]], 4096);
        assert_eq!(
            report.not_in_head,
            prior.rows.len(),
            "a digest the head does not name must not survive the filter"
        );
        assert!(
            poisoned.rows.is_empty(),
            "nothing may be carried forward from a slab the head does not name"
        );

        // ARM 3: a PARTIALLY covered run must still resolve. Coverage that
        // over-claims would skip a fetch it needed and leave the map short --
        // silently, which is the quota-wall failure mode.
        let mut partial = DedupMap::default();
        partial.carry_forward_head_slabs(&prior, &[slab.digest], 4096);
        // Drop one page's row: the run is now covered at offset 0 but not 4096.
        partial
            .rows
            .retain(|_, row| row.slice.as_ref().map(|slice| slice.offset) != Some(4096));
        let mut partial_fetches = 0usize;
        partial
            .warm_page_db_slices(&entries, |_| {
                partial_fetches += 1;
                Some(slab_bytes.clone())
            })
            .unwrap();
        assert!(
            partial_fetches > 0,
            "a run missing even one page must resolve: coverage must never \
             over-claim"
        );
        assert_eq!(
            partial.to_slice(&second_digest).unwrap().1,
            4096,
            "and the missing page must be recovered by that fetch"
        );

        // ARM 4: GEOMETRY DRIFT IS REFUSED BY THE FILTER, not repaired later.
        //
        // A page digest is BLAKE3 over the complete page, so equal digest means
        // equal length -- a row whose length disagrees with the item's page size
        // contradicts its own key and cannot be vouched for. It is discarded
        // under its own reason code, distinct from the ordinary case of a slab
        // the head no longer names.
        //
        // Found the hard way: an earlier version carried the drifted row and
        // relied on the re-hash to correct it, but `or_insert` defers to the
        // incumbent, so the guard fetched, re-hashed, and changed nothing
        // observable.
        let mut drifted_prior = DedupMap {
            rows: prior.rows.clone(),
            ..DedupMap::default()
        };
        for row in drifted_prior.rows.values_mut() {
            if let Some(slice) = row.slice.as_mut() {
                if slice.offset == 4096 {
                    slice.len = 2048;
                }
            }
        }
        let mut drifted = DedupMap::default();
        let report = drifted.carry_forward_head_slabs(&drifted_prior, &[slab.digest], 4096);
        assert_eq!(
            report.geometry_mismatch, 1,
            "a row whose length contradicts its own page digest must be refused \
             under its own reason code"
        );
        assert_eq!(
            report.not_in_head, 0,
            "and must NOT be attributed to the ordinary head-churn case: the \
             two counts mean different things and only one is a defect signal"
        );

        // ARM 5: and the refused row's page is recovered by the fetch that its
        // absence forces. Asserting on the LENGTH rather than the offset,
        // because the offset is a value a carried row already supplies -- an
        // earlier assertion on it passed whether the run was re-hashed or
        // skipped, which is the only distinction this arm draws.
        let mut drifted_fetches = 0usize;
        drifted
            .warm_page_db_slices(&entries, |_| {
                drifted_fetches += 1;
                Some(slab_bytes.clone())
            })
            .unwrap();
        assert!(
            drifted_fetches > 0,
            "the run whose row was refused must be fetched"
        );
        let repaired = drifted
            .rows
            .values()
            .find(|row| row.slice.as_ref().is_some_and(|slice| slice.offset == 4096))
            .and_then(|row| row.slice.as_ref())
            .map(|slice| slice.len);
        assert_eq!(
            repaired,
            Some(4096),
            "and the re-hash must record the true geometry, not the drifted one"
        );
    }

    fn region_entry(entry_id: &str, objects: Vec<ObjRef>, raw_len: u64) -> Entry {
        Entry {
            entry_id: entry_id.into(),
            adapter_version: 1,
            class: 2,
            capture_stamp: 1,
            cursor_authority: 0,
            items: vec![Item {
                path: "db".into(),
                kind: ItemKind::Db,
                mode: 0o644,
                raw_len,
                digest: [0xAA; 32],
                data: objects
                    .into_iter()
                    .map(|obj| DataRef::Whole { obj })
                    .collect(),
                symlink_target: String::new(),
            }],
        }
    }

    #[test]
    fn region_rebuild_uses_manifest_only_and_replaces_poisoned_rows() {
        let object = |id: u8, digest: u8, raw_len: u64| ObjRef {
            object_id: [id; 16],
            digest: [digest; 32],
            encoding_id: 1,
            key_epoch: 4,
            raw_len,
        };
        let poisoned = region_entry(
            "poison/db",
            vec![object(99, 7, 4096), object(98, 8, 2048)],
            6144,
        );
        let published = region_entry("mod/db", vec![object(1, 7, 4096), object(2, 8, 2048)], 6144);
        let mut map = DedupMap::default();
        map.warm_page_db_regions(&[poisoned]);
        assert!(map
            .region_rows
            .values()
            .any(|row| row.object.object_id == [99; 16]));
        assert!(map.region_geometry("poison/db").unwrap().is_some());

        // Rebuild accepts only ObjRefs named by the published head. The poison
        // uses an authentic matching region digest, so digest equality alone
        // would incorrectly keep it.
        let report = map.warm_page_db_regions(&[published]);
        assert_eq!(report.region_entries, 1);
        assert!(map
            .region_rows
            .values()
            .all(|row| row.object.object_id != [99; 16]));
        assert_eq!(
            map.region_row("mod/db", PAGE_DB_GEOMETRY_VERSION, 4096, 0)
                .unwrap()
                .object
                .object_id,
            [1; 16]
        );
        assert_eq!(
            map.region_geometry("mod/db").unwrap().unwrap(),
            RegionGeometry {
                geometry_version: PAGE_DB_GEOMETRY_VERSION,
                region_bytes: 4096,
                region_count: 2,
            }
        );

        let encoded = serde_json::to_vec(&map).unwrap();
        let decoded: DedupMap = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, map, "tuple-keyed region rows must persist exactly");
    }

    #[test]
    fn malformed_region_manifest_is_cold_instead_of_partially_reused() {
        let malformed = region_entry(
            "mod/db",
            vec![
                ObjRef {
                    object_id: [1; 16],
                    digest: [1; 32],
                    encoding_id: 1,
                    key_epoch: 0,
                    raw_len: 4096,
                },
                ObjRef {
                    object_id: [2; 16],
                    digest: [2; 32],
                    encoding_id: 1,
                    key_epoch: 0,
                    raw_len: 4097,
                },
            ],
            8193,
        );
        let mut map = DedupMap::default();
        let report = map.warm_page_db_regions(&[malformed]);
        assert_eq!(report.non_conforming_entries, 1);
        assert!(map.region_rows.is_empty());
        assert_eq!(
            map.region_geometry("mod/db"),
            Err(RegionColdReason::NonConforming)
        );
    }

    #[test]
    fn warm_from_entries_and_first_row_wins() {
        let obj = |fill: u8, epoch: u32| ObjRef {
            object_id: [fill; 16],
            digest: [7; 32],
            encoding_id: 1,
            key_epoch: epoch,
            raw_len: 10,
        };
        let entry = |o: ObjRef| Entry {
            entry_id: "e".into(),
            adapter_version: 1,
            class: 2,
            capture_stamp: 1,
            cursor_authority: 0,
            items: vec![Item {
                path: "p".into(),
                kind: ItemKind::File,
                mode: 0o644,
                raw_len: 10,
                digest: [7; 32],
                data: vec![DataRef::Whole { obj: o }],
                symlink_target: String::new(),
            }],
        };
        let mut m = DedupMap::default();
        m.warm_from_entries(&[entry(obj(1, 0))]);
        m.warm_from_entries(&[entry(obj(2, 1))]); // same digest, later walk
        let r = m.lookup(&[7; 32]).unwrap();
        assert_eq!(r.object_id, [1; 16], "existing row is stable");
        assert_eq!(m.to_objref(&[7; 32]).unwrap().digest, [7; 32]);
    }
}
