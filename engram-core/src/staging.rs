//! Local staging pipeline (capturing to staged): capture catalog entries,
//! seal payload objects, and commit a durable encrypted journal.
//!
//! Filetree and WholeDb items use content-defined chunks. PageDb contributes
//! a map tip and indirect map/slab support. Every mechanism shares the same ciphertext-only
//! object staging, fsync barrier, encrypted journal, and crash-resume contract.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::catalog::{CaptureMechanism, CapturePlan, EntryRoot};
use crate::chunker::Gear;
use crate::dedup::DedupMap;
use crate::envelope::{open, seal, Encoding, EnvelopeError, ObjectContext, ObjectType};
use crate::private_fs::hex;

#[cfg(test)]
#[path = "staging_config_home_tests.rs"]
mod config_home_tests;
#[path = "staging_faults.rs"]
mod faults;
#[path = "staging_walk.rs"]
mod filetree_walk;
#[path = "staging_journal.rs"]
mod journal_codec;
#[cfg(test)]
#[path = "staging_journal_tests.rs"]
mod journal_format_tests;
pub use faults::{RefuseSourceFaults, SourceFault, SourceFaults};
pub(crate) use filetree_walk::foreign_settings_paths;
use filetree_walk::{
    bounded_path_report, check_workspace_root_kind, declared_filetree_basename, filetree_item_path,
    filetree_source_root, is_engram_settings, non_regular_skip_reason, read_open_file,
    walk_files_pruning, FiletreeSource, SealRead,
};
pub use filetree_walk::{share_settings_exclusions, SettingsExclusions};
#[cfg(test)]
use filetree_walk::{walk_files, walk_files_with_handoff};

/// A filetree member's range inside a pack, or a legacy database slab range.
/// Current PageDb rows live in page maps and do not use this direct slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StagedSlice {
    pub offset: u64,
    pub len: u64,
}

/// One typed payload-object reference in the staged generation's closure.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ChunkRef {
    #[serde(default = "default_object_type", with = "staged_object_type")]
    pub object_type: ObjectType,
    pub object_id: [u8; 16],
    /// BLAKE3 of the complete chunk or slab plaintext.
    pub digest: [u8; 32],
    /// Plaintext length of the complete chunk or slab object.
    pub raw_len: u64,
    /// Encoding and epoch of the referenced object. Whole-chunk publication
    /// still resolves these through the dedup map; slices need them directly.
    #[serde(default = "default_encoding_id")]
    pub encoding_id: u8,
    #[serde(default)]
    pub key_epoch: u32,
    /// Present for filetree pack members and legacy PageDb slab runs.
    #[serde(default)]
    pub slice: Option<StagedSlice>,
    /// Sealed ciphertext length when known. A dedup hit inherits the length
    /// from the durable dedup map; old map rows leave it absent so accounting
    /// can report unknown instead of inventing a zero.
    #[serde(default)]
    pub wire_len: Option<u64>,
    /// BLAKE3 of the complete sealed object wire. New captures always set it;
    /// absent legacy rows are not admissible for v2 publication.
    #[serde(default)]
    pub wire_b3: Option<[u8; 32]>,
    /// True when this object's sealed ciphertext was written to the staging
    /// dir; false when a dedup-map hit names an already-published remote object.
    #[serde(default = "default_staged_locally")]
    pub staged_locally: bool,
}

fn default_object_type() -> ObjectType {
    ObjectType::Chunk
}

mod staged_object_type {
    use super::ObjectType;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &ObjectType, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(*value as u8)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ObjectType, D::Error> {
        ObjectType::from_u8(u8::deserialize(deserializer)?)
            .ok_or_else(|| serde::de::Error::custom("unknown staged object type"))
    }
}

fn default_encoding_id() -> u8 {
    Encoding::Zstd as u8
}

/// Serde default for `ChunkRef::staged_locally`: assume local. True is the
/// safe value — it makes the barrier fsync every payload object a journal references,
/// which is exactly right when the field carries no information.
fn default_staged_locally() -> bool {
    true
}

/// Logical local I/O performed while capturing one generation.
///
/// The counters are advanced from bytes the capture path already holds: source
/// item lengths, temporary database images, and sealed object lengths. Accounting
/// therefore adds no filesystem walk or metadata read to capture. They describe
/// bytes submitted to local reads and writes, not filesystem-specific physical
/// amplification such as copy-on-write or journal traffic.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CaptureCost {
    pub source_bytes_read: u64,
    pub local_bytes_written: u64,
}

impl CaptureCost {
    pub(crate) fn from_staged_items(items: &[StagedItem], temporary_bytes_written: u64) -> Self {
        let source_bytes_read = items
            .iter()
            .fold(0u64, |total, item| total.saturating_add(item.raw_len));
        let mut local_objects = std::collections::BTreeMap::new();
        for item in items {
            for reference in item.chunks.iter().chain(&item.closure_only) {
                if reference.staged_locally {
                    local_objects
                        .entry(reference.object_id)
                        .or_insert(reference.wire_len.unwrap_or(0));
                }
            }
        }
        let local_bytes_written = local_objects
            .values()
            .fold(temporary_bytes_written, |total, length| {
                total.saturating_add(*length)
            });
        Self {
            source_bytes_read,
            local_bytes_written,
        }
    }

    pub fn merge(&mut self, other: Self) {
        self.source_bytes_read = self
            .source_bytes_read
            .saturating_add(other.source_bytes_read);
        self.local_bytes_written = self
            .local_bytes_written
            .saturating_add(other.local_bytes_written);
    }
}

/// One captured file or database item awaiting manifest publication.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StagedItem {
    pub path: String,
    /// Source permission bits. Journals without this field decode as 0644,
    /// matching the mode that older capture versions put in their manifests.
    #[serde(default = "default_item_mode")]
    pub mode: u16,
    pub raw_len: u64,
    pub digest: [u8; 32],
    /// PageDb items publish as `ItemKind::Db`; absent means the legacy File kind.
    #[serde(default)]
    pub is_db: bool,
    /// Whole chunks for File/WholeDb, or only the map tip for PageDb.
    pub chunks: Vec<ChunkRef>,
    /// Indirect objects required by this item but not listed in the manifest.
    #[serde(default)]
    pub closure_only: Vec<ChunkRef>,
}

fn default_item_mode() -> u16 {
    0o644
}

pub(crate) fn captured_mode(metadata: &fs::Metadata) -> u16 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (metadata.permissions().mode() & 0o7777) as u16
    }
    #[cfg(not(unix))]
    {
        if metadata.is_dir() {
            0o755
        } else if metadata.permissions().readonly() {
            0o444
        } else {
            0o644
        }
    }
}

/// Enumerate the full generation support, including indirect PageDb objects.
pub fn entry_closure(items: &[StagedItem]) -> impl Iterator<Item = &ChunkRef> {
    items
        .iter()
        .flat_map(|item| item.chunks.iter().chain(&item.closure_only))
}

/// Reject older PageDb journals that lack typed indirect references: they cannot
/// enumerate all objects required for restoration and must be recaptured.
pub fn validate_page_db_closure(items: &[StagedItem]) -> Result<(), &'static str> {
    for item in items.iter().filter(|item| item.is_db) {
        if item.chunks.len() != 1
            || item.chunks[0].object_type != ObjectType::PageMap
            || item.chunks[0].slice.is_some()
            || (item.raw_len > 0
                && !item
                    .closure_only
                    .iter()
                    .any(|r| r.object_type == ObjectType::Slab))
        {
            return Err("publication_pagedb_closure_unavailable");
        }
    }
    Ok(())
}

/// Cloud head persisted with a publication plan so retries bind the same CAS.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StagedCommitRef {
    pub object_id: [u8; 16],
    pub commit_hash: [u8; 32],
    pub key_epoch: u32,
    pub encoding_id: u8,
}

/// Immutable cloud inputs chosen when the signed generation is built.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PublicationPlan {
    pub declaration: crate::client_ops::PublicationDeclaration,
    pub upload_ids: Vec<[u8; 16]>,
    pub pin_ids: Vec<[u8; 16]>,
    pub expected_head: Option<StagedCommitRef>,
}

/// Observable PageDb status for one entry under page-map capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PageDbStatus {
    pub page_count: u32,
    pub seq: u32,
    pub is_base: bool,
    #[serde(default)]
    pub slabs_written: usize,
    #[serde(default)]
    pub slabs_reused: usize,
    #[serde(default)]
    pub repacked_slabs: usize,
    /// Where the published head's map for this capture came from. `None` means
    /// no published head carried this entry, so the capture is a Base by design;
    /// journals written before this field existed also read as `None`.
    #[serde(default)]
    pub head_map_source: Option<HeadMapSource>,
    /// Objects this entry adds to the generation closure: every slab its map
    /// names plus every page-map object on its chain. Zero in journals written
    /// before the field existed.
    #[serde(default)]
    pub closure_objects: u64,
    /// The share of the generation closure this capture was given, and what
    /// cap escalation did to fit it. `None` when the capture ran without a
    /// share (and in journals written before the field existed).
    #[serde(default)]
    pub cap_escalation: Option<CapEscalationStatus>,
    /// Pages copied out of the database while its read transaction was held:
    /// every changed page, plus the unchanged pages of slabs chosen for
    /// repacking. A Base copies every page. Zero in journals written before
    /// the field existed.
    #[serde(default)]
    pub selected_pages: u32,
    /// How many runs of consecutive page numbers `selected_pages` forms.
    /// Zero in journals written before the field existed.
    #[serde(default)]
    pub selected_ranges: u32,
    /// Free leaf pages of the captured snapshot, which are backed up as zeros
    /// so data the module deleted does not reach the backup. Zero when the
    /// freelist did not add up and every page was copied as it is, and in
    /// journals written before the field existed.
    #[serde(default)]
    pub zeroed_pages: u32,
    /// Wall time the capture held the database's read transaction, from BEGIN
    /// through COMMIT. Zero in journals written before the field existed.
    #[serde(default)]
    pub read_transaction_hold: std::time::Duration,
    /// UTC wall-clock instant taken just before BEGIN, together with the
    /// hold timer. SQLite fixes the read snapshot on the transaction's first
    /// read, so this is a lower bound for the snapshot instant.
    #[serde(default)]
    pub read_began: Option<std::time::SystemTime>,
    /// UTC wall-clock instant taken right after COMMIT, together with the hold
    /// timer. Absent from older journals.
    #[serde(default)]
    pub read_ended: Option<std::time::SystemTime>,
    /// Slabs selected by the age rule after the liveness rule.
    #[serde(default)]
    pub age_repacked_slabs: usize,
    /// Whole days since the oldest still-dead slab slot was first observed in
    /// the newest head. Unknown ages (including older journals) are null.
    #[serde(default)]
    pub oldest_dead_page_version_age_days: Option<u64>,
}

/// What table exclusion did for one PageDb capture whose entry declares
/// `exclude_tables`: the b-trees it emptied in the backed-up image, and the
/// triggers that cross between excluded and kept tables.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PageDbExclusionStatus {
    /// The table names the catalog entry's `exclude_tables` lists, spelled as
    /// the descriptor spells them (`trees` holds what they resolved to).
    pub tables: Vec<String>,
    /// Every b-tree emptied: each table and every index on it, resolved from
    /// the captured snapshot's schema, in root-page order.
    pub trees: Vec<String>,
    /// Pages those b-trees held in the snapshot, roots included.
    pub tree_pages: u64,
    /// Freelist pages of the backed-up image, trunks included.
    pub free_pages: u64,
    /// Trunk pages of the rebuilt freelist.
    pub trunks: u64,
    /// One line per trigger that writes across the exclusion boundary. The
    /// image is valid whatever triggers say; what they mean after a restore
    /// (for example, a projection to rebuild on boot) is the module's call.
    pub warnings: Vec<String>,
}

/// What packing did for one filetree capture (`FILETREE_PACKING.md`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FiletreeStatus {
    /// Small files captured as a range of a parent-head pack, unread.
    pub members_reused: usize,
    /// Small files sealed into new packs: changed, new and moved ones.
    pub members_packed: usize,
    /// Of `members_packed`, unchanged files moved out of a repacked pack.
    pub members_moved: usize,
    /// New packs sealed by this capture.
    pub packs_written: usize,
    /// Parent-head packs this capture's items still name.
    pub packs_reused: usize,
    /// Parent-head packs rewritten by the repack rule or cap escalation.
    pub repacked_packs: usize,
    /// Whether cap escalation selected packs past the ordinary rule.
    pub escalated: bool,
    /// Files chunked because they exceed the pack member size.
    pub large_files: usize,
    /// `C`: the most packs full consolidation of this capture's small-file
    /// bytes can need, summed per temperature class.
    pub pack_bound: u64,
    /// Distinct objects this entry adds to the generation closure: packs plus
    /// large-file chunks.
    pub closure_objects: u64,
}

/// What cap escalation did for one PageDb capture, so its cost is visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CapEscalationStatus {
    /// Closure objects the capture was asked to fit.
    pub target: u64,
    /// Most it could take without leaving a later PageDb entry no room.
    pub limit: u64,
    /// Projected closure with only the ordinary `2C` repack rule.
    pub unescalated_closure: u64,
    /// Projected closure with the selection the capture used.
    pub projected_closure: u64,
    /// Whether the ordinary rules missed `target`, so escalation acted.
    pub fired: bool,
    /// Slabs repacked only because of escalation; zero when a Base alone fit.
    pub slabs_repacked: usize,
    /// Pages written into new slabs only because of escalation.
    pub pages_moved: usize,
}

/// Where a capture found the published head's page map it patched against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeadMapSource {
    /// The on-disk cache already held this head's map.
    Cache,
    /// Rebuilt from map objects still present in local staging.
    Staging,
    /// Rebuilt with at least one map object fetched from the cloud.
    Cloud,
}

impl HeadMapSource {
    pub fn as_str(self) -> &'static str {
        match self {
            HeadMapSource::Cache => "cache",
            HeadMapSource::Staging => "staging",
            HeadMapSource::Cloud => "cloud",
        }
    }
}

/// Supplies each PageDb entry's published head map to capture, and the
/// generation closure budget every budgeted entry (filetree packs and PageDb)
/// is captured under.
///
/// Capture asks once per PageDb entry, immediately before reading that entry,
/// so only one materialised map is held at a time. `Ok(None)` means the head
/// has no map for the entry (no published head yet, or a new entry) and a Base
/// is correct. An error refuses the capture: falling back to a Base would
/// silently re-upload the whole database.
pub trait PageDbHeadMaps {
    /// Durable death observations paired with the capture's millisecond clock.
    /// Without history, the current capture starts a new observation window.
    #[cfg(feature = "capture-db")]
    fn page_version_age(
        &mut self,
        _entry_id: &str,
    ) -> Result<PageDbAge, crate::capture_db::PageMapError> {
        Ok(PageDbAge {
            death_times: BTreeMap::new(),
            capture_time_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
        })
    }

    #[cfg(feature = "capture-db")]
    #[allow(clippy::type_complexity)]
    fn head_map(
        &mut self,
        entry_id: &str,
    ) -> Result<
        Option<(crate::capture_db::MaterializedPageMap, HeadMapSource)>,
        crate::capture_db::PageMapError,
    >;

    /// The share of the generation closure the next capture of `entry_id`
    /// must fit (cap escalation). `None`, the default, applies only the
    /// ordinary repack rule. For a filetree entry the share covers the whole
    /// entry; its packs get what its large-file chunks leave.
    fn closure_cap(&mut self, _entry_id: &str) -> Option<PageDbClosureCap> {
        None
    }

    fn nonempty_entry_cap(&mut self, entry_id: &str) -> Option<PageDbClosureCap> {
        self.closure_cap(entry_id)
    }

    /// Object IDs charged before this entry. Large-file chunks can share these IDs.
    fn charged_objects(&self) -> Option<&std::collections::HashSet<[u8; 16]>> {
        None
    }

    /// Charge only the additional objects after an entry has been captured.
    fn record_closure(
        &mut self,
        _entry_id: &str,
        _items: &[StagedItem],
    ) -> Result<(), GenerationClosureOverCap> {
        Ok(())
    }

    /// Called after the PageDb entry `entry_id` was captured, with the
    /// closure it took and its content minimum: the smallest closure the same
    /// pages could have had fully consolidated. The difference is the
    /// fragmentation the capture kept. Kept in memory only, never journaled.
    #[cfg(feature = "capture-db")]
    fn record_page_db_minimum(&mut self, _entry_id: &str, _closure: u64, _content_minimum: u64) {}
}

#[path = "staging_budget.rs"]
mod budget;
pub use budget::BudgetedHeadMaps;

/// Which of a plan's entries one capture pass walks.
///
/// A fleet capture uses [`FLEET_CAPTURE_PASSES`]: unbudgeted entries first,
/// ordinary filetrees next, PageDb entries after those, then filetrees marked
/// `after_databases`. The named sequence documents the late filetree guarantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapturePass {
    All,
    Unbudgeted,
    FiletreeOnly,
    PageDbOnly,
    AfterDatabasesFiletreeOnly,
}

/// The fleet's capture-pass order. Promise: an after_databases filetree
/// entry's capture starts after every WholeDb and PageDb entry of the
/// generation has finished reading its source.
/// Within each pass, a module's entries are captured serially in its catalog's
/// `entries` array order, never reordered by entry id: one entry's source walk
/// finishes before the next starts. The current directory-name order across
/// modules is not part of this promise.
pub const FLEET_CAPTURE_PASSES: [CapturePass; 4] = [
    CapturePass::Unbudgeted,
    CapturePass::FiletreeOnly,
    CapturePass::PageDbOnly,
    CapturePass::AfterDatabasesFiletreeOnly,
];

impl CapturePass {
    fn walks(self, entry: &crate::catalog::PlannedEntry) -> bool {
        match self {
            CapturePass::All => true,
            CapturePass::Unbudgeted => !matches!(
                entry.mechanism,
                CaptureMechanism::Filetree | CaptureMechanism::PageDb
            ),
            CapturePass::FiletreeOnly => {
                entry.mechanism == CaptureMechanism::Filetree && entry.capture.is_none()
            }
            CapturePass::PageDbOnly => entry.mechanism == CaptureMechanism::PageDb,
            CapturePass::AfterDatabasesFiletreeOnly => {
                entry.mechanism == CaptureMechanism::Filetree
                    && entry.capture == Some(crate::catalog::CaptureOrder::AfterDatabases)
            }
        }
    }
}

/// For captures with no published head: every PageDb entry is a Base.
pub struct NoPublishedHead;

/// Local observations used to plan one entry's age repack.
#[derive(Debug, Default)]
pub struct PageDbAge {
    pub death_times: BTreeMap<[u8; 16], u64>,
    pub capture_time_ms: u64,
}

/// Dead slots of a prospective head, persisted with the sealed staging journal
/// so publication retries update death times for exactly the captured image.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PageDbDeathState {
    pub capture_time_ms: u64,
    pub dead_slabs: std::collections::BTreeSet<[u8; 16]>,
}

#[cfg(feature = "capture-db")]
impl PageDbHeadMaps for NoPublishedHead {
    fn head_map(
        &mut self,
        _entry_id: &str,
    ) -> Result<
        Option<(crate::capture_db::MaterializedPageMap, HeadMapSource)>,
        crate::capture_db::PageMapError,
    > {
        Ok(None)
    }
}

#[cfg(not(feature = "capture-db"))]
impl PageDbHeadMaps for NoPublishedHead {}

/// The staging journal: the would-be commit body plus enough state to
/// resume. Serialized, then sealed under the Index role.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(from = "JournalRead")]
pub struct Journal {
    pub module_id: String,
    pub entries: BTreeMap<String, Vec<StagedItem>>,
    /// Every omission per exact declared entry id. Several causes can coexist
    /// in a single entry, so no later report may replace an earlier one.
    #[serde(default)]
    pub skip_reports: BTreeMap<String, Vec<(CaptureSkipCause, String)>>,
    /// Dedup decision and predecessor persisted with the staged generation.
    /// A resumed publication must reserve and CAS the same sets even after the
    /// local cache or cloud head has changed.
    #[serde(default)]
    pub publication: Option<PublicationPlan>,
    /// Latest run count per PageDb entry, retained for `backup.status` and for
    /// an explicit record when fragmentation forced a WholeDb fallback.
    #[serde(default)]
    pub page_db: BTreeMap<String, PageDbStatus>,
    #[serde(default)]
    pub page_db_deaths: BTreeMap<String, PageDbDeathState>,
    /// What table exclusion did, per PageDb entry that declares
    /// `exclude_tables`. Absent in journals written before table exclusion.
    #[serde(default)]
    pub page_db_exclusions: BTreeMap<String, PageDbExclusionStatus>,
    /// What packing did for each filetree entry. Absent in journals written
    /// before filetree packing.
    #[serde(default)]
    pub filetree: BTreeMap<String, FiletreeStatus>,
    /// Item paths, per entry, that couldn't be read by this capture.
    #[serde(skip)]
    pub unreadable_items: BTreeMap<String, Vec<String>>,
    /// When the data of each entry taken over from an earlier backup was read,
    /// in Unix microseconds. An entry that isn't named here was read by this
    /// capture. Never written to the journal file, whose older readers refuse a
    /// field they don't know: the signed root of the backup has the same times.
    #[serde(skip)]
    pub carried_read_at: BTreeMap<String, u64>,
    /// Capture I/O derived without additional reads. Legacy journals predate the
    /// gauge and default to zero, but only a live capture copies this value into
    /// the attempt latch, so an old journal is never presented as a measurement.
    #[serde(default)]
    pub capture_cost: CaptureCost,
    /// Set only when every object is sealed and fsynced — the staged barrier.
    /// An unset flag on resume means capture crashed before the barrier:
    /// discard the directory and restart rather than trusting partial staging.
    pub complete: bool,
}

/// Size of the authenticated journal body and sealed envelope, excluding the
/// local frame's tag and object id. Measured from committed bytes, not estimates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalSizes {
    pub plaintext_bytes: u64,
    pub sealed_bytes: u64,
}

/// Read-only compatibility for already staged JSON journals. Legacy omission
/// maps are folded into skip reports; replacement journals never write them.
#[derive(serde::Deserialize)]
struct JournalRead {
    module_id: String,
    entries: BTreeMap<String, Vec<StagedItem>>,
    #[serde(default)]
    skip_reports: BTreeMap<String, Vec<(CaptureSkipCause, String)>>,
    #[serde(default)]
    skipped: BTreeMap<String, String>,
    #[serde(default)]
    skip_causes: BTreeMap<String, CaptureSkipCause>,
    #[serde(default)]
    publication: Option<PublicationPlan>,
    #[serde(default)]
    page_db: BTreeMap<String, PageDbStatus>,
    #[serde(default)]
    page_db_deaths: BTreeMap<String, PageDbDeathState>,
    #[serde(default)]
    page_db_exclusions: BTreeMap<String, PageDbExclusionStatus>,
    #[serde(default)]
    filetree: BTreeMap<String, FiletreeStatus>,
    #[serde(default)]
    capture_cost: CaptureCost,
    complete: bool,
}

impl From<JournalRead> for Journal {
    fn from(mut read: JournalRead) -> Self {
        for (entry_id, reason) in read.skipped {
            let cause = read
                .skip_causes
                .remove(&entry_id)
                .unwrap_or(CaptureSkipCause::LegacyUnspecified);
            read.skip_reports
                .entry(entry_id)
                .or_default()
                .push((cause, reason));
        }
        Self {
            module_id: read.module_id,
            entries: read.entries,
            skip_reports: read.skip_reports,
            publication: read.publication,
            page_db: read.page_db,
            page_db_deaths: read.page_db_deaths,
            page_db_exclusions: read.page_db_exclusions,
            filetree: read.filetree,
            unreadable_items: BTreeMap::new(),
            carried_read_at: BTreeMap::new(),
            capture_cost: read.capture_cost,
            complete: read.complete,
        }
    }
}

/// The mechanically distinct code path that emitted a capture skip.
///
/// These names describe what happened, not how a later coverage policy should
/// classify severity. New causes are added only with a real emitting path and a
/// test; reserving causes no writer can emit would create an untestable contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureSkipCause {
    /// Read-only legacy journal data predating typed causes. Never infer a
    /// cause from prose, since doing so would manufacture coverage evidence.
    LegacyUnspecified,
    ExcludedRootSymlink,
    ExcludedPathAbsent,
    NonPortablePathPruned,
    NonRegularFilesystemEntry,
    UnrepresentableItemPath,
    UnimplementedMechanism,
    WorkspaceUnavailable,
    WorkspaceUnreadable,
    WorkspaceSymlink,
    WorkspaceInvalidName,
    WorkspaceRootKindChanged,
    FiletreeOpenRefused,
    PlainFileOverLimit,
    /// This computer has no CortexKit settings folder to back up.
    SettingsSourceAbsent,
    /// A PageDb entry's `exclude_tables` could not be masked in the captured
    /// snapshot (a kept table's foreign key into an excluded one, a virtual,
    /// internal or unknown table, auto_vacuum, reserved page bytes in use, or
    /// b-trees that do not add up). The entry was not captured, rather than
    /// backed up with rows the module declared must never be backed up.
    PageDbExclusionRefused,
    /// Files in a folder a person fills that this account can't read. The rest
    /// of the folder was captured.
    FileUnreadable,
}

/// How long capture waits for a writer to get out of the way — an owner
/// granting a quiesce hold, or a whole-db source that is busy — before it
/// treats the wait as a refusal. One constant for both so the two "wait for
/// the writer" bounds cannot drift apart.
pub const CAPTURE_HOLD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// Outcome of asking an entry's owner to pause writes for one capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldOutcome {
    /// Writes are paused until `release(hold_id)` or the owner's own expiry.
    Held { hold_id: String },
    /// The owner would not (or could not, in time) pause. The reason is the
    /// owner's own text, or engram's name for a transport failure.
    Refused { reason: String },
}

/// The owner side of `writer_interaction: quiesce-required`.
///
/// Capture cannot know how a module pauses its writer, and reading another
/// module's lock files would answer only "was it quiet when I looked", never
/// "was it quiet while I copied". So the entry's OWNER holds the pause, over
/// the fleet control plane, for the whole walk: `hold` immediately before the
/// entry is read, `release` after it, success or failure. Core takes the
/// contract as a trait so tests can script refusals and late replies; the
/// module supplies the implementation that speaks to the owner.
pub trait CaptureHold {
    /// Ask `module_id` to pause writes under `entry_id` for the capture
    /// identified by `capture_id` (the publication id, hex — the generation's
    /// sequence is not allocated until after the walk, so the publication id
    /// is the only identity a hold can be joined to). Must return within
    /// `deadline`; an implementation that cannot bound the owner's reply must
    /// report `Refused` itself rather than blocking.
    fn hold(
        &mut self,
        module_id: &str,
        entry_id: &str,
        capture_id: &str,
        deadline: std::time::Duration,
    ) -> HoldOutcome;
    /// Release a hold. A failed release is logged by the implementation and
    /// never fails the generation: a leaked hold is the owner's to expire.
    fn release(&mut self, module_id: &str, hold_id: &str);
}

/// The default for callers whose plans carry no quiesce-required entries.
/// Refuses every hold, so a plan that DOES carry one fails loudly rather than
/// being captured live under a declaration nobody honoured.
pub struct NoCaptureHold;

impl CaptureHold for NoCaptureHold {
    fn hold(&mut self, _: &str, _: &str, _: &str, _: std::time::Duration) -> HoldOutcome {
        HoldOutcome::Refused {
            reason: "no capture-hold implementation is wired for this capture".into(),
        }
    }
    fn release(&mut self, _: &str, _: &str) {}
}

/// Who answers capture holds for this walk, and the identity the holds are
/// joined to (the publication id, hex).
pub struct CaptureHoldContext<'h> {
    pub hold: &'h mut dyn CaptureHold,
    pub capture_id: &'h str,
}

impl Journal {
    fn record_skip(&mut self, entry_id: String, cause: CaptureSkipCause, reason: String) {
        self.skip_reports
            .entry(entry_id)
            .or_default()
            .push((cause, reason));
    }
}

pub struct Staging<'a> {
    pub bmk: &'a [u8; 32],
    /// The original backup master key derives content-defined chunk boundaries;
    /// keep it stable even when `bmk`, the object-sealing key, rotates.
    pub chunker_bmk_epoch0: &'a [u8; 32],
    pub account_id: [u8; 16],
    pub keyset_id: [u8; 16],
    pub key_epoch: u32,
    pub dir: PathBuf,
}

/// Filesystem bases used to resolve a catalog entry's typed root.
#[derive(Debug, Clone, Copy)]
pub struct CaptureRoots<'a> {
    data: &'a Path,
    config_home: Option<&'a Path>,
    workspaces: &'a [PathBuf],
}

// The generation closure limit, projection and typed refusal live in
// `reference_budget` (compiled without the client feature, since the worker
// renders the same projection); re-exported here for the capture path.
pub use crate::reference_budget::{
    generation_closure_over_cap, generation_closure_within, ClosureConsumer,
    GenerationClosureOverCap, GenerationClosureProjection, PageDbClosureBudget, PageDbClosureCap,
    PageDbClosureNeed, GENERATION_CLOSURE_LIMIT, GENERATION_CLOSURE_TOP_CONSUMERS,
};

/// What the closure budget may assume about a PageDb entry of `pages` pages
/// of `page_bytes` before it is captured.
///
/// - The floor is a map root plus, when there is any page, one slab: no
///   capture of the entry can add less, whatever its content.
/// - The estimate approximates the entry's content minimum as the last capture
///   saw it: all zeroed pages share one slot, so the slabs hold the pages that
///   were not zeroed plus that one slot, under a Base map of every page, whose
///   object count is itself an estimate. The zeroed count drifts between
///   snapshots (SQLite reuses free pages without growing the file) and
///   duplicate non-zero pages are not counted, so this is a guess, not a
///   bound. With no earlier status for the entry (a new or renamed entry) the
///   estimate is the geometric closure, one slot per page.
/// - The weight is the estimate's slab count.
#[cfg(feature = "capture-db")]
pub fn page_db_closure_need(
    pages: u64,
    page_bytes: u32,
    previous: Option<&PageDbStatus>,
) -> PageDbClosureNeed {
    let slab_pages = crate::capture_db::slab_pages_for(page_bytes as usize) as u64;
    let content_pages = match previous {
        Some(status) if status.zeroed_pages > 0 => {
            let zeroed = u64::from(status.zeroed_pages);
            pages.saturating_sub(zeroed) + 1
        }
        _ => pages,
    };
    let slabs = content_pages.div_ceil(slab_pages);
    PageDbClosureNeed {
        floor: 1 + u64::from(pages > 0),
        estimate: slabs + 1 + crate::capture_db::page_map_objects_estimate(pages),
        weight: slabs,
    }
}

/// The smallest closure the pages `capture` read could have had: one slot per
/// distinct page digest under a Base map of every page. The page size is not
/// in the capture status, but the staged item's length is exactly page count
/// times page size.
#[cfg(feature = "capture-db")]
fn captured_content_minimum(entry_id: &str, capture: &crate::capture_db::PageDbCapture) -> u64 {
    let page_count = u64::from(capture.status.page_count);
    let page_bytes = capture
        .items
        .first()
        .and_then(|item| item.raw_len.checked_div(page_count))
        .unwrap_or(0) as u32;
    crate::capture_db::page_db_content_minimum(entry_id, &capture.page_digests, page_bytes)
}

impl<'a> CaptureRoots<'a> {
    pub fn new(data: &'a Path, config_home: Option<&'a Path>) -> Self {
        Self {
            data,
            config_home,
            workspaces: &[],
        }
    }

    pub fn with_workspaces(mut self, workspaces: &'a [PathBuf]) -> Self {
        self.workspaces = workspaces;
        self
    }

    /// Build a resolver for plans that use only the default data root.
    /// A config-home entry never falls back to data.
    pub fn data(data: &'a Path) -> Self {
        Self::new(data, None)
    }

    pub fn resolve(self, root: EntryRoot) -> Result<&'a Path, StageError> {
        match root {
            EntryRoot::Data => Ok(self.data),
            EntryRoot::ConfigHome => self.config_home.ok_or(StageError::RootUnavailable(root)),
            EntryRoot::Workspace(index) => self
                .workspaces
                .get(index)
                .map(PathBuf::as_path)
                .ok_or(StageError::RootUnavailable(root)),
        }
    }

    /// Every required portable entry whose source is absent, by entry id and path.
    /// A stat per entry, no walk: this is the cheap preflight that lets a
    /// caller set an absent entry aside (fleet capture) or refuse the run
    /// (an explicit single-descriptor capture) before creating a staging
    /// directory, rather than after another entry has already staged gigabytes.
    /// A source that exists but can't be looked at isn't absent: reading it
    /// reports the fault.
    pub fn absent_portable_sources(
        self,
        plan: &CapturePlan,
    ) -> Result<Vec<(String, PathBuf)>, StageError> {
        let mut absent = Vec::new();
        for entry in &plan.include {
            // The settings folder and checkout-local documents are additive.
            // Filetree capture reports their absence without refusing the fleet.
            if matches!(entry.root, EntryRoot::Workspace(_)) || is_engram_settings(plan, entry) {
                continue;
            }
            let path = self.resolve(entry.root)?.join(&entry.rel_path);
            if fs::symlink_metadata(&path)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            {
                absent.push((entry.entry_id.clone(), path));
            }
        }
        Ok(absent)
    }

    /// Every PageDb entry that declares `exclude_tables`, checked against its
    /// live database read-only exactly as capture will mask it: the plan from
    /// the database's current schema and a walk of every b-tree it would
    /// empty. Entries whose source is absent are left out (the absence is its
    /// own finding). For the catalog pre-flight; capture repeats the check
    /// inside its own read transaction.
    #[cfg(feature = "capture-db")]
    pub fn page_db_exclusion_checks(
        self,
        plan: &CapturePlan,
    ) -> Vec<(
        String,
        Vec<String>,
        Result<crate::page_exclude::MaskedExclusion, crate::capture_db::DbCaptureError>,
    )> {
        let mut checks = Vec::new();
        for entry in plan.include.iter().filter(|entry| {
            entry.mechanism == CaptureMechanism::PageDb && !entry.exclude_tables.is_empty()
        }) {
            let path = match self.resolve(entry.root) {
                Ok(base) => base.join(&entry.rel_path),
                Err(error) => {
                    checks.push((
                        entry.entry_id.clone(),
                        entry.exclude_tables.clone(),
                        Err(crate::capture_db::DbCaptureError::Stage(error)),
                    ));
                    continue;
                }
            };
            if fs::symlink_metadata(&path).is_err() {
                continue;
            }
            checks.push((
                entry.entry_id.clone(),
                entry.exclude_tables.clone(),
                crate::capture_db::check_page_db_exclusion(&path, &entry.exclude_tables),
            ));
        }
        checks
    }

    /// Every PageDb entry's floor, estimate and weight for a
    /// [`PageDbClosureBudget`] ([`page_db_closure_need`]), from the database's
    /// current page count and page size and from the entry's status in the
    /// generation this capture builds on (`previous`, by entry id). Two
    /// pragmas per database and no page reads.
    #[cfg(feature = "capture-db")]
    pub fn page_db_closure_needs(
        self,
        plan: &CapturePlan,
        previous: &BTreeMap<String, PageDbStatus>,
    ) -> Result<BTreeMap<String, PageDbClosureNeed>, StageError> {
        let mut needs = BTreeMap::new();
        for entry in plan
            .include
            .iter()
            .filter(|entry| entry.mechanism == CaptureMechanism::PageDb)
        {
            needs.insert(entry.entry_id.clone(), self.page_db_need(entry, previous)?);
        }
        Ok(needs)
    }

    /// Every filetree entry's need for a [`PageDbClosureBudget`]. The estimate
    /// and weight are `C`, the most packs full consolidation of its small
    /// files can need, summed per temperature class (`FILETREE_PACKING.md`).
    /// The floor is zero: its files may all be gone by the time it is walked.
    /// A stat walk, no reads:
    /// the later capture walks again because sources can change after admission;
    /// caching this inventory would omit files created between those moments.
    /// the reserve depends only on the members' sizes and modification times.
    /// Large-file chunks are not estimated; they are charged exactly as each
    /// entry is captured.
    pub fn filetree_pack_reserves(
        self,
        plan: &CapturePlan,
    ) -> Result<BTreeMap<String, PageDbClosureNeed>, StageError> {
        let now = std::time::SystemTime::now();
        let mut reserves = BTreeMap::new();
        for entry in plan
            .include
            .iter()
            .filter(|entry| entry.mechanism == CaptureMechanism::Filetree)
        {
            reserves.insert(
                entry.entry_id.clone(),
                self.filetree_need(plan, entry, now)?,
            );
        }
        Ok(reserves)
    }

    /// Missing paths deliberately excluded from capture. Unlike a missing
    /// portable source, these are reported as skips rather than refusals.
    pub fn absent_excluded_sources(
        self,
        plan: &CapturePlan,
    ) -> Result<Vec<(String, PathBuf)>, StageError> {
        let mut absent = Vec::new();
        for entry in plan
            .excluded_filetrees
            .iter()
            .filter(|entry| entry.class == crate::catalog::Class::Excluded)
        {
            let base = match self.resolve(entry.root) {
                Ok(base) => base,
                Err(StageError::RootUnavailable(_)) => {
                    absent.push((entry.entry_id.clone(), entry.rel_path.clone()));
                    continue;
                }
                Err(error) => return Err(error),
            };
            let path = base.join(&entry.rel_path);
            match fs::symlink_metadata(&path) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    absent.push((entry.entry_id.clone(), path));
                }
                // Nobody wants this path's data, so it doesn't matter that it
                // can't be looked at.
                Err(_) => {}
            }
        }
        Ok(absent)
    }
}

#[derive(Debug)]
pub enum StageError {
    #[cfg(feature = "capture-db")]
    DbCapture {
        entry_id: String,
        error: Box<crate::capture_db::DbCaptureError>,
    },
    Io(std::io::Error),
    /// A filetree source read/stat failed, distinct from staging-output I/O.
    FiletreeSourceIo {
        path: PathBuf,
        error: std::io::Error,
    },
    Envelope(EnvelopeError),
    /// A portable filetree's capture path contains a symlink component.
    SymlinkRoot(PathBuf),
    WorkspaceRootKindChanged {
        path: PathBuf,
        expected: &'static str,
    },
    /// A captured file's path cannot be represented as a relative path accepted by restore.
    InvalidItemPath(PathBuf),
    /// Two captured files would name the same path on a supported restore filesystem.
    ItemPathCollision {
        entry_id: String,
        first: String,
        second: String,
    },
    /// The catalog selected a typed root that the caller could not resolve.
    RootUnavailable(EntryRoot),
    /// The owner of a quiesce-required entry would not pause its writer.
    HoldRefused {
        entry_id: String,
        module_id: String,
        reason: String,
    },
    /// Journal missing or its `complete` flag unset — partial staging.
    Incomplete,
    GenerationClosureOverCap(GenerationClosureOverCap),
    PublicationClosureUnavailable(&'static str),
    #[cfg(feature = "capture-db")]
    PageMap(crate::capture_db::PageMapError),
    /// The published head's map for a PageDb entry could not be materialised
    /// (a missing map object, a broken chain). The capture is refused rather
    /// than taken as a Base, which would re-upload the whole database.
    #[cfg(feature = "capture-db")]
    HeadPageMapUnavailable {
        entry_id: String,
        error: crate::capture_db::PageMapError,
    },
}

impl StageError {
    fn settings_absence(&self) -> Option<String> {
        match self {
            Self::RootUnavailable(EntryRoot::ConfigHome) => {
                Some("the CortexKit config home could not be resolved".into())
            }
            Self::FiletreeSourceIo { path, error }
                if error.kind() == std::io::ErrorKind::NotFound =>
            {
                Some(format!(
                    "CortexKit settings folder '{}' is absent",
                    path.display()
                ))
            }
            _ => None,
        }
    }

    /// A module's failed source read reaches the caller of an explicit capture
    /// as the plain I/O error.
    fn without_path(self) -> Self {
        match self {
            Self::FiletreeSourceIo { error, .. } => Self::Io(error),
            other => other,
        }
    }

    fn at_source(self, path: &Path) -> Self {
        match self {
            Self::Io(error) => Self::FiletreeSourceIo {
                path: path.to_path_buf(),
                error,
            },
            other => other,
        }
    }

    fn workspace_skip(&self) -> Option<(CaptureSkipCause, String)> {
        let cause = match self {
            Self::FiletreeSourceIo { error, .. }
                if error.kind() == std::io::ErrorKind::NotFound =>
            {
                CaptureSkipCause::WorkspaceUnavailable
            }
            Self::FiletreeSourceIo { .. } if self.is_source_fault() => {
                CaptureSkipCause::WorkspaceUnreadable
            }
            Self::SymlinkRoot(_) => CaptureSkipCause::WorkspaceSymlink,
            Self::WorkspaceRootKindChanged { .. } => CaptureSkipCause::WorkspaceRootKindChanged,
            Self::InvalidItemPath(_) | Self::ItemPathCollision { .. } => {
                CaptureSkipCause::WorkspaceInvalidName
            }
            _ => return None,
        };
        Some((cause, format!("workspace source skipped: {self:?}")))
    }
}

impl From<std::io::Error> for StageError {
    fn from(e: std::io::Error) -> Self {
        StageError::Io(e)
    }
}
impl From<EnvelopeError> for StageError {
    fn from(e: EnvelopeError) -> Self {
        StageError::Envelope(e)
    }
}
impl From<GenerationClosureOverCap> for StageError {
    fn from(e: GenerationClosureOverCap) -> Self {
        StageError::GenerationClosureOverCap(e)
    }
}
#[cfg(feature = "capture-db")]
impl From<crate::capture_db::PageMapError> for StageError {
    fn from(e: crate::capture_db::PageMapError) -> Self {
        StageError::PageMap(e)
    }
}

impl Staging<'_> {
    fn ctx(&self, object_id: [u8; 16], object_type: ObjectType) -> ObjectContext {
        ObjectContext {
            account_id: self.account_id,
            keyset_id: self.keyset_id,
            object_id,
            object_type,
            key_epoch: self.key_epoch,
            encoding: Encoding::Zstd,
        }
    }

    /// Seal payloads through one identity, ciphertext and local-write path.
    /// Callers supply a digest they already computed, avoiding a second full
    /// hash after the chunk dedup lookup.
    fn seal_payload(
        &self,
        plaintext: &[u8],
        digest: [u8; 32],
        object_type: ObjectType,
        encoding: Encoding,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
    ) -> Result<crate::commit::ObjRef, StageError> {
        let object_id = mint_object_id();
        let wire = seal(
            self.bmk,
            &ObjectContext {
                encoding,
                ..self.ctx(object_id, object_type)
            },
            &fresh_nonce(),
            plaintext,
        )?;
        let wire_b3 = *blake3::hash(&wire).as_bytes();
        let wire_len = wire.len() as u64;
        let mut file = crate::private_fs::create_file(self.dir.join(hex(&object_id)))?;
        file.write_all(&wire)?;
        Ok(crate::commit::ObjRef {
            object_id,
            digest,
            encoding_id: encoding as u8,
            key_epoch: self.key_epoch,
            raw_len: plaintext.len() as u64,
            wire_len,
            wire_b3,
        })
    }

    /// Seal one slab: page-db pages or filetree pack members, concatenated.
    /// Both kinds share the object type, key derivation and digest rule, so a
    /// `DataRef::Slice` (which carries no object type) opens either.
    pub(crate) fn seal_slab(
        &self,
        plaintext: &[u8],
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
    ) -> Result<crate::commit::ObjRef, StageError> {
        #[cfg(feature = "capture-db")]
        let encoding = crate::capture_db::slab_encoding();
        #[cfg(not(feature = "capture-db"))]
        let encoding = Encoding::Zstd;
        self.seal_payload(
            plaintext,
            *blake3::hash(plaintext).as_bytes(),
            ObjectType::Slab,
            encoding,
            mint_object_id,
        )
    }

    #[cfg(feature = "capture-db")]
    pub(crate) fn seal_pagemap(
        &self,
        plaintext: &[u8],
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
    ) -> Result<crate::commit::ObjRef, StageError> {
        if plaintext.len() > crate::capture_db::PAGE_MAP_CHUNK_PLAINTEXT_BUDGET {
            return Err(StageError::PageMap(
                crate::capture_db::PageMapError::InternalSizeBound(
                    "writer exceeded planned plaintext budget".into(),
                ),
            ));
        }
        self.seal_payload(
            plaintext,
            *blake3::hash(plaintext).as_bytes(),
            ObjectType::PageMap,
            Encoding::Raw,
            mint_object_id,
        )
    }

    /// CAPTURING: resolve each entry's typed root, then walk, chunk, and seal it.
    /// The caller must finish the generation with `write_journal`, which runs the
    /// shared durability barrier before making the journal resumable.
    pub fn capture_filetrees_uncommitted(
        &self,
        plan: &CapturePlan,
        roots: CaptureRoots<'_>,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
    ) -> Result<Journal, StageError> {
        self.capture_filetrees_uncommitted_with_holds(
            plan,
            roots,
            mint_object_id,
            dedup,
            CaptureHoldContext {
                hold: &mut NoCaptureHold,
                capture_id: "",
            },
            &mut NoPublishedHead,
        )
    }

    /// Capture with owner holds and the published head's page maps. A caller
    /// that has a published head MUST supply its maps through `head_maps`;
    /// `NoPublishedHead` makes every PageDb entry a full Base.
    pub fn capture_filetrees_uncommitted_with_holds(
        &self,
        plan: &CapturePlan,
        roots: CaptureRoots<'_>,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
        holds: CaptureHoldContext<'_>,
        head_maps: &mut dyn PageDbHeadMaps,
    ) -> Result<Journal, StageError> {
        self.capture_pass_uncommitted(
            plan,
            roots,
            mint_object_id,
            dedup,
            holds,
            head_maps,
            CapturePass::All,
        )
    }

    /// [`Staging::capture_filetrees_uncommitted_with_holds`] over only the
    /// entries `pass` walks. Skips of excluded paths are reported only by the
    /// `All` and `Unbudgeted` passes, so a multi-pass capture reports them once.
    #[allow(clippy::too_many_arguments)]
    pub fn capture_pass_uncommitted(
        &self,
        plan: &CapturePlan,
        roots: CaptureRoots<'_>,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
        holds: CaptureHoldContext<'_>,
        head_maps: &mut dyn PageDbHeadMaps,
        pass: CapturePass,
    ) -> Result<Journal, StageError> {
        let faults = &mut RefuseSourceFaults;
        self.capture_pass_with_faults(
            plan,
            roots,
            mint_object_id,
            dedup,
            holds,
            head_maps,
            pass,
            faults,
        )
    }

    /// [`Staging::capture_pass_uncommitted`], with `faults` deciding about an
    /// entry whose own source can't be read. What it returns stands in for the
    /// entry in the journal and is charged to the closure budget like a
    /// capture of it.
    #[allow(clippy::too_many_arguments)]
    pub fn capture_pass_with_faults(
        &self,
        plan: &CapturePlan,
        roots: CaptureRoots<'_>,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
        holds: CaptureHoldContext<'_>,
        head_maps: &mut dyn PageDbHeadMaps,
        pass: CapturePass,
        faults: &mut dyn SourceFaults,
    ) -> Result<Journal, StageError> {
        let CaptureHoldContext { hold, capture_id } = holds;
        crate::private_fs::create_dir_all(&self.dir)?;
        let gear = Gear::derive(self.chunker_bmk_epoch0);
        let mut journal = Journal {
            module_id: plan.module_id.clone(),
            ..Default::default()
        };
        if matches!(pass, CapturePass::All | CapturePass::Unbudgeted) {
            Self::record_excluded_skips(plan, roots, &mut journal)?;
        }

        // Filtering preserves catalog declaration order. Keep each source walk
        // synchronous so it finishes before the next entry in this pass starts.
        for entry in plan.include.iter().filter(|entry| pass.walks(entry)) {
            let is_settings = is_engram_settings(plan, entry);
            // A quiesce-required entry is read only inside an owner-granted
            // hold: taken here, immediately before the walk, and released after
            // it on every exit. Every entry in `include` is portable (device-
            // local and rebuild entries never reach capture), and a portable
            // entry is a completeness promise, so a refused hold is a fault of
            // the entry's source and never a silent omission.
            let held =
                if entry.writer_interaction == crate::catalog::WriterInteraction::QuiesceRequired {
                    match hold.hold(
                        &plan.module_id,
                        &entry.entry_id,
                        capture_id,
                        CAPTURE_HOLD_DEADLINE,
                    ) {
                        HoldOutcome::Held { hold_id } => Ok(Some(hold_id)),
                        HoldOutcome::Refused { reason } => Err(StageError::HoldRefused {
                            entry_id: entry.entry_id.clone(),
                            module_id: plan.module_id.clone(),
                            reason,
                        }),
                    }
                } else {
                    Ok(None)
                };
            let walked = held.and_then(|held| {
                let walked = self.capture_one_entry(
                    entry,
                    roots,
                    mint_object_id,
                    dedup,
                    &gear,
                    &mut journal,
                    head_maps,
                    plan,
                );
                if let Some(hold_id) = held {
                    hold.release(&plan.module_id, &hold_id);
                }
                walked
            });
            if let Some(reason) = walked
                .as_ref()
                .err()
                .filter(|_| is_settings)
                .and_then(StageError::settings_absence)
            {
                journal.record_skip(
                    entry.entry_id.clone(),
                    CaptureSkipCause::SettingsSourceAbsent,
                    reason,
                );
                head_maps
                    .record_closure(&entry.entry_id, &[])
                    .map_err(StageError::GenerationClosureOverCap)?;
                continue;
            }
            match walked {
                Err(error) if matches!(entry.root, EntryRoot::Workspace(_)) => {
                    if let Some((cause, reason)) = error.workspace_skip() {
                        journal.record_skip(entry.entry_id.clone(), cause, reason);
                        head_maps
                            .record_closure(&entry.entry_id, &[])
                            .map_err(StageError::GenerationClosureOverCap)?;
                    } else {
                        return Err(error);
                    }
                }
                Err(error) if error.is_source_fault() => {
                    let fault = SourceFault {
                        module_id: plan.module_id.clone(),
                        entry_id: entry.entry_id.clone(),
                        error,
                    };
                    let copy = faults.set_aside(fault).map_err(StageError::without_path)?;
                    // What the walk noted belongs to a capture that isn't used.
                    journal.skip_reports.remove(&entry.entry_id);
                    head_maps
                        .record_closure(&entry.entry_id, copy.as_deref().unwrap_or_default())
                        .map_err(StageError::GenerationClosureOverCap)?;
                    if let Some(items) = copy {
                        journal.entries.insert(entry.entry_id.clone(), items);
                    }
                }
                other => other.map_err(StageError::without_path)?,
            }
        }
        Ok(journal)
    }

    /// Report, as visible skips, excluded paths that are absent and excluded
    /// filetree roots that are symlinks.
    fn record_excluded_skips(
        plan: &CapturePlan,
        roots: CaptureRoots<'_>,
        journal: &mut Journal,
    ) -> Result<(), StageError> {
        for (entry_id, path) in roots.absent_excluded_sources(plan)? {
            journal.record_skip(
                entry_id,
                CaptureSkipCause::ExcludedPathAbsent,
                format!("excluded path '{}' is absent", path.display()),
            );
        }

        // Excluded filetrees are never walked, but a symlink at their declared
        // root is still an observable skip rather than an unexplained omission.
        for entry in &plan.excluded_filetrees {
            if entry.mechanism != Some(crate::catalog::CaptureMechanism::Filetree) {
                continue;
            }
            let Ok(base) = roots.resolve(entry.root) else {
                continue;
            };
            let root = base.join(&entry.rel_path);
            if fs::symlink_metadata(&root).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
                let class = match entry.class {
                    crate::catalog::Class::DeviceLocal => "device-local",
                    crate::catalog::Class::Rebuild => "rebuild",
                    crate::catalog::Class::Excluded => "excluded",
                    crate::catalog::Class::Portable => "excluded portable",
                };
                journal.record_skip(
                    entry.entry_id.clone(),
                    CaptureSkipCause::ExcludedRootSymlink,
                    format!(
                        "{class} filetree root '{}' is a symlink and was not followed",
                        root.display()
                    ),
                );
            }
        }
        Ok(())
    }

    /// Walk, chunk and seal ONE planned entry into `journal`. Split out so the
    /// hold/release bracket around it has exactly one body to wrap.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(not(feature = "capture-db"), allow(unused_variables))]
    fn capture_one_entry(
        &self,
        entry: &crate::catalog::PlannedEntry,
        roots: CaptureRoots<'_>,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
        gear: &Gear,
        journal: &mut Journal,
        head_maps: &mut dyn PageDbHeadMaps,
        plan: &CapturePlan,
    ) -> Result<(), StageError> {
        {
            match entry.mechanism {
                CaptureMechanism::Filetree => {
                    let declared_basename = declared_filetree_basename(entry)?;
                    let base = roots.resolve(entry.root)?;
                    let root = filetree_source_root(base, &entry.rel_path)?;
                    let is_settings = is_engram_settings(plan, entry);
                    let prunes = roots.filetree_prunes(plan, &root);
                    let report_links = is_settings || matches!(entry.root, EntryRoot::Workspace(_));
                    let expected_file = crate::repo_backup::root_is_file(&entry.entry_id);
                    let mut source = FiletreeSource::open(base)
                        .map_err(|error| StageError::Io(error).at_source(base))?
                        .skipping_unreadable(report_links);
                    let mut walked =
                        walk_files_pruning(&source, &root, report_links, &prunes, expected_file)
                            .map_err(|error| error.at_source(&root))?;
                    for path in &walked.pruned {
                        journal.record_skip(
                            entry.entry_id.clone(),
                            CaptureSkipCause::NonPortablePathPruned,
                            format!(
                                "path '{}' declared non-portable and not walked",
                                path.display()
                            ),
                        );
                    }
                    if !walked.non_regular.is_empty() {
                        journal.record_skip(
                            entry.entry_id.clone(),
                            CaptureSkipCause::NonRegularFilesystemEntry,
                            non_regular_skip_reason(
                                &root,
                                declared_basename.as_deref(),
                                &walked.non_regular,
                            ),
                        );
                    }
                    let mut candidates = Vec::new();
                    let mut omitted = 0usize;
                    let mut evidence = String::new();
                    for file in walked.regular.into_iter().chain(walked.unrepresentable) {
                        let path = filetree_item_path(&root, &file, declared_basename.as_deref());
                        match path.filter(|path| crate::restore::validate_restore_path(path)) {
                            Some(path) => candidates.push((file, path)),
                            None => {
                                let detail = format!(
                                    " {file:?} [native-bytes={}];",
                                    hex(file.as_os_str().as_encoded_bytes())
                                );
                                // Cap the persisted list of skipped filenames at 16 KiB;
                                // count further omissions instead of growing the database row.
                                if evidence.len() + detail.len() <= 16 * 1024 {
                                    evidence.push_str(&detail);
                                } else {
                                    omitted += 1;
                                }
                            }
                        }
                    }
                    if !evidence.is_empty() || omitted > 0 {
                        journal.record_skip(entry.entry_id.clone(), CaptureSkipCause::UnrepresentableItemPath,
                            format!("files with names not representable by portable restore paths were skipped:{evidence} {omitted} additional paths omitted"));
                    }
                    // A nonempty tree may need a piece; an empty tree uses no payload either.
                    let cap = head_maps.nonempty_entry_cap(&entry.entry_id);
                    let (items, status) = self.capture_filetree_candidates(
                        &entry.entry_id,
                        &entry.rel_path,
                        candidates,
                        &mut source,
                        mint_object_id,
                        gear,
                        dedup,
                        cap,
                        head_maps.charged_objects(),
                    )?;
                    walked.refused.append(&mut source.refused);
                    if !walked.refused.is_empty() {
                        walked.refused.sort();
                        walked.refused.dedup();
                        journal.record_skip(
                            entry.entry_id.clone(),
                            CaptureSkipCause::FiletreeOpenRefused,
                            bounded_path_report(
                                "could not open these paths without following links or reading special files: ",
                                &root, declared_basename.as_deref(), &walked.refused,
                            ),
                        );
                    }
                    walked.unreadable.append(&mut source.take_unreadable());
                    journal.record_unreadable(
                        &entry.entry_id,
                        &root,
                        declared_basename.as_deref(),
                        walked.unreadable,
                        items.is_empty(),
                    )?;
                    if is_settings || matches!(entry.root, EntryRoot::Workspace(_)) {
                        // A vanished root must not become an empty restorable
                        // entry, even when the walker tolerates disappearing files.
                        refuse_symlink_root(base, &entry.rel_path)
                            .map_err(|error| error.at_source(&root))?;
                        if expected_file.is_some() {
                            let kind = source
                                .kind(&root)
                                .map_err(|error| StageError::Io(error).at_source(&root))?;
                            check_workspace_root_kind(&root, kind, expected_file)?;
                            if walked.refused.contains(&root)
                                || (expected_file == Some(true)
                                    && items.is_empty()
                                    && !source.skipped_oversized_file())
                            {
                                return Err(StageError::Io(std::io::ErrorKind::NotFound.into())
                                    .at_source(&root));
                            }
                        }
                    }
                    source.report_oversized_files(journal, &entry.entry_id);
                    head_maps
                        .record_closure(&entry.entry_id, &items)
                        .map_err(StageError::GenerationClosureOverCap)?;
                    journal
                        .capture_cost
                        .merge(CaptureCost::from_staged_items(&items, 0));
                    journal.filetree.insert(entry.entry_id.clone(), status);
                    journal.entries.insert(entry.entry_id.clone(), items);
                }
                #[cfg(feature = "capture-db")]
                CaptureMechanism::WholeDb => {
                    // Snapshot via the backup API + integrity gate; the
                    // plaintext snapshot is deleted before this returns.
                    let db_path =
                        filetree_source_root(roots.resolve(entry.root)?, &entry.rel_path)?;
                    let items = self
                        .capture_whole_db(&entry.entry_id, &db_path, mint_object_id, dedup)
                        .map_err(|error| StageError::DbCapture {
                            entry_id: entry.entry_id.clone(),
                            error: Box::new(error),
                        })?;
                    let snapshot_bytes = items
                        .iter()
                        .fold(0u64, |total, item| total.saturating_add(item.raw_len));
                    journal
                        .capture_cost
                        .merge(CaptureCost::from_staged_items(&items, snapshot_bytes));
                    journal.entries.insert(entry.entry_id.clone(), items);
                }
                #[cfg(feature = "capture-db")]
                CaptureMechanism::PageDb => {
                    let db_path =
                        filetree_source_root(roots.resolve(entry.root)?, &entry.rel_path)?;
                    // Patch against the PUBLISHED head's map. Without it every
                    // capture is a Base that re-uploads the whole database.
                    let head = head_maps.head_map(&entry.entry_id).map_err(|error| {
                        StageError::HeadPageMapUnavailable {
                            entry_id: entry.entry_id.clone(),
                            error,
                        }
                    })?;
                    let cap = head_maps.nonempty_entry_cap(&entry.entry_id);
                    let age = head_maps
                        .page_version_age(&entry.entry_id)
                        .map_err(|error| StageError::HeadPageMapUnavailable {
                            entry_id: entry.entry_id.clone(),
                            error,
                        })?;
                    let capture = match self.capture_page_db_excluding_with_age(
                        &entry.entry_id,
                        &db_path,
                        mint_object_id,
                        head.as_ref().map(|(map, _)| map),
                        cap,
                        &entry.exclude_tables,
                        crate::capture_db::PageVersionAge {
                            death_times: &age.death_times,
                            capture_time_ms: age.capture_time_ms,
                        },
                    ) {
                        // Only this entry is skipped: the rest of the fleet
                        // is still captured. Backing it up unmasked would copy
                        // rows its module declared must never be backed up.
                        Err(crate::capture_db::DbCaptureError::ExclusionRefused {
                            tables,
                            refusal,
                        }) => {
                            let reason = format!(
                                "page-db entry not captured: exclude_tables [{}] cannot be \
                                 emptied in this snapshot: {refusal}",
                                tables.join(", ")
                            );
                            tracing::warn!(
                                entry_id = %entry.entry_id,
                                detail = %reason,
                                "a database is left out of this backup, because the tables it \
                                excludes cannot be emptied"
                            );
                            journal.record_skip(
                                entry.entry_id.clone(),
                                CaptureSkipCause::PageDbExclusionRefused,
                                reason,
                            );
                            return Ok(());
                        }
                        other => other,
                    }
                    .map_err(|e| match e {
                        // Kept typed so the caller reports the closure
                        // refusal as one, not as an I/O failure.
                        crate::capture_db::DbCaptureError::GenerationClosureOverCap(refusal) => {
                            StageError::GenerationClosureOverCap(refusal)
                        }
                        error => StageError::DbCapture {
                            entry_id: entry.entry_id.clone(),
                            error: Box::new(error),
                        },
                    })?;
                    // Attribute this entry's own footprint separately from the fleet-wide charge.
                    let closure_objects = entry_closure(&capture.items)
                        .map(|reference| reference.object_id)
                        .collect::<std::collections::BTreeSet<_>>()
                        .len() as u64;
                    head_maps
                        .record_closure(&entry.entry_id, &capture.items)
                        .map_err(StageError::GenerationClosureOverCap)?;
                    head_maps.record_page_db_minimum(
                        &entry.entry_id,
                        closure_objects,
                        captured_content_minimum(&entry.entry_id, &capture),
                    );
                    journal.capture_cost.merge(capture.capture_cost);
                    let mut status = capture.status;
                    status.head_map_source = head.as_ref().map(|(_, source)| *source);
                    journal.page_db.insert(entry.entry_id.clone(), status);
                    journal.page_db_deaths.insert(
                        entry.entry_id.clone(),
                        PageDbDeathState {
                            capture_time_ms: age.capture_time_ms,
                            dead_slabs: capture.dead_slabs,
                        },
                    );
                    if let Some(exclusion) = capture.exclusion {
                        journal
                            .page_db_exclusions
                            .insert(entry.entry_id.clone(), exclusion);
                    }
                    journal
                        .entries
                        .insert(entry.entry_id.clone(), capture.items);
                }
                #[cfg(not(feature = "capture-db"))]
                CaptureMechanism::WholeDb | CaptureMechanism::PageDb => {
                    return Err(StageError::Io(std::io::Error::other(format!(
                        "{}: database capture requires the capture-db feature",
                        entry.entry_id
                    ))));
                }
                // Neither mechanism has a capture path anywhere in the
                // workspace today — not behind a feature flag, not in
                // another module: the code that would perform them does
                // not exist. Record the skip VISIBLY (never a silent
                // omission from a "complete" generation), and say so in
                // words a descriptor author can act on, because these
                // strings are the only signal such an author gets.
                //
                // Contrast the WholeDb arm above, whose unavailability IS
                // conditional: it is `#[cfg(feature = "capture-db")]` with
                // a hard error when the feature is off. Phrasing an
                // unconditional gap as though it were a build option
                // reads as "turn something on" when the honest answer is
                // "this is unimplemented".
                CaptureMechanism::OwnerExport => {
                    journal.record_skip(
                        entry.entry_id.clone(),
                        CaptureSkipCause::UnimplementedMechanism,
                        "owner-export capture is unimplemented: nothing invokes the owning \
                         module's export op, so a declared owner-export entry is never captured"
                            .into(),
                    );
                }
                CaptureMechanism::LogStream => {
                    journal.record_skip(
                        entry.entry_id.clone(),
                        CaptureSkipCause::UnimplementedMechanism,
                        "log-stream capture is unimplemented: cursored tail capture has no \
                         code path, so a declared log-stream entry is never captured"
                            .into(),
                    );
                }
            }
        }
        Ok(())
    }

    /// Validate every derived item path before opening any source file, then stage
    /// only that validated set. If one item path collides with another, fail the
    /// entire capture instead of skipping the entry: portable captures must contain
    /// only data that can be restored, and publishing a partial generation would
    /// conceal the error.
    ///
    /// Files of 1 byte to `PACK_MEMBER_MAX` are packed (`FILETREE_PACKING.md`);
    /// larger files keep content-defined chunking and empty files have no data
    /// references. Capture reads the tree in two passes:
    ///
    /// 1. The hash pass stats every file and reads and hashes the small ones.
    ///    A small file whose digest this entry's member rows name is unchanged
    ///    and is reused as its range of a parent-head pack, unread again. The
    ///    repack selection is made from what this pass found.
    ///    Re-reading selected small files avoids holding a tree-sized plaintext
    ///    heap while admission is planned, and observes changes before sealing.
    /// 2. The sealing pass reads every other file once, stopping at the size
    ///    checked on its open handle; digest, length and size class come from
    ///    that read. A file that grew between passes can become a chunked file
    ///    or exceed the plain-file limit and be skipped. A file that shrank to
    ///    zero is an empty item, and one that disappeared is left out.
    ///
    /// With a `cap`, the whole entry must fit it: the large-file chunks are
    /// sealed first and counted exactly, and the packs get what they leave.
    #[allow(clippy::too_many_arguments)]
    fn capture_filetree_candidates(
        &self,
        entry_id: &str,
        declared_rel_path: &Path,
        candidates: Vec<(PathBuf, String)>,
        source: &mut FiletreeSource<'_>,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        gear: &Gear,
        dedup: Option<&DedupMap>,
        cap: Option<PageDbClosureCap>,
        charged: Option<&std::collections::HashSet<[u8; 16]>>,
    ) -> Result<(Vec<StagedItem>, FiletreeStatus), StageError> {
        crate::restore::validate_restore_item_paths(
            entry_id,
            candidates.iter().map(|(_, item_path)| item_path.as_str()),
        )
        .map_err(|error| match error {
            crate::restore::RestoreError::HostilePath(_) => {
                StageError::InvalidItemPath(declared_rel_path.to_path_buf())
            }
            crate::restore::RestoreError::ItemPathCollision {
                entry_id,
                first,
                second,
            } => StageError::ItemPathCollision {
                entry_id,
                first,
                second,
            },
            _ => unreachable!("item-path validation returned an unrelated restore error"),
        })?;

        use crate::filetree_pack::{select_repack, HeadPackLive, Temperature, PACK_TARGET};

        let now = std::time::SystemTime::now();
        let mut status = FiletreeStatus::default();
        let mut items = Vec::with_capacity(candidates.len());
        let mut modes = BTreeMap::new();
        // Identical chunks in different files of this entry share one staged
        // object even when there is no published dedup cache yet.
        let mut local_chunks = std::collections::HashMap::new();

        // Pass 1: stat and hash.
        let mut reused: Vec<ReusedMember> = Vec::new();
        let mut to_pack: Vec<PackMember> = Vec::new();
        // Empty or large at the stat: settled by the sealing read below.
        let mut unsettled: Vec<PackMember> = Vec::new();
        for (file, item_path) in candidates {
            let opened = source.open_regular(&file, &item_path);
            let Some(Some((handle, metadata))) = source.readable(&file, opened)? else {
                continue;
            };
            modes.insert(item_path.clone(), captured_mode(&metadata));
            let class = Temperature::of(metadata.modified().ok(), now);
            let mut member = PackMember {
                file,
                item_path,
                class,
                len: metadata.len(),
                prefetched: None,
                moved: false,
            };
            if member.len == 0 || member.len > crate::filetree_pack::PACK_MEMBER_MAX {
                unsettled.push(member);
                continue;
            }
            let read = read_open_file(handle, &member.file);
            let bytes = match source.readable(&member.file, read)? {
                None | Some(SealRead::Skipped) => continue,
                Some(SealRead::Small(bytes)) if !bytes.is_empty() => bytes,
                Some(SealRead::Small(_) | SealRead::Large(..)) => {
                    unsettled.push(member);
                    continue;
                }
            };
            member.len = bytes.len() as u64;
            let digest = *blake3::hash(&bytes).as_bytes();
            // Only this entry's member rows are consulted. A whole row is never
            // used for a small file, so a tree captured before packing existed
            // is packed in full by its first capture.
            match dedup
                .and_then(|map| map.member(entry_id, &digest))
                .filter(|row| row.len == member.len)
            {
                Some(row) => reused.push(ReusedMember {
                    member,
                    digest,
                    row: row.clone(),
                }),
                None => to_pack.push(member),
            }
        }
        #[cfg(test)]
        between_filetree_passes::run();

        // Sealing pass, first part: the files that are not pack members by
        // their stat. A large one is chunked now, so its exact chunk count is
        // known before the packs are sized against the cap.
        for mut member in unsettled {
            let read = source.read_for_sealing(&member.file, &member.item_path);
            match source.readable(&member.file, read)? {
                None | Some(SealRead::Skipped) => {}
                Some(SealRead::Small(bytes)) if bytes.is_empty() => {
                    items.push(empty_item(member.item_path));
                }
                Some(SealRead::Small(bytes)) => {
                    member.len = bytes.len() as u64;
                    member.prefetched = Some(bytes);
                    to_pack.push(member);
                }
                Some(SealRead::Large(prefix, file)) => {
                    let staged = self.stage_large_file(
                        prefix,
                        file,
                        &member.file,
                        member.item_path,
                        mint_object_id,
                        gear,
                        dedup,
                        &mut local_chunks,
                    );
                    if let Some(item) = source.readable(&member.file, staged)? {
                        items.push(item);
                        status.large_files += 1;
                    }
                }
            }
        }
        let large_chunks = entry_closure(&items)
            .map(|reference| reference.object_id)
            .filter(|id| charged.is_none_or(|charged| !charged.contains(id)))
            .collect::<std::collections::BTreeSet<_>>()
            .len() as u64;

        // Repacking writes every file's bytes separately, even if multiple
        // files previously shared one stored range. Count each copy when
        // projecting the bytes to pack and hence the number of new objects.
        let mut head: BTreeMap<[u8; 16], HeadPackLive> = BTreeMap::new();
        for reuse in &reused {
            let pack = head
                .entry(reuse.row.pack.object_id)
                .or_insert_with(|| HeadPackLive {
                    object_id: reuse.row.pack.object_id,
                    live: [0; 2],
                });
            pack.live[reuse.member.class.index()] += reuse.row.len;
        }
        let head: Vec<HeadPackLive> = head.into_values().collect();
        let mut fresh = [0u64; 2];
        for member in &to_pack {
            fresh[member.class.index()] += member.len;
        }
        let pack_cap = cap.map(|cap| PageDbClosureCap {
            target: cap.target.saturating_sub(large_chunks),
            limit: cap.limit.saturating_sub(large_chunks),
        });
        let ordered = std::cell::OnceCell::new();
        let selection = select_repack(&head, fresh, pack_cap, |selected| {
            let members = ordered.get_or_init(|| {
                let mut members: Vec<_> = to_pack
                    .iter()
                    .map(|member| (member.item_path.as_str(), member.class, member.len, None))
                    .chain(reused.iter().map(|reuse| {
                        (
                            reuse.member.item_path.as_str(),
                            reuse.member.class,
                            reuse.row.len,
                            Some(reuse.row.pack.object_id),
                        )
                    }))
                    .collect();
                members.sort_unstable_by_key(|member| member.0);
                members
            });
            let kept = head.len() as u64 - selected.len() as u64;
            kept + crate::filetree_pack::count_packs(members.iter().filter_map(
                |&(_, class, len, old)| {
                    old.is_none_or(|id| selected.contains(&id))
                        .then_some((class, len))
                },
            ))
        })
        .map_err(|over| {
            let used = over.minimum.saturating_add(large_chunks);
            let limit = cap.map_or(over.limit, |cap| cap.limit);
            StageError::GenerationClosureOverCap(GenerationClosureOverCap {
                used,
                limit,
                top_consumers: vec![ClosureConsumer {
                    entry_id: entry_id.to_string(),
                    objects: used,
                }],
                detail: format!(
                    "filetree entry {entry_id} needs at least {used} closure objects in the \
                     checked plans ({} packs unchanged, {} with selected repacks, {} fully \
                     consolidated, plus {large_chunks} large-file chunks); {limit} remain",
                    over.unchanged, over.advisory, over.consolidated,
                ),
            })
        })?;
        status.pack_bound = selection.bound;
        status.repacked_packs = selection.selected.len();
        status.escalated = selection.escalated;

        // A member of a pack selected for repack is never reused: it is read
        // again from its file and packed with the new members.
        let mut reused_packs = std::collections::BTreeSet::new();
        for reuse in reused {
            if selection.selected.contains(&reuse.row.pack.object_id) {
                let mut member = reuse.member;
                member.moved = true;
                to_pack.push(member);
                continue;
            }
            reused_packs.insert(reuse.row.pack.object_id);
            status.members_reused += 1;
            items.push(StagedItem {
                path: reuse.member.item_path,
                mode: 0o644,
                raw_len: reuse.row.len,
                digest: reuse.digest,
                is_db: false,
                chunks: vec![ChunkRef {
                    object_type: ObjectType::Slab,
                    object_id: reuse.row.pack.object_id,
                    digest: reuse.row.pack.digest,
                    raw_len: reuse.row.pack.raw_len,
                    encoding_id: reuse.row.pack.encoding_id,
                    key_epoch: reuse.row.pack.key_epoch,
                    slice: Some(StagedSlice {
                        offset: reuse.row.offset,
                        len: reuse.row.len,
                    }),
                    wire_len: Some(reuse.row.pack.wire_len),
                    wire_b3: Some(reuse.row.pack.wire_b3),
                    staged_locally: false,
                }],
                closure_only: Vec::new(),
            });
        }
        status.packs_reused = reused_packs.len();

        // Sealing pass, second part: one packing stream per temperature class,
        // members in path order, each pack closed as soon as it reaches
        // `PACK_TARGET`.
        for class in Temperature::ALL {
            let (mut members, rest): (Vec<PackMember>, Vec<PackMember>) =
                std::mem::take(&mut to_pack)
                    .into_iter()
                    .partition(|member| member.class == class);
            to_pack = rest;
            members.sort_by(|a, b| a.item_path.cmp(&b.item_path));
            let mut stream = PackStream::default();
            for member in members {
                let read = match member.prefetched {
                    Some(bytes) => Ok(SealRead::Small(bytes)),
                    None => source.read_for_sealing(&member.file, &member.item_path),
                };
                let bytes = match source.readable(&member.file, read)? {
                    None | Some(SealRead::Skipped) => continue,
                    Some(SealRead::Small(bytes)) => bytes,
                    Some(SealRead::Large(prefix, file)) => {
                        let staged = self.stage_large_file(
                            prefix,
                            file,
                            &member.file,
                            member.item_path,
                            mint_object_id,
                            gear,
                            dedup,
                            &mut local_chunks,
                        );
                        if let Some(item) = source.readable(&member.file, staged)? {
                            items.push(item);
                            status.large_files += 1;
                        }
                        continue;
                    }
                };
                if bytes.is_empty() {
                    items.push(empty_item(member.item_path));
                    continue;
                }
                status.members_packed += 1;
                if member.moved {
                    status.members_moved += 1;
                }
                stream.push(member.item_path, &bytes);
                if stream.buffer.len() as u64 >= PACK_TARGET {
                    self.seal_pack(&mut stream, &mut items, mint_object_id)?;
                    status.packs_written += 1;
                }
            }
            if !stream.buffer.is_empty() {
                self.seal_pack(&mut stream, &mut items, mint_object_id)?;
                status.packs_written += 1;
            }
        }

        for item in &mut items {
            item.mode = modes[&item.path];
        }
        items.sort_by(|a, b| a.path.cmp(&b.path));
        let closure = entry_closure(&items)
            .map(|reference| reference.object_id)
            .collect::<std::collections::BTreeSet<_>>();
        status.closure_objects = closure.len() as u64;
        // The repack selection was sized from the hash pass; a file that grew
        // or appeared as a member only in the sealing pass can add objects. The
        // entry's closure share (`cap.limit`) is a hard bound, so the real
        // count is checked, not assumed.
        if let Some(cap) = cap {
            let added = closure
                .iter()
                .filter(|id| charged.is_none_or(|charged| !charged.contains(*id)))
                .count() as u64;
            if added > cap.limit {
                return Err(StageError::GenerationClosureOverCap(
                    GenerationClosureOverCap {
                        used: added,
                        limit: cap.limit,
                        top_consumers: vec![ClosureConsumer {
                            entry_id: entry_id.to_string(),
                            objects: status.closure_objects,
                        }],
                        detail: format!(
                            "filetree entry {entry_id} projected {} closure objects but sealed {}",
                            selection.projected_packs.saturating_add(large_chunks),
                            added
                        ),
                    },
                ));
            }
        }
        Ok((items, status))
    }

    /// Chunk one file too large to pack, continuing the read that found it
    /// large, so its digest and chunks come from one read.
    #[allow(clippy::too_many_arguments)]
    fn stage_large_file(
        &self,
        prefix: Vec<u8>,
        file: std::io::Take<fs::File>,
        source_path: &Path,
        item_path: String,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        gear: &Gear,
        dedup: Option<&DedupMap>,
        local: &mut std::collections::HashMap<[u8; 32], ChunkRef>,
    ) -> Result<StagedItem, StageError> {
        use std::io::Read as _;
        let mut reader = std::io::Cursor::new(prefix).chain(file);
        // Use content-defined boundaries so an insertion changes only nearby
        // filetree chunks instead of shifting every later chunk boundary.
        let mut item = self.stage_stream_with_local(
            &mut reader,
            mint_object_id,
            gear,
            dedup,
            local,
            Some(source_path),
        )?;
        item.path = item_path;
        Ok(item)
    }

    /// Seal the members collected in `stream` as one pack and emit an item
    /// for each, naming its range of the pack.
    fn seal_pack(
        &self,
        stream: &mut PackStream,
        items: &mut Vec<StagedItem>,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
    ) -> Result<(), StageError> {
        let pack = self.seal_slab(&stream.buffer, mint_object_id)?;
        for member in stream.members.drain(..) {
            items.push(StagedItem {
                path: member.item_path,
                mode: 0o644,
                raw_len: member.len,
                digest: member.digest,
                is_db: false,
                chunks: vec![ChunkRef {
                    object_type: ObjectType::Slab,
                    object_id: pack.object_id,
                    digest: pack.digest,
                    raw_len: pack.raw_len,
                    encoding_id: pack.encoding_id,
                    key_epoch: pack.key_epoch,
                    slice: Some(StagedSlice {
                        offset: member.offset,
                        len: member.len,
                    }),
                    wire_len: Some(pack.wire_len),
                    wire_b3: Some(pack.wire_b3),
                    staged_locally: true,
                }],
                closure_only: Vec::new(),
            });
        }
        stream.buffer.clear();
        Ok(())
    }

    /// Capture one complete plan and commit its resumable staging journal.
    pub fn capture_filetrees(
        &self,
        plan: &CapturePlan,
        roots: CaptureRoots<'_>,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
    ) -> Result<Journal, StageError> {
        let mut journal = self.capture_filetrees_uncommitted(plan, roots, mint_object_id, dedup)?;
        journal.complete = true;
        self.write_journal(&journal, mint_object_id, &[])?;
        Ok(journal)
    }

    /// Seal one complete chunk into staging (write only). Durability is
    /// NOT per-chunk: the ciphertext lands in the page cache here and is
    /// synced by `write_journal` before the journal commit point. That still
    /// opens and syncs each object serially; deferral separates sealing from
    /// the durability barrier, rather than reducing the number of fsyncs.
    ///
    /// The dedup key is the plaintext digest, so it is computed FIRST. A
    /// hit against `dedup` skips the compress/encrypt/write entirely and
    /// records the remembered remote object id; the publication plan is
    /// built from that same map, so it pins the same id and the skipped
    /// chunk is never sealed for nothing. A miss (or no map) seals and
    /// stages the chunk normally. The map is an optimization input only:
    /// `None` or an absent digest degrades to seal-everything and can never
    /// fail capture.
    fn seal_chunk(
        &self,
        piece: &[u8],
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
        local: &mut std::collections::HashMap<[u8; 32], ChunkRef>,
    ) -> Result<ChunkRef, StageError> {
        let digest = *blake3::hash(piece).as_bytes();
        if let Some(reference) = local.get(&digest) {
            return Ok(reference.clone());
        }
        if let Some(map) = dedup {
            if let Some(row) = map.lookup(&digest) {
                if row.slice.is_none() {
                    return Ok(ChunkRef {
                        object_type: ObjectType::Chunk,
                        object_id: row.object_id,
                        digest,
                        raw_len: piece.len() as u64,
                        encoding_id: row.encoding_id,
                        key_epoch: row.key_epoch,
                        slice: None,
                        wire_len: row.wire_len,
                        wire_b3: row.wire_b3,
                        staged_locally: false,
                    });
                }
            }
        }
        let object = self.seal_payload(
            piece,
            digest,
            ObjectType::Chunk,
            Encoding::Zstd,
            mint_object_id,
        )?;
        let reference = ChunkRef {
            object_type: ObjectType::Chunk,
            object_id: object.object_id,
            digest,
            raw_len: piece.len() as u64,
            encoding_id: Encoding::Zstd as u8,
            key_epoch: self.key_epoch,
            slice: None,
            wire_len: Some(object.wire_len),
            wire_b3: Some(object.wire_b3),
            staged_locally: true,
        };
        local.insert(digest, reference.clone());
        Ok(reference)
    }

    /// Additional ids let the generation owner add artifacts such as the
    /// manifest without inventing a second durability path. Skipped chunks are
    /// published cloud objects and therefore have no local file to sync.
    fn sync_staged_objects(
        &self,
        journal: &Journal,
        additional_object_ids: &[[u8; 16]],
    ) -> Result<(), StageError> {
        let mut object_ids: std::collections::BTreeSet<[u8; 16]> = journal
            .entries
            .values()
            .flatten()
            .flat_map(|item| item.chunks.iter().chain(&item.closure_only))
            .filter(|chunk| chunk.staged_locally)
            .map(|chunk| chunk.object_id)
            .collect();
        object_ids.extend(additional_object_ids.iter().copied());
        for object_id in object_ids {
            crate::durability::flush_writer(&open_staged_object_for_sync(
                &self.dir.join(hex(&object_id)),
            )?)?;
        }
        Ok(())
    }

    pub(crate) fn stage_stream(
        &self,
        reader: &mut dyn std::io::Read,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        gear: &Gear,
        dedup: Option<&DedupMap>,
    ) -> Result<StagedItem, StageError> {
        self.stage_stream_with_local(
            reader,
            mint_object_id,
            gear,
            dedup,
            &mut Default::default(),
            None,
        )
    }

    fn stage_stream_with_local(
        &self,
        reader: &mut dyn std::io::Read,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        gear: &Gear,
        dedup: Option<&DedupMap>,
        local: &mut std::collections::HashMap<[u8; 32], ChunkRef>,
        source_path: Option<&Path>,
    ) -> Result<StagedItem, StageError> {
        let mut stream = gear.stream();
        let mut hasher = blake3::Hasher::new();
        let mut chunks = Vec::new();
        let mut raw_len = 0u64;
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            let n = reader.read(&mut buf).map_err(|error| match source_path {
                Some(path) => StageError::FiletreeSourceIo {
                    path: path.to_path_buf(),
                    error,
                },
                None => StageError::Io(error),
            })?;
            if n == 0 {
                break;
            }
            raw_len += n as u64;
            hasher.update(&buf[..n]);
            for piece in stream.feed(&buf[..n]) {
                chunks.push(self.seal_chunk(&piece, mint_object_id, dedup, local)?);
            }
        }
        for piece in stream.finish() {
            chunks.push(self.seal_chunk(&piece, mint_object_id, dedup, local)?);
        }
        Ok(StagedItem {
            path: String::new(),
            mode: 0o644,
            raw_len,
            digest: *hasher.finalize().as_bytes(),
            is_db: false,
            chunks,
            closure_only: Vec::new(),
        })
    }

    /// Stage one on-disk file via the incremental path (WholeDb
    /// snapshots and large tree files; the caller owns the file's
    /// lifecycle — e.g. delete-after-seal).
    #[cfg(feature = "capture-db")]
    pub(crate) fn stage_file(
        &self,
        file: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        dedup: Option<&DedupMap>,
    ) -> Result<StagedItem, StageError> {
        // WholeDb capture is also callable without a filetree pass. Deriving
        // the small table here keeps that standalone path tied to epoch zero
        // rather than depending on mutable capture-wide key state.
        let gear = Gear::derive(self.chunker_bmk_epoch0);
        let mut fh = fs::File::open(file)?;
        // Content-defined chunking, like every other mechanism.
        //
        // Fixed page-aligned chunks are a better fit for a database file on
        // paper — its pages never shift, so a boundary never moves — and they
        // do cut the bytes a scattered-page write pattern re-uploads. Measured
        // against production they still lose, because publishing is bound by
        // per-object round trips (~3s each, claim/PUT/finalize) rather than by
        // bandwidth, and CDC's mean chunk here (~1.27 MiB) is LARGER than any
        // fixed size that improves amplification. Fewer, larger objects
        // therefore publish faster even while uploading more bytes, and cycle
        // time is what the capture loop's stability depends on.
        let mut item = self.stage_stream(&mut fh, mint_object_id, &gear, dedup)?;
        item.mode = captured_mode(&fh.metadata()?);
        item.path = "db".to_string();
        Ok(item)
    }

    /// Boot-time capture hygiene: leave `restore-unit` to restore-journal
    /// recovery, which knows whether its handoff trees are still needed. For
    /// capture directories, remove `snapshot/` subdirs (a crash between WholeDb
    /// snapshot and delete-after-seal strands one) and any staging dir
    /// whose journal is absent or incomplete (capture crashed before its
    /// staged barrier; discard even if no new capture ever runs). Sealed-object
    /// dirs with complete journals are untouched (they are ciphertext: an
    /// unpublished backup, or the index the next capture reuses). Returns the
    /// removed paths for the status log.
    pub fn sweep_staging_root(
        staging_root: &Path,
        bmk: &[u8; 32],
        account_id: [u8; 16],
        keyset_id: [u8; 16],
        key_epoch: u32,
    ) -> Vec<PathBuf> {
        let mut removed = Vec::new();
        let Ok(entries) = fs::read_dir(staging_root) else {
            return removed;
        };
        for dir in entries
            .flatten()
            .filter(|e| e.file_name() != "restore-unit")
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
        {
            let snap = dir.join("snapshot");
            if snap.exists() && fs::remove_dir_all(&snap).is_ok() {
                removed.push(snap);
            }
            // Incomplete staging: discard ONLY on definite evidence —
            // journal files absent (CAPTURING crashed before the
            // atomic journal publication) or a journal that decrypts to
            // complete=false. A PRESENT journal that fails to decrypt
            // is NOT deleted (e.g. sealed under an older key epoch:
            // deleting would destroy a possibly-unpublished backup);
            // it is left for the capture path to report loudly.
            let definite_incomplete = dir
                .join("journal.bin")
                .try_exists()
                .is_ok_and(|exists| !exists)
                || {
                    let staging = Staging {
                        bmk,
                        chunker_bmk_epoch0: bmk,
                        account_id,
                        keyset_id,
                        key_epoch,
                        dir: dir.clone(),
                    };
                    matches!(staging.resume(), Err(StageError::Incomplete))
                };
            if definite_incomplete && fs::remove_dir_all(&dir).is_ok() {
                removed.push(dir);
            }
        }
        removed
    }

    /// Commit a staged journal encrypted under the Index role.
    ///
    /// The ordering is the crash contract: sync every staged object (including
    /// caller-supplied artifacts), write and sync the framed journal, then sync
    /// the directory that names all of them. Only after this returns may a
    /// caller commit a ledger row that makes the generation selectable.
    pub fn write_journal(
        &self,
        journal: &Journal,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        additional_object_ids: &[[u8; 16]],
    ) -> Result<u64, StageError> {
        self.write_journal_with_handoff(journal, mint_object_id, additional_object_ids, || Ok(()))
    }

    fn write_journal_with_handoff(
        &self,
        journal: &Journal,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        additional_object_ids: &[[u8; 16]],
        before_publish: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<u64, StageError> {
        self.sync_staged_objects(journal, additional_object_ids)?;
        let body = journal_codec::encode(journal)?;
        let object_id = mint_object_id();
        let wire = seal(
            self.bmk,
            &self.ctx(object_id, ObjectType::StagingJournal),
            &fresh_nonce(),
            &body,
        )?;
        // Identity and ciphertext share one atomic publication. Two independently
        // replaced sidecars can pair new ciphertext with an old authenticated id.
        let jf = self.dir.join("journal.bin");
        let temporary = self.dir.join("journal.tmp");
        // A crashed writer can leave only this unpublished journal temporary.
        match fs::remove_file(&temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        crate::durability::replace(&temporary, &jf, |fh| {
            fh.write_all(b"EJ03")?;
            fh.write_all(&object_id)?;
            fh.write_all(&wire)?;
            before_publish()
        })?;
        tracing::debug!(
            module_id = %journal.module_id,
            plaintext_bytes = body.len(),
            sealed_bytes = wire.len(),
            "saved the backup's working record"
        );
        Ok((wire.len() as u64).saturating_add(20))
    }

    /// Resume: decrypt + validate the journal. A definitely missing or partial
    /// journal (or `complete=false`) is `Incomplete`. Other filesystem errors
    /// remain `Io` so callers can defer destructive cleanup when state is unknown.
    pub fn resume(&self) -> Result<Journal, StageError> {
        self.resume_with_sizes().map(|(journal, _)| journal)
    }

    /// Return the same validated journal as `resume`, with its measured sizes.
    /// This lets status reuse its journal read instead of re-encoding a mirror.
    pub fn resume_with_sizes(&self) -> Result<(Journal, JournalSizes), StageError> {
        let jf = self.dir.join("journal.bin");
        let idf = self.dir.join("journal.id");
        let committed = |read: std::io::Result<Vec<u8>>| {
            read.map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    StageError::Incomplete
                } else {
                    StageError::Io(error)
                }
            })
        };
        let framed = committed(journal_codec::read_journal_file(&jf))?;
        let compact = framed.starts_with(b"EJ03");
        let (object_id, wire): ([u8; 16], &[u8]) = if compact || framed.starts_with(b"EJ02") {
            (
                framed
                    .get(4..20)
                    .ok_or(StageError::Incomplete)?
                    .try_into()
                    .map_err(|_| StageError::Incomplete)?,
                &framed[20..],
            )
        } else {
            // Read-only compatibility with journals committed before framing.
            (
                committed(journal_codec::read_id_sidecar(&idf))?
                    .try_into()
                    .map_err(|_| StageError::Incomplete)?,
                &framed,
            )
        };
        let body = open(
            self.bmk,
            &self.ctx(object_id, ObjectType::StagingJournal),
            wire,
        )?;
        let journal: Journal = if compact {
            journal_codec::decode(&body)?
        } else {
            serde_json::from_slice(&body).map_err(|error| {
                StageError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error))
            })?
        };
        if !journal.complete {
            return Err(StageError::Incomplete);
        }
        for items in journal.entries.values() {
            validate_page_db_closure(items).map_err(StageError::PublicationClosureUnavailable)?;
        }
        // A prior writer may have renamed the complete journal but failed its
        // parent barrier. Reconfirm the name before accepting it for publication.
        crate::durability::directory_barrier(&self.dir)?;
        Ok((
            journal,
            JournalSizes {
                plaintext_bytes: body.len() as u64,
                sealed_bytes: wire.len() as u64,
            },
        ))
    }

    /// Read one locally staged payload object back, verifying its complete
    /// plaintext before a caller selects a slab range.
    pub fn read_chunk(&self, r: &ChunkRef) -> Result<Vec<u8>, StageError> {
        let wire = fs::read(self.dir.join(hex(&r.object_id)))?;
        // Open under the encoding the reference records: a page-db slab may be
        // Raw (sealed before slabs were compressed) or Zstd.
        let encoding = Encoding::from_u8(r.encoding_id).ok_or(EnvelopeError::ObjectCorrupt)?;
        let context = ObjectContext {
            encoding,
            ..self.ctx(r.object_id, r.object_type)
        };
        let out = open(self.bmk, &context, &wire)?;
        if *blake3::hash(&out).as_bytes() != r.digest || out.len() as u64 != r.raw_len {
            return Err(StageError::Envelope(EnvelopeError::ObjectCorrupt));
        }
        Ok(out)
    }

    /// Read one locally staged item's bytes back: each reference's object,
    /// narrowed to its slice when it names one, checked against the item's
    /// length and digest.
    /// This fixture-only oracle is not a production materialization API;
    /// production restores go through the typed, bounded ChunkSource path.
    #[cfg(test)]
    fn read_item(&self, item: &StagedItem) -> Result<Vec<u8>, StageError> {
        let mut bytes = Vec::new();
        for reference in &item.chunks {
            let object = self.read_chunk(reference)?;
            match reference.slice {
                Some(slice) => {
                    let start = usize::try_from(slice.offset)
                        .map_err(|_| StageError::Envelope(EnvelopeError::ObjectCorrupt))?;
                    let end = start
                        .checked_add(usize::try_from(slice.len).unwrap_or(usize::MAX))
                        .ok_or(StageError::Envelope(EnvelopeError::ObjectCorrupt))?;
                    bytes.extend_from_slice(
                        object
                            .get(start..end)
                            .ok_or(StageError::Envelope(EnvelopeError::ObjectCorrupt))?,
                    );
                }
                None => bytes.extend_from_slice(&object),
            }
        }
        if bytes.len() as u64 != item.raw_len || *blake3::hash(&bytes).as_bytes() != item.digest {
            return Err(StageError::Envelope(EnvelopeError::ObjectCorrupt));
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod resume_tests {
    use super::*;

    fn tempdir(label: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "engram-resume-{label}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn staging<'a>(bmk: &'a [u8; 32], dir: PathBuf) -> Staging<'a> {
        Staging {
            bmk,
            chunker_bmk_epoch0: bmk,
            account_id: [0xA1; 16],
            keyset_id: [0xB2; 16],
            key_epoch: 0,
            dir,
        }
    }

    #[test]
    fn unknown_journal_schema_survives_sweep() {
        let root = tempdir("future-schema");
        let bmk = [0x30; 32];
        let staging = staging(&bmk, root.join("stage"));
        fs::create_dir_all(&staging.dir).unwrap();
        let id = [0x44; 16];
        let body = br#"{"complete":true,"entries":"future layout"}"#;
        let wire = seal(
            &bmk,
            &staging.ctx(id, ObjectType::StagingJournal),
            &[0; 24],
            body,
        )
        .unwrap();
        fs::write(staging.dir.join("journal.bin"), wire).unwrap();
        fs::write(staging.dir.join("journal.id"), id).unwrap();
        assert!(
            Staging::sweep_staging_root(&root, &bmk, staging.account_id, staging.keyset_id, 0)
                .is_empty()
        );
        assert!(staging.dir.join("journal.bin").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn absent_journal_bin_is_incomplete() {
        let root = tempdir("absent-bin");
        let bmk = [0x30; 32];
        let staging = staging(&bmk, root.join("stage"));
        fs::create_dir_all(&staging.dir).unwrap();
        fs::write(staging.dir.join("journal.id"), [0u8; 16]).unwrap();

        assert!(!staging.dir.join("journal.bin").try_exists().unwrap());
        assert!(matches!(staging.resume(), Err(StageError::Incomplete)));

        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    struct UnreadableDirectoryGuard {
        path: PathBuf,
        permissions: Option<fs::Permissions>,
    }

    #[cfg(unix)]
    impl UnreadableDirectoryGuard {
        fn new(path: &Path) -> Self {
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
    impl Drop for UnreadableDirectoryGuard {
        fn drop(&mut self) {
            if let Some(permissions) = self.permissions.take() {
                let _ = fs::set_permissions(&self.path, permissions);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_journal_directory_returns_io_error_not_incomplete() {
        // Root bypasses discretionary permission checks, so chmod cannot provoke denial.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root bypasses filesystem permission denial");
            return;
        }
        let root = tempdir("unreadable");
        let bmk = [0x31; 32];
        let staging = staging(&bmk, root.join("stage"));
        fs::create_dir_all(&staging.dir).unwrap();
        let journal = Journal {
            module_id: "permission-probe".into(),
            complete: true,
            ..Default::default()
        };
        let mut mint = || [0x44; 16];
        staging.write_journal(&journal, &mut mint, &[]).unwrap();
        let mut unreadable = UnreadableDirectoryGuard::new(&staging.dir);

        let error = staging
            .resume()
            .expect_err("an unreadable journal directory must remain an I/O failure");
        match error {
            StageError::Io(source) => {
                assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied)
            }
            other => panic!("unreadable journal collapsed into {other:?}"),
        }

        unreadable.restore();
        assert_eq!(
            staging.resume().unwrap(),
            journal,
            "restoring access must decode the same journal"
        );
        let _ = fs::remove_dir_all(root);
    }
}

fn open_staged_object_for_sync(path: &Path) -> std::io::Result<fs::File> {
    // FlushFileBuffers requires a writable handle on Windows, even when the
    // caller only needs to make bytes written by a previous handle durable.
    fs::OpenOptions::new().write(true).open(path)
}

fn fresh_nonce() -> [u8; 24] {
    #[cfg(test)]
    if let Some(nonce) = journal_format_tests::fixture_nonce() {
        return nonce;
    }
    let mut n = [0u8; 24];
    getrandom::getrandom(&mut n).expect("OS CSPRNG");
    n
}

/// Refuse a symlink anywhere from the trusted capture base to the declared root.
fn refuse_symlink_root(base: &Path, declared_rel_path: &Path) -> Result<PathBuf, StageError> {
    let mut root = base.to_path_buf();
    if crate::native_paths::is_link(&fs::symlink_metadata(&root)?) {
        return Err(StageError::SymlinkRoot(root));
    }
    for component in declared_rel_path.components() {
        root.push(component);
        if crate::native_paths::is_link(&fs::symlink_metadata(&root)?) {
            return Err(StageError::SymlinkRoot(root));
        }
    }
    Ok(root)
}

/// Lets a test change the tree between the hash pass and the sealing pass,
/// which is the window a live writer can use.
#[cfg(test)]
mod between_filetree_passes {
    use std::cell::RefCell;

    type Hook = Box<dyn FnMut()>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
    }

    pub fn set(hook: impl FnMut() + 'static) {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub fn clear() {
        HOOK.with(|slot| *slot.borrow_mut() = None);
    }

    pub fn run() {
        HOOK.with(|slot| {
            if let Some(hook) = slot.borrow_mut().as_mut() {
                hook();
            }
        });
    }
}

#[cfg(test)]
mod two_pass_tests {
    use super::*;

    fn tempdir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("engram-two-pass-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Capture a tree of `files` with `between` run on the tree directory
    /// after the hash pass and before the sealing pass.
    pub(super) fn capture(
        label: &str,
        files: &[(&str, Vec<u8>)],
        mut between: impl FnMut(&Path) + 'static,
    ) -> (Journal, Staging<'static>, PathBuf) {
        static BMK: [u8; 32] = [0x31; 32];
        let root = tempdir(label);
        let tree = root.join("tree");
        fs::create_dir_all(&tree).unwrap();
        for (name, content) in files {
            fs::write(tree.join(name), content).unwrap();
        }
        let staging = Staging {
            bmk: &BMK,
            chunker_bmk_epoch0: &BMK,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: root.join("stage"),
        };
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
        )
        .unwrap();
        let mut n = 0u128;
        let mut ids = || {
            n += 1;
            n.to_le_bytes()
        };
        let hook_tree = tree.clone();
        between_filetree_passes::set(move || between(&hook_tree));
        let journal =
            staging.capture_filetrees_uncommitted(&plan, CaptureRoots::data(&root), &mut ids, None);
        between_filetree_passes::clear();
        (journal.unwrap(), staging, tree)
    }

    fn item<'j>(journal: &'j Journal, path: &str) -> Option<&'j StagedItem> {
        journal.entries["m/tree"]
            .iter()
            .find(|item| item.path == path)
    }

    #[test]
    fn workspace_folder_removed_during_capture_skips_only_that_entry() {
        let root = tempdir("vanished-workspace");
        fs::create_dir_all(root.join("docs")).unwrap();
        fs::create_dir_all(root.join("module-tree")).unwrap();
        fs::write(root.join("docs/note"), b"optional document").unwrap();
        fs::write(root.join("module-tree/state"), b"critical module bytes").unwrap();
        let mut plan = crate::catalog::plan(r#"{"schema_version":1,"module_id":"engram","entries":[
            {"entry_id":"engram/workspace/Projects/repo/internal-docs","class":"portable","mechanism":"filetree","path":"docs"},
            {"entry_id":"engram/module/state","class":"portable","mechanism":"filetree","path":"module-tree"}
        ]}"#).unwrap();
        plan.include[0].root = EntryRoot::Workspace(0);
        let workspaces = [root.clone()];
        let roots = CaptureRoots::data(&root).with_workspaces(&workspaces);
        assert!(roots.absent_portable_sources(&plan).unwrap().is_empty());
        let needs = roots.filetree_pack_reserves(&plan).unwrap();
        let mut head = NoPublishedHead;
        let mut budgeted = BudgetedHeadMaps::new(
            &mut head,
            PageDbClosureBudget::new(8, &BTreeMap::new(), needs).unwrap(),
        );
        let staging = Staging {
            bmk: &[7; 32],
            chunker_bmk_epoch0: &[7; 32],
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: root.join("stage"),
        };
        let removed = root.join("docs");
        let mut once = false;
        between_filetree_passes::set(move || {
            if !once {
                fs::remove_dir_all(&removed).unwrap();
                once = true;
            }
        });
        let mut n = 0u128;
        let result = staging.capture_pass_uncommitted(
            &plan,
            roots,
            &mut || {
                n += 1;
                n.to_le_bytes()
            },
            None,
            CaptureHoldContext {
                hold: &mut NoCaptureHold,
                capture_id: "workspace-race",
            },
            &mut budgeted,
            CapturePass::All,
        );
        between_filetree_passes::clear();
        let journal = result.expect("vanished workspace folders must not refuse module capture");
        assert_eq!(
            journal
                .entries
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["engram/module/state"]
        );
        assert_eq!(
            staging
                .read_item(&journal.entries["engram/module/state"][0])
                .unwrap(),
            b"critical module bytes"
        );
        assert_eq!(
            journal.skip_reports["engram/workspace/Projects/repo/internal-docs"][0].0,
            CaptureSkipCause::WorkspaceUnavailable
        );
        assert!(roots.absent_portable_sources(&plan).unwrap().is_empty());
        assert_eq!(
            roots.filetree_pack_reserves(&plan).unwrap()
                ["engram/workspace/Projects/repo/internal-docs"]
                .estimate,
            0
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn workspace_capture_does_not_hide_staging_output_errors() {
        let root = tempdir("workspace-output-error");
        fs::create_dir_all(root.join("docs")).unwrap();
        fs::write(root.join("docs/note"), b"optional document").unwrap();
        let mut plan = crate::catalog::plan(r#"{"schema_version":1,"module_id":"engram","entries":[
            {"entry_id":"engram/workspace/Projects/repo/internal-docs","class":"portable","mechanism":"filetree","path":"docs"}
        ]}"#).unwrap();
        plan.include[0].root = EntryRoot::Workspace(0);
        let workspaces = [root.clone()];
        let staging = Staging {
            bmk: &[7; 32],
            chunker_bmk_epoch0: &[7; 32],
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: root.join("stage"),
        };
        fs::create_dir_all(staging.dir.join(hex(&[1; 16]))).unwrap();
        let error = staging
            .capture_filetrees_uncommitted(
                &plan,
                CaptureRoots::data(&root).with_workspaces(&workspaces),
                &mut || [1; 16],
                None,
            )
            .expect_err("staging-output errors must remain fatal");
        assert!(matches!(error, StageError::Io(_)), "{error:?}");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_file_appended_between_the_passes_is_captured_with_its_sealing_read() {
        let (journal, staging, tree) = capture(
            "appended",
            &[("log", vec![b'a'; 10_000]), ("other", vec![b'o'; 3_000])],
            |tree| {
                let mut file = fs::OpenOptions::new()
                    .append(true)
                    .open(tree.join("log"))
                    .unwrap();
                file.write_all(&[b'b'; 5_000]).unwrap();
            },
        );
        let log = item(&journal, "log").unwrap();
        let expected = fs::read(tree.join("log")).unwrap();
        assert_eq!(expected.len(), 15_000);
        assert_eq!(
            log.raw_len, 15_000,
            "the length comes from the sealing read"
        );
        assert_eq!(log.digest, *blake3::hash(&expected).as_bytes());
        assert!(log.chunks[0].slice.is_some(), "still a pack member");
        assert_eq!(
            staging.read_item(log).unwrap(),
            expected,
            "restores byte-exact"
        );
    }

    #[test]
    fn a_file_grown_past_the_member_limit_between_the_passes_is_chunked() {
        let (journal, staging, tree) = capture(
            "grown",
            &[("grows", vec![b'g'; 4_000]), ("other", vec![b'o'; 3_000])],
            |tree| {
                let grown: Vec<u8> = (0..2 * crate::filetree_pack::PACK_MEMBER_MAX)
                    .map(|index| (index % 251) as u8)
                    .collect();
                fs::write(tree.join("grows"), grown).unwrap();
            },
        );
        let grows = item(&journal, "grows").unwrap();
        assert!(
            grows
                .chunks
                .iter()
                .all(|reference| reference.slice.is_none()
                    && reference.object_type == ObjectType::Chunk),
            "a file past PACK_MEMBER_MAX is never packed"
        );
        assert_eq!(journal.filetree["m/tree"].large_files, 1);
        assert_eq!(
            staging.read_item(grows).unwrap(),
            fs::read(tree.join("grows")).unwrap()
        );
        // The pack holds only the file that stayed small.
        let other = item(&journal, "other").unwrap();
        assert_eq!(other.chunks[0].raw_len, 3_000);
    }

    #[test]
    fn a_file_deleted_between_the_passes_is_left_out_without_failing() {
        let (journal, staging, _tree) = capture(
            "deleted",
            &[("gone", vec![b'x'; 4_000]), ("kept", vec![b'k'; 3_000])],
            |tree| fs::remove_file(tree.join("gone")).unwrap(),
        );
        assert!(item(&journal, "gone").is_none());
        let kept = item(&journal, "kept").unwrap();
        assert_eq!(staging.read_item(kept).unwrap(), vec![b'k'; 3_000]);
        assert_eq!(journal.entries["m/tree"].len(), 1);
    }

    /// An entry's closure share is checked against a projection made from the
    /// hash pass. A file that grows past the pack member limit before the
    /// sealing pass adds chunks that projection did not count, so the count
    /// taken after sealing must refuse the entry rather than let one over its
    /// share reach the generation.
    #[test]
    fn a_sealed_filetree_over_its_share_is_refused_after_sealing() {
        static BMK: [u8; 32] = [0x32; 32];
        let root = tempdir("over-share");
        let tree = root.join("tree");
        fs::create_dir_all(&tree).unwrap();
        for name in ["a", "b", "c"] {
            fs::write(tree.join(name), vec![name.as_bytes()[0]; 2_000]).unwrap();
        }
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
        )
        .unwrap();
        let roots = CaptureRoots::data(&root);
        let reserves = roots.filetree_pack_reserves(&plan).unwrap();
        assert_eq!(reserves["m/tree"].estimate, 1);
        let mut no_head = NoPublishedHead;
        let mut budgeted = BudgetedHeadMaps::new(
            &mut no_head,
            PageDbClosureBudget::new(1, &BTreeMap::new(), reserves).unwrap(),
        );
        let staging = Staging {
            bmk: &BMK,
            chunker_bmk_epoch0: &BMK,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: root.join("stage"),
        };
        let hook_tree = tree.clone();
        between_filetree_passes::set(move || {
            let grown: Vec<u8> = (0..3 * crate::filetree_pack::PACK_MEMBER_MAX)
                .map(|index| (index % 253) as u8)
                .collect();
            fs::write(hook_tree.join("b"), grown).unwrap();
        });
        let mut n = 0u128;
        let result = staging.capture_pass_uncommitted(
            &plan,
            roots,
            &mut || {
                n += 1;
                n.to_le_bytes()
            },
            None,
            CaptureHoldContext {
                hold: &mut NoCaptureHold,
                capture_id: "",
            },
            &mut budgeted,
            CapturePass::FiletreeOnly,
        );
        between_filetree_passes::clear();
        let Err(StageError::GenerationClosureOverCap(refusal)) = result else {
            panic!("an entry sealed over its share must be refused: {result:?}");
        };
        assert_eq!(refusal.limit, 1);
        assert!(refusal.used > 1, "{refusal}");
        assert!(refusal.detail.contains("sealed"), "{refusal}");
    }

    #[test]
    fn a_file_emptied_between_the_passes_is_an_empty_item() {
        let (journal, _staging, _tree) =
            capture("emptied", &[("emptied", vec![b'e'; 4_000])], |tree| {
                fs::write(tree.join("emptied"), b"").unwrap()
            });
        let emptied = item(&journal, "emptied").unwrap();
        assert_eq!(emptied.raw_len, 0);
        assert!(emptied.chunks.is_empty());
    }
}

/// A small file bound for a new pack.
struct PackMember {
    file: PathBuf,
    item_path: String,
    class: crate::filetree_pack::Temperature,
    /// Length as last observed; the sealing read's length is what is sealed.
    len: u64,
    /// Bytes already read by the sealing pass, when the file was first seen
    /// as empty or large and turned out to be a member.
    prefetched: Option<Vec<u8>>,
    /// An unchanged file moved out of a pack selected for repack.
    moved: bool,
}

/// A small file the hash pass found unchanged in one of this entry's packs.
struct ReusedMember {
    member: PackMember,
    digest: [u8; 32],
    row: crate::dedup::MemberRow,
}

/// A zero-byte file: an item with no data references.
fn empty_item(path: String) -> StagedItem {
    StagedItem {
        path,
        mode: 0o644,
        raw_len: 0,
        digest: *blake3::hash(&[]).as_bytes(),
        is_db: false,
        chunks: Vec::new(),
        closure_only: Vec::new(),
    }
}

/// The pack being filled by one packing stream.
#[derive(Default)]
struct PackStream {
    buffer: Vec<u8>,
    members: Vec<StreamMember>,
}

struct StreamMember {
    item_path: String,
    offset: u64,
    len: u64,
    digest: [u8; 32],
}

impl PackStream {
    /// Append one member, recording its range and the digest of exactly the
    /// bytes appended.
    fn push(&mut self, item_path: String, bytes: &[u8]) {
        self.members.push(StreamMember {
            item_path,
            offset: self.buffer.len() as u64,
            len: bytes.len() as u64,
            digest: *blake3::hash(bytes).as_bytes(),
        });
        self.buffer.extend_from_slice(bytes);
    }
}

#[cfg(all(test, feature = "capture-db"))]
mod whole_db_tests {
    use super::*;
    use crate::catalog::plan;

    fn tempdir(label: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "engram-wdb-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// A mixed descriptor (filetree + whole_db) captures both classes
    /// in one journal, and the DB snapshot round-trips through chunk
    /// reassembly into a database that passes integrity and holds the
    /// rows.
    #[test]
    fn mixed_plan_captures_filetree_and_db() {
        let src = tempdir("src");
        fs::create_dir_all(src.join("tree")).unwrap();
        fs::write(src.join("tree/a.toml"), b"x = 1\n").unwrap();
        let db_path = src.join("state.db");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE rows(id INTEGER PRIMARY KEY, v TEXT NOT NULL);
                 INSERT INTO rows(v) VALUES ('alpha'), ('beta');",
            )
            .unwrap();
        }

        let descriptor = r#"{"schema_version":1,"module_id":"mixed","entries":[
            {"entry_id":"mixed/tree","class":"portable","mechanism":"filetree","path":"tree"},
            {"entry_id":"mixed/db","class":"portable","mechanism":"whole-db","path":"state.db"}
        ]}"#;
        let p = plan(descriptor).unwrap();

        let bmk = [0x42u8; 32];
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [0xA1; 16],
            keyset_id: [0xB2; 16],
            key_epoch: 0,
            dir: tempdir("stage"),
        };
        let mut n: u128 = 0;
        let mut ids = move || {
            n += 1;
            n.to_le_bytes()
        };
        let journal = staging
            .capture_filetrees(&p, CaptureRoots::data(&src), &mut ids, None)
            .unwrap();

        assert_eq!(journal.entries.len(), 2);
        assert_eq!(journal.entries["mixed/tree"].len(), 1);
        for item in journal.entries.values().flatten() {
            assert!(
                crate::restore::validate_restore_path(&item.path),
                "capture emitted a path the restore validator refuses: '{}'",
                item.path
            );
        }
        let db_items = &journal.entries["mixed/db"];
        assert_eq!(db_items.len(), 1);
        assert_eq!(db_items[0].path, "db");

        // No plaintext snapshot survived.
        assert!(!staging.dir.join("snapshot").exists());

        // Reassemble the DB from its sealed chunks and validate.
        let mut reassembled = Vec::new();
        for c in &db_items[0].chunks {
            reassembled.extend_from_slice(&staging.read_chunk(c).unwrap());
        }
        let out = tempdir("out").join("restored.db");
        fs::write(&out, &reassembled).unwrap();
        let conn = rusqlite::Connection::open(&out).unwrap();
        let ok: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ok, "ok");
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM rows", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);
    }
}

#[cfg(test)]
mod sweep_tests {
    use super::*;

    struct CapturedChunks(std::collections::BTreeMap<[u8; 16], Vec<u8>>);

    impl crate::restore::ChunkSource for CapturedChunks {
        fn fetch(
            &self,
            object: &crate::commit::ObjRef,
            _object_type: crate::envelope::ObjectType,
        ) -> Result<Vec<u8>, crate::restore::RestoreError> {
            self.0.get(&object.object_id).cloned().ok_or(
                crate::restore::RestoreError::ObjectCorrupt(object.object_id),
            )
        }
    }

    #[derive(Default)]
    struct MemoryRestoreJournal(
        std::collections::BTreeMap<String, crate::restore::RestoreState>,
        std::collections::BTreeMap<String, crate::restore::PreparedEntry>,
    );

    impl crate::restore::RestoreJournal for MemoryRestoreJournal {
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
            self.0.insert(entry_id.to_owned(), state);
            Ok(())
        }

        fn states(&self) -> std::collections::BTreeMap<String, crate::restore::RestoreState> {
            self.0.clone()
        }
    }

    fn tempdir(label: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-sweep-{label}-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[cfg(unix)]
    fn make_fifo(path: &Path) {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // `path` is NUL-terminated and remains alive for the duration of the call.
        let result = unsafe { libc::mkfifo(path.as_ptr(), libc::S_IRUSR | libc::S_IWUSR) };
        assert_eq!(
            result,
            0,
            "create test FIFO: {}",
            std::io::Error::last_os_error()
        );
    }

    #[cfg(unix)]
    #[test]
    fn fifo_in_declared_tree_is_visibly_skipped_and_capture_returns_before_timeout() {
        let src = tempdir("fifo-src");
        fs::create_dir_all(src.join("tree")).unwrap();
        fs::write(src.join("tree/regular.txt"), b"regular bytes").unwrap();
        make_fifo(&src.join("tree/events.fifo"));
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
        )
        .unwrap();
        let stage_dir = tempdir("fifo-stage");
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let capture = std::thread::spawn(move || {
            let bmk = [0x42u8; 32];
            let staging = Staging {
                bmk: &bmk,
                chunker_bmk_epoch0: &bmk,
                account_id: [1; 16],
                keyset_id: [2; 16],
                key_epoch: 0,
                dir: stage_dir,
            };
            let mut n = 0u128;
            let mut ids = || {
                n += 1;
                n.to_le_bytes()
            };
            let result = staging.capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None);
            tx.send(result).unwrap();
        });

        let journal = rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("capture must return instead of blocking while opening the FIFO")
            .expect("a skipped FIFO must not fail the capture");
        crate::join_test_thread(capture).unwrap();

        let items = &journal.entries["m/tree"];
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].path, "regular.txt");
        assert_eq!(items[0].digest, *blake3::hash(b"regular bytes").as_bytes());
        assert_eq!(
            journal
                .skip_reports
                .get("m/tree")
                .map(|reports| reports[0].1.as_str()),
            Some(
                "non-regular filesystem entries have no restorable file content and were skipped: \
                 'events.fifo'"
            )
        );
        assert_eq!(
            journal
                .skip_reports
                .get("m/tree")
                .map(|reports| &reports[0].0),
            Some(&CaptureSkipCause::NonRegularFilesystemEntry)
        );
    }

    #[cfg(unix)]
    #[test]
    fn socket_and_device_nodes_are_visibly_skipped_without_failing_capture() {
        use std::os::unix::fs::FileTypeExt;
        use std::os::unix::net::UnixListener;

        let src = tempdir("special-src");
        fs::create_dir_all(src.join("tree")).unwrap();
        fs::write(src.join("tree/regular.txt"), b"regular bytes").unwrap();
        let _listener = UnixListener::bind(src.join("tree/service.sock")).unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
        )
        .unwrap();
        let bmk = [0x42u8; 32];
        let socket_staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: tempdir("socket-stage"),
        };
        let mut socket_ids = (1u128..).map(u128::to_le_bytes);
        let socket_journal = socket_staging
            .capture_filetrees(
                &plan,
                CaptureRoots::data(&src),
                &mut || socket_ids.next().unwrap(),
                None,
            )
            .expect("a skipped socket must not fail the capture");
        assert_eq!(socket_journal.entries["m/tree"].len(), 1);
        assert_eq!(
            socket_journal
                .skip_reports
                .get("m/tree")
                .map(|reports| reports[0].1.as_str()),
            Some(
                "non-regular filesystem entries have no restorable file content and were skipped: \
                 'service.sock'"
            )
        );
        assert_eq!(
            socket_journal
                .skip_reports
                .get("m/tree")
                .map(|reports| &reports[0].0),
            Some(&CaptureSkipCause::NonRegularFilesystemEntry)
        );

        // Use the system null device as the declared filetree root so this arm
        // exercises a real device without requiring privileges to create one.
        let device_type = fs::symlink_metadata("/dev/null").unwrap().file_type();
        assert!(
            device_type.is_char_device() || device_type.is_block_device(),
            "/dev/null must be a device node on Unix"
        );
        let device_plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/device","class":"portable","mechanism":"filetree","path":"null"}
            ]}"#,
        )
        .unwrap();
        let device_staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: tempdir("device-stage"),
        };
        let mut device_ids = (100u128..).map(u128::to_le_bytes);
        let device_journal = device_staging
            .capture_filetrees(
                &device_plan,
                CaptureRoots::data(Path::new("/dev")),
                &mut || device_ids.next().unwrap(),
                None,
            )
            .expect("a skipped device node must not fail the capture");
        assert!(device_journal.entries["m/device"].is_empty());
        assert_eq!(
            device_journal
                .skip_reports
                .get("m/device")
                .map(|reports| reports[0].1.as_str()),
            Some(
                "non-regular filesystem entries have no restorable file content and were skipped: \
                 'null'"
            )
        );
    }

    #[test]
    fn ordinary_tree_preserves_item_count_paths_and_content_digests() {
        let src = tempdir("ordinary-src");
        fs::create_dir_all(src.join("tree/nested")).unwrap();
        fs::write(src.join("tree/alpha.txt"), b"alpha").unwrap();
        fs::write(src.join("tree/nested/beta.bin"), b"beta").unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
        )
        .unwrap();
        let bmk = [0x42u8; 32];
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: tempdir("ordinary-stage"),
        };
        let mut ids = (1u128..).map(u128::to_le_bytes);
        let journal = staging
            .capture_filetrees(
                &plan,
                CaptureRoots::data(&src),
                &mut || ids.next().unwrap(),
                None,
            )
            .unwrap();

        assert!(journal.skip_reports.is_empty());
        assert_eq!(
            journal.entries["m/tree"]
                .iter()
                .map(|item| (item.path.as_str(), item.digest))
                .collect::<Vec<_>>(),
            vec![
                ("alpha.txt", *blake3::hash(b"alpha").as_bytes()),
                ("nested/beta.bin", *blake3::hash(b"beta").as_bytes()),
            ]
        );
    }

    /// The boot sweep removes exactly the discardable leftovers: stranded
    /// plaintext snapshots and incomplete staging dirs — while complete
    /// staging and undecryptable-but-present journals survive untouched.
    #[test]
    fn sweep_removes_only_definite_leftovers() {
        let root = tempdir("root");
        let bmk = [0x42u8; 32];
        let mk = |name: &str| {
            let d = root.join(name);
            fs::create_dir_all(&d).unwrap();
            d
        };

        // (a) COMPLETE staging: real capture through the normal path.
        let complete = mk("complete");
        let src = tempdir("src");
        fs::create_dir_all(src.join("t")).unwrap();
        fs::write(src.join("t/f.txt"), b"data").unwrap();
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: complete.clone(),
        };
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/t","class":"portable","mechanism":"filetree","path":"t"}
            ]}"#,
        )
        .unwrap();
        let mut n: u128 = 0;
        let mut mint = move || {
            n += 1;
            n.to_le_bytes()
        };
        staging
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut mint, None)
            .unwrap();

        // (b) CAPTURING crash: chunks but no journal.
        let crashed = mk("crashed");
        fs::write(crashed.join("00112233445566778899aabbccddeeff"), b"x").unwrap();

        // (c) stranded plaintext snapshot inside an otherwise complete
        // dir (crash between snapshot and delete-after-seal).
        let snap = complete.join("snapshot");
        fs::create_dir_all(&snap).unwrap();
        fs::write(snap.join("db-snapshot"), b"PLAINTEXT").unwrap();

        // (d) journal present but sealed under a DIFFERENT key: kept.
        let foreign = mk("foreign");
        let other = Staging {
            bmk: &[0x43u8; 32],
            chunker_bmk_epoch0: &[0x43u8; 32],
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: foreign.clone(),
        };
        let mut n2: u128 = 1000;
        let mut mint2 = move || {
            n2 += 1;
            n2.to_le_bytes()
        };
        other
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut mint2, None)
            .unwrap();

        let removed = Staging::sweep_staging_root(&root, &bmk, [1; 16], [2; 16], 0);

        assert!(
            complete.join("journal.bin").exists(),
            "complete staging survives"
        );
        assert!(!snap.exists(), "plaintext snapshot swept");
        assert!(!crashed.exists(), "journal-less staging swept");
        assert!(
            foreign.join("journal.bin").exists(),
            "undecryptable journal KEPT"
        );
        assert_eq!(removed.len(), 2);
    }

    /// An owner-export entry the walk cannot capture is recorded in
    /// journal.skip_reports, never silently omitted from a "complete"
    /// generation. Other entries still capture — a skip is per-entry,
    /// not fatal to the fleet.
    #[test]
    fn owner_export_entry_is_visibly_skipped_not_silently_dropped() {
        let src = tempdir("oe-src");
        fs::create_dir_all(src.join("tree")).unwrap();
        fs::write(src.join("tree/a.toml"), b"x = 1\n").unwrap();
        let descriptor = r#"{"schema_version":1,"module_id":"mixed","entries":[
            {"entry_id":"mixed/tree","class":"portable","mechanism":"filetree","path":"tree"},
            {"entry_id":"mixed/mid","class":"portable","mechanism":"owner-export","export_contract":{"op":"engram.export","version":1}}
        ]}"#;
        let plan = crate::catalog::plan(descriptor).unwrap();
        let bmk = [0x42u8; 32];
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: tempdir("oe-stage"),
        };
        let mut n: u128 = 0;
        let mut ids = move || {
            n += 1;
            n.to_le_bytes()
        };
        let journal = staging
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
            .unwrap();

        // The filetree entry captured; the owner-export entry is SKIPPED
        // WITH A REASON, not absent-without-trace.
        assert!(journal.entries.contains_key("mixed/tree"));
        assert!(!journal.entries.contains_key("mixed/mid"));
        assert!(
            journal.skip_reports.contains_key("mixed/mid"),
            "owner-export skip must be visible, got {:?}",
            journal.skip_reports
        );
        assert_eq!(
            journal
                .skip_reports
                .get("mixed/mid")
                .map(|reports| &reports[0].0),
            Some(&CaptureSkipCause::UnimplementedMechanism)
        );
    }

    #[cfg(unix)]
    #[test]
    fn portable_file_symlink_root_fails_before_staging_target_bytes() {
        use std::os::unix::fs::symlink;

        let src = tempdir("file-link-src");
        let target_dir = tempdir("file-link-target");
        let target = target_dir.join("secret.txt");
        fs::write(&target, b"outside-file-secret").unwrap();
        symlink(&target, src.join("declared")).unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/file","class":"portable","mechanism":"filetree","path":"declared"}
            ]}"#,
        )
        .unwrap();
        let bmk = [0x42u8; 32];
        let stage_dir = tempdir("file-link-stage");
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: stage_dir.clone(),
        };
        let mut ids = || [1; 16];

        let err = staging
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
            .expect_err("a portable file symlink root must stop the generation");
        assert!(
            matches!(err, StageError::SymlinkRoot(ref path) if path == &src.join("declared")),
            "the refusal must identify the symlink root, got {err:?}"
        );
        assert_eq!(
            fs::read_dir(stage_dir).unwrap().count(),
            0,
            "the symlink target must not produce staged ciphertext"
        );
    }

    #[cfg(unix)]
    #[test]
    fn portable_directory_symlink_root_fails_before_staging_target_bytes() {
        use std::os::unix::fs::symlink;

        let src = tempdir("dir-link-src");
        let target = tempdir("dir-link-target");
        fs::write(target.join("secret.txt"), b"outside-directory-secret").unwrap();
        symlink(&target, src.join("declared")).unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"declared"}
            ]}"#,
        )
        .unwrap();
        let bmk = [0x42u8; 32];
        let stage_dir = tempdir("dir-link-stage");
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: stage_dir.clone(),
        };
        let mut ids = || [1; 16];

        let err = staging
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
            .expect_err("a portable directory symlink root must stop the generation");
        assert!(
            matches!(err, StageError::SymlinkRoot(ref path) if path == &src.join("declared")),
            "the refusal must identify the symlink root, got {err:?}"
        );
        assert_eq!(
            fs::read_dir(stage_dir).unwrap().count(),
            0,
            "the symlink target must not produce staged ciphertext"
        );
    }

    #[cfg(unix)]
    #[test]
    fn portable_intermediate_symlink_is_refused_before_staging_target_bytes() {
        use std::os::unix::fs::symlink;

        let src = tempdir("intermediate-link-src");
        let target = tempdir("intermediate-link-target");
        fs::write(target.join("secret.txt"), b"outside-intermediate-secret").unwrap();
        symlink(&target, src.join("link")).unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/file","class":"portable","mechanism":"filetree","path":"link/secret.txt"}
            ]}"#,
        )
        .unwrap();
        let bmk = [0x42u8; 32];
        let stage_dir = tempdir("intermediate-link-stage");
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: stage_dir.clone(),
        };
        let minted = std::cell::Cell::new(0u128);
        let mut ids = || {
            let next = minted.get() + 1;
            minted.set(next);
            next.to_le_bytes()
        };

        let err = staging
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
            .expect_err("an intermediate symlink must stop the generation");
        assert!(
            matches!(err, StageError::SymlinkRoot(ref path) if path == &src.join("link")),
            "the refusal must identify the offending component, got {err:?}"
        );
        assert_eq!(minted.get(), 0, "the symlink target must not be sealed");
        assert_eq!(
            fs::read_dir(stage_dir).unwrap().count(),
            0,
            "the symlink target must not produce staged ciphertext"
        );
    }

    #[cfg(unix)]
    #[test]
    fn portable_deep_intermediate_symlink_checks_every_component() {
        use std::os::unix::fs::symlink;

        let src = tempdir("deep-link-src");
        fs::create_dir_all(src.join("a/b")).unwrap();
        let target = tempdir("deep-link-target");
        fs::create_dir_all(target.join("c")).unwrap();
        fs::write(target.join("c/secret.txt"), b"outside-deep-secret").unwrap();
        symlink(&target, src.join("a/b/link")).unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/file","class":"portable","mechanism":"filetree","path":"a/b/link/c/secret.txt"}
            ]}"#,
        )
        .unwrap();
        let bmk = [0x42u8; 32];
        let stage_dir = tempdir("deep-link-stage");
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: stage_dir.clone(),
        };
        let minted = std::cell::Cell::new(0u128);
        let mut ids = || {
            let next = minted.get() + 1;
            minted.set(next);
            next.to_le_bytes()
        };

        let err = staging
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
            .expect_err("a deep intermediate symlink must stop the generation");
        assert!(
            matches!(err, StageError::SymlinkRoot(ref path) if path == &src.join("a/b/link")),
            "the refusal must identify the deep offending component, got {err:?}"
        );
        assert_eq!(minted.get(), 0, "the symlink target must not be sealed");
        assert_eq!(
            fs::read_dir(stage_dir).unwrap().count(),
            0,
            "the symlink target must not produce staged ciphertext"
        );
    }

    #[cfg(unix)]
    #[test]
    fn excluded_intermediate_symlink_remains_unwalked() {
        use std::os::unix::fs::symlink;

        let src = tempdir("excluded-intermediate-src");
        fs::create_dir_all(src.join("portable")).unwrap();
        fs::write(src.join("portable/visible.txt"), b"visible").unwrap();
        fs::create_dir_all(src.join("excluded")).unwrap();
        let target = tempdir("excluded-intermediate-target");
        fs::write(target.join("secret.txt"), b"excluded-secret").unwrap();
        symlink(&target, src.join("excluded/link")).unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/portable","class":"portable","mechanism":"filetree","path":"portable"},
                {"entry_id":"m/local","class":"device-local","mechanism":"filetree","path":"excluded/link/secret.txt"}
            ]}"#,
        )
        .unwrap();
        let bmk = [0x42u8; 32];
        let stage_dir = tempdir("excluded-intermediate-stage");
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: stage_dir.clone(),
        };
        let mut n = 0u128;
        let mut ids = || {
            n += 1;
            n.to_le_bytes()
        };

        let journal = staging
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
            .unwrap();
        assert_eq!(journal.entries.len(), 1);
        assert_eq!(journal.entries["m/portable"][0].path, "visible.txt");
        assert!(!journal.entries.contains_key("m/local"));
        assert_eq!(
            fs::read_dir(stage_dir).unwrap().count(),
            2,
            "only the portable chunk and atomic framed journal may be staged"
        );
    }

    #[cfg(unix)]
    #[test]
    fn device_local_symlink_root_is_recorded_without_capturing_target() {
        use std::os::unix::fs::symlink;

        let src = tempdir("local-link-src");
        fs::create_dir_all(src.join("portable")).unwrap();
        fs::write(src.join("portable/visible.txt"), b"visible").unwrap();
        let target = tempdir("local-link-target");
        fs::write(target.join("secret.txt"), b"device-local-secret").unwrap();
        symlink(&target, src.join("local")).unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/portable","class":"portable","mechanism":"filetree","path":"portable"},
                {"entry_id":"m/local","class":"device-local","mechanism":"filetree","path":"local"}
            ]}"#,
        )
        .unwrap();
        let bmk = [0x42u8; 32];
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: tempdir("local-link-stage"),
        };
        let mut n = 0u128;
        let mut ids = || {
            n += 1;
            n.to_le_bytes()
        };

        let journal = staging
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
            .unwrap();
        assert_eq!(journal.entries.len(), 1);
        assert_eq!(journal.entries["m/portable"][0].path, "visible.txt");
        assert!(
            journal.skip_reports["m/local"][0]
                .1
                .contains("is a symlink and was not followed"),
            "the excluded symlink must carry a specific reason"
        );
        assert_eq!(
            journal
                .skip_reports
                .get("m/local")
                .map(|reports| &reports[0].0),
            Some(&CaptureSkipCause::ExcludedRootSymlink)
        );
        let captured = journal.entries["m/portable"][0]
            .chunks
            .iter()
            .flat_map(|chunk| staging.read_chunk(chunk).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(captured, b"visible");
    }

    #[test]
    fn single_file_root_capture_restores_at_declared_basename() {
        let src = tempdir("single-file-src");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("nested/root-file.txt"), b"single-file bytes").unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/file","class":"portable","mechanism":"filetree","path":"nested/root-file.txt"}
            ]}"#,
        )
        .unwrap();
        let bmk = [0x42u8; 32];
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: tempdir("single-file-stage"),
        };
        let mut n = 0u128;
        let mut ids = || {
            n += 1;
            n.to_le_bytes()
        };
        let journal = staging
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
            .unwrap();
        let item_path = &journal.entries["m/file"][0].path;
        assert_eq!(item_path, "root-file.txt");
        assert!(
            crate::restore::validate_restore_path(item_path),
            "capture must not emit a path the restore validator refuses"
        );

        let mut chunks = std::collections::BTreeMap::new();
        for chunk in &journal.entries["m/file"][0].chunks {
            chunks.insert(chunk.object_id, staging.read_chunk(chunk).unwrap());
        }
        let source = CapturedChunks(chunks);
        let entries = crate::publish::journal_to_entries(
            &journal,
            &crate::dedup::DedupMap::default(),
            staging.key_epoch,
            1,
        )
        .unwrap()
        .entries;
        let target_parent = tempdir("single-file-target");
        let target = target_parent.join("m_file");
        let mut targets = std::collections::BTreeMap::new();
        targets.insert("m/file".to_owned(), target.clone());
        let run = crate::restore::RestoreRun {
            scratch_dirs: Default::default(),
            targets,
            work_dir: tempdir("single-file-work"),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut restore_journal = MemoryRestoreJournal::default();
        run.prepare(&entries, &mut restore_journal).unwrap();
        let plan = run.plan_entry("m/file").unwrap();
        run.install_entry("m/file", &plan, &mut restore_journal, &|_| Ok(()))
            .unwrap();

        assert_eq!(
            fs::read(target.join("root-file.txt")).unwrap(),
            b"single-file bytes"
        );
    }

    #[test]
    fn single_file_root_without_valid_declared_basename_fails_capture() {
        use crate::catalog::{
            CaptureMechanism, CapturePlan, CursorAuthority, EntryRoot, PlannedEntry,
            WriterInteraction,
        };

        let source_file = tempdir("invalid-file-root").join("source");
        fs::write(&source_file, b"must not stage").unwrap();
        let declared_path = PathBuf::new();
        let plan = CapturePlan {
            module_id: "m".to_owned(),
            include: vec![PlannedEntry {
                entry_id: "m/file".to_owned(),
                mechanism: CaptureMechanism::Filetree,
                reason: None,
                rel_path: declared_path.clone(),
                root: EntryRoot::Data,
                cursor_authority: CursorAuthority::Offset,
                writer_interaction: WriterInteraction::None,
                export_contract: None,
                validate_hook: None,
                exclude_tables: Vec::new(),
                capture: None,
            }],
            excluded: Default::default(),
            excluded_filetrees: Vec::new(),
            settings_exclusions: Default::default(),
        };
        let bmk = [0x42u8; 32];
        let stage_dir = tempdir("invalid-file-stage");
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: stage_dir.clone(),
        };
        let mut ids = || [1; 16];

        let error = staging
            .capture_filetrees(&plan, CaptureRoots::data(&source_file), &mut ids, None)
            .expect_err("an unusable declared basename must fail the generation");
        assert!(
            matches!(error, StageError::InvalidItemPath(ref path) if path == &declared_path),
            "capture must return the typed invalid-path refusal, got {error:?}"
        );
        assert_eq!(fs::read_dir(stage_dir).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn real_file_and_directory_roots_capture_while_descendant_symlink_is_skipped() {
        use std::os::unix::fs::symlink;

        let src = tempdir("real-roots-src");
        fs::write(src.join("root-file.txt"), b"root-file").unwrap();
        fs::create_dir_all(src.join("root-dir")).unwrap();
        fs::write(src.join("root-dir/real.txt"), b"root-directory").unwrap();
        let outside = tempdir("real-roots-outside").join("secret.txt");
        fs::write(&outside, b"outside").unwrap();
        symlink(&outside, src.join("root-dir/link.txt")).unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/file","class":"portable","mechanism":"filetree","path":"root-file.txt"},
                {"entry_id":"m/dir","class":"portable","mechanism":"filetree","path":"root-dir"}
            ]}"#,
        )
        .unwrap();
        let bmk = [0x42u8; 32];
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: tempdir("real-roots-stage"),
        };
        let mut n = 0u128;
        let mut ids = || {
            n += 1;
            n.to_le_bytes()
        };

        let journal = staging
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
            .unwrap();
        let captured = |entry_id: &str| {
            journal.entries[entry_id][0]
                .chunks
                .iter()
                .flat_map(|chunk| staging.read_chunk(chunk).unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(captured("m/file"), b"root-file");
        assert_eq!(journal.entries["m/file"][0].path, "root-file.txt");
        assert!(crate::restore::validate_restore_path(
            &journal.entries["m/file"][0].path
        ));
        assert_eq!(captured("m/dir"), b"root-directory");
        assert_eq!(journal.entries["m/dir"].len(), 1);
        assert_eq!(
            journal.entries["m/dir"][0].path, "real.txt",
            "directory-root descendants must keep their existing relative paths"
        );
    }

    fn capture_candidate_paths(
        label: &str,
        item_paths: &[&str],
    ) -> (Result<Vec<StagedItem>, StageError>, PathBuf) {
        let source = tempdir(&format!("{label}-source"));
        let candidates = item_paths
            .iter()
            .enumerate()
            .map(|(index, item_path)| {
                let source_path = source.join(format!("source-{index}"));
                fs::write(&source_path, format!("content-{index}")).unwrap();
                (source_path, (*item_path).to_owned())
            })
            .collect();
        let stage_dir = tempdir(&format!("{label}-stage"));
        let bmk = [0x42u8; 32];
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: stage_dir.clone(),
        };
        let gear = Gear::derive(&bmk);
        let mut n = 0u128;
        let mut ids = || {
            n += 1;
            n.to_le_bytes()
        };
        let result = staging
            .capture_filetree_candidates(
                "m/tree",
                Path::new("tree"),
                candidates,
                &mut FiletreeSource::open(&source).unwrap(),
                &mut ids,
                &gear,
                None,
                None,
                None,
            )
            .map(|(items, _)| items);
        (result, stage_dir)
    }

    /// The candidate list is the exact handoff between walking and opening files.
    /// Supplying protocol spellings separately from the source filenames keeps the
    /// case-folding arm runnable on hosts that cannot create both names themselves.
    #[test]
    fn case_folded_filetree_paths_fail_before_any_object_is_staged() {
        let (result, stage_dir) =
            capture_candidate_paths("case-path-collision", &["Case.txt", "case.txt"]);

        let error = result.expect_err("case-folded paths must fail the whole capture");
        assert!(matches!(
            error,
            StageError::ItemPathCollision {
                ref entry_id,
                ref first,
                ref second,
            } if entry_id == "m/tree" && first == "Case.txt" && second == "case.txt"
        ));
        assert_eq!(
            fs::read_dir(stage_dir).unwrap().count(),
            0,
            "collision preflight must run before opening or staging either file"
        );
    }

    #[test]
    fn canonically_equivalent_filetree_paths_fail_with_both_spellings() {
        let nfc = "docs/caf\u{e9}.txt";
        let nfd = "docs/cafe\u{301}.txt";
        assert_ne!(nfc, nfd, "the fixture must contain distinct Rust strings");
        let (result, stage_dir) = capture_candidate_paths("unicode-path-collision", &[nfc, nfd]);

        let error = result.expect_err("canonically equivalent paths must fail capture");
        assert!(matches!(
            error,
            StageError::ItemPathCollision {
                ref entry_id,
                ref first,
                ref second,
            } if entry_id == "m/tree" && first == nfc && second == nfd
        ));
        assert_eq!(fs::read_dir(stage_dir).unwrap().count(), 0);
    }

    #[test]
    fn distinct_filetree_paths_capture_end_to_end() {
        let src = tempdir("distinct-paths-source");
        fs::create_dir_all(src.join("tree/dir")).unwrap();
        fs::create_dir_all(src.join("tree/dir2")).unwrap();
        fs::write(src.join("tree/dir/x"), b"first").unwrap();
        fs::write(src.join("tree/dir2/x"), b"second").unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
        )
        .unwrap();
        let bmk = [0x42u8; 32];
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: tempdir("distinct-paths-stage"),
        };
        let mut n = 0u128;
        let mut ids = || {
            n += 1;
            n.to_le_bytes()
        };

        let journal = staging
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
            .unwrap();
        let items = &journal.entries["m/tree"];
        assert!(journal.complete);
        assert_eq!(
            items
                .iter()
                .map(|item| item.path.as_str())
                .collect::<Vec<_>>(),
            vec!["dir/x", "dir2/x"]
        );
        let captured = items
            .iter()
            .map(|item| staging.read_item(item).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(captured, vec![b"first".to_vec(), b"second".to_vec()]);
    }

    #[test]
    fn excluded_path_absence_is_a_skip_not_a_portable_refusal() {
        let src = tempdir("excluded-preflight");
        fs::create_dir_all(src.join("present")).unwrap();
        let descriptor = r#"{"schema_version":1,"module_id":"m","entries":[
            {"entry_id":"m/present","class":"excluded","mechanism":"whole-db","path":"present","reason":"not backed up by policy"},
            {"entry_id":"m/absent","class":"excluded","mechanism":"filetree","path":"missing","reason":"temporary data"},
            {"entry_id":"m/optional","class":"device-local","mechanism":"filetree","path":"also-missing"}
        ]}"#;
        let plan = crate::catalog::plan(descriptor).unwrap();
        assert!(plan.include.is_empty());
        let roots = CaptureRoots::data(&src);
        assert!(roots.absent_portable_sources(&plan).unwrap().is_empty());
        assert_eq!(
            roots.absent_excluded_sources(&plan).unwrap(),
            vec![("m/absent".into(), src.join("missing"))]
        );
        let bmk = [0x42; 32];
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: tempdir("excluded-absent-stage"),
        };
        let journal = staging
            .capture_filetrees(&plan, roots, &mut || [3; 16], None)
            .expect("missing excluded source must not refuse capture");
        assert_eq!(
            journal.skip_reports["m/absent"][0].0,
            CaptureSkipCause::ExcludedPathAbsent
        );
        assert!(journal.skip_reports["m/absent"][0].1.contains("missing"));
        assert!(!journal.skip_reports.contains_key("m/present"));
    }

    /// A DECLARED PORTABLE PATH THAT DOES NOT EXIST FAILS THE WHOLE
    /// GENERATION, and that is the intended behaviour rather than an
    /// oversight worth softening.
    ///
    /// The two nearby outcomes are both worse. Recording the entry in
    /// `journal.skip_reports` (as this walk does for mechanisms it cannot
    /// capture) would publish a generation marked complete while
    /// silently missing data its own descriptor promised. Capturing the
    /// rest and reporting success would do the same thing more quietly.
    /// A declared portable path is a claim that
    /// the data exists and belongs in the backup; if it is absent,
    /// either the descriptor is wrong or the data is gone, and both want
    /// a human rather than a partial backup nobody inspects.
    ///
    /// The device-local arm is the control, and it is the one that makes
    /// this test say something: exactly the same absent path is a
    /// NON-EVENT when its class excludes it from capture, because such
    /// entries never reach the walk at all. So the refusal below is
    /// about the declared-portable claim, not about absence as such.
    #[test]
    fn an_absent_declared_path_is_fatal_when_portable_and_ignored_when_device_local() {
        let src = tempdir("absent-src");
        fs::create_dir_all(src.join("present")).unwrap();
        fs::write(src.join("present/a.toml"), b"x = 1\n").unwrap();
        let bmk = [0x42u8; 32];
        let capture = |descriptor: &str, dir: &str| {
            let plan = crate::catalog::plan(descriptor).unwrap();
            let staging = Staging {
                bmk: &bmk,
                chunker_bmk_epoch0: &bmk,
                account_id: [1; 16],
                keyset_id: [2; 16],
                key_epoch: 0,
                dir: tempdir(dir),
            };
            let mut n: u128 = 0;
            let mut ids = move || {
                n += 1;
                n.to_le_bytes()
            };
            staging.capture_filetrees(&plan, CaptureRoots::data(&src), &mut ids, None)
        };

        // Control: the absent path is declared DEVICE-LOCAL, so it is
        // excluded before the walk and its absence cannot be observed.
        let journal = capture(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/present","class":"portable","mechanism":"filetree","path":"present"},
                {"entry_id":"m/absent","class":"device-local","mechanism":"filetree","path":"nowhere"}
            ]}"#,
            "absent-local",
        )
        .expect("an absent device-local path must not disturb capture");
        assert!(journal.entries.contains_key("m/present"));
        assert!(
            journal.skip_reports.is_empty(),
            "an excluded entry is not a skip: it never enters the walk, got {:?}",
            journal.skip_reports
        );

        // Treatment: the same absent path declared PORTABLE fails the
        // capture outright — no journal, so no generation can be
        // published claiming to contain it.
        let err = capture(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/present","class":"portable","mechanism":"filetree","path":"present"},
                {"entry_id":"m/absent","class":"portable","mechanism":"filetree","path":"nowhere"}
            ]}"#,
            "absent-portable",
        )
        .expect_err("an absent declared portable path must refuse, not partially capture");
        assert!(
            matches!(err, StageError::Io(ref e) if e.kind() == std::io::ErrorKind::NotFound),
            "the refusal must name the missing path, got {err:?}"
        );
    }

    #[test]
    fn typed_roots_capture_bytes_from_the_declared_base() {
        let data = tempdir("roots-data");
        let config_home = tempdir("roots-config");
        for root in [&data, &config_home] {
            fs::create_dir_all(root.join("shared")).unwrap();
        }
        fs::write(data.join("shared/value.txt"), b"data-directory bytes").unwrap();
        fs::write(config_home.join("shared/value.txt"), b"config-home bytes").unwrap();

        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/config","class":"portable","mechanism":"filetree","root":"config-home","path":"shared"},
                {"entry_id":"m/data","class":"portable","mechanism":"filetree","path":"shared"}
            ]}"#,
        )
        .unwrap();
        let bmk = [0x42u8; 32];
        let staging = Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: tempdir("roots-stage"),
        };
        let mut n: u128 = 0;
        let mut ids = move || {
            n += 1;
            n.to_le_bytes()
        };

        let journal = staging
            .capture_filetrees(
                &plan,
                CaptureRoots::new(&data, Some(&config_home)),
                &mut ids,
                None,
            )
            .unwrap();
        let captured = |entry_id: &str| {
            journal.entries[entry_id][0]
                .chunks
                .iter()
                .flat_map(|chunk| staging.read_chunk(chunk).unwrap())
                .collect::<Vec<_>>()
        };

        assert_eq!(captured("m/config"), b"config-home bytes");
        assert_eq!(captured("m/data"), b"data-directory bytes");
    }

    #[test]
    fn an_absent_config_home_path_is_fatal_only_when_portable() {
        let data = tempdir("missing-config-data");
        let config_home = tempdir("missing-config-home");
        fs::create_dir_all(data.join("present")).unwrap();
        fs::write(data.join("present/value.txt"), b"present").unwrap();
        let bmk = [0x42u8; 32];
        let capture = |descriptor: &str, label: &str| {
            let plan = crate::catalog::plan(descriptor).unwrap();
            let staging = Staging {
                bmk: &bmk,
                chunker_bmk_epoch0: &bmk,
                account_id: [1; 16],
                keyset_id: [2; 16],
                key_epoch: 0,
                dir: tempdir(label),
            };
            let mut n: u128 = 0;
            let mut ids = move || {
                n += 1;
                n.to_le_bytes()
            };
            staging.capture_filetrees(
                &plan,
                CaptureRoots::new(&data, Some(&config_home)),
                &mut ids,
                None,
            )
        };

        let journal = capture(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/present","class":"portable","mechanism":"filetree","path":"present"},
                {"entry_id":"m/config","class":"device-local","mechanism":"filetree","root":"config-home","path":"nowhere"}
            ]}"#,
            "missing-config-device-local",
        )
        .expect("an absent device-local config path must not disturb capture");
        assert!(journal.entries.contains_key("m/present"));
        assert!(journal.skip_reports.is_empty());

        let err = capture(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/config","class":"portable","mechanism":"filetree","root":"config-home","path":"nowhere"}
            ]}"#,
            "missing-config-portable",
        )
        .expect_err("a missing portable config-home path must stop capture");
        assert!(
            matches!(err, StageError::Io(ref error) if error.kind() == std::io::ErrorKind::NotFound),
            "the refusal must name the missing path, got {err:?}"
        );
    }
}

#[cfg(test)]
mod dedup_skip_tests {
    //! Capture-time dedup: consulting the map BEFORE sealing turns a hit
    //! into a skip (a hash + lookup) instead of a compress + encrypt +
    //! write + fsync that publication would discard. These tests pin the
    //! load-bearing properties: the publication plan is unchanged by
    //! skipping, skipping does no local work, an absent/empty map degrades
    //! to seal-everything, the durability barrier narrows to the locally
    //! staged set, and journals written before the `staged_locally` field
    //! still fsync everything they reference.

    use super::*;
    use crate::dedup::{DedupMap, MapRow};
    use crate::publish::journal_to_entries;

    fn tempdir(label: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "engram-skip-{label}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn staging<'a>(bmk: &'a [u8; 32], dir: PathBuf) -> Staging<'a> {
        Staging {
            bmk,
            chunker_bmk_epoch0: bmk,
            account_id: [0xA1; 16],
            keyset_id: [0xB2; 16],
            key_epoch: 0,
            dir,
        }
    }

    fn seq_minter() -> impl FnMut() -> [u8; 16] {
        let mut n: u128 = 0;
        move || {
            n += 1;
            n.to_le_bytes()
        }
    }

    /// Pseudo-random bytes large enough to chunk into several pieces under
    /// the gear chunker, so a capture mixes more than one chunk.
    fn random_bytes(len: usize, mut seed: u64) -> Vec<u8> {
        (0..len)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect()
    }

    /// One filetree entry over a single multi-chunk file.
    fn write_source(label: &str) -> (PathBuf, crate::catalog::CapturePlan) {
        let src = tempdir(label);
        fs::create_dir_all(src.join("tree")).unwrap();
        fs::write(src.join("tree/data.bin"), random_bytes(1_500_000, 0xC0FFEE)).unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
        )
        .unwrap();
        (src, plan)
    }

    fn all_chunks(journal: &Journal) -> Vec<ChunkRef> {
        journal
            .entries
            .values()
            .flatten()
            .flat_map(|i| i.chunks.iter().cloned())
            .collect()
    }

    /// Count chunk files in a staging dir (everything but the two journal
    /// commit-marker files).
    fn chunk_file_count(dir: &Path) -> usize {
        fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name != "journal.bin" && name != "journal.id")
            .count()
    }

    #[cfg(unix)]
    #[test]
    fn staging_directories_objects_and_journal_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let bmk = [0x41; 32];
        let (src, plan) = write_source("private");
        let root = tempdir("private-stage");
        let st = staging(&bmk, root.join("staging/generation"));
        let mut mint = seq_minter();
        let journal = st
            .capture_filetrees_uncommitted(&plan, CaptureRoots::data(&src), &mut mint, None)
            .unwrap();
        st.seal_slab(b"slab", &mut mint).unwrap();
        #[cfg(feature = "capture-db")]
        st.seal_pagemap(b"map", &mut mint).unwrap();
        st.write_journal(&journal, &mut mint, &[]).unwrap();
        for path in [root.join("staging"), st.dir.clone()] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        let files: Vec<_> = fs::read_dir(&st.dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert!(files.len() >= 4);
        for path in files {
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "{}",
                path.display()
            );
        }
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(src).unwrap();
    }

    #[test]
    fn capture_cost_counts_existing_source_and_staged_lengths() {
        let bmk = [0x41u8; 32];
        let (src, plan) = write_source("capture-cost");
        let journal = staging(&bmk, tempdir("capture-cost-stage"))
            .capture_filetrees_uncommitted(&plan, CaptureRoots::data(&src), &mut seq_minter(), None)
            .unwrap();
        let staged_wire = all_chunks(&journal).into_iter().fold(0u64, |total, chunk| {
            total.saturating_add(chunk.wire_len.expect("local wire length"))
        });

        assert_eq!(
            journal.capture_cost.source_bytes_read, 1_500_000,
            "the meter must count the bytes the stream actually consumed"
        );
        assert_eq!(
            journal.capture_cost.local_bytes_written, staged_wire,
            "the meter must reuse sealed lengths rather than walking staging"
        );
        assert!(staged_wire > 0, "the write-side assertion needs local work");
    }

    /// The central correctness claim: skipping changes nothing about the
    /// publication plan. For the same map, the DedupSplit built from a
    /// skip-capture journal is field-for-field identical to the one built
    /// from the seal-everything journal of the same source — same entries,
    /// same upload ids, same pin ids. The seal-everything journal is the
    /// skip journal with each skipped chunk given the freshly-sealed local
    /// object id today's path would have minted (which the publication
    /// lookup discards in favour of the remote pin).
    #[test]
    fn skip_produces_the_same_dedup_split_as_seal_everything() {
        let bmk = [0x42u8; 32];
        let (src, plan) = write_source("eq");

        // Learn the chunk digests with a seal-everything capture, then hit
        // the FIRST chunk only — the journal must mix one pin with uploads.
        let learned = staging(&bmk, tempdir("eq-learn"))
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut seq_minter(), None)
            .unwrap();
        let chunks = all_chunks(&learned);
        assert!(chunks.len() >= 2, "multi-chunk source required");
        let remote_id = [0xEE; 16];
        let mut map = DedupMap::default();
        map.insert(
            chunks[0].digest,
            MapRow {
                object_id: remote_id,
                encoding_id: 1,
                key_epoch: 0,
                raw_len: chunks[0].raw_len,
                slice: None,
                wire_len: chunks[0].wire_len,
                wire_b3: chunks[0].wire_b3,
            },
        );

        let journal_skip = staging(&bmk, tempdir("eq-skip"))
            .capture_filetrees(
                &plan,
                CaptureRoots::data(&src),
                &mut seq_minter(),
                Some(&map),
            )
            .unwrap();
        // The hit chunk really skipped (remote id, not local).
        let skip_chunks = all_chunks(&journal_skip);
        assert!(!skip_chunks[0].staged_locally);
        assert_eq!(skip_chunks[0].object_id, remote_id);

        // Today's seal-everything journal: identical except the skipped
        // chunk carries a freshly-sealed local id (discarded downstream).
        let mut journal_seal = journal_skip.clone();
        let mut fresh: u128 = 0x00AA_0000;
        for item in journal_seal.entries.values_mut().flatten() {
            for c in item.chunks.iter_mut() {
                if !c.staged_locally {
                    fresh += 1;
                    c.object_id = fresh.to_le_bytes();
                    c.staged_locally = true;
                }
            }
        }

        let split_skip = journal_to_entries(&journal_skip, &map, 0, 123).unwrap();
        let split_seal = journal_to_entries(&journal_seal, &map, 0, 123).unwrap();

        assert_eq!(split_skip.entries, split_seal.entries, "entries diverged");
        assert_eq!(
            split_skip.upload_ids, split_seal.upload_ids,
            "upload set diverged"
        );
        assert_eq!(split_skip.pin_ids, split_seal.pin_ids, "pin set diverged");
        assert_eq!(
            split_skip.pin_ids,
            vec![remote_id],
            "hit pins the remote id"
        );
        assert_eq!(
            split_skip.upload_ids.len(),
            chunks.len() - 1,
            "every non-hit chunk uploads"
        );
    }

    /// A source whose chunks are ALL in the map seals nothing: no chunk
    /// files land in the staging dir, yet the journal still references
    /// every chunk under its remembered remote id.
    #[test]
    fn skip_writes_no_chunk_files_for_hits() {
        let bmk = [0x43u8; 32];
        let (src, plan) = write_source("allhits");

        let learned = staging(&bmk, tempdir("ah-learn"))
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut seq_minter(), None)
            .unwrap();
        let chunks = all_chunks(&learned);
        assert!(!chunks.is_empty());

        // Map every chunk digest to a distinct remembered remote id.
        let mut map = DedupMap::default();
        let mut remote = 0xB0u128;
        let mut expected: std::collections::BTreeMap<[u8; 32], [u8; 16]> =
            std::collections::BTreeMap::new();
        for c in &chunks {
            remote += 1;
            let id = remote.to_le_bytes();
            map.insert(
                c.digest,
                MapRow {
                    object_id: id,
                    encoding_id: 1,
                    key_epoch: 0,
                    raw_len: c.raw_len,
                    slice: None,
                    wire_len: c.wire_len,
                    wire_b3: c.wire_b3,
                },
            );
            expected.insert(c.digest, id);
        }

        let st = staging(&bmk, tempdir("ah-skip"));
        let journal = st
            .capture_filetrees(
                &plan,
                CaptureRoots::data(&src),
                &mut seq_minter(),
                Some(&map),
            )
            .unwrap();

        assert_eq!(
            chunk_file_count(&st.dir),
            0,
            "every chunk hit; nothing may be sealed locally"
        );
        for c in all_chunks(&journal) {
            assert!(!c.staged_locally, "hit chunk must be marked skipped");
            assert_eq!(
                c.object_id, expected[&c.digest],
                "skipped chunk records the remembered remote id"
            );
        }
    }

    /// An absent map (offline capture) and an empty map both degrade to
    /// exactly today's seal-everything behaviour: identical chunk refs
    /// (digest, length, local flag) and the same sealed file set. Object
    /// ids and nonces are random by design and are deliberately not
    /// asserted on.
    #[test]
    fn none_and_empty_map_degrade_to_seal_everything() {
        let bmk = [0x44u8; 32];
        let (src, plan) = write_source("degrade");

        let st_none = staging(&bmk, tempdir("dg-none"));
        let j_none = st_none
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut seq_minter(), None)
            .unwrap();
        let st_empty = staging(&bmk, tempdir("dg-empty"));
        let j_empty = st_empty
            .capture_filetrees(
                &plan,
                CaptureRoots::data(&src),
                &mut seq_minter(),
                Some(&DedupMap::default()),
            )
            .unwrap();

        let refs = |j: &Journal| -> Vec<([u8; 32], u64, bool)> {
            all_chunks(j)
                .iter()
                .map(|c| (c.digest, c.raw_len, c.staged_locally))
                .collect()
        };
        assert_eq!(
            refs(&j_none),
            refs(&j_empty),
            "None and empty map must chunk identically"
        );
        assert!(
            all_chunks(&j_none).iter().all(|c| c.staged_locally),
            "None map seals everything locally"
        );
        assert!(
            all_chunks(&j_empty).iter().all(|c| c.staged_locally),
            "empty map seals everything locally"
        );
        let n = all_chunks(&j_none).len();
        assert_eq!(
            chunk_file_count(&st_none.dir),
            n,
            "None map writes every chunk"
        );
        assert_eq!(
            chunk_file_count(&st_empty.dir),
            n,
            "empty map writes every chunk"
        );
    }

    /// A journal that mixes skipped and locally-staged chunks passes the
    /// durability barrier without error (the barrier must not try to open
    /// a skipped chunk's nonexistent file) and is accepted by resume.
    #[test]
    fn mixed_journal_object_sync_skips_remote_chunks_and_resumes() {
        let bmk = [0x45u8; 32];
        let (src, plan) = write_source("mixed");

        let learned = staging(&bmk, tempdir("mx-learn"))
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut seq_minter(), None)
            .unwrap();
        let chunks = all_chunks(&learned);
        assert!(chunks.len() >= 2);
        // Hit the first chunk only → a genuine mix of skipped and staged.
        let mut map = DedupMap::default();
        map.insert(
            chunks[0].digest,
            MapRow {
                object_id: [0x99; 16],
                encoding_id: 1,
                key_epoch: 0,
                raw_len: chunks[0].raw_len,
                slice: None,
                wire_len: chunks[0].wire_len,
                wire_b3: chunks[0].wire_b3,
            },
        );

        let st = staging(&bmk, tempdir("mx-skip"));
        let journal = st
            .capture_filetrees(
                &plan,
                CaptureRoots::data(&src),
                &mut seq_minter(),
                Some(&map),
            )
            .unwrap();
        assert!(journal.complete);

        let mixed = all_chunks(&journal);
        assert!(
            mixed.iter().any(|c| !c.staged_locally),
            "has a skipped chunk"
        );
        assert!(mixed.iter().any(|c| c.staged_locally), "has a local chunk");

        // Object sync iterates only locally-staged chunks; opening a skipped
        // chunk's absent file would fail, so a clean run proves the narrowing.
        st.sync_staged_objects(&journal, &[]).unwrap();
        // Only the non-hit chunks were written.
        assert_eq!(chunk_file_count(&st.dir), chunks.len() - 1);
        // The mixed journal is the resume authority.
        assert_eq!(st.resume().unwrap(), journal);
    }

    #[test]
    fn journal_barrier_requires_every_additional_staged_object() {
        let bmk = [0x47u8; 32];
        let st = staging(&bmk, tempdir("additional-object"));
        fs::create_dir_all(&st.dir).unwrap();
        let journal = Journal {
            module_id: "barrier".into(),
            complete: true,
            ..Default::default()
        };
        let manifest_id = [0xA7; 16];
        let mut mint = seq_minter();

        let error = st
            .write_journal(&journal, &mut mint, &[manifest_id])
            .unwrap_err();
        assert!(matches!(
            error,
            StageError::Io(ref source) if source.kind() == std::io::ErrorKind::NotFound
        ));
        assert!(
            !st.dir.join("journal.bin").exists(),
            "staged objects must sync before journal creation"
        );

        fs::write(st.dir.join(hex(&manifest_id)), b"manifest").unwrap();
        st.write_journal(&journal, &mut mint, &[manifest_id])
            .unwrap();
        assert_eq!(st.resume().unwrap(), journal);
    }

    /// A journal serialized by the pre-field format (no `staged_locally`
    /// member) still deserializes — every chunk defaults to staged-locally
    /// — and still drives the barrier to fsync every referenced chunk. The
    /// old-format JSON is constructed by hand, not round-tripped through
    /// the new struct.
    #[test]
    fn old_format_journal_defaults_to_fsync_everything() {
        let bmk = [0x46u8; 32];
        let (src, plan) = write_source("compat");
        let st = staging(&bmk, tempdir("bc"));
        let journal = st
            .capture_filetrees(&plan, CaptureRoots::data(&src), &mut seq_minter(), None)
            .unwrap();
        let chunks = all_chunks(&journal);
        assert!(!chunks.is_empty());

        // Hand-build old-format chunk objects: object_id + digest + raw_len
        // ONLY, no staged_locally member. They reference the real staged
        // files so the barrier has something to fsync.
        let chunks_json = chunks
            .iter()
            .map(|c| {
                format!(
                    r#"{{"object_id":[{}],"digest":[{}],"raw_len":{}}}"#,
                    c.object_id
                        .iter()
                        .map(|b| b.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    c.digest
                        .iter()
                        .map(|b| b.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    c.raw_len
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let old_json = format!(
            r#"{{"module_id":"m","entries":{{"m/tree":[{{"path":"data.bin","raw_len":0,"digest":[{}],"chunks":[{}]}}]}},"skipped":{{}},"complete":true}}"#,
            vec!["0"; 32].join(","),
            chunks_json
        );
        // Sanity: the constructed JSON really omits the new field.
        assert!(!old_json.contains("staged_locally"));

        let old: Journal = serde_json::from_str(&old_json).unwrap();
        assert!(
            all_chunks(&old).iter().all(|c| c.staged_locally),
            "absent field defaults to staged-locally (the safe value)"
        );
        // Every referenced chunk is a real staged file, so the barrier
        // fsyncs them all without error.
        st.sync_staged_objects(&old, &[]).unwrap();
    }
}

#[cfg(test)]
mod capture_hold_tests {
    //! `writer_interaction: quiesce-required` is honoured only if the walk is
    //! bracketed by the owner's hold. These tests pin the bracket's order, the
    //! release-on-failure guarantee, the refusal → generation-failure rule, and
    //! the control that other interactions never ask for a hold.

    use super::*;
    use crate::catalog::{
        CaptureMechanism, CapturePlan, CursorAuthority, EntryRoot, PlannedEntry, WriterInteraction,
    };
    use std::sync::{Arc, Mutex};

    fn tempdir(label: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("engram-hold-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Records every call in order and observes the source tree between hold
    /// and release, so the test can prove the walk happened INSIDE the hold.
    struct ScriptedHold {
        grant: bool,
        log: Arc<Mutex<Vec<String>>>,
        /// A marker file the hold WRITES into the source tree when it grants,
        /// and removes on release. If the captured items contain the marker,
        /// the walk ran between hold and release.
        marker: PathBuf,
        /// When set, granting the hold REMOVES this path first, so the walk
        /// that follows fails; used to prove release runs on the error exit.
        remove_on_grant: Option<PathBuf>,
    }

    impl CaptureHold for ScriptedHold {
        fn hold(
            &mut self,
            module_id: &str,
            entry_id: &str,
            capture_id: &str,
            deadline: std::time::Duration,
        ) -> HoldOutcome {
            self.log.lock().unwrap().push(format!(
                "hold {module_id} {entry_id} {capture_id} {deadline:?}"
            ));
            if self.grant {
                if let Some(path) = &self.remove_on_grant {
                    fs::remove_dir_all(path).unwrap();
                }
                let _ = fs::write(&self.marker, b"held");
                HoldOutcome::Held {
                    hold_id: "h-1".into(),
                }
            } else {
                HoldOutcome::Refused {
                    reason: "session_active, live_sessions: 1".into(),
                }
            }
        }
        fn release(&mut self, module_id: &str, hold_id: &str) {
            self.log
                .lock()
                .unwrap()
                .push(format!("release {module_id} {hold_id}"));
            let _ = fs::remove_file(&self.marker);
        }
    }

    fn plan(interaction: WriterInteraction) -> CapturePlan {
        CapturePlan {
            module_id: "owner".to_owned(),
            include: vec![PlannedEntry {
                entry_id: "owner/tree".to_owned(),
                mechanism: CaptureMechanism::Filetree,
                reason: None,
                rel_path: PathBuf::from("tree"),
                root: EntryRoot::Data,
                cursor_authority: CursorAuthority::Offset,
                writer_interaction: interaction,
                export_contract: None,
                validate_hook: None,
                exclude_tables: Vec::new(),
                capture: None,
            }],
            excluded: Default::default(),
            excluded_filetrees: Vec::new(),
            settings_exclusions: Default::default(),
        }
    }

    fn staging(dir: &Path) -> Staging<'static> {
        static BMK: [u8; 32] = [0x42; 32];
        Staging {
            bmk: &BMK,
            chunker_bmk_epoch0: &BMK,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: dir.to_path_buf(),
        }
    }

    fn run(
        interaction: WriterInteraction,
        grant: bool,
    ) -> (Result<Journal, StageError>, Vec<String>) {
        let source = tempdir("src");
        fs::create_dir_all(source.join("tree")).unwrap();
        fs::write(source.join("tree/a.txt"), b"alpha").unwrap();
        let stage = tempdir("stage");
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut hold = ScriptedHold {
            grant,
            log: log.clone(),
            marker: source.join("tree/held.marker"),
            remove_on_grant: None,
        };
        let mut ids = || [7; 16];
        let result = staging(&stage).capture_filetrees_uncommitted_with_holds(
            &plan(interaction),
            CaptureRoots::data(&source),
            &mut ids,
            None,
            CaptureHoldContext {
                hold: &mut hold,
                capture_id: "cap-1",
            },
            &mut NoPublishedHead,
        );
        let log = log.lock().unwrap().clone();
        (result, log)
    }

    #[test]
    fn a_quiesce_required_entry_is_walked_inside_the_hold() {
        let (result, log) = run(WriterInteraction::QuiesceRequired, true);
        let journal = result.expect("granted hold captures");
        assert_eq!(
            log,
            vec![
                "hold owner owner/tree cap-1 60s".to_string(),
                "release owner h-1".to_string()
            ]
        );
        // The marker exists only between hold and release; capturing it proves
        // the walk ran inside the bracket, not before or after it.
        let items = &journal.entries["owner/tree"];
        assert!(
            items.iter().any(|item| item.path.ends_with("held.marker")),
            "walk must run while the hold is granted; captured: {:?}",
            items.iter().map(|i| i.path.clone()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn filetrees_capture_serially_in_catalog_order_within_each_pass() {
        use std::time::Instant;

        struct Walk {
            entry_id: String,
            started: Instant,
            finished: Option<Instant>,
        }

        struct ObservedHold {
            source: PathBuf,
            walks: Vec<Walk>,
        }

        impl CaptureHold for ObservedHold {
            fn hold(
                &mut self,
                _: &str,
                entry_id: &str,
                _: &str,
                _: std::time::Duration,
            ) -> HoldOutcome {
                let path = entry_id.strip_prefix("owner/").unwrap();
                fs::write(self.source.join(path).join("held.marker"), entry_id).unwrap();
                self.walks.push(Walk {
                    entry_id: entry_id.to_owned(),
                    started: Instant::now(),
                    finished: None,
                });
                HoldOutcome::Held {
                    hold_id: entry_id.to_owned(),
                }
            }

            fn release(&mut self, _: &str, hold_id: &str) {
                let path = hold_id.strip_prefix("owner/").unwrap();
                fs::remove_file(self.source.join(path).join("held.marker")).unwrap();
                let walk = self
                    .walks
                    .iter_mut()
                    .find(|walk| walk.entry_id == hold_id)
                    .unwrap();
                walk.finished = Some(Instant::now());
            }
        }

        // Hold/release bracket the real source walk. Each marker exists only
        // inside that bracket, so its captured digest also proves the source
        // was read between the recorded start and finish, not just queued.
        let source = tempdir("entry-order-src");
        let stage = tempdir("entry-order-stage");
        for path in ["z-tree", "a-tree", "z-late", "a-late"] {
            fs::create_dir_all(source.join(path)).unwrap();
        }
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"owner","entries":[
                {"entry_id":"owner/z-tree","class":"portable","mechanism":"filetree","path":"z-tree","writer_interaction":"quiesce-required"},
                {"entry_id":"owner/z-late","class":"portable","mechanism":"filetree","path":"z-late","writer_interaction":"quiesce-required","capture":"after_databases"},
                {"entry_id":"owner/a-tree","class":"portable","mechanism":"filetree","path":"a-tree","writer_interaction":"quiesce-required"},
                {"entry_id":"owner/a-late","class":"portable","mechanism":"filetree","path":"a-late","writer_interaction":"quiesce-required","capture":"after_databases"}
            ]}"#,
        )
        .unwrap();
        let mut hold = ObservedHold {
            source: source.clone(),
            walks: Vec::new(),
        };
        let mut next_id = 0u8;
        let mut mint = || {
            next_id += 1;
            [next_id; 16]
        };
        for (pass, expected) in [
            (CapturePass::FiletreeOnly, ["owner/z-tree", "owner/a-tree"]),
            (
                CapturePass::AfterDatabasesFiletreeOnly,
                ["owner/z-late", "owner/a-late"],
            ),
        ] {
            hold.walks.clear();
            let journal = staging(&stage)
                .capture_pass_uncommitted(
                    &plan,
                    CaptureRoots::data(&source),
                    &mut mint,
                    None,
                    CaptureHoldContext {
                        hold: &mut hold,
                        capture_id: "entry-order",
                    },
                    &mut NoPublishedHead,
                    pass,
                )
                .unwrap();
            assert_eq!(
                hold.walks
                    .iter()
                    .map(|walk| walk.entry_id.as_str())
                    .collect::<Vec<_>>(),
                expected,
                "{pass:?} must preserve catalog order, not entry-id sort order"
            );
            for walk in &hold.walks {
                assert!(walk.started <= walk.finished.expect("the source walk finished"));
            }
            assert!(
                hold.walks[0].finished.unwrap() <= hold.walks[1].started,
                "{pass:?}: the previous source walk must finish before the next starts"
            );
            assert_eq!(journal.entries.len(), 2);
            for entry_id in expected {
                let items = &journal.entries[entry_id];
                assert_eq!(items.len(), 1);
                assert_eq!(items[0].path, "held.marker");
                assert_eq!(
                    items[0].digest,
                    *blake3::hash(entry_id.as_bytes()).as_bytes()
                );
            }
        }
        fs::remove_dir_all(source).unwrap();
        fs::remove_dir_all(stage).unwrap();
    }

    #[test]
    fn a_refused_hold_fails_the_generation_with_the_owners_reason() {
        let (result, log) = run(WriterInteraction::QuiesceRequired, false);
        let error = result.expect_err("a refused hold must not produce a generation");
        let text = format!("{error:?}");
        assert!(text.contains("owner/tree"), "{text}");
        assert!(text.contains("session_active, live_sessions: 1"), "{text}");
        assert_eq!(log, vec!["hold owner owner/tree cap-1 60s".to_string()]);
    }

    #[test]
    fn other_interactions_never_ask_for_a_hold() {
        for interaction in [WriterInteraction::None, WriterInteraction::BackupApiLive] {
            let (result, log) = run(interaction, false);
            result.expect("no hold, no refusal, capture proceeds");
            assert!(log.is_empty(), "{interaction:?} asked for a hold: {log:?}");
        }
    }

    #[test]
    fn the_hold_is_released_when_the_walk_fails() {
        // The tree exists at planning time and vanishes once the hold is
        // granted (an owner that moves its store aside is one way this
        // happens), so the walk itself fails; the hold taken before it must
        // still be released.
        let source = tempdir("src-fail");
        fs::create_dir_all(source.join("tree")).unwrap();
        fs::write(source.join("tree/a.txt"), b"alpha").unwrap();
        let stage = tempdir("stage-fail");
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut hold = ScriptedHold {
            grant: true,
            log: log.clone(),
            marker: source.join("held.marker"),
            remove_on_grant: Some(source.join("tree")),
        };
        let mut ids = || [7; 16];
        let the_plan = plan(WriterInteraction::QuiesceRequired);
        let result = staging(&stage).capture_filetrees_uncommitted_with_holds(
            &the_plan,
            CaptureRoots::data(&source),
            &mut ids,
            None,
            CaptureHoldContext {
                hold: &mut hold,
                capture_id: "cap-2",
            },
            &mut NoPublishedHead,
        );
        result.expect_err("a vanished root fails the walk");
        let log = log.lock().unwrap().clone();
        assert_eq!(
            log.last().map(String::as_str),
            Some("release owner h-1"),
            "{log:?}"
        );
    }

    #[test]
    fn the_default_hold_refuses_so_an_unwired_caller_cannot_capture_live() {
        let out = NoCaptureHold.hold("m", "m/e", "cap", CAPTURE_HOLD_DEADLINE);
        assert!(matches!(out, HoldOutcome::Refused { .. }));
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;

    fn directory(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "engram-audit-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn plan() -> CapturePlan {
        crate::catalog::plan(r#"{"schema_version":1,"module_id":"m","entries":[{"entry_id":"m/files","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap()
    }

    #[test]
    fn large_file_chunks_are_deduplicated_across_one_entry() {
        let root = directory("intra-entry-dedup");
        fs::create_dir(root.join("tree")).unwrap();
        let bytes = vec![0x55; crate::filetree_pack::PACK_MEMBER_MAX as usize + 1];
        fs::write(root.join("tree/a"), &bytes).unwrap();
        fs::write(root.join("tree/b"), &bytes).unwrap();
        let journal = capture(&root, &[3; 32], &[3; 32], 0, None);
        let items = &journal.entries["m/files"];
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].chunks, items[1].chunks);
        assert_eq!(journal.filetree["m/files"].closure_objects, 1);
        fs::remove_dir_all(root).unwrap();
    }

    fn capture(
        root: &Path,
        bmk: &[u8; 32],
        epoch0: &[u8; 32],
        epoch: u32,
        dedup: Option<&DedupMap>,
    ) -> Journal {
        let staging = Staging {
            bmk,
            chunker_bmk_epoch0: epoch0,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: epoch,
            dir: root.join(format!("stage-{epoch}")),
        };
        let mut next = 0u128;
        staging
            .capture_filetrees(
                &plan(),
                CaptureRoots::data(root),
                &mut || {
                    next += 1;
                    next.to_le_bytes()
                },
                dedup,
            )
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn unrepresentable_names_skip_only_their_files() {
        use std::os::unix::ffi::OsStringExt;
        let root = directory("names");
        fs::create_dir_all(root.join("tree")).unwrap();
        fs::write(root.join("tree/good"), b"good").unwrap();
        let invalid = root
            .join("tree")
            .join(std::ffi::OsString::from_vec(vec![b'n', 0xff]));
        let backslash = root.join("tree/a\\b");
        let invalid_supported = match fs::write(&invalid, b"bad") {
            Ok(()) => true,
            Err(error) if error.raw_os_error() == Some(libc::EILSEQ) => {
                eprintln!("non-UTF-8 filesystem fixture skipped: filesystem rejects illegal byte sequences; checking native path conversion directly");
                assert!(filetree_item_path(&root.join("tree"), &invalid, Some("tree")).is_none());
                false
            }
            Err(error) => panic!("creating invalid-name fixture: {error}"),
        };
        fs::write(&backslash, b"bad").unwrap();
        let journal = capture(&root, &[3; 32], &[3; 32], 0, None);
        assert_eq!(
            journal.entries["m/files"]
                .iter()
                .map(|i| i.path.as_str())
                .collect::<Vec<_>>(),
            vec!["good"]
        );
        assert_eq!(
            journal.skip_reports["m/files"][0].0,
            CaptureSkipCause::UnrepresentableItemPath
        );
        assert!(journal.skip_reports["m/files"][0]
            .1
            .contains(&hex(backslash.as_os_str().as_encoded_bytes())));
        if invalid_supported {
            assert!(journal.skip_reports["m/files"][0]
                .1
                .contains(&hex(invalid.as_os_str().as_encoded_bytes())));
        }
        assert!(journal.skip_reports["m/files"][0].1.len() < 17 * 1024);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn capture_publishes_real_permission_bits() {
        use std::os::unix::fs::PermissionsExt;
        let root = directory("modes");
        fs::create_dir_all(root.join("tree")).unwrap();
        for (name, bytes, mode) in [
            ("exec", vec![1; 32], 0o755),
            ("empty", vec![], 0o640),
            ("large", vec![2; 2 * 1024 * 1024], 0o750),
        ] {
            let path = root.join("tree").join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }
        let journal = capture(&root, &[3; 32], &[3; 32], 0, None);
        let split =
            crate::publish::journal_to_entries(&journal, &DedupMap::default(), 0, 0).unwrap();
        let modes = split.entries[0]
            .items
            .iter()
            .map(|i| (i.path.as_str(), i.mode))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(
            modes,
            BTreeMap::from([("exec", 0o755), ("empty", 0o640), ("large", 0o750)])
        );
        let mut legacy = serde_json::to_value(&journal.entries["m/files"][0]).unwrap();
        legacy.as_object_mut().unwrap().remove("mode");
        assert_eq!(
            serde_json::from_value::<StagedItem>(legacy).unwrap().mode,
            0o644
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn repack_projection_counts_every_copy_of_shared_ranges() {
        let root = directory("shared-ranges");
        let key = [3; 32];
        let staging = Staging {
            bmk: &key,
            chunker_bmk_epoch0: &key,
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: root.join("stage"),
        };
        fs::create_dir_all(&staging.dir).unwrap();
        let mut head = Journal::default();
        let mut candidates = Vec::new();
        let mut items = Vec::new();
        for group in 1..=8u8 {
            let bytes = vec![group; 128 * 1024];
            let digest = *blake3::hash(&bytes).as_bytes();
            items.push(StagedItem {
                path: format!("group-{group}"),
                mode: 0o644,
                raw_len: bytes.len() as u64,
                digest,
                is_db: false,
                closure_only: vec![],
                chunks: vec![ChunkRef {
                    object_id: [group; 16],
                    object_type: ObjectType::Slab,
                    digest,
                    encoding_id: 0,
                    key_epoch: 0,
                    raw_len: bytes.len() as u64,
                    slice: Some(StagedSlice {
                        offset: 0,
                        len: bytes.len() as u64,
                    }),
                    wire_len: Some(1),
                    wire_b3: Some([group; 32]),
                    staged_locally: false,
                }],
            });
            for copy in 0..8 {
                let path = root.join(format!("{group}-{copy}"));
                fs::write(&path, &bytes).unwrap();
                candidates.push((path, format!("{group}-{copy}")));
            }
        }
        head.entries.insert("m/files".into(), items);
        let mut dedup = DedupMap::default();
        dedup.warm_filetree_members(
            &crate::publish::journal_to_entries(&head, &dedup, 0, 0)
                .unwrap()
                .entries,
        );
        let mut minted = 0u128;
        let result = staging.capture_filetree_candidates(
            "m/files",
            Path::new("tree"),
            candidates,
            &mut FiletreeSource::open(&root).unwrap(),
            &mut || {
                minted += 1;
                minted.to_le_bytes()
            },
            &Gear::derive(&key),
            Some(&dedup),
            Some(PageDbClosureCap {
                target: 2,
                limit: 4,
            }),
            None,
        );
        assert!(matches!(
            result,
            Err(StageError::GenerationClosureOverCap(_))
        ));
        assert_eq!(
            minted, 0,
            "an impossible repack must be refused before sealing packs"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn chunk_identity_survives_write_key_rotation() {
        let root = directory("rotation");
        fs::create_dir_all(root.join("tree")).unwrap();
        let bytes = (0..12 * 1024 * 1024u32)
            .map(|i| ((i.wrapping_mul(2654435761) >> (i % 23)) & 255) as u8)
            .collect::<Vec<_>>();
        fs::write(root.join("tree/large"), &bytes).unwrap();
        let before = capture(&root, &[3; 32], &[3; 32], 0, None);
        let after = capture(&root, &[4; 32], &[3; 32], 1, None);
        #[cfg(feature = "capture-db")]
        {
            let stage = |epoch, bmk| Staging {
                bmk,
                chunker_bmk_epoch0: &[3; 32],
                account_id: [1; 16],
                keyset_id: [2; 16],
                key_epoch: epoch,
                dir: root.join(format!("stage-{epoch}")),
            };
            let mut next = 100u128;
            let mut mint = || {
                next += 1;
                next.to_le_bytes()
            };
            let base = stage(0, &[3; 32])
                .stage_file(&root.join("tree/large"), &mut mint, None)
                .unwrap();
            let rotated = stage(1, &[4; 32])
                .stage_file(&root.join("tree/large"), &mut mint, None)
                .unwrap();
            assert_eq!(
                base.chunks
                    .iter()
                    .map(|r| (r.digest, r.raw_len))
                    .collect::<Vec<_>>(),
                rotated
                    .chunks
                    .iter()
                    .map(|r| (r.digest, r.raw_len))
                    .collect::<Vec<_>>()
            );
        }
        let identity = |journal: &Journal| {
            journal.entries["m/files"][0]
                .chunks
                .iter()
                .map(|r| (r.digest, r.raw_len))
                .collect::<Vec<_>>()
        };
        assert_eq!(identity(&before), identity(&after));
        let gear = Gear::derive(&[3; 32]);
        let mut stream = gear.stream();
        let mut pieces = stream.feed(&bytes);
        pieces.extend(stream.finish());
        assert_eq!(
            identity(&before),
            pieces
                .iter()
                .map(|p| (*blake3::hash(p).as_bytes(), p.len() as u64))
                .collect::<Vec<_>>()
        );
        let mut dedup = DedupMap::default();
        dedup.warm_from_entries(
            &crate::publish::journal_to_entries(&before, &dedup, 0, 0)
                .unwrap()
                .entries,
        );
        let reused = capture(&root, &[4; 32], &[3; 32], 2, Some(&dedup));
        assert!(reused.entries["m/files"][0]
            .chunks
            .iter()
            .all(|r| !r.staged_locally && r.key_epoch == 0));
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
#[path = "staging_native_tests.rs"]
mod native_tests;

#[cfg(test)]
mod regression_walk {
    use super::*;
    fn tempdir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "engram-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }
    #[test]
    fn legacy_journal_fixture_decodes_and_only_new_shape_is_written() {
        let root = tempdir("legacy-journal");
        let st = Staging {
            bmk: &[0; 32],
            chunker_bmk_epoch0: &[0; 32],
            account_id: [0; 16],
            keyset_id: [0; 16],
            key_epoch: 0,
            dir: root.clone(),
        };
        let old = br#"{"module_id":"m","entries":{},"skipped":{"m/tree":"socket omitted"},"skip_causes":{"m/tree":"non_regular_filesystem_entry"},"complete":true}"#;
        let object_id = [1; 16];
        let wire = seal(
            st.bmk,
            &st.ctx(object_id, ObjectType::StagingJournal),
            &[2; 24],
            old,
        )
        .unwrap();
        fs::write(root.join("journal.bin"), wire).unwrap();
        fs::write(root.join("journal.id"), object_id).unwrap();
        let journal = st.resume().unwrap();
        assert_eq!(
            journal.skip_reports["m/tree"],
            vec![(
                CaptureSkipCause::NonRegularFilesystemEntry,
                "socket omitted".into()
            )]
        );
        let value = serde_json::to_value(&journal).unwrap();
        assert!(value.get("skipped").is_none());
        assert!(value.get("skip_causes").is_none());
        assert!(value.get("skip_reports").is_some());
        st.write_journal(&journal, &mut || [3; 16], &[]).unwrap();
        assert_eq!(st.resume().unwrap(), journal);
        let unspecified: Journal = serde_json::from_str(
            r#"{"module_id":"m","entries":{},"skipped":{"m/tree":"legacy"},"complete":true}"#,
        )
        .unwrap();
        assert_eq!(
            unspecified.skip_reports["m/tree"][0].0,
            CaptureSkipCause::LegacyUnspecified
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn journal_rewrite_crash_keeps_previous_complete_journal() {
        let root = tempdir("journal-crash");
        let st = Staging {
            bmk: &[0; 32],
            chunker_bmk_epoch0: &[0; 32],
            account_id: [0; 16],
            keyset_id: [0; 16],
            key_epoch: 0,
            dir: root.clone(),
        };
        let old = Journal {
            module_id: "old".into(),
            complete: true,
            ..Default::default()
        };
        st.write_journal(&old, &mut || [1; 16], &[]).unwrap();
        let new = Journal {
            module_id: "new".into(),
            ..old.clone()
        };
        // Process loss after syncing the new bytes but before publishing their id.
        assert!(st
            .write_journal_with_handoff(&new, &mut || [2; 16], &[], || Err(std::io::Error::other(
                "crash before publication"
            )))
            .is_err());
        assert_eq!(st.resume().unwrap(), old);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn journal_barrier_failure_is_uncommitted_until_resume_reconfirms() {
        let root = tempdir("journal-barrier-failure");
        let st = Staging {
            bmk: &[0; 32],
            chunker_bmk_epoch0: &[0; 32],
            account_id: [0; 16],
            keyset_id: [0; 16],
            key_epoch: 0,
            dir: root.clone(),
        };
        let old = Journal {
            module_id: "old".into(),
            complete: true,
            ..Default::default()
        };
        st.write_journal(&old, &mut || [1; 16], &[]).unwrap();
        let old_bytes = fs::read(root.join("journal.bin")).unwrap();
        let new = Journal {
            module_id: "new".into(),
            ..old.clone()
        };
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let observed = calls.clone();
        crate::durability::set_test_barrier(Some(Box::new(move |_| {
            observed.set(observed.get() + 1);
            Err(std::io::Error::other("injected parent barrier failure"))
        })));
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                crate::durability::set_test_barrier(None);
            }
        }
        let reset = Reset;
        let result = st.write_journal(&new, &mut || [2; 16], &[]);
        assert!(
            matches!(result, Err(StageError::Io(error)) if crate::durability::is_unconfirmed(&error))
        );
        let visible = fs::read(root.join("journal.bin")).unwrap();
        assert_ne!(visible, old_bytes);
        assert_eq!(&visible[..20], &[b"EJ03".as_slice(), &[2; 16]].concat());
        assert!(!root.join("journal.tmp").exists());
        assert!(
            matches!(st.resume(), Err(StageError::Io(error)) if crate::durability::is_unconfirmed(&error))
        );
        assert_eq!(
            calls.get(),
            2,
            "both publication and resume must issue their own barrier"
        );
        assert!(!root.join("journal.tmp").exists());
        drop(reset);
        assert_eq!(st.resume().unwrap().module_id, "new");
        assert!(!root.join("journal.tmp").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn repeated_skip_causes_are_retained() {
        let mut journal = Journal::default();
        journal.record_skip(
            "e".into(),
            CaptureSkipCause::NonRegularFilesystemEntry,
            "socket".into(),
        );
        journal.record_skip(
            "e".into(),
            CaptureSkipCause::UnrepresentableItemPath,
            "invalid-name".into(),
        );
        assert!(journal.skip_reports["e"]
            .iter()
            .any(|(_, reason)| reason.contains("socket")));
        assert!(journal.skip_reports["e"]
            .iter()
            .any(|(cause, _)| *cause == CaptureSkipCause::NonRegularFilesystemEntry));
        assert!(journal.skip_reports["e"]
            .iter()
            .any(|(cause, _)| *cause == CaptureSkipCause::UnrepresentableItemPath));
    }

    #[test]
    fn object_sync_opens_a_writable_handle_without_truncating() {
        let root = tempdir("sync-access");
        let path = root.join("object");
        fs::write(&path, b"sealed").unwrap();
        let file = open_staged_object_for_sync(&path).unwrap();
        // Keeping the same length tests write access on Unix too, without
        // changing the sealed bytes or depending on Windows to run this test.
        file.set_len(6).unwrap();
        file.sync_all().unwrap();
        assert_eq!(fs::read(path).unwrap(), b"sealed");
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn directory_deleted_mid_walk_keeps_remaining_files() {
        let root = tempdir("deleted-mid-walk");
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("keep"), b"data").unwrap();
        let walked = walk_files_with_handoff(&root, false, |dir| {
            if dir.ends_with("sub") {
                fs::remove_dir(dir).unwrap();
            }
        })
        .unwrap();
        assert_eq!(walked.regular, vec![root.join("keep")]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn disappeared_directory_does_not_abort_walk() {
        let path = std::env::temp_dir().join(format!("engram-gone-{}", std::process::id()));
        assert!(!path.exists());
        assert!(walk_files(&path).unwrap().regular.is_empty());
    }
    #[cfg(unix)]
    #[test]
    fn sweep_does_not_follow_staging_child_symlink() {
        let root = tempdir("sweep-link-regression");
        let outside = tempdir("sweep-outside-regression");
        fs::create_dir(outside.join("snapshot")).unwrap();
        fs::write(outside.join("snapshot/only-copy"), b"secret").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("linked")).unwrap();
        Staging::sweep_staging_root(&root, &[0; 32], [0; 16], [0; 16], 0);
        assert_eq!(
            fs::read(outside.join("snapshot/only-copy")).unwrap(),
            b"secret"
        );
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(outside).unwrap();
    }
}

#[cfg(all(test, feature = "capture-db"))]
mod closure_need_tests {
    use super::*;

    fn status_with_zeroed(page_count: u32, zeroed_pages: u32) -> PageDbStatus {
        PageDbStatus {
            page_count,
            seq: 1,
            is_base: true,
            slabs_written: 0,
            slabs_reused: 0,
            repacked_slabs: 0,
            head_map_source: None,
            closure_objects: 0,
            cap_escalation: None,
            selected_pages: 0,
            selected_ranges: 0,
            zeroed_pages,
            read_transaction_hold: std::time::Duration::ZERO,
            read_began: None,
            read_ended: None,
            age_repacked_slabs: 0,
            oldest_dead_page_version_age_days: None,
        }
    }

    /// The estimate learns the zeroed pages from the previous capture: they
    /// all share one slot, so a database of 3,200 pages of which 3,000 were
    /// zeroed needs one slab, not one per 1,024 pages. The floor ignores it.
    #[test]
    fn page_db_need_estimates_from_the_previous_zeroed_pages() {
        let split = crate::capture_db::page_map_objects_estimate(3_200);
        assert_eq!(
            page_db_closure_need(3_200, 4096, Some(&status_with_zeroed(3_100, 3_000))),
            PageDbClosureNeed {
                floor: 2,
                estimate: 1 + 1 + split,
                weight: 1,
            }
        );
        // With no earlier capture, or one that zeroed nothing, every page is
        // assumed to need its own slot.
        let geometric = PageDbClosureNeed {
            floor: 2,
            estimate: crate::capture_db::page_db_geometric_closure(3_200, 4096),
            weight: 3_200u64.div_ceil(crate::capture_db::slab_pages_for(4096) as u64),
        };
        assert_eq!(page_db_closure_need(3_200, 4096, None), geometric);
        assert_eq!(
            page_db_closure_need(3_200, 4096, Some(&status_with_zeroed(3_200, 0))),
            geometric
        );
        // More zeroed pages last time than there are pages now still leaves
        // the shared zero slot, and the estimate never drops below the floor.
        let shrunk = page_db_closure_need(10, 4096, Some(&status_with_zeroed(3_200, 3_000)));
        assert_eq!((shrunk.floor, shrunk.estimate, shrunk.weight), (2, 2, 1));
        assert_eq!(page_db_closure_need(0, 4096, None).floor, 1);
    }
}
