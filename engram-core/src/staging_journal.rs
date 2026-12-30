//! Local-only EJ03 representation. Payload and publication wire encoders are unchanged.
//!
//! MessagePack stores hashes as bytes and item references as table indices. The
//! table key includes every object field except the member slice: references to
//! the same object with different metadata must not silently overwrite each other.
//! This positional schema belongs to EJ03; incompatible changes need a new frame.

use super::*;
use crate::client_ops::{
    PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationSupport,
    PublishClaim,
};
use serde::{Deserialize, Serialize};

impl Staging<'_> {
    /// Resume: decrypt + validate the journal. A definitely missing or partial
    /// journal (or `complete=false`) is `Incomplete`. Other filesystem errors
    /// remain `Io` so callers can defer destructive cleanup when state is unknown.
    pub fn resume(&self) -> Result<Journal, StageError> {
        self.resume_with_sizes().map(|(journal, _)| journal)
    }

    /// Return the same validated journal as `resume`, with its measured sizes.
    /// Status can report the plaintext and sealed sizes without encoding the
    /// journal again just to measure it.
    pub fn resume_with_sizes(&self) -> Result<(Journal, JournalSizes), StageError> {
        self.read_committed_journal().map_err(|error| match error {
            StageError::JournalMissing => StageError::Incomplete,
            other => other,
        })
    }

    /// Resume for upload, distinguishing a missing journal component from an
    /// incomplete journal or another failure to read it.
    pub fn resume_for_publication(&self) -> Result<Journal, StageError> {
        self.read_committed_journal().map(|(journal, _)| journal)
    }

    fn read_committed_journal(&self) -> Result<(Journal, JournalSizes), StageError> {
        let jf = self.dir.join("journal.bin");
        let idf = self.dir.join("journal.id");
        let committed = |read: std::io::Result<Vec<u8>>| {
            read.map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    StageError::JournalMissing
                } else {
                    StageError::Io(error)
                }
            })
        };
        let framed = committed(read_journal_file(&jf))?;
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
                committed(read_id_sidecar(&idf))?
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
            decode(&body)?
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
        // A prior writer may have renamed the complete journal but failed to
        // sync the containing directory. Sync it before accepting the journal.
        crate::durability::directory_barrier(&self.dir)?;
        Ok((
            journal,
            JournalSizes {
                plaintext_bytes: body.len() as u64,
                sealed_bytes: wire.len() as u64,
            },
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Bytes<const N: usize>([u8; N]);

impl<const N: usize> Serialize for Bytes<N> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex(&self.0))
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de, const N: usize> Deserialize<'de> for Bytes<N> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor<const N: usize>;
        impl<const N: usize> serde::de::Visitor<'_> for Visitor<N> {
            type Value = Bytes<N>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{N} bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, bytes: &[u8]) -> Result<Self::Value, E> {
                bytes
                    .try_into()
                    .map(Bytes)
                    .map_err(|_| E::invalid_length(bytes.len(), &self))
            }
        }
        deserializer.deserialize_bytes(Visitor::<N>)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Record {
    object_type: u8,
    object_id: Bytes<16>,
    digest: Bytes<32>,
    raw_len: u64,
    encoding_id: u8,
    key_epoch: u32,
    wire_len: Option<u64>,
    wire_b3: Option<Bytes<32>>,
    staged_locally: bool,
}

impl From<&ChunkRef> for Record {
    fn from(r: &ChunkRef) -> Self {
        Self {
            object_type: r.object_type as u8,
            object_id: Bytes(r.object_id),
            digest: Bytes(r.digest),
            raw_len: r.raw_len,
            encoding_id: r.encoding_id,
            key_epoch: r.key_epoch,
            wire_len: r.wire_len,
            wire_b3: r.wire_b3.map(Bytes),
            staged_locally: r.staged_locally,
        }
    }
}

impl Record {
    fn expand(&self, slice: Option<StagedSlice>) -> std::io::Result<ChunkRef> {
        Ok(ChunkRef {
            object_type: ObjectType::from_u8(self.object_type)
                .ok_or_else(|| invalid("unknown journal object type"))?,
            object_id: self.object_id.0,
            digest: self.digest.0,
            raw_len: self.raw_len,
            encoding_id: self.encoding_id,
            key_epoch: self.key_epoch,
            slice,
            wire_len: self.wire_len,
            wire_b3: self.wire_b3.as_ref().map(|bytes| bytes.0),
            staged_locally: self.staged_locally,
        })
    }
}

#[derive(Serialize, Deserialize)]
struct Reference {
    record: u32,
    slice: Option<StagedSlice>,
}

#[derive(Serialize, Deserialize)]
struct Item<R> {
    path: String,
    mode: u16,
    raw_len: u64,
    digest: Bytes<32>,
    is_db: bool,
    chunks: Vec<R>,
    closure_only: Vec<R>,
}

// Publication's network serde adapters use hex and tagged enums. Local copies
// use byte strings and ordinary enum variants without changing the declaration.
#[derive(Serialize, Deserialize)]
enum Disposition {
    Captured,
    Skipped(String),
    Excluded(String),
}

#[derive(Serialize, Deserialize)]
struct Entry {
    pseudonym: Bytes<16>,
    disposition: Disposition,
    object_count: u64,
}

#[derive(Serialize, Deserialize)]
struct Claim {
    object_id: Bytes<16>,
    object_type: u8,
    wire_len: u64,
    wire_b3: Bytes<32>,
}

#[derive(Serialize, Deserialize)]
struct Head {
    object_id: Bytes<16>,
    commit_hash: Bytes<32>,
    key_epoch: u32,
    encoding_id: u8,
}

#[derive(Serialize, Deserialize)]
struct Publication {
    entries: Vec<Entry>,
    closure: Vec<Claim>,
    support: Vec<(Bytes<16>, Bytes<16>)>,
    upload_ids: Vec<Bytes<16>>,
    pin_ids: Vec<Bytes<16>>,
    expected_head: Option<Head>,
}

impl From<&PublicationPlan> for Publication {
    fn from(plan: &PublicationPlan) -> Self {
        Self {
            entries: plan
                .declaration
                .entries
                .iter()
                .map(|entry| Entry {
                    pseudonym: Bytes(entry.entry_pseudonym),
                    disposition: match &entry.disposition {
                        PublicationDisposition::Captured => Disposition::Captured,
                        PublicationDisposition::Skipped(reason) => {
                            Disposition::Skipped(reason.clone())
                        }
                        PublicationDisposition::Excluded(reason) => {
                            Disposition::Excluded(reason.clone())
                        }
                    },
                    object_count: entry.object_count,
                })
                .collect(),
            closure: plan
                .declaration
                .closure
                .iter()
                .map(|claim| Claim {
                    object_id: Bytes(claim.object_id),
                    object_type: claim.object_type,
                    wire_len: claim.wire_len,
                    wire_b3: Bytes(claim.wire_b3),
                })
                .collect(),
            support: plan
                .declaration
                .support
                .iter()
                .map(|edge| (Bytes(edge.entry_pseudonym), Bytes(edge.object_id)))
                .collect(),
            upload_ids: plan.upload_ids.iter().copied().map(Bytes).collect(),
            pin_ids: plan.pin_ids.iter().copied().map(Bytes).collect(),
            expected_head: plan.expected_head.as_ref().map(|head| Head {
                object_id: Bytes(head.object_id),
                commit_hash: Bytes(head.commit_hash),
                key_epoch: head.key_epoch,
                encoding_id: head.encoding_id,
            }),
        }
    }
}

impl From<Publication> for PublicationPlan {
    fn from(plan: Publication) -> Self {
        Self {
            declaration: PublicationDeclaration {
                entries: plan
                    .entries
                    .into_iter()
                    .map(|entry| PublicationEntry {
                        entry_pseudonym: entry.pseudonym.0,
                        disposition: match entry.disposition {
                            Disposition::Captured => PublicationDisposition::Captured,
                            Disposition::Skipped(reason) => PublicationDisposition::Skipped(reason),
                            Disposition::Excluded(reason) => {
                                PublicationDisposition::Excluded(reason)
                            }
                        },
                        object_count: entry.object_count,
                    })
                    .collect(),
                closure: plan
                    .closure
                    .into_iter()
                    .map(|claim| PublishClaim {
                        object_id: claim.object_id.0,
                        object_type: claim.object_type,
                        wire_len: claim.wire_len,
                        wire_b3: claim.wire_b3.0,
                    })
                    .collect(),
                support: plan
                    .support
                    .into_iter()
                    .map(|(pseudonym, object_id)| PublicationSupport {
                        entry_pseudonym: pseudonym.0,
                        object_id: object_id.0,
                    })
                    .collect(),
            },
            upload_ids: plan.upload_ids.into_iter().map(|id| id.0).collect(),
            pin_ids: plan.pin_ids.into_iter().map(|id| id.0).collect(),
            expected_head: plan.expected_head.map(|head| StagedCommitRef {
                object_id: head.object_id.0,
                commit_hash: head.commit_hash.0,
                key_epoch: head.key_epoch,
                encoding_id: head.encoding_id,
            }),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Layout<R> {
    module_id: String,
    records: Vec<Record>,
    entries: BTreeMap<String, Vec<Item<R>>>,
    skip_reports: BTreeMap<String, Vec<(CaptureSkipCause, String)>>,
    publication: Option<Publication>,
    page_db: BTreeMap<String, PageDbStatus>,
    filetree: BTreeMap<String, FiletreeStatus>,
    capture_cost: CaptureCost,
    complete: bool,
    /// Appended after `complete`: positional readers fill a trailing field
    /// missing from an older journal with its default.
    #[serde(default)]
    page_db_exclusions: BTreeMap<String, PageDbExclusionStatus>,
    #[serde(default)]
    page_db_deaths: BTreeMap<String, PageDbDeathState>,
}

impl<R> Layout<R> {
    fn from_journal(journal: &Journal, mut reference: impl FnMut(&ChunkRef) -> R) -> Self {
        Self {
            module_id: journal.module_id.clone(),
            records: Vec::new(),
            entries: journal
                .entries
                .iter()
                .map(|(id, items)| {
                    (
                        id.clone(),
                        items
                            .iter()
                            .map(|item| Item {
                                path: item.path.clone(),
                                mode: item.mode,
                                raw_len: item.raw_len,
                                digest: Bytes(item.digest),
                                is_db: item.is_db,
                                chunks: item.chunks.iter().map(&mut reference).collect(),
                                closure_only: item
                                    .closure_only
                                    .iter()
                                    .map(&mut reference)
                                    .collect(),
                            })
                            .collect(),
                    )
                })
                .collect(),
            skip_reports: journal
                .skip_reports
                .iter()
                .map(|(id, reports)| {
                    let reports = reports
                        .iter()
                        .map(|(cause, reason)| (word_in_file(*cause), reason.clone()))
                        .collect();
                    (id.clone(), reports)
                })
                .collect(),
            publication: journal.publication.as_ref().map(Publication::from),
            page_db: journal.page_db.clone(),
            filetree: journal.filetree.clone(),
            capture_cost: journal.capture_cost,
            complete: journal.complete,
            page_db_exclusions: journal.page_db_exclusions.clone(),
            page_db_deaths: journal.page_db_deaths.clone(),
        }
    }
}

/// The cause of a skip as the journal file names it. A program that is put back by an
/// undone update refuses a journal with a word it doesn't know, and with it the
/// backup. So only the words of the first released version are written, and any
/// other cause becomes `file_unreadable`, whose reason also names what was left out.
///
/// The exact cause isn't lost: health and reports take it from the generation's row
/// in the store, whose readers accept unknown words. Nothing reads it from the file.
fn word_in_file(cause: CaptureSkipCause) -> CaptureSkipCause {
    use CaptureSkipCause::*;
    match cause {
        LegacyUnspecified
        | ExcludedRootSymlink
        | ExcludedPathAbsent
        | NonPortablePathPruned
        | NonRegularFilesystemEntry
        | UnrepresentableItemPath
        | UnimplementedMechanism
        | WorkspaceUnavailable
        | WorkspaceUnreadable
        | WorkspaceSymlink
        | WorkspaceInvalidName
        | WorkspaceRootKindChanged
        | FiletreeOpenRefused
        | PlainFileOverLimit
        | SettingsSourceAbsent
        | PageDbExclusionRefused
        | FileUnreadable => cause,
        // Never add a word above: the programs that don't know it stay released.
        _ => FileUnreadable,
    }
}

fn normalized(journal: &Journal) -> Layout<Reference> {
    let mut indices = BTreeMap::new();
    let mut records = Vec::new();
    let mut layout = Layout::from_journal(journal, |r| {
        let record = Record::from(r);
        let index = *indices.entry(record.clone()).or_insert_with(|| {
            let index = u32::try_from(records.len()).expect("journal record count fits u32");
            records.push(record);
            index
        });
        Reference {
            record: index,
            slice: r.slice,
        }
    });
    layout.records = records;
    layout
}

pub(super) fn encode(journal: &Journal) -> std::io::Result<Vec<u8>> {
    rmp_serde::to_vec(&normalized(journal)).map_err(invalid)
}

fn invalid(error: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
}

/// Length of the EJ02/EJ03 frame (magic plus the 16-byte journal object id)
/// that precedes the sealed envelope in `journal.bin`.
const JOURNAL_FRAME_LEN: usize = 20;

/// Read a committed `journal.bin` without trusting its file length.
///
/// The frame and envelope header are read first. When the header parses, the
/// read stops one byte past the length it declares, so an oversized file costs
/// at most the envelope cap plus one byte, and the extra byte still makes the
/// envelope opener refuse the trailing data. When the frame or header does not
/// parse, only those first bytes are returned and the opener reports the same
/// error it would for the whole file.
pub(super) fn read_journal_file(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take((JOURNAL_FRAME_LEN + crate::fmt::OBJECT_HEADER_LEN) as u64)
        .read_to_end(&mut bytes)?;
    let envelope_at = if bytes.starts_with(b"EJ03") || bytes.starts_with(b"EJ02") {
        JOURNAL_FRAME_LEN
    } else {
        // Journals committed before framing hold only the envelope.
        0
    };
    let Some(Ok(header)) = bytes.get(envelope_at..).map(crate::envelope::parse_header) else {
        return Ok(bytes);
    };
    // `parse_header` has already bounded `ct_len` by the type's wire cap.
    let limit = (envelope_at + crate::fmt::OBJECT_HEADER_LEN) as u64 + header.ct_len + 1;
    let remaining = limit - bytes.len() as u64;
    bytes.reserve(usize::try_from(remaining).map_err(invalid)?);
    file.take(remaining).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Read the legacy `journal.id` sidecar, which holds exactly one 16-byte object
/// id. One byte more is read so the caller can refuse an oversized file
/// without loading it.
pub(super) fn read_id_sidecar(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::with_capacity(17);
    fs::File::open(path)?.take(17).read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn decode(body: &[u8]) -> std::io::Result<Journal> {
    // `rmp_serde::from_slice` stops after one value and ignores what follows,
    // so read from a slice cursor and require that it is fully consumed: one
    // journal has exactly one accepted body.
    let mut rest = body;
    let mut deserializer = rmp_serde::Deserializer::new(&mut rest);
    let layout: Layout<Reference> = Deserialize::deserialize(&mut deserializer).map_err(invalid)?;
    drop(deserializer);
    if !rest.is_empty() {
        return Err(invalid(format_args!(
            "{} trailing bytes after the journal body",
            rest.len()
        )));
    }
    let expand = |r: Reference| {
        layout
            .records
            .get(r.record as usize)
            .ok_or_else(|| invalid("journal record index out of range"))?
            .expand(r.slice)
    };
    let mut entries = BTreeMap::new();
    for (id, items) in layout.entries {
        let mut expanded = Vec::with_capacity(items.len());
        for item in items {
            expanded.push(StagedItem {
                path: item.path,
                mode: item.mode,
                raw_len: item.raw_len,
                digest: item.digest.0,
                is_db: item.is_db,
                chunks: item
                    .chunks
                    .into_iter()
                    .map(&expand)
                    .collect::<Result<_, _>>()?,
                closure_only: item
                    .closure_only
                    .into_iter()
                    .map(&expand)
                    .collect::<Result<_, _>>()?,
            });
        }
        entries.insert(id, expanded);
    }
    Ok(Journal {
        module_id: layout.module_id,
        entries,
        skip_reports: layout.skip_reports,
        publication: layout.publication.map(PublicationPlan::from),
        page_db: layout.page_db,
        page_db_exclusions: layout.page_db_exclusions,
        page_db_deaths: layout.page_db_deaths,
        unreadable_items: BTreeMap::new(),
        files_without_room: BTreeMap::new(),
        carried_read_at: BTreeMap::new(),
        filetree: layout.filetree,
        capture_cost: layout.capture_cost,
        complete: layout.complete,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(label: &str, index: usize) -> [u8; 32] {
        *blake3::hash(format!("{label}/{index}").as_bytes()).as_bytes()
    }

    fn record(index: usize, object_type: ObjectType) -> ChunkRef {
        ChunkRef {
            object_type,
            object_id: hash("id", index)[..16].try_into().unwrap(),
            digest: hash("raw", index),
            raw_len: 2 * 1024 * 1024,
            encoding_id: Encoding::Zstd as u8,
            key_epoch: 7,
            slice: None,
            wire_len: Some(1024 * 1024),
            wire_b3: Some(hash("wire", index)),
            staged_locally: index.is_multiple_of(3),
        }
    }

    fn production_shape() -> Journal {
        let mut journal = Journal {
            module_id: "broca".into(),
            complete: true,
            ..Default::default()
        };
        let items = (0..44_279)
            .map(|index| {
                let mut chunk = record(index % 2_013, ObjectType::Chunk);
                chunk.slice = Some(StagedSlice {
                    offset: (index / 2_013) as u64 * 4096,
                    len: 4096,
                });
                StagedItem {
                    path: format!(
                        "session-wals/2026-07-16/{}/events.wal",
                        hex(&hash("path", index)[..16])
                    ),
                    mode: 0o600,
                    raw_len: 4096,
                    digest: hash("member", index),
                    is_db: false,
                    chunks: vec![chunk],
                    closure_only: Vec::new(),
                }
            })
            .collect();
        journal.entries.insert("broca/session-wals".into(), items);
        for db in 0..5 {
            let id = format!("broca/db-{db}");
            let first = 2_013 + db * 8_000;
            let item = StagedItem {
                path: format!("db-{db}.sqlite"),
                mode: 0o600,
                raw_len: 8 * 1024 * 1024 * 1024,
                digest: hash("db", db),
                is_db: true,
                chunks: vec![record(first, ObjectType::PageMap)],
                closure_only: (1..8_000)
                    .map(|i| {
                        record(
                            first + i,
                            if i < 64 {
                                ObjectType::PageMap
                            } else {
                                ObjectType::Slab
                            },
                        )
                    })
                    .collect(),
            };
            journal.entries.insert(id.clone(), vec![item]);
            journal.page_db.insert(
                id,
                PageDbStatus {
                    page_count: 2_097_152,
                    seq: 63,
                    is_base: false,
                    slabs_written: 128,
                    slabs_reused: 7_808,
                    repacked_slabs: 4,
                    age_repacked_slabs: 0,
                    oldest_dead_page_version_age_days: None,
                    head_map_source: Some(HeadMapSource::Cache),
                    closure_objects: 8_000,
                    cap_escalation: None,
                    selected_pages: 65_536,
                    selected_ranges: 32,
                    zeroed_pages: 16,
                    read_transaction_hold: std::time::Duration::from_millis(500),
                    read_began: None,
                    read_ended: None,
                },
            );
        }
        journal.filetree.insert(
            "broca/session-wals".into(),
            FiletreeStatus {
                members_packed: 44_279,
                packs_written: 2_013,
                closure_objects: 2_013,
                ..Default::default()
            },
        );
        journal.record_skip(
            "broca/socket".into(),
            CaptureSkipCause::NonRegularFilesystemEntry,
            "socket omitted".into(),
        );
        let mut declaration = PublicationDeclaration {
            entries: Vec::new(),
            closure: Vec::new(),
            support: Vec::new(),
        };
        let mut objects = BTreeMap::new();
        for (entry_index, items) in journal.entries.values().enumerate() {
            let pseudonym = hash("entry", entry_index)[..16].try_into().unwrap();
            let refs: BTreeMap<_, _> = entry_closure(items).map(|r| (r.object_id, r)).collect();
            declaration.entries.push(PublicationEntry {
                entry_pseudonym: pseudonym,
                disposition: PublicationDisposition::Captured,
                object_count: refs.len() as u64,
            });
            for (object_id, r) in refs {
                objects.insert(
                    object_id,
                    PublishClaim {
                        object_id,
                        object_type: r.object_type as u8,
                        wire_len: r.wire_len.unwrap(),
                        wire_b3: r.wire_b3.unwrap(),
                    },
                );
                declaration.support.push(PublicationSupport {
                    entry_pseudonym: pseudonym,
                    object_id,
                });
            }
        }
        declaration.entries.push(PublicationEntry {
            entry_pseudonym: [255; 16],
            disposition: PublicationDisposition::Skipped("socket omitted".into()),
            object_count: 0,
        });
        declaration.closure = objects.into_values().collect();
        declaration.normalize();
        let ids: Vec<_> = declaration.closure.iter().map(|r| r.object_id).collect();
        journal.publication = Some(PublicationPlan {
            declaration,
            upload_ids: ids.clone(),
            pin_ids: ids,
            expected_head: Some(StagedCommitRef {
                object_id: [22; 16],
                commit_hash: hash("head", 0),
                key_epoch: 6,
                encoding_id: 1,
            }),
        });
        journal
    }

    fn json_hex(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(fields) => {
                for (name, value) in fields {
                    if matches!(
                        name.as_str(),
                        "digest" | "object_id" | "wire_b3" | "commit_hash"
                    ) && value.is_array()
                    {
                        let bytes: Vec<u8> = serde_json::from_value(value.clone()).unwrap();
                        *value = hex(&bytes).into();
                    } else if matches!(name.as_str(), "upload_ids" | "pin_ids") {
                        for id in value.as_array_mut().unwrap() {
                            let bytes: Vec<u8> = serde_json::from_value(id.clone()).unwrap();
                            *id = hex(&bytes).into();
                        }
                    } else {
                        json_hex(value);
                    }
                }
            }
            serde_json::Value::Array(values) => {
                for value in values {
                    json_hex(value);
                }
            }
            _ => {}
        }
    }

    #[derive(Serialize)]
    struct InlineReference {
        record: Record,
        slice: Option<StagedSlice>,
    }

    #[test]
    fn production_scale_roundtrip_and_candidate_sizes() {
        let journal = production_shape();
        let json = serde_json::to_vec(&journal).unwrap();
        let mut value = serde_json::to_value(&journal).unwrap();
        json_hex(&mut value);
        let hex_json = serde_json::to_vec(&value).unwrap();
        drop(value);
        let inline = Layout::from_journal(&journal, |r| InlineReference {
            record: Record::from(r),
            slice: r.slice,
        });
        let binary = rmp_serde::to_vec(&inline).unwrap();
        drop(inline);
        let normalized_json = serde_json::to_vec(&normalized(&journal)).unwrap();
        let compact = encode(&journal).unwrap();
        for (name, body) in [
            ("current-json", &json),
            ("hex-json", &hex_json),
            ("binary-inline", &binary),
            ("normalized-hex-json", &normalized_json),
            ("normalized-binary", &compact),
        ] {
            let zstd = zstd::stream::encode_all(body.as_slice(), 12).unwrap();
            println!(
                "journal candidate {name}: plaintext={} zstd-12={}",
                body.len(),
                zstd.len()
            );
        }
        assert_eq!(decode(&compact).unwrap(), journal);
        assert!(
            compact.len() * 4 < json.len(),
            "compact journal must shrink plaintext by at least fourfold"
        );
        assert_eq!(normalized(&journal).records.len(), 42_013);
    }

    #[test]
    fn pack_record_normalization_preserves_every_field() {
        let mut first = record(123, ObjectType::Chunk);
        first.slice = Some(StagedSlice {
            offset: 0,
            len: 100,
        });
        let mut second = first.clone();
        second.slice = Some(StagedSlice {
            offset: 100,
            len: 200,
        });
        let mut different_metadata = first.clone();
        different_metadata.key_epoch += 1;
        different_metadata.staged_locally = !first.staged_locally;
        let item = StagedItem {
            path: "member".into(),
            mode: 0o755,
            raw_len: 100,
            digest: hash("member", 0),
            is_db: false,
            chunks: vec![first, second, different_metadata],
            closure_only: vec![record(124, ObjectType::PageMap)],
        };
        let journal = Journal {
            entries: BTreeMap::from([("m/tree".into(), vec![item])]),
            complete: true,
            ..Default::default()
        };
        assert_eq!(normalized(&journal).records.len(), 3);
        assert_eq!(
            decode(&encode(&journal).unwrap()).unwrap(),
            journal,
            "pack record fields must survive normalization"
        );
    }

    /// An older program that is put back refuses a journal with a field it
    /// doesn't know, and could then take nothing over from the newest backup.
    #[test]
    fn times_of_entries_taken_over_stay_out_of_the_file() {
        let journal = Journal {
            entries: BTreeMap::from([("m/tree".into(), Vec::new())]),
            complete: true,
            ..Default::default()
        };
        let with_times = Journal {
            carried_read_at: BTreeMap::from([("m/tree".into(), 50)]),
            ..journal.clone()
        };
        assert_eq!(encode(&with_times).unwrap(), encode(&journal).unwrap());
        assert_eq!(
            serde_json::to_vec(&with_times).unwrap(),
            serde_json::to_vec(&journal).unwrap()
        );
    }

    /// Every cause that the first released version (commit `71dab732`) can read. It
    /// refuses a journal with any other. Never add one here.
    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum FirstReleaseCause {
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
        SettingsSourceAbsent,
        PageDbExclusionRefused,
        FileUnreadable,
    }

    /// The fields of `Layout` in the same version. MessagePack refuses a further one.
    #[derive(Deserialize)]
    struct FirstReleaseLayout {
        _module_id: String,
        _records: Vec<Record>,
        _entries: BTreeMap<String, Vec<Item<Reference>>>,
        skip_reports: BTreeMap<String, Vec<(FirstReleaseCause, String)>>,
        _publication: Option<Publication>,
        _page_db: BTreeMap<String, PageDbStatus>,
        _filetree: BTreeMap<String, FiletreeStatus>,
        _capture_cost: CaptureCost,
        complete: bool,
        _page_db_exclusions: BTreeMap<String, PageDbExclusionStatus>,
        _page_db_deaths: BTreeMap<String, PageDbDeathState>,
    }

    /// Every word that `CaptureSkipCause` has now, as serde lists them when it
    /// meets another one. A cause that is added later is among them by itself.
    fn all_causes() -> Vec<String> {
        let error = serde_json::from_str::<CaptureSkipCause>("\"?\"").unwrap_err();
        let words: Vec<_> = error
            .to_string()
            .split('`')
            .skip(3)
            .step_by(2)
            .map(str::to_owned)
            .collect();
        assert_eq!(words[0], "legacy_unspecified", "{error}");
        assert!(words.len() >= 22, "{error}");
        words
    }

    #[test]
    fn the_first_released_program_reads_every_skip_cause() {
        for word in all_causes() {
            let cause: CaptureSkipCause = serde_json::from_value(word.as_str().into()).unwrap();
            let mut journal = Journal {
                complete: true,
                ..Default::default()
            };
            journal.record_skip("m/tree".into(), cause, "what was left out".into());
            let body = encode(&journal).unwrap();
            let old: FirstReleaseLayout =
                rmp_serde::from_slice(&body).unwrap_or_else(|error| panic!("{word}: {error}"));
            assert!(old.complete);
            let known = serde_json::from_value(word.as_str().into());
            assert_eq!(
                old.skip_reports["m/tree"],
                [(
                    known.unwrap_or(FirstReleaseCause::FileUnreadable),
                    "what was left out".to_owned()
                )],
                "{word}"
            );
            decode(&body).unwrap();
        }
    }

    #[test]
    fn malformed_record_indices_and_types_are_rejected() {
        let mut layout = normalized(&production_shape());
        layout.entries.values_mut().next().unwrap()[0].chunks[0].record = u32::MAX;
        assert!(decode(&rmp_serde::to_vec(&layout).unwrap()).is_err());
        let mut layout = normalized(&Journal {
            entries: BTreeMap::from([(
                "m/tree".into(),
                vec![StagedItem {
                    path: "x".into(),
                    mode: 0o644,
                    raw_len: 100,
                    digest: [0; 32],
                    is_db: false,
                    chunks: vec![record(1, ObjectType::Chunk)],
                    closure_only: Vec::new(),
                }],
            )]),
            complete: true,
            ..Default::default()
        });
        layout.records[0].object_type = 255;
        assert!(decode(&rmp_serde::to_vec(&layout).unwrap()).is_err());
    }
}
