//! The local half of the publication pipeline: bridge a staged journal
//! into a signed commit, and bind the whole publication into the intent
//! digest the reservation carries.
//!
//! Cloud interactions (reserve/upload/CAS) belong to the cloud plane
//! (`src/cloud/gateway.rs`, `src/cloud/v3/publish_wire.rs`); this module produces
//! the two artifacts they consume:
//! - the SignedCommit (manifest object plaintext), and
//! - the intent digest binding {upload set, pin set, manifest ref,
//!   expected head, totals} — a reservation retry with any different
//!   component is rejected server-side (complete intent binding).

use ed25519_dalek::SigningKey;

use crate::client_ops::{
    PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationSupport,
    PublishClaim,
};
use crate::commit::{
    CommitHeader, CommitRef, DataRef, Entry, Item, ItemKind, ObjRef, SignedCommit,
};
use crate::dedup::DedupMap;
use crate::envelope::ObjectType;
use crate::staging::Journal;

pub const CTX_INTENT: &str = "engram/v1/intent";

/// Register projection shared with the account-state reply. Counters remain
/// decimal strings on the wire so clients never round a quota value.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct V3ReclamationRegisters {
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub used_bytes: u64,
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub unspent_allotment: u64,
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub claimed_bytes: u64,
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub claimed_objects: u64,
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub pending_claim_bytes: u64,
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub pending_claim_objects: u64,
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub abandoned_kept_bytes: u64,
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub abandoned_kept_objects: u64,
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub deleting_bytes: u64,
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub deleting_objects: u64,
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub live_bytes: u64,
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub live_objects: u64,
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub wrapper_bytes: u64,
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub uploaded_bytes: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum V3SweepPhase {
    Idle,
    Mark,
    Scan,
    Delete,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct V3SweepStatus {
    pub phase: V3SweepPhase,
    #[serde(with = "crate::cloud::v3::publish_wire::decimal")]
    pub epoch: u64,
    #[serde(deserialize_with = "optional_decimal")]
    pub last_completed_at_ms: Option<String>,
}

fn optional_decimal<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    use serde::Deserialize;
    let text = Option::<String>::deserialize(d)?;
    if let Some(text) = &text {
        if text.parse::<u64>().ok().map(|n| n.to_string()).as_ref() != Some(text) {
            return Err(serde::de::Error::custom("noncanonical decimal"));
        }
    }
    Ok(text)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct V3ReclamationStatus {
    pub registers: V3ReclamationRegisters,
    pub sweep: V3SweepStatus,
}

/// The dedup split of a journal: which staged payload objects upload
/// and which become pins on already-remote objects.
pub struct DedupSplit {
    pub entries: Vec<Entry>,
    /// Resolved typed support, including objects absent from the manifest.
    pub closure: std::collections::BTreeMap<String, Vec<crate::staging::ChunkRef>>,
    /// Staged object_ids that must upload (map miss).
    pub upload_ids: Vec<[u8; 16]>,
    /// Remote object_ids reused by reference (map hit) — the intent's
    /// pin set; the DO verifies existence at reservation.
    pub pin_ids: Vec<[u8; 16]>,
}

/// Convert staged items into manifest entries and retain typed indirect support
/// beside them. Upload and pin inventories cover the full generation closure.
/// `capture_stamp` is the time of this capture. An entry taken over from an
/// earlier backup keeps the time at which its data was read, but never a later
/// one than this capture. If the clock was ahead back then, that time would make
/// everything that was read now look older than the backup.
pub fn journal_to_entries(
    journal: &Journal,
    dedup: &DedupMap,
    key_epoch: u32,
    capture_stamp: u64,
) -> Result<DedupSplit, String> {
    let mut upload_ids = Vec::new();
    let mut pin_ids = Vec::new();
    let mut entries: Vec<Entry> = journal
        .entries
        .iter()
        .map(|(entry_id, items)| {
            Ok(Entry {
                entry_id: entry_id.clone(),
                adapter_version: 1,
                // Class 2 identifies filetree/database entries. Log and store
                // mechanisms will use their own classes when implemented.
                class: 2,
                capture_stamp: journal
                    .carried_read_at
                    .get(entry_id)
                    .map_or(capture_stamp, |&read_at| read_at.min(capture_stamp)),
                cursor_authority: 0,
                items: items.iter().try_fold(
                    Vec::with_capacity(items.len()),
                    |mut items, staged| {
                        let data = staged.chunks.iter().try_fold(
                            Vec::with_capacity(staged.chunks.len()),
                            |mut refs, reference| {
                                // Three routes, keyed on the reference itself and
                                // mirroring `publication_closure`, so the manifest
                                // and the closure always name the same ids:
                                //
                                // 1. A slice (a page-db run or a filetree pack
                                //    member) is published as a `Slice` of exactly
                                //    the object staged. Substituting by digest would
                                //    be wrong: the digest is the whole slab's.
                                // 2. A page-db item's whole reference is its page
                                //    map tip, published as staged.
                                // 3. Any other whole reference is substituted with
                                //    the dedup map's remote object only when it is a
                                //    Chunk, the one type `publication_closure`
                                //    substitutes.
                                //
                                // Routing on `is_db` alone would publish a pack
                                // member as `Whole{pack}`: the ids still match the
                                // closure, but restore opens the pack as a Chunk
                                // and fails authenticated decryption.
                                let object = ObjRef {
                                    object_id: reference.object_id,
                                    digest: reference.digest,
                                    encoding_id: reference.encoding_id,
                                    key_epoch: reference.key_epoch,
                                    raw_len: reference.raw_len,
                                    wire_len: reference
                                        .wire_len
                                        .ok_or("publication_wire_length_missing")?,
                                    wire_b3: reference
                                        .wire_b3
                                        .ok_or("publication_wire_digest_missing")?,
                                };
                                // An object this capture sealed carries the
                                // capture's epoch; a reused one keeps the epoch it
                                // was sealed under.
                                let epoch_resolved = ObjRef {
                                    key_epoch: if reference.staged_locally {
                                        key_epoch
                                    } else {
                                        reference.key_epoch
                                    },
                                    ..object.clone()
                                };
                                let data = if let Some(slice) = reference.slice {
                                    DataRef::Slice {
                                        slab: epoch_resolved,
                                        offset: slice.offset,
                                        len: slice.len,
                                    }
                                } else if staged.is_db {
                                    DataRef::Whole {
                                        obj: epoch_resolved,
                                    }
                                } else if reference.object_type == ObjectType::Chunk {
                                    match dedup.to_objref(&reference.digest) {
                                        Some(remote) => DataRef::Whole { obj: remote },
                                        None => DataRef::Whole {
                                            obj: epoch_resolved,
                                        },
                                    }
                                } else {
                                    DataRef::Whole {
                                        obj: epoch_resolved,
                                    }
                                };
                                refs.push(data);
                                Ok::<_, String>(refs)
                            },
                        )?;
                        items.push(Item {
                            path: staged.path.clone(),
                            kind: if staged.is_db {
                                ItemKind::Db
                            } else {
                                ItemKind::File
                            },
                            mode: staged.mode,
                            raw_len: staged.raw_len,
                            digest: staged.digest,
                            data,
                            symlink_target: String::new(),
                        });
                        Ok::<_, String>(items)
                    },
                )?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let closure = publication_closure(journal, dedup);
    for reference in closure.values().flatten() {
        if reference.staged_locally {
            upload_ids.push(reference.object_id);
        } else {
            pin_ids.push(reference.object_id);
        }
    }
    entries.sort_by(|a, b| a.entry_id.cmp(&b.entry_id));
    upload_ids.sort();
    upload_ids.dedup();
    pin_ids.sort();
    pin_ids.dedup();
    Ok(DedupSplit {
        entries,
        closure,
        upload_ids,
        pin_ids,
    })
}

/// Resolve the full typed per-entry support once for declaration and closure
/// accounting. Both callers see the same dedup substitutions and indirect ids.
pub fn publication_closure(
    journal: &Journal,
    dedup: &DedupMap,
) -> std::collections::BTreeMap<String, Vec<crate::staging::ChunkRef>> {
    journal
        .entries
        .iter()
        .map(|(id, items)| {
            let refs = crate::staging::entry_closure(items)
                .map(|reference| {
                    let mut resolved = reference.clone();
                    if reference.object_type == crate::envelope::ObjectType::Chunk {
                        if let Some(remote) = dedup.to_objref(&reference.digest) {
                            resolved.object_id = remote.object_id;
                            resolved.wire_len = Some(remote.wire_len);
                            resolved.wire_b3 = Some(remote.wire_b3);
                            resolved.staged_locally = false;
                        }
                    }
                    resolved
                })
                .collect();
            (id.clone(), refs)
        })
        .collect()
}

/// Everything the reservation binds. `upload_set` is
/// (object_id, wire_len) for objects this publication PUTs; `pin_set`
/// is object_ids reused by reference (dedup).
pub struct PublicationIntent {
    // The v1 schedule model still binds this digest; production v2 binds the
    // paged PublicationDeclaration instead and does not use this reservation.
    pub upload_set: Vec<([u8; 16], u64)>,
    pub pin_set: Vec<[u8; 16]>,
    pub manifest: CommitRef,
    pub expected_head: CommitRef,
    pub total_bytes: u64,
    pub object_count: u64,
}

impl PublicationIntent {
    /// Canonical intent digest: BLAKE3(ctx || canonical encoding).
    /// Sets are sorted before encoding — the digest must not depend on
    /// upload scheduling order.
    pub fn digest(&self) -> [u8; 32] {
        let mut uploads = self.upload_set.clone();
        uploads.sort();
        let mut pins = self.pin_set.clone();
        pins.sort();

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(uploads.len() as u32).to_le_bytes());
        for (id, wire_len) in &uploads {
            bytes.extend_from_slice(id);
            bytes.extend_from_slice(&wire_len.to_le_bytes());
        }
        bytes.extend_from_slice(&(pins.len() as u32).to_le_bytes());
        for id in &pins {
            bytes.extend_from_slice(id);
        }
        for r in [&self.manifest, &self.expected_head] {
            bytes.extend_from_slice(&r.object_id);
            bytes.extend_from_slice(&r.commit_hash);
            bytes.extend_from_slice(&r.key_epoch.to_le_bytes());
            bytes.push(r.encoding_id);
        }
        bytes.extend_from_slice(&self.total_bytes.to_le_bytes());
        bytes.extend_from_slice(&self.object_count.to_le_bytes());

        let mut h = blake3::Hasher::new();
        h.update(CTX_INTENT.as_bytes());
        h.update(&bytes);
        *h.finalize().as_bytes()
    }
}

/// Build the immutable v2 publication declaration from the resolved entries.
/// Object support is per logical entry, while duplicate object references are
/// collapsed in the closure and retained as distinct support edges.
pub fn publication_declaration(
    split: &DedupSplit,
    bmk_epoch0: &[u8; 32],
) -> Result<PublicationDeclaration, &'static str> {
    use std::collections::{BTreeMap, BTreeSet};

    let pseudonym_key = crate::account::derive_entry_pseudonym_key(bmk_epoch0);
    let mut declared_entries = Vec::with_capacity(split.entries.len());
    let mut closure = BTreeMap::<[u8; 16], PublishClaim>::new();
    let mut support = Vec::new();

    for entry in &split.entries {
        let entry_pseudonym = crate::account::entry_pseudonym(&pseudonym_key, &entry.entry_id);
        let mut supported_objects = BTreeSet::new();
        let references = split
            .closure
            .get(&entry.entry_id)
            .ok_or("publication_entry_support_missing")?;
        for item in entry.items.iter().filter(|item| item.kind == ItemKind::Db) {
            let tip = match item.data.as_slice() {
                [DataRef::Whole { obj }] => obj,
                _ => return Err("publication_pagedb_closure_unavailable"),
            };
            if !references.iter().any(|r| {
                r.object_id == tip.object_id
                    && r.object_type == crate::envelope::ObjectType::PageMap
            }) || (item.raw_len > 0
                && !references
                    .iter()
                    .any(|r| r.object_type == crate::envelope::ObjectType::Slab))
            {
                return Err("publication_pagedb_closure_unavailable");
            }
        }
        for reference in references {
            let claim = PublishClaim {
                object_id: reference.object_id,
                object_type: reference.object_type as u8,
                wire_len: reference
                    .wire_len
                    .ok_or("publication_wire_length_missing")?,
                wire_b3: reference.wire_b3.ok_or("publication_wire_digest_missing")?,
            };
            if closure
                .insert(reference.object_id, claim.clone())
                .is_some_and(|existing| existing != claim)
            {
                return Err("publication_object_binding_conflict");
            }
            supported_objects.insert(reference.object_id);
        }
        declared_entries.push(PublicationEntry {
            entry_pseudonym,
            disposition: PublicationDisposition::Captured,
            object_count: supported_objects.len() as u64,
        });
        support.extend(
            supported_objects
                .into_iter()
                .map(|object_id| PublicationSupport {
                    entry_pseudonym,
                    object_id,
                }),
        );
    }

    let declaration = PublicationDeclaration {
        entries: declared_entries,
        closure: closure.into_values().collect(),
        support,
    };
    declaration.validate()?;
    Ok(declaration)
}

/// Build the signed commit + intent for a staged journal. The dedup
/// map splits staged chunks into the upload set (map miss; wire_len
/// looked up from staging) and the pin set (map hit). Because the map is
/// a local cache, the DO still verifies pin existence at reservation and
/// a stale hit fails there rather than producing a dangling manifest.
#[allow(clippy::too_many_arguments)]
pub fn build_publication(
    journal: &Journal,
    dedup: &DedupMap,
    staged_wire_lens: &[([u8; 16], u64)],
    manifest_object_id: [u8; 16],
    header: CommitHeader,
    signing_key: &SigningKey,
    key_epoch: u32,
    capture_stamp: u64,
    expected_head: CommitRef,
) -> Result<(SignedCommit, DedupSplit, PublicationIntent), String> {
    let split = journal_to_entries(journal, dedup, key_epoch, capture_stamp)?;
    crate::commit::validate_body_limits(&split.entries).map_err(str::to_string)?;
    let commit =
        SignedCommit::build(header, &split.entries, signing_key).map_err(str::to_string)?;
    validate_reference_inventory(
        &commit,
        &split.entries,
        &split.upload_ids,
        &split.pin_ids,
        &split.closure,
    )?;
    let manifest = CommitRef {
        object_id: manifest_object_id,
        commit_hash: commit.commit_hash(),
        key_epoch,
        // The publication driver seals manifests with the pinned Zstd codec.
        encoding_id: crate::envelope::Encoding::Zstd as u8,
    };
    let mut lengths = std::collections::BTreeMap::new();
    for &(id, len) in staged_wire_lens {
        if lengths.insert(id, len).is_some() {
            return Err("publication_duplicate_upload_id".into());
        }
    }
    let upload_set: Vec<_> = split
        .upload_ids
        .iter()
        .map(|id| {
            lengths
                .get(id)
                .copied()
                .map(|len| (*id, len))
                .ok_or_else(|| "publication_upload_length_missing".to_string())
        })
        .collect::<Result<_, _>>()?;
    let total_bytes = upload_set
        .iter()
        .try_fold(0u64, |sum, (_, len)| sum.checked_add(*len))
        .ok_or("publication_upload_bytes_overflow")?;
    let object_count = upload_set.len() as u64;
    let intent = PublicationIntent {
        upload_set,
        pin_set: split.pin_ids.clone(),
        manifest,
        expected_head,
        total_bytes,
        object_count,
    };
    Ok((commit, split, intent))
}

/// Require every manifest reference in the typed closure and require the upload
/// and pin union to equal that closure exactly. Indirect objects are permitted
/// only when the staged closure names them; missing or extraneous inventory
/// objects still abort publication. This unpieced-only form is kept for the
/// existing publication builder and its tests; pieced publications use
/// [`validate_pieced_reference_inventory`]..
pub fn validate_reference_inventory(
    commit: &SignedCommit,
    entries: &[Entry],
    upload_ids: &[[u8; 16]],
    pin_ids: &[[u8; 16]],
    closure: &std::collections::BTreeMap<String, Vec<crate::staging::ChunkRef>>,
) -> Result<(), String> {
    validate_manifest_reference_inventory(commit, &[], entries, upload_ids, pin_ids, closure)
}

/// The closure check for either body format: the declared closure must
/// contain every payload reference the entries name and every index piece
/// the root rows name, and the upload-plus-pin inventory must equal that
/// closure exactly. Unpieced roots pass no piece rows; pieced roots pass the
/// authenticated root's rows, so a missing piece refuses here before any
/// upload begins.
pub fn validate_manifest_reference_inventory(
    commit: &SignedCommit,
    pieces: &[ObjRef],
    entries: &[Entry],
    upload_ids: &[[u8; 16]],
    pin_ids: &[[u8; 16]],
    closure: &std::collections::BTreeMap<String, Vec<crate::staging::ChunkRef>>,
) -> Result<(), String> {
    let mut expected = std::collections::BTreeSet::new();
    expected.extend(upload_ids.iter().copied());
    expected.extend(pin_ids.iter().copied());
    let mut visited = std::collections::BTreeSet::new();
    crate::commit::visit_refs(commit, pieces, entries, |reference| {
        visited.insert(reference.object_id);
    })
    .map_err(|error| error.to_string())?;
    let declared: std::collections::BTreeSet<_> =
        closure.values().flatten().map(|r| r.object_id).collect();
    if !visited.is_subset(&declared) || expected != declared {
        return Err(format!(
            "publication inventory mismatch: inventory={}, direct_refs={}, declared_closure={}",
            expected.len(),
            visited.len(),
            declared.len()
        ));
    }
    Ok(())
}

/// The pieced publication's closure check: every payload and every piece
/// row must be declared, and the upload-plus-pin inventory must equal that
/// closure exactly.
pub fn validate_pieced_reference_inventory(
    commit: &SignedCommit,
    pieces: &[ObjRef],
    entries: &[Entry],
    upload_ids: &[[u8; 16]],
    pin_ids: &[[u8; 16]],
    closure: &std::collections::BTreeMap<String, Vec<crate::staging::ChunkRef>>,
) -> Result<(), String> {
    validate_manifest_reference_inventory(commit, pieces, entries, upload_ids, pin_ids, closure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::staging::{ChunkRef, StagedItem};
    use std::collections::BTreeMap;

    #[test]
    fn security_regression_upload_inventory_is_complete_and_unique() {
        for lens in [vec![], vec![([2; 16], 4139), ([2; 16], 4139)]] {
            assert!(build_publication(
                &journal(),
                &DedupMap::default(),
                &lens,
                [8; 16],
                header(),
                &SigningKey::from_bytes(&[1; 32]),
                0,
                0,
                head(0)
            )
            .is_err());
        }
    }

    #[test]
    fn security_regression_db_uses_capture_epoch() {
        let mut j = journal();
        let item = &mut j.entries.values_mut().next().unwrap()[0];
        item.is_db = true;
        item.chunks[0].object_type = ObjectType::PageMap;
        let split = journal_to_entries(&j, &DedupMap::default(), 7, 0).unwrap();
        let DataRef::Whole { obj } = &split.entries[0].items[0].data[0] else {
            panic!("map tip");
        };
        assert_eq!(obj.key_epoch, 7);
    }

    fn journal() -> Journal {
        let mut entries = BTreeMap::new();
        entries.insert(
            "configs/tree".to_string(),
            vec![StagedItem {
                mode: 0o644,
                closure_only: Vec::new(),
                path: "a.toml".into(),
                raw_len: 10,
                digest: [1; 32],
                is_db: false,
                chunks: vec![ChunkRef {
                    object_type: ObjectType::Chunk,
                    object_id: [2; 16],
                    digest: [3; 32],
                    raw_len: 10,
                    encoding_id: 1,
                    key_epoch: 0,
                    slice: None,
                    wire_len: Some(4139),
                    wire_b3: Some([4; 32]),
                    staged_locally: true,
                }],
            }],
        );
        Journal {
            module_id: "configs".into(),
            entries,
            complete: true,
            ..Default::default()
        }
    }

    fn head(fill: u8) -> CommitRef {
        CommitRef {
            object_id: [fill; 16],
            commit_hash: [fill; 32],
            key_epoch: 0,
            encoding_id: 1,
        }
    }

    #[test]
    fn journal_conversion_reserves_exact_item_and_data_capacity() {
        for item_count in [1, 0, 7] {
            for reference_count in [1, 0, 3] {
                let mut journal = journal();
                let items = journal.entries.get_mut("configs/tree").unwrap();
                items[0]
                    .chunks
                    .resize(reference_count, member(9, 0, true, 0));
                items.resize(item_count, items[0].clone());
                let split = journal_to_entries(&journal, &DedupMap::default(), 0, 123).unwrap();
                let items = &split.entries[0].items;
                assert_eq!(items.len(), item_count);
                for item in items {
                    assert_eq!(item.data.len(), reference_count);
                    assert_eq!(
                        item.data.capacity(),
                        reference_count,
                        "Item.data spare capacity"
                    );
                }
                assert_eq!(items.capacity(), item_count);
            }
        }
    }

    fn header() -> CommitHeader {
        CommitHeader {
            fmt_features: 0,
            writer_device_id: [0xD1; 16],
            writer_device_seq: 1,
            control_head: [0xC0; 32],
            parents: vec![head(0xE0)],
            key_epoch: 0,
            entries_hash: [0; 32],
            state_root: [0; 32],
            checkpoint: false,
            checkpoint_anchors: vec![],
            header_archives: vec![],
        }
    }

    /// A pack member of a filetree item: one slice of a Slab.
    fn member(pack: u8, offset: u64, staged_locally: bool, key_epoch: u32) -> ChunkRef {
        ChunkRef {
            object_type: ObjectType::Slab,
            object_id: [pack; 16],
            digest: [pack; 32],
            raw_len: 1_000,
            encoding_id: 1,
            key_epoch,
            slice: Some(crate::staging::StagedSlice { offset, len: 10 }),
            wire_len: Some(900),
            wire_b3: Some([pack; 32]),
            staged_locally,
        }
    }

    #[test]
    fn legacy_wire_facts_return_error_instead_of_panicking() {
        for missing_length in [true, false] {
            let mut journal = journal();
            let reference = &mut journal.entries.get_mut("configs/tree").unwrap()[0].chunks[0];
            if missing_length {
                reference.wire_len = None;
            } else {
                reference.wire_b3 = None;
            }
            let error = journal_to_entries(&journal, &DedupMap::default(), 0, 0)
                .err()
                .unwrap();
            assert_eq!(
                error,
                if missing_length {
                    "publication_wire_length_missing"
                } else {
                    "publication_wire_digest_missing"
                }
            );
        }
    }

    #[test]
    fn a_pack_member_publishes_as_a_slice_with_its_epoch_and_no_substitution() {
        let mut journal = journal();
        let items = journal.entries.get_mut("configs/tree").unwrap();
        items.push(StagedItem {
            mode: 0o644,
            closure_only: Vec::new(),
            path: "fresh".into(),
            raw_len: 10,
            digest: [5; 32],
            is_db: false,
            chunks: vec![member(7, 0, true, 0)],
        });
        items.push(StagedItem {
            mode: 0o644,
            closure_only: Vec::new(),
            path: "reused".into(),
            raw_len: 10,
            digest: [6; 32],
            is_db: false,
            chunks: vec![member(8, 40, false, 2)],
        });
        // A whole row sharing the fresh pack's digest must not replace it:
        // only Chunk-typed whole references are substituted.
        let mut dedup = DedupMap::default();
        dedup.insert(
            [7; 32],
            crate::dedup::MapRow {
                object_id: [0xEE; 16],
                encoding_id: 1,
                key_epoch: 0,
                raw_len: 1_000,
                slice: None,
                wire_len: Some(1),
                wire_b3: Some([1; 32]),
            },
        );
        let split = journal_to_entries(&journal, &dedup, 5, 1).unwrap();
        let data = |path: &str| {
            split.entries[0]
                .items
                .iter()
                .find(|item| item.path == path)
                .unwrap()
                .data
                .clone()
        };
        let fresh = data("fresh");
        let [DataRef::Slice { slab, offset, len }] = fresh.as_slice() else {
            panic!("a pack member must publish as a slice");
        };
        assert_eq!((slab.object_id, *offset, *len), ([7; 16], 0, 10));
        assert_eq!(
            slab.key_epoch, 5,
            "sealed by this capture: the capture's epoch"
        );
        let reused = data("reused");
        let [DataRef::Slice { slab, offset, .. }] = reused.as_slice() else {
            panic!("a reused member must publish as a slice");
        };
        assert_eq!((slab.object_id, *offset), ([8; 16], 40));
        assert_eq!(slab.key_epoch, 2, "reused: the pack's recorded epoch");
        assert!(split.pin_ids.contains(&[8; 16]));
        assert!(split.upload_ids.contains(&[7; 16]));
    }

    #[test]
    fn legacy_page_db_publication_requires_recapture() {
        let mut journal = journal();
        journal.entries.values_mut().next().unwrap()[0].is_db = true;
        let split = journal_to_entries(&journal, &DedupMap::default(), 0, 0).unwrap();
        assert_eq!(
            publication_declaration(&split, &[0; 32]),
            Err("publication_pagedb_closure_unavailable")
        );
    }

    #[test]
    fn inventory_requires_exact_full_closure() {
        let mut journal = journal();
        let item = &mut journal.entries.values_mut().next().unwrap()[0];
        let mut indirect = item.chunks[0].clone();
        indirect.object_id = [9; 16];
        indirect.object_type = ObjectType::Slab;
        item.closure_only.push(indirect);
        let split = journal_to_entries(&journal, &DedupMap::default(), 0, 0).unwrap();
        let commit =
            SignedCommit::build(header(), &split.entries, &SigningKey::from_bytes(&[1; 32]))
                .unwrap();
        assert!(validate_reference_inventory(
            &commit,
            &split.entries,
            &split.upload_ids,
            &split.pin_ids,
            &split.closure
        )
        .is_ok());
        assert!(validate_reference_inventory(
            &commit,
            &split.entries,
            &[[2; 16]],
            &[],
            &split.closure
        )
        .is_err());
        assert!(validate_reference_inventory(
            &commit,
            &split.entries,
            &[[2; 16], [9; 16], [8; 16]],
            &[],
            &split.closure
        )
        .is_err());
        let mut missing_manifest = split.closure.clone();
        missing_manifest
            .values_mut()
            .for_each(|refs| refs.retain(|r| r.object_id != [2; 16]));
        assert!(validate_reference_inventory(
            &commit,
            &split.entries,
            &[[9; 16]],
            &[],
            &missing_manifest
        )
        .is_err());
    }

    #[test]
    fn publication_declaration_binds_wire_objects_per_entry() {
        let split = journal_to_entries(&journal(), &DedupMap::default(), 0, 123).unwrap();
        let declaration = publication_declaration(&split, &[0x42; 32]).unwrap();
        assert_eq!(declaration.entries.len(), 1);
        assert_eq!(declaration.entries[0].object_count, 1);
        assert_eq!(declaration.closure.len(), 1);
        assert_eq!(declaration.closure[0].wire_len, 4139);
        assert_eq!(declaration.closure[0].wire_b3, [4; 32]);
        assert_eq!(declaration.support.len(), 1);
        assert_eq!(
            declaration.support[0].entry_pseudonym,
            declaration.entries[0].entry_pseudonym
        );
    }

    #[test]
    fn journal_bridges_to_verifiable_commit() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let (commit, split, intent) = build_publication(
            &journal(),
            &DedupMap::default(),
            &[([2; 16], 4139)],
            [9; 16],
            header(),
            &key,
            0,
            123,
            head(0xE0),
        )
        .unwrap();
        assert!(commit.verify(&key.verifying_key()));
        assert!(commit.body_matches(&split.entries));
        assert_eq!(intent.manifest.commit_hash, commit.commit_hash());
        assert_eq!(intent.total_bytes, 4139);
        assert_eq!(intent.object_count, 1);
        assert!(intent.pin_set.is_empty());
    }

    /// A dedup hit moves the chunk from upload set to pin set and
    /// the manifest references the remote object; the intent digest
    /// changes accordingly because the pin set is bound.
    #[test]
    fn dedup_hit_pins_instead_of_uploading() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut map = DedupMap::default();
        map.insert(
            [3; 32], // the journal chunk's digest
            crate::dedup::MapRow {
                object_id: [0xEE; 16],
                encoding_id: 1,
                key_epoch: 0,
                raw_len: 10,
                slice: None,
                wire_len: Some(4139),
                wire_b3: Some([5; 32]),
            },
        );
        let (commit, split, intent) = build_publication(
            &journal(),
            &map,
            &[([2; 16], 4139)],
            [9; 16],
            header(),
            &key,
            0,
            123,
            head(0xE0),
        )
        .unwrap();
        assert!(commit.verify(&key.verifying_key()));
        assert!(intent.upload_set.is_empty(), "hit chunk must not upload");
        assert_eq!(intent.pin_set, vec![[0xEE; 16]]);
        assert_eq!(intent.total_bytes, 0);
        // Manifest references the REMOTE object id, not the staged one.
        let item = &split.entries[0].items[0];
        match &item.data[0] {
            DataRef::Whole { obj } => assert_eq!(obj.object_id, [0xEE; 16]),
            other => panic!("expected Whole, got {other:?}"),
        }
        // And a fresh-map run of the same journal digests differently
        // (pin set + upload set both bind).
        let (_, _, intent2) = build_publication(
            &journal(),
            &DedupMap::default(),
            &[([2; 16], 4139)],
            [9; 16],
            header(),
            &key,
            0,
            123,
            head(0xE0),
        )
        .unwrap();
        assert_ne!(intent.digest(), intent2.digest());
    }

    /// Complete-intent binding: any component change — upload set,
    /// totals, manifest ref, expected head — changes the digest, so a
    /// divergent retry is rejectable server-side.
    #[test]
    fn intent_digest_binds_every_component() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let build = |wire: u64, head_fill: u8| {
            build_publication(
                &journal(),
                &DedupMap::default(),
                &[([2; 16], wire)],
                [9; 16],
                header(),
                &key,
                0,
                123,
                head(head_fill),
            )
            .unwrap()
            .2
            .digest()
        };
        let base = build(4139, 0xE0);
        assert_ne!(base, build(4140, 0xE0), "wire_len must bind");
        assert_ne!(base, build(4139, 0xE1), "expected_head must bind");

        // Order independence: shuffled upload set, same digest.
        let mk = |ids: &[([u8; 16], u64)]| PublicationIntent {
            upload_set: ids.to_vec(),
            pin_set: vec![],
            manifest: head(1),
            expected_head: head(2),
            total_bytes: 3,
            object_count: 2,
        };
        let a = mk(&[([1; 16], 1), ([2; 16], 2)]);
        let b = mk(&[([2; 16], 2), ([1; 16], 1)]);
        assert_eq!(a.digest(), b.digest(), "scheduling order must NOT bind");
    }

    #[test]
    fn an_entry_taken_over_keeps_its_time_and_a_captured_one_gets_the_new_one() {
        let mut j = journal();
        let items = j.entries["configs/tree"].clone();
        j.entries.insert("notes/tree".into(), items);
        j.carried_read_at = [("notes/tree".to_string(), 50)].into();
        let split = journal_to_entries(&j, &DedupMap::default(), 0, 123).unwrap();
        let stamps: Vec<_> = split
            .entries
            .iter()
            .map(|entry| (entry.entry_id.as_str(), entry.capture_stamp))
            .collect();
        assert_eq!(stamps, [("configs/tree", 123), ("notes/tree", 50)]);

        // The clock was ahead when that entry was read, and is right again.
        j.carried_read_at.insert("notes/tree".into(), 200);
        let split = journal_to_entries(&j, &DedupMap::default(), 0, 123).unwrap();
        assert!(split.entries.iter().all(|entry| entry.capture_stamp == 123));
    }

    #[test]
    fn entries_sorted_regardless_of_journal_order() {
        let mut j = journal();
        j.entries.insert(
            "alfonso/docs".to_string(),
            vec![StagedItem {
                mode: 0o644,
                closure_only: Vec::new(),
                path: "d.md".into(),
                raw_len: 1,
                digest: [4; 32],
                is_db: false,
                chunks: vec![],
            }],
        );
        let split = journal_to_entries(&j, &DedupMap::default(), 0, 1).unwrap();
        let ids: Vec<_> = split.entries.iter().map(|e| e.entry_id.as_str()).collect();
        assert_eq!(ids, vec!["alfonso/docs", "configs/tree"]);
    }
}
