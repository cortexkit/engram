//! Pre-change finalization reference from commit
//! 631359345ed4e2ea8371c7fe35e4d939d4163e6a. The conversion and clone/append
//! sequence are retained here to compare bytes independently of the optimized
//! production path, using the same capture identities and timestamp.

use engram_core::commit::{DataRef, Entry, Item, ItemKind, ObjRef};
use engram_core::dedup::DedupMap;
use engram_core::envelope::ObjectType;
use engram_core::publish::{publication_closure, DedupSplit};
use engram_core::staging::Journal;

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
                capture_stamp,
                cursor_authority: 0,
                items: items
                    .iter()
                    .map(|staged| {
                        let data = staged
                            .chunks
                            .iter()
                            .map(|reference| {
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
                                Ok(data)
                            })
                            .collect::<Result<Vec<_>, String>>()?;
                        Ok(Item {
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
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()?,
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

pub fn extend_closure(
    split_initial: DedupSplit,
    pieced_root: &engram_core::commit::PiecedRoot,
    new_piece_ids: &[[u8; 16]],
    reused_piece_ids: &[[u8; 16]],
) -> Result<DedupSplit, (String, String)> {
    let mut extended_closure = split_initial.closure.clone();
    {
        let new_set: std::collections::BTreeSet<[u8; 16]> = new_piece_ids.iter().copied().collect();
        let reused_set: std::collections::BTreeSet<[u8; 16]> =
            reused_piece_ids.iter().copied().collect();
        for (entry_index, root_entry) in pieced_root.entries.iter().enumerate() {
            let entry_id = &split_initial.entries[entry_index].entry_id;
            debug_assert_eq!(entry_id, &root_entry.entry_id);
            let mut entry_pieces: std::collections::BTreeSet<[u8; 16]> =
                std::collections::BTreeSet::new();
            for span in &root_entry.spans {
                let row = &pieced_root.pieces[span.piece as usize];
                entry_pieces.insert(row.object_id);
            }
            let slot = extended_closure.get_mut(entry_id).ok_or_else(|| {
                (
                    "publication_invalid".to_string(),
                    "publication_entry_support_missing".to_string(),
                )
            })?;
            for object_id in entry_pieces {
                let row = pieced_root
                    .pieces
                    .iter()
                    .find(|row| row.object_id == object_id)
                    .ok_or_else(|| {
                        (
                            "publication_invalid".to_string(),
                            "pieced_root_row_missing".to_string(),
                        )
                    })?;
                let staged_locally = new_set.contains(&object_id);
                debug_assert!(staged_locally || reused_set.contains(&object_id));
                slot.push(engram_core::staging::ChunkRef {
                    object_type: engram_core::envelope::ObjectType::IndexPiece,
                    object_id: row.object_id,
                    digest: row.digest,
                    raw_len: row.raw_len,
                    encoding_id: row.encoding_id,
                    key_epoch: row.key_epoch,
                    slice: None,
                    wire_len: Some(row.wire_len),
                    wire_b3: Some(row.wire_b3),
                    staged_locally,
                });
            }
        }
        let _ = (new_set, reused_set);
    }
    let mut extended_upload_ids = split_initial.upload_ids.clone();
    extended_upload_ids.extend(new_piece_ids.iter().copied());
    extended_upload_ids.sort();
    extended_upload_ids.dedup();
    let mut extended_pin_ids = split_initial.pin_ids.clone();
    extended_pin_ids.extend(reused_piece_ids.iter().copied());
    extended_pin_ids.sort();
    extended_pin_ids.dedup();
    let split = engram_core::publish::DedupSplit {
        entries: split_initial.entries.clone(),
        closure: extended_closure.clone(),
        upload_ids: extended_upload_ids.clone(),
        pin_ids: extended_pin_ids.clone(),
    };
    Ok(split)
}
