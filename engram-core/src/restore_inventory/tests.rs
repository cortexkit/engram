use super::*;
use crate::commit::{
    load_entries, pack_index, seal_index_piece, verify_manifest_root_plaintext,
    AuthenticatedManifest, CommitHeader, CommitRef, Item, ObjRef, PieceKeys, Selection,
    SignedCommit,
};
use crate::envelope::{Encoding, ObjectType};
use ed25519_dalek::SigningKey;

const ROOT: ([u8; 16], u64) = ([1; 16], 300);
const BMK: [u8; 32] = [2; 32];
const ACCOUNT: [u8; 16] = [3; 16];
const KEYSET: [u8; 16] = [4; 16];

struct Fixture {
    root: AuthenticatedManifest,
    wires: BTreeMap<[u8; 16], Vec<u8>>,
}

impl Fixture {
    fn new(entries: &[Entry], pieced: bool) -> Self {
        let signing_key = SigningKey::from_bytes(&[5; 32]);
        let header = CommitHeader {
            fmt_features: 0,
            writer_device_id: [6; 16],
            writer_device_seq: 1,
            control_head: [7; 32],
            parents: vec![],
            key_epoch: 0,
            entries_hash: [0; 32],
            state_root: [0; 32],
            checkpoint: false,
            checkpoint_anchors: vec![],
            header_archives: vec![],
        };
        let mut wires = BTreeMap::new();
        let (commit, plaintext) = if pieced {
            let packed = pack_index(entries).unwrap();
            let rows = packed
                .pieces
                .iter()
                .enumerate()
                .map(|(index, piece)| {
                    let id = [10 + u8::try_from(index).unwrap(); 16];
                    let sealed =
                        seal_index_piece(&BMK, ACCOUNT, KEYSET, 0, id, &[0; 24], piece).unwrap();
                    wires.insert(id, sealed.wire);
                    sealed.row
                })
                .collect();
            let root = packed.into_root(rows).unwrap();
            let commit = SignedCommit::build_pieced(header, entries, &root, &signing_key).unwrap();
            let plaintext = commit.to_pieced_root_plaintext(&root).unwrap();
            (commit, plaintext)
        } else {
            let commit = SignedCommit::build(header, entries, &signing_key).unwrap();
            let plaintext = commit.to_manifest_plaintext(entries).unwrap();
            (commit, plaintext)
        };
        let expected = CommitRef {
            object_id: ROOT.0,
            commit_hash: commit.commit_hash(),
            key_epoch: 0,
            encoding_id: Encoding::Zstd as u8,
        };
        let root = verify_manifest_root_plaintext(
            &plaintext,
            &expected,
            None,
            &[signing_key.verifying_key()],
        )
        .unwrap();
        Self { root, wires }
    }

    fn load(&self, ids: &[&str]) -> Result<LoadedManifest, ManifestResolveError> {
        load_entries(
            &self.root,
            &PieceKeys::from_bmks(ACCOUNT, KEYSET, &[(0, BMK)]),
            |id| Ok(self.wires.get(&id).cloned()),
            Selection::Subset(ids.iter().map(|id| (*id).into()).collect()),
        )
    }

    fn piece_len(&self, id: u8) -> u64 {
        self.wires
            .get(&[id; 16])
            .map_or(0, |wire| wire.len() as u64)
    }
}

fn object(id: u8, raw_len: u64, wire_len: u64) -> ObjRef {
    ObjRef {
        object_id: [id; 16],
        digest: [0; 32],
        encoding_id: Encoding::Raw as u8,
        key_epoch: 0,
        raw_len,
        wire_len,
        wire_b3: [0; 32],
    }
}

fn item(path: &str, kind: ItemKind, raw_len: u64, data: Vec<DataRef>) -> Item {
    Item {
        path: path.into(),
        kind,
        mode: 0o600,
        raw_len,
        digest: [0; 32],
        data,
        symlink_target: String::new(),
    }
}

fn entry(id: &str, items: Vec<Item>) -> Entry {
    Entry {
        entry_id: id.into(),
        adapter_version: 1,
        class: 0,
        capture_stamp: 123,
        cursor_authority: 0,
        items,
    }
}

struct NoReads;

impl ChunkSource for NoReads {
    fn fetch(&self, _: &ObjRef, _: ObjectType) -> Result<Vec<u8>, RestoreError> {
        panic!("inventory must not read payload objects")
    }
}

fn measure(
    fixture: &Fixture,
    ids: &[&str],
    source: &dyn ChunkSource,
) -> Result<Inventory, InventoryError> {
    let loaded = fixture.load(ids);
    inventory(loaded.as_ref().map(Into::into), ROOT, source, || Ok(()))
}

fn exact(value: Inventory, item_bytes: u64, transfer_bytes: u64) -> InventoryTotals {
    let Inventory::Complete(total) = value else {
        panic!("expected exact inventory, got {value:?}");
    };
    assert_eq!(total.item_bytes, item_bytes);
    assert_eq!(total.transfer_bytes(), transfer_bytes);
    total
}

#[test]
fn shared_objects_count_once_for_a_union_and_partial_selections_only_count_selected_items() {
    let whole = DataRef::Whole {
        obj: object(20, 11, 41),
    };
    let slab = object(21, 64, 53);
    let entries = [
        entry(
            "alpha/a",
            vec![
                item("full", ItemKind::File, 11, vec![whole.clone()]),
                item("removed", ItemKind::Tombstone, 999, vec![]),
            ],
        ),
        entry(
            "alpha/b",
            vec![item(
                "slice",
                ItemKind::File,
                7,
                vec![DataRef::Slice {
                    slab: slab.clone(),
                    offset: 0,
                    len: 7,
                }],
            )],
        ),
        entry(
            "beta/c",
            vec![item(
                "both",
                ItemKind::File,
                16,
                vec![
                    whole,
                    DataRef::Slice {
                        slab,
                        offset: 9,
                        len: 5,
                    },
                ],
            )],
        ),
        entry(
            "gamma/d",
            vec![item(
                "unrelated",
                ItemKind::File,
                1,
                vec![DataRef::Whole {
                    obj: object(22, 1, 25),
                }],
            )],
        ),
    ];
    for pieced in [false, true] {
        let mut fixture = Fixture::new(&entries, pieced);
        if pieced {
            assert_eq!(fixture.root.piece_rows().len(), 3);
            // Partial and union loads below must work without gamma's piece.
            assert!(fixture.wires.remove(&[12; 16]).is_some());
        }
        let alpha = fixture.piece_len(10);
        let beta = fixture.piece_len(11);
        let a = ["alpha/a", "alpha/b"];
        let b = ["beta/c"];
        exact(
            measure(&fixture, &a, &NoReads).unwrap(),
            18,
            300 + alpha + 41 + 53,
        );
        exact(
            measure(&fixture, &b, &NoReads).unwrap(),
            16,
            300 + beta + 41 + 53,
        );
        let union: Vec<_> = a.into_iter().chain(b).collect();
        let total = exact(
            measure(&fixture, &union, &NoReads).unwrap(),
            34,
            300 + alpha + beta + 41 + 53,
        );
        assert_eq!(
            total.into_transfer_objects().len(),
            if pieced { 5 } else { 3 }
        );
        exact(
            measure(&fixture, &["alpha/b"], &NoReads).unwrap(),
            7,
            300 + alpha + 53,
        );
        if pieced {
            assert!(matches!(
                measure(&fixture, &["gamma/d"], &NoReads),
                Ok(Inventory::PieceUnreadable)
            ));
            fixture.wires.get_mut(&[10; 16]).unwrap()[0] ^= 1;
            assert!(matches!(
                measure(&fixture, &["alpha/b"], &NoReads),
                Err(InventoryError::InvalidManifest)
            ));
        }
    }
}

#[test]
fn item_bytes_needs_no_objects_and_refuses_overflow_across_entries() {
    let mut entries = [
        entry(
            "alpha/a",
            vec![item("gone", ItemKind::Tombstone, u64::MAX, vec![])],
        ),
        entry("alpha/b", vec![item("here", ItemKind::File, 42, vec![])]),
    ];
    assert_eq!(item_bytes(&entries), Ok(42));
    entries[0]
        .items
        .push(item("big", ItemKind::File, u64::MAX, vec![]));
    assert_eq!(item_bytes(&entries), Err(ItemBytesOverflow));
}

#[test]
fn refuses_item_and_transfer_overflow() {
    for (first_item, first_wire, expected_item_overflow) in
        [(u64::MAX, 41, true), (11, u64::MAX, false)]
    {
        let fixture = Fixture::new(
            &[entry(
                "alpha/a",
                vec![
                    item(
                        "first",
                        ItemKind::File,
                        first_item,
                        vec![DataRef::Whole {
                            obj: object(20, first_item, first_wire),
                        }],
                    ),
                    item(
                        "second",
                        ItemKind::File,
                        1,
                        vec![DataRef::Whole {
                            obj: object(21, 1, 25),
                        }],
                    ),
                ],
            )],
            false,
        );
        let result = measure(&fixture, &["alpha/a"], &NoReads);
        if expected_item_overflow {
            assert!(matches!(result, Err(InventoryError::ItemBytesOverflow)));
        } else {
            assert!(matches!(result, Err(InventoryError::TransferBytesOverflow)));
        }
    }
}

#[test]
fn refuses_conflicting_wire_lengths_for_one_object() {
    let entries = [
        entry(
            "alpha/a",
            vec![item(
                "a",
                ItemKind::File,
                11,
                vec![DataRef::Whole {
                    obj: object(20, 11, 41),
                }],
            )],
        ),
        entry(
            "beta/b",
            vec![item(
                "b",
                ItemKind::File,
                11,
                vec![DataRef::Whole {
                    obj: object(20, 11, 42),
                }],
            )],
        ),
    ];
    let fixture = Fixture::new(&entries, true);
    assert!(matches!(
        measure(&fixture, &["alpha/a", "beta/b"], &NoReads),
        Err(InventoryError::ConflictingWireLength)
    ));
}

#[cfg(feature = "capture-db")]
#[test]
fn corrupt_page_map_fails_inventory() {
    struct CorruptMap;

    impl ChunkSource for CorruptMap {
        fn fetch(&self, object: &ObjRef, kind: ObjectType) -> Result<Vec<u8>, RestoreError> {
            assert_eq!(kind, ObjectType::PageMap);
            Err(RestoreError::ObjectCorrupt(object.object_id))
        }
    }

    let fixture = Fixture::new(
        &[entry(
            "alpha/db",
            vec![item(
                "db",
                ItemKind::Db,
                512,
                vec![DataRef::Whole {
                    obj: object(20, 128, 200),
                }],
            )],
        )],
        false,
    );
    let result = measure(&fixture, &["alpha/db"], &CorruptMap);
    let Err(InventoryError::InvalidPageMap(failure)) = result else {
        panic!("expected a hard page-map refusal, got {result:?}");
    };
    let Some(RestoreError::PageMap(crate::capture_db::PageMapError::ChainBroken(detail))) =
        failure.into_restore_error()
    else {
        panic!("legacy restore must receive the original chain failure");
    };
    assert!(
        detail.starts_with("fetch map object: ObjectCorrupt("),
        "{detail}"
    );
}

#[cfg(feature = "capture-db")]
#[test]
fn page_db_counts_map_chain_and_distinct_slabs_or_reports_unknown_transfer() {
    use crate::capture_db::{
        PageMap, PageMapHeader, PageMapKind, PageMapRow, PAGE_MAP_FORMAT_VERSION,
    };
    use crate::restore::{ObjectReadError, ObjectReadSource};
    use std::{cell::RefCell, sync::Arc};

    #[derive(Default)]
    struct Maps {
        clear: BTreeMap<[u8; 16], Vec<u8>>,
        reads: RefCell<Vec<[u8; 16]>>,
    }

    impl Maps {
        fn insert(&mut self, id: u8, wire_len: u64, map: PageMap) -> ObjRef {
            let clear = map.encode().unwrap();
            let mut reference = object(id, clear.len() as u64, wire_len);
            reference.digest = *blake3::hash(&clear).as_bytes();
            self.clear.insert(reference.object_id, clear);
            reference
        }
    }

    impl ChunkSource for Maps {
        fn fetch(&self, object: &ObjRef, kind: ObjectType) -> Result<Vec<u8>, RestoreError> {
            assert_eq!(
                kind,
                ObjectType::PageMap,
                "inventory only reads map metadata"
            );
            self.reads.borrow_mut().push(object.object_id);
            self.clear.get(&object.object_id).cloned().ok_or_else(|| {
                RestoreError::ObjectReadUnavailable(ObjectReadError {
                    from: ObjectReadSource::Local,
                    object_id: object.object_id,
                    detail: "test map read failure".into(),
                })
            })
        }
    }

    let mut source = Maps::default();
    let slab = object(20, 1024, 601);
    let shared_slab = Arc::new(slab.clone().into());
    let row = |page_index| PageMapRow {
        page_index,
        page_digest: [8; 32],
        slab: Some(Arc::clone(&shared_slab)),
        offset: page_index as u16,
    };
    let header = PageMapHeader {
        format_version: PAGE_MAP_FORMAT_VERSION,
        kind: PageMapKind::Base,
        entry_id: "alpha/db".into(),
        page_bytes: 512,
        page_count: 2,
        seq: 0,
        prev: None,
        chunks: vec![],
        slabs: vec![],
    };
    let leaf = source.insert(
        23,
        211,
        PageMap {
            header: header.clone(),
            rows: vec![row(0), row(1)],
        },
    );
    let base = source.insert(
        21,
        411,
        PageMap {
            header: PageMapHeader {
                chunks: vec![leaf.clone()],
                ..header.clone()
            },
            rows: vec![],
        },
    );
    let tip = source.insert(
        22,
        319,
        PageMap {
            header: PageMapHeader {
                kind: PageMapKind::Patch,
                seq: 1,
                prev: Some(base.clone()),
                ..header
            },
            rows: vec![row(1)],
        },
    );
    let mut entries = [entry(
        "alpha/db",
        vec![
            item(
                "db",
                ItemKind::Db,
                1024,
                vec![DataRef::Whole { obj: tip.clone() }],
            ),
            item(
                "sibling",
                ItemKind::File,
                9,
                vec![DataRef::Slice {
                    slab,
                    offset: 0,
                    len: 9,
                }],
            ),
        ],
    )];
    let fixture = Fixture::new(&entries, true);
    let total = exact(
        measure(&fixture, &["alpha/db"], &source).unwrap(),
        1033,
        300 + fixture.piece_len(10) + 319 + 411 + 211 + 601,
    );
    assert_eq!(total.into_transfer_objects().len(), 6);
    assert_eq!(
        *source.reads.borrow(),
        [tip.object_id, base.object_id, leaf.object_id]
    );

    // Both map roots are readable, but a row chunk referenced by the base is not.
    source.clear.remove(&leaf.object_id).unwrap();
    // The remaining item bytes are still useful even when there can be no
    // transfer total. Charge no wire bytes from these later items.
    entries[0].items.push(item(
        "unreachable-wire",
        ItemKind::File,
        1,
        vec![DataRef::Whole {
            obj: object(24, 1, u64::MAX),
        }],
    ));
    let incomplete = Fixture::new(&entries, true);
    let result = measure(&incomplete, &["alpha/db"], &source).unwrap();
    assert!(matches!(
        result,
        Inventory::PageMapUnreadable {
            item_bytes: 1034,
            ..
        }
    ));
}
