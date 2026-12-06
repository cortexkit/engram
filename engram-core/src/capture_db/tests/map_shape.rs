//! Shape rules the materializer enforces on authenticated page maps: one row
//! per page within a logical map (root rows, or all leaves of a chunked map
//! together), and never both chunks and inline rows on one root.

use super::*;
use std::cell::RefCell;
use std::collections::HashMap;

struct MapStore {
    objects: RefCell<HashMap<[u8; 16], Vec<u8>>>,
    next_id: RefCell<u32>,
}

impl MapStore {
    fn new() -> Self {
        Self {
            objects: RefCell::new(HashMap::new()),
            next_id: RefCell::new(1),
        }
    }

    fn put(&self, map: &PageMap) -> ObjRef {
        self.put_bytes(&map.encode().unwrap())
    }

    fn put_bytes(&self, bytes: &[u8]) -> ObjRef {
        let bytes = bytes.to_vec();
        let mut id = self.next_id.borrow_mut();
        let mut object_id = [0x5a; 16];
        object_id[..4].copy_from_slice(&id.to_le_bytes());
        *id += 1;
        let reference = ObjRef {
            object_id,
            digest: *blake3::hash(&bytes).as_bytes(),
            encoding_id: 0,
            key_epoch: 0,
            raw_len: bytes.len() as u64,
            wire_len: 0,
            wire_b3: [0; 32],
        };
        self.objects.borrow_mut().insert(object_id, bytes);
        reference
    }

    fn materialize(&self, tip: &ObjRef) -> Result<MaterializedPageMap, PageMapError> {
        materialize_page_map(tip, &|object| {
            self.objects
                .borrow()
                .get(&object.object_id)
                .cloned()
                .ok_or_else(|| PageMapError::ChainBroken("missing test object".into()))
        })
    }
}

fn slab() -> Arc<SlabRef> {
    Arc::new(SlabRef {
        object_id: [0xab; 16],
        digest: [0xcd; 32],
        encoding_id: 1,
        key_epoch: 0,
        raw_len: 4096 * 4,
        wire_len: 4096,
        wire_b3: [0xef; 32],
    })
}

fn row(page_index: u32, digest: u8) -> PageMapRow {
    PageMapRow {
        page_index,
        page_digest: [digest; 32],
        slab: Some(slab()),
        offset: page_index as u16,
    }
}

fn map(kind: PageMapKind, page_count: u32, seq: u32, prev: Option<ObjRef>) -> PageMap {
    PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind,
            entry_id: "m/db".into(),
            page_bytes: 4096,
            page_count,
            seq,
            prev,
            chunks: Vec::new(),
            slabs: Vec::new(),
        },
        rows: Vec::new(),
    }
}

fn leaf(page_count: u32, rows: Vec<PageMapRow>) -> PageMap {
    PageMap {
        rows,
        ..map(PageMapKind::Base, page_count, 0, None)
    }
}

fn assert_chain_broken(result: Result<MaterializedPageMap, PageMapError>, case: &str) {
    match result {
        Err(PageMapError::ChainBroken(_)) => {}
        other => panic!("{case}: expected a chain-broken refusal, got {other:?}"),
    }
}

#[test]
fn a_page_repeated_inside_one_inline_map_is_refused() {
    let store = MapStore::new();
    let mut base = map(PageMapKind::Base, 1, 0, None);
    base.rows = vec![row(0, 1), row(0, 2)];
    let tip = store.put(&base);
    assert_chain_broken(store.materialize(&tip), "repeated inline row");
}

#[test]
fn a_page_repeated_across_leaves_of_one_map_is_refused() {
    let store = MapStore::new();
    let first = store.put(&leaf(2, vec![row(0, 1), row(1, 2)]));
    let second = store.put(&leaf(2, vec![row(1, 3)]));
    let mut root = map(PageMapKind::Base, 2, 0, None);
    root.header.chunks = vec![first, second];
    let tip = store.put(&root);
    assert_chain_broken(store.materialize(&tip), "row repeated across leaves");
}

#[test]
fn a_chunked_root_with_inline_rows_is_refused() {
    let store = MapStore::new();
    let child = store.put(&leaf(1, vec![row(0, 1)]));
    let mut root = map(PageMapKind::Base, 1, 0, None);
    root.header.chunks = vec![child];
    root.rows = vec![row(0, 2)];
    let tip = store.put(&root);
    assert_chain_broken(store.materialize(&tip), "chunks and inline rows");
}

#[test]
fn rows_out_of_page_order_inside_one_map_are_refused() {
    let store = MapStore::new();
    let mut base = map(PageMapKind::Base, 2, 0, None);
    base.rows = vec![row(1, 1), row(0, 2)];
    let tip = store.put(&base);
    assert_chain_broken(store.materialize(&tip), "rows out of order");
}

#[test]
fn a_page_repeated_inside_one_patch_is_refused() {
    let store = MapStore::new();
    let mut base = map(PageMapKind::Base, 2, 0, None);
    base.rows = vec![row(0, 1), row(1, 2)];
    let base_ref = store.put(&base);
    let mut patch = map(PageMapKind::Patch, 2, 1, Some(base_ref));
    patch.rows = vec![row(1, 3), row(1, 4)];
    let tip = store.put(&patch);
    assert_chain_broken(store.materialize(&tip), "repeated patch row");
}

#[test]
fn patches_still_override_rows_of_earlier_maps() {
    let store = MapStore::new();
    let first = store.put(&leaf(3, vec![row(0, 1), row(1, 2)]));
    let second = store.put(&leaf(3, vec![row(2, 3)]));
    let mut base = map(PageMapKind::Base, 3, 0, None);
    base.header.chunks = vec![first, second];
    let base_ref = store.put(&base);
    let mut patch = map(PageMapKind::Patch, 3, 1, Some(base_ref.clone()));
    patch.rows = vec![row(1, 9)];
    let patch_ref = store.put(&patch);
    let mut shrink = map(PageMapKind::Patch, 2, 2, Some(patch_ref));
    shrink.rows = vec![PageMapRow {
        page_index: 2,
        page_digest: [0; 32],
        slab: None,
        offset: 0,
    }];
    let tip = store.put(&shrink);
    let materialized = store.materialize(&tip).unwrap();
    let digests: Vec<_> = materialized
        .rows
        .values()
        .map(|row| (row.page_index, row.page_digest[0]))
        .collect();
    assert_eq!(digests, vec![(0, 1), (1, 9)]);
    assert_eq!(materialized.map_object_count, 5);
    let base_only = store.materialize(&base_ref).unwrap();
    assert_eq!(base_only.rows.len(), 3);
}

/// Materializing a chunked map applies each leaf's rows as it is read instead
/// of first gathering every row of the map into one list. With 400,000 pages
/// that list was about 19 MB (48 bytes a row) on top of the result.
#[test]
fn chunked_maps_apply_leaves_without_a_map_sized_row_list() {
    const PAGES: u32 = 400_000;
    let store = MapStore::new();
    let slabs: Vec<Arc<SlabRef>> = (0..PAGES.div_ceil(1024))
        .map(|n| {
            let mut slab = SlabRef::clone(&slab());
            slab.object_id[..4].copy_from_slice(&n.to_le_bytes());
            Arc::new(slab)
        })
        .collect();
    let mut base = map(PageMapKind::Base, PAGES, 0, None);
    base.rows = (0..PAGES)
        .map(|page_index| PageMapRow {
            page_index,
            page_digest: [page_index as u8; 32],
            slab: Some(Arc::clone(&slabs[page_index as usize / 1024])),
            offset: (page_index % 1024) as u16,
        })
        .collect();
    let expected = base.rows.clone();
    let root = split_page_map(base, |chunk| Ok(store.put_bytes(chunk))).unwrap();
    assert!(root.rows.is_empty() && !root.header.chunks.is_empty());
    let tip = store.put(&root);
    let (materialized, heap) = crate::test_heap::measure(|| store.materialize(&tip).unwrap());
    assert!(materialized.rows.values().eq(expected.iter()));
    // One decoded leaf is about 100 KB of rows plus its fetched bytes.
    assert!(
        heap.transient < 4 << 20,
        "materializing held {} bytes beyond its result",
        heap.transient
    );
}
