//! How page-map rows are packed into leaves, and that every count of the
//! objects this takes is the kind of figure its callers rely on.

use super::*;

/// Splits maps at a small byte budget while the guard lives, so databases of a
/// few hundred pages take many leaves.
pub(super) struct SmallLeaves;

impl SmallLeaves {
    pub(super) fn new(bytes: usize) -> Self {
        map_leaves::TEST_LEAF_BYTES.set(Some(bytes));
        SmallLeaves
    }
}

impl Drop for SmallLeaves {
    fn drop(&mut self) {
        map_leaves::TEST_LEAF_BYTES.set(None);
    }
}

fn digest(page: u32) -> [u8; 32] {
    *blake3::hash(&page.to_le_bytes()).as_bytes()
}

/// A Base map whose page `p` is stored in slab `slab_of(p)`.
fn base_map(pages: u32, slab_of: impl Fn(u32) -> usize) -> PageMap {
    let mut slabs: HashMap<usize, Arc<SlabRef>> = HashMap::new();
    PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "db".into(),
            page_bytes: 4096,
            page_count: pages,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: Vec::new(),
        },
        rows: (0..pages)
            .map(|page| {
                let number = slab_of(page);
                PageMapRow {
                    page_index: page,
                    page_digest: digest(page),
                    slab: Some(Arc::clone(
                        slabs
                            .entry(number)
                            .or_insert_with(|| numbered_slab(number, 1024)),
                    )),
                    offset: (page % 1024) as u16,
                }
            })
            .collect(),
    }
}

/// The encoded leaves of `map`, in page order, and its root.
fn split(map: PageMap) -> (Vec<Vec<u8>>, PageMap) {
    let tip = numbered_slab(0, 1).to_obj_ref();
    let mut leaves = Vec::new();
    let root = split_page_map(map, |bytes| {
        if !PageMap::decode(bytes).unwrap().rows.is_empty() {
            leaves.push(bytes.to_vec());
        }
        Ok(tip.clone())
    })
    .unwrap();
    (leaves, root)
}

/// A leaf is closed when it is full, not after a fixed number of rows: the
/// leaves of a large map use the bytes one map object may hold.
#[test]
fn leaves_are_filled_to_the_byte_budget() {
    // Pages in page order in full slabs, and a fragmented database in which
    // every second page has moved to one of 90 other slabs.
    type SlabOf = fn(u32) -> usize;
    let shapes: [(&str, SlabOf); 2] = [
        ("packed", |page| page as usize / 1024),
        ("fragmented", |page| match page % 2 {
            0 => page as usize / 1024,
            _ => 1000 + (page as usize * 7) % 90,
        }),
    ];
    for (name, slab_of) in shapes {
        let map = base_map(100_000, slab_of);
        let rows = map.rows.clone();
        let (leaves, root) = split(map);
        assert!(root.rows.is_empty());
        let mut unpacked = Vec::new();
        for (number, leaf) in leaves.iter().enumerate() {
            assert!(leaf.len() <= PAGE_MAP_CHUNK_PLAINTEXT_BUDGET);
            if number + 1 < leaves.len() {
                assert!(
                    leaf.len() * 100 >= PAGE_MAP_CHUNK_PLAINTEXT_BUDGET * 95,
                    "{name}: leaf {number} of {} holds {} of {} bytes",
                    leaves.len(),
                    leaf.len(),
                    PAGE_MAP_CHUNK_PLAINTEXT_BUDGET
                );
            }
            unpacked.extend(PageMap::decode(leaf).unwrap().rows);
        }
        assert!(
            unpacked == rows,
            "{name}: the leaves hold every row in order"
        );
    }
}

#[test]
fn a_slab_reference_is_charged_its_widest_encoding() {
    let widest = serde_json::to_vec(&map_leaves::widest_slab_ref()).unwrap();
    assert_eq!(widest.len() + b",".len(), map_leaves::SLAB_REF_MAX_BYTES);
}

/// Every row naming a slab of its own is the widest a map can be. A leaf then
/// still holds 2,048 rows, the count at which writers used to close it, so no
/// map takes more leaves than it did.
#[test]
fn the_most_fragmented_map_takes_no_more_leaves_than_fixed_size_ones() {
    let pages = 20_000u32;
    let (leaves, _) = split(base_map(pages, |page| page as usize));
    assert!(leaves.len() > 1);
    assert!(leaves.len() <= (pages as usize).div_ceil(2048));
    for leaf in &leaves[..leaves.len() - 1] {
        assert!(PageMap::decode(leaf).unwrap().rows.len() >= 2048);
    }
}

/// The lower bound may refuse a capture before any page is read, so it must
/// not exceed what any assignment of pages to slabs takes.
#[test]
fn the_floor_never_exceeds_a_real_map() {
    let mut rng = Xorshift(0x5851_F42D_4C95_7F2D);
    for case in 0..200 {
        let bytes = [1_300, 2_000, 5_000, 20_000][rng.below(4)];
        let _small = SmallLeaves::new(bytes);
        let budget = LeafBudget::new("db", 4096);
        let pages = 1 + rng.below(3_000) as u32;
        let slabs = 1 + rng.below(pages as usize);
        let seed = rng.below(1 << 20);
        let map = base_map(pages, |page| (page as usize).wrapping_mul(seed | 1) % slabs);
        let leaves = map_leaves::leaf_row_counts(&map.rows, budget);
        assert_eq!(leaves.iter().sum::<usize>(), pages as usize);
        let objects = map_leaves::objects_for_leaves(leaves.len() as u64);
        assert!(
            budget.least_objects(u64::from(pages)) <= objects,
            "case {case}: {pages} pages in {slabs} slabs take {objects} objects"
        );
        let digests: Vec<_> = (0..pages).map(digest).collect();
        assert!(
            page_db_closure_floor(u64::from(pages), budget)
                <= page_db_content_minimum("db", &digests, 4096)
        );
    }
}

/// More than 64 leaves are named through index objects, and the map still
/// restores and takes the objects the content minimum says.
#[test]
fn a_map_with_index_objects_restores() {
    let _small = SmallLeaves::new(1_300);
    let tmp = tempdir("leaf-index");
    let db = tmp.join("live.db");
    let source = make_page_db(&db, 2_400);
    let expected = backed_up_pages(&source, &db, &[]).concat();
    let st = staging(&[0x93; 32], &tmp.join("stage"));
    let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
    let root = PageMap::decode(&fetch_staged_map(&st, &capture.map_tip).unwrap()).unwrap();
    let map = staged_map(&st, &capture.map_tip);
    assert!(root.header.chunks.len() <= 64);
    assert!(map.map_object_count > 1 + 64 + root.header.chunks.len() as u64);
    assert_eq!(
        capture.status.closure_objects,
        page_db_content_minimum("db", &capture.page_digests, 4096)
    );
    assert_restored_image(&st, &capture.map_tip, &expected, &tmp.join("restored.db"));
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

/// The map a capture writes has as many objects as the content minimum says,
/// restores, and takes many leaves. 512-byte pages keep the database small.
#[test]
fn a_map_of_several_full_leaves_restores() {
    let tmp = tempdir("full-leaves");
    let db = tmp.join("live.db");
    let source = make_chunking_db(&db, 60_000);
    let st = staging(&[0x92; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let first = st.capture_page_db("db", &db, &mut ids, None).unwrap();
    let head = staged_map(&st, &first.map_tip);
    assert!(head.rows.len() > 50_000, "{} pages", head.rows.len());
    assert_eq!(head.map_object_count, 1 + 3, "a root and three leaves");
    assert_eq!(
        first.status.closure_objects,
        page_db_content_minimum("db", &first.page_digests, 512)
    );
    source
        .execute(
            "UPDATE t SET v = randomblob(400) WHERE id % 2 = 0 AND id < 50000",
            [],
        )
        .unwrap();
    let expected = backed_up_pages(&source, &db, &[]).concat();
    let patch = st
        .capture_page_db("db", &db, &mut ids, Some(&head))
        .unwrap();
    assert!(!patch.status.is_base);
    let patched = staged_map(&st, &patch.map_tip);
    assert_eq!(patched.map_object_count, 4 + 1 + 2, "a root and two leaves");
    assert_restored_image(&st, &patch.map_tip, &expected, &tmp.join("restored.db"));
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}
