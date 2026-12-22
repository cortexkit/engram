//! Cap escalation chooses between dropping the predecessor maps with a Base
//! and moving pages under a Patch, whichever uploads less.

use super::*;

const SLAB_PAGES: usize = 1024;
const PAGE_BYTES: u32 = 4096;
/// Numbers of the slabs a capture writes, above those of any head here.
const NEW_SLABS: usize = 1 << 20;

/// Objects of a map with these rows, its root included, as the writer emits
/// them.
fn map_objects(rows: &[PageMapRow]) -> u64 {
    let leaves = map_leaves::leaf_row_counts(rows, LeafBudget::new("db", PAGE_BYTES)).len();
    1 + map_leaves::objects_for_leaves(leaves as u64)
}

/// The head of a fragmented database in which every page holds distinct
/// content, and the pages changed since.
struct FragmentedHead {
    head: MaterializedPageMap,
    dirty: BTreeSet<u32>,
    digests: Vec<[u8; 32]>,
    /// Unchanged pages in each slab that keeps any.
    live: Vec<usize>,
}

impl FragmentedHead {
    /// One slab per entry of `live`, holding that many unchanged pages. The
    /// `dirty` changed pages take the free slots of those slabs, then slabs
    /// of their own. `head_maps` is the length of the head's map chain in
    /// objects.
    fn new(live: Vec<usize>, dirty: usize, head_maps: u64) -> Self {
        Self::in_page_order(live, dirty, head_maps, |slot, _| slot)
    }

    /// The same with the pages of 64 neighbouring slabs interleaved in runs of
    /// 16 pages, the way scattered changes spread a database's neighbouring
    /// pages over many slabs.
    fn interleaved(live: Vec<usize>, dirty: usize, head_maps: u64) -> Self {
        const RUN: usize = 16;
        const WINDOW: usize = 64 * SLAB_PAGES;
        Self::in_page_order(live, dirty, head_maps, |slot, pages| {
            let start = slot / WINDOW * WINDOW;
            if start + WINDOW > pages {
                return slot;
            }
            let (slab, offset) = ((slot - start) / SLAB_PAGES, slot % SLAB_PAGES);
            start + offset / RUN * RUN * 64 + slab * RUN + offset % RUN
        })
    }

    /// `page_of` gives the page stored in the n-th used slot, out of so many
    /// pages. It must be a permutation.
    fn in_page_order(
        live: Vec<usize>,
        dirty: usize,
        head_maps: u64,
        page_of: impl Fn(usize, usize) -> usize,
    ) -> Self {
        let pages = live.iter().sum::<usize>() + dirty;
        let mut rows = BTreeMap::new();
        let mut changed = BTreeSet::new();
        let mut digests = vec![[0; 32]; pages];
        let mut dirty_left = dirty;
        let mut number = 0;
        let mut used = 0;
        while used < pages {
            let kept = live.get(number).copied().unwrap_or(0);
            let replaced = dirty_left.min(SLAB_PAGES - kept);
            dirty_left -= replaced;
            let slab = numbered_slab(number, SLAB_PAGES);
            for offset in 0..kept + replaced {
                let page = page_of(used, pages) as u32;
                used += 1;
                let mut digest = [0xC3; 32];
                digest[..4].copy_from_slice(&page.to_le_bytes());
                rows.insert(
                    page,
                    PageMapRow {
                        page_index: page,
                        page_digest: digest,
                        slab: Some(Arc::clone(&slab)),
                        offset: offset as u16,
                    },
                );
                if offset >= kept {
                    changed.insert(page);
                    digest[31] = 0xD4;
                }
                digests[page as usize] = digest;
            }
            number += 1;
        }
        assert_eq!((dirty_left, rows.len()), (0, pages));
        let tip = shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref();
        FragmentedHead {
            head: MaterializedPageMap {
                header: PageMapHeader {
                    format_version: PAGE_MAP_FORMAT_VERSION,
                    kind: PageMapKind::Patch,
                    entry_id: "db".into(),
                    page_bytes: PAGE_BYTES,
                    page_count: pages as u32,
                    seq: 12,
                    prev: None,
                    chunks: Vec::new(),
                    slabs: Vec::new(),
                },
                rows,
                tip_ref: tip.clone(),
                map_objects: vec![tip],
                map_object_count: head_maps,
            },
            dirty: changed,
            digests,
            live,
        }
    }

    fn pages(&self) -> usize {
        self.digests.len()
    }

    /// The rows of a Base map that repacks nothing: unchanged pages in their
    /// slabs, changed pages in new slabs filled in page order.
    fn base_rows(&self) -> Vec<PageMapRow> {
        let mut rows: Vec<PageMapRow> = self.head.rows.values().cloned().collect();
        for (slot, &page) in self.dirty.iter().enumerate() {
            rows[page as usize].slab =
                Some(numbered_slab(NEW_SLABS + slot / SLAB_PAGES, SLAB_PAGES));
        }
        rows
    }

    /// Objects of a Base map of this database that repacks nothing.
    fn base_maps(&self) -> u64 {
        map_objects(&self.base_rows())
    }

    /// Objects of the Patch map that carries only the changed pages.
    fn patch_maps(&self) -> u64 {
        let mut rows = self.base_rows();
        rows.retain(|row| self.dirty.contains(&row.page_index));
        map_objects(&rows)
    }

    /// Slabs the new map names when nothing is repacked.
    fn slabs(&self) -> usize {
        self.live.len() + self.dirty.len().div_ceil(SLAB_PAGES)
    }

    /// Closure of a Base that repacks nothing.
    fn base_alone(&self) -> u64 {
        self.slabs() as u64 + self.base_maps()
    }

    fn plan(&self, target: Option<u64>) -> RepackSelection {
        plan_repack_selection(
            &self.head,
            &self.dirty,
            Some(&self.digests),
            self.pages() as u32,
            PAGE_BYTES,
            SLAB_PAGES,
            target,
        )
    }

    /// Repack slabs one at a time, fewest live pages first, until `done`
    /// accepts the slabs then named and the pages moved so far. Returns the
    /// slabs repacked and the pages moved.
    fn repack_until(&self, done: impl Fn(usize, usize) -> bool) -> (usize, usize) {
        let mut live = self.live.clone();
        live.sort_unstable();
        let mut moved = 0;
        for repacked in 0..=live.len() {
            let written = (self.dirty.len() + moved).div_ceil(SLAB_PAGES);
            if done(live.len() - repacked + written, moved) {
                return (repacked, moved);
            }
            moved += live.get(repacked).copied().unwrap_or(0);
        }
        panic!("no number of repacked slabs is enough");
    }
}

/// `full` slabs with every slot live, and `partial` slabs whose live pages
/// rise evenly from `2 * mean - 1024` to 1,024.
fn slab_occupancy(full: usize, partial: usize, mean: usize) -> Vec<usize> {
    let low = 2 * mean - SLAB_PAGES;
    let mut live = vec![SLAB_PAGES; full];
    live.extend((0..partial).map(|k| low + k * (SLAB_PAGES - low) / (partial - 1)));
    live
}

/// A head whose predecessor maps are what puts the entry over its share: a
/// Base drops them all and fits, so escalation moves no page.
#[test]
fn escalation_takes_a_base_alone_when_dropping_the_map_chain_fits() {
    let fixture = FragmentedHead::new(slab_occupancy(100, 100, 700), 20_000, 200);
    let target = fixture.base_alone();
    let plan = fixture.plan(Some(target));
    assert!(plan.escalated);
    assert!(plan.unescalated_closure > target);
    assert_eq!(
        (plan.escalation_slabs, plan.escalation_pages),
        (0, 0),
        "a Base that fits needs no page moved ({} pages in all)",
        fixture.pages()
    );
    assert!(plan.selected_slabs.is_empty());
    assert_eq!(plan.moved_pages, 0);
    assert!(plan.is_base);
    assert_eq!(plan.projected_closure, target);

    // Without a share, or with one it already fits, the capture is a Patch.
    for target in [None, Some(plan.unescalated_closure)] {
        let ordinary = fixture.plan(target);
        assert!(!ordinary.escalated && !ordinary.is_base);
        assert_eq!(ordinary.projected_closure, plan.unescalated_closure);
    }
}

/// When the Base alone is still over the target, escalation repacks the
/// cheapest slabs only until the Base fits. Waiting for the moved and
/// changed rows to reach half the file, where any capture that repacks takes
/// a Base, would move several times as many pages.
#[test]
fn escalation_moves_only_what_a_base_still_needs() {
    let fixture = FragmentedHead::new(slab_occupancy(100, 100, 700), 20_000, 200);
    let target = fixture.base_alone() - 8;
    let plan = fixture.plan(Some(target));
    assert!(plan.escalated && plan.is_base);
    let needed = fixture.repack_until(|slabs, _| slabs as u64 + fixture.base_maps() <= target);
    assert_eq!((plan.escalation_slabs, plan.escalation_pages), needed);
    assert_eq!(plan.selected_slabs.len(), needed.0);
    assert!(plan.projected_closure <= target);
    let (_, half) =
        fixture.repack_until(|_, moved| fixture.dirty.len() + moved >= fixture.pages() / 2);
    assert!(
        needed.1 > 0 && 3 * needed.1 < half,
        "moved {} pages; reaching half the file takes {half}",
        needed.1
    );
}

/// Slightly over the target with a few nearly empty slabs: moving their
/// pages uploads less than a whole new page map, so the capture stays a
/// Patch.
#[test]
fn escalation_keeps_a_patch_when_moving_a_few_pages_is_cheaper_than_a_base() {
    let mut live = vec![SLAB_PAGES; 180];
    live.extend([4; 10]);
    let fixture = FragmentedHead::new(live, 500, 300);
    let natural = fixture.plan(None).projected_closure;
    let target = natural - 6;
    assert!(fixture.base_alone() <= target, "the Base alone fits too");
    let plan = fixture.plan(Some(target));
    assert!(plan.escalated && !plan.is_base);
    assert_eq!((plan.escalation_slabs, plan.escalation_pages), (6, 24));
    assert_eq!(plan.projected_closure, target);
}

/// 20,480 pages make a Base map as large as 280 pages. A Patch that moves
/// exactly 280 pages ties and is kept; one page more and the Base is
/// cheaper.
#[test]
fn escalation_compares_moved_pages_with_the_bytes_of_a_base_map() {
    assert_eq!(20_480 * PAGE_MAP_ROW_BYTES, 280 * PAGE_BYTES as usize);
    for (smallest, patch) in [(280, true), (281, false)] {
        let mut live = vec![SLAB_PAGES; 19];
        live.push(smallest);
        let fixture = FragmentedHead::new(live, SLAB_PAGES - smallest, 12);
        assert_eq!(fixture.pages(), 20_480);
        let target = fixture.plan(None).projected_closure - 1;
        assert!(fixture.base_alone() <= target);
        let plan = fixture.plan(Some(target));
        assert!(plan.escalated);
        assert!(plan.projected_closure <= target);
        assert_eq!(
            plan.is_base, !patch,
            "{smallest} pages in the smallest slab"
        );
        assert_eq!(
            (plan.escalation_slabs, plan.escalation_pages),
            if patch { (1, 280) } else { (0, 0) }
        );
    }
}

/// A target nothing can meet selects every slab, and the closure is the
/// content minimum.
#[test]
fn escalation_with_everything_selected_reaches_the_content_minimum() {
    let fixture = FragmentedHead::new(slab_occupancy(10, 30, 700), 3_000, 40);
    let minimum = page_db_content_minimum("db", &fixture.digests, PAGE_BYTES);
    let plan = fixture.plan(Some(1));
    assert_eq!(plan.projected_closure, minimum);
    assert_eq!(plan.selected_slabs.len(), fixture.live.len());
    assert_eq!(fixture.plan(Some(minimum)).projected_closure, minimum);
    assert!(plan.is_base);
}

/// A real capture that takes the Base alone: it reuses every head slab,
/// writes slabs only for the changed pages, restores byte for byte, and the
/// next capture patches the new Base.
#[test]
fn a_base_taken_to_fit_the_cap_restores_and_is_patched_next() {
    let tmp = tempdir("escalation-base");
    let db = tmp.join("live.db");
    let source = make_page_db(&db, 8_000);
    let st = staging(&[0x91; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let change = |round: u32| {
        source
            .execute(
                "UPDATE t SET v = randomblob(960) WHERE id % 1000 = ?1",
                [round],
            )
            .unwrap();
    };
    let first = st.capture_page_db("db", &db, &mut ids, None).unwrap();
    let mut head = staged_map(&st, &first.map_tip);
    for round in 1..=2 {
        change(round);
        let patch = st
            .capture_page_db("db", &db, &mut ids, Some(&head))
            .unwrap();
        assert!(!patch.status.is_base);
        head = staged_map(&st, &patch.map_tip);
    }
    assert_eq!(head.map_object_count, 3, "a Base and two Patches");

    change(3);
    let natural = st
        .capture_page_db("db", &db, &mut ids, Some(&head))
        .unwrap();
    assert!(!natural.status.is_base);
    assert_eq!(natural.status.repacked_slabs, 0);
    // The Patch keeps the three predecessor maps; the Base drops them.
    let target = natural.status.closure_objects - 3;
    let expected = backed_up_pages(&source, &db, &[]);
    let capture = st
        .capture_page_db_within(
            "db",
            &db,
            &mut ids,
            Some(&head),
            Some(PageDbClosureCap {
                target,
                limit: target,
            }),
        )
        .unwrap();
    let escalation = capture.status.cap_escalation.unwrap();
    assert!(escalation.fired);
    assert_eq!((escalation.slabs_repacked, escalation.pages_moved), (0, 0));
    assert_eq!(escalation.projected_closure, target);
    assert!(capture.status.is_base);
    assert_eq!(capture.status.closure_objects, target);
    assert_eq!(capture.status.slabs_written, natural.status.slabs_written);
    assert_eq!(capture.status.slabs_reused, natural.status.slabs_reused);
    assert_eq!(capture.status.selected_pages, natural.status.selected_pages);
    assert_restored_image(
        &st,
        &capture.map_tip,
        &expected.concat(),
        &tmp.join("base.db"),
    );

    let base = staged_map(&st, &capture.map_tip);
    assert_eq!(base.map_object_count, 1, "no predecessor map is left");
    change(4);
    let expected = backed_up_pages(&source, &db, &[]);
    let next = st
        .capture_page_db("db", &db, &mut ids, Some(&base))
        .unwrap();
    assert!(!next.status.is_base);
    assert_eq!(next.status.seq, 1);
    assert_restored_image(
        &st,
        &next.map_tip,
        &expected.concat(),
        &tmp.join("patch.db"),
    );
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

/// Repacking a slab saves one object, but the pages it moves add rows to the
/// Patch. Once those rows fill further leaves, part of the saving is gone. The
/// planner has to foresee that: stopping at the slab count alone would leave
/// the closure over its target.
#[test]
fn escalation_repacks_enough_to_pay_for_the_leaves_its_moves_add() {
    // Repacked slabs hold just under half their slots, so two of them make
    // about one new slab, and no other rule repacks them.
    let mut live = vec![SLAB_PAGES; 300];
    live.extend([500; 100]);
    // A head map of one object keeps the Patch cheaper than any Base.
    let fixture = FragmentedHead::new(live, 1_000, 1);
    let target = fixture.plan(None).projected_closure - 30;
    let plan = fixture.plan(Some(target));
    assert!(plan.escalated && !plan.is_base);

    let maps = |moved: usize| {
        let rows = (fixture.dirty.len() + moved) as u64;
        1 + fixture.head.map_object_count + page_map_objects_estimate(rows)
    };
    let without_new_leaves = fixture.repack_until(|slabs, _| slabs as u64 + maps(0) <= target);
    let needed = fixture.repack_until(|slabs, moved| slabs as u64 + maps(moved) <= target);
    assert!(
        maps(without_new_leaves.1) > maps(0) && needed.0 > without_new_leaves.0,
        "the moved pages must add leaves: {needed:?}, {without_new_leaves:?} without them"
    );
    assert_eq!((plan.escalation_slabs, plan.escalation_pages), needed);
    assert!(plan.projected_closure <= target);
}

/// A database whose published head keeps only `per_slab` pages in each slab,
/// captured with maps split into leaves of about 25 rows.
///
/// The planner estimates that no number of moved pages here adds a leaf, while
/// each repacked slab adds `per_slab` rows to the Patch. So escalation stops
/// too early by estimate, and only the exact count shows that the closure is
/// still over the limit.
struct SparseSlabs {
    tmp: PathBuf,
    db: PathBuf,
    source: Connection,
    pages: Vec<Vec<u8>>,
    head: MaterializedPageMap,
    slabs: usize,
    ids: Box<dyn FnMut() -> [u8; 16]>,
    /// The closure without a cap, and with every page rewritten.
    natural: u64,
    minimum: u64,
    _leaves: leaf_packing::SmallLeaves,
}

impl SparseSlabs {
    const KEY: [u8; 32] = [0x94; 32];

    fn new(label: &str, rows: u32, per_slab: usize) -> Self {
        let tmp = tempdir(label);
        let db = tmp.join("live.db");
        let source = make_page_db(&db, rows);
        let pages = backed_up_pages(&source, &db, &[]);
        let st = staging(&Self::KEY, &tmp.join("stage"));
        let mut ids: Box<dyn FnMut() -> [u8; 16]> = Box::new(seq_ids());
        let order: Vec<usize> = (0..pages.len()).collect();
        let layout: Vec<Vec<usize>> = order.chunks(per_slab).map(<[usize]>::to_vec).collect();
        let head = seal_old_writer_head(&st, &mut ids, &pages, &layout, &[]);
        assert_eq!(head.map_object_count, 1);
        let _leaves = leaf_packing::SmallLeaves::new(2_500);
        let natural = st
            .capture_page_db("db", &db, &mut ids, Some(&head))
            .unwrap();
        SparseSlabs {
            natural: natural.status.closure_objects,
            minimum: page_db_content_minimum("db", &natural.page_digests, 4096),
            slabs: layout.len(),
            tmp,
            db,
            source,
            pages,
            head,
            ids,
            _leaves,
        }
    }

    /// Capture with `limit` as both target and limit, and restore it.
    fn capture_within(mut self, limit: u64) -> PageDbStatus {
        assert!(self.minimum <= limit && limit < self.natural);
        let st = staging(&Self::KEY, &self.tmp.join("stage"));
        let capture = st
            .capture_page_db_within(
                "db",
                &self.db,
                &mut self.ids,
                Some(&self.head),
                Some(PageDbClosureCap {
                    target: limit,
                    limit,
                }),
            )
            .unwrap_or_else(|error| {
                panic!(
                    "limit {limit}, content minimum {}, closure without a cap {}: {error:?}",
                    self.minimum, self.natural
                )
            });
        let escalation = capture.status.cap_escalation.unwrap();
        assert!(escalation.fired);
        assert_eq!(escalation.projected_closure, capture.status.closure_objects);
        assert!(capture.status.closure_objects <= limit);
        assert_restored_image(
            &st,
            &capture.map_tip,
            &self.pages.concat(),
            &self.tmp.join("restored.db"),
        );
        drop(self.source);
        fs::remove_dir_all(&self.tmp).unwrap();
        capture.status
    }
}

/// The limit is hard: when the exact count is over it, escalation goes on from
/// that count instead of leaving a capture that fits to be refused.
#[test]
fn escalation_corrects_an_estimate_that_leaves_the_closure_over_the_limit() {
    let sparse = SparseSlabs::new("escalation-corrects", 3_200, 8);
    let (slabs, minimum) = (sparse.slabs, sparse.minimum);
    let status = sparse.capture_within(minimum + 25);
    // Corrected by estimate, not by rewriting the whole database.
    assert!(status.repacked_slabs < slabs, "{status:?}");
}

/// With 20 pages in a slab and about 25 rows in a leaf, the leaves the moves
/// add use up most of what they save, so correcting the estimate a few times
/// is not enough. Escalation then repacks every slab and lands on the content
/// minimum.
#[test]
fn escalation_repacks_everything_rather_than_exceed_a_limit_the_content_fits() {
    let sparse = SparseSlabs::new("escalation-everything", 8_000, 20);
    let (slabs, minimum) = (sparse.slabs, sparse.minimum);
    let status = sparse.capture_within(minimum + 4);
    assert_eq!(status.repacked_slabs, slabs);
    assert!(status.is_base);
    assert_eq!(status.closure_objects, minimum);
}

/// Plans three heads of three to five million pages shaped like large live
/// databases, and prints what escalation does, how long planning takes and
/// its peak Rust heap. Each is planned over a chain of maps with the 2,048-row
/// leaves writers used to seal, and over the same chain with full leaves. Run
/// with `cargo test --release -p engram-core --lib -- --ignored --nocapture
/// escalation_planning_at_five_million_pages`.
#[test]
#[ignore = "plans maps of up to five million pages; needs several GiB"]
fn escalation_planning_at_five_million_pages() {
    let fixed_leaves = |rows: usize| match rows.div_ceil(2048) {
        1 => 1,
        leaves => 1 + map_leaves::objects_for_leaves(leaves as u64),
    };
    let mut failures = Vec::new();
    // (pages, full slabs, partly dead slabs, their mean live pages, closure
    // before escalation with fixed leaves, target)
    for (name, pages, full, partial, mean, natural, target) in [
        ("4.7M", 4_714_789, 2_301, 2_674, 715, 8_182, 7_586),
        ("3.7M", 3_739_673, 1_817, 2_111, 715, 6_542, 6_189),
        ("3.2M", 3_158_843, 1_539, 1_581, 882, 6_071, 5_741),
    ] {
        let live = slab_occupancy(full, partial, mean);
        let dirty = pages - live.iter().sum::<usize>();
        let mut fixture = FragmentedHead::interleaved(live, dirty, 0);
        let slabs = fixture.slabs() as u64;
        // The chain length that gave the closure before escalation.
        let old_chain = natural - slabs - fixed_leaves(dirty);
        let (base_maps, patch_maps) = (fixture.base_maps(), fixture.patch_maps());
        eprintln!(
            "{name}: {pages} pages, {dirty} changed, {slabs} slabs. Base map {} -> {base_maps} \
             objects, tonight's Patch {} -> {patch_maps}",
            fixed_leaves(pages),
            fixed_leaves(dirty),
        );
        let new_chain = old_chain * base_maps / fixed_leaves(pages);
        for (chain, head_maps) in [("fixed", old_chain), ("full", new_chain)] {
            fixture.head.map_object_count = head_maps;
            for target in [None, Some(target)] {
                let started = Instant::now();
                let (plan, heap) = crate::test_heap::measure(|| fixture.plan(target));
                eprintln!(
                    "  chain of {head_maps} maps with {chain} leaves, target {target:?}: closure \
                     {} -> {}, escalated {}, base {}, {} slabs repacked, {} pages moved; planned \
                     in {:?}, peak heap {} MiB",
                    plan.unescalated_closure,
                    plan.projected_closure,
                    plan.escalated,
                    plan.is_base,
                    plan.escalation_slabs,
                    plan.escalation_pages,
                    started.elapsed(),
                    heap.peak >> 20,
                );
                assert_eq!(plan.unescalated_closure, slabs + head_maps + patch_maps);
                let Some(target) = target else { continue };
                assert!(plan.projected_closure <= target);
                if plan.escalation_pages * 10 > pages {
                    failures.push(format!("{name} moved {} pages", plan.escalation_pages));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}
