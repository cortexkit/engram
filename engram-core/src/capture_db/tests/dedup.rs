/// Add two kept tables of `uniq_rows` and `dup_rows` rows, inserted in
/// turn so their pages interleave through the file. Every `uniq` row is
/// 900 distinct bytes, so its pages are distinct. Every `dup` row holds the
/// same 6,000-byte blob: SQLite keeps 1,911 bytes of it in the leaf cell and
/// spills the other 4,092 into exactly one overflow page whose next-page
/// pointer is zero, so each `dup` row adds one more copy of the same
/// non-zero page.
fn add_duplicate_pages(connection: &Connection, uniq_rows: u32, dup_rows: u32) {
    connection
        .execute_batch(
            "CREATE TABLE uniq(id INTEGER PRIMARY KEY, body BLOB NOT NULL);
             CREATE TABLE dup(id INTEGER PRIMARY KEY, body BLOB NOT NULL);",
        )
        .unwrap();
    let shared: Vec<u8> = (0..6_000u32).map(|i| (i % 251) as u8 | 1).collect();
    let transaction = connection.unchecked_transaction().unwrap();
    for id in 0..uniq_rows.max(dup_rows) {
        if id < uniq_rows {
            let mut body = vec![0u8; 900];
            blake3::Hasher::new()
                .update(&id.to_le_bytes())
                .finalize_xof()
                .fill(&mut body);
            transaction
                .execute("INSERT INTO uniq(id, body) VALUES (?1, ?2)", (id, body))
                .unwrap();
        }
        if id < dup_rows {
            transaction
                .execute("INSERT INTO dup(id, body) VALUES (?1, ?2)", (id, &shared))
                .unwrap();
        }
    }
    transaction.commit().unwrap();
}

/// The pages a PageDb capture of `path` backs up, worked out without the
/// capture: the snapshot's pages with every free leaf zeroed or, under
/// `exclude_tables`, with the masked image's pages in place.
fn backed_up_pages(
    connection: &Connection,
    path: &Path,
    exclude_tables: &[String],
) -> Vec<Vec<u8>> {
    let mut pages = dbpage_pages(connection);
    let page_size = pages[0].len();
    if exclude_tables.is_empty() {
        for leaf in walk_free_leaves(connection).unwrap() {
            pages[leaf as usize] = vec![0; page_size];
        }
    } else {
        let (_, image) = check_page_db_exclusion(path, exclude_tables).unwrap();
        for (number, page) in image.pages {
            pages[number as usize - 1] = match page {
                crate::page_exclude::MaskedPage::Zero => vec![0; page_size],
                crate::page_exclude::MaskedPage::Bytes(bytes) => bytes,
            };
        }
    }
    pages
}

fn distinct_pages(pages: &[Vec<u8>]) -> usize {
    pages
        .iter()
        .map(|page| *blake3::hash(page).as_bytes())
        .collect::<HashSet<_>>()
        .len()
}

/// The closure of a capture that writes one slot per distinct page of
/// 4 KiB into full slabs and a short tail, named by a Base map. The
/// databases here are small enough for the map to be one object.
fn dedup_minimum(distinct: usize, page_count: usize) -> u64 {
    assert!(page_count < 20_000, "{page_count} rows may not fit one map object");
    (distinct as u64).div_ceil(slab_pages_for(4096) as u64) + 1
}

/// The closure when every page of 4 KiB takes its own slot.
fn one_slot_per_page(page_count: usize) -> u64 {
    dedup_minimum(page_count, page_count)
}

/// Check the rows of `map` that name a slab in `sealed` (the capture's new
/// slabs of 4 KiB pages): every offset lies inside its slab, each slot
/// holds one digest, all such rows of one digest name the same slot, and
/// every slot is named. Returns the number of new slots.
fn assert_one_slot_per_digest(map: &MaterializedPageMap, sealed: &[SlabRef]) -> usize {
    let slots: HashMap<[u8; 16], u64> = sealed
        .iter()
        .map(|slab| (slab.object_id, slab.raw_len / 4096))
        .collect();
    let mut digest_slot: HashMap<[u8; 32], ([u8; 16], u16)> = HashMap::new();
    let mut slot_digest: HashMap<([u8; 16], u16), [u8; 32]> = HashMap::new();
    for row in map.rows.values() {
        let Some(slab) = &row.slab else { continue };
        let Some(&count) = slots.get(&slab.object_id) else {
            continue;
        };
        assert!(
            u64::from(row.offset) < count,
            "page {} names slot {} of a new slab of {count} slots",
            row.page_index,
            row.offset
        );
        let slot = (slab.object_id, row.offset);
        assert_eq!(
            *digest_slot.entry(row.page_digest).or_insert(slot),
            slot,
            "page {} repeats a digest in a second new slot",
            row.page_index
        );
        assert_eq!(
            *slot_digest.entry(slot).or_insert(row.page_digest),
            row.page_digest,
            "page {} names a new slot holding another digest",
            row.page_index
        );
    }
    assert_eq!(
        slot_digest.len() as u64,
        slots.values().sum::<u64>(),
        "every slot of a new slab is named"
    );
    slot_digest.len()
}

fn staged_map(st: &Staging<'_>, tip: &ObjRef) -> MaterializedPageMap {
    materialize_page_map(tip, &|obj| fetch_staged_map(st, obj)).unwrap()
}

/// A capture with no head writes one slot per distinct page: the zero
/// pages of excluded tables and free leaves share one slot, the repeated
/// overflow pages share another, inside the slab being filled and from
/// slabs already sealed. It restores byte for byte, and an ordinary
/// capture after it reads the deduplicated head and patches it.
#[test]
fn no_head_capture_dedups_zero_and_duplicate_pages_and_restores_byte_identically() {
    let tmp = tempdir("dedup-no-head");
    let db = tmp.join("live.db");
    let source = make_exclusion_db(&db);
    add_duplicate_pages(&source, 2_400, 2_400);
    source
        .execute("DELETE FROM uniq WHERE id % 5 = 0", [])
        .unwrap();
    let expected = backed_up_pages(&source, &db, &excluded_tables());
    let page_count = expected.len();
    let distinct = distinct_pages(&expected);
    let zero = vec![0u8; 4096];
    let zeros = expected.iter().filter(|page| **page == zero).count();
    let repeated = page_count - zeros - (distinct - 1);
    assert!(
        zeros > 300 && repeated >= 500 && distinct > slab_pages_for(4096),
        "the fixture needs many zero pages, many repeated non-zero pages and more than \
         one slab of content: {zeros} zero, {repeated} repeated, {distinct} distinct of \
         {page_count}"
    );
    assert!(dedup_minimum(distinct, page_count) < one_slot_per_page(page_count));

    let st = staging(&[0x7a; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let first = st
        .capture_page_db_excluding("db", &db, &mut ids, None, None, &excluded_tables())
        .unwrap();
    assert!(first.status.is_base);
    assert_eq!(
        first.status.slabs_written,
        distinct.div_ceil(slab_pages_for(4096))
    );
    assert_eq!(
        first.status.closure_objects,
        dedup_minimum(distinct, page_count)
    );
    let map = staged_map(&st, &first.map_tip);
    assert_eq!(
        assert_one_slot_per_digest(&map, &first.slabs_sealed),
        distinct
    );
    assert!(
        dead_page_slabs(&map).is_empty(),
        "slots shared by many rows leave no slot of a new slab dead"
    );
    // Some page after the start of the second slab names a slot of the
    // first: a duplicate found in a slab sealed before it was met.
    let slab_rows = |slab: [u8; 16]| {
        map.rows
            .values()
            .filter(move |row| row.slab.as_ref().unwrap().object_id == slab)
    };
    let second_starts = slab_rows(first.slabs_sealed[1].object_id)
        .map(|row| row.page_index)
        .min()
        .unwrap();
    assert!(slab_rows(first.slabs_sealed[0].object_id).any(|row| row.page_index > second_starts));
    // And inside the slab being filled, several rows share one slot.
    assert!(slab_rows(first.slabs_sealed[0].object_id).count() > slab_pages_for(4096));

    let restored = tmp.join("first.db");
    assert_restored_image(&st, &first.map_tip, &expected.concat(), &restored);
    assert_masked_restore(&restored, &state_rows(&source));

    // An ordinary capture over the deduplicated head: some shared rows
    // get content of their own, and some distinct rows take the shared
    // blob, whose page the head already holds once.
    let mut counts: HashMap<[u8; 32], usize> = HashMap::new();
    for page in expected.iter().filter(|page| **page != zero) {
        *counts.entry(*blake3::hash(page).as_bytes()).or_insert(0) += 1;
    }
    let shared = counts.into_iter().max_by_key(|(_, n)| *n).unwrap().0;
    let shared_slot = map
        .rows
        .values()
        .find(|row| row.page_digest == shared)
        .map(|row| (row.slab.as_ref().unwrap().object_id, row.offset))
        .unwrap();
    source
        .execute_batch(
            "UPDATE dup SET body = randomblob(6000) WHERE id % 50 = 1;
             UPDATE uniq SET body = (SELECT body FROM dup WHERE id = 2) WHERE id % 97 = 3;",
        )
        .unwrap();
    let before = expected;
    let expected = backed_up_pages(&source, &db, &excluded_tables());
    let holds_shared = |pages: &[Vec<u8>], index: usize| {
        pages
            .get(index)
            .is_some_and(|page| *blake3::hash(page).as_bytes() == shared)
    };
    let shared_pages = (0..expected.len())
        .filter(|&index| holds_shared(&expected, index))
        .count();
    assert!(
        (0..expected.len())
            .any(|index| holds_shared(&expected, index) && !holds_shared(&before, index)),
        "some page must newly take the shared content"
    );
    let second = st
        .capture_page_db_excluding("db", &db, &mut ids, Some(&map), None, &excluded_tables())
        .unwrap();
    assert!(!second.status.is_base);
    let patched = staged_map(&st, &second.map_tip);
    assert_one_slot_per_digest(&patched, &second.slabs_sealed);
    let shared_rows: Vec<_> = patched
        .rows
        .values()
        .filter(|row| row.page_digest == shared)
        .collect();
    assert_eq!(shared_rows.len(), shared_pages);
    assert!(shared_rows
        .iter()
        .all(|row| (row.slab.as_ref().unwrap().object_id, row.offset) == shared_slot));
    assert_restored_image(
        &st,
        &second.map_tip,
        &expected.concat(),
        &tmp.join("second.db"),
    );
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

/// A small WAL database of fewer pages than one slab holds, most of them
/// copies of one overflow page.
fn make_small_duplicate_db(path: &Path) -> Connection {
    let connection = Connection::open(path).unwrap();
    connection
        .execute_batch(
            "PRAGMA page_size=4096;
             PRAGMA journal_mode=WAL;
             PRAGMA wal_autocheckpoint=0;",
        )
        .unwrap();
    add_duplicate_pages(&connection, 0, 60);
    connection
}

#[test]
fn duplicate_pages_spool_one_slot_and_keep_canonical_slab_and_map_bytes() {
    use crate::restore::ChunkSource;

    let tmp = tempdir("dedup-single-spool-slot");
    let db = tmp.join("live.db");
    let source = make_small_duplicate_db(&db);
    let pages = backed_up_pages(&source, &db, &[]);
    let st = staging(&[0x7b; 32], &tmp.join("stage"));
    let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
    assert_eq!(capture.slabs_sealed.len(), 1);
    let slab = capture.slabs_sealed[0].clone();
    let mut slot_by_bytes = HashMap::new();
    let mut slab_bytes = Vec::new();
    let rows = pages
        .iter()
        .enumerate()
        .map(|(index, bytes)| {
            let offset = *slot_by_bytes.entry(bytes).or_insert_with(|| {
                let slot = (slab_bytes.len() / 4096) as u16;
                slab_bytes.extend_from_slice(bytes);
                slot
            });
            PageMapRow {
                page_index: index as u32,
                page_digest: *blake3::hash(bytes).as_bytes(),
                slab: Some(Arc::new(slab.clone())),
                offset,
            }
        })
        .collect();
    let expected_map = PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "db".into(),
            page_bytes: 4096,
            page_count: pages.len() as u32,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: vec![slab.clone()],
        },
        rows,
    }
    .encode()
    .unwrap();
    // The randomized envelope nonces need not match; the canonical data inside them must.
    assert_eq!(
        StagedPageSource(&st)
            .fetch(&slab.to_obj_ref(), ObjectType::Slab)
            .unwrap(),
        slab_bytes
    );
    assert_eq!(
        fetch_staged_map(&st, &capture.map_tip).unwrap(),
        expected_map
    );
    assert!(
        slot_by_bytes.len() + 50 < pages.len(),
        "fixture needs many duplicate source pages"
    );
    assert_eq!(SPOOL_WORK.with(|work| work.get().3), slot_by_bytes.len());

    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn duplicates_inside_the_unsealed_slab_share_one_slot() {
    let tmp = tempdir("dedup-unsealed");
    let db = tmp.join("live.db");
    let source = make_small_duplicate_db(&db);
    let expected = backed_up_pages(&source, &db, &[]);
    let distinct = distinct_pages(&expected);
    assert!(expected.len() < slab_pages_for(4096) && distinct + 50 < expected.len());
    let st = staging(&[0x7b; 32], &tmp.join("stage"));
    let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
    assert_eq!(capture.slabs_sealed.len(), 1, "one short slab");
    assert_eq!(capture.slabs_sealed[0].raw_len, distinct as u64 * 4096);
    let map = staged_map(&st, &capture.map_tip);
    assert_eq!(
        assert_one_slot_per_digest(&map, &capture.slabs_sealed),
        distinct
    );
    assert_restored_image(
        &st,
        &capture.map_tip,
        &expected.concat(),
        &tmp.join("restored.db"),
    );
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

/// A capture under a cap only a full repack can meet selects every head
/// slab, and the pages it moves out of them share slots with each other
/// and with the changed pages: the closure is the content minimum.
#[test]
fn pressured_full_repack_dedups_moved_and_dirty_pages() {
    let tmp = tempdir("dedup-repack");
    let db = tmp.join("live.db");
    let source = make_page_db(&db, 8_000);
    add_duplicate_pages(&source, 0, 80);
    source
        .execute("DELETE FROM t WHERE id BETWEEN 400 AND 900", [])
        .unwrap();
    let st = staging(&[0x7c; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let first = st.capture_page_db("db", &db, &mut ids, None).unwrap();
    let head = staged_map(&st, &first.map_tip);
    let head_slabs: BTreeSet<_> = head
        .rows
        .values()
        .map(|row| row.slab.as_ref().unwrap().object_id)
        .collect();

    // More free pages (copies of the head's zero slot) and scattered
    // changes of distinct content.
    source
        .execute_batch(
            "DELETE FROM t WHERE id BETWEEN 1200 AND 1500;
             UPDATE t SET v = randomblob(960) WHERE id % 25 = 0;",
        )
        .unwrap();
    let expected = backed_up_pages(&source, &db, &[]);
    let page_count = expected.len();
    let distinct = distinct_pages(&expected);
    let minimum = dedup_minimum(distinct, page_count);
    assert!(
        minimum < one_slot_per_page(page_count),
        "{distinct} distinct of {page_count}"
    );

    let second = st
        .capture_page_db_within(
            "db",
            &db,
            &mut ids,
            Some(&head),
            Some(PageDbClosureCap {
                target: 1,
                limit: minimum,
            }),
        )
        .unwrap();
    assert!(second.status.is_base);
    assert_eq!(second.status.repacked_slabs, head_slabs.len());
    assert_eq!(second.status.closure_objects, minimum);
    assert_eq!(
        second.status.slabs_written,
        distinct.div_ceil(slab_pages_for(4096))
    );
    let escalation = second.status.cap_escalation.unwrap();
    assert!(escalation.fired);
    assert_eq!(escalation.projected_closure, minimum);
    let map = staged_map(&st, &second.map_tip);
    assert_eq!(
        assert_one_slot_per_digest(&map, &second.slabs_sealed),
        distinct
    );
    assert_restored_image(
        &st,
        &second.map_tip,
        &expected.concat(),
        &tmp.join("restored.db"),
    );
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

/// Pages backed up as overrides (free leaves, the pages of a masked
/// image) are never written to the spool: sealing takes their bytes from
/// the overrides. `selected_pages` still counts every page the capture
/// selected.
#[test]
fn override_pages_are_not_spooled() {
    let expected_work = |pages: &[Vec<u8>], is_override: &dyn Fn(u32) -> bool| {
        let mut first_by_bytes = HashMap::new();
        for (index, bytes) in pages.iter().enumerate() {
            first_by_bytes.entry(bytes).or_insert(index as u32);
        }
        let spooled = first_by_bytes.values().filter(|&&idx| !is_override(idx)).count();
        assert!(spooled < first_by_bytes.len(), "fixture needs an override representative");
        (first_by_bytes.len(), spooled)
    };
    let tmp = tempdir("dedup-spool");
    let db = tmp.join("live.db");
    let source = make_exclusion_db(&db);
    let (_, image) = check_page_db_exclusion(&db, &excluded_tables()).unwrap();
    let overrides = image.pages.len();
    let pages = backed_up_pages(&source, &db, &excluded_tables());
    assert!(overrides > 300, "{overrides} masked pages");
    let st = staging(&[0x7e; 32], &tmp.join("stage"));
    SPOOL_WORK.set((0, 0, 0, 0));
    let capture = st
        .capture_page_db_excluding("db", &db, &mut seq_ids(), None, None, &excluded_tables())
        .unwrap();
    let (_, selected, _, spooled) = SPOOL_WORK.get();
    assert_eq!((selected, spooled), expected_work(&pages, &|idx| image.pages.contains_key(&(idx + 1))));
    assert_eq!(capture.status.selected_pages as usize, pages.len());

    // Without exclusion the overrides are the free leaves.
    let free = tmp.join("free.db");
    let freed = make_deleted_marker_db(&free, true);
    let leaves = walk_free_leaves(&freed).unwrap();
    assert!(leaves.len() > 100, "{} free leaves", leaves.len());
    let pages = backed_up_pages(&freed, &free, &[]);
    SPOOL_WORK.set((0, 0, 0, 0));
    let capture = st.capture_page_db("free", &free, &mut seq_ids(), None)
        .unwrap();
    let (_, selected, _, spooled) = SPOOL_WORK.get();
    assert_eq!((selected, spooled), expected_work(&pages, &|idx| leaves.contains(&idx)));
    assert_eq!(capture.status.selected_pages as usize, pages.len());
    drop(source);
    drop(freed);
    fs::remove_dir_all(tmp).unwrap();
}

/// Verifying a deduplicated entry checks every row, hashing a shared
/// slot once, and still refuses a row that names the shared slot with
/// another digest, or a slab whose bytes were damaged.
#[test]
fn verify_of_a_deduped_entry_passes_and_fails_on_a_corrupted_shared_slot() {
    let tmp = tempdir("dedup-verify");
    let db = tmp.join("live.db");
    let source = make_small_duplicate_db(&db);
    let st = staging(&[0x7f; 32], &tmp.join("stage"));
    let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
    let entries = publication_split(&capture).entries;
    let staged = StagedPageSource(&st);
    let mut plan = crate::restore::plan_entry_verification(&entries[0], &staged);
    assert!(plan.failures.is_empty(), "{:?}", plan.failures);
    assert_eq!(plan.objects.len(), 1);
    crate::restore::verify_object(&staged, &plan.objects[0]).unwrap();

    let crate::restore::VerifyObject::PageSlab { rows, slab, .. } = &mut plan.objects[0] else {
        panic!("a page-db entry plans page slabs");
    };
    let slab = Arc::clone(slab);
    let mut per_slot: HashMap<u16, usize> = HashMap::new();
    for row in rows.iter() {
        *per_slot.entry(row.offset).or_insert(0) += 1;
    }
    let (&shared, &named) = per_slot.iter().max_by_key(|(_, n)| **n).unwrap();
    assert!(named >= 60, "{named} rows on the shared slot");
    let last = rows.iter().rposition(|row| row.offset == shared).unwrap();
    rows[last].page_digest = [0xEE; 32];
    let refused = crate::restore::verify_object(&staged, &plan.objects[0]).unwrap_err();
    assert!(
        refused.problem.contains("digest mismatch"),
        "{}",
        refused.problem
    );

    // A damaged slab fails verification and restore.
    let plan = crate::restore::plan_entry_verification(&entries[0], &staged);
    let path = st.dir.join(hex(&slab.object_id));
    let mut wire = fs::read(&path).unwrap();
    let middle = wire.len() / 2;
    wire[middle] ^= 0x40;
    fs::write(&path, wire).unwrap();
    assert!(crate::restore::verify_object(&staged, &plan.objects[0]).is_err());
    assert!(
        crate::restore::restore_page_db(&staged, &capture.map_tip, &tmp.join("restored.db"))
            .is_err()
    );
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

/// Map objects this capture sealed, its root included.
fn sealed_map_objects(capture: &PageDbCapture) -> usize {
    let item = &capture.items[0];
    item.chunks
        .iter()
        .chain(&item.closure_only)
        .filter(|chunk| chunk.object_type == ObjectType::PageMap && chunk.staged_locally)
        .count()
}

/// A small deterministic generator for the randomised heads below.
struct Xorshift(u64);

impl Xorshift {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

/// The closure model projects exactly what the capture emits, over random
/// heads (changed, unchanged, orphaned and past-the-end rows, slots shared
/// by several rows, dead slots, map chains of several objects), and
/// random selections: the `2C` rule (repacking under-half slabs while more
/// than twice the needed slabs stay live), the age rule (repacking slabs
/// with a slot dead for 14 days) and cap escalation.
/// The capture itself refuses a projection that differs from emission;
/// the test also recounts the staged closure independently.
///
/// Most cases pack maps into small leaves. Their maps split, and they put the
/// planner's estimate of the map objects far off, so it has to correct it: the
/// final projection is still exact, and a capture whose limit is its content
/// minimum is never refused.
#[test]
fn model_matches_emission_on_random_heads() {
    let tmp = tempdir("dedup-model");
    let db = tmp.join("live.db");
    let source = make_page_db(&db, 1_200);
    add_duplicate_pages(&source, 0, 60);
    source
        .execute("DELETE FROM t WHERE id BETWEEN 300 AND 500", [])
        .unwrap();
    let current: Vec<[u8; 32]> = backed_up_pages(&source, &db, &[])
        .iter()
        .map(|page| *blake3::hash(page).as_bytes())
        .collect();
    let n = current.len();
    let st = staging(&[0x80; 32], &tmp.join("stage"));
    let mut ids = seq_ids();

    // A capture with nothing changed and nothing selected names the head
    // map itself: no new root, the head's chain and slabs only.
    let first = st.capture_page_db("db", &db, &mut ids, None).unwrap();
    let head = staged_map(&st, &first.map_tip);
    let unchanged = st
        .capture_page_db_within(
            "db",
            &db,
            &mut ids,
            Some(&head),
            Some(PageDbClosureCap {
                target: u64::MAX,
                limit: u64::MAX,
            }),
        )
        .unwrap();
    assert_eq!(unchanged.map_tip.object_id, first.map_tip.object_id);
    assert_eq!(unchanged.status.slabs_written, 0);
    assert_eq!(
        unchanged.status.closure_objects,
        first.status.closure_objects
    );
    assert_eq!(
        unchanged.status.cap_escalation.unwrap().projected_closure,
        unchanged.status.closure_objects
    );

    let tip = shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref();
    let mut rng = Xorshift(0x243F_6A88_85A3_08D3);
    let (mut escalated, mut aged, mut bases, mut patches, mut written) = (0, 0, 0, 0, 0);
    let (mut base_alone, mut base_and_moves, mut patch_and_moves) = (0, 0, 0);
    let (mut split_bases, mut split_patches, mut at_minimum) = (0, 0, 0);
    for case in 0..=255u8 {
        let _small = match case % 4 {
            0 => None,
            size => Some(leaf_packing::SmallLeaves::new(
                [1_300, 2_500, 9_000][usize::from(size) - 1],
            )),
        };
        let minimum = page_db_content_minimum("db", &current, 4096);
        let head_pages = (n + rng.below(17)).saturating_sub(8).max(1);
        let slab_count = (2 + rng.below(10)).max(head_pages.div_ceil(256) + 1);
        let fresh: Vec<[u8; 32]> = (0..4u8)
            .map(|k| {
                let mut digest = [0xC0; 32];
                digest[0] = case;
                digest[1] = k;
                digest
            })
            .collect();
        let keep = [100, 97, 70, 30][rng.below(4)];
        let orphans = [0, 2][rng.below(2)];
        // The first slabs hold only a page or so each in some heads, so
        // moving them can cost less than a new Base map.
        let sparse = [0, slab_count / 2][rng.below(2)];
        let mut slots: Vec<Vec<[u8; 32]>> = vec![Vec::new(); slab_count];
        // Each head row: page index, digest, and (slab, offset) or none.
        type PlacedRow = (u32, [u8; 32], Option<(usize, u16)>);
        let mut placed: Vec<PlacedRow> = Vec::new();
        for index in 0..head_pages {
            let digest = if index < n && rng.below(100) < keep {
                current[index]
            } else if rng.below(2) == 0 {
                current[rng.below(n)]
            } else {
                fresh[rng.below(fresh.len())]
            };
            let slot = if rng.below(100) < orphans {
                None
            } else {
                let mut slab = rng.below(slab_count);
                if slab < sparse && rng.below(40) != 0 {
                    slab = sparse + rng.below(slab_count - sparse);
                }
                let existing = slots[slab].iter().position(|held| *held == digest);
                let offset = match existing {
                    Some(offset) if rng.below(2) == 0 => offset,
                    _ => {
                        while slots[slab].len() >= 256 {
                            slab = (slab + 1) % slab_count;
                        }
                        slots[slab].push(digest);
                        slots[slab].len() - 1
                    }
                };
                Some((slab, offset as u16))
            };
            placed.push((index as u32, digest, slot));
        }
        let refs: Vec<Arc<SlabRef>> = (0..slab_count)
            .map(|slab| {
                let mut object_id = [0xEE; 16];
                object_id[0] = slab as u8;
                object_id[1] = case;
                let dead = rng.below(3);
                Arc::new(SlabRef {
                    object_id,
                    digest: [0x5A; 32],
                    encoding_id: 0,
                    key_epoch: 0,
                    raw_len: ((slots[slab].len() + dead).max(1) * 4096) as u64,
                    wire_len: 1,
                    wire_b3: [0; 32],
                })
            })
            .collect();
        let rows: Vec<PageMapRow> = placed
            .into_iter()
            .map(|(page_index, page_digest, slot)| PageMapRow {
                page_index,
                page_digest,
                slab: slot.map(|(slab, _)| Arc::clone(&refs[slab])),
                offset: slot.map_or(0, |(_, offset)| offset),
            })
            .collect();
        let seq = [0, 1, 7, 29, 30][rng.below(5)];
        let map_object_count = 1 + rng.below(5) as u64;
        let map_objects = std::iter::once(tip.clone())
            .chain((1..map_object_count).map(|k| {
                let mut chained = tip.clone();
                chained.object_id = [0xDD; 16];
                chained.object_id[0] = case;
                chained.object_id[1] = k as u8;
                chained
            }))
            .collect();
        let head = MaterializedPageMap {
            header: PageMapHeader {
                format_version: PAGE_MAP_FORMAT_VERSION,
                kind: if seq == 0 {
                    PageMapKind::Base
                } else {
                    PageMapKind::Patch
                },
                entry_id: "db".into(),
                page_bytes: 4096,
                page_count: head_pages as u32,
                seq,
                prev: None,
                chunks: Vec::new(),
                slabs: collect_page_map_slab_refs(&rows).unwrap(),
            },
            rows: rows.into_iter().map(|row| (row.page_index, row)).collect(),
            tip_ref: tip.clone(),
            map_objects,
            map_object_count,
        };
        let deaths: BTreeMap<[u8; 16], u64> = refs
            .iter()
            .filter(|_| rng.below(3) == 0)
            .map(|slab| (slab.object_id, 0))
            .collect();
        let age = PageVersionAge {
            death_times: &deaths,
            capture_time_ms: PAGE_VERSION_MAX_AGE_MS,
        };
        // Some caps lie anywhere, others just below what the ordinary rules
        // reach, where moving a page or two can be enough.
        let target = match rng.below(4) {
            0 => None,
            1 => Some(1 + rng.below(30) as u64),
            _ => {
                let changed = (0..n as u32)
                    .filter(|page| {
                        head.rows
                            .get(page)
                            .is_none_or(|row| row.page_digest != current[*page as usize])
                    })
                    .collect();
                let natural = plan_repack_selection_with_age(
                    &head,
                    &changed,
                    Some(&current),
                    n as u32,
                    4096,
                    slab_pages_for(4096),
                    None,
                    age,
                );
                Some(natural.projected_closure - 1 - rng.below(2) as u64)
            }
        };
        let cap = target.map(|target| {
            let limit = [u64::MAX, minimum][rng.below(2)];
            PageDbClosureCap {
                target: target.min(limit),
                limit,
            }
        });
        let capture = st
            .capture_page_db_excluding_with_age(
                "db",
                &db,
                &mut ids,
                Some(&head),
                cap,
                &[],
                age,
            )
            .unwrap_or_else(|error| panic!("case {case}: {error:?}"));
        let status = &capture.status;
        if let Some(cap) = cap {
            assert!(status.closure_objects <= cap.limit, "case {case}");
            at_minimum += usize::from(status.closure_objects == minimum);
        }
        let new_maps = sealed_map_objects(&capture);
        split_bases += usize::from(status.is_base && new_maps > 1);
        split_patches += usize::from(!status.is_base && new_maps > 1);
        if let Some(escalation) = &status.cap_escalation {
            assert_eq!(
                escalation.projected_closure, status.closure_objects,
                "case {case}"
            );
            escalated += usize::from(escalation.fired);
            // What escalation did to a capture that was a Patch without it.
            // `forced` is every condition that makes a Base whatever it does.
            let changed = (0..n.min(head_pages))
                .filter(|&page| head.rows[&(page as u32)].page_digest != current[page])
                .count()
                + n.saturating_sub(head_pages);
            let forced = seq >= 30 || changed >= n / 2 || capture.redundancy.fired;
            if escalation.fired && !forced {
                match (status.is_base, escalation.slabs_repacked) {
                    (true, 0) => base_alone += 1,
                    (true, _) => base_and_moves += 1,
                    (false, _) => patch_and_moves += 1,
                }
            }
        }
        let item = &capture.items[0];
        let staged: HashSet<[u8; 16]> = item
            .chunks
            .iter()
            .chain(&item.closure_only)
            .map(|chunk| chunk.object_id)
            .collect();
        assert_eq!(staged.len() as u64, status.closure_objects, "case {case}");
        aged += usize::from(status.age_repacked_slabs > 0);
        bases += usize::from(status.is_base);
        patches += usize::from(!status.is_base && capture.map_tip != head.tip_ref);
        written += usize::from(status.slabs_written > 0);
    }
    assert!(
        split_bases > 0 && split_patches > 0 && at_minimum > 0,
        "split Bases {split_bases}, split Patches {split_patches}, captures at the content \
         minimum {at_minimum}"
    );
    // The cases must reach every branch of the model (the unchanged
    // capture above covers the reused map).
    assert!(
        escalated > 0 && aged > 0 && bases > 0 && patches > 0 && written > 0,
        "escalated {escalated}, aged {aged}, bases {bases}, patches {patches}, slabs \
         written {written}"
    );
    assert!(
        base_alone > 0 && base_and_moves > 0 && patch_and_moves > 0,
        "escalations of a Patch: Base alone {base_alone}, Base and moved pages \
         {base_and_moves}, Patch and moved pages {patch_and_moves}"
    );
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

/// The flat holder inventory names, for every digest, the same holders
/// in the same order, with the same offsets and the same shared slab
/// references, as the row-by-row map it replaced, and resolves a page to
/// the same head slot under any selection. The random heads repeat
/// digests within and across slabs, hold the zero page many times, carry
/// rows with no slab, rows past the new end and dirty rows, leave some
/// slabs with no surviving row, and give many slabs equal density, so
/// head page order decides between them. Slab ids are random, so their
/// order differs from page order. Rows of one slab sometimes carry their
/// own copy of its reference, so the test also sees which row supplied
/// the reference a holder keeps.
#[test]
fn head_slot_holders_match_row_by_row_inventory() {
    let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15);
    let zero = *blake3::hash(&[0u8; 4096]).as_bytes();
    let tip = shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref();
    let (mut multi, mut ties, mut within_slab, mut unselected_differs) = (0, 0, 0, 0);
    for case in 0..300u32 {
        let pages = 1 + rng.below(600);
        let slab_count = 1 + rng.below(12);
        let pool = 1 + rng.below(pages);
        let refs: Vec<Arc<SlabRef>> = (0..slab_count)
            .map(|slab| {
                let mut object_id = [0x3C; 16];
                object_id[0] = rng.below(256) as u8;
                object_id[1] = slab as u8;
                Arc::new(SlabRef {
                    object_id,
                    digest: [0x5A; 32],
                    encoding_id: 0,
                    key_epoch: 0,
                    raw_len: 256 * 4096,
                    wire_len: 1,
                    wire_b3: [0; 32],
                })
            })
            .collect();
        let mut rows = BTreeMap::new();
        let mut pairs: HashMap<([u8; 32], [u8; 16]), usize> = HashMap::new();
        for index in 0..pages as u32 {
            // Gaps in the head's page indexes.
            if rng.below(20) == 0 {
                continue;
            }
            let page_digest = if rng.below(7) == 0 {
                zero
            } else {
                let k = rng.below(pool) as u32;
                *blake3::hash(&[case.to_le_bytes(), k.to_le_bytes()].concat()).as_bytes()
            };
            let slab = (rng.below(30) != 0).then(|| {
                let shared = &refs[rng.below(slab_count)];
                if rng.below(2) == 0 {
                    Arc::clone(shared)
                } else {
                    Arc::new(SlabRef::clone(shared))
                }
            });
            if let Some(slab) = &slab {
                *pairs.entry((page_digest, slab.object_id)).or_insert(0) += 1;
            }
            rows.insert(
                index,
                PageMapRow {
                    page_index: index,
                    page_digest,
                    slab,
                    offset: rng.below(256) as u16,
                },
            );
        }
        within_slab += pairs.values().filter(|&&rows| rows > 1).count();
        let head = MaterializedPageMap {
            header: PageMapHeader {
                format_version: PAGE_MAP_FORMAT_VERSION,
                kind: PageMapKind::Base,
                entry_id: "db".into(),
                page_bytes: 4096,
                page_count: pages as u32,
                seq: 0,
                prev: None,
                chunks: Vec::new(),
                slabs: Vec::new(),
            },
            rows,
            tip_ref: tip.clone(),
            map_objects: Vec::new(),
            map_object_count: 1,
        };
        let dirty_share = rng.below(100);
        let dirty: BTreeSet<u32> = (0..pages as u32)
            .filter(|_| rng.below(100) < dirty_share)
            .collect();
        let new_page_count = (pages + rng.below(40)).saturating_sub(20) as u32;

        let live_after = surviving_head_rows(&head, &dirty, new_page_count);
        let expected = head_slot_holders(&head, &live_after);
        let inventory = HeadSlotHolders::new(&head, &dirty, new_page_count);
        assert_eq!(inventory.live_after, live_after, "case {case}");
        assert_eq!(
            inventory.holders.len(),
            expected.values().map(Vec::len).sum::<usize>(),
            "case {case}"
        );
        for (digest, holders) in &expected {
            let got = &inventory.holders[inventory.range_of(digest)];
            assert_eq!(got.len(), holders.len(), "case {case}");
            for (got, (slab, offset)) in got.iter().zip(holders) {
                assert!(
                    Arc::ptr_eq(&got.slab, slab),
                    "case {case}: holder order or reference differs"
                );
                assert_eq!(got.offset, *offset, "case {case}");
            }
            if holders.len() > 1 {
                multi += 1;
                let density = |slab: &Arc<SlabRef>| live_after.get(&slab.object_id);
                ties += usize::from(
                    holders
                        .windows(2)
                        .any(|pair| density(&pair[0].0) == density(&pair[1].0)),
                );
            }
        }
        assert!(inventory.range_of(&[0xAB; 32]).is_empty());

        for _ in 0..4 {
            let selected: BTreeSet<[u8; 16]> = refs
                .iter()
                .filter(|_| rng.below(3) == 0)
                .map(|slab| slab.object_id)
                .collect();
            for (digest, holders) in &expected {
                let want = holders
                    .iter()
                    .find(|(slab, _)| !selected.contains(&slab.object_id));
                let got = inventory.first_unselected(digest, &selected);
                match (want, &got) {
                    (None, None) => {}
                    (Some((slab, offset)), Some((got_slab, got_offset))) => {
                        assert!(Arc::ptr_eq(slab, got_slab), "case {case}");
                        assert_eq!(offset, got_offset, "case {case}");
                        unselected_differs += usize::from(!Arc::ptr_eq(slab, &holders[0].0));
                    }
                    _ => panic!("case {case}: one inventory found a holder, the other none"),
                }
            }
        }
    }
    // The heads must exercise what the order depends on.
    assert!(
        multi > 0 && ties > 0 && within_slab > 0 && unselected_differs > 0,
        "multi {multi}, ties {ties}, within slab {within_slab}, selection skips \
         {unselected_differs}"
    );
}

/// Lets the redundancy rule fire on any saving while the guard lives. The
/// fixtures here are far smaller than the entries its thresholds are set
/// for, so with the real thresholds it would never fire.
struct AnyRedundancySaving;

impl AnyRedundancySaving {
    fn new() -> Self {
        REDUNDANCY_TEST_MIN_SAVED.set(Some(1));
        AnyRedundancySaving
    }
}

impl Drop for AnyRedundancySaving {
    fn drop(&mut self) {
        REDUNDANCY_TEST_MIN_SAVED.set(None);
    }
}

/// Seal a head the way the writer before slot deduplication left it:
/// every page takes its own slot. `layout[i]` lists the pages whose bytes
/// fill slab `i`, slot by slot, and `dead[i]` more slots follow that no
/// row names. The head is a sealed Base, so a capture can patch it and the
/// result restores like one over a published head.
fn seal_old_writer_head(
    st: &Staging<'_>,
    ids: &mut dyn FnMut() -> [u8; 16],
    pages: &[Vec<u8>],
    layout: &[Vec<usize>],
    dead: &[usize],
) -> MaterializedPageMap {
    fs::create_dir_all(&st.dir).unwrap();
    let mut rows = Vec::with_capacity(pages.len());
    for (slab, members) in layout.iter().enumerate() {
        let mut bytes: Vec<u8> = members
            .iter()
            .flat_map(|&page| pages[page].iter().copied())
            .collect();
        for slot in 0..dead.get(slab).copied().unwrap_or(0) {
            let mut unnamed = vec![0xA5u8; 4096];
            unnamed[..4].copy_from_slice(&(slab as u16).to_le_bytes().repeat(2));
            unnamed[4] = slot as u8;
            bytes.extend_from_slice(&unnamed);
        }
        let slab_ref = Arc::new(SlabRef::from(st.seal_slab(&bytes, &mut *ids).unwrap()));
        for (offset, &page) in members.iter().enumerate() {
            rows.push(PageMapRow {
                page_index: page as u32,
                page_digest: *blake3::hash(&pages[page]).as_bytes(),
                slab: Some(Arc::clone(&slab_ref)),
                offset: offset as u16,
            });
        }
    }
    rows.sort_by_key(|row| row.page_index);
    assert_eq!(rows.len(), pages.len(), "the layout names every page once");
    let map = PageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "db".into(),
            page_bytes: 4096,
            page_count: pages.len() as u32,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: collect_page_map_slab_refs(&rows).unwrap(),
        },
        rows,
    };
    let root = split_page_map(map, |chunk| Ok(st.seal_pagemap(chunk, &mut *ids)?)).unwrap();
    let tip = st.seal_pagemap(&root.encode().unwrap(), &mut *ids).unwrap();
    staged_map(st, &tip)
}

/// A head from the writer that gave every page its own slot holds slabs
/// of nothing but zero pages. One capture repacks every slab whose zero
/// slots another slab also holds, takes a Base, and lands on the entry's
/// content minimum (one slot per distinct page); it restores byte for
/// byte, and the next capture finds nothing left to repack.
#[test]
fn bloated_head_shrinks_to_content_minimum_in_one_capture() {
    let tmp = tempdir("redundancy-shrink");
    let _any_saving = AnyRedundancySaving::new();
    let db = tmp.join("live.db");
    let source = make_page_db(&db, 3_000);
    source.execute("DELETE FROM t WHERE id >= 300", []).unwrap();
    let pages = backed_up_pages(&source, &db, &[]);
    let zero = vec![0u8; 4096];
    let (zeros, content): (Vec<usize>, Vec<usize>) =
        (0..pages.len()).partition(|&page| pages[page] == zero);
    let distinct = distinct_pages(&pages);
    assert_eq!(
        distinct,
        content.len() + 1,
        "every non-zero page is distinct"
    );

    // Historical 256-page slabs in page order, the last one filled up with
    // zero pages, then slabs of zero pages only, one slot per page.
    let mut layout: Vec<Vec<usize>> = content.chunks(256).map(<[usize]>::to_vec).collect();
    let padded = content.len() % 256 != 0;
    let mut zeros = zeros.into_iter();
    let tail = layout.last_mut().unwrap();
    while tail.len() < 256 {
        let Some(page) = zeros.next() else { break };
        tail.push(page);
    }
    let zeros: Vec<usize> = zeros.collect();
    let zero_slabs = zeros.len().div_ceil(256);
    layout.extend(zeros.chunks(256).map(<[usize]>::to_vec));
    assert!(zero_slabs >= 2, "{zero_slabs} slabs of zero pages only");

    let st = staging(&[0x81; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let head = seal_old_writer_head(&st, &mut ids, &pages, &layout, &[]);
    let minimum = dedup_minimum(distinct, pages.len());
    assert!(layout.len() as u64 + 1 > minimum);

    let shrunk = st
        .capture_page_db("db", &db, &mut ids, Some(&head))
        .unwrap();
    assert!(shrunk.status.is_base);
    // When the last content slab holds zero pages, every zero-only slab
    // goes; otherwise one of them keeps the zero page.
    assert_eq!(
        shrunk.status.repacked_slabs,
        if padded { zero_slabs } else { zero_slabs - 1 }
    );
    assert_eq!(shrunk.status.slabs_written, 0);
    assert_eq!(shrunk.status.closure_objects, minimum);
    assert_restored_image(
        &st,
        &shrunk.map_tip,
        &pages.concat(),
        &tmp.join("shrunk.db"),
    );

    let next = st
        .capture_page_db("db", &db, &mut ids, Some(&staged_map(&st, &shrunk.map_tip)))
        .unwrap();
    assert_eq!(next.status.repacked_slabs, 0);
    assert_eq!(next.status.slabs_written, 0);
    assert_eq!(next.status.closure_objects, minimum);
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

/// The old writer's slabs in page order, where free pages sit between
/// content pages: every slab mixes zero pages with content of its own.
/// The 2C and redundancy rules together shed these historical 256-page
/// slabs. The redundancy rule keeps the selection with the smallest exact
/// projection, which here is the content minimum, and the capture emits
/// exactly that projection.
#[test]
fn mixed_old_writer_slabs_shrink_to_the_projected_minimum() {
    let tmp = tempdir("redundancy-mixed");
    let _any_saving = AnyRedundancySaving::new();
    let db = tmp.join("live.db");
    let source = make_page_db(&db, 2_400);
    source
        .execute("DELETE FROM t WHERE (id / 48) % 3 != 0", [])
        .unwrap();
    let pages = backed_up_pages(&source, &db, &[]);
    let zero = vec![0u8; 4096];
    let distinct = distinct_pages(&pages);
    // Keep the historical 256-page layout: live heads still carry these slabs.
    let slabs = pages.len().div_ceil(256);
    let order: Vec<usize> = (0..pages.len()).collect();
    let layout: Vec<Vec<usize>> = order
        .chunks(pages.len().div_ceil(slabs))
        .map(<[usize]>::to_vec)
        .collect();
    for slab in &layout {
        let own = slab.iter().filter(|&&page| pages[page] != zero).count();
        assert!(
            own > 0 && 2 * (own + 1) < slab.len(),
            "each slab mixes zero pages with fewer than half its slots of content: \
             {own} of {}",
            slab.len()
        );
    }
    let st = staging(&[0x82; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let head = seal_old_writer_head(&st, &mut ids, &pages, &layout, &[]);

    let shrunk = st
        .capture_page_db("db", &db, &mut ids, Some(&head))
        .unwrap();
    let effect = shrunk.redundancy;
    // The 2C rule first consolidates two historical slabs, which are below
    // half of the new target; the redundancy rule then sheds the last one.
    assert_eq!(effect.candidates, 1);
    assert_eq!(effect.closure_before, 3);
    assert_eq!(effect.slabs, 1);
    assert!(shrunk.status.is_base);
    assert_eq!(shrunk.status.repacked_slabs, layout.len());
    assert_eq!(shrunk.status.closure_objects, effect.closure_after);
    assert_eq!(
        shrunk.status.closure_objects,
        dedup_minimum(distinct, pages.len())
    );
    let item = &shrunk.items[0];
    let staged: HashSet<[u8; 16]> = item
        .chunks
        .iter()
        .chain(&item.closure_only)
        .map(|chunk| chunk.object_id)
        .collect();
    assert_eq!(staged.len() as u64, shrunk.status.closure_objects);
    assert_restored_image(
        &st,
        &shrunk.map_tip,
        &pages.concat(),
        &tmp.join("shrunk.db"),
    );
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

fn placeholder_slab(id: u8, slots: usize) -> Arc<SlabRef> {
    Arc::new(SlabRef {
        object_id: [id; 16],
        digest: [0x5A; 32],
        encoding_id: 0,
        key_epoch: 0,
        raw_len: (slots * 4096) as u64,
        wire_len: 1,
        wire_b3: [0; 32],
    })
}

/// A Base head naming `rows`, with a placeholder tip: enough to plan and
/// capture against, not to restore.
fn placeholder_head(rows: Vec<PageMapRow>) -> MaterializedPageMap {
    let tip = shape_map(1).rows[0].slab.as_ref().unwrap().to_obj_ref();
    MaterializedPageMap {
        header: PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "db".into(),
            page_bytes: 4096,
            page_count: rows.len() as u32,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: collect_page_map_slab_refs(&rows).unwrap(),
        },
        rows: rows.into_iter().map(|row| (row.page_index, row)).collect(),
        tip_ref: tip.clone(),
        map_objects: vec![tip],
        map_object_count: 1,
    }
}

/// Holders are counted per slab, so a slab of 256 copies of the zero page
/// is one holder, never its own spare. The rule keeps a digest's last
/// holder unless moving it shrinks the closure: with no new slab being
/// written, it never does.
#[test]
fn the_only_holder_of_a_digest_keeps_it() {
    let _any_saving = AnyRedundancySaving::new();
    let zero = *blake3::hash(&[0u8; 4096]).as_bytes();
    let content = |page: usize| {
        let mut digest = [0xC3; 32];
        digest[..8].copy_from_slice(&(page as u64).to_le_bytes());
        digest
    };
    // Slabs in page order, each slot named by one page.
    let head_of = |slabs: &[(u8, Vec<[u8; 32]>)]| {
        let mut rows = Vec::new();
        for (id, slots) in slabs {
            let slab = placeholder_slab(*id, slots.len());
            for (offset, digest) in slots.iter().enumerate() {
                rows.push(PageMapRow {
                    page_index: rows.len() as u32,
                    page_digest: *digest,
                    slab: Some(Arc::clone(&slab)),
                    offset: offset as u16,
                });
            }
        }
        placeholder_head(rows)
    };
    let plan = |head: &MaterializedPageMap| {
        let digests: Vec<[u8; 32]> = head.rows.values().map(|row| row.page_digest).collect();
        plan_repack_selection(
            head,
            &BTreeSet::new(),
            Some(&digests),
            digests.len() as u32,
            4096,
            256,
            None,
        )
    };

    // One slab of zero pages, the only holder of the zero page: moving it
    // would cost a new slab for the one it frees.
    let alone = head_of(&[
        (0xA, vec![zero; 256]),
        (0xC1, (0..256).map(content).collect()),
        (0xC2, (256..512).map(content).collect()),
    ]);
    let selection = plan(&alone);
    assert_eq!(selection.redundancy.candidates, 1);
    assert_eq!(selection.redundancy.slabs, 0);
    assert!(selection.selected_slabs.is_empty());
    assert!(!selection.is_base);
    assert_eq!(selection.projected_closure, 3 + 1);

    // Two holders of the zero page. B holds nothing else and goes; then A
    // is the last holder of the zero page and the only one of its first
    // page, and moving both would again cost a new slab, so A stays.
    let mut mixed = vec![content(1_000)];
    mixed.extend([zero; 255]);
    let shared = head_of(&[
        (0xA, mixed),
        (0xB, vec![zero; 256]),
        (0xC1, (0..256).map(content).collect()),
    ]);
    let selection = plan(&shared);
    assert_eq!(selection.redundancy.candidates, 2);
    assert_eq!(selection.selected_slabs, BTreeSet::from([[0xB; 16]]));
    assert!(selection.is_base);
    assert_eq!(selection.l_after_projected, 2);
    assert_eq!(selection.redundancy.closure_before, 3 + 1);
    assert_eq!(selection.projected_closure, 2 + 1);
    assert_eq!(selection.redundancy.closure_after, 2 + 1);
}

/// One slot can carry most of a file's rows, like the zero page of a
/// deduplicated head. When the age rule or the `2C` rule repacks the slab
/// holding it, all those rows move, and the capture takes a Base rather
/// than a Patch rewriting most of the map.
#[test]
fn age_and_two_c_rules_repacking_a_shared_slot_take_a_base() {
    let tmp = tempdir("redundancy-shared-base");
    let db = tmp.join("live.db");
    let source = make_page_db(&db, 2_000);
    source.execute("DELETE FROM t WHERE id >= 400", []).unwrap();
    let digests: Vec<[u8; 32]> = backed_up_pages(&source, &db, &[])
        .iter()
        .map(|page| *blake3::hash(page).as_bytes())
        .collect();
    let zero = *blake3::hash(&[0u8; 4096]).as_bytes();
    let (zeros, content): (Vec<usize>, Vec<usize>) =
        (0..digests.len()).partition(|&page| digests[page] == zero);
    assert!(2 * zeros.len() >= digests.len() && content.len() > 40);
    // Slab 0x01 holds the zero page in slot 0, named by every zero page,
    // and ten content pages; the other content pages fill `rest`.
    let rows_for = |shared: &Arc<SlabRef>, rest: &[Arc<SlabRef>], per_slab: usize| {
        let mut rows: Vec<PageMapRow> = zeros
            .iter()
            .map(|&page| PageMapRow {
                page_index: page as u32,
                page_digest: zero,
                slab: Some(Arc::clone(shared)),
                offset: 0,
            })
            .collect();
        for (k, &page) in content.iter().enumerate() {
            let (slab, offset) = match k.checked_sub(10) {
                None => (Arc::clone(shared), k + 1),
                Some(k) => (Arc::clone(&rest[k / per_slab]), k % per_slab),
            };
            rows.push(PageMapRow {
                page_index: page as u32,
                page_digest: digests[page],
                slab: Some(slab),
                offset: offset as u16,
            });
        }
        rows.sort_by_key(|row| row.page_index);
        rows
    };
    let names_shared = |capture: &PageDbCapture, st: &Staging<'_>| {
        staged_map(st, &capture.map_tip)
            .rows
            .values()
            .any(|row| row.slab.as_ref().unwrap().object_id == [0x01; 16])
    };
    let st = staging(&[0x83; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let rest_len = content.len() - 10;

    // The age rule: the shared slab has one slot dead for 14 days. The
    // rest of the content is one slab, so with two slabs against one
    // needed the `2C` rule stays out.
    let head = placeholder_head(rows_for(
        &placeholder_slab(0x01, 12),
        &[placeholder_slab(0x02, rest_len)],
        rest_len,
    ));
    let aged = st
        .capture_page_db_excluding_with_age(
            "db",
            &db,
            &mut ids,
            Some(&head),
            None,
            &[],
            PageVersionAge {
                death_times: &BTreeMap::from([([0x01; 16], 0)]),
                capture_time_ms: PAGE_VERSION_MAX_AGE_MS,
            },
        )
        .unwrap();
    assert_eq!(aged.status.age_repacked_slabs, 1);
    assert_eq!(aged.status.repacked_slabs, 1);
    assert!(aged.status.is_base);
    assert!(!names_shared(&aged, &st));

    // The `2C` rule: no dead slot, but the rest of the content spread
    // over slabs of 30 slots, more than twice the one slab it needs. The
    // shared slab has fewer live slots than half a slab, however many
    // rows name them.
    let rest: Vec<Arc<SlabRef>> = (0..rest_len.div_ceil(30))
        .map(|k| placeholder_slab(0x10 + k as u8, 30.min(rest_len - 30 * k)))
        .collect();
    let head = placeholder_head(rows_for(&placeholder_slab(0x01, 11), &rest, 30));
    let packed = st
        .capture_page_db("db", &db, &mut ids, Some(&head))
        .unwrap();
    assert_eq!(packed.status.age_repacked_slabs, 0);
    assert!(packed.status.repacked_slabs >= 1);
    assert!(packed.status.is_base);
    assert!(!names_shared(&packed, &st));
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

/// Random heads from the writer that gave every page its own slot: slabs
/// in page order, zero pages apart from content, or shuffled; full or
/// shorter slabs; slots dead long enough for the age rule; pages changed
/// since; captures with and without a cap. The capture itself refuses
/// when the closure its planner projected differs from the closure it
/// emits, and this test also recounts the staged closure independently. The redundancy rule never grows the closure and takes a Base
/// whenever it selects, and every capture restores byte for byte.
#[test]
fn redundancy_rule_on_random_old_writer_heads() {
    let tmp = tempdir("redundancy-random");
    let _any_saving = AnyRedundancySaving::new();
    let db = tmp.join("live.db");
    let source = make_page_db(&db, 1_600);
    source
        .execute("DELETE FROM t WHERE id BETWEEN 300 AND 1100", [])
        .unwrap();
    let before = backed_up_pages(&source, &db, &[]);
    source
        .execute_batch(
            "UPDATE t SET v = randomblob(960) WHERE id % 9 = 0;
             DELETE FROM t WHERE id BETWEEN 1300 AND 1400;",
        )
        .unwrap();
    let current = backed_up_pages(&source, &db, &[]);
    let minimum = dedup_minimum(distinct_pages(&current), current.len());
    let zero = vec![0u8; 4096];
    let st = staging(&[0x84; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15);
    let (mut fired, mut quiet, mut patches) = (0, 0, 0);
    for case in 0..24 {
        let keep = [100, 90, 60][rng.below(3)];
        let pages: Vec<Vec<u8>> = (0..before.len())
            .map(|page| match current.get(page) {
                Some(now) if rng.below(100) < keep => now.clone(),
                _ => before[page].clone(),
            })
            .collect();
        let mut order: Vec<usize> = (0..pages.len()).collect();
        match rng.below(3) {
            0 => {}
            1 => order.sort_by_key(|&page| pages[page] == zero),
            _ => {
                for i in (1..order.len()).rev() {
                    order.swap(i, rng.below(i + 1));
                }
            }
        }
        let slab_len = [256, 256, 128, 64][rng.below(4)];
        let layout: Vec<Vec<usize>> = order.chunks(slab_len).map(<[usize]>::to_vec).collect();
        let dead: Vec<usize> = layout
            .iter()
            .map(|_| [0, 0, 0, 1, 2][rng.below(5)])
            .collect();
        let head = seal_old_writer_head(&st, &mut ids, &pages, &layout, &dead);
        let deaths: BTreeMap<[u8; 16], u64> = head
            .rows
            .values()
            .map(|row| row.slab.as_ref().unwrap().object_id)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|_| rng.below(3) == 0)
            .map(|slab| (slab, 0))
            .collect();
        let cap = match rng.below(3) {
            0 => Some(PageDbClosureCap {
                target: 1 + rng.below(20) as u64,
                limit: u64::MAX,
            }),
            _ => None,
        };
        let capture = st
            .capture_page_db_excluding_with_age(
                "db",
                &db,
                &mut ids,
                Some(&head),
                cap,
                &[],
                PageVersionAge {
                    death_times: &deaths,
                    capture_time_ms: PAGE_VERSION_MAX_AGE_MS,
                },
            )
            .unwrap_or_else(|error| panic!("case {case}: {error:?}"));
        let status = &capture.status;
        let item = &capture.items[0];
        let staged: HashSet<[u8; 16]> = item
            .chunks
            .iter()
            .chain(&item.closure_only)
            .map(|chunk| chunk.object_id)
            .collect();
        assert_eq!(staged.len() as u64, status.closure_objects, "case {case}");
        let effect = capture.redundancy;
        assert!(
            effect.closure_after <= effect.closure_before,
            "case {case}: {effect:?}"
        );
        if effect.slabs > 0 {
            assert!(effect.closure_after < effect.closure_before, "case {case}");
            assert!(status.is_base, "case {case}");
            fired += 1;
        } else {
            quiet += 1;
        }
        if !status
            .cap_escalation
            .is_some_and(|escalation| escalation.fired)
        {
            assert_eq!(status.closure_objects, effect.closure_after, "case {case}");
        }
        assert!(status.closure_objects >= minimum, "case {case}");
        patches += usize::from(!status.is_base);
        assert_restored_image(
            &st,
            &capture.map_tip,
            &current.concat(),
            &tmp.join(format!("case-{case}.db")),
        );

        // The next night, with nothing changed, the rule finds no run
        // of candidates that shrinks the closure further: once it has
        // fired, one capture has converged.
        let next = st
            .capture_page_db(
                "db",
                &db,
                &mut ids,
                Some(&staged_map(&st, &capture.map_tip)),
            )
            .unwrap_or_else(|error| panic!("case {case}, next night: {error:?}"));
        assert!(
            !(effect.fired && next.redundancy.fired),
            "case {case}: the next night fires again: {:?} after {effect:?}",
            next.redundancy
        );
    }
    assert!(
        fired > 0 && quiet > 0 && patches > 0,
        "fired {fired}, quiet {quiet}, patches {patches}"
    );
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

fn numbered_slab(number: usize, slots: usize) -> Arc<SlabRef> {
    let mut object_id = [0x77; 16];
    object_id[..8].copy_from_slice(&(number as u64).to_le_bytes());
    Arc::new(SlabRef {
        object_id,
        digest: [0x5A; 32],
        encoding_id: 0,
        key_epoch: 0,
        raw_len: (slots * 4096) as u64,
        wire_len: 1,
        wire_b3: [0; 32],
    })
}

/// A capture where the redundancy rule fires always takes a Base, which
/// uploads the whole page map again, so the rule fires only for a saving
/// of at least `max(256, 2%)` objects. One object below the bar it selects
/// nothing and the capture emits a Patch; at the bar it fires and emits a
/// Base.
#[test]
fn redundancy_rule_fires_only_for_a_saving_worth_a_base() {
    assert_eq!(redundancy_minimum_saving(1_000), 256);
    assert_eq!(redundancy_minimum_saving(12_800), 256);
    assert_eq!(redundancy_minimum_saving(12_801), 257);
    assert_eq!(redundancy_minimum_saving(100_000), 2_000);

    let tmp = tempdir("redundancy-threshold");
    let db = tmp.join("live.db");
    let source = make_page_db(&db, 2_000);
    source.execute("DELETE FROM t WHERE id >= 600", []).unwrap();
    let digests: Vec<[u8; 32]> = backed_up_pages(&source, &db, &[])
        .iter()
        .map(|page| *blake3::hash(page).as_bytes())
        .collect();
    let zero = *blake3::hash(&[0u8; 4096]).as_bytes();
    let (zeros, content): (Vec<usize>, Vec<usize>) =
        (0..digests.len()).partition(|&page| digests[page] == zero);
    assert!(
        zeros.len() > 300 && content.len() > 1,
        "{} zero pages, {} content pages",
        zeros.len(),
        content.len()
    );
    // `single` zero pages each in a slab of one slot, the other zero
    // pages in one slab, the content pages in historical slabs of 256. The first
    // content page's head digest is stale, so it changed and opens a new
    // slab, and the capture is a Patch unless the redundancy rule fires.
    let head_for = |single: usize| {
        let rest = numbered_slab(1_000_000, zeros.len() - single);
        let mut rows: Vec<PageMapRow> = zeros
            .iter()
            .enumerate()
            .map(|(k, &page)| {
                let (slab, offset) = match k.checked_sub(single) {
                    None => (numbered_slab(k, 1), 0),
                    Some(offset) => (Arc::clone(&rest), offset),
                };
                PageMapRow {
                    page_index: page as u32,
                    page_digest: zero,
                    slab: Some(slab),
                    offset: offset as u16,
                }
            })
            .collect();
        for (k, &page) in content.iter().enumerate() {
            rows.push(PageMapRow {
                page_index: page as u32,
                page_digest: if k == 0 { [0xEE; 32] } else { digests[page] },
                slab: Some(numbered_slab(
                    2_000_000 + k / 256,
                    256.min(content.len() - k / 256 * 256),
                )),
                offset: (k % 256) as u16,
            });
        }
        rows.sort_by_key(|row| row.page_index);
        placeholder_head(rows)
    };
    let saving = |single: usize| {
        let head = head_for(single);
        let effect = plan_repack_selection(
            &head,
            &BTreeSet::from([content[0] as u32]),
            Some(&digests),
            digests.len() as u32,
            4096,
            slab_pages_for(4096),
            None,
        )
        .redundancy;
        assert_eq!(effect.minimum_saving, 256);
        effect.closure_before - effect.best_closure
    };
    // Each zero slab of one slot more is one slab more to shed.
    let below = (1..zeros.len())
        .find(|&single| saving(single) == 255)
        .expect("some head saves one object less than the minimum");
    assert_eq!(saving(below + 1), 256);

    let st = staging(&[0x85; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    for (single, fires) in [(below, false), (below + 1, true)] {
        let capture = st
            .capture_page_db("db", &db, &mut ids, Some(&head_for(single)))
            .unwrap();
        let effect = capture.redundancy;
        let line = redundancy_log_line("db", &effect);
        assert!(line.contains(&format!("fired={fires}")), "{line}");
        assert_eq!(effect.fired, fires);
        if fires {
            assert!(effect.slabs > 0);
            // The `2C` rule (more slabs survive than twice the content
            // needs) also repacks a couple of the one-slot slabs.
            assert!(capture.status.repacked_slabs >= effect.slabs);
            assert!(capture.status.is_base);
            assert_eq!(capture.status.closure_objects, effect.best_closure);
            assert_eq!(effect.closure_after, effect.best_closure);
        } else {
            assert!(
                line.contains("reason=\"best run saves 255 objects, below the minimum of 256\""),
                "{line}"
            );
            assert_eq!(effect.slabs, 0);
            assert_eq!(effect.closure_after, effect.closure_before);
            assert!(!capture.status.is_base);
            assert_eq!(capture.status.seq, 1, "a Patch on the head");
            assert_eq!(capture.status.closure_objects, effect.closure_before);
        }
    }
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

/// A head shaped like the bloated production entries, over two nights:
/// slabs of one slot per zero page holding a few unique pages each, beside
/// slabs where unique pages fill half the slots or more. The first night
/// repacks the mostly-zero slabs into dense new ones. The half-full slabs
/// are no candidates (moving one writes a new slot for most of the slab it
/// frees), so they stay, and the second night finds nothing more to shed.
#[test]
fn mostly_zero_slabs_with_a_few_unique_pages_converge_in_one_night() {
    let _any_saving = AnyRedundancySaving::new();
    let tmp = tempdir("redundancy-two-nights");
    let db = tmp.join("live.db");
    let slab_pages = slab_pages_for(4096);
    let scale = slab_pages / 256;
    let source = make_page_db(&db, 10_000 * scale as u32);
    source
        .execute("DELETE FROM t WHERE (id / 40) % 4 != 0", [])
        .unwrap();
    let digests: Vec<[u8; 32]> = backed_up_pages(&source, &db, &[])
        .iter()
        .map(|page| *blake3::hash(page).as_bytes())
        .collect();
    let zero = *blake3::hash(&[0u8; 4096]).as_bytes();
    let (zeros, content): (Vec<usize>, Vec<usize>) =
        (0..digests.len()).partition(|&page| digests[page] == zero);
    // Unique pages per slab, the rest of each slab zero pages; the
    // fourth, seventh and tenth of every ten are half full or more.
    let pattern = [8, 20, 4, 150, 30, 12, 180, 40, 6, 140];
    let (mut z, mut c) = (0, 0);
    let mut layout: Vec<Vec<usize>> = Vec::new();
    while z < zeros.len() || c < content.len() {
        let unique = pattern[layout.len() % pattern.len()] * scale;
        let mut slab = Vec::new();
        while slab.len() < unique && c < content.len() {
            slab.push(content[c]);
            c += 1;
        }
        while slab.len() < slab_pages && z < zeros.len() {
            slab.push(zeros[z]);
            z += 1;
        }
        while slab.len() < slab_pages && c < content.len() {
            slab.push(content[c]);
            c += 1;
        }
        layout.push(slab);
    }
    let half_full: BTreeSet<[u8; 16]> = layout
        .iter()
        .enumerate()
        .filter(|(_, slab)| {
            2 * slab.iter().filter(|&&page| digests[page] != zero).count() >= slab.len()
        })
        .map(|(number, slab)| numbered_slab(number, slab.len()).object_id)
        .collect();
    let mut rows = Vec::new();
    for (number, slab) in layout.iter().enumerate() {
        let slab_ref = numbered_slab(number, slab.len());
        for (offset, &page) in slab.iter().enumerate() {
            rows.push(PageMapRow {
                page_index: page as u32,
                page_digest: digests[page],
                slab: Some(Arc::clone(&slab_ref)),
                offset: offset as u16,
            });
        }
    }
    rows.sort_by_key(|row| row.page_index);
    let head = placeholder_head(rows);
    let distinct = digests.iter().collect::<HashSet<_>>().len();
    let minimum = dedup_minimum(distinct, digests.len());

    let st = staging(&[0x86; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let first = st
        .capture_page_db("db", &db, &mut ids, Some(&head))
        .unwrap();
    let first_map = staged_map(&st, &first.map_tip);
    let second = st
        .capture_page_db("db", &db, &mut ids, Some(&first_map))
        .unwrap();
    eprintln!(
        "two nights: {} head slabs ({} half full or more), content minimum {minimum}; \
         first night {:?}, closure {}; second night {:?}, closure {}",
        layout.len(),
        half_full.len(),
        first.redundancy,
        first.status.closure_objects,
        second.redundancy,
        second.status.closure_objects
    );
    assert!(first.redundancy.fired);
    assert!(first.status.closure_objects < first.redundancy.closure_before);
    let kept: BTreeSet<[u8; 16]> = first_map
        .rows
        .values()
        .map(|row| row.slab.as_ref().unwrap().object_id)
        .filter(|slab| half_full.contains(slab))
        .collect();
    assert_eq!(kept, half_full, "the half-full slabs stay");
    assert!(!second.redundancy.fired);
    assert_eq!(
        second.redundancy.best_closure,
        second.redundancy.closure_before
    );
    assert_eq!(second.status.closure_objects, first.status.closure_objects);
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}
