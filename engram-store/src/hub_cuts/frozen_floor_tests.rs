use super::{source_read_tests::raw_db, tests::TestStore, *};
use engram_core::{
    hub_cut::{CutIdentity, ManifestItem, Midstate},
    session_index::encode_record_frame,
};

const ID: [u8; 16] = [8; 16];
const SESSION: [u8; 16] = [4; 16];
const MAIN: &str = "reserved:a";
const SIBLING: &str = "reserved:b";
const SIZE: u64 = 67;
const FLOOR: u64 = 2 * SIZE;
const HEAD: u64 = 9;

fn payloads(seqs: &[u8]) -> Vec<u8> {
    seqs.iter().flat_map(|&seq| [seq; SIZE as usize]).collect()
}

fn hash(bytes: &[u8]) -> RunningSha256 {
    let mut sha = RunningSha256::new();
    sha.update(bytes);
    sha
}

fn frozen_source_fixture(name: &str, floor: u64) -> (TestStore, EngramStore, [CutItem; 2]) {
    let (dir, store, items) = unsealed_source_fixture(name);
    let CutOutcome::Row(mut row) = store
        .seal_hub_session_cut(ID, &items, [1; 16], [2; 16])
        .unwrap()
        .outcome
    else {
        panic!("the complete synthetic session must seal");
    };
    assert_eq!(row.hub_manifest_floor(&items[0]).unwrap(), 0);
    // Seed a shortened cut in the existing sealed row without a writer for it.
    row.hub_floors.insert(hub_floor_key(&items[0]), floor);
    cut_save(&raw_db(&dir), &row).unwrap();
    (dir, store, items)
}

fn unsealed_source_fixture(name: &str) -> (TestStore, EngramStore, [CutItem; 2]) {
    let dir = TestStore::new(name);
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let main_seqs = [1, 4, 6, 8, 9];
    let sibling_seqs = [2, 3, 5, 7];
    let mut offsets = BTreeMap::from([(MAIN, 0), (SIBLING, 0)]);
    for seq in 1..=HEAD as u8 {
        let stream = if main_seqs.contains(&seq) {
            MAIN
        } else {
            SIBLING
        };
        let offset = offsets.get_mut(stream).unwrap();
        let bytes = payloads(&[seq]);
        assert!(matches!(
            store
                .append_session_record(SESSION, stream, Some(*offset), SIZE, |at| {
                    encode_record_frame(stream, at, &bytes).map_err(|err| err.to_string())
                })
                .unwrap(),
            crate::SessionRecordAppend::Appended { seq: actual, .. } if actual == u64::from(seq)
        ));
        *offset += SIZE;
    }
    let items =
        [(MAIN, &main_seqs[..]), (SIBLING, &sibling_seqs[..])].map(|(stream, seqs)| CutItem {
            session_ref: SESSION,
            stream: stream.into(),
            end_offset: offsets[stream],
            digest: hash(&payloads(seqs)).finish(),
        });
    (dir, store, items)
}

/// The size check runs before the seal's transaction. If the range that would be
/// frozen isn't the one that was sized, nothing may be sealed.
#[test]
fn a_seal_freezes_only_the_ranges_that_were_sized() {
    let (_dir, store, items) = unsealed_source_fixture("sized-ranges");
    let ranges = store.hub_move_source_ranges(&items).unwrap().unwrap();
    let sized: Vec<_> = ranges
        .into_iter()
        .enumerate()
        .map(|(index, (item, range))| ManifestItem {
            digest: item.digest,
            end_offset: item.end_offset,
            floor: range.floor,
            index,
            midstate: Midstate {
                chaining: range.chaining,
                tail: range.tail,
            },
            plain_length: item.end_offset - range.floor,
            records: range.records,
            seq_head: range.seq_head,
            session_ref: item.session_ref,
            stream: item.stream,
        })
        .collect();
    let seal = |sized: &[ManifestItem]| {
        store
            .seal_hub_transfer(
                CutIdentity {
                    author_box: [1; 16],
                    cut_id: ID,
                    receiver_box: [2; 16],
                },
                &items,
                &TransferStarts::new(),
                sized,
                TransferCoverage::BackupOff,
            )
            .unwrap()
    };
    let mut other_records = sized.clone();
    other_records[0].records.pop();
    let mut other_floor = sized.clone();
    other_floor[1].floor = SIZE;
    for changed in [&other_records[..], &other_floor[..], &sized[..1]] {
        assert!(seal(changed).is_err_and(|retry| retry.0.is_empty()));
        assert!(store.session_cut(ID).unwrap().is_none());
    }
    assert!(matches!(seal(&sized).unwrap().outcome, CutOutcome::Row(_)));
}

fn set_live_floor(db: &rusqlite::Connection, floor: u64, prefix: &[u8]) {
    let midstate = hash(prefix);
    db.execute(
        &format!(
            "INSERT INTO {floors}(session_ref,stream,floor,sha_chaining,sha_tail)
         VALUES(?1,?2,?3,?4,?5) ON CONFLICT(session_ref,stream) DO UPDATE SET
         floor=excluded.floor,sha_chaining=excluded.sha_chaining,sha_tail=excluded.sha_tail",
            floors = crate::test_history_tables().floors
        ),
        params![
            SESSION,
            MAIN,
            sql_u64(floor).unwrap(),
            midstate.chaining_value(),
            midstate.tail()
        ],
    )
    .unwrap();
}

fn assert_refused(db: &rusqlite::Connection, store: &EngramStore, item: &CutItem) {
    let row = store.hub_source_cut(ID).unwrap().unwrap().row;
    let floor = row.hub_manifest_floor(item).unwrap();
    assert!(store.verify_hub_source_range(&row, item).unwrap().is_none());
    assert!(walk_source_range(
        db,
        &crate::session_history::original_for_test(db),
        item,
        HEAD,
        Some(floor),
        None
    )
    .unwrap()
    .is_none());
    // This page would otherwise skip the first retained record.
    assert!(read_source_range(
        db,
        &crate::session_history::original_for_test(db),
        item,
        HEAD,
        Some(floor),
        4 * SIZE..item.end_offset
    )
    .unwrap()
    .is_none());
}

fn read_frame(
    store: &EngramStore,
    range: &HubSourceRange,
    take: std::ops::Range<u64>,
) -> Result<Vec<u8>, HubSourceReadError> {
    read_frame_fetching(store, range, take, |_| {
        panic!("a local fixture must not fetch cloud payloads")
    })
}

fn read_frame_fetching(
    store: &EngramStore,
    range: &HubSourceRange,
    take: std::ops::Range<u64>,
    fetch: impl FnOnce(&[u64]) -> Result<BTreeMap<u64, Vec<u8>>, HubSourceReadError>,
) -> Result<Vec<u8>, HubSourceReadError> {
    store.read_hub_source_frame(
        SESSION,
        MAIN,
        HubFrameRange {
            cut_id: ID,
            floor: range.floor,
            chaining: range.chaining,
            tail: &range.tail,
            records: &range.records,
        },
        take,
        fetch,
    )
}

#[test]
fn sealed_range_recovers_the_indexed_floor_with_interleaved_sibling_records() {
    let (dir, store, [item, sibling]) = frozen_source_fixture("frozen-floor-range", FLOOR);
    let db = raw_db(&dir);
    let row = store.hub_source_cut(ID).unwrap().unwrap().row;
    assert_eq!(row.hub_seq_heads[&cut_hex(&SESSION)], HEAD);
    let indexed = store
        .verify_hub_source_range(&row, &item)
        .unwrap()
        .expect("the sealed floor is an indexed boundary within the captured head");
    let walked = walk_source_range(
        &db,
        &crate::session_history::original_for_test(&db),
        &item,
        HEAD,
        Some(FLOOR),
        None,
    )
    .unwrap()
    .unwrap();
    let prefix = hash(&payloads(&[1, 4]));
    let suffix = payloads(&[6, 8, 9]);
    assert_ne!(hash(&suffix).finish(), item.digest);
    for range in [indexed, walked] {
        assert_eq!(range.floor, FLOOR);
        assert_eq!(range.chaining, prefix.chaining_value());
        assert_eq!(range.tail, payloads(&[4])[SIZE as usize - 6..]);
        assert_eq!(range.records, [(6, 3 * SIZE), (8, 4 * SIZE), (9, 5 * SIZE)]);
        assert_eq!(
            read_frame(&store, &range, FLOOR..item.end_offset).unwrap(),
            suffix
        );
    }
    let page = FLOOR + 1..item.end_offset - 1;
    assert_eq!(
        read_source_range(
            &db,
            &crate::session_history::original_for_test(&db),
            &item,
            HEAD,
            Some(FLOOR),
            page
        )
        .unwrap()
        .unwrap()
        .bytes,
        suffix[1..suffix.len() - 1]
    );
    let unshortened = store
        .verify_hub_source_range(&row, &sibling)
        .unwrap()
        .unwrap();
    assert_eq!(unshortened.floor, 0);
    assert_eq!(
        unshortened.records,
        [(2, SIZE), (3, 2 * SIZE), (5, 3 * SIZE), (7, 4 * SIZE)]
    );
    assert_eq!(
        read_source_range(
            &db,
            &crate::session_history::original_for_test(&db),
            &sibling,
            HEAD,
            Some(0),
            0..sibling.end_offset
        )
        .unwrap()
        .unwrap()
        .bytes,
        payloads(&[2, 3, 5, 7])
    );
}

#[test]
fn frozen_floor_must_be_present_and_within_the_cut_bounds() {
    let (dir, store, [item, _]) = frozen_source_fixture("frozen-floor-bounds", FLOOR);
    let db = raw_db(&dir);
    let mut row = store.hub_source_cut(ID).unwrap().unwrap().row;
    let key = hub_floor_key(&item);
    row.hub_floors.remove(&key);
    cut_save(&db, &row).unwrap();
    let missing = store.hub_source_cut(ID).unwrap().unwrap().row;
    assert!(matches!(
        store.verify_hub_source_range(&missing, &item),
        Err(EngramStoreError::InvalidData(_))
    ));

    for floor in [item.end_offset + 1, FLOOR + 1] {
        row.hub_floors.insert(key.clone(), floor);
        cut_save(&db, &row).unwrap();
        assert_refused(&db, &store, &item);
    }

    row.hub_floors.insert(key, FLOOR);
    cut_save(&db, &row).unwrap();
    set_live_floor(&db, SIZE, &payloads(&[1]));
    assert!(store
        .verify_hub_source_range(&row, &item)
        .unwrap()
        .is_some());
    set_live_floor(&db, FLOOR, &payloads(&[1, 4]));
    assert!(store
        .verify_hub_source_range(&row, &item)
        .unwrap()
        .is_some());
    set_live_floor(&db, 3 * SIZE, &payloads(&[1, 4, 6]));
    assert_refused(&db, &store, &item);
}

#[test]
fn frozen_checkpoint_must_exist_be_well_formed_and_precede_the_head() {
    let (dir, store, [item, _]) = frozen_source_fixture("frozen-floor-checkpoint", FLOOR);
    let db = raw_db(&dir);
    // Isolate each damaged checkpoint while the other rows stay intact.
    for change in [
        &format!(
            "UPDATE {index} SET sha_tail=x'01' WHERE session_ref=?1 AND seq=4",
            index = crate::test_history_tables().index
        ),
        &format!(
            "UPDATE {index} SET seq=10 WHERE session_ref=?1 AND seq=4",
            index = crate::test_history_tables().index
        ),
        &format!(
            "DELETE FROM {index} WHERE session_ref=?1 AND seq=4",
            index = crate::test_history_tables().index
        ),
    ] {
        db.execute_batch("PRAGMA ignore_check_constraints=ON; BEGIN")
            .unwrap();
        db.execute(change, params![SESSION]).unwrap();
        // Use the same connection to observe the uncommitted damaged row.
        assert!(
            index_source_range(
                &db,
                &crate::session_history::original_for_test(&db),
                &item,
                HEAD,
                Some(FLOOR)
            )
            .unwrap()
            .is_none(),
            "{change}"
        );
        assert!(
            walk_source_range(
                &db,
                &crate::session_history::original_for_test(&db),
                &item,
                HEAD,
                Some(FLOOR),
                None
            )
            .unwrap()
            .is_none(),
            "{change}"
        );
        db.execute_batch("ROLLBACK").unwrap();
    }
    let row = store.hub_source_cut(ID).unwrap().unwrap().row;
    assert!(store
        .verify_hub_source_range(&row, &item)
        .unwrap()
        .is_some());
}

#[test]
fn both_walkers_refuse_a_first_retained_record_out_of_order_or_off_boundary() {
    let (dir, store, [item, _]) = frozen_source_fixture("frozen-floor-continuity", FLOOR);
    let db = raw_db(&dir);
    db.execute(
        &format!(
            "UPDATE {index} SET start_offset=start_offset+1 WHERE session_ref=?1 AND seq=6",
            index = crate::test_history_tables().index
        ),
        params![SESSION],
    )
    .unwrap();
    assert_refused(&db, &store, &item);
    db.execute(
        &format!(
            "UPDATE {index} SET start_offset=start_offset-1 WHERE session_ref=?1 AND seq=6",
            index = crate::test_history_tables().index
        ),
        params![SESSION],
    )
    .unwrap();
    // Leave the retained records at 6, 8, 9. They are ordered amongst
    // themselves, but 6 cannot follow the boundary record at 7.
    for (from, to) in [(7, 10), (4, 7)] {
        db.execute(
            &format!(
                "UPDATE {index} SET seq=?3 WHERE session_ref=?1 AND seq=?2",
                index = crate::test_history_tables().index
            ),
            params![SESSION, from, to],
        )
        .unwrap();
    }
    assert_refused(&db, &store, &item);
}

#[test]
fn a_well_formed_but_wrong_floor_midstate_fails_on_the_first_payload() {
    let (dir, store, [item, _]) = frozen_source_fixture("frozen-floor-state", FLOOR);
    let db = raw_db(&dir);
    db.execute(
        &format!(
            "UPDATE {index} SET sha_chaining=zeroblob(32) WHERE session_ref=?1 AND seq=4",
            index = crate::test_history_tables().index
        ),
        params![SESSION],
    )
    .unwrap();
    let row = store.hub_source_cut(ID).unwrap().unwrap().row;
    let range = store.verify_hub_source_range(&row, &item).unwrap().unwrap();
    assert!(matches!(
        read_frame(&store, &range, FLOOR..FLOOR + 1),
        Err(HubSourceReadError::Mismatch)
    ));
    assert!(read_source_range(
        &db,
        &crate::session_history::original_for_test(&db),
        &item,
        HEAD,
        Some(FLOOR),
        FLOOR..FLOOR + 1
    )
    .unwrap()
    .is_none());
    assert!(walk_source_range(
        &db,
        &crate::session_history::original_for_test(&db),
        &item,
        HEAD,
        Some(FLOOR),
        None
    )
    .unwrap()
    .is_none());
}

#[test]
fn an_empty_frozen_range_checks_its_midstate_against_the_digest() {
    let end = 5 * SIZE;
    let (dir, store, [item, _]) = frozen_source_fixture("frozen-floor-at-end", end);
    let db = raw_db(&dir);
    let row = store.hub_source_cut(ID).unwrap().unwrap().row;
    let indexed = store.verify_hub_source_range(&row, &item).unwrap().unwrap();
    assert_eq!(indexed.floor, end);
    assert!(indexed.records.is_empty());
    assert!(walk_source_range(
        &db,
        &crate::session_history::original_for_test(&db),
        &item,
        HEAD,
        Some(end),
        None
    )
    .unwrap()
    .is_some());
    assert!(read_source_range(
        &db,
        &crate::session_history::original_for_test(&db),
        &item,
        HEAD,
        Some(end),
        end..end
    )
    .unwrap()
    .is_some());

    db.execute(
        &format!(
            "UPDATE {index} SET sha_chaining=zeroblob(32) WHERE session_ref=?1 AND seq=9",
            index = crate::test_history_tables().index
        ),
        params![SESSION],
    )
    .unwrap();
    assert!(store
        .verify_hub_source_range(&row, &item)
        .unwrap()
        .is_none());
    assert!(walk_source_range(
        &db,
        &crate::session_history::original_for_test(&db),
        &item,
        HEAD,
        Some(end),
        None
    )
    .unwrap()
    .is_none());
    assert!(read_source_range(
        &db,
        &crate::session_history::original_for_test(&db),
        &item,
        HEAD,
        Some(end),
        end..end
    )
    .unwrap()
    .is_none());
}

#[test]
fn damaged_or_missing_retained_payloads_do_not_change_the_frozen_floor() {
    let (dir, store, [item, _]) = frozen_source_fixture("frozen-floor-payload", FLOOR);
    let db = raw_db(&dir);
    let row = store.hub_source_cut(ID).unwrap().unwrap().row;
    let range = store.verify_hub_source_range(&row, &item).unwrap().unwrap();
    let wrong = encode_record_frame(MAIN, FLOOR, &payloads(&[42])).unwrap();
    db.execute(
        &format!(
            "UPDATE {records} SET bytes=?2 WHERE session_ref=?1 AND seq=6",
            records = crate::test_history_tables().records
        ),
        params![SESSION, wrong],
    )
    .unwrap();
    let take = FLOOR..FLOOR + 1;
    assert!(matches!(
        read_frame(&store, &range, take.clone()),
        Err(HubSourceReadError::Mismatch)
    ));
    assert!(read_source_range(
        &db,
        &crate::session_history::original_for_test(&db),
        &item,
        HEAD,
        Some(FLOOR),
        take.clone()
    )
    .unwrap()
    .is_none());

    db.execute(
        &format!(
            "DELETE FROM {records} WHERE session_ref=?1 AND seq=6",
            records = crate::test_history_tables().records
        ),
        params![SESSION],
    )
    .unwrap();
    // Only the backup could still have the record, and it doesn't.
    let mut asked = Vec::new();
    let read = read_frame_fetching(&store, &range, take.clone(), |missing| {
        asked = missing.to_vec();
        Err(HubSourceReadError::Gone)
    });
    assert!(matches!(read, Err(HubSourceReadError::Gone)));
    assert_eq!(asked, [6]);
    assert!(read_source_range(
        &db,
        &crate::session_history::original_for_test(&db),
        &item,
        HEAD,
        Some(FLOOR),
        take
    )
    .unwrap()
    .is_none());
    let still_frozen = store.verify_hub_source_range(&row, &item).unwrap().unwrap();
    assert_eq!(still_frozen.floor, FLOOR);
    assert_eq!(still_frozen.records, range.records);
}
