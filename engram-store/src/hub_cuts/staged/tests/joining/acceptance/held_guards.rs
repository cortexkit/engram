use super::{
    cloud_clear::{seal_source, tail},
    held::{append, pending_removal, SIBLING},
    *,
};

#[test]
fn staged_accept_preserves_completed_upload_coverage_above_both_record_heads() {
    let dir = TestStore::new("staged-allocator-upload-coverage");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    assert_eq!(append(&store, STREAM, 0, b"a"), 1);
    let mut upload = tail();
    upload.claim.last_seq = 317;
    store.put_pending_tail_claim(&upload.claim).unwrap();
    store.complete_tail_upload(&upload).unwrap();
    assert_eq!(store.completed_tail_uploads(SESSION).unwrap().len(), 1);

    queue(&store, CUT);
    let incoming = shortened(STREAM, b"wxyz", b"!", &[(3, 5)]);
    assert!(incoming.seq_head < upload.claim.last_seq);
    taken(&store, CUT, &[incoming], &[b"!"]);
    assert!(store.session_sequence_floor(SESSION).unwrap() < upload.claim.last_seq);
    store.accept_hub_takeover(CUT).unwrap();
    assert!(store.completed_tail_uploads(SESSION).unwrap().is_empty());
    assert_eq!(joined_page(&store, 4..5).unwrap().bytes, b"!");

    drop(store);
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    assert_eq!(append(&store, STREAM, 5, b"+"), upload.claim.last_seq + 1);
}

#[test]
fn retired_held_range_stays_unreadable_through_the_earlier_accepted_cut() {
    let dir = TestStore::new("retired-held-receiver-read");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    queue(&store, CUT);
    taken(&store, CUT, &[item(0, STREAM, &[(1, 1)], b"a")], &[b"a"]);
    store.accept_hub_takeover(CUT).unwrap();
    let page = || store.read_hub_receiver_page(CUT, SESSION, STREAM, 0, 1);
    assert_eq!(page().unwrap().range.bytes, b"a");

    // The earlier transfer no longer accounts for this generation's full end.
    append(&store, STREAM, 1, b"b");
    replace_with_gap(&store, NEXT, false);
    store.release_hub_takeover(NEXT).unwrap();
    assert_conflict(page(), "cut_range_not_local");
    assert_eq!(active_holds(&store), [(STREAM.to_owned(), 2)]);

    // Confirm an in-flight container deletion without closing the earlier
    // receiver: releasing that cut would stop the read before it checks the hold.
    let token = [14; 16];
    pending_removal(&store, token);
    store.confirm_container_removal(SESSION, token).unwrap();
    assert!(active_holds(&store).is_empty());
    let retained = store
        .read_staging(|conn| {
            conn.query_row(
                "SELECT w.bytes FROM session_cut_generations g
                 JOIN session_held_ranges h USING(generation_id,session_ref)
                 JOIN session_generation_wal_records w USING(generation_id,session_ref)
                 WHERE g.cut_id=?1 AND g.session_ref=?2 AND h.stream=?3 AND h.retired=1 AND w.seq=1",
                params![CUT, SESSION, STREAM],
                |r| r.get::<_, Vec<u8>>(0),
            )
        })
        .unwrap();
    assert_eq!(
        retained,
        engram_core::session_index::encode_record_frame(STREAM, 0, b"a").unwrap()
    );
    assert_eq!(
        store.hub_takeover(CUT).unwrap().unwrap().phase,
        HubTakeoverPhase::Accepted
    );
    assert_conflict(page(), "cut_range_not_local");
}

#[test]
fn discarding_one_stream_retires_its_hold_but_keeps_the_sibling_held() {
    let dir = TestStore::new("discard-keeps-sibling-hold");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    append(&store, STREAM, 0, b"a");
    append(&store, SIBLING, 0, b"bc");
    replace_with_gap(&store, CUT, true);
    assert_eq!(
        active_holds(&store),
        [(STREAM.to_owned(), 1), (SIBLING.to_owned(), 2)]
    );
    store.release_hub_takeover(CUT).unwrap();

    assert_eq!(
        store
            .discard_session_stream(SESSION, STREAM, false, false)
            .unwrap(),
        5
    );
    assert_eq!(
        store
            .session_stream_read_floor(SESSION, STREAM)
            .unwrap()
            .unwrap()
            .0,
        5
    );
    assert_eq!(
        store
            .session_stream_read_floor(SESSION, SIBLING)
            .unwrap()
            .unwrap()
            .0,
        4
    );
    assert_eq!(
        store.read_session_wal(SESSION, 4, 4).unwrap(),
        engram_core::session_index::encode_record_frame(SIBLING, 4, b"?").unwrap()
    );
    assert_eq!(active_holds(&store), [(SIBLING.to_owned(), 2)]);
}

#[test]
fn held_source_reads_require_an_open_cut_with_the_frozen_stream_and_floor() {
    for archive in [false, true] {
        let dir = TestStore::new("held-source-authorization");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        assert_eq!(append(&store, STREAM, 0, b"a"), 1);
        let mut end = RunningSha256::new();
        end.update(b"a");
        let item = CutItem {
            session_ref: SESSION,
            stream: STREAM.into(),
            end_offset: 1,
            digest: end.clone().finish(),
        };
        let row = seal_source(&store, NEXT, &item, archive);
        // A normal seal names every current stream and fences new appends.
        // Seed an unlisted sibling to exercise authorization at the frame read.
        seed(&store, 2, SIBLING, 0, Some(b"b"), Some(b"b"));
        stored_end(&store, SIBLING, 1);
        replace_with_gap(&store, CUT, true);
        store.release_hub_takeover(CUT).unwrap();
        assert_eq!(
            active_holds(&store),
            [(STREAM.to_owned(), 1), (SIBLING.to_owned(), 1)]
        );

        let verified = store.verify_hub_source_range(&row, &item).unwrap().unwrap();
        let frame = HubFrameRange {
            cut_id: NEXT,
            floor: verified.floor,
            chaining: verified.chaining,
            tail: &verified.tail,
            records: &verified.records,
        };
        let read = |stream, frame, span| {
            store.read_hub_source_frame(SESSION, stream, frame, span, |_| {
                panic!("the held records are still local")
            })
        };
        assert_eq!(read(STREAM, frame, 0..1).unwrap(), b"a");

        // An empty frame at the correct end still needs the exact frozen floor.
        let wrong_floor = HubFrameRange {
            floor: 1,
            chaining: end.chaining_value(),
            tail: end.tail(),
            records: &[],
            ..frame
        };
        assert!(matches!(
            read(STREAM, wrong_floor, 1..1),
            Err(HubSourceReadError::Gone)
        ));

        // The sibling has a real record and the same extent, but was not frozen.
        let sibling = HubFrameRange {
            records: &[(2, 1)],
            ..frame
        };
        let Err(HubSourceReadError::Store(error)) = read(SIBLING, sibling, 0..1) else {
            panic!("the held sibling must be refused");
        };
        assert_conflict::<()>(Err(error), "cut_range_not_local");

        if archive {
            assert!(store.finish_archive_write(NEXT, 1, [9; 32]).unwrap());
        } else {
            let aborted = store.abort_hub_source(NEXT, false).unwrap();
            assert!(matches!(aborted, CutOutcome::Row(row) if row.abort_requested));
        }
        // A caller may still have the row and range returned before closure.
        assert!(store
            .verify_hub_source_range(&row, &item)
            .unwrap()
            .is_none());
        assert!(matches!(
            read(STREAM, frame, 0..0),
            Err(HubSourceReadError::Gone)
        ));
    }
}

fn replace_with_gap(store: &EngramStore, id: [u8; 16], sibling: bool) {
    queue(store, id);
    let stream = shortened(STREAM, b"wxyz", b"!", &[(3, 5)]);
    if sibling {
        let sibling = HubImportItem {
            index: 1,
            ..shortened(SIBLING, b"lmno", b"?", &[(4, 5)])
        };
        taken(store, id, &[stream, sibling], &[b"!", b"?"]);
    } else {
        taken(store, id, &[stream], &[b"!"]);
    }
    store.accept_hub_takeover(id).unwrap();
}

fn active_holds(store: &EngramStore) -> Vec<(String, u64)> {
    store
        .read_staging(|conn| {
            let mut query = conn.prepare(
                "SELECT stream,payload_present_bytes FROM session_active_held_ranges
                 WHERE session_ref=?1 ORDER BY stream",
            )?;
            let rows = query.query_map([SESSION], |r| Ok((r.get(0)?, get_unsigned(r, 1)?)))?;
            rows.collect()
        })
        .unwrap()
}
