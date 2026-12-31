use super::*;
use crate::fragments::sources::{one_source_plan, take_payload_reads};

#[test]
fn fragment_list_reuses_digest_and_deep_pages_seek_to_the_same_number_of_records() {
    let dir = store_dir();
    let store = EngramStore::open(&descriptor_at(&dir)).unwrap();
    let starts: Vec<_> = (0..100).map(|i| i * 3).collect();
    store
        .bind_fragment(MODULE, STREAM, SESSION, "one", "{}", 0)
        .unwrap();
    store.with_conn_fenced(|conn| {
        conn.execute("INSERT INTO session_cuts(cut_id,data) VALUES(zeroblob(16),x'')", [])?;
        for (i,start) in starts.iter().copied().enumerate() {
            let raw = encode_record_frame(STREAM,start,b"abc").unwrap();
            conn.execute("INSERT INTO session_original_wal_records(session_ref,seq,bytes) VALUES(?1,?2,?3)", params![SESSION,i as i64+1,raw])?;
        }
        conn.execute("INSERT INTO session_held_ranges(generation_id,session_ref,stream,live_floor,arrived_end,
           missing_end,cut_id,reason,payload_present_from,payload_present_count,payload_present_bytes,held_since_ms)
           VALUES(0,?1,?2,0,300,333,zeroblob(16),'unproven_gap',0,100,300,1)", params![SESSION,STREAM])?;
        Ok(())
    }).unwrap();
    cloud(&store, 2, &starts);
    take_payload_reads();
    let parts = store.held_fragments(STREAM, None, 10).unwrap();
    let initial = take_payload_reads();
    assert_eq!(parts.len(), 2);
    assert_eq!(initial, 200);
    let listed_again = store.held_fragments(STREAM, None, 10).unwrap();
    let replay = take_payload_reads();
    assert_eq!(replay, 0);
    for (part, again) in parts.iter().zip(&listed_again) {
        assert_eq!((part.part, part.digest), (again.part, again.digest));
        let expected = match part.reason {
            HeldReason::UnprovenGap => b"abc",
            HeldReason::UnexplainedStartInCloud => b"xyz",
        };
        for start in [0, 49 * 3] {
            let page = store
                .read_fragment(
                    STREAM,
                    SESSION,
                    part.part,
                    deletion_key(MODULE, SESSION, "one"),
                    start,
                    3,
                )
                .unwrap();
            assert!(matches!(page, FragmentPage::Bytes { end: 300, bytes } if bytes == expected));
            assert_eq!(take_payload_reads(), 1);
        }
    }
    let plan = store
        .inner
        .with_read_snapshot(|conn| one_source_plan(conn, STREAM, SESSION, parts[0].part))
        .unwrap();
    assert!(
        plan.iter()
            .any(|line| line.contains("SEARCH p") && line.contains("part=?")),
        "{plan:?}"
    );
    assert!(
        plan.iter().any(|line| line.contains("SEARCH")
            && line.contains("session_unexplained_fragment_part (fragment_part=?)")),
        "{plan:?}"
    );
    assert!(plan.iter().all(|line| !line.contains("SCAN")), "{plan:?}");
    eprintln!("two 100-record parts: first list {initial} payload records, repeat {replay}, pages 1 and 50 each 1 per source; {plan:?}");
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn trim_and_verified_return_invalidate_cached_bounds_and_drop_clears_locators() {
    let dir = store_dir();
    let store = EngramStore::open(&descriptor_at(&dir)).unwrap();
    store
        .bind_fragment(MODULE, STREAM, SESSION, "one", "{}", 0)
        .unwrap();
    moved(&store, Some(3));
    cloud(&store, 4, &[0, 3]);
    let all = store.held_fragments(STREAM, None, 10).unwrap();
    let moved = all
        .iter()
        .find(|row| matches!(row.reason, HeldReason::UnprovenGap))
        .unwrap();
    let cloud = all
        .iter()
        .find(|row| matches!(row.reason, HeldReason::UnexplainedStartInCloud))
        .unwrap();
    let key = deletion_key(MODULE, SESSION, "one");
    store
        .with_conn_fenced(|conn| {
            let restored = encode_record_frame(STREAM, 3, b"xyz").unwrap();
            crate::hub_cuts::held::retire_restored_record(conn, SESSION, STREAM, 6, &restored)?;
            Ok(())
        })
        .unwrap();
    assert!(
        matches!(store.read_fragment(STREAM,SESSION,cloud.part,key,0,100).unwrap(),FragmentPage::Bytes {end:3,bytes} if bytes==b"xyz")
    );
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO session_module_trims(session_ref,stream,floor,sha_chaining,sha_tail)
           VALUES(?1,?2,3,zeroblob(32),x'616263')",
                params![SESSION, STREAM],
            )?;
            assert_eq!(
                conn.query_row(
                    "SELECT count(*) FROM session_fragment_move_records WHERE part=?1",
                    [moved.part],
                    |row| row.get::<_, i64>(0)
                )?,
                0
            );
            Ok(())
        })
        .unwrap();
    assert!(matches!(
        store
            .read_fragment(STREAM, SESSION, moved.part, key, 0, 100)
            .unwrap(),
        FragmentPage::OutOfRange { end: 6 }
    ));
    assert!(
        matches!(store.read_fragment(STREAM,SESSION,moved.part,key,3,100).unwrap(),FragmentPage::Bytes {end:6,bytes} if bytes==b"def")
    );
    assert!(store.drop_fragment(STREAM, SESSION, moved.part).unwrap());
    store
        .with_conn_fenced(|conn| {
            for table in ["session_fragment_parts", "session_fragment_move_records"] {
                assert_eq!(
                    conn.query_row(
                        &format!("SELECT count(*) FROM {table} WHERE part=?1"),
                        [moved.part],
                        |row| row.get::<_, i64>(0)
                    )?,
                    0
                );
            }
            Ok(())
        })
        .unwrap();
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}
