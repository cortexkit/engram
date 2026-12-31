use super::*;

pub(super) const SIBLING: &str = "reserved:sibling";
const THIRD: [u8; 16] = [22; 16];

pub(super) fn append(store: &EngramStore, stream: &str, at: u64, payload: &[u8]) -> u64 {
    let reply = store
        .append_session_local_record(SESSION, stream, at, payload.len() as u64, |_| {
            engram_core::session_index::encode_record_frame(stream, at, payload)
                .map_err(|e| e.to_string())
        })
        .unwrap();
    let DoorAppend::Record(SessionRecordAppend::Appended { seq, .. }) = reply else {
        panic!("expected a new record: {reply:?}");
    };
    seq
}

#[test]
fn accepted_receiver_cannot_read_a_later_held_stream_but_its_manifest_stays() {
    let dir = TestStore::new("held-accepted-visibility");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    queue(&store, CUT);
    let items = [
        item(0, STREAM, &[(1, 1)], b"a"),
        item(1, SIBLING, &[(2, 1)], b"b"),
    ];
    taken(&store, CUT, &items, &[b"a", b"b"]);
    store.accept_hub_takeover(CUT).unwrap();
    let before = store.hub_receiver_manifest(CUT).unwrap().items;
    // The earlier accepted cut cannot prove retirement after another record arrives.
    append(&store, STREAM, 1, b"c");
    queue(&store, NEXT);
    let incoming = [
        shortened(STREAM, b"wxyz", b"!", &[(3, 5)]),
        item(1, SIBLING, &[(2, 1)], b"b"),
    ];
    taken(&store, NEXT, &incoming, &[b"!", b"b"]);
    store.accept_hub_takeover(NEXT).unwrap();
    drop(store);
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    for (from, size) in [(0, 1), (0, 0), (1, 0)] {
        assert_conflict(
            store.read_hub_receiver_page(CUT, SESSION, STREAM, from, size),
            "cut_range_not_local",
        );
    }
    assert_eq!(store.hub_receiver_manifest(CUT).unwrap().items, before);
    assert_eq!(
        store
            .read_hub_receiver_page(CUT, SESSION, SIBLING, 0, 1)
            .unwrap()
            .range
            .bytes,
        b"b"
    );
    assert_eq!(
        store
            .read_hub_receiver_page(NEXT, SESSION, STREAM, 4, 1)
            .unwrap()
            .range
            .bytes,
        b"!"
    );
    assert!(store.read_held_session_wal(SESSION, 1).unwrap().is_none());
}

#[test]
fn a_hold_does_not_make_an_already_unavailable_manifest_readable() {
    let dir = TestStore::new("held-floor-past-cut-end");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    queue(&store, CUT);
    taken(&store, CUT, &[item(0, STREAM, &[(1, 1)], b"a")], &[b"a"]);
    store.accept_hub_takeover(CUT).unwrap();
    assert_eq!(store.hub_receiver_manifest(CUT).unwrap().items[0].1, 0);
    append(&store, STREAM, 1, b"b");
    store
        .with_conn_fenced(|conn| {
            retention::write_confirmed_state(
                conn,
                SESSION,
                &retention::SessionConfirmedState {
                    last_seq: 201,
                    streams: vec![engram_core::commit::SessionStream {
                        label: STREAM.into(),
                        floor: 2,
                        end: 2,
                        sha_chaining: RunningSha256::new().chaining_value(),
                        sha_tail: b"ab".to_vec(),
                    }],
                    reservations: vec![],
                },
            )
        })
        .unwrap();
    assert_conflict(store.hub_receiver_manifest(CUT), "unavailable");
    append(&store, STREAM, 2, b"c");
    queue(&store, NEXT);
    taken(
        &store,
        NEXT,
        &[shortened(STREAM, b"wxyz", b"!", &[(3, 5)])],
        &[b"!"],
    );
    store.accept_hub_takeover(NEXT).unwrap();
    assert_conflict(store.hub_receiver_manifest(CUT), "unavailable");
    assert_conflict(
        store.read_hub_receiver_page(CUT, SESSION, STREAM, 1, 0),
        "cut_range_not_local",
    );
}

#[test]
fn discard_waiting_and_lifecycle_keep_holds_but_ordinary_discard_retires_them() {
    let dir = TestStore::new("discard-held-range");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    append(&store, STREAM, 0, b"old copy");
    queue(&store, CUT);
    taken(
        &store,
        CUT,
        &[shortened(STREAM, b"separate branch", b"!", &[(3, 16)])],
        &[b"!"],
    );
    store.accept_hub_takeover(CUT).unwrap();
    store.release_hub_takeover(CUT).unwrap();
    assert_eq!(
        store
            .discard_waiting_session_stream(SESSION, STREAM, false, false)
            .unwrap(),
        16
    );
    store.wipe_backup_plane().unwrap();
    store.clear_for_unenroll().unwrap();
    store
        .put_pending_purge(crate::PendingPurge {
            account_id: [7; 16],
        })
        .unwrap();
    store.complete_pending_purge([7; 16]).unwrap();
    drop(store);
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let active = || {
        store
            .read_staging(|conn| count_rows(conn, "session_active_held_ranges"))
            .unwrap()
    };
    assert_eq!(active(), 1);
    assert_eq!(
        store
            .discard_session_stream(SESSION, "reserved:unknown", false, false)
            .unwrap(),
        0
    );
    assert_eq!(active(), 1);
    queue(&store, THIRD);
    let later = shortened(STREAM, b"separate branch!", b"", &[]);
    install(&store, THIRD, std::slice::from_ref(&later));
    let discard = || store.discard_session_stream(SESSION, STREAM, false, false);
    assert_conflict(discard(), "trim_cut_reserved");
    assert!(attempt(&store, THIRD, &later, b"").unwrap());
    store.finish_hub_takeover_parts(THIRD).unwrap();
    assert_conflict(discard(), "trim_cut_reserved");
    store.abort_hub_takeover(THIRD).unwrap();
    assert_eq!(active(), 1);
    assert_eq!(discard().unwrap(), 16);
    assert_eq!(active(), 0);
    store.read_staging(|conn| {
        assert!(conn.query_row(
            "SELECT retired=1 AND arrived_digest IS NULL AND payload_present_from IS NULL AND payload_present_count IS NULL AND payload_present_bytes IS NULL
             FROM session_held_ranges WHERE session_ref=?1 AND stream=?2", params![SESSION, STREAM], |r| r.get::<_, bool>(0),
        )?);
        Ok(())
    }).unwrap();
}

#[test]
fn discard_waiting_discards_a_joined_prefix_only_at_the_unchanged_end() {
    for appended in [false, true] {
        let dir = TestStore::new("discard-joined-prefix");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        let prefix = [b'p'; 60];
        let suffix = [b's'; 90];
        append(&store, STREAM, 0, &prefix);
        queue(&store, CUT);
        taken(
            &store,
            CUT,
            &[shortened(STREAM, &prefix, &suffix, &[(2, 150)])],
            &[&suffix],
        );
        store.accept_hub_takeover(CUT).unwrap();
        assert_eq!(joined_page(&store, 0..150).unwrap().bytes.len(), 150);
        store.release_hub_takeover(CUT).unwrap();
        if appended {
            append(&store, STREAM, 150, b"a");
        }
        let result = store.discard_waiting_session_stream(SESSION, STREAM, false, false);
        if appended {
            assert_conflict(result, "not_waiting");
        } else {
            assert_eq!(result.unwrap(), 150);
        }
        assert_eq!(
            store
                .session_stream_read_floor(SESSION, STREAM)
                .unwrap()
                .map_or(0, |f| f.0),
            if appended { 0 } else { 150 }
        );
    }
}

#[test]
fn a_later_hold_keeps_an_index_only_hold_and_removal_retires_both() {
    let dir = TestStore::new("multiple-held-ranges");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    seed(&store, 1, STREAM, 0, None, Some(b"a"));
    stored_end(&store, STREAM, 1);
    queue(&store, CUT);
    taken(
        &store,
        CUT,
        &[shortened(STREAM, b"wxyz", b"+", &[(3, 5)])],
        &[b"+"],
    );
    let before_accept = crate::hub_cuts::held::wall_now_ms();
    store.accept_hub_takeover(CUT).unwrap();
    let after_accept = crate::hub_cuts::held::wall_now_ms();
    store.release_hub_takeover(CUT).unwrap();
    append(&store, STREAM, 5, b"!");
    queue(&store, NEXT);
    taken(
        &store,
        NEXT,
        &[shortened(STREAM, b"elsewhere", b"?", &[(4, 10)])],
        &[b"?"],
    );
    store.accept_hub_takeover(NEXT).unwrap();
    store.release_hub_takeover(NEXT).unwrap();
    assert_eq!(
        store
            .discard_waiting_session_stream(SESSION, STREAM, false, false)
            .unwrap(),
        10
    );
    store.read_staging(|conn| {
        assert_eq!(count_rows(conn, "session_active_held_ranges")?, 2);
        let held_since: i64 = conn.query_row(
            "SELECT held_since_ms FROM session_active_held_ranges WHERE session_ref=?1 AND cut_id=?2",
            params![SESSION, CUT], |r| r.get(0),
        )?;
        assert!((before_accept..=after_accept).contains(&held_since));
        let expected = (0, 1, 1, 0, 0);
        let actual: (i64, i64, i64, i64, i64) = conn.query_row(
            "SELECT live_floor,arrived_end,payload_present_from,payload_present_count,payload_present_bytes
             FROM session_active_held_ranges WHERE session_ref=?1 AND cut_id=?2",
            params![SESSION, CUT], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        assert_eq!(actual, expected);
        Ok(())
    }).unwrap();
    let token = [14; 16];
    pending_removal(&store, token);
    store.confirm_container_removal(SESSION, [15; 16]).unwrap();
    assert_eq!(
        store
            .read_staging(|conn| count_rows(conn, "session_active_held_ranges"))
            .unwrap(),
        2
    );
    store.confirm_container_removal(SESSION, token).unwrap();
    assert_eq!(
        store
            .read_staging(|conn| count_rows(conn, "session_active_held_ranges"))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .read_staging(|conn| count_rows(conn, "session_held_ranges"))
            .unwrap(),
        2
    );
}

pub(super) fn pending_removal(store: &EngramStore, token: [u8; 16]) {
    store.with_conn_fenced(|conn| {
        // Model a container back under ordinary cloud authority with a deletion
        // already in flight, so the removal reply must match the pending token.
        conn.execute("DELETE FROM session_container_records WHERE session_ref=?1", [SESSION])?;
        conn.execute(
            "INSERT INTO session_container_removals(session_ref,pending,token_object_id,floors) VALUES(?1,1,?2,'{}')",
            params![SESSION, token],
        )?;
        Ok(())
    }).unwrap();
}
