use super::*;

mod cleanup;
mod cloud_clear;
mod comparison;
mod deletion;
mod handoff;
mod held;
mod held_guards;
mod rollback;
mod sqlite;

const ARCHIVE: [u8; 16] = [12; 16];
const OTHER: [u8; 16] = [7; 16];

fn queue_restore(store: &EngramStore, id: [u8; 16]) -> crate::archives::ArchiveRestoreLink {
    store
        .add_archive_record(&crate::archives::ArchiveRecord {
            archive_id: ARCHIVE,
            size: 1,
            sha256: [8; 32],
            created_at: 1,
            protection: "account_keys".into(),
            spent: false,
        })
        .unwrap();
    let link = crate::archives::ArchiveRestoreLink {
        archive_id: ARCHIVE,
        ticket_fingerprint: None,
        agent_id: "agent".into(),
        participants_json: "[]".into(),
    };
    store
        .start_archive_restore_in_mode(id, [6; 16], &link, [8; 32], ReceiverMode::Staged)
        .unwrap();
    link
}

pub(super) fn taken(
    store: &EngramStore,
    id: [u8; 16],
    items: &[HubImportItem<'_>],
    payloads: &[&[u8]],
) {
    assert_eq!(items.len(), payloads.len());
    install(store, id, items);
    for (item, payload) in items.iter().zip(payloads) {
        assert!(store
            .import_hub_takeover_stream_with_progress(
                id,
                item,
                None,
                MIB + 128,
                || Ok(*payload),
                || {}
            )
            .unwrap());
    }
    store.finish_hub_takeover_parts(id).unwrap();
    assert_eq!(
        store.hub_takeover(id).unwrap().unwrap().phase,
        HubTakeoverPhase::Taken
    );
}

fn spent(store: &EngramStore) -> bool {
    store.archive_record(ARCHIVE).unwrap().unwrap().spent
}

fn latch(conn: &rusqlite::Connection, session: [u8; 16], cut: [u8; 16]) -> rusqlite::Result<()> {
    for table in ["session_handed_off", "session_hub_latches"] {
        conn.execute(
            &format!("INSERT INTO {table}(session_ref,cut_id) VALUES(?1,?2)"),
            params![session, cut],
        )?;
    }
    Ok(())
}

#[test]
fn an_in_place_job_can_receive_a_chat_that_was_already_received_staged() {
    receive_a_switched_chat_again(true);
}

#[test]
fn a_new_staged_job_can_receive_a_chat_that_was_already_received_staged() {
    receive_a_switched_chat_again(false);
}

fn receive_a_switched_chat_again(legacy_job: bool) {
    let dir = TestStore::new(if legacy_job {
        "staged-receive-again-legacy"
    } else {
        "staged-receive-again-new"
    });
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let request = HubTakeoverRequest {
        author: [1; 16],
        manifest_sha256: [2; 32],
        sealed_key: vec![3; 81],
    };
    store.start_hub_takeover(CUT, &request, [6; 16]).unwrap();
    assert_eq!(
        store
            .read_staging(|conn| ReceiverMode::for_cut(conn, CUT))
            .unwrap(),
        ReceiverMode::Staged
    );
    if legacy_job {
        queue_mode(&store, NEXT, ReceiverMode::InPlace);
    }
    taken(&store, CUT, &[item(0, STREAM, &[(1, 1)], b"a")], &[b"a"]);
    store.accept_hub_takeover(CUT).unwrap();
    store.release_hub_takeover(CUT).unwrap();

    if !legacy_job {
        store.start_hub_takeover(NEXT, &request, [6; 16]).unwrap();
        assert_eq!(
            store
                .read_staging(|conn| ReceiverMode::for_cut(conn, NEXT))
                .unwrap(),
            ReceiverMode::Staged
        );
    }
    taken(
        &store,
        NEXT,
        &[item(0, STREAM, &[(1, 1), (2, 2)], b"ab")],
        &[b"ab"],
    );
    store.accept_hub_takeover(NEXT).unwrap();
    store.release_hub_takeover(NEXT).unwrap();
    let mut expected = engram_core::session_index::encode_record_frame(STREAM, 0, b"a").unwrap();
    expected.extend(engram_core::session_index::encode_record_frame(STREAM, 1, b"b").unwrap());
    assert_eq!(store.read_session_wal(SESSION, 1, 2).unwrap(), expected);
}

#[test]
fn staged_accept_rolls_back_every_session_when_spending_the_archive_fails() {
    let dir = TestStore::new("staged-atomic-restore");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    queue_restore(&store, CUT);
    queue(&store, NEXT);
    store
        .with_conn_fenced(|conn| latch(conn, SESSION, NEXT))
        .unwrap();
    let mut second = item(1, STREAM, &[(2, 1)], b"b");
    second.session_ref = OTHER;
    taken(
        &store,
        CUT,
        &[item(0, STREAM, &[(1, 1)], b"a"), second],
        &[b"a", b"b"],
    );
    store
        .with_conn_fenced(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER refuse_spend BEFORE UPDATE OF spent ON session_archive_records
         BEGIN SELECT RAISE(ABORT,'cannot spend test archive'); END;",
            )
        })
        .unwrap();
    assert!(store
        .accept_hub_takeover(CUT)
        .unwrap_err()
        .to_string()
        .contains("cannot spend test archive"));
    assert!(!spent(&store));
    assert!(store.locally_held_containers().unwrap().is_empty());
    assert_eq!(
        store.hub_takeover(CUT).unwrap().unwrap().phase,
        HubTakeoverPhase::Taken
    );
    assert_eq!(
        store
            .read_staging(|conn| count_rows(conn, "session_live_generations"))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .read_staging(|conn| count_rows(conn, "session_container_records"))
            .unwrap(),
        0
    );
    for session in [SESSION, OTHER] {
        assert_eq!(store.session_wal_watermark(session).unwrap(), 0);
        assert_eq!(store.session_cut_fence(session).unwrap().unwrap().0, CUT);
    }
    store
        .with_conn_fenced(|conn| conn.execute_batch("DROP TRIGGER refuse_spend"))
        .unwrap();
    assert_eq!(store.accept_hub_takeover(CUT).unwrap(), [SESSION]);
    assert!(spent(&store));
    assert_eq!(store.locally_held_containers().unwrap(), [SESSION, OTHER]);
    assert_eq!(
        store
            .read_staging(|conn| count_rows(conn, "session_container_records"))
            .unwrap(),
        2
    );
    for (session, payload) in [(SESSION, b"a"), (OTHER, b"b")] {
        let frame = engram_core::session_index::encode_record_frame(STREAM, 0, payload).unwrap();
        let seq = if session == SESSION { 1 } else { 2 };
        assert_eq!(store.read_session_wal(session, seq, seq).unwrap(), frame);
        assert_eq!(store.session_wal_watermark(session).unwrap(), 200);
        assert!(store.session_cut_fence(session).unwrap().is_none());
    }
    store
        .with_conn_fenced(|conn| {
            latch(conn, SESSION, NEXT)?;
            conn.execute(
                "UPDATE session_container_records SET state='set_aside' WHERE session_ref=?1",
                [SESSION],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(store.accept_hub_takeover(CUT).unwrap(), [SESSION]);
    assert_eq!(
        store.session_cut_fence(SESSION).unwrap(),
        Some((NEXT, true))
    );
    assert_eq!(
        store
            .read_staging(|conn| conn.query_row(
                "SELECT state FROM session_container_records WHERE session_ref=?1",
                [SESSION],
                |r| r.get::<_, String>(0)
            ))
            .unwrap(),
        "set_aside"
    );
}

fn count_rows(conn: &rusqlite::Connection, table: &str) -> rusqlite::Result<u64> {
    conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| {
        get_unsigned(r, 0)
    })
}

#[test]
fn staged_accept_holds_the_replaced_range_at_the_clear_floor_and_preserves_sequence() {
    let dir = TestStore::new("staged-accept-held");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    seed(&store, 40, STREAM, 0, Some(b"a"), Some(b"a"));
    seed(&store, 300, STREAM, 1, None, Some(b"ab"));
    seed(&store, 401, STREAM, 2, Some(b"c"), None);
    queue(&store, CUT);
    let incoming = shortened(STREAM, b"wxyz", b"!", &[(300, 5)]);
    let incoming = HubImportItem {
        seq_head: 301,
        ..incoming
    };
    taken(&store, CUT, &[incoming], &[b"!"]);
    store.clear_for_unenroll().unwrap();
    store.accept_hub_takeover(CUT).unwrap();
    assert_eq!(joined_page(&store, 4..5).unwrap().bytes, b"!");
    assert_eq!(
        store
            .read_staging(|conn| lost::lost_through(conn, SESSION, STREAM))
            .unwrap(),
        None
    );
    store
        .read_staging(|conn| {
            conn.query_row(
                "SELECT generation_id,live_floor,arrived_end,arrived_digest,missing_end,cut_id,
             payload_present_from,payload_present_count,payload_present_bytes
         FROM session_held_ranges WHERE session_ref=?1 AND stream=?2",
                params![SESSION, STREAM],
                |r| {
                    let mut end = RunningSha256::new();
                    end.update(b"abc");
                    assert_eq!(r.get::<_, i64>(0)?, 0);
                    assert_eq!(r.get::<_, i64>(1)?, 2);
                    assert_eq!(r.get::<_, i64>(2)?, 3);
                    assert_eq!(r.get::<_, Vec<u8>>(3)?, end.finish());
                    assert_eq!(r.get::<_, i64>(4)?, 4);
                    assert_eq!(r.get::<_, Vec<u8>>(5)?, CUT);
                    assert_eq!(
                        (
                            r.get::<_, i64>(6)?,
                            r.get::<_, i64>(7)?,
                            r.get::<_, i64>(8)?
                        ),
                        (2, 1, 1)
                    );
                    Ok(())
                },
            )
        })
        .unwrap();
    let next = store
        .append_session_local_record(SESSION, STREAM, 5, 1, |_| {
            engram_core::session_index::encode_record_frame(STREAM, 5, b"+")
                .map_err(|e| e.to_string())
        })
        .unwrap();
    assert!(matches!(
        next,
        DoorAppend::Record(SessionRecordAppend::Appended { seq: 402, .. })
    ));
}

#[test]
fn staged_accept_and_abort_leave_a_separate_source_handoff_unchanged() {
    let source_dir = TestStore::new("staged-synthetic-source");
    let source = EngramStore::open(&source_dir.descriptor()).unwrap();
    let incoming = item(0, STREAM, &[(1, 1)], b"a");
    let frame = engram_core::session_index::encode_record_frame(STREAM, 0, b"a").unwrap();
    source
        .append_session_local_record(SESSION, STREAM, 0, 1, |_| Ok(frame.clone()))
        .unwrap();
    let source_item = CutItem {
        session_ref: SESSION,
        stream: STREAM.into(),
        end_offset: 1,
        digest: incoming.digest,
    };
    let sealed = source
        .seal_hub_session_cut(CUT, &[source_item], [1; 16], [6; 16])
        .unwrap();
    assert!(matches!(sealed.outcome, CutOutcome::Row(_)));
    source
        .with_conn_fenced(|conn| {
            // The receive fixture supplies the bytes instead of using a live hub.
            let mut row = cut_load(conn, CUT)?.unwrap();
            row.state = CutState::Published;
            cut_save(conn, &row)
        })
        .unwrap();
    assert!(matches!(
        source.start_hub_source_handoff(CUT, false).unwrap(),
        CutOutcome::Row(_)
    ));
    let snapshot = || {
        source
            .read_staging(|conn| {
                [
                    "session_cuts",
                    "session_handed_off",
                    "session_hub_latches",
                    "session_hub_handoff_progress",
                    "session_cut_containers",
                ]
                .into_iter()
                .map(|table| crate::tests::table_rows(conn, table))
                .collect::<rusqlite::Result<Vec<_>>>()
            })
            .unwrap()
    };
    let before = snapshot();
    for accept in [false, true] {
        let receiver_dir = TestStore::new("staged-synthetic-receiver");
        let receiver = EngramStore::open(&receiver_dir.descriptor()).unwrap();
        queue(&receiver, CUT);
        taken(&receiver, CUT, std::slice::from_ref(&incoming), &[b"a"]);
        if accept {
            receiver.accept_hub_takeover(CUT).unwrap();
            assert_eq!(receiver.read_session_wal(SESSION, 1, 1).unwrap(), frame);
        } else {
            receiver.abort_hub_takeover(CUT).unwrap();
            assert_eq!(receiver.session_wal_watermark(SESSION).unwrap(), 0);
        }
        assert_eq!(before, snapshot());
        assert_eq!(
            source.session_cut_fence(SESSION).unwrap(),
            Some((CUT, true))
        );
    }
}

#[test]
fn staged_accept_and_abort_have_one_winner() {
    let dir = TestStore::new("staged-accept-abort-race");
    let first = EngramStore::open(&dir.descriptor()).unwrap();
    queue(&first, CUT);
    taken(&first, CUT, &[item(0, STREAM, &[(1, 1)], b"a")], &[b"a"]);
    let gate = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let accept = scope.spawn(|| {
            gate.wait();
            first.accept_hub_takeover(CUT)
        });
        gate.wait();
        let abort = first.abort_hub_takeover(CUT);
        let accept = accept.join().unwrap();
        if abort.is_ok() {
            assert_conflict(accept, "cut_takeover_closed");
            assert_eq!(first.session_wal_watermark(SESSION).unwrap(), 0);
        } else {
            accept.unwrap();
            assert_conflict(abort, "cut_takeover_closed");
            assert_eq!(first.session_wal_watermark(SESSION).unwrap(), 200);
        }
    });
}

#[test]
fn staged_abort_grants_each_owed_authority_after_restart() {
    for (event, wipe) in [
        ("lease_drop", false),
        ("lease_drop", true),
        ("unfinished_removal", false),
        ("missing_copy", false),
        ("handed_off", false),
        ("handed_off", true),
        ("cloud_latch", false),
        ("cloud_latch", true),
    ] {
        let dir = TestStore::new("staged-authority-owed");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        if matches!(event, "lease_drop" | "handed_off" | "cloud_latch") {
            rollback::old_lease(&store, SESSION);
        }
        queue(&store, CUT);
        queue(&store, NEXT);
        store.with_conn_fenced(|conn| {
            match event {
                "unfinished_removal" => {
                    conn.execute("INSERT INTO session_container_removals(session_ref,pending,token_object_id,floors) VALUES (?1,1,zeroblob(16),'{}')", [SESSION])?;
                }
                "missing_copy" => {
                    conn.execute("INSERT INTO session_confirmed_state(session_ref,data) VALUES (?1,?2)", params![SESSION, br#"{"last_seq":0,"streams":[],"reservations":[]}"#.as_slice()])?;
                }
                "handed_off" => latch(conn, SESSION, NEXT)?,
                "cloud_latch" => {
                    conn.execute("DELETE FROM session_staged_takeover_jobs WHERE cut_id=?1", [NEXT])?;
                    conn.execute("UPDATE session_cuts SET route='cloud' WHERE cut_id=?1", [NEXT])?;
                    conn.execute("INSERT INTO session_handed_off(session_ref,cut_id) VALUES(?1,?2)", params![SESSION, NEXT])?;
                }
                _ => {}
            }
            Ok(())
        }).unwrap();
        install(&store, CUT, &[item(0, STREAM, &[], &[])]);
        if event == "missing_copy" {
            let record = store.session_cloud_record(SESSION).unwrap();
            assert_eq!(store.forget_missing_cloud_copy(&record).unwrap(), Some(0));
        } else if wipe {
            store.wipe_backup_plane().unwrap();
        } else {
            store.clear_for_unenroll().unwrap();
        }
        assert!(store.locally_held_containers().unwrap().is_empty());
        let owed = store
            .read_staging(|conn| {
                conn.query_row(
                    "SELECT authority_owed FROM session_staged_live_revisions WHERE session_ref=?1",
                    [SESSION],
                    |r| r.get::<_, bool>(0),
                )
            })
            .unwrap();
        assert_eq!(
            owed,
            !matches!(event, "handed_off" | "cloud_latch"),
            "{event}"
        );
        drop(store);
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        store.abort_hub_takeover(CUT).unwrap();
        assert_eq!(
            store.locally_held_containers().unwrap().contains(&SESSION),
            owed,
            "{event}"
        );
        assert!(store.lease_states().unwrap().is_empty());
        assert_eq!(
            store.session_cut_fence(SESSION).unwrap(),
            (event == "handed_off").then_some((NEXT, true))
        );
    }
}

#[test]
fn staged_accept_distinguishes_benign_baseline_changes_from_conflicts() {
    for (change, benign) in [
        ("sequence_floor", true),
        ("same_signed_floor", true),
        ("lower_end_to_arrived", true),
        ("remove_empty_stream", true),
        ("signed_floor_moves", false),
        ("new_stream", false),
        ("remove_nonempty_stream", false),
        ("lower_end_below_arrived", false),
        ("new_record", false),
    ] {
        let dir = TestStore::new("staged-baseline-accept");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        seed(&store, 1, STREAM, 0, Some(b"ab"), Some(b"ab"));
        stored_end(
            &store,
            STREAM,
            if change == "same_signed_floor" || change == "signed_floor_moves" {
                2
            } else {
                4
            },
        );
        stored_end(&store, "reserved:empty", 0);
        queue_restore(&store, CUT);
        store.with_conn_fenced(|conn| {
            conn.execute("INSERT INTO session_trim_requests(session_ref,stream,requested_floor) VALUES(?1,?2,3)", params![SESSION, STREAM])?;
            Ok(())
        }).unwrap();
        taken(
            &store,
            CUT,
            &[item(0, STREAM, &[(1, 2), (2, 4)], b"abcd")],
            &[b"abcd"],
        );
        store.with_conn_fenced(|conn| {
            let names = crate::test_history_tables();
            match change {
                "sequence_floor" => raise_sequence_floor(conn, SESSION, 350)?,
                "same_signed_floor" | "signed_floor_moves" => {
                    let mut state = RunningSha256::new();
                    if change == "signed_floor_moves" { state.update(b"ab"); }
                    retention::write_confirmed_state(conn, SESSION, &retention::SessionConfirmedState {
                        last_seq: 1, streams: vec![engram_core::commit::SessionStream {
                            label: STREAM.into(), floor: state.len(), sha_chaining: state.chaining_value(), sha_tail: state.tail().to_vec(), end: 2,
                        }], reservations: Vec::new(),
                    })?;
                }
                "remove_nonempty_stream" | "remove_empty_stream" => {
                    let stream = if change == "remove_empty_stream" { "reserved:empty" } else { STREAM };
                    conn.execute(&format!("DELETE FROM {} WHERE session_ref=?1 AND stream=?2", names.offsets), params![SESSION, stream])?;
                }
                "new_stream" => {
                    conn.execute(&format!("INSERT INTO {} (session_ref,stream,end_offset) VALUES(?1,'reserved:odd',1)", names.offsets), [SESSION])?;
                }
                "new_record" => {
                    let frame = engram_core::session_index::encode_record_frame(STREAM, 2, b"ignored").unwrap();
                    conn.execute(&format!("INSERT INTO {} (session_ref,seq,bytes) VALUES(?1,3,?2)", names.records), params![SESSION, frame])?;
                }
                _ => {
                    let end = if change == "lower_end_to_arrived" { 2 } else { 1 };
                    conn.execute(&format!("UPDATE {} SET end_offset=?3 WHERE session_ref=?1 AND stream=?2", names.offsets), params![SESSION, STREAM, end])?;
                }
            }
            Ok(())
        }).unwrap();
        drop(store);
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        let trim = || {
            store.read_staging(|conn| conn.query_row(
            "SELECT requested_floor FROM session_trim_requests WHERE session_ref=?1 AND stream=?2", params![SESSION, STREAM], |r| r.get::<_, i64>(0),
        )).unwrap()
        };
        let before = trim();
        if benign {
            store
                .accept_hub_takeover(CUT)
                .unwrap_or_else(|e| panic!("{change}: {e}"));
            assert!(spent(&store));
            assert_eq!(
                store.session_wal_watermark(SESSION).unwrap(),
                if change == "sequence_floor" { 350 } else { 200 }
            );
            assert_eq!(trim(), 0);
        } else {
            assert_conflict(store.accept_hub_takeover(CUT), "cut_import_conflict");
            assert!(!spent(&store));
            assert_eq!(
                store.hub_takeover(CUT).unwrap().unwrap().phase,
                HubTakeoverPhase::Taken
            );
            assert_eq!(
                store
                    .read_staging(|conn| count_rows(conn, "session_live_generations"))
                    .unwrap(),
                0
            );
            store.abort_hub_takeover(CUT).unwrap();
            assert_eq!(trim(), before);
        }
    }
}
