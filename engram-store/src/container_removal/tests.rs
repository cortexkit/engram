use super::*;
use crate::tests::{descriptor_at, store, store_dir};
use crate::{
    LeasePubOk, LeaseRow, LeaseState, SessionConfirmedState, SessionRecordAppend, MIGRATIONS,
};
use engram_core::{commit::SessionStream, session_index::RunningSha256};

const SESSION: [u8; 16] = [0x51; 16];
const TOKEN: [u8; 16] = [0x52; 16];
const A: &str = "reserved:a";
const B: &str = "reserved:b";
const TERM: u64 = 3;

fn lease(s: &EngramStore, state: LeaseState, term: u64) {
    s.put_lease_state(&LeaseRow {
        session_ref: SESSION,
        state,
        classification_term: Some(term),
        classification_token_hash: Some([0; 32]),
        classification_cloud_durable: Some(true),
        last_token_hash: None,
        acquire_id: None,
        pub_ok: LeasePubOk::Ok,
        renewal_deadline_unix_ms: None,
        ack_through_seq: 0,
    })
    .unwrap();
}

fn append(s: &EngramStore, stream: &str, from: u64, bytes: &[u8]) -> u64 {
    let appended = s
        .append_session_record(SESSION, stream, Some(from), bytes.len() as u64, |offset| {
            engram_core::session_index::encode_record_frame(stream, offset, bytes)
                .map_err(|error| error.to_string())
        })
        .unwrap();
    let SessionRecordAppend::Appended { seq, .. } = appended else {
        panic!("append refused: {appended:?}")
    };
    seq
}

fn sha(bytes: &[u8]) -> RunningSha256 {
    let mut running = RunningSha256::new();
    running.update(bytes);
    running
}

fn signed(streams: &[(&str, &[u8])], reservations: Vec<[u8; 16]>) -> SessionConfirmedState {
    SessionConfirmedState {
        last_seq: 2,
        streams: streams
            .iter()
            .map(|(label, bytes)| {
                let state = sha(bytes);
                SessionStream {
                    label: (*label).into(),
                    floor: bytes.len() as u64,
                    sha_chaining: state.chaining_value(),
                    sha_tail: state.tail().to_vec(),
                    end: bytes.len() as u64,
                }
            })
            .collect(),
        reservations,
    }
}

fn confirm(s: &EngramStore, state: &SessionConfirmedState) {
    s.with_conn_fenced(|conn| {
        retention::write_confirmed_state(conn, SESSION, state)?;
        conn.execute(
            "INSERT OR REPLACE INTO session_protected_unions(session_ref,token_object_id,token_seq,roots)
             VALUES(?1,?2,4,X'')",
            params![SESSION, TOKEN],
        )?;
        conn.execute(
            "INSERT OR REPLACE INTO writer_upload_watermarks(session_ref,uploaded_through) VALUES(?1,?2)",
            params![SESSION, sql_u64(state.last_seq)?],
        )?;
        Ok(())
    })
    .unwrap();
}

/// Two streams, discarded to their ends in a head that the cloud confirmed.
fn discarded(s: &EngramStore) {
    lease(s, LeaseState::Active, TERM);
    append(s, A, 0, b"alpha");
    append(s, B, 0, b"beta!!");
    s.discard_session_stream(SESSION, A, true, false).unwrap();
    s.discard_session_stream(SESSION, B, true, false).unwrap();
    confirm(s, &signed(&[(A, b"alpha"), (B, b"beta!!")], vec![]));
}

fn offsets(s: &EngramStore, stream: &str) -> (u64, u64) {
    s.session_stream_offset_snapshot(SESSION, stream, |_| Ok(2))
        .unwrap()
}

fn sql(s: &EngramStore, statement: &str) {
    s.with_conn_fenced(|conn| conn.execute_batch(statement))
        .unwrap();
}

#[test]
fn a_removed_container_leaves_offsets_digests_and_sequence_numbers_unchanged() {
    let (_dir, s) = store();
    discarded(&s);
    let before = (offsets(&s, A), offsets(&s, B));
    assert_eq!(before, ((5, 5), (6, 6)));
    assert!(s
        .begin_container_removal(SESSION, LeaseState::Active, TERM)
        .unwrap());

    assert_eq!((offsets(&s, A), offsets(&s, B)), before);
    assert!(s.get_lease_state(SESSION).unwrap().is_none());
    assert_eq!(s.session_cloud_records().unwrap(), []);
    assert!(s.locally_held_containers().unwrap().is_empty());
    assert!(s.session_writer_candidates().unwrap().is_empty());
    assert!(s.container_given_up(SESSION).unwrap());
    assert_eq!(
        s.session_stream_digest(SESSION, A, 5)
            .unwrap()
            .unwrap()
            .digest,
        sha(b"alpha").finish()
    );
    // A second discard of the same stream finds nothing left to do.
    assert_eq!(
        s.discard_session_stream(SESSION, A, true, false).unwrap(),
        5
    );
    while s.prune_session_discard_batch(SESSION, A).unwrap() {}
    while s.prune_session_discard_batch(SESSION, B).unwrap() {}

    lease(&s, LeaseState::Active, TERM + 1);
    assert_eq!(append(&s, A, 5, b"-omega"), 3, "sequence numbers go on");
    assert_eq!(
        s.session_stream_digest(SESSION, A, 11)
            .unwrap()
            .unwrap()
            .digest,
        sha(b"alpha-omega").finish()
    );
    assert_eq!(
        offsets(&s, A),
        (11, 5),
        "only the discarded part is covered"
    );
    assert!(!s.container_given_up(SESSION).unwrap());
}

/// A computer that took a session over after its discard has nothing but the
/// signed head: no records, and no discard of its own.
#[test]
fn sequence_numbers_go_on_after_the_container_of_a_session_taken_over_is_removed() {
    let (_dir, s) = store();
    lease(&s, LeaseState::Active, TERM);
    confirm(&s, &signed(&[(A, b"alpha"), (B, b"beta!!")], vec![]));
    assert!(s
        .begin_container_removal(SESSION, LeaseState::Active, TERM)
        .unwrap());
    lease(&s, LeaseState::Active, TERM + 1);
    assert_eq!(append(&s, A, 5, b"-omega"), 3);
    assert_eq!(
        s.session_stream_digest(SESSION, A, 11)
            .unwrap()
            .unwrap()
            .digest,
        sha(b"alpha-omega").finish()
    );
}

#[test]
fn a_container_stays_while_anything_still_needs_it() {
    let keep = |why: &str, change: &dyn Fn(&EngramStore)| {
        let (_dir, s) = store();
        discarded(&s);
        assert!(s
            .container_removable(SESSION, LeaseState::Active, TERM)
            .unwrap());
        change(&s);
        let records = s.session_cloud_records().unwrap();
        assert!(
            !s.container_removable(SESSION, LeaseState::Active, TERM)
                .unwrap(),
            "{why}"
        );
        assert!(
            !s.begin_container_removal(SESSION, LeaseState::Active, TERM)
                .unwrap(),
            "{why}"
        );
        assert_eq!(s.session_cloud_records().unwrap(), records, "{why}");
        assert!(s
            .due_container_removals(u64::MAX >> 1, 9)
            .unwrap()
            .is_empty());
    };
    keep("a new record", &|s| {
        append(s, A, 5, b"new");
    });
    keep("a new stream", &|s| {
        append(s, "reserved:c", 0, b"new");
    });
    keep("another lease term", &|s| {
        lease(s, LeaseState::Active, TERM + 1)
    });
    for state in [
        LeaseState::Handoff,
        LeaseState::Inactive,
        LeaseState::Uncertain,
        LeaseState::TakeoverVerify,
        LeaseState::Parked,
    ] {
        keep(state.as_str(), &|s| lease(s, state, TERM));
    }
    keep("a cut in the signed head", &|s| {
        confirm(s, &signed(&[(A, b"alpha"), (B, b"beta!!")], vec![[7; 16]]))
    });
    keep("a cut that was just sealed", &|s| {
        seal(s);
    });
    keep("an unsent head", &|s| {
        s.put_session_cas_intent_v3(SESSION, b"request").unwrap()
    });
    keep("a compaction in progress", &|s| {
        sql(
            s,
            "INSERT INTO writer_fold_state(session_ref,compaction_cursor) VALUES(zeroblob(16),1);
                UPDATE writer_fold_state SET session_ref=(SELECT session_ref FROM lease_state)",
        )
    });
    keep("an upload that is not confirmed", &|s| {
        sql(s, "UPDATE writer_upload_watermarks SET uploaded_through=1")
    });

    // Each of these is caught by one condition only.
    keep(
        "a cut released here that the signed head still reserves",
        &|s| {
            confirm(s, &signed(&[(A, b"alpha"), (B, b"beta!!")], vec![[7; 16]]));
            s.with_conn_fenced(|conn| {
                conn.execute(
                    "INSERT INTO session_released_cuts(cut_id,outcome) VALUES(?1,'aborted')",
                    [[7; 16]],
                )
            })
            .unwrap();
            assert!(s
                .inner
                .with_conn(|conn| retention::reserving_cuts(conn, SESSION))
                .unwrap()
                .is_empty());
        },
    );
    keep("a published cut that still fences the session", &|s| {
        seal(s);
        s.with_conn_fenced(|conn| {
            let mut cut = crate::cut_load(conn, [9; 16])?.unwrap();
            assert!(cut.fenced);
            cut.state = crate::CutState::Published;
            crate::cut_save(conn, &cut)?;
            conn.execute("UPDATE session_cuts SET route='cloud'", [])?;
            assert!(retention::reserving_cuts(conn, SESSION)?.is_empty());
            Ok(())
        })
        .unwrap();
    });
    // Uploads since the last fold are in the container, but not in the signed
    // state that the fold left here.
    keep("a record uploaded after the signed state", &|s| {
        append(s, A, 5, b"new");
        sql(s, "UPDATE writer_upload_watermarks SET uploaded_through=3");
    });
    keep("a stream uploaded after the signed state", &|s| {
        append(s, "reserved:c", 0, b"new");
        sql(s, "UPDATE writer_upload_watermarks SET uploaded_through=3");
    });
    keep("signed bytes that the local records don't know", &|s| {
        let mut state = signed(&[(A, b"alpha"), (B, b"beta!!")], vec![]);
        state.streams[1].end += 4;
        confirm(s, &state);
        sql(
            s,
            &format!(
                "UPDATE {offsets} SET end_offset=6 WHERE stream='reserved:b'",
                offsets = crate::test_history_tables().offsets
            ),
        );
    });

    keep("a finished move to another computer", &|s| {
        sql(
            s,
            "INSERT INTO session_handed_off(session_ref,cut_id) SELECT session_ref,zeroblob(16) FROM lease_state",
        )
    });

    // One stream that nobody discarded keeps the whole container.
    let (_dir, s) = store();
    lease(&s, LeaseState::Active, TERM);
    append(&s, A, 0, b"alpha");
    append(&s, B, 0, b"beta!!");
    s.discard_session_stream(SESSION, A, true, false).unwrap();
    let mut state = signed(&[(A, b"alpha"), (B, b"beta!!")], vec![]);
    state.streams[1].floor = 0;
    state.streams[1].sha_chaining = RunningSha256::new().chaining_value();
    state.streams[1].sha_tail = vec![];
    confirm(&s, &state);
    assert!(!s
        .begin_container_removal(SESSION, LeaseState::Active, TERM)
        .unwrap());
}

fn seal(s: &EngramStore) -> crate::CutOutcome {
    s.seal_session_cut(
        [9; 16],
        &[engram_core::cut::CutItem {
            session_ref: SESSION,
            stream: A.into(),
            end_offset: 5,
            digest: sha(b"alpha").finish(),
        }],
        [3; 16],
    )
    .unwrap()
}

/// A move that starts at the same moment is ordered by the store: the test
/// above covers the cut that comes first, this one the cut that comes second.
#[test]
fn a_cut_can_still_be_sealed_after_the_container_was_given_up() {
    let (_dir, s) = store();
    discarded(&s);
    assert!(s
        .begin_container_removal(SESSION, LeaseState::Active, TERM)
        .unwrap());
    assert!(
        matches!(seal(&s), crate::CutOutcome::Row(_)),
        "the discarded stream still has its end and digest"
    );
}

#[test]
fn a_container_removal_wait_from_a_clock_that_was_ahead_is_due() {
    let (_dir, s) = store();
    discarded(&s);
    assert!(s
        .begin_container_removal(SESSION, LeaseState::Active, TERM)
        .unwrap());
    let six_hours = 6 * 60 * 60 * 1000;
    s.retry_container_removal(SESSION, 10 + six_hours).unwrap();
    assert!(s.due_container_removals(10, 9).unwrap().is_empty());
    let due = s.due_container_removals(9, 9).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].session, SESSION);
}

#[test]
fn a_new_lease_calls_an_unfinished_removal_off() {
    let (_dir, s) = store();
    discarded(&s);
    assert!(s
        .begin_container_removal(SESSION, LeaseState::Active, TERM)
        .unwrap());
    let pending = PendingContainerRemoval {
        session: SESSION,
        token_object_id: TOKEN,
        failures: 0,
    };
    assert_eq!(
        s.due_container_removals(0, 9).unwrap(),
        std::slice::from_ref(&pending)
    );
    s.retry_container_removal(SESSION, 5_000).unwrap();
    assert!(s.due_container_removals(4_999, 9).unwrap().is_empty());
    assert_eq!(
        s.due_container_removals(5_000, 9).unwrap(),
        [PendingContainerRemoval {
            failures: 1,
            ..pending
        }]
    );
    lease(&s, LeaseState::Inactive, TERM);
    assert_eq!(s.claim_container_removal(SESSION).unwrap(), None);
    assert!(s.due_container_removals(5_000, 9).unwrap().is_empty());
    assert_eq!(
        offsets(&s, A),
        (5, 5),
        "the offsets still have their answer"
    );

    // Once the cloud confirms a head, its own records answer again.
    confirm(&s, &signed(&[(A, b"alpha"), (B, b"beta!!")], vec![]));
    assert_eq!(offsets(&s, A), (5, 5));
    let rows: u64 = s
        .inner
        .with_conn(|conn| {
            conn.query_row("SELECT count(*) FROM session_container_removals", [], |r| {
                get_unsigned(r, 0)
            })
        })
        .unwrap();
    assert_eq!(rows, 0);
}

#[test]
fn a_clear_holds_only_conversations_whose_removal_is_unfinished() {
    for finished in [false, true] {
        let (_dir, s) = store();
        discarded(&s);
        assert!(s
            .begin_container_removal(SESSION, LeaseState::Active, TERM)
            .unwrap());
        if finished {
            s.finish_container_removal(SESSION).unwrap();
        }
        s.clear_for_unenroll().unwrap();
        // Holding a finished one would create its container again, only to
        // remove it once more.
        assert_eq!(
            s.locally_held_containers().unwrap(),
            if finished { vec![] } else { vec![SESSION] }
        );
        assert!(s
            .due_container_removals(u64::MAX >> 1, 9)
            .unwrap()
            .is_empty());
        assert_eq!(offsets(&s, A), (5, 5));
    }
}

/// An idle release leaves an inactive lease and every other record in place.
#[test]
fn a_released_container_is_found_and_removed_under_the_same_conditions() {
    let (_dir, s) = store();
    assert!(s.discarded_inactive_containers(None, 9).unwrap().is_empty());
    discarded(&s);
    assert!(
        s.discarded_inactive_containers(None, 9).unwrap().is_empty(),
        "an active lease has its own idle pass"
    );
    lease(&s, LeaseState::Inactive, TERM);
    assert_eq!(s.discarded_inactive_containers(None, 9).unwrap(), [SESSION]);
    assert!(s
        .discarded_inactive_containers(Some(SESSION), 9)
        .unwrap()
        .is_empty());
    let plan: Vec<String> = s
        .inner
        .with_conn_snapshot(|conn| {
            let sql = discarded_inactive_sql(conn)?;
            conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?
                .query_map(params![&[][..] as &[u8], 9], |row| row.get(3))?
                .collect()
        })
        .unwrap();
    assert!(plan[0].contains("lease_state_inactive"), "{plan:?}");
    assert!(
        !plan.iter().any(|step| step.starts_with("SCAN")),
        "{plan:?}"
    );

    let inactive = LeaseState::Inactive;
    assert!(!s.container_removable(SESSION, inactive, TERM + 1).unwrap());
    // A finished move leaves an inactive lease too.
    sql(
        &s,
        "INSERT INTO session_handed_off(session_ref,cut_id) SELECT session_ref,zeroblob(16) FROM lease_state",
    );
    assert!(!s.begin_container_removal(SESSION, inactive, TERM).unwrap());
    sql(&s, "DELETE FROM session_handed_off");
    assert!(s.begin_container_removal(SESSION, inactive, TERM).unwrap());
    assert_eq!(s.due_container_removals(0, 9).unwrap().len(), 1);
    assert_eq!(offsets(&s, A), (5, 5));

    // Bytes that nobody discarded keep a released conversation out of the look.
    let (_dir, s) = store();
    discarded(&s);
    append(&s, A, 5, b"new");
    lease(&s, inactive, TERM);
    assert!(s.discarded_inactive_containers(None, 9).unwrap().is_empty());
}

/// Another computer removed the container, or the cloud lost it.
#[test]
fn a_missing_cloud_copy_counts_only_bytes_that_nobody_discarded_as_lost() {
    // A is discarded in the signed head, B is not.
    for (pruned, lost) in [(false, 0), (true, 6)] {
        let (_dir, s) = store();
        lease(&s, LeaseState::Active, TERM);
        append(&s, A, 0, b"alpha");
        append(&s, B, 0, b"beta!!");
        s.discard_session_stream(SESSION, A, true, false).unwrap();
        let mut state = signed(&[(A, b"alpha"), (B, b"beta!!")], vec![]);
        state.streams[1].floor = 0;
        state.streams[1].sha_chaining = RunningSha256::new().chaining_value();
        state.streams[1].sha_tail = vec![];
        confirm(&s, &state);
        if pruned {
            sql(
                &s,
                &format!(
                    "DELETE FROM {records}",
                    records = crate::test_history_tables().records
                ),
            );
        }
        let record = s.session_cloud_record(SESSION).unwrap();
        assert!(record.confirmed.is_some());

        // Records that changed after they were read are kept.
        s.put_session_cas_intent_v3(SESSION, b"request").unwrap();
        assert_eq!(s.forget_missing_cloud_copy(&record).unwrap(), None);
        s.clear_session_cas_intent_v3(SESSION, b"request").unwrap();
        assert_eq!(s.session_cloud_record(SESSION).unwrap(), record);

        assert_eq!(s.forget_missing_cloud_copy(&record).unwrap(), Some(lost));
        assert_eq!(s.session_cloud_records().unwrap(), []);
        assert_eq!(s.locally_held_containers().unwrap(), [SESSION]);
        // The clear also forgot up to which record the cloud had confirmed.
        for (stream, end) in [(A, 5), (B, 6)] {
            let offsets = s.session_stream_offset_snapshot(SESSION, stream, |journal| {
                assert_eq!(journal, None);
                Ok(0)
            });
            assert_eq!(offsets.unwrap(), (end, 0));
        }
        // Nothing is left that names a confirmed head.
        let record = s.session_cloud_record(SESSION).unwrap();
        assert_eq!(s.forget_missing_cloud_copy(&record).unwrap(), None);
        lease(&s, LeaseState::Active, TERM + 1);
        assert_eq!(append(&s, B, 6, b"more"), 3);
    }
}

/// A move gave the conversation to another computer, or is still bringing it
/// here. That its cloud copy is gone doesn't make it this computer's.
#[test]
fn a_moved_conversation_stays_moved_without_its_cloud_copy() {
    for table in [
        None,
        Some("session_handed_off"),
        Some("session_hub_receiver_fences"),
    ] {
        let (_dir, s) = store();
        lease(&s, LeaseState::Active, TERM);
        append(&s, A, 0, b"alpha");
        confirm(&s, &signed(&[(A, b"alpha")], vec![]));
        if let Some(table) = table {
            sql(
                &s,
                &format!(
                    "INSERT INTO session_cuts(cut_id,data) VALUES(zeroblob(16),x'');
                     INSERT INTO {table}(session_ref,cut_id)
                     SELECT session_ref,zeroblob(16) FROM lease_state"
                ),
            );
        }
        let record = s.session_cloud_record(SESSION).unwrap();
        assert!(s.forget_missing_cloud_copy(&record).unwrap().is_some());
        let held = s
            .inner
            .with_conn(|conn| {
                conn.query_row("SELECT COUNT(*) FROM session_local_authority", [], |row| {
                    row.get::<_, i64>(0)
                })
            })
            .unwrap();
        assert_eq!(held, i64::from(table.is_none()), "{table:?}");
    }
}

/// The program before this table reads the same store after a downgrade.
#[test]
fn the_previous_program_sees_an_ordinary_conversation_without_cloud_records() {
    let previous = &MIGRATIONS[..MIGRATIONS.partition_point(|m| m.version < MIGRATION.version)];
    let directory = store_dir();
    let descriptor = descriptor_at(&directory);
    let s = EngramStore::open(&descriptor).unwrap();
    discarded(&s);
    assert!(s
        .begin_container_removal(SESSION, LeaseState::Active, TERM)
        .unwrap());
    drop(s);

    let old = EngramStore::open_with_chain(&descriptor, previous).unwrap();
    assert!(old.get_lease_state(SESSION).unwrap().is_none());
    assert_eq!(old.session_cloud_records().unwrap(), []);
    assert!(old.session_writer_candidates().unwrap().is_empty());
    assert!(old.locally_held_containers().unwrap().is_empty());
    lease(&old, LeaseState::Active, TERM + 1);
    assert_eq!(append(&old, A, 5, b"-omega"), 3);
    drop(old);

    // Back on this program, the lease shows that the container is in use.
    let s = EngramStore::open(&descriptor).unwrap();
    assert_eq!(s.claim_container_removal(SESSION).unwrap(), None);
    assert_eq!(offsets(&s, A), (11, 5));
    drop(s);
    std::fs::remove_dir_all(directory).unwrap();
}
