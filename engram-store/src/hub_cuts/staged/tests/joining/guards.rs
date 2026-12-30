use super::{acceptance::taken, *};

#[test]
fn staged_accept_preserves_the_highest_local_record_number() {
    const LOCAL_HEAD: u64 = 317;
    for previous in ["framed", "index only", "unstreamed"] {
        let dir = TestStore::new("staged-allocator-floor");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        if previous == "unstreamed" {
            store
                .raise_session_sequence_floor(SESSION, LOCAL_HEAD - 1)
                .unwrap();
            assert_eq!(
                store.append_session_wal(SESSION, b"opaque").unwrap(),
                LOCAL_HEAD
            );
        } else {
            // The incoming suffix is separated by a gap, so the index-only
            // record is held in the old generation, not copied into the new one.
            let payload = (previous == "framed").then_some(&b"ab"[..]);
            seed(&store, LOCAL_HEAD, STREAM, 0, payload, Some(b"ab"));
        }

        queue(&store, CUT);
        let incoming = [shortened(STREAM, b"abcd", b"ef", &[(1, 6)])];
        taken(&store, CUT, &incoming, &[b"ef"]);
        store.accept_hub_takeover(CUT).unwrap();

        if previous == "unstreamed" {
            assert_eq!(
                store
                    .read_session_wal(SESSION, LOCAL_HEAD, LOCAL_HEAD)
                    .unwrap(),
                b"opaque"
            );
            // The retained WAL row already keeps the next append above it.
            // Also check the persisted floor, which must cover the row itself.
            assert_eq!(store.session_sequence_floor(SESSION).unwrap(), LOCAL_HEAD);
        }
        assert_eq!(
            store.append_session_wal(SESSION, b"next").unwrap(),
            LOCAL_HEAD + 1
        );
    }
}

#[test]
fn staged_accept_does_not_run_the_old_discard_on_reopened_records() {
    let dir = TestStore::new("staged-reopened-discard");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    seed(&store, 1, STREAM, 0, Some(b"ab"), Some(b"ab"));
    stored_end(&store, STREAM, 2);
    assert_eq!(
        store
            .discard_session_stream(SESSION, STREAM, false, false)
            .unwrap(),
        2
    );
    assert_eq!(
        store.pending_session_discard_prunes().unwrap(),
        [(SESSION, STREAM.to_owned())]
    );

    queue(&store, CUT);
    let incoming = [item(0, STREAM, &[(1, 2), (2, 4)], b"abcd")];
    taken(&store, CUT, &incoming, &[b"abcd"]);
    store.accept_hub_takeover(CUT).unwrap();

    assert_eq!(
        store
            .session_stream_read_floor(SESSION, STREAM)
            .unwrap()
            .unwrap()
            .0,
        0
    );
    assert_eq!(joined_page(&store, 0..4).unwrap().bytes, b"abcd");
    // An unreleased cut holds back every deletion.
    store.release_hub_takeover(CUT).unwrap();
    store.prune_session_discard_batch(SESSION, STREAM).unwrap();
    assert_eq!(
        store.read_session_wal(SESSION, 1, 1).unwrap(),
        engram_core::session_index::encode_record_frame(STREAM, 0, b"ab").unwrap()
    );
}

#[test]
fn staged_abort_does_not_grant_owed_authority_through_a_hub_latch() {
    for latched in [false, true] {
        let dir = TestStore::new("staged-abort-latch-authority");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        queue(&store, CUT);
        queue(&store, NEXT);
        store
            .with_conn_fenced(|conn| {
                conn.execute(
                    "INSERT INTO session_confirmed_state(session_ref,data) VALUES (?1,?2)",
                    params![
                        SESSION,
                        br#"{"last_seq":0,"streams":[],"reservations":[]}"#.as_slice()
                    ],
                )?;
                Ok(())
            })
            .unwrap();
        install(&store, CUT, &[item(0, STREAM, &[], &[])]);
        let record = store.session_cloud_record(SESSION).unwrap();
        assert_eq!(store.forget_missing_cloud_copy(&record).unwrap(), Some(0));
        assert!(store.locally_held_containers().unwrap().is_empty());
        if latched {
            // Keep only the hub latch: a handed-off row would independently
            // prevent abort from restoring this computer's write authority.
            store
                .with_conn_fenced(|conn| {
                    conn.execute(
                        "INSERT INTO session_hub_latches(session_ref,cut_id) VALUES(?1,?2)",
                        params![SESSION, NEXT],
                    )?;
                    Ok(())
                })
                .unwrap();
        }

        store.abort_hub_takeover(CUT).unwrap();
        assert_eq!(
            store.locally_held_containers().unwrap().contains(&SESSION),
            !latched
        );
        if latched {
            assert_conflict(
                store.append_session_wal(SESSION, b"new"),
                "container_handed_off",
            );
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum RecordChange {
    ReplacePayload,
    RemoveIndex,
}

impl RecordChange {
    fn apply(self, store: &EngramStore) {
        let names = crate::test_history_tables();
        store
            .with_conn_fenced(|conn| {
                let changed = match self {
                    Self::ReplacePayload => {
                        let frame =
                            engram_core::session_index::encode_record_frame(STREAM, 0, b"xy")
                                .unwrap();
                        conn.execute(
                            &format!(
                                "UPDATE {} SET bytes=?2 WHERE session_ref=?1 AND seq=1",
                                names.records
                            ),
                            params![SESSION, frame],
                        )?
                    }
                    Self::RemoveIndex => conn.execute(
                        &format!("DELETE FROM {} WHERE session_ref=?1 AND seq=1", names.index),
                        [SESSION],
                    )?,
                };
                assert_eq!(changed, 1);
                Ok(())
            })
            .unwrap();
    }
}

fn live_coordinates(store: &EngramStore) -> (u64, Option<(u64, crate::SessionStreamMidstate)>) {
    let position = store.session_read_position(SESSION, STREAM).unwrap();
    (position.end, position.floor)
}

#[test]
fn staged_rechecks_same_extent_record_changes_through_acceptance() {
    for change in [RecordChange::ReplacePayload, RecordChange::RemoveIndex] {
        let dir = TestStore::new("staged-record-revision-before-taken");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        seed(&store, 1, STREAM, 0, Some(b"ab"), Some(b"ab"));
        stored_end(&store, STREAM, 2);
        queue(&store, CUT);
        let incoming = [shortened(STREAM, b"ab", b"cd", &[(2, 4)])];
        install(&store, CUT, &incoming);
        import(&store, &incoming[0], b"cd");
        assert_eq!(joined_page(&store, 0..4).unwrap().bytes, b"abcd");

        let before = live_coordinates(&store);
        change.apply(&store);
        assert_eq!(live_coordinates(&store), before);
        // The session part is copied after the change, so only the stream's
        // comparison is stale when the cut tries to become taken.
        store.finish_hub_takeover_parts(CUT).unwrap();
        let job = store.hub_takeover(CUT).unwrap().unwrap();
        assert_eq!(job.phase, HubTakeoverPhase::Importing, "{change:?}");
        assert_eq!(job.imported, [false], "{change:?}");
        assert_conflict(
            store.read_hub_receiver_page(CUT, SESSION, STREAM, 0, 0),
            "cut_import_pending",
        );
    }
    assert_same_extent_changes_refused_during_copy_and_at_accept();
}

fn assert_same_extent_changes_refused_during_copy_and_at_accept() {
    for change in [RecordChange::ReplacePayload, RecordChange::RemoveIndex] {
        for at_accept in [false, true] {
            let dir = TestStore::new("staged-record-revision-race");
            let store = EngramStore::open(&dir.descriptor()).unwrap();
            seed(&store, 1, STREAM, 0, Some(b"ab"), Some(b"ab"));
            stored_end(&store, STREAM, 2);
            let before = live_coordinates(&store);
            queue(&store, CUT);
            let incoming = [shortened(STREAM, b"ab", b"cd", &[(2, 4)])];
            if at_accept {
                taken(&store, CUT, &incoming, &[b"cd"]);
                change.apply(&store);
                assert_conflict(store.accept_hub_takeover(CUT), "cut_import_conflict");
                assert_eq!(
                    store.hub_takeover(CUT).unwrap().unwrap().phase,
                    HubTakeoverPhase::Taken
                );
            } else {
                install(&store, CUT, &incoming);
                let changed = Cell::new(false);
                let result = store.import_hub_takeover_stream_with_progress(
                    CUT,
                    &incoming[0],
                    None,
                    MIB + 128,
                    || Ok(&b"cd"[..]),
                    || {
                        if !changed.replace(true) {
                            change.apply(&store);
                        }
                    },
                );
                assert!(changed.get());
                assert!(result
                    .unwrap_err()
                    .to_string()
                    .contains("live stream changed during staging"));
                assert_conflict(
                    store.read_hub_receiver_page(CUT, SESSION, STREAM, 0, 0),
                    "cut_import_pending",
                );
            }
            assert_eq!(live_coordinates(&store), before);
        }
    }
}

#[test]
fn staged_clear_raises_the_candidate_floor_only_from_unchanged_history() {
    for change in ["none", "payload removed", "floor moved"] {
        let dir = TestStore::new("staged-clear-baseline");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        seed(&store, 1, STREAM, 0, Some(b"ab"), Some(b"ab"));
        seed(&store, 2, STREAM, 2, None, Some(b"abcd"));
        stored_end(&store, STREAM, 4);
        queue(&store, CUT);
        let incoming = [shortened(STREAM, b"abcd", b"ef", &[(3, 6)])];
        taken(&store, CUT, &incoming, &[b"ef"]);
        assert_eq!(store.hub_receiver_manifest(CUT).unwrap().items[0].1, 0);

        match change {
            "payload removed" => {
                let records = crate::test_history_tables().records;
                store
                    .with_conn_fenced(|conn| {
                        assert_eq!(
                            conn.execute(
                                &format!("DELETE FROM {records} WHERE session_ref=?1 AND seq=1"),
                                [SESSION],
                            )?,
                            1
                        );
                        Ok(())
                    })
                    .unwrap();
            }
            "floor moved" => floor(&store, STREAM, b"ab"),
            _ => {}
        }
        store.clear_for_unenroll().unwrap();

        assert_eq!(
            store
                .session_stream_read_floor(SESSION, STREAM)
                .unwrap()
                .unwrap()
                .0,
            4
        );
        assert_eq!(
            store.hub_receiver_manifest(CUT).unwrap().items[0].1,
            if change == "none" { 4 } else { 0 },
            "{change}"
        );
        if change != "none" {
            assert_eq!(joined_page(&store, 0..2).unwrap().bytes, b"ab");
            assert_conflict(store.accept_hub_takeover(CUT), "cut_import_conflict");
        }
    }
}

#[test]
fn staged_rechecks_the_prior_transfer_proof_before_taken_and_at_accept() {
    for at_accept in [false, true] {
        let dir = TestStore::new("staged-retirement-proof-lost");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        queue(&store, NEXT);
        taken(&store, NEXT, &[item(0, STREAM, &[(1, 2)], b"ab")], &[b"ab"]);
        store.accept_hub_takeover(NEXT).unwrap();
        store.release_hub_takeover(NEXT).unwrap();

        queue(&store, CUT);
        let incoming = [shortened(STREAM, b"abcd", b"ef", &[(2, 6)])];
        install(&store, CUT, &incoming);
        import(&store, &incoming[0], b"ef");
        if at_accept {
            store.finish_hub_takeover_parts(CUT).unwrap();
            assert_eq!(
                store.hub_takeover(CUT).unwrap().unwrap().phase,
                HubTakeoverPhase::Taken
            );
        }

        // Simulate loss of the older receiver receipt without changing the
        // live records, the manifest, or the latch of the current attempt.
        store
            .with_conn_fenced(|conn| {
                conn.execute(
                    "DELETE FROM session_staged_takeover_streams WHERE cut_id=?1",
                    [NEXT],
                )?;
                assert_eq!(
                    conn.execute(
                        "DELETE FROM session_staged_takeover_jobs WHERE cut_id=?1",
                        [NEXT]
                    )?,
                    1
                );
                Ok(())
            })
            .unwrap();

        if at_accept {
            assert_conflict(store.accept_hub_takeover(CUT), "cut_import_conflict");
            assert_eq!(
                store.hub_takeover(CUT).unwrap().unwrap().phase,
                HubTakeoverPhase::Taken
            );
        } else {
            store.finish_hub_takeover_parts(CUT).unwrap();
            assert_eq!(
                store.hub_takeover(CUT).unwrap().unwrap().phase,
                HubTakeoverPhase::Importing
            );
            assert_conflict(
                store.read_hub_receiver_page(CUT, SESSION, STREAM, 4, 2),
                "cut_import_pending",
            );
        }
        assert_eq!(live_coordinates(&store).0, 2);
        assert_eq!(
            store.read_session_wal(SESSION, 1, 1).unwrap(),
            engram_core::session_index::encode_record_frame(STREAM, 0, b"ab").unwrap()
        );
    }
}

#[test]
fn staged_rebuild_releases_a_stale_stream_record_before_copying_the_session_part() {
    let dir = TestStore::new("staged-rebuild-releases-record");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    seed(&store, 1, STREAM, 0, Some(b"ab"), Some(b"ab"));
    queue(&store, CUT);
    let incoming = [
        shortened(STREAM, b"ab", b"cd", &[(2, 4)]),
        item(1, "reserved:empty", &[], &[]),
    ];
    install(&store, CUT, &incoming);
    import(&store, &incoming[0], b"cd");
    assert_eq!(joined_page(&store, 0..4).unwrap().bytes, b"abcd");
    store.finish_hub_takeover_parts(CUT).unwrap();

    // The local stream record is gone. The replacement at its sequence is
    // unstreamed, so it now belongs to the session part, not to the stream.
    let names = crate::test_history_tables();
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                &format!("DELETE FROM {} WHERE session_ref=?1 AND seq=1", names.index),
                [SESSION],
            )?;
            conn.execute(
                &format!(
                    "UPDATE {} SET bytes=?2 WHERE session_ref=?1 AND seq=1",
                    names.records
                ),
                params![SESSION, b"opaque".as_slice()],
            )?;
            Ok(())
        })
        .unwrap();
    import(&store, &incoming[1], &[]);
    assert_eq!(
        store.hub_takeover(CUT).unwrap().unwrap().imported,
        [false, true]
    );

    // Retry the part first. Its new record at sequence 1 cannot be copied
    // until the invalidated stream releases the old record at that sequence.
    store.finish_hub_takeover_parts(CUT).unwrap();
    import(&store, &incoming[0], b"cd");
    store.accept_hub_takeover(CUT).unwrap();

    assert_eq!(store.read_session_wal(SESSION, 1, 1).unwrap(), b"opaque");
    assert_eq!(
        store
            .session_stream_read_floor(SESSION, STREAM)
            .unwrap()
            .unwrap()
            .0,
        2
    );
    assert_eq!(joined_page(&store, 2..4).unwrap().bytes, b"cd");
}

/// Nothing here calls for clearing the old cloud notes, so accept has to drop
/// unfinished work on the old copy by itself.
#[test]
fn staged_accept_calls_off_unfinished_work_on_the_old_copy_when_its_notes_stay() {
    let dir = TestStore::new("staged-accept-calls-off");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    seed(&store, 1, STREAM, 0, Some(b"ab"), Some(b"ab"));
    stored_end(&store, STREAM, 2);
    store.put_writer_uploaded_through(SESSION, 1).unwrap();
    store
        .put_pending_tail_claim(&crate::PendingTailClaimRow {
            session_ref: SESSION,
            claim_seq: 1,
            first_seq: 1,
            last_seq: 1,
            object_id: [31; 16],
            wire_len: 1,
            wire_b3: [32; 32],
            account_generation: 1,
            key_epoch: 1,
        })
        .unwrap();
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO session_container_removals(session_ref,pending,token_object_id,floors)
                 VALUES(?1,1,?2,'{}')",
                params![SESSION, [33u8; 16]],
            )
        })
        .unwrap();

    queue(&store, CUT);
    let incoming = [item(0, STREAM, &[(1, 2), (2, 4)], b"abcd")];
    taken(&store, CUT, &incoming, &[b"abcd"]);
    store.accept_hub_takeover(CUT).unwrap();

    assert_eq!(store.writer_uploaded_through(SESSION).unwrap(), Some(1));
    assert!(store.pending_tail_claim(SESSION).unwrap().is_none());
    let removals: i64 = store
        .read_staging(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM session_container_removals WHERE session_ref=?1",
                [SESSION],
                |r| r.get(0),
            )
        })
        .unwrap();
    assert_eq!(removals, 0);
}
