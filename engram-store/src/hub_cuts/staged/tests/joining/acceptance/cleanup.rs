use super::{
    cloud_clear::seal_source,
    held::{append, SIBLING},
    *,
};
use crate::hub_cuts::cleanup::{HistoryCleanup, HistoryCleanupStep::*};

fn pass(store: &EngramStore) -> (usize, usize) {
    let mut cursor = HistoryCleanup::default();
    let (mut count, mut unknown) = (0, 0);
    for _ in 0..1_000 {
        match store.clean_session_history_step(&mut cursor).unwrap() {
            More {
                deleted,
                unexplained,
            } => {
                count += deleted;
                unknown += usize::from(unexplained);
            }
            Done => return (count, unknown),
        }
    }
    panic!("cleanup pass did not finish");
}

fn sequences_in(
    conn: &rusqlite::Connection,
    generation: Option<i64>,
) -> rusqlite::Result<Vec<i64>> {
    let history = resolve_history(
        conn,
        HistoryScope::Physical(SessionHistoryGeneration::from_sql_id(generation)),
    )?;
    let mut q = conn.prepare(&format!(
        "SELECT seq FROM {} WHERE session_ref=?1 ORDER BY seq",
        history.records
    ))?;
    let rows = q.query_map([SESSION], |r| r.get(0))?;
    rows.collect()
}

fn sequences(store: &EngramStore, generation: Option<i64>) -> Vec<i64> {
    store
        .inner
        .with_read_snapshot(|conn| sequences_in(conn, generation))
        .unwrap()
}

fn generated(store: &EngramStore, cut: [u8; 16]) -> i64 {
    store
        .read_staging(|conn| {
            conn.query_row("SELECT generation_id FROM session_cut_generations WHERE cut_id=?1 AND session_ref=?2", params![cut, SESSION], |r| r.get(0))
        })
        .unwrap()
}

#[test]
fn aborted_candidate_cleanup_resumes_and_preserves_every_other_phase() {
    let dir = TestStore::new("history-cleanup-abort");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    queue(&store, CUT);
    let bytes = vec![b'a'; 3 * MIB];
    let ends = [(1, MIB as u64), (2, 2 * MIB as u64), (3, 3 * MIB as u64)];
    taken(&store, CUT, &[item(0, STREAM, &ends, &bytes)], &[&bytes]);
    let aborted = generated(&store, CUT);
    store.abort_hub_takeover(CUT).unwrap();

    queue(&store, NEXT);
    let incoming = item(0, STREAM, &[(1, 1)], b"b");
    install(&store, NEXT, std::slice::from_ref(&incoming));
    assert!(attempt(&store, NEXT, &incoming, b"b").unwrap());
    let later = generated(&store, NEXT);

    let mut cursor = HistoryCleanup::default();
    loop {
        match store.clean_session_history_step(&mut cursor).unwrap() {
            More {
                deleted: 1,
                unexplained: false,
            } => break,
            More {
                deleted: 0,
                unexplained: false,
            } => (),
            step => panic!("expected a byte-bounded WAL batch, got {step:?}"),
        }
    }
    assert_eq!(sequences(&store, Some(aborted)), [2, 3]);
    drop(store);
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    assert_eq!(pass(&store).1, 0);
    assert!(sequences(&store, Some(aborted)).is_empty());
    assert_eq!(sequences(&store, Some(later)), [1]);
    store.finish_hub_takeover_parts(NEXT).unwrap();
    assert_eq!(
        store.hub_takeover(NEXT).unwrap().unwrap().phase,
        HubTakeoverPhase::Taken
    );
    assert_eq!(pass(&store), (0, 0));
    store.accept_hub_takeover(NEXT).unwrap();
    assert_eq!(pass(&store), (0, 0));
    assert_eq!(
        store
            .read_hub_receiver_page(NEXT, SESSION, STREAM, 0, 1)
            .unwrap()
            .range
            .bytes,
        b"b"
    );
    let failed = [27; 16];
    queue(&store, failed);
    install(&store, failed, std::slice::from_ref(&incoming));
    assert!(attempt(&store, failed, &incoming, b"b").unwrap());
    store.with_conn_fenced(|conn| {
        conn.execute("UPDATE session_staged_takeover_jobs SET job_state='failed',failure_code='verify_failed' WHERE cut_id=?1", [failed])?;
        Ok(())
    }).unwrap();
    assert_eq!(pass(&store), (0, 0));
    assert_eq!(sequences(&store, Some(generated(&store, failed))), [1]);
}

#[test]
fn cleanup_honors_the_old_receiver_and_preserves_open_snapshots_and_live_receipts() {
    for legacy in [false, true] {
        let dir = TestStore::new("history-cleanup-old-receiver");
        let descriptor = dir.descriptor();
        if legacy {
            seed_v92_receiver(&descriptor);
        }
        let store = EngramStore::open(&descriptor).unwrap();
        let old = if legacy {
            None
        } else {
            queue(&store, CUT);
            taken(&store, CUT, &[item(0, STREAM, &[(1, 1)], b"a")], &[b"a"]);
            store.accept_hub_takeover(CUT).unwrap();
            Some(generated(&store, CUT))
        };
        queue(&store, NEXT);
        taken(
            &store,
            NEXT,
            &[shortened(STREAM, b"abcd", b"e", &[(2, 5)])],
            &[b"e"],
        );
        store.accept_hub_takeover(NEXT).unwrap();
        drop(store);
        let store = EngramStore::open(&descriptor).unwrap();
        assert_eq!(pass(&store), (0, 0));
        let older = store
            .read_hub_receiver_page(CUT, SESSION, STREAM, 0, 1)
            .unwrap();
        assert_eq!(
            (older.range.floor, older.range.bytes.as_slice()),
            (0, b"a".as_slice())
        );
        assert_eq!(store.hub_receiver_manifest(NEXT).unwrap().items[0].1, 4);
        store
            .with_conn_fenced(|conn| {
                conn.execute(
                    "INSERT INTO session_verified_heads(session_ref,receipt) VALUES(?1,X'61')",
                    [SESSION],
                )?;
                Ok(())
            })
            .unwrap();
        store
            .inner
            .with_read_snapshot(|snapshot| {
                assert_eq!(sequences_in(snapshot, old)?, [1]);
                store.release_hub_takeover(CUT).unwrap();
                assert!(pass(&store).0 >= 3);
                assert_eq!(sequences_in(snapshot, old)?, [1]);
                Ok(())
            })
            .unwrap();
        assert!(sequences(&store, old).is_empty());
        assert_conflict(
            store.read_hub_receiver_page(CUT, SESSION, STREAM, 0, 1),
            "cut_takeover_closed",
        );
        assert_eq!(
            store
                .read_hub_receiver_page(NEXT, SESSION, STREAM, 4, 1)
                .unwrap()
                .range
                .bytes,
            b"e"
        );
        assert_eq!(
            store
                .read_staging(|conn| count_rows(conn, "session_verified_heads"))
                .unwrap(),
            1
        );
    }
}

fn seed_v92_receiver(descriptor: &StorageDescriptor) {
    let old = EngramStore::open_with_chain(
        descriptor,
        &MIGRATIONS[..MIGRATIONS.partition_point(|m| m.version <= 92)],
    )
    .unwrap();
    let items = [CutItem {
        session_ref: SESSION,
        stream: STREAM.into(),
        end_offset: 1,
        digest: item(0, STREAM, &[(1, 1)], b"a").digest,
    }];
    let row = CutRow {
        cut_id: CUT,
        items: engram_core::cut::encode_items(&items).unwrap(),
        digest: engram_core::cut::items_digest(&items).unwrap(),
        author: [1; 16],
        local: false,
        state: CutState::Pending,
        publish_sent: false,
        fenced: false,
        abort_requested: false,
        failure: None,
        handoff: BTreeMap::new(),
        takeover: BTreeMap::new(),
        handoff_started: false,
        archive_kept_copy: false,
        hub_seq_heads: BTreeMap::from([(cut_hex(&SESSION), 1)]),
        hub_floors: BTreeMap::from([(hub_floor_key(&items[0]), 0)]),
        hub_stream_indexes: BTreeMap::new(),
    };
    let tables = session_history::PRE_GENERATIONS;
    old.with_conn_fenced(|conn| {
        cut_save(conn, &row)?;
        conn.execute("UPDATE session_cuts SET route='hub',receiver=?2 WHERE cut_id=?1", params![CUT, [6u8; 16]])?;
        conn.execute("INSERT INTO session_hub_takeover_jobs
            (cut_id,author,manifest_sha256,sealed_key,phase,job_state,manifest_verified,accept_outcome)
            VALUES(?1,?2,zeroblob(32),zeroblob(81),'accepted','running',1,'[]')", params![CUT, row.author])?;
        conn.execute("INSERT INTO session_hub_takeover_streams(cut_id,object_index,state,started) VALUES(?1,0,'imported',1)", [CUT])?;
        conn.execute("INSERT INTO session_hub_receiver_reservations(cut_id,session_ref) VALUES(?1,?2)", params![CUT, SESSION])?;
        conn.execute("INSERT INTO session_accepted_hub_imports(session_ref,cut_id) VALUES(?1,?2)", params![SESSION, CUT])?;
        let frame = engram_core::session_index::encode_record_frame(STREAM, 0, b"a").unwrap();
        conn.execute(&format!("INSERT INTO {} VALUES(?1,1,?2)", tables.records), params![SESSION, frame])?;
        let chaining = RunningSha256::new().chaining_value();
        conn.execute(&format!("INSERT INTO {} VALUES(?1,1,?2,0,1,?3,X'61')", tables.index), params![SESSION, STREAM, chaining])?;
        conn.execute(&format!("INSERT INTO {} VALUES(?1,?2,1)", tables.offsets), params![SESSION, STREAM])?;
        Ok(())
    }).unwrap();
}

#[test]
fn cleanup_reclaims_only_outside_held_ranges_and_keeps_unframed_live_bytes() {
    for held_sibling in [false, true] {
        let dir = TestStore::new("history-cleanup-held");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        seed(&store, 1, STREAM, 0, Some(b"a"), Some(b"a"));
        seed(&store, 2, STREAM, 1, Some(b"b"), None);
        floor(&store, STREAM, b"a");
        stored_end(&store, STREAM, 2);
        seed(&store, 3, SIBLING, 0, Some(b"c"), Some(b"c"));
        stored_end(&store, SIBLING, 1);
        store
            .with_conn_fenced(|conn| {
                let table = crate::test_history_tables().records;
                conn.execute(
                    &format!("INSERT INTO {table}(session_ref,seq,bytes) VALUES(?1,4,X'00FF10')"),
                    [SESSION],
                )?;
                Ok(())
            })
            .unwrap();
        queue(&store, CUT);
        let primary = shortened(STREAM, b"wxyz", b"!", &[(5, 5)]);
        let (sibling, sibling_payload) = if held_sibling {
            (
                HubImportItem {
                    index: 1,
                    ..shortened(SIBLING, b"lmno", b"?", &[(6, 5)])
                },
                b"?".as_slice(),
            )
        } else {
            (item(1, SIBLING, &[(3, 1)], b"c"), b"c".as_slice())
        };
        taken(&store, CUT, &[primary, sibling], &[b"!", sibling_payload]);
        store.accept_hub_takeover(CUT).unwrap();
        store.release_hub_takeover(CUT).unwrap();
        assert!(pass(&store).0 > 0);
        assert_eq!(
            sequences(&store, None),
            if held_sibling { &[2, 3][..] } else { &[2][..] }
        );
        drop(store);
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        assert_eq!(pass(&store), (0, 0));
        assert_eq!(store.read_session_wal(SESSION, 4, 4).unwrap(), [0, 255, 16]);
        let discarded = if held_sibling { STREAM } else { SIBLING };
        store
            .discard_session_stream(SESSION, discarded, false, false)
            .unwrap();
        while store
            .prune_session_discard_batch(SESSION, discarded)
            .unwrap()
        {}
        pass(&store);
        assert_eq!(
            sequences(&store, None),
            if held_sibling { [3] } else { [2] }
        );
        let live_seq = if held_sibling { 5 } else { 3 };
        assert!(store
            .read_held_session_wal(SESSION, live_seq)
            .unwrap()
            .is_none());
    }
}

#[test]
fn cleanup_source_and_archive_holders_end_only_after_their_jobs_end() {
    for (archive, legacy) in [(false, false), (false, true), (true, false), (true, true)] {
        let dir = TestStore::new("history-cleanup-local-holders");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        append(&store, STREAM, 0, b"a");
        let row = seal_source(
            &store,
            CUT,
            &CutItem {
                session_ref: SESSION,
                stream: STREAM.into(),
                end_offset: 1,
                digest: item(0, STREAM, &[(1, 1)], b"a").digest,
            },
            archive,
        );
        store
            .with_conn_fenced(|conn| {
                if legacy {
                    // Pre-migration cuts read the original history without a generation binding.
                    conn.execute("DELETE FROM session_cut_generations WHERE cut_id=?1", [CUT])?;
                } else {
                    // The cut still names this physical copy after its reservation is dropped.
                    drop_source_reservation(conn, CUT)?;
                }
                Ok(())
            })
            .unwrap();
        queue(&store, NEXT);
        taken(
            &store,
            NEXT,
            &[item(0, STREAM, &[(1, 1), (2, 2)], b"ab")],
            &[b"ab"],
        );
        store.accept_hub_takeover(NEXT).unwrap();
        if !archive {
            store
                .reset_hub_source_upload(CUT, "network interrupted")
                .unwrap();
        }
        drop(store);
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        assert_eq!(pass(&store), (0, 0));
        assert_eq!(sequences(&store, None), [1]);
        assert_eq!(
            store
                .verify_hub_source_range(&row, &cut_items(&row).unwrap()[0])
                .unwrap()
                .unwrap()
                .records,
            [(1, 1)]
        );
        if archive {
            assert!(store.finish_archive_write(CUT, 1, [9; 32]).unwrap());
        } else if legacy {
            store
                .fail_hub_source_upload(CUT, "verify_failed", "bad manifest")
                .unwrap();
        } else {
            store.abort_hub_source(CUT, false).unwrap();
        }
        assert!(pass(&store).0 >= 3);
        assert!(sequences(&store, None).is_empty());
    }
}

#[test]
fn cleanup_honors_a_legacy_handoff_after_accept_drops_its_reservation() {
    let dir = TestStore::new("history-cleanup-released-source");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    append(&store, STREAM, 0, b"a");
    let item_a = CutItem {
        session_ref: SESSION,
        stream: STREAM.into(),
        end_offset: 1,
        digest: item(0, STREAM, &[(1, 1)], b"a").digest,
    };
    seal_source(&store, CUT, &item_a, false);
    store
        .with_conn_fenced(|conn| {
            conn.execute("DELETE FROM session_cut_generations WHERE cut_id=?1", [CUT])?;
            conn.execute(
                "UPDATE session_hub_upload_jobs SET objects=object_count WHERE cut_id=?1",
                [CUT],
            )?;
            Ok(())
        })
        .unwrap();
    assert!(store
        .finish_hub_source_upload(CUT, [7; 32], &[8; 80])
        .unwrap());
    assert!(matches!(
        store.start_hub_source_handoff(CUT, false).unwrap(),
        CutOutcome::Row(_)
    ));
    queue(&store, NEXT);
    taken(
        &store,
        NEXT,
        &[item(0, STREAM, &[(1, 1), (2, 2)], b"ab")],
        &[b"ab"],
    );
    store.accept_hub_takeover(NEXT).unwrap();
    store
        .read_staging(|conn| {
            assert_eq!(count_rows(conn, "session_cut_containers")?, 0);
            Ok(())
        })
        .unwrap();
    assert_eq!(pass(&store), (0, 0));
    assert_eq!(sequences(&store, None), [1]);
    assert!(matches!(
        store.release_hub_source(CUT, false).unwrap(),
        CutOutcome::Row(_)
    ));
    assert!(pass(&store).0 >= 3);
    assert!(sequences(&store, None).is_empty());
    // The old cut's records are gone and its end no longer matches the live
    // stream. Replaying a handoff must not check or latch the session again.
    assert!(matches!(
        store.start_hub_source_handoff(CUT, false).unwrap(),
        CutOutcome::Row(row) if row.handoff_started
    ));
    assert!(store.session_cut_fence(SESSION).unwrap().is_none());
}

#[test]
fn cleanup_skips_unknown_owners_and_keeps_walking_past_protected_copies() {
    let dir = TestStore::new("history-cleanup-unknown-owner");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let unknown = store.with_conn_fenced(|conn| {
        let tables = session_history::GENERATED;
        let id = conn.query_row("INSERT INTO session_history_generations(session_ref) VALUES(?1) RETURNING generation_id", [SESSION], |r| r.get::<_, i64>(0))?;
        conn.execute(&format!("INSERT INTO {} (generation_id,session_ref,seq,bytes) VALUES(?1,?2,1,X'FF')", tables.records), params![id, SESSION])?;
        Ok(id)
    }).unwrap();
    queue(&store, CUT);
    let first = item(0, STREAM, &[(1, 1)], b"a");
    install(&store, CUT, std::slice::from_ref(&first));
    assert!(attempt(&store, CUT, &first, b"a").unwrap());
    queue(&store, NEXT);
    let second = HubImportItem {
        session_ref: OTHER,
        ..item(0, STREAM, &[(1, 1)], b"b")
    };
    taken(&store, NEXT, &[second], &[b"b"]);
    store.abort_hub_takeover(NEXT).unwrap();
    let (deleted, unexplained) = pass(&store);
    assert!(deleted >= 3);
    assert_eq!(unexplained, 1);
    assert_eq!(sequences(&store, Some(unknown)), [1]);
    assert_eq!(sequences(&store, Some(generated(&store, CUT))), [1]);
}

#[test]
fn idle_cleanup_visits_600_live_copies_in_forty_read_pages() {
    let dir = TestStore::new("history-cleanup-idle-cost");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    store.with_conn_fenced(|conn| {
        for n in 0..600u128 {
            let session = n.to_be_bytes();
            let id = conn.query_row("INSERT INTO session_history_generations(session_ref) VALUES(?1) RETURNING generation_id", [session], |r| r.get::<_, i64>(0))?;
            conn.execute("INSERT INTO session_live_generations(session_ref,generation_id) VALUES(?1,?2)", params![session, id])?;
        }
        Ok(())
    }).unwrap();
    let time = std::time::Instant::now();
    let mut cursor = HistoryCleanup::default();
    let mut pages = 0;
    while let More {
        deleted,
        unexplained,
    } = store.clean_session_history_step(&mut cursor).unwrap()
    {
        assert_eq!(deleted, 0);
        assert!(!unexplained);
        pages += 1;
    }
    assert_eq!(pages, 40);
    eprintln!(
        "idle cleanup: {pages} read pages for 600 live generations, {:?}",
        time.elapsed()
    );
}

#[test]
fn cleanup_reclaims_pending_discard_and_trim_rows_only_after_accept() {
    for (discard, accept) in [(true, true), (true, false), (false, true), (false, false)] {
        let dir = TestStore::new("history-cleanup-pending-prune");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        append(&store, STREAM, 0, b"a");
        if discard {
            store
                .discard_session_stream(SESSION, STREAM, false, false)
                .unwrap();
        } else {
            store.with_conn_fenced(|conn| {
                retention::write_confirmed_state(conn, SESSION, &retention::SessionConfirmedState {
                    last_seq: 2,
                    streams: vec![engram_core::commit::SessionStream {
                        label: STREAM.into(), floor: 1, end: 1,
                        sha_chaining: RunningSha256::new().chaining_value(), sha_tail: b"a".to_vec(),
                    }], reservations: vec![],
                })?;
                conn.execute("INSERT INTO writer_fold_watermarks(session_ref,covered_through,retention_floor,completed_token_seq,completed_header_hash)
                              VALUES(?1,2,2,3,zeroblob(32))", [SESSION])?;
                Ok(())
            }).unwrap();
            store
                .put_session_root(&SessionRootRow {
                    session_ref: SESSION,
                    last_verified_token_hash: [4; 32],
                    token_seq: 3,
                })
                .unwrap();
        }
        assert_eq!(sequences(&store, None), [1]);
        queue(&store, CUT);
        taken(
            &store,
            CUT,
            &[shortened(STREAM, b"abcd", b"e", &[(2, 5)])],
            &[b"e"],
        );
        assert_eq!(pass(&store), (0, 0));
        assert_eq!(sequences(&store, None), [1]);
        if accept {
            store.accept_hub_takeover(CUT).unwrap();
            assert!(pass(&store).0 > 0);
            assert_eq!(sequences(&store, Some(generated(&store, CUT))), [2]);
        } else {
            store.abort_hub_takeover(CUT).unwrap();
            assert!(pass(&store).0 > 0);
            assert_eq!(sequences(&store, None), [1]);
            if discard {
                while store.prune_session_discard_batch(SESSION, STREAM).unwrap() {}
            } else {
                assert_eq!(store.prune_session_below_floors(SESSION, 3).unwrap(), 2);
            }
        }
        assert!(sequences(&store, None).is_empty());
    }
}

/// The clean-up selects copies in one transaction and deletes in later ones.
/// A copy that it selected while it still arrived can be the live one by then,
/// with its job over, so that nothing but the live pointer protects it.
#[test]
fn cleanup_keeps_a_copy_that_becomes_live_after_it_was_selected() {
    let mut steps = 0;
    loop {
        let dir = TestStore::new("history-cleanup-becomes-live");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        queue(&store, CUT);
        taken(&store, CUT, &[item(0, STREAM, &[(1, 1)], b"a")], &[b"a"]);
        let arrived = generated(&store, CUT);
        let mut cursor = HistoryCleanup::default();
        let ended =
            (0..steps).any(|_| store.clean_session_history_step(&mut cursor).unwrap() == Done);
        store.accept_hub_takeover(CUT).unwrap();
        store.release_hub_takeover(CUT).unwrap();
        while store.clean_session_history_step(&mut cursor).unwrap() != Done {}
        assert_eq!(
            sequences(&store, Some(arrived)),
            [1],
            "live after {steps} steps"
        );
        if ended {
            break;
        }
        steps += 1;
    }
    assert!(steps > 2, "the clean-up never selected a copy");
}
