use super::*;

#[test]
fn staged_reads_follow_current_progress_and_refuse_closed_or_missing_rows() {
    let dir = TestStore::new("staged-read-snapshot");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    seed(&store, 1, STREAM, 0, Some(b"ab"), Some(b"ab"));
    queue(&store, CUT);
    let empty = "reserved:empty";
    let pending = "reserved:pending";
    let manifest = [
        shortened(STREAM, b"ab", b"cd", &[(2, 4)]),
        item(1, empty, &[], &[]),
        item(2, pending, &[], &[]),
    ];
    install(&store, CUT, &manifest);
    let loaded = store.hub_takeover(CUT).unwrap().unwrap();
    let read =
        |stream, from, limit| store.read_hub_receiver_page(loaded.id, SESSION, stream, from, limit);
    assert_eq!(
        store.hub_receiver_manifest(loaded.id).unwrap().items[0].1,
        2
    );
    assert_conflict(read(STREAM, 2, 2), "cut_import_pending");
    import(&store, &manifest[0], b"cd");
    import(&store, &manifest[1], &[]);
    assert_eq!(
        store.hub_receiver_manifest(loaded.id).unwrap().items[0].1,
        0
    );
    assert_eq!(read(STREAM, 0, 4).unwrap().range.bytes, b"abcd");
    assert_eq!(
        read(empty, 0, 0).unwrap().range.chaining,
        RunningSha256::new().chaining_value()
    );
    assert_eq!(
        store.read_session_wal(SESSION, 1, 1).unwrap(),
        live_wal_rows(&store)[0].1
    );
    assert!(store.read_session_wal(SESSION, 2, 2).is_err());
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM session_generation_stream_floors WHERE stream=?1",
                [empty],
            )?;
            Ok(())
        })
        .unwrap();
    assert!(read(empty, 0, 0).is_err());
    assert!(store.hub_receiver_manifest(loaded.id).is_err());
    store.abort_hub_takeover(CUT).unwrap();
    for stream in [STREAM, empty, pending] {
        assert_conflict(read(stream, 0, 0), "cut_takeover_closed");
    }
    assert_conflict(store.hub_receiver_manifest(loaded.id), "cut_not_published");
}

#[test]
fn staged_taken_view_survives_cloud_lifecycle_clears_and_restart() {
    for (clear, covers_pruned) in [
        (0, false),
        (1, false),
        (2, false),
        (0, true),
        (1, true),
        (2, true),
    ] {
        let dir = TestStore::new("staged-taken-clear");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        seed(&store, 1, STREAM, 0, None, Some(b"ab"));
        seed(&store, 2, STREAM, 2, Some(b"cd"), Some(b"abcd"));
        queue(&store, CUT);
        let (prefix, incoming, records): (&[u8], &[u8], &[(u64, u64)]) = if covers_pruned {
            (b"", b"abcdef", &[(1, 2), (2, 4), (3, 6)])
        } else {
            (b"abcd", b"ef", &[(3, 6)])
        };
        let manifest = [shortened(STREAM, prefix, incoming, records)];
        install(&store, CUT, &manifest);
        import(&store, &manifest[0], incoming);
        store.finish_hub_takeover_parts(CUT).unwrap();
        assert_eq!(
            store.hub_takeover(CUT).unwrap().unwrap().phase,
            HubTakeoverPhase::Taken
        );
        if !covers_pruned {
            assert_conflict(
                store.read_hub_receiver_page(CUT, SESSION, STREAM, 0, 6),
                "unavailable",
            );
        }
        match clear {
            0 => store.clear_for_unenroll().unwrap(),
            1 => store.wipe_backup_plane().unwrap(),
            _ => {
                store
                    .put_pending_purge(crate::PendingPurge {
                        account_id: [7; 16],
                    })
                    .unwrap();
                store.complete_pending_purge([7; 16]).unwrap();
            }
        }
        drop(store);
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        let floor = if covers_pruned { 0 } else { 2 };
        let expected = &b"abcdef"[floor as usize..];
        let view = store.hub_receiver_manifest(CUT).unwrap();
        assert_eq!(view.items[0].1, floor);
        let empty = store
            .read_hub_receiver_page(CUT, SESSION, STREAM, 0, 0)
            .unwrap()
            .range;
        assert_eq!(
            (empty.floor, empty.tail.as_slice()),
            (floor, &b"ab"[..floor as usize])
        );
        assert_eq!(joined_page(&store, floor..6).unwrap().bytes, expected);
        assert!(store.accept_hub_takeover(CUT).unwrap().is_empty());
        assert_eq!(joined_page(&store, floor..6).unwrap().bytes, expected);
        assert_eq!(store.hub_receiver_manifest(CUT).unwrap().items[0].1, floor);
        assert_eq!(
            store
                .session_stream_read_floor(SESSION, STREAM)
                .unwrap()
                .map_or(0, |(floor, _)| floor),
            floor
        );
        assert_eq!(
            store
                .read_staging(|conn| lost::lost_through(conn, SESSION, STREAM))
                .unwrap(),
            (!covers_pruned).then_some(2)
        );
    }
}

#[test]
fn staged_taken_checks_and_requeues_a_stream_whose_floor_changed() {
    let dir = TestStore::new("staged-recheck-sibling");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    seed(&store, 1, STREAM, 0, Some(b"ab"), Some(b"ab"));
    queue(&store, CUT);
    let manifest = [
        item(0, STREAM, &[(1, 2)], b"ab"),
        item(1, "reserved:empty", &[], &[]),
    ];
    install(&store, CUT, &manifest);
    import(&store, &manifest[0], b"ab");
    store.finish_hub_takeover_parts(CUT).unwrap();
    // Same running state as the index, but no lifecycle clear proved this floor rise.
    floor(&store, STREAM, b"ab");
    drop(store);
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    import(&store, &manifest[1], &[]);
    let job = store.hub_takeover(CUT).unwrap().unwrap();
    assert_eq!(job.phase, HubTakeoverPhase::Importing);
    assert_eq!(job.imported, [false, true]);
    assert_conflict(
        store.read_hub_receiver_page(CUT, SESSION, STREAM, 0, 0),
        "cut_import_pending",
    );
    assert!(store
        .read_hub_receiver_page(CUT, SESSION, "reserved:empty", 0, 0)
        .is_ok());
    import(&store, &manifest[0], b"ab");
    assert_eq!(
        store.hub_takeover(CUT).unwrap().unwrap().phase,
        HubTakeoverPhase::Taken
    );
    store
        .with_conn_fenced(|conn| {
            let floors = crate::test_history_tables().floors;
            conn.execute(
                &format!("UPDATE {floors} SET sha_tail=X'7879' WHERE session_ref=?1 AND stream=?2"),
                params![SESSION, STREAM],
            )?;
            Ok(())
        })
        .unwrap();
    assert_conflict(store.accept_hub_takeover(CUT), "cut_import_conflict");
    assert_eq!(
        store.hub_takeover(CUT).unwrap().unwrap().phase,
        HubTakeoverPhase::Taken
    );
    store.abort_hub_takeover(CUT).unwrap();
}

#[test]
fn staged_install_latch_cannot_be_replaced_even_if_the_later_latch_is_removed() {
    for taken in [false, true] {
        let dir = TestStore::new("staged-latch-changed");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        queue(&store, CUT);
        queue(&store, NEXT);
        let manifest = [item(0, STREAM, &[(1, 1)], b"a")];
        install(&store, CUT, &manifest);
        if taken {
            import(&store, &manifest[0], b"a");
            store.finish_hub_takeover_parts(CUT).unwrap();
        }
        store
            .with_conn_fenced(|conn| {
                conn.execute(
                    "INSERT INTO session_hub_latches(session_ref,cut_id) VALUES(?1,?2)",
                    params![SESSION, NEXT],
                )?;
                if !taken {
                    conn.execute(
                        "DELETE FROM session_hub_latches WHERE session_ref=?1",
                        [SESSION],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        drop(store);
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        if taken {
            assert_conflict(store.accept_hub_takeover(CUT), "cut_import_conflict");
        } else {
            assert_conflict(
                attempt(&store, CUT, &manifest[0], b"a"),
                "cut_import_conflict",
            );
        }
        store.abort_hub_takeover(CUT).unwrap();
        store.read_staging(|conn| {
            let revision: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM session_staged_live_revisions WHERE session_ref=?1)", [SESSION], |r| r.get(0))?;
            assert!(!revision);
            let latch: Option<Vec<u8>> = conn.query_row("SELECT cut_id FROM session_hub_latches WHERE session_ref=?1", [SESSION], |r| r.get(0)).optional()?;
            assert_eq!(latch.as_deref(), taken.then_some(NEXT.as_slice()));
            Ok(())
        }).unwrap();
    }
}

#[test]
fn staged_accept_compares_the_current_latch_with_the_saved_one() {
    let dir = TestStore::new("staged-accept-latch-identity");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    queue(&store, CUT);
    queue(&store, NEXT);
    let manifest = [item(0, STREAM, &[], &[])];
    install(&store, CUT, &manifest);
    import(&store, &manifest[0], &[]);
    store.finish_hub_takeover_parts(CUT).unwrap();
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO session_hub_latches(session_ref,cut_id) VALUES(?1,?2)",
                params![SESSION, NEXT],
            )?;
            // Check the saved-value comparison independently of the change detector.
            conn.execute(
                "UPDATE session_staged_live_revisions SET latch_changed=0 WHERE session_ref=?1",
                [SESSION],
            )?;
            Ok(())
        })
        .unwrap();
    assert_conflict(store.accept_hub_takeover(CUT), "cut_import_conflict");
    assert_eq!(
        store.hub_takeover(CUT).unwrap().unwrap().phase,
        HubTakeoverPhase::Taken
    );
}

#[test]
fn staged_abort_drops_the_receiver_fence_and_allows_the_next_append() {
    let dir = TestStore::new("staged-abort-unlocks-session");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    queue(&store, CUT);
    install(&store, CUT, &[item(0, STREAM, &[], &[])]);
    let raw = engram_core::session_index::encode_record_frame(STREAM, 0, b"live").unwrap();
    assert!(store.append_session_wal(SESSION, &raw).is_err());
    store
        .with_conn_fenced(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER reject_fence_delete BEFORE DELETE ON session_hub_receiver_fences
         BEGIN SELECT RAISE(ABORT,'test fault deleting receiver fence'); END;",
            )
        })
        .unwrap();
    let error = store.abort_hub_takeover(CUT).unwrap_err();
    assert!(error
        .to_string()
        .contains("test fault deleting receiver fence"));
    assert_eq!(
        store.hub_takeover(CUT).unwrap().unwrap().phase,
        HubTakeoverPhase::Importing
    );
    assert!(store.append_session_wal(SESSION, &raw).is_err());
    store
        .with_conn_fenced(|conn| conn.execute_batch("DROP TRIGGER reject_fence_delete;"))
        .unwrap();
    store.abort_hub_takeover(CUT).unwrap();
    let remaining = store
        .read_staging(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM session_hub_receiver_fences WHERE cut_id=?1",
                [CUT],
                |r| get_unsigned::<usize>(r, 0),
            )
        })
        .unwrap();
    assert_eq!(remaining, 0);
    assert_eq!(store.append_session_wal(SESSION, &raw).unwrap(), 1);
    assert_eq!(store.read_session_wal(SESSION, 1, 1).unwrap(), raw);
}

#[test]
fn staged_clear_during_copy_or_before_publish_retries_from_the_new_floor() {
    for before_publish in [false, true] {
        let dir = TestStore::new("staged-clear-restarts-proof");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        let prefix = vec![b'a'; 18 * MIB + 1];
        let split = 9 * MIB + 1;
        seed(&store, 1, STREAM, 0, None, Some(&prefix[..1]));
        seed(
            &store,
            2,
            STREAM,
            1,
            Some(&prefix[1..split]),
            Some(&prefix[..split]),
        );
        seed(
            &store,
            3,
            STREAM,
            split as u64,
            Some(&prefix[split..]),
            Some(&prefix),
        );
        queue(&store, CUT);
        let ends = [(4, prefix.len() as u64 + 2)];
        let manifest = [shortened(STREAM, &prefix, b"bc", &ends)];
        install(&store, CUT, &manifest);
        let cleared = Cell::new(false);
        let clear = || {
            if !cleared.replace(true) {
                store.clear_for_unenroll().unwrap();
            }
        };
        let mut passes = 0;
        let attempt = store.import_hub_takeover_stream_with_progress(
            CUT,
            &manifest[0],
            None,
            MIB + 128,
            || {
                passes += 1;
                if before_publish && passes == 2 {
                    clear();
                }
                Ok(&b"bc"[..])
            },
            || {
                if !before_publish {
                    clear();
                }
            },
        );
        assert!(attempt
            .unwrap_err()
            .to_string()
            .contains("live stream changed during staging"));
        assert!(cleared.get());
        assert_conflict(
            store.read_hub_receiver_page(CUT, SESSION, STREAM, 0, 0),
            "cut_import_pending",
        );
        drop(store);
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        import(&store, &manifest[0], b"bc");
        store.finish_hub_takeover_parts(CUT).unwrap();
        assert_eq!(
            store.hub_takeover(CUT).unwrap().unwrap().phase,
            HubTakeoverPhase::Taken
        );
        let page = store
            .read_hub_receiver_page(CUT, SESSION, STREAM, 1, 2)
            .unwrap();
        assert_eq!(
            (
                page.range.floor,
                page.range.tail.as_slice(),
                page.range.bytes.as_slice()
            ),
            (1, &b"a"[..], &b"aa"[..])
        );
        let lost = store
            .read_staging(|conn| {
                conn.query_row(
            "SELECT lost_through FROM session_lost_prefixes WHERE session_ref=?1 AND stream=?2",
            params![SESSION, STREAM], |r| get_unsigned::<u64>(r, 0),
        )
            })
            .unwrap();
        assert_eq!(lost, page.range.floor);
        assert!(store.accept_hub_takeover(CUT).unwrap().is_empty());
        assert_eq!(store.hub_receiver_manifest(CUT).unwrap().items[0].1, 1);
        assert_eq!(
            store
                .read_staging(|conn| lost::lost_through(conn, SESSION, STREAM))
                .unwrap(),
            None
        );
    }
}

#[test]
fn staged_revision_trigger_probes_only_the_session_key_for_an_ordinary_append() {
    let dir = TestStore::new("staged-probe-query-plan");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let names = crate::test_history_tables();
    store.with_conn_fenced(|conn| {
        conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_TRIGGER_EQP, true)?;
        for insert in [
            format!("INSERT INTO {} (session_ref,seq,bytes) VALUES(zeroblob(16),1,X'61')", names.records),
            format!("INSERT INTO {} (session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail)
                VALUES(zeroblob(16),1,'stream',0,1,zeroblob(32),X'61')", names.index),
            "INSERT INTO session_generation_wal_records (generation_id,session_ref,seq,bytes) VALUES(1,zeroblob(16),1,X'61')".into(),
            "INSERT INTO session_generation_record_index (generation_id,session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail)
                VALUES(1,zeroblob(16),1,'stream',0,1,zeroblob(32),X'61')".into(),
        ] {
            let mut query = conn.prepare(&format!("EXPLAIN QUERY PLAN {insert}"))?;
            let plan = query.query_map([], |row| row.get::<_, String>(3))?.collect::<rusqlite::Result<Vec<_>>>()?;
            let revision: Vec<_> = plan.iter().filter(|line| line.contains("session_staged_live_revisions")).collect();
            assert!(!revision.is_empty(), "missing revision trigger: {plan:?}");
            assert!(revision.iter().all(|line| line.contains("SEARCH") && line.contains("session_ref=?")), "{plan:?}");
        }
        Ok(())
    }).unwrap();
}
