use super::*;

fn source_item(session: [u8; 16], stream: &str, bytes: &[u8]) -> CutItem {
    let incoming = item(0, stream, &[], bytes);
    CutItem {
        session_ref: session,
        stream: stream.into(),
        end_offset: incoming.end_offset,
        digest: incoming.digest,
    }
}

fn seal(store: &EngramStore, id: [u8; 16], items: &[CutItem], archive: bool) {
    let sealed = if archive {
        store.seal_archive_session_cut(
            id,
            items,
            [1; 16],
            &crate::archives::ArchiveSealRequest {
                protection: crate::archives::ArchiveSealProtection::Password {
                    ticket_fingerprint: [4; 32],
                },
                label_json: "{}",
                created_at: 20,
                owner: None,
            },
        )
    } else {
        store.seal_hub_session_cut(id, items, [1; 16], [2; 16])
    };
    assert!(matches!(sealed.unwrap().outcome, CutOutcome::Row(_)));
}

fn finish(store: &EngramStore, id: [u8; 16], archive: bool) {
    if archive {
        assert!(store.finish_archive_write(id, 1, [9; 32]).unwrap());
    } else {
        store
            .with_conn_fenced(|conn| {
                conn.execute(
                    "UPDATE session_hub_upload_jobs SET objects=object_count WHERE cut_id=?1",
                    [id],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(store
            .finish_hub_source_upload(id, [7; 32], &[8; 80])
            .unwrap());
    }
}

fn handoff(store: &EngramStore, id: [u8; 16], archive: bool) -> CutOutcome {
    if archive {
        store.release_archive_source(id)
    } else {
        store.start_hub_source_handoff(id, true)
    }
    .unwrap()
}

fn refused(store: &EngramStore, id: [u8; 16], archive: bool, expected: &str) {
    let outcome = handoff(store, id, archive);
    assert!(
        matches!(&outcome, CutOutcome::Refused { code, .. } if code == expected),
        "{outcome:?}"
    );
    assert!(!store.session_cut(id).unwrap().unwrap().handoff_started);
    store
        .read_staging(|conn| {
            for table in [
                "session_handed_off",
                "session_hub_latches",
                "session_hub_handoff_progress",
            ] {
                assert_eq!(count_rows(conn, table)?, 0, "{table}");
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn staged_handoff_and_seal_reject_index_only_and_framed_only_unnamed_streams() {
    let sibling = "reserved:without-offset";
    for (archive, framed) in [(false, false), (false, true), (true, false), (true, true)] {
        let dir = TestStore::new("handoff-unnamed-history");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        let earlier_session = [1; 16];
        let items = [
            source_item(earlier_session, STREAM, b""),
            source_item(SESSION, STREAM, b""),
        ];
        seal(&store, CUT, &items, archive);
        finish(&store, CUT, archive);
        // A legacy stream can have history without an offset row.
        seed(
            &store,
            1,
            sibling,
            0,
            framed.then_some(&b"x"[..]),
            (!framed).then_some(&b"x"[..]),
        );
        refused(&store, CUT, archive, "cut_end_mismatch");
        store.read_staging(|conn| {
            let marks: i64 = conn.query_row(
                "SELECT count(*) FROM session_cut_generations WHERE cut_id=?1 AND handoff_checked=1",
                [CUT], |r| r.get(0),
            )?;
            assert_eq!(marks, 0);
            Ok(())
        }).unwrap();

        let sealed = if archive {
            store.seal_archive_session_cut(
                NEXT,
                &items,
                [1; 16],
                &crate::archives::ArchiveSealRequest {
                    protection: crate::archives::ArchiveSealProtection::Password {
                        ticket_fingerprint: [4; 32],
                    },
                    created_at: 20,
                    owner: None,
                    label_json: "{}",
                },
            )
        } else {
            store.seal_hub_session_cut(NEXT, &items, [1; 16], [2; 16])
        }
        .unwrap();
        assert!(
            matches!(sealed.outcome, CutOutcome::Refused { code, .. } if code == "cut_container_incomplete")
        );
        assert!(store.session_cut(NEXT).unwrap().is_none());
    }
}

#[test]
fn staged_handoff_refuses_the_whole_cut_while_a_session_is_importing_or_taken() {
    for archive in [false, true] {
        let dir = TestStore::new("handoff-receiver-fence");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        let items = [
            source_item(SESSION, STREAM, b""),
            source_item(OTHER, STREAM, b""),
        ];
        seal(&store, CUT, &items, archive);
        store
            .with_conn_fenced(|conn| {
                // Cuts sealed before history generations had no binding to mark.
                conn.execute("DELETE FROM session_cut_generations WHERE cut_id=?1", [CUT])?;
                Ok(())
            })
            .unwrap();
        queue(&store, NEXT);
        let incoming = HubImportItem {
            session_ref: OTHER,
            ..item(0, STREAM, &[], b"")
        };
        install(&store, NEXT, std::slice::from_ref(&incoming));
        // Writing the archive isn't a handoff, even while the fence is up.
        finish(&store, CUT, archive);
        refused(&store, CUT, archive, "cut_pending_handoff");
        assert!(attempt(&store, NEXT, &incoming, b"").unwrap());
        store.finish_hub_takeover_parts(NEXT).unwrap();
        drop(store);
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        assert_eq!(
            store.hub_takeover(NEXT).unwrap().unwrap().phase,
            HubTakeoverPhase::Taken
        );
        refused(&store, CUT, archive, "cut_pending_handoff");
        store
            .read_staging(|conn| {
                let bindings: i64 = conn.query_row(
                    "SELECT count(*) FROM session_cut_generations WHERE cut_id=?1",
                    [CUT],
                    |r| r.get(0),
                )?;
                let reservations: i64 = conn.query_row(
                    "SELECT count(*) FROM session_cut_containers WHERE cut_id=?1",
                    [CUT],
                    |r| r.get(0),
                )?;
                assert_eq!((bindings, reservations), (0, 2));
                Ok(())
            })
            .unwrap();

        store.abort_hub_takeover(NEXT).unwrap();
        assert!(matches!(handoff(&store, CUT, archive), CutOutcome::Row(_)));
        store.read_staging(|conn| {
            let marked: i64 = conn.query_row(
                "SELECT count(*) FROM session_cut_generations WHERE cut_id=?1 AND handoff_checked=1 AND generation_id IS NULL",
                [CUT], |r| r.get(0),
            )?;
            assert_eq!(marked, 2);
            Ok(())
        }).unwrap();
    }
}

#[test]
fn staged_handoff_checks_ends_digests_and_unnamed_streams_before_latching() {
    let sibling = "reserved:new";
    for (archive, extra, wrong_digest) in [
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let dir = TestStore::new("handoff-after-accept");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        assert_eq!(held::append(&store, STREAM, 0, b"a"), 1);
        seal(&store, CUT, &[source_item(SESSION, STREAM, b"a")], archive);

        queue(&store, NEXT);
        if extra {
            let items = [
                item(0, STREAM, &[(1, 1)], b"a"),
                item(1, sibling, &[(2, 1)], b"b"),
            ];
            taken(&store, NEXT, &items, &[b"a", b"b"]);
        } else if wrong_digest {
            taken(&store, NEXT, &[item(0, STREAM, &[(1, 1)], b"a")], &[b"a"]);
            store
                .with_conn_fenced(|conn| {
                    // Import correctly refuses conflicting overlap. Give the sealed
                    // item another digest to exercise the equal-end handoff check.
                    let mut row = cut_load(conn, CUT)?.unwrap();
                    row.items =
                        engram_core::cut::encode_items(&[source_item(SESSION, STREAM, b"b")])
                            .unwrap();
                    cut_save(conn, &row)
                })
                .unwrap();
        } else {
            // The archive keeps the original byte even when the new copy has a gap.
            let incoming = shortened(STREAM, b"xy", b"z", &[(1, 3)]);
            taken(&store, NEXT, &[incoming], &[b"z"]);
        }
        store.accept_hub_takeover(NEXT).unwrap();
        finish(&store, CUT, archive);
        refused(
            &store,
            CUT,
            archive,
            if wrong_digest {
                "cut_digest_mismatch"
            } else {
                "cut_end_mismatch"
            },
        );
        assert!(store
            .session_cut_fence(SESSION)
            .unwrap()
            .is_some_and(|(cut, handed_off)| cut == CUT && !handed_off));
        if archive {
            assert!(store.archive_record(CUT).unwrap().is_some());
            assert!(matches!(
                store.abort_archive_source(CUT).unwrap(),
                CutOutcome::Row(_)
            ));
            assert!(store.archive_record(CUT).unwrap().is_none());
            assert!(store.session_cut_fence(SESSION).unwrap().is_none());
            assert_eq!(
                store
                    .session_stream_digest(SESSION, STREAM, 3)
                    .unwrap()
                    .unwrap()
                    .digest,
                source_item(SESSION, STREAM, b"xyz").digest
            );
            store
                .read_staging(|conn| {
                    assert_eq!(count_rows(conn, "session_held_ranges")?, 1);
                    Ok(())
                })
                .unwrap();
        }
    }
}

#[test]
fn archive_keep_copy_closes_on_digest_mismatch_or_a_pending_incoming_cut() {
    for (pending, code) in [
        (false, "cut_digest_mismatch"),
        (true, "cut_pending_handoff"),
    ] {
        let dir = TestStore::new("archive-keep-copy");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        held::append(&store, STREAM, 0, b"a");
        let items = [source_item(SESSION, STREAM, b"a")];
        seal(&store, CUT, &items, true);
        finish(&store, CUT, true);
        if pending {
            queue(&store, NEXT);
            install(&store, NEXT, &[item(0, STREAM, &[(1, 1)], b"a")]);
        } else {
            store
                .with_conn_fenced(|conn| {
                    let mut row = cut_load(conn, CUT)?.unwrap();
                    row.items =
                        engram_core::cut::encode_items(&[source_item(SESSION, STREAM, b"b")])
                            .unwrap();
                    cut_save(conn, &row)
                })
                .unwrap();
        }
        refused(&store, CUT, true, code);
        let (outcome, ended) = store.release_archive_source_with_copy(CUT, true).unwrap();
        assert!(ended && matches!(outcome, CutOutcome::Row(row) if row.archive_kept_copy));
        assert!(store.archive_available_for_restore(CUT).unwrap());
        assert_eq!(
            store.session_cut_fence(SESSION).unwrap(),
            pending.then_some((NEXT, false))
        );
        assert!(store.pending_hub_handoffs().unwrap().is_empty());
    }
}

#[test]
fn staged_handoff_with_matching_history_keeps_the_legacy_copy_and_skips_its_cloud_release() {
    for archive in [false, true] {
        let dir = TestStore::new("handoff-container-mixed-cut");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        assert_eq!(held::append(&store, STREAM, 0, b"a"), 1);
        let items = [
            source_item(SESSION, STREAM, b"a"),
            source_item(OTHER, STREAM, b""),
        ];
        seal(&store, CUT, &items, archive);
        store
            .with_conn_fenced(|conn| {
                conn.execute("DELETE FROM session_cut_generations WHERE cut_id=?1", [CUT])?;
                Ok(())
            })
            .unwrap();
        queue(&store, NEXT);
        taken(&store, NEXT, &[item(0, STREAM, &[(1, 1)], b"a")], &[b"a"]);
        store.accept_hub_takeover(NEXT).unwrap();
        let comparison = store
            .container_comparison(SESSION, [30; 16])
            .unwrap()
            .unwrap();
        finish(&store, CUT, archive);
        assert!(matches!(handoff(&store, CUT, archive), CutOutcome::Row(_)));
        drop(store);

        let store = EngramStore::open(&dir.descriptor()).unwrap();
        let progress = if archive {
            store.archive_source(CUT).unwrap().unwrap().handoff
        } else {
            store.hub_source_cut(CUT).unwrap().unwrap().handoff
        };
        assert_eq!(progress[&cut_hex(&SESSION)], "released");
        assert_eq!(progress[&cut_hex(&OTHER)], "in_progress");
        let pending = store.pending_hub_handoffs().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].session_ref, OTHER);
        let repairs = store.handed_off_binding_candidates(None, 20).unwrap();
        assert_eq!(
            repairs.iter().map(|c| c.session_ref).collect::<Vec<_>>(),
            [OTHER]
        );
        assert!(!store
            .container_comparison_current(&comparison, None)
            .unwrap());
        assert!(store
            .container_comparison(SESSION, [30; 16])
            .unwrap()
            .is_none());
        assert_eq!(store.session_cut_fence(SESSION).unwrap(), Some((CUT, true)));
        assert!(store.accept_hub_takeover(NEXT).unwrap().is_empty());
        assert_eq!(store.session_cut_fence(SESSION).unwrap(), Some((CUT, true)));
        assert_eq!(store.session_cut_fence(OTHER).unwrap(), Some((CUT, true)));
        store.read_staging(|conn| {
            let binding: (Option<i64>, bool) = conn.query_row(
                "SELECT generation_id,handoff_checked FROM session_cut_generations WHERE cut_id=?1 AND session_ref=?2",
                params![CUT, SESSION], |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            assert_eq!(binding, (None, true));
            assert!(resolve_history(conn, HistoryScope::Live(SESSION))?.generation().sql_id().is_some());
            Ok(())
        }).unwrap();
    }
}

#[test]
fn staged_handoff_moves_write_authority_and_a_return_ends_the_earlier_latch() {
    use crate::{LeasePubOk, LeaseRow, LeaseState};

    let a_dir = TestStore::new("handoff-origin");
    let a = EngramStore::open(&a_dir.descriptor()).unwrap();
    let b_dir = TestStore::new("handoff-next-computer");
    let b = EngramStore::open(&b_dir.descriptor()).unwrap();
    let onward = [9; 16];
    let returned = [10; 16];
    let account = [30; 16];
    let first = || item(0, STREAM, &[(1, 1)], b"a");
    queue(&a, CUT);
    taken(&a, CUT, &[first()], &[b"a"]);
    assert!(a.accept_hub_takeover(CUT).unwrap().is_empty());
    let prior = a.container_comparison(SESSION, account).unwrap().unwrap();
    assert!(a.set_old_container_aside(&prior, 1).unwrap());
    // Keep an unrelated local seal and the moving cut's reservation for the other session.
    seal(&a, NEXT, &[source_item(SESSION, STREAM, b"a")], false);
    seal(
        &a,
        onward,
        &[
            source_item(SESSION, STREAM, b"a"),
            source_item(OTHER, STREAM, b""),
        ],
        false,
    );
    finish(&a, onward, false);
    a.with_conn_fenced(|conn| {
        crate::container_replacement::archive_restore::accept(conn, SESSION, CUT, true)
    })
    .unwrap();
    assert!(matches!(handoff(&a, onward, false), CutOutcome::Row(_)));
    // The next computer decides about the cloud's copy from here on.
    assert!(!a.has_archive_restore_proof(SESSION).unwrap());

    queue(&b, CUT);
    taken(&b, CUT, &[first()], &[b"a"]);
    b.abort_hub_takeover(CUT).unwrap();
    assert_eq!(a.session_cut_fence(SESSION).unwrap(), Some((onward, true)));
    queue(&b, onward);
    taken(&b, onward, &[first()], &[b"a"]);
    b.accept_hub_takeover(onward).unwrap();
    let append = |store: &EngramStore, offset, bytes: &[u8]| {
        store
            .append_isolated_session_record(
                SESSION,
                STREAM,
                Some(offset),
                bytes.len() as u64,
                |at| {
                    engram_core::session_index::encode_record_frame(STREAM, at, bytes)
                        .map_err(|e| e.to_string())
                },
            )
            .unwrap()
    };
    assert!(matches!(
        append(&a, 1, b"!"),
        DoorAppend::Fenced {
            handed_off: true,
            ..
        }
    ));
    let DoorAppend::Record(SessionRecordAppend::Appended { seq, .. }) = append(&b, 1, b"b") else {
        panic!("the receiver should be able to append before binding");
    };

    // The old head agrees through record 1. The receiver can bind it without
    // asking the origin to release a lease on its isolated copy.
    let scoped_b = b.enrollment_scope().unwrap();
    let comparison = scoped_b
        .container_comparison(SESSION, account)
        .unwrap()
        .unwrap();
    assert!(scoped_b
        .prepare_compared_container_bind(&comparison, 1)
        .unwrap());
    let lease = LeaseRow {
        session_ref: SESSION,
        state: LeaseState::Active,
        classification_term: Some(31),
        classification_token_hash: Some([32; 32]),
        classification_cloud_durable: Some(true),
        pub_ok: LeasePubOk::Ok,
        last_token_hash: Some([32; 32]),
        acquire_id: None,
        ack_through_seq: 1,
        renewal_deadline_unix_ms: Some(10_000),
    };
    let binding = old_container::ComparedContainerBinding {
        token_id: [33; 16],
        token_seq: 4,
        last_seq: 1,
        roots: vec![[33; 16]],
    };
    assert!(scoped_b
        .activate_compared_container(&comparison, &lease, Some(&binding), None)
        .unwrap());
    assert!(!b.session_has_old_container(SESSION).unwrap());
    seal(&b, returned, &[source_item(SESSION, STREAM, b"ab")], false);
    finish(&b, returned, false);
    assert!(matches!(handoff(&b, returned, false), CutOutcome::Row(_)));

    queue(&a, returned);
    let records = [(1, 1), (seq, 2)];
    let back = HubImportItem {
        seq_head: seq,
        ..item(0, STREAM, &records, b"ab")
    };
    taken(&a, returned, &[back], &[b"ab"]);
    assert_eq!(a.accept_hub_takeover(returned).unwrap(), [SESSION]);
    assert!(a.accept_hub_takeover(CUT).unwrap().is_empty());
    assert!(matches!(
        b.append_session_local_record(SESSION, STREAM, 2, 1, |_| unreachable!())
            .unwrap(),
        DoorAppend::Fenced {
            handed_off: true,
            ..
        }
    ));
    drop(a);
    let a = EngramStore::open(&a_dir.descriptor()).unwrap();
    // The unrelated seal still fences writes, but the earlier handoff does not.
    assert_eq!(a.session_cut_fence(SESSION).unwrap(), Some((NEXT, false)));
    assert_eq!(a.session_cut_fence(OTHER).unwrap(), Some((onward, true)));
    a.read_staging(|conn| {
        let reservations: i64 = conn.query_row(
            "SELECT count(*) FROM session_cut_containers WHERE cut_id=?1 AND session_ref=?2",
            params![onward, SESSION],
            |r| r.get(0),
        )?;
        assert_eq!(reservations, 0);
        Ok(())
    })
    .unwrap();
    assert!(matches!(
        a.abort_hub_source(NEXT, false).unwrap(),
        CutOutcome::Row(_)
    ));
    assert!(!a.container_comparison_current(&prior, None).unwrap());
    let fresh = a.container_comparison(SESSION, account).unwrap().unwrap();
    assert_eq!(fresh.cut(), returned);
    assert!(!fresh.set_aside());
    assert!(matches!(
        append(&a, 2, b"c"),
        DoorAppend::Record(SessionRecordAppend::Appended { .. })
    ));
}
