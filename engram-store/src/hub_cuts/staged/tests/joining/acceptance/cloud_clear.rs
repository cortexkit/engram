use super::*;

const SIBLING: &str = "reserved:sibling";

pub(super) fn tail() -> crate::CompletedTailUploadRow {
    crate::CompletedTailUploadRow {
        claim: crate::PendingTailClaimRow {
            session_ref: SESSION,
            claim_seq: 19,
            first_seq: 7,
            last_seq: 9,
            object_id: [19; 16],
            wire_len: 1,
            wire_b3: [20; 32],
            account_generation: 1,
            key_epoch: 1,
        },
        raw_len: 1,
        raw_b3: [21; 32],
        wire_len: 1,
        wire_b3: [22; 32],
    }
}

#[test]
fn staged_accept_clears_upload_coverage_for_held_and_retired_prefixes() {
    for held in [false, true] {
        for upload in ["pending", "completed", "running", "mark", "none"] {
            let dir = TestStore::new("accept-clears-old-upload");
            let store = EngramStore::open(&dir.descriptor()).unwrap();
            if held {
                seed(&store, 1, STREAM, 0, Some(b"a"), Some(b"a"));
                stored_end(&store, STREAM, 1);
            } else {
                queue_mode(&store, NEXT, ReceiverMode::InPlace);
                let old = item(0, STREAM, &[(1, 1)], b"a");
                install(&store, NEXT, std::slice::from_ref(&old));
                assert!(attempt(&store, NEXT, &old, b"a").unwrap());
                store.accept_hub_takeover(NEXT).unwrap();
                store.release_hub_takeover(NEXT).unwrap();
            }
            let tail = tail();
            match upload {
                "mark" => store.put_writer_uploaded_through(SESSION, 9).unwrap(),
                "none" => store.put_writer_uploaded_through(SESSION, 2).unwrap(),
                _ => {
                    store.put_pending_tail_claim(&tail.claim).unwrap();
                    if upload == "completed" {
                        store.complete_tail_upload(&tail).unwrap();
                    }
                }
            }
            queue(&store, CUT);
            let incoming = shortened(STREAM, b"wxyz", b"!", &[(3, 5)]);
            taken(&store, CUT, &[incoming], &[b"!"]);
            let late_result = || {
                let receipt = engram_core::cloud::v3::session::Uploaded {
                    batch_id: engram_core::cloud::v3::session::Hex([15; 16]),
                    object_id: engram_core::cloud::v3::session::Hex(tail.claim.object_id),
                    receipt: engram_core::cloud::v3::session::Hex([16; 16]),
                };
                assert!(store
                    .complete_tail_upload_v3(&tail, Some(&receipt))
                    .is_err());
            };
            if upload == "running" {
                std::thread::scope(|scope| {
                    let (started, waiting) = std::sync::mpsc::channel();
                    let (accepted, finish) = std::sync::mpsc::channel();
                    scope.spawn(move || {
                        started.send(()).unwrap();
                        finish.recv().unwrap();
                        late_result();
                    });
                    waiting.recv().unwrap();
                    store.accept_hub_takeover(CUT).unwrap();
                    accepted.send(()).unwrap();
                });
            } else {
                store.accept_hub_takeover(CUT).unwrap();
            }
            drop(store);

            let store = EngramStore::open(&dir.descriptor()).unwrap();
            assert_eq!(
                store.writer_uploaded_through(SESSION).unwrap(),
                (!held && upload == "none").then_some(2),
                "held={held}, upload={upload}"
            );
            assert!(store.pending_tail_claim(SESSION).unwrap().is_none());
            if upload == "none" {
                assert_conflict(
                    store.put_pending_tail_claim(&tail.claim),
                    "lease_unavailable",
                );
                let mut unrelated = tail.claim.clone();
                unrelated.session_ref = OTHER;
                store.put_pending_tail_claim(&unrelated).unwrap();
            }
            assert!(store.completed_tail_uploads(SESSION).unwrap().is_empty());
            assert!(store
                .session_upload_receipts_v3(SESSION)
                .unwrap()
                .is_empty());
            let held_count = store
                .read_staging(|conn| count_rows(conn, "session_active_held_ranges"))
                .unwrap();
            assert_eq!(held_count, u64::from(held), "held={held}, upload={upload}");
            assert_eq!(joined_page(&store, 4..5).unwrap().bytes, b"!");
            assert!(store.read_session_wal(SESSION, 1, 1).is_err());
        }
    }
}

fn set_fold_floor(store: &EngramStore, floor: i64) {
    store.with_conn_fenced(|conn| conn.execute(
        "INSERT INTO writer_fold_watermarks(session_ref,covered_through,retention_floor,completed_token_seq,completed_header_hash)
         VALUES(?1,2,?2,1,zeroblob(32))", params![SESSION, floor],
    )).unwrap();
}

#[test]
fn sealed_sources_keep_only_the_first_saved_fold_floor_across_holds() {
    for (archive, legacy_binding) in [(false, true), (true, false)] {
        let dir = TestStore::new("clear-frozen-source");
        let store = EngramStore::open(&dir.descriptor())
            .unwrap()
            .enrollment_scope()
            .unwrap();
        seed(&store, 1, STREAM, 0, None, Some(b"a"));
        seed(&store, 2, STREAM, 1, Some(b"b"), Some(b"ab"));
        stored_end(&store, STREAM, 2);
        store.with_conn_fenced(|conn| conn.execute(
            "INSERT INTO lease_state(session_ref,state,classification_term,updated_at) VALUES(?1,'active',1,0)", [SESSION],
        )).unwrap();
        set_fold_floor(&store, 3);
        let mut running = RunningSha256::new();
        running.update(b"ab");
        let item = CutItem {
            session_ref: SESSION,
            stream: STREAM.into(),
            end_offset: 2,
            digest: running.finish(),
        };
        let id = [10; 16];
        let row = seal_source(&store, id, &item, archive);
        if legacy_binding {
            store
                .with_conn_fenced(|conn| {
                    conn.execute("DELETE FROM session_cut_generations WHERE cut_id=?1", [id])
                })
                .unwrap();
        }
        queue(&store, CUT);
        taken(
            &store,
            CUT,
            &[shortened(STREAM, b"wxyz", b"+", &[(3, 5)])],
            &[b"+"],
        );
        store.accept_hub_takeover(CUT).unwrap();
        store.release_hub_takeover(CUT).unwrap();
        let frame = engram_core::session_index::encode_record_frame(STREAM, 0, b"a").unwrap();
        assert_eq!(
            sealed_frame(&store, &row, &item, frame.clone()).unwrap(),
            b"ab"
        );
        assert!(store.read_session_wal(SESSION, 1, 1).is_err());
        set_fold_floor(&store, 1);
        store.put_writer_uploaded_through(SESSION, 4).unwrap();
        queue(&store, NEXT);
        taken(
            &store,
            NEXT,
            &[shortened(STREAM, b"wxyz+", b"!", &[(4, 6)])],
            &[b"!"],
        );
        store.accept_hub_takeover(NEXT).unwrap();
        drop(store);
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        assert_eq!(sealed_frame(&store, &row, &item, frame).unwrap(), b"ab");
        store.read_staging(|conn| {
            assert_eq!(conn.query_row(
                "SELECT cloud_read_mode,saved_fold_floor FROM session_cut_generations WHERE cut_id=?1 AND session_ref=?2",
                params![id, SESSION], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )?, ("saved_floor".into(), 3));
            Ok(())
        }).unwrap();
    }
}

pub(super) fn seal_source(
    store: &EngramStore,
    id: [u8; 16],
    item: &CutItem,
    archive: bool,
) -> CutRow {
    let items = std::slice::from_ref(item);
    let outcome = if archive {
        store
            .seal_archive_session_cut(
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
            .unwrap()
            .outcome
    } else {
        store
            .seal_hub_session_cut(id, items, [1; 16], [2; 16])
            .unwrap()
            .outcome
    };
    let CutOutcome::Row(row) = outcome else {
        panic!("initial seal refused: {outcome:?}")
    };
    row
}

fn sealed_frame(
    store: &EngramStore,
    row: &CutRow,
    item: &CutItem,
    raw: Vec<u8>,
) -> Result<Vec<u8>, HubSourceReadError> {
    let range = store
        .verify_hub_source_range(row, item)?
        .expect("frozen range");
    store.read_hub_source_frame_with_cloud_policy(
        SESSION,
        &item.stream,
        HubFrameRange {
            cut_id: row.cut_id,
            floor: range.floor,
            chaining: range.chaining,
            tail: &range.tail,
            records: &range.records,
        },
        range.floor..item.end_offset,
        |missing, mode| {
            assert_ne!(mode, HubSourceCloudMode::LiveFloor);
            assert_eq!(missing, [1]);
            Ok(BTreeMap::from([(1, raw)]))
        },
    )
}

#[test]
fn staged_accept_clear_for_signed_floor_preserves_cloud_only_sibling() {
    let dir = TestStore::new("clear-with-cloud-only-sibling");
    let without_backup = EngramStore::open(&dir.descriptor()).unwrap();
    let store = without_backup.enrollment_scope().unwrap();
    seed(&store, 1, SIBLING, 0, None, Some(b"a"));
    seed(&store, 2, STREAM, 0, Some(b"b"), Some(b"b"));
    let head = [22; 16];
    let account = [23; 16];
    store
        .put_session_protected_union(SESSION, head, 1, &[head])
        .unwrap();
    let signed = || retention::SessionConfirmedState {
        last_seq: 2,
        streams: vec![engram_core::commit::SessionStream {
            label: STREAM.into(),
            floor: 1,
            end: 1,
            sha_chaining: RunningSha256::new().chaining_value(),
            sha_tail: b"b".to_vec(),
        }],
        reservations: vec![],
    };
    store
        .with_conn_fenced(|conn| retention::write_confirmed_state(conn, SESSION, &signed()))
        .unwrap();
    queue(&store, CUT);
    let sibling = HubImportItem {
        index: 1,
        ..shortened(SIBLING, b"a", b"+", &[(4, 2)])
    };
    taken(
        &store,
        CUT,
        &[item(0, STREAM, &[(2, 1), (3, 2)], b"bc"), sibling],
        &[b"bc", b"+"],
    );
    store
        .accept_hub_takeover_with_account(CUT, || Ok(Some(account)))
        .unwrap();
    store
        .read_staging(|conn| {
            assert!(retention::confirmed_state(conn, SESSION)?.is_none());
            let (saved_head, saved_account): (Vec<u8>, Vec<u8>) = conn.query_row(
                "SELECT saved_head,saved_head_account FROM session_container_records WHERE session_ref=?1",
                [SESSION], |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            assert_eq!(saved_head, head);
            assert_eq!(saved_account, account);
            assert_eq!(count_rows(conn, "session_active_held_ranges")?, 0);
            assert_eq!(lost::lost_through(conn, SESSION, SIBLING)?, None);
            assert_eq!(
                retention::floor_state(conn, SESSION, SIBLING)?.unwrap().0,
                0
            );
            Ok(())
        })
        .unwrap();
    let position = store.session_read_position(SESSION, SIBLING).unwrap();
    assert!(position.old_container);
    let fetch = |payload| {
        move |missing: &[u64]| {
            assert_eq!(missing, [1]);
            Ok(BTreeMap::from([(
                1,
                engram_core::session_index::encode_record_frame(SIBLING, 0, payload).unwrap(),
            )]))
        }
    };
    assert_eq!(
        store
            .read_isolated_session_range(SESSION, SIBLING, &position, 0..2, fetch(b"a"))
            .unwrap(),
        b"a+"
    );
    assert!(matches!(
        store.read_isolated_session_range(SESSION, SIBLING, &position, 0..2, fetch(b"z")),
        Err(HubSourceReadError::Mismatch)
    ));
    assert!(matches!(
        store.read_isolated_session_range(SESSION, SIBLING, &position, 0..2, |_| Err(
            HubSourceReadError::Gone
        )),
        Err(HubSourceReadError::Gone)
    ));
    assert_eq!(
        store
            .read_isolated_session_range(SESSION, SIBLING, &position, 1..2, |_| panic!(
                "present bytes need no cloud"
            ))
            .unwrap(),
        b"+"
    );
    assert_eq!(
        store
            .read_hub_receiver_page(CUT, SESSION, SIBLING, 1, 1)
            .unwrap()
            .range
            .bytes,
        b"+"
    );
    assert_conflict(
        store.read_hub_receiver_page(CUT, SESSION, SIBLING, 0, 2),
        "unavailable",
    );
    let items = store.hub_takeover(CUT).unwrap().unwrap().items;
    let sibling = items.iter().find(|item| item.stream == SIBLING).unwrap();
    // Without a cloud backup, nobody could bring back the sibling's prefix.
    assert!(matches!(
        without_backup
            .seal_hub_session_cut([18; 16], &items, [1; 16], [2; 16])
            .unwrap()
            .outcome,
        CutOutcome::Refused { code, .. } if code == "cut_range_not_local"
    ));
    let CutOutcome::Row(with_record) = store
        .seal_hub_session_cut([19; 16], &items, [1; 16], [2; 16])
        .unwrap()
        .outcome
    else {
        panic!("cut should seal with its index-only sibling")
    };
    // A successful cloud bind removes the container record without setting a fold
    // watermark. The next cut must still be able to fetch via its index.
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM session_container_records WHERE session_ref=?1",
                [SESSION],
            )
        })
        .unwrap();
    let CutOutcome::Row(after_record) = store
        .seal_hub_session_cut([20; 16], &items, [1; 16], [2; 16])
        .unwrap()
        .outcome
    else {
        panic!("the fold floor has not been reinstalled")
    };
    drop((store, without_backup));
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    for row in [with_record, after_record] {
        let frame =
            |payload| engram_core::session_index::encode_record_frame(SIBLING, 0, payload).unwrap();
        assert_eq!(
            sealed_frame(&store, &row, sibling, frame(b"a")).unwrap(),
            b"a+"
        );
        assert!(matches!(
            sealed_frame(&store, &row, sibling, frame(b"z")),
            Err(HubSourceReadError::Unavailable(_))
        ));
    }
}
