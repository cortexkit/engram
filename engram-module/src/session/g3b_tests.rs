mod session_v3_g3b {
    use super::*;
    use engram_worker_harness::proxy::RecordingProxy;
    use std::collections::BTreeMap;

    fn records(state: &EngramState, id: [u8; 16]) -> Vec<session::records::Record> {
        (0..6)
            .map(|n| {
                let record = session::records::Record {
                    stream: "host".into(),
                    offset: u64::from(n) * 900_000,
                    bytes: vec![n; 900_000],
                };
                state
                    .store
                    .as_ref()
                    .unwrap()
                    .append_session_record(id, "host", Some(record.offset), 900_000, |offset| {
                        assert_eq!(offset, record.offset);
                        session::records::encode(&record)
                    })
                    .unwrap();
                record
            })
            .collect()
    }

    #[test]
    fn g3b_native_frozen_fold_restarts_preserve_epoch_bindings_and_exact_records_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (case, point) in [
            "before_plan",
            "after_plan",
            "after_v3_claim",
            "after_v3_uploads",
            "after_cas_sent",
            "after_v3_cas",
        ]
        .into_iter()
        .enumerate()
        {
            let id = [0x30 + case as u8; 16];
            let Some((worker, path, state, _, mut params)) = session_v3_worker(id) else {
                return;
            };
            let proxy = RecordingProxy::start(worker.base_url()).unwrap();
            let target = cloud::CloudTarget::new(
                proxy.url(),
                params["accountJwt"].as_str().unwrap().into(),
                None,
            );
            params["workerUrl"] = proxy.url().into();
            session_fix_acquire(&state, &target, id);
            session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
            let expected = records(&state, id);
            let mut ks = state.enrollment().unwrap();
            WRITER_FOLD_CRASH.with(|p| p.set(Some(point)));
            let interrupted = state
                .drive_session_writer_once(&target, &ks, id, true)
                .err()
                .expect("the crash point must interrupt the writer");
            WRITER_FOLD_CRASH.with(|p| p.set(None));
            assert!(
                interrupted.1.contains(point),
                "must reach {point}: {interrupted:?}"
            );
            let pending = state
                .store
                .as_ref()
                .unwrap()
                .pending_writer_fold_plan(id)
                .unwrap();
            let saved = pending.as_ref().map(|plan| {
                reproduce_fold_uploads(state.store.as_ref().unwrap(), &ks, id, plan).unwrap()
            });
            drop(state);
            {
                let runtime = target.session_runtime(ks.account_id).unwrap();
                let mut runtime = runtime.lock().unwrap();
                runtime.receipts.clear();
                runtime.clear_upload_metadata(id);
            }
            let (_, state) = ceremony_test_state_at(path.clone());
            // A newly available write key must not reseal a frozen publication.
            ks.bmks.push((ks.bmks.last().unwrap().0 + 1, [0x77; 32]));
            let store = state.store.as_ref().unwrap();
            if let Some(plan) = pending {
                let replay = reproduce_fold_uploads(store, &ks, id, &plan).unwrap();
                let bindings = |uploads: &[session::writer::TailUpload]| {
                    uploads
                        .iter()
                        .map(|u| {
                            (
                                u.object_id,
                                (u.claim_seq, u.first_seq, u.last_seq, u.bytes.clone()),
                            )
                        })
                        .collect::<BTreeMap<_, _>>()
                };
                assert_eq!(bindings(&replay),bindings(saved.as_ref().unwrap()),"frozen identities, provenance and sealed bytes survive restart/key rotation at {point}");
                proxy.take_requests();
                reconcile_pending_fold(store, &target, &ks, id).unwrap();
                if store.pending_writer_fold_plan(id).unwrap().is_some() {
                    resume_writer_fold(store, &target, &ks, id, &plan).unwrap();
                } else {
                    assert!(
                        proxy.take_requests().iter().all(|r| r.method != "PUT"),
                        "a landed fold must complete locally, not upload again"
                    );
                }
                assert!(store.pending_writer_fold_plan(id).unwrap().is_none());
                let (_, token) = read_current_session_token(&target, &ks, id)
                    .unwrap()
                    .unwrap();
                let published = session::state::read_records(&target, &ks, &token.body)
                    .unwrap()
                    .0;
                assert_eq!(
                    published,
                    expected[..plan.last_seq as usize],
                    "bounded fold has no gaps or duplicates at {point}"
                );
            } else {
                assert_eq!(
                    store.session_wal_watermark(id).unwrap(),
                    expected.len() as u64
                );
            }
            // A final handoff drains every remaining bounded suffix, including
            // records beyond the first frozen fold's upload budget.
            state.session_handoff(&params).unwrap();
            let (_, token) = read_current_session_token(&target, &ks, id)
                .unwrap()
                .unwrap();
            assert_eq!(
                session::state::read_records(&target, &ks, &token.body)
                    .unwrap()
                    .0,
                expected
            );
            drop(state);
            std::fs::remove_dir_all(path).unwrap();
        }
    }

    #[test]
    fn g3b_native_fold_validates_all_retained_input_before_any_claim_or_put_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x3f; 16];
        let Some((worker, path, state, _, params)) = session_v3_worker(id) else {
            return;
        };
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        let target = cloud::CloudTarget::new(
            proxy.url(),
            params["accountJwt"].as_str().unwrap().into(),
            None,
        );
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        records(&state, id);
        let ks = state.enrollment().unwrap();
        WRITER_FOLD_CRASH.with(|p| p.set(Some("after_plan")));
        assert!(state
            .drive_session_writer_once(&target, &ks, id, true)
            .is_err());
        WRITER_FOLD_CRASH.with(|p| p.set(None));
        let store = state.store.as_ref().unwrap();
        let plan = store.pending_writer_fold_plan(id).unwrap().unwrap();
        assert!(plan.objects.iter().any(|o| o.sealed_metadata.is_none()));
        let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
        assert_eq!(
            db.execute(
                "UPDATE session_wal_records SET bytes=x'ff' WHERE session_ref=?1 AND seq=?2",
                rusqlite::params![id.as_slice(), plan.last_seq]
            )
            .unwrap(),
            1
        );
        proxy.take_requests();
        let error = resume_writer_fold(store, &target, &ks, id, &plan).unwrap_err();
        assert!(error.1.contains("fold WAL binding changed"), "{error:?}");
        let requests = proxy.take_requests();
        assert!(
            requests.iter().all(|r| r.method != "PUT"
                && !r
                    .json_body
                    .as_ref()
                    .is_some_and(|b| b["operation"] == "v3.session_claim_batch")),
            "validate every slab before admitting any upload: {requests:?}"
        );
        assert_eq!(store.pending_writer_fold_plan(id).unwrap(), Some(plan));
        assert_eq!(store.session_wal_watermark(id).unwrap(), 6);
        drop(db);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}

mod session_v3_g3b_import {
    use super::*;

    struct Limits;
    impl Drop for Limits {
        fn drop(&mut self) {
            WRITER_FOLD_LIMITS.with(|v| v.set(None));
        }
    }

    #[test]
    fn g3b_native_takeover_held_history_does_not_rewrite_records_real_worker() {
        import(7, false);
    }
    #[test]
    fn g3b_native_takeover_prefix_writes_only_missing_suffix_real_worker() {
        import(3, false);
    }
    #[test]
    fn g3b_native_takeover_refuses_different_held_bytes_real_worker() {
        import(2, true);
    }

    fn import(held: u64, conflict: bool) {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x40 + held as u8; 16];
        let Some((_worker, path, state, target, _params)) = session_worker_fixture(
            id,
            engram_worker_harness::HarnessBindings {
                cloud_plane_version: 3,
                ..Default::default()
            },
        ) else {
            return;
        };
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        WRITER_FOLD_LIMITS.with(|v| {
            v.set(Some(session::state::FoldLimits {
                tail_byte_budget: 64,
                fanout: 3,
                slots: 128,
            }))
        });
        let _limits = Limits;
        let ks = state.enrollment().unwrap();
        let record = |n: u64, wrong: bool| session::records::Record {
            stream: "s".into(),
            offset: n * 40,
            bytes: vec![if wrong { 99 } else { n as u8 }; 40],
        };
        let append = |store: &engram_store::EngramStore, n, wrong| {
            let record = record(n, wrong);
            store
                .append_session_record(id, "s", Some(record.offset), 40, |_| {
                    session::records::encode(&record)
                })
                .unwrap();
        };
        for n in 0..6 {
            append(state.store.as_ref().unwrap(), n, false);
            state
                .drive_session_writer_once(&target, &ks, id, true)
                .unwrap();
        }
        append(state.store.as_ref().unwrap(), 6, false);
        state
            .drive_session_writer_once(&target, &ks, id, false)
            .unwrap();
        let (blob, token) = read_current_session_token(&target, &ks, id)
            .unwrap()
            .unwrap();
        assert_eq!(token.body.last_seq, 7);
        assert!(!token.body.tails.is_empty());
        let head = session::state::read_authenticated_commit(
            &target,
            &ks,
            token.body.folded_commit.as_ref().unwrap(),
            None,
        )
        .unwrap();
        assert!(
            !head.history().closed_super_indexes.is_empty()
                || head.history().open_super_index.is_some(),
            "fixture must include indexed closed history, not just tails"
        );

        let (local_path, local) = session::state::tests::store();
        for n in 0..held {
            append(&local, n, conflict && n == 1);
        }
        local.put_writer_uploaded_through(id, held).unwrap();
        local
            .put_lease_state(&engram_store::LeaseRow {
                session_ref: id,
                state: engram_store::LeaseState::TakeoverVerify,
                classification_term: Some(token.body.term),
                classification_token_hash: Some([0; 32]),
                classification_cloud_durable: Some(false),
                pub_ok: engram_store::LeasePubOk::Ok,
                last_token_hash: None,
                acquire_id: None,
                ack_through_seq: 0,
                renewal_deadline_unix_ms: None,
            })
            .unwrap();
        let db = rusqlite::Connection::open(local_path.0.join("wal.db")).unwrap();
        db.execute_batch("CREATE TABLE import_writes(kind TEXT, seq INTEGER);
            CREATE TRIGGER observe_wal_insert AFTER INSERT ON session_wal_records BEGIN INSERT INTO import_writes VALUES('wal',NEW.seq); END;
            CREATE TRIGGER observe_wal_update AFTER UPDATE ON session_wal_records BEGIN INSERT INTO import_writes VALUES('wal',NEW.seq); END;
            CREATE TRIGGER observe_index_insert AFTER INSERT ON session_record_index BEGIN INSERT INTO import_writes VALUES('index',NEW.seq); END;
            CREATE TRIGGER observe_index_delete AFTER DELETE ON session_record_index BEGIN INSERT INTO import_writes VALUES('index',OLD.seq); END;
            CREATE TRIGGER observe_offset_insert AFTER INSERT ON session_stream_offsets BEGIN INSERT INTO import_writes VALUES('offset',0); END;
            CREATE TRIGGER observe_offset_update AFTER UPDATE ON session_stream_offsets BEGIN INSERT INTO import_writes VALUES('offset',0); END;").unwrap();
        let cache =
            session::read_cache::ReadCache::new(local_path.0.join("cache"), ks.account_id, id);
        let imported = import_verified_session_head(
            &local,
            &target,
            &ks,
            id,
            (&blob, &token),
            &cache,
            &mut |_| Ok(None),
        );
        if conflict {
            let error = imported.unwrap_err();
            assert_eq!(error.0, "takeover_verification_failed");
            assert!(error.1.contains("import WAL bytes conflict"), "{error:?}");
            assert_eq!(local.session_wal_watermark(id).unwrap(), held);
            let kept =
                session::records::decode(&local.read_session_wal(id, 1, held).unwrap()).unwrap();
            assert_eq!(kept[1].bytes, vec![99; 40]);
        } else {
            imported.unwrap();
            let count = |kind| {
                db.query_row(
                    "SELECT COUNT(*) FROM import_writes WHERE kind=?1",
                    [kind],
                    |r| r.get::<_, u64>(0),
                )
                .unwrap()
            };
            assert_eq!(count("wal"), 7 - held, "only missing WAL rows are written");
            assert_eq!(
                count("index"),
                7 - held,
                "held index rows are not rewritten"
            );
            assert!(count("offset") <= 8 - held);
            let seqs: Vec<u64> = db
                .prepare("SELECT seq FROM import_writes WHERE kind='wal' ORDER BY seq")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            assert_eq!(seqs, ((held + 1)..=7).collect::<Vec<_>>());
            assert_eq!(
                session::records::decode(&local.read_session_wal(id, 1, 7).unwrap()).unwrap(),
                (0..7).map(|n| record(n, false)).collect::<Vec<_>>()
            );
            assert_eq!(local.writer_uploaded_through(id).unwrap(), Some(7));
            assert_eq!(local.session_stream_offsets(id).unwrap()["s"], 280);
        }
        drop(db);
        drop(local);
        drop(local_path);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}

mod session_v3_g3b_compaction {
    use super::*;
    use engram_worker_harness::proxy::RecordingProxy;

    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            WRITER_FOLD_LIMITS.with(|p| p.set(None));
            WRITER_FOLD_CRASH.with(|p| p.set(None));
            session::lease_driver::TOKEN_CAS_TEST_HOOK.with(|p| p.borrow_mut().take());
        }
    }
    fn state(store: &engram_store::EngramStore, id: [u8; 16], value: engram_store::LeaseState) {
        let mut row = store.get_lease_state(id).unwrap().unwrap();
        row.state = value;
        store.put_lease_state(&row).unwrap();
    }
    fn floor(store: &engram_store::EngramStore, id: [u8; 16]) -> u64 {
        store.session_confirmed_state(id).unwrap().unwrap().streams[0].floor
    }
    fn trim(store: &engram_store::EngramStore, id: [u8; 16], floor: u64) {
        store
            .declare_session_checkpoint(id, "s", floor, 640, 3)
            .unwrap();
        store.request_session_trim(id, "s", floor, 3).unwrap();
    }

    #[test]
    fn g3b_native_compaction_sent_uncertainty_unsent_discard_and_restart_fences_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x57; 16];
        let Some((worker, path, daemon, _, mut params)) = session_worker_fixture(
            id,
            engram_worker_harness::HarnessBindings {
                cloud_plane_version: 3,
                ..Default::default()
            },
        ) else {
            return;
        };
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        params["workerUrl"] = proxy.url().into();
        let target = cloud::CloudTarget::new(
            proxy.url(),
            params["accountJwt"].as_str().unwrap().into(),
            None,
        );
        session_fix_acquire(&daemon, &target, id);
        session_fix_pub(&daemon, id, engram_store::LeasePubOk::Ok);
        WRITER_FOLD_LIMITS.with(|p| {
            p.set(Some(session::state::FoldLimits {
                tail_byte_budget: 64,
                fanout: 3,
                slots: 128,
            }))
        });
        let _reset = Reset;
        let ks = daemon.enrollment().unwrap();
        let store = daemon.store.as_ref().unwrap();
        for n in 0..16u64 {
            store
                .append_session_record(id, "s", Some(n * 40), 40, |offset| {
                    session::records::encode(&session::records::Record {
                        stream: "s".into(),
                        offset,
                        bytes: vec![n as u8; 40],
                    })
                })
                .unwrap();
            daemon
                .drive_session_writer_once(&target, &ks, id, true)
                .unwrap();
        }
        trim(store, id, 320);
        let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
        let below = || {
            db.query_row("SELECT COUNT(*) FROM session_record_index WHERE session_ref=?1 AND end_offset<=320", [id.as_slice()], |r| r.get::<_,u64>(0)).unwrap()
        };
        let held_below = below();
        assert_eq!(held_below, 8);
        let before = target.session_status(ks.account_id, id).unwrap()["tokenSeq"]
            .as_u64()
            .unwrap();
        session::lease_driver::TOKEN_CAS_TEST_HOOK.with(|p| {
            *p.borrow_mut() = Some(Box::new(|| {
                panic!("interrupt native compaction before CAS transport")
            }))
        });
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || daemon.drive_session_writer_once(&target, &ks, id, false)
        ))
        .is_err());
        let sent = store.pending_writer_fold_plan(id).unwrap().unwrap();
        assert_eq!(sent.kind, engram_store::WriterFoldKind::Compaction);
        assert!(store.writer_fold_cas_sent(id).unwrap());
        assert!(store.session_cas_intent_v3(id).unwrap().is_some());
        assert_eq!(
            below(),
            held_below,
            "uncommitted compaction cannot prune input"
        );
        let outcome = store
            .seal_session_cut(
                [0x58; 16],
                &[engram_core::cut::CutItem {
                    session_ref: id,
                    stream: "s".into(),
                    end_offset: 640,
                    digest: [0; 32],
                }],
                ks.device_pseudonym,
            )
            .unwrap();
        assert!(
            matches!(outcome,engram_store::CutOutcome::Refused {ref code,..} if code=="cut_trim_in_flight")
        );
        state(store, id, engram_store::LeaseState::Uncertain);
        proxy.take_requests();
        let _ = daemon.drive_session_writer_once(&target, &ks, id, false);
        let requests = proxy.take_requests();
        assert!(
            !requests.iter().any(|r| r
                .json_body
                .as_ref()
                .is_some_and(|b| b["operation"] == "v3.session_cas")),
            "uncertain authority must not resend a possibly in-flight compaction"
        );
        assert_eq!(store.pending_writer_fold_plan(id).unwrap(), Some(sent));
        assert_eq!(
            target.session_status(ks.account_id, id).unwrap()["tokenSeq"],
            before
        );
        state(store, id, engram_store::LeaseState::Active);
        daemon
            .drive_session_writer_once(&target, &ks, id, false)
            .unwrap();
        reconcile_pending_fold(store, &target, &ks, id).unwrap();
        assert_eq!(floor(store, id), 320);
        assert_eq!(
            store.writer_fold_state(id).unwrap().unwrap().barrier_count,
            2,
            "the pass barrier and completed compaction count toward the next fold"
        );
        let (_, committed) = read_current_session_token(&target, &ks, id)
            .unwrap()
            .unwrap();
        let mut retained = Vec::new();
        session::state::visit_records(&target, &ks, &committed.body, None, |seq, record| {
            retained.push((seq, record.offset));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            retained,
            (8..16).map(|n| (n + 1, n * 40)).collect::<Vec<_>>(),
            "trim keeps original WAL sequences and offsets"
        );
        let committed_requests = proxy.take_requests();
        let committed_cas: Vec<_> = committed_requests
            .iter()
            .filter_map(|r| r.json_body.as_ref())
            .filter(|b| b["operation"] == "v3.session_cas")
            .collect();
        assert_eq!(committed_cas.len(), 1);
        assert!(
            committed_cas[0]["fold_marker"].is_null(),
            "a compaction is not an ordinary fold"
        );
        for _ in 0..16 {
            if store.compaction_cursor(id).unwrap().is_none() {
                break;
            }
            daemon
                .drive_session_writer_once(&target, &ks, id, false)
                .unwrap();
        }
        daemon
            .drive_session_writer_once(&target, &ks, id, false)
            .unwrap();
        assert_eq!(
            below(),
            0,
            "native confirmed completion must prune below-floor index rows"
        );
        drop(db);
        trim(store, id, 480);
        WRITER_FOLD_CRASH.with(|p| p.set(Some("after_compaction_plan")));
        assert!(daemon
            .drive_session_writer_once(&target, &ks, id, false)
            .is_err());
        WRITER_FOLD_CRASH.with(|p| p.set(None));
        let unsent = store.pending_writer_fold_plan(id).unwrap().unwrap();
        assert!(!store.writer_fold_cas_sent(id).unwrap());
        state(store, id, engram_store::LeaseState::Uncertain);
        proxy.take_requests();
        let _ = daemon.drive_session_writer_once(&target, &ks, id, false);
        assert!(store.pending_writer_fold_plan(id).unwrap().is_none());
        assert!(!read_fold_journal(store, id)
            .unwrap()
            .publications
            .iter()
            .any(|p| p.plan.token_header_hash == unsent.token_header_hash));
        assert!(!proxy.take_requests().iter().any(|r| r
            .json_body
            .as_ref()
            .is_some_and(|b| b["operation"] == "v3.session_cas")));
        assert_eq!(floor(store, id), 320);
        state(store, id, engram_store::LeaseState::Active);
        WRITER_FOLD_CRASH.with(|p| p.set(Some("after_cas_sent")));
        assert!(daemon
            .drive_session_writer_once(&target, &ks, id, false)
            .is_err());
        WRITER_FOLD_CRASH.with(|p| p.set(None));
        let saved = store.pending_writer_fold_plan(id).unwrap().unwrap();
        assert!(store.writer_fold_cas_sent(id).unwrap());
        drop(daemon);
        let (_, daemon) = ceremony_test_state_at(path.clone());
        proxy.take_requests();
        daemon
            .drive_session_writer_once(&target, &ks, id, false)
            .unwrap();
        let requests = proxy.take_requests();
        let cas: Vec<_> = requests
            .iter()
            .filter_map(|r| r.json_body.as_ref())
            .filter(|b| b["operation"] == "v3.session_cas")
            .collect();
        assert_eq!(cas.len(), 1);
        assert_eq!(
            cas[0]["token"]["object_id"],
            hex16(&saved.objects.last().unwrap().object_id)
        );
        assert_eq!(cas[0]["seq"], saved.token_seq);
        assert_eq!(
            cas[0]["header"],
            serde_json::to_value(engram_core::cloud::v3::session::Header(
                engram_core::cloud::token::AncestryHeader::decode(&saved.signed_token_header)
                    .unwrap()
            ))
            .unwrap()
        );
        let store = daemon.store.as_ref().unwrap();
        assert!(store.pending_writer_fold_plan(id).unwrap().is_none());
        assert_eq!(floor(store, id), 480);
        drop(daemon);
        std::fs::remove_dir_all(path).unwrap();
    }
}

mod session_v3_g3b_header_limit {
    use super::*;
    use engram_core::cloud::v3::{
        idset,
        session::{Header, Hex, SessionReply, SessionRequest, SetUpdate},
    };
    use engram_worker_harness::proxy::RecordingProxy;

    #[test]
    fn g3b_native_full_header_interval_blocks_compaction_until_a_fold_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x59; 16];
        let Some((worker, path, state, _, mut params)) = session_worker_fixture(
            id,
            engram_worker_harness::HarnessBindings {
                cloud_plane_version: 3,
                ..Default::default()
            },
        ) else {
            return;
        };
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        params["workerUrl"] = proxy.url().into();
        let target = cloud::CloudTarget::new(
            proxy.url(),
            params["accountJwt"].as_str().unwrap().into(),
            None,
        );
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        let payload: Vec<_> = (0..8 * 1024 * 1024).map(|n| (n % 251) as u8).collect();
        for (n, bytes) in payload.chunks(1_048_576).enumerate() {
            store
                .append_session_record(
                    id,
                    "s",
                    Some((n * 1_048_576) as u64),
                    bytes.len() as u64,
                    |offset| {
                        session::records::encode(&session::records::Record {
                            stream: "s".into(),
                            offset,
                            bytes: bytes.to_vec(),
                        })
                    },
                )
                .unwrap();
        }
        state.session_handoff(&params).unwrap();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let (_, container) = session::device_lease::read(&target, ks.account_id, id).unwrap();
        let container = container.unwrap();
        let (db, _) =
            engram_worker_harness::open_account_do(worker.persist_dir(), ks.account_id).unwrap();
        let mut closure = fold_scale_worker::stored_closure(&db, id);
        drop(db);
        let mut current = container.head.token_object_id.unwrap().0;
        let mut previous = container.head.header_hash.unwrap().0;
        let mut body = read_current_session_token(&target, &ks, id)
            .unwrap()
            .unwrap()
            .1
            .body;
        body.term = container.holder_term;
        let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let (epoch, bmk) = ks.write_key().unwrap();
        let roots: Vec<_> = container.set.iter().map(|id| id.0).collect();
        let limit = engram_core::cloud::token::HEADER_INTERVAL_LIMIT;
        // Every link is admitted by the real CAS, rather than padding a fake
        // header list that could make the writer stop for malformed ancestry.
        for _ in container.header_interval.len()..limit {
            body.predecessor_token_hash = body.plaintext_hash().unwrap();
            body.token_seq += 1;
            let built = session::writer::build_checkpoint_token_v3(
                &session::writer::TokenBuildContext {
                    account_id: ks.account_id,
                    keyset_id: ks.keyset_id,
                    key_epoch: epoch,
                    bmk,
                    predecessor_header_hash: previous,
                },
                body,
                &signer,
            )
            .unwrap();
            target
                .put_session_tail(
                    ks.account_id,
                    ks.account_generation,
                    session::writer::TailUpload {
                        object_id: built.blob.object_id,
                        session_ref: id,
                        claim_seq: built.body.token_seq,
                        first_seq: 0,
                        last_seq: 0,
                        bytes: built.blob.wire.clone(),
                    },
                )
                .unwrap();
            closure.remove(&current);
            closure.insert(built.blob.object_id);
            let runtime = target.session_runtime(ks.account_id).unwrap();
            let runtime = runtime.lock().unwrap();
            let (term, instance) = runtime.writer().unwrap();
            let proof = runtime.receipts[&built.blob.object_id].clone();
            drop(runtime);
            previous = built.ancestry_header.hash().unwrap();
            current = built.blob.object_id;
            let reply = session::device_lease::send(
                &target,
                ks.account_id,
                SessionRequest::SessionCas {
                    session_ref: Hex(id),
                    term,
                    instance_id: Hex(instance),
                    expected_seq: built.body.token_seq - 1,
                    seq: built.body.token_seq,
                    token: proof.clone(),
                    header: Box::new(Header(built.ancestry_header)),
                    fold_marker: None,
                    new_set_digest: Hex(idset::content_digest(&roots)),
                    closure_digest: Hex(idset::content_digest(
                        &closure.iter().copied().collect::<Vec<_>>(),
                    )),
                    set: SetUpdate::Full(container.set.clone()),
                    receipts: vec![proof],
                },
            );
            // The token itself is an addition and must carry its claim proof.
            // Retry is never used here: an answered refusal must fail the test.
            assert!(
                matches!(reply, Ok(SessionReply::SessionCasCommitted { .. })),
                "{reply:?}"
            );
            body = built.body;
        }
        target
            .session_runtime(ks.account_id)
            .unwrap()
            .lock()
            .unwrap()
            .clear_upload_metadata(id);
        assert_eq!(
            session::device_lease::read(&target, ks.account_id, id)
                .unwrap()
                .1
                .unwrap()
                .header_interval
                .len(),
            limit
        );
        let floor = 1_048_576;
        store
            .declare_session_checkpoint(id, "s", floor, payload.len() as u64, 3)
            .unwrap();
        store.request_session_trim(id, "s", floor, 3).unwrap();
        proxy.take_requests();
        state
            .drive_session_writer_once(&target, &ks, id, false)
            .unwrap();
        assert!(store.pending_writer_fold_plan(id).unwrap().is_none());
        assert_eq!(
            store.session_trim_status(id, "s").unwrap().committed_floor,
            0
        );
        assert!(
            !proxy.take_requests().iter().any(|r| r
                .json_body
                .as_ref()
                .is_some_and(|b| b["operation"] == "v3.session_cas")),
            "a full interval must prevent compaction planning"
        );
        state
            .drive_session_writer_once(&target, &ks, id, true)
            .unwrap();
        for _ in 0..16 {
            if store.session_trim_status(id, "s").unwrap().committed_floor == floor {
                break;
            }
            state
                .drive_session_writer_once(&target, &ks, id, false)
                .unwrap();
        }
        assert_eq!(
            store.session_trim_status(id, "s").unwrap().committed_floor,
            floor
        );
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}
