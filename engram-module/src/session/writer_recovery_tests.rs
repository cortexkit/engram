mod session_v3_writer_recovery {
    use super::*;
    use engram_core::cloud::v3::{
        idset,
        session::{Header, Hex, SessionReply, SessionRequest, SetUpdate},
    };
    use engram_worker_harness::proxy::RecordingProxy;

    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            WRITER_FOLD_LIMITS.with(|p| p.set(None));
            session::lease_driver::TOKEN_CAS_TEST_HOOK.with(|p| p.borrow_mut().take());
        }
    }

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn small_folds() {
        WRITER_FOLD_LIMITS.with(|p| {
            p.set(Some(session::state::FoldLimits {
                tail_byte_budget: 64,
                fanout: 3,
                slots: 128,
            }))
        });
    }

    fn append(store: &engram_store::EngramStore, id: [u8; 16], n: u64) {
        store
            .append_session_record(id, "s", Some(n * 40), 40, |offset| {
                session::records::encode(&session::records::Record {
                    stream: "s".into(),
                    offset,
                    bytes: vec![n as u8; 40],
                })
            })
            .unwrap();
    }

    /// A fixture whose Worker traffic passes through a recording proxy.
    fn proxied(
        id: [u8; 16],
        bindings: engram_worker_harness::HarnessBindings,
    ) -> Option<(
        engram_worker_harness::WorkerHarness,
        RecordingProxy,
        std::path::PathBuf,
        EngramState,
        cloud::CloudTarget,
        serde_json::Value,
    )> {
        let (worker, path, state, _, mut params) = session_worker_fixture(id, bindings)?;
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        params["workerUrl"] = proxy.url().into();
        let target = cloud::CloudTarget::new(
            proxy.url(),
            params["accountJwt"].as_str().unwrap().into(),
            None,
        );
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        Some((worker, proxy, path, state, target, params))
    }

    fn retention_plane() -> engram_worker_harness::HarnessBindings {
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        }
    }

    fn sent_cas(proxy: &RecordingProxy) -> Vec<serde_json::Value> {
        proxy
            .take_requests()
            .into_iter()
            .filter_map(|r| r.json_body)
            .filter(|b| b["operation"] == "v3.session_cas")
            .collect()
    }

    fn token_seq(target: &cloud::CloudTarget, ks: &keystore::Keystore, id: [u8; 16]) -> u64 {
        target.session_status(ks.account_id, id).unwrap()["tokenSeq"]
            .as_u64()
            .unwrap()
    }

    #[test]
    fn stale_control_head_replans_fold_real_worker() {
        let _serial = serial();
        let _reset = Reset;
        let id = *b"stale-fold-head!";
        let Some((worker, proxy, path, state, target, _)) = proxied(id, retention_plane()) else {
            return;
        };
        let _dir = session::TestDirectory(path);
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        append(store, id, 0);
        proxy.take_requests();
        let lifecycle = cloud::CloudTarget::new(worker.base_url(), target.jwt.clone(), None);
        lifecycle.ensure_worker_token(&ks).unwrap();
        let (account, seed) = (ks.account_id, ks.device_seed);
        session::lease_driver::TOKEN_CAS_TEST_HOOK.with(|hook| {
            hook.replace(Some(Box::new(move || {
                lifecycle.retention_set(account, seed, 7, None).unwrap();
            })));
        });

        let result = state.drive_session_writer(&target, &ks, id, true);
        let requests = sent_cas(&proxy);
        assert!(result.is_ok(), "writer did not recover the fenced CAS: {:?}", result.err());
        assert_eq!(requests.len(), 2, "one refused candidate and one fresh CAS");
        assert_ne!(requests[0]["header"], requests[1]["header"]);
        assert_ne!(requests[0]["token"]["object_id"], requests[1]["token"]["object_id"]);
        let synced = state.enrollment().unwrap();
        assert_ne!(synced.control_head, ks.control_head);
        assert_eq!(token_seq(&target, &synced, id), 1);
        assert_eq!(store.writer_uploaded_through(id).unwrap(), Some(1));
        assert!(store.pending_writer_fold_plan(id).unwrap().is_none());
        assert!(store.session_cas_intent_v3(id).unwrap().is_none());
    }

    #[test]
    fn session_invalid_input_stops_writer_real_worker() {
        use engram_core::cloud::{session_gateway::TokenCasRequest, token::AncestryHeader};
        use engram_worker_harness::proxy::ProxyFault;

        let _serial = serial();
        let id = *b"invalid-cas-stop";
        let Some((_worker, proxy, path, state, target, _)) = proxied(id, retention_plane()) else {
            return;
        };
        let _dir = session::TestDirectory(path);
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        append(store, id, 0);
        session_idle_settle(&state, &target, id);
        store.put_writer_schedule(id, 0, 250).unwrap();
        append(store, id, 1);
        proxy.set_fault(Some(Box::new(|r| {
            r.json_body.as_ref().is_some_and(|b| b["operation"] == "v3.session_cas")
                .then_some(ProxyFault::DropRequest)
        })));
        assert!(state.drive_session_writer(&target, &ks, id, false).is_err());
        proxy.set_fault(None);
        sent_cas(&proxy);
        let original = store.session_cas_intent_v3(id).unwrap().unwrap();
        let mut pending = TokenCasRequest::decode(&original).unwrap();
        let mut wrong = pending.ancestry_header.body.clone();
        wrong.predecessor_header_hash = [0x55; 32];
        pending.ancestry_header = AncestryHeader::sign(
            wrong,
            pending.ancestry_header.token_blob_b3,
            pending.fold_marker.as_ref(),
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
        ).unwrap();
        let encoded = pending.encode().unwrap();
        // Replace the saved intent with a genuinely signed request that the
        // account refuses as invalid_input: its predecessor names no header.
        store.clear_session_cas_intent_v3(id, &original).unwrap();
        store.put_session_cas_intent_v3(id, &encoded).unwrap();

        let expected = ("unavailable".into(), "writer_defect: invalid_input".into());
        assert_eq!(state.drive_session_writer(&target, &ks, id, false).err(), Some(expected.clone()));
        assert_eq!(sent_cas(&proxy).len(), 1);
        assert_eq!(state.drive_session_writer(&target, &ks, id, false).err(), Some(expected));
        state.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
        assert!(sent_cas(&proxy).is_empty(), "stopped writer resent the refused CAS");
        assert_eq!(state.session_history_errors()[&id], "writer_defect: invalid_input");
        assert_eq!(read_fold_journal(store, id).unwrap().history_unrepairable.as_deref(), Some("writer_defect: invalid_input"));
        assert_eq!(store.session_cas_intent_v3(id).unwrap(), Some(encoded));
        assert_eq!(store.session_wal_watermark(id).unwrap(), 2);
        assert_eq!(store.writer_uploaded_through(id).unwrap(), Some(1));
    }

    #[test]
    fn stale_account_generation_remints_checkpoint_real_worker() {
        use engram_core::cloud::{session_gateway::TokenCasRequest, token::AncestryHeader};
        use engram_worker_harness::proxy::ProxyFault;

        let _serial = serial();
        let id = *b"stale-generation";
        let Some((_worker, proxy, path, state, target, _)) = proxied(id, retention_plane()) else {
            return;
        };
        let _dir = session::TestDirectory(path);
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        append(store, id, 0);
        session_idle_settle(&state, &target, id);
        store.put_writer_schedule(id, 0, 250).unwrap();
        append(store, id, 1);
        proxy.set_fault(Some(Box::new(|r| {
            r.json_body.as_ref().is_some_and(|b| b["operation"] == "v3.session_cas")
                .then_some(ProxyFault::DropRequest)
        })));
        assert!(state.drive_session_writer(&target, &ks, id, false).is_err());
        proxy.set_fault(None);
        sent_cas(&proxy);
        let original = store.session_cas_intent_v3(id).unwrap().unwrap();
        let mut pending = TokenCasRequest::decode(&original).unwrap();
        let mut stale = pending.ancestry_header.body.clone();
        stale.account_generation = ks.account_generation + 1;
        pending.ancestry_header = AncestryHeader::sign(
            stale,
            pending.ancestry_header.token_blob_b3,
            pending.fold_marker.as_ref(),
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
        ).unwrap();
        store.clear_session_cas_intent_v3(id, &original).unwrap();
        store.put_session_cas_intent_v3(id, &pending.encode().unwrap()).unwrap();

        let result = state.drive_session_writer(&target, &ks, id, false);
        assert!(result.is_ok(), "writer did not re-mint the refused token: {:?}", result.err());
        let requests = sent_cas(&proxy);
        assert_eq!(requests.len(), 2, "one refused candidate and one fresh CAS");
        assert_ne!(requests[0]["token"]["object_id"], requests[1]["token"]["object_id"]);
        assert_eq!(store.writer_uploaded_through(id).unwrap(), Some(2));
        assert!(store.session_cas_intent_v3(id).unwrap().is_none());
        assert!(read_fold_journal(store, id).unwrap().history_unrepairable.is_none());
    }

    #[test]
    fn expired_unfinished_index_replans_fold_with_fresh_ids_real_worker() {
        let _serial = serial();
        let id = *b"index-expiration";
        let Some((worker, proxy, path, state, target, _)) = proxied(id, retention_plane()) else {
            return;
        };
        let _dir = session::TestDirectory(path);
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        let mut client = worker.client_for_account(ks.account_id).unwrap();
        client.mint_worker_token(
            ks.account_id,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            ks.control_head,
            ks.account_generation,
        ).unwrap();
        let account = ks.account_id;
        let mut declared = false;
        let mut injected = false;
        proxy.set_fault(Some(Box::new(move |r| {
            let operation = r.json_body.as_ref().and_then(|b| b["operation"].as_str());
            if operation == Some("v3.index_declare") {
                declared = true;
            }
            if declared && !injected && operation == Some("v3.index_finalize") {
                injected = true;
                let response = client.post_v2_with_header(
                    account,
                    "test-v3",
                    &serde_json::json!({"operation":"run_alarm","task":"IndexExpiry"}),
                    engram_worker_harness::V2Credential::WorkerToken,
                    "x-engram-test-now-ms",
                    &(session_wall_now_ms() + 24 * 60 * 60 * 1000 + 1000).to_string(),
                ).unwrap();
                assert_eq!(response.status, 200, "{}", response.text());
            }
            None
        })));
        append(store, id, 0);
        let published = state.drive_session_writer(&target, &ks, id, true);
        assert!(published.is_ok(), "writer did not replan the expired index: {:?}", published.err());
        let declarations: Vec<_> = proxy.take_requests().into_iter().filter_map(|r| r.json_body)
            .filter(|b| b["operation"] == "v3.index_declare").collect();
        assert_eq!(declarations.len(), 2);
        assert_ne!(declarations[0]["index"]["object_id"], declarations[1]["index"]["object_id"]);
        assert_eq!(token_seq(&target, &ks, id), 1);
        assert_eq!(store.writer_uploaded_through(id).unwrap(), Some(1));
        assert!(store.pending_writer_fold_plan(id).unwrap().is_none());
    }

    #[test]
    fn claim_expired_on_tail_put_replans_with_fresh_ids_real_worker() {
        expired_checkpoint_upload(*b"tail-claim-stale", engram_core::envelope::ObjectType::Slab);
    }

    #[test]
    fn claim_expired_on_token_put_remints_checkpoint_real_worker() {
        expired_checkpoint_upload(*b"token-claim-gone", engram_core::envelope::ObjectType::Token);
    }

    fn expired_checkpoint_upload(id: [u8; 16], kind: engram_core::envelope::ObjectType) {
        use engram_worker_harness::proxy::ProxyFault;

        let _serial = serial();
        let Some((_worker, proxy, path, state, target, _)) = proxied(id, retention_plane()) else {
            return;
        };
        let _dir = session::TestDirectory(path);
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        append(store, id, 0);
        session_idle_settle(&state, &target, id);
        store.put_writer_schedule(id, 0, 250).unwrap();
        append(store, id, 1);
        proxy.take_requests();
        let mut injected = false;
        let mut refused_path = None;
        proxy.set_fault(Some(Box::new(move |r| {
            if injected {
                return None;
            }
            if let Some(object_id) = r.json_body.as_ref()
                .and_then(|body| checkpoint_claim_id(body, kind))
            {
                refused_path = Some(format!("/o/{object_id}"));
            }
            if r.method == "PUT" && refused_path.as_ref() == Some(&r.path) {
                injected = true;
                Some(ProxyFault::ClaimExpired)
            } else {
                None
            }
        })));
        let failure = state.drive_session_writer(&target, &ks, id, false).err().expect("checkpoint PUT must be refused");
        assert!(failure.1.contains("ClaimExpired"), "{failure:?}");
        assert_eq!(store.writer_uploaded_through(id).unwrap(), Some(1));
        assert_eq!(store.session_wal_watermark(id).unwrap(), 2);
        state.drive_session_writer(&target, &ks, id, false).unwrap();
        let requests = proxy.take_requests();
        assert_eq!(requests.iter().filter(|r| r.fault == Some(ProxyFault::ClaimExpired)).count(), 1);
        let ids: Vec<_> = requests.iter().filter_map(|r| checkpoint_claim_id(r.json_body.as_ref()?, kind)).collect();
        assert_eq!(ids.len(), 2, "one refused claim and one replacement for {kind:?}");
        assert_ne!(ids[0], ids[1], "the writer reused the expired {kind:?} id");
        assert_eq!(store.writer_uploaded_through(id).unwrap(), Some(2));
    }

    fn checkpoint_claim_id(body: &serde_json::Value, kind: engram_core::envelope::ObjectType) -> Option<&str> {
        (body["operation"] == "v3.session_claim_batch").then_some(())?;
        body["claims"].as_array()?.iter().find(|c| c["object_type"].as_u64() == Some(kind as u64))?["object_id"].as_str()
    }

    #[test]
    fn direct_folds_drain_large_backlog_on_successive_writer_passes_real_worker() {
        let _serial = serial();
        struct LeaseClock;
        impl Drop for LeaseClock {
            fn drop(&mut self) {
                cloud::SESSION_TEST_NOW_MS.set(None);
                session::device_lease::TEST_ADMISSION_CLOCK.set(None);
            }
        }
        // These passes run without the daemon's renewal loop. Freeze the
        // Worker and the writer's local lease clocks so slow folds cannot
        // expire the device's permission to publish.
        let _clock = LeaseClock;
        let now = session_wall_now_ms();
        cloud::SESSION_TEST_NOW_MS.set(Some(now));
        session::device_lease::TEST_ADMISSION_CLOCK.set(Some((now, std::time::Instant::now())));
        let id = [0x79; 16];
        let Some((_worker, proxy, path, state, target, _params)) = proxied(id, retention_plane()) else {
            return;
        };
        let _dir = session::TestDirectory(path);
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        // Each slab holds one record. The next fold must close the previous
        // open slab without changing its plaintext digest.
        const RECORD_BYTES: usize = 2_500_000;
        const CAP: usize = session::writer::LOCAL_BACKLOG_FOLD_BYTES;
        const RECORDS: u64 = 3 * (CAP / (RECORD_BYTES + 1)) as u64 + 2;
        fn bytes_for(seq: u64) -> Vec<u8> {
            let mut bytes = vec![seq as u8; RECORD_BYTES];
            bytes[..8].copy_from_slice(&seq.to_le_bytes());
            bytes
        }

        let mut expected_digest = blake3::Hasher::new();
        for seq in 1..=RECORDS {
            let offset = (seq - 1) * RECORD_BYTES as u64;
            let bytes = bytes_for(seq);
            expected_digest.update(&bytes);
            store
                .append_session_record(id, "s", Some(offset), RECORD_BYTES as u64, |offset| {
                    session::records::encode(&session::records::Record {
                        stream: "s".into(),
                        offset,
                        bytes: bytes.clone(),
                    })
                })
                .unwrap();
        }
        proxy.take_requests();
        state.drive_session_writer(&target, &ks, id, false).unwrap();

        let mut scheduler = SessionWriterScheduler::default();
        let mut last_seq = 0;
        let mut previous_open = None;
        for pass in 1..=4 {
            let (_, token) = read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other).unwrap().unwrap();
            assert_eq!(token.body.token_seq, pass);
            assert!(token.body.tails.is_empty());
            assert!(token.body.last_seq > last_seq);
            assert!((token.body.last_seq - last_seq) as usize * RECORD_BYTES <= CAP);
            last_seq = token.body.last_seq;
            let commit = session::state::read_authenticated_commit(
                &target,
                &ks,
                token.body.folded_commit.as_ref().unwrap(),
                None, crate::ObjectReadCaller::Other,
            )
            .unwrap();
            let history = commit.history();
            assert_eq!(history.folded_seq, last_seq);
            assert_eq!(history.retention_floor, last_seq);
            if let Some(previous) = previous_open {
                let leaf = session::state::read_index(
                    &target,
                    &ks,
                    history.open_leaf.as_ref().unwrap(),
                    engram_core::commit::SessionIndexLevel::Leaf, crate::ObjectReadCaller::Other,
                )
                .unwrap();
                assert!(leaf.entries.iter().any(|entry| entry.obj.digest == previous));
            }
            previous_open = Some(history.open_slab.as_ref().unwrap().digest);
            let journal = read_fold_journal(store, id).unwrap();
            assert_eq!(journal.confirmed_last_seq, last_seq);
            assert_eq!(journal.flush_backlog, pass < 4);
            if pass < 4 {
                assert!(last_seq < RECORDS);
                assert!(!journal.flush_requested);
                assert!(session_wall_now_ms() - journal.cycle_started_unix_ms.unwrap() < 300_000);
                state.session_writer_scheduler_tick(&target, &mut scheduler);
            } else {
                assert_eq!(last_seq, RECORDS);
                let mut actual_digest = blake3::Hasher::new();
                let mut visited = 0;
                session::state::visit_records(&target, &ks, &token.body, None, crate::ObjectReadCaller::Other, |seq, record| {
                    visited += 1;
                    assert_eq!(seq, visited);
                    assert_eq!(record.offset, (seq - 1) * RECORD_BYTES as u64);
                    assert_eq!(record.stream, "s");
                    assert_eq!(record.bytes, bytes_for(seq));
                    actual_digest.update(&record.bytes);
                    Ok(())
                })
                .unwrap();
                assert_eq!(visited, RECORDS);
                assert_eq!(actual_digest.finalize(), expected_digest.finalize());
            }
        }
        let cas = sent_cas(&proxy);
        assert_eq!(cas.len(), 4);
        assert!(cas.iter().skip(1).all(|body| !body["fold_marker"].is_null()));
        let (_, container) = session::device_lease::read(&target, ks.account_id, id).unwrap();
        assert_eq!(container.unwrap().header_interval.len(), 1);
    }

    /// Publish real checkpoint CASes outside the writer until the container's
    /// header interval holds `until` headers. The writer's local fold counters
    /// do not see these headers, as after a takeover of a long interval.
    fn fill_header_interval(
        worker: &engram_worker_harness::WorkerHarness,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        id: [u8; 16],
        until: usize,
    ) {
        let (_, container) = session::device_lease::read(target, ks.account_id, id).unwrap();
        let container = container.unwrap();
        let (db, _) =
            engram_worker_harness::open_account_do(worker.persist_dir(), ks.account_id).unwrap();
        let mut closure = fold_scale_worker::stored_closure(&db, id);
        drop(db);
        let mut current = container.head.token_object_id.unwrap().0;
        let mut previous = container.head.header_hash.unwrap().0;
        let mut body = read_current_session_token(target, ks, id, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap()
            .1
            .body;
        body.term = container.holder_term;
        let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let (epoch, bmk) = ks.write_key().unwrap();
        let roots: Vec<_> = container.set.iter().map(|id| id.0).collect();
        for _ in container.header_interval.len()..until {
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
            let proof = runtime
                .receipts
                .get(&built.blob.object_id)
                .cloned()
                .unwrap();
            drop(runtime);
            previous = built.ancestry_header.hash().unwrap();
            current = built.blob.object_id;
            let reply = session::device_lease::send(
                target,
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
            session::device_lease::read(target, ks.account_id, id)
                .unwrap()
                .1
                .unwrap()
                .header_interval
                .len(),
            until
        );
    }

    #[test]
    fn another_sessions_release_during_a_token_cas_keeps_this_writer_running_real_worker() {
        let _serial = serial();
        let _reset = Reset;
        let id = [0x73; 16];
        let other = [0x74; 16];
        let Some((_worker, path, state, target, params)) = session_v3_worker(id) else {
            return;
        };
        let mut other_params = params.clone();
        other_params["sessionRef"] = hex16(&other).into();
        state.session_register(&other_params).unwrap();
        for session in [id, other] {
            session_fix_acquire(&state, &target, session);
            session_fix_pub(&state, session, engram_store::LeasePubOk::Ok);
        }
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        append(store, id, 0);
        append(store, other, 0);
        state
            .drive_session_writer(&target, &ks, other, true)
            .unwrap();
        let account = ks.account_id;
        let releasing = target.clone();
        session::lease_driver::TOKEN_CAS_TEST_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                // Both sessions share this device lease. The other session's
                // container is released after this CAS uploaded its token and
                // before it sends.
                let runtime = releasing.session_runtime(account).unwrap();
                let mut lease = runtime.lock().unwrap();
                let (term, _) = lease.writer().unwrap();
                let generation = lease.bind_generation(other);
                lease
                    .release(&releasing, account, other, term, generation)
                    .unwrap();
            }))
        });
        let result = state.drive_session_writer(&target, &ks, id, true);
        assert!(
            session::lease_driver::TOKEN_CAS_TEST_HOOK.with(|hook| hook.borrow().is_none()),
            "the release must run inside this session's CAS"
        );
        assert!(result.is_ok(), "{:?}", result.err());
        assert_eq!(read_fold_journal(store, id).unwrap().history_unrepairable, None);
        let (_, token) = read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
        assert_eq!(token.body.last_seq, 1);
        let (_, released) = session::device_lease::read(&target, ks.account_id, other).unwrap();
        assert!(released.unwrap().released);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn idle_trim_sweep_starting_near_the_header_limit_finishes_real_worker() {
        let _serial = serial();
        let _reset = Reset;
        let id = [0x75; 16];
        let Some((worker, proxy, path, state, target, _params)) = proxied(id, retention_plane()) else {
            return;
        };
        small_folds();
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        for n in 0..16 {
            append(store, id, n);
            state
                .drive_session_writer_once(&target, &ks, id, true)
                .unwrap();
        }
        // One header is left before the interval is full, and the sweep below
        // needs more than one compaction step.
        let limit = engram_core::cloud::token::HEADER_INTERVAL_LIMIT;
        fill_header_interval(&worker, &target, &ks, id, limit - 1);
        store.declare_session_checkpoint(id, "s", 320, 640, 3).unwrap();
        store.request_session_trim(id, "s", 320, 3).unwrap();
        proxy.take_requests();
        let finished = |store: &engram_store::EngramStore| {
            store.session_trim_status(id, "s").unwrap().committed_floor == 320
                && store.compaction_cursor(id).unwrap().is_none()
                && store.pending_writer_fold_plan(id).unwrap().is_none()
        };
        let mut cas = Vec::new();
        // No new records arrive: only idle passes, as the scheduler runs
        // them while trim work is pending.
        for _ in 0..2 * session::writer::FOLD_BARRIERS {
            if finished(store) {
                break;
            }
            state
                .drive_session_writer_once(&target, &ks, id, false)
                .unwrap();
            cas.extend(sent_cas(&proxy));
        }
        assert!(finished(store), "the idle sweep stalled");
        let compactions = cas.iter().filter(|b| b["fold_marker"].is_null()).count();
        assert!(
            compactions >= 2,
            "the sweep must need more than the one free header: {compactions}"
        );
        assert!(
            cas.iter().any(|b| !b["fold_marker"].is_null()),
            "an ordinary fold must archive the full interval"
        );
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn a_full_header_interval_makes_the_next_tail_publish_a_fold_real_worker() {
        header_limit(false);
    }

    #[test]
    fn a_saved_65th_header_is_dropped_and_its_tails_fold_real_worker() {
        header_limit(true);
    }

    fn header_limit(saved_intent: bool) {
        let _serial = serial();
        let _reset = Reset;
        let id = [if saved_intent { 0x77 } else { 0x76 }; 16];
        let Some((worker, proxy, path, state, target, _params)) = proxied(id, Default::default()) else {
            return;
        };
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        append(store, id, 0);
        state
            .drive_session_writer_once(&target, &ks, id, true)
            .unwrap();
        let limit = engram_core::cloud::token::HEADER_INTERVAL_LIMIT;
        fill_header_interval(&worker, &target, &ks, id, limit);
        if saved_intent {
            // The CAS intent a writer that trusted only its local fold
            // counters would leave behind: a checkpoint naming a 65th header,
            // which the cloud refuses on every resend.
            let status = target.session_status(ks.account_id, id).unwrap();
            let (blob, token) = read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
                .unwrap()
                .unwrap();
            let mut body = token.body;
            body.predecessor_token_hash = body.plaintext_hash().unwrap();
            body.token_seq += 1;
            let (epoch, bmk) = ks.write_key().unwrap();
            let built = session::writer::build_checkpoint_token_v3(
                &session::writer::TokenBuildContext {
                    account_id: ks.account_id,
                    keyset_id: ks.keyset_id,
                    key_epoch: epoch,
                    bmk,
                    predecessor_header_hash: hex_to_32(
                        status["currentHeaderHash"].as_str().unwrap(),
                    )
                    .unwrap(),
                },
                body,
                &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            )
            .unwrap();
            let folded = built
                .body
                .folded_commit
                .as_ref()
                .map(|reference| session::state::fold_refs(&target, &ks, reference, crate::ObjectReadCaller::Other))
                .transpose()
                .unwrap()
                .unwrap_or_default();
            let mut union =
                engram_core::cloud::session_gateway::TokenCasRequest::protected_union_for(
                    &built.body,
                    None,
                )
                .unwrap();
            union.extend(folded.iter().map(|reference| reference.object_id));
            union.extend(session_archive_ids(&status).unwrap());
            union.push(built.blob.object_id);
            union.sort_unstable();
            union.dedup();
            let request = session::writer::token_cas_request(
                status["term"].as_u64().unwrap(),
                blob.object_b3(),
                built,
                None,
                union,
            );
            store
                .put_session_cas_intent_v3(id, &request.encode().unwrap())
                .unwrap();
        }
        append(store, id, 1);
        proxy.take_requests();
        let first = state.drive_session_writer(&target, &ks, id, false);
        let cas = sent_cas(&proxy);
        assert!(first.is_ok(), "{:?}; sent {cas:?}", first.err());
        assert!(store.session_cas_intent_v3(id).unwrap().is_none());
        assert!(!cas.is_empty());
        assert!(
            cas.iter().all(|b| !b["fold_marker"].is_null()),
            "only a fold may follow a full interval: {cas:?}"
        );
        let (_, container) = session::device_lease::read(&target, ks.account_id, id).unwrap();
        assert!(container.unwrap().header_interval.len() < limit);
        let (_, token) = read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
        assert_eq!(token.body.last_seq, 2);
        assert_eq!(read_fold_journal(store, id).unwrap().history_unrepairable, None);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn a_compaction_intent_whose_recheck_fails_is_never_resent_real_worker() {
        let _serial = serial();
        let _reset = Reset;
        let id = [0x78; 16];
        let Some((_worker, proxy, path, state, target, _params)) = proxied(id, retention_plane()) else {
            return;
        };
        small_folds();
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        for n in 0..16 {
            append(store, id, n);
            state
                .drive_session_writer_once(&target, &ks, id, true)
                .unwrap();
        }
        store.declare_session_checkpoint(id, "s", 320, 640, 3).unwrap();
        store.request_session_trim(id, "s", 320, 3).unwrap();
        let before = token_seq(&target, &ks, id);
        session::lease_driver::TOKEN_CAS_TEST_HOOK.with(|p| {
            *p.borrow_mut() = Some(Box::new(|| {
                panic!("interrupt the compaction before its CAS is sent")
            }))
        });
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || state.drive_session_writer_once(&target, &ks, id, false)
        ))
        .is_err());
        let sent = store.pending_writer_fold_plan(id).unwrap().unwrap();
        assert_eq!(sent.kind, engram_store::WriterFoldKind::Compaction);
        assert!(store.writer_fold_cas_sent(id).unwrap());
        let intent = store.session_cas_intent_v3(id).unwrap();
        assert!(intent.is_some());
        // The compaction's saved decision stops holding: the floor it signs is
        // no longer requested. The store refuses the usual triggers (sealing
        // a cut, for one) while a compaction is planned, so the request row is
        // lowered directly; the writer must not care why the recheck fails.
        let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
        db.execute(
            "UPDATE session_trim_requests SET requested_floor=0 WHERE session_ref=?1",
            [id.as_slice()],
        )
        .unwrap();
        drop(db);
        assert!(store.recheck_writer_compaction_plan(id).is_err());
        proxy.take_requests();
        for _ in 0..2 {
            let _ = state.drive_session_writer_once(&target, &ks, id, false);
        }
        let cas = sent_cas(&proxy);
        assert!(
            cas.is_empty(),
            "a compaction whose recheck failed was sent again: {cas:?}"
        );
        assert_eq!(token_seq(&target, &ks, id), before);
        assert_eq!(store.pending_writer_fold_plan(id).unwrap(), Some(sent));
        assert_eq!(store.session_cas_intent_v3(id).unwrap(), intent);
        assert_eq!(
            store.session_trim_status(id, "s").unwrap().committed_floor,
            0
        );
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}
