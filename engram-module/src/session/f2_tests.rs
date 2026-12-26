mod session_v3_f2 {
    use super::*;
    use engram_worker_harness::proxy::{ProxiedRequest, ProxyFault, RecordingProxy};
    use session::lease_driver::LeaseTransport;
    use std::future::Future;

    fn take_wake() -> bool {
        let mut wake = std::pin::pin!(SESSION_WRITER_WAKE.notified());
        wake.as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            .is_ready()
    }

    fn set_target(state: &EngramState, target: &cloud::CloudTarget) {
        state.settings.test_cloud_url(&target.base_url);
    }

    fn operation(request: &ProxiedRequest, name: &str) -> bool {
        request
            .json_body
            .as_ref()
            .is_some_and(|body| body["operation"] == name)
    }

    fn observe(
        worker: &engram_worker_harness::WorkerHarness,
        params: &serde_json::Value,
    ) -> (RecordingProxy, cloud::CloudTarget) {
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        let target = cloud::CloudTarget::new(
            proxy.url(),
            params["accountJwt"].as_str().unwrap().into(),
            None,
        );
        (proxy, target)
    }

    #[test]
    fn f2_five_minute_cycle_boundary_and_backlog_override() {
        let mut journal = FoldRecoveryJournal {
            cycle_started_unix_ms: Some(1_000),
            ..Default::default()
        };
        assert!(!session_flush_due(&journal, true, 300_999));
        assert!(session_flush_due(&journal, true, 301_000));
        assert!(!session_flush_due(&journal, false, 301_000));
        // The clock was put back after the cycle began.
        assert!(session_flush_due(&journal, true, 500));
        journal.flush_backlog = true;
        assert!(session_flush_due(&journal, true, 1_001));
        journal.flush_backlog = false;
        journal.flush_requested = true;
        assert!(session_flush_due(&journal, false, 1_001));
    }

    #[test]
    fn f2_tail_cycle_claims_pending_tails_together_and_keeps_cas_spacing_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x98; 16];
        let Some((worker, _path, state, _, params)) = session_v3_worker(id) else {
            return;
        };
        let (proxy, target) = observe(&worker, &params);
        let ks = state.enrollment().unwrap();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let bytes = vec![0x5a; 60_000];
        for n in 0..60 {
            door_admit(&state, id, n * 60_000, &bytes).unwrap();
        }
        proxy.take_requests();
        state.drive_session_writer(&target, &ks, id, false).unwrap();
        let store = state.store.as_ref().unwrap();
        let retry_at = store.writer_schedule(id).unwrap().unwrap().0;
        assert!(
            retry_at > session_wall_now_ms(),
            "the next CAS must retain its 250-ms floor"
        );
        let requests = proxy.take_requests();
        let sizes: Vec<_> = requests
            .iter()
            .filter_map(|r| r.json_body.as_ref())
            .filter(|b| b["operation"] == "v3.session_claim_batch")
            .map(|b| b["claims"].as_array().unwrap().len())
            .collect();
        assert_eq!(
            sizes,
            vec![2, 1],
            "one batch of pending tails, then the signed token"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|r| operation(r, "v3.session_cas"))
                .count(),
            1
        );
    }

    #[test]
    fn f2_fold_cycle_claims_only_folded_objects_together_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x99; 16];
        let Some((worker, _path, state, _, params)) = session_v3_worker(id) else {
            return;
        };
        let (proxy, target) = observe(&worker, &params);
        let ks = state.enrollment().unwrap();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let bytes = vec![0x5a; 60_000];
        for n in 0..36 {
            door_admit(&state, id, n * 60_000, &bytes).unwrap();
        }
        state.drive_session_writer(&target, &ks, id, false).unwrap();
        for n in 36..72 {
            door_admit(&state, id, n * 60_000, &bytes).unwrap();
        }
        proxy.take_requests();
        state.drive_session_writer(&target, &ks, id, false).unwrap();
        let requests = proxy.take_requests();
        assert_eq!(
            requests
                .iter()
                .filter(|r| operation(r, "v3.session_claim_batch"))
                .count(),
            1,
            "folded slabs, indexes and token share one batch; superseded tails need no upload"
        );
        assert_eq!(
            requests
                .iter()
                .filter(|r| operation(r, "v3.session_cas"))
                .count(),
            1
        );
        assert!(
            session::device_lease::read(&target, ks.account_id, id)
                .unwrap()
                .1
                .unwrap()
                .last_cas_was_fold
        );
    }

    #[test]
    fn f2_expired_fold_restarts_with_fresh_ids_and_refunds_abandoned_claims_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x9a; 16];
        let Some((mut worker, path, state, _, params)) = session_v3_worker(id) else {
            return;
        };
        let (proxy, target) = observe(&worker, &params);
        let ks = state.enrollment().unwrap();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        door_admit(&state, id, 0, b"sleeping laptop").unwrap();
        state.drive_session_writer(&target, &ks, id, false).unwrap();
        WRITER_FOLD_CRASH.with(|p| p.set(Some("after_v3_claim")));
        assert!(state.drive_session_writer(&target, &ks, id, true).is_err());
        WRITER_FOLD_CRASH.with(|p| p.set(None));
        let old = state
            .store
            .as_ref()
            .unwrap()
            .pending_writer_fold_plan(id)
            .unwrap()
            .unwrap();
        let expiry = read_fold_journal(state.store.as_ref().unwrap(), id)
            .unwrap()
            .expiries[0]
            .1;
        let old_ids: std::collections::BTreeSet<_> =
            old.objects.iter().map(|o| o.object_id).collect();
        let reserved: u64 = old.objects.iter().map(|o| o.wire_len).sum();
        drop(state);
        target
            .session_runtime(ks.account_id)
            .unwrap()
            .lock()
            .unwrap()
            .receipts
            .clear();
        let (_, state) = ceremony_test_state_at(path);
        cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(Some(expiry + 1)));
        proxy.take_requests();
        assert_eq!(
            state
                .drive_session_writer(&target, &ks, id, true)
                .err()
                .unwrap()
                .0,
            "claim_replan"
        );
        let store = state.store.as_ref().unwrap();
        assert!(store.pending_writer_fold_plan(id).unwrap().is_none());
        assert!(store.session_cas_intent_v3(id).unwrap().is_none());
        assert!(store
            .session_upload_receipts_v3(id)
            .unwrap()
            .iter()
            .all(|r| !old_ids.contains(&r.object_id.0)));
        assert!(store.writer_schedule(id).unwrap().unwrap().0 >= session_wall_now_ms() + 299_000);
        let mut scheduler = SessionWriterScheduler::default();
        state.session_writer_scheduler_tick(&target, &mut scheduler);
        assert!(
            proxy
                .take_requests()
                .iter()
                .all(|r| r.method != "PUT" && !operation(r, "v3.session_claim_batch")),
            "expiry cannot spin in an immediate retry loop"
        );
        // An ordinary writer pass can consume an urgent wake without doing a
        // fold. The persisted replan must still force the later scheduled pass.
        store.put_writer_schedule(id, 0, 250).unwrap();
        let _ = state.drive_session_writer(&target, &ks, id, false);
        assert!(!read_fold_journal(store, id).unwrap().flush_requested);
        let mut lease = store.get_lease_state(id).unwrap().unwrap();
        lease.state = engram_store::LeaseState::LocalOnly;
        store.put_lease_state(&lease).unwrap();
        target
            .session_runtime(ks.account_id)
            .unwrap()
            .lock()
            .unwrap()
            .expire_for_test();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        store.put_writer_schedule(id, 0, 250).unwrap();
        state.session_writer_scheduler_tick(&target, &mut scheduler);
        assert!(!read_fold_journal(store, id).unwrap().replan_pending);
        let requests = proxy.take_requests();
        for r in &requests {
            assert!(
                !old_ids.iter().any(|id| r.path.ends_with(&hex16(id))),
                "an expired id must not be PUT"
            );
            if operation(r, "v3.session_cas") {
                let body = r.json_body.as_ref().unwrap().to_string();
                assert!(
                    old_ids.iter().all(|id| !body.contains(&hex16(id))),
                    "an expired id must not be named by CAS"
                );
            }
            if operation(r, "v3.session_claim_batch") {
                assert!(r.json_body.as_ref().unwrap()["claims"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|claim| !old_ids.iter().any(|id| claim["object_id"] == hex16(id))));
            }
        }
        assert_eq!(read_session_token_fields(&target, &ks, id, crate::ObjectReadCaller::Other).unwrap().1, 1);
        assert!(
            session::device_lease::read(&target, ks.account_id, id)
                .unwrap()
                .1
                .unwrap()
                .last_cas_was_fold,
            "the resumed publication must complete its fold, not just publish replacement tails"
        );
        let used = |worker: &mut engram_worker_harness::WorkerHarness| {
            worker
                .account_rows(
                    ks.account_id,
                    "SELECT used_bytes FROM v2_registers WHERE id=1",
                )
                .unwrap()[0][0]
                .as_ref()
                .unwrap()
                .parse::<u64>()
                .unwrap()
        };
        let before = used(&mut worker);
        let mut client = worker.client_for_account(id).unwrap();
        client
            .mint_worker_token(
                ks.account_id,
                &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
                ks.control_head,
                ks.account_generation,
            )
            .unwrap();
        let alarm = |task: &str, now: u64| {
            let response = client
                .post_v2_with_header(
                    ks.account_id,
                    "test-v3",
                    &json!({"operation":"run_alarm","task":task}),
                    engram_worker_harness::V2Credential::WorkerToken,
                    "x-engram-test-now-ms",
                    &now.to_string(),
                )
                .unwrap();
            assert_eq!(response.status, 200, "{}", response.text());
        };
        alarm("IndexExpiry", expiry + 1);
        let deadlines = worker
            .account_rows(
                ks.account_id,
                "SELECT deadline FROM v2_tasks WHERE kind=102",
            )
            .unwrap();
        alarm(
            "ResolveAbandoned",
            deadlines[0][0].as_ref().unwrap().parse().unwrap(),
        );
        assert_eq!(
            used(&mut worker),
            before - reserved,
            "the expired never-uploaded batch is refunded"
        );
        assert!(!worker
            .account_rows(
                ks.account_id,
                "SELECT state FROM v3_claim_batches WHERE domain=1 AND state=3"
            )
            .unwrap()
            .is_empty());
        cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(None));
    }

    #[test]
    fn f2_handoff_forces_an_immediate_final_fold_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x9b; 16];
        let Some((worker, _path, state, _, params)) = session_v3_worker(id) else {
            return;
        };
        let (proxy, target) = observe(&worker, &params);
        let ks = state.enrollment().unwrap();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        door_admit(&state, id, 0, b"aa").unwrap();
        state.drive_session_writer(&target, &ks, id, false).unwrap();
        proxy.take_requests();
        let reply = state.session_handoff(&json!({"sessionRef":hex16(&id),"workerUrl":proxy.url(),"accountJwt":params["accountJwt"]})).unwrap();
        assert_eq!(reply["leaseState"], "inactive");
        assert_eq!(
            proxy
                .take_requests()
                .iter()
                .filter(|r| operation(r, "v3.session_cas"))
                .count(),
            1
        );
        assert!(
            session::device_lease::read(&target, ks.account_id, id)
                .unwrap()
                .1
                .unwrap()
                .last_cas_was_fold
        );
    }

    #[test]
    fn f2_landed_fold_survives_expiry_without_reupload_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x9c; 16];
        let Some((worker, path, state, _, params)) = session_v3_worker(id) else {
            return;
        };
        let (proxy, target) = observe(&worker, &params);
        let ks = state.enrollment().unwrap();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        door_admit(&state, id, 0, b"landed fold").unwrap();
        WRITER_FOLD_CRASH.with(|p| p.set(Some("after_v3_cas")));
        assert!(state.drive_session_writer(&target, &ks, id, true).is_err());
        WRITER_FOLD_CRASH.with(|p| p.set(None));
        let store = state.store.as_ref().unwrap();
        let planned = store
            .pending_writer_fold_plan(id)
            .unwrap()
            .unwrap()
            .token_header_hash;
        let expiry = read_fold_journal(store, id).unwrap().expiries[0].1;
        drop(state);
        let (_, state) = ceremony_test_state_at(path);
        cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(Some(expiry + 1)));
        proxy.take_requests();
        state.drive_session_writer(&target, &ks, id, false).unwrap();
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .pending_writer_fold_plan(id)
            .unwrap()
            .is_none());
        assert_eq!(
            session::device_lease::read(&target, ks.account_id, id)
                .unwrap()
                .1
                .unwrap()
                .head
                .header_hash
                .unwrap()
                .0,
            planned
        );
        assert!(proxy.take_requests().iter().all(|r| r.method != "PUT"
            && !operation(r, "v3.session_cas")
            && !operation(r, "v3.session_claim_batch")));
        cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(None));
    }

    #[test]
    fn f2_no_session_path_retains_the_index_required_refusal() {
        let obsolete = ["session_v3_", "index_required"].concat();
        for source in [
            include_str!("../cloud.rs"),
            include_str!("../main.rs"),
            include_str!("../capture/dedup.rs"),
            include_str!("../capture/manifest.rs"),
            include_str!("../capture/mod.rs"),
            include_str!("../capture/page_maps.rs"),
            include_str!("../capture/run.rs"),
            include_str!("../capture/scheduler.rs"),
            include_str!("../capture/tests/dedup.rs"),
            include_str!("../capture/tests/limits.rs"),
            include_str!("../capture/tests/manifest.rs"),
            include_str!("../capture/tests/mod.rs"),
            include_str!("../capture/tests/page_maps.rs"),
            include_str!("../capture/tests/repos.rs"),
            include_str!("../capture/tests/run.rs"),
            include_str!("../capture/tests/scheduler.rs"),
            include_str!("../enrollment/chain.rs"),
            include_str!("../enrollment/cloud_target.rs"),
            include_str!("../enrollment/lifecycle.rs"),
            include_str!("../enrollment/mod.rs"),
            include_str!("../enrollment/rotation.rs"),
            include_str!("../enrollment/tests/ceremonies.rs"),
            include_str!("../enrollment/tests/chain.rs"),
            include_str!("../enrollment/tests/cloud_target.rs"),
            include_str!("../enrollment/tests/genesis.rs"),
            include_str!("../enrollment/tests/lifecycle.rs"),
            include_str!("../enrollment/tests/mod.rs"),
            include_str!("../enrollment/tests/rotation.rs"),
            include_str!("../health/mod.rs"),
            include_str!("../health/repos.rs"),
            include_str!("../health/status.rs"),
            include_str!("../health/tests/fleet.rs"),
            include_str!("../health/tests/mod.rs"),
            include_str!("../health/tests/operations.rs"),
            include_str!("../health/tests/refresh.rs"),
            include_str!("../health/tests/report.rs"),
            include_str!("../health/tests/status.rs"),
            include_str!("../management/mod.rs"),
            include_str!("../management/tests/mod.rs"),
            include_str!("../management/tests/presence.rs"),
            include_str!("../management/tests/routes.rs"),
            include_str!("../publication/mod.rs"),
            include_str!("../publication/recovery.rs"),
            include_str!("../publication/retention.rs"),
            include_str!("../publication/tests/mod.rs"),
            include_str!("../publication/tests/progress.rs"),
            include_str!("../publication/tests/recovery.rs"),
            include_str!("../restore_runtime/journal.rs"),
            include_str!("../restore_runtime/mod.rs"),
            include_str!("../restore_runtime/recovery.rs"),
            include_str!("../restore_runtime/source.rs"),
            include_str!("../restore_runtime/tests/mod.rs"),
            include_str!("../restore_runtime/tests/origin.rs"),
            include_str!("../restore_runtime/tests/recovery.rs"),
            include_str!("../restore_runtime/tests/restore.rs"),
            include_str!("../restore_runtime/tests/safety.rs"),
            include_str!("../restore_runtime/tests/source.rs"),
            include_str!("../session_runtime/door.rs"),
            include_str!("../session_runtime/fold.rs"),
            include_str!("../session_runtime/lease.rs"),
            include_str!("../session_runtime/mod.rs"),
            include_str!("../session_runtime/scheduler.rs"),
            include_str!("../session_runtime/takeover.rs"),
            include_str!("../session_runtime/tests/door.rs"),
            include_str!("../session_runtime/tests/fold.rs"),
            include_str!("../session_runtime/tests/format.rs"),
            include_str!("../session_runtime/tests/mod.rs"),
            include_str!("../session_runtime/tests/scheduler.rs"),
            include_str!("../session_runtime/tests/writer.rs"),
            include_str!("../session_runtime/token.rs"),
            include_str!("../session_runtime/writer.rs"),
            include_str!("../startup/catalog.rs"),
            include_str!("../startup/mod.rs"),
            include_str!("../startup/tests/catalog.rs"),
            include_str!("../startup/tests/mod.rs"),
            include_str!("../startup/tests/operations.rs"),
            include_str!("../startup/tests/protocol.rs"),
            include_str!("../state.rs"),
            include_str!("../state/tests.rs"),
            include_str!("../verification/mod.rs"),
            include_str!("../verification/tests/mod.rs"),
            include_str!("../verification/tests/operations.rs"),
            include_str!("../verification/tests/readers.rs"),
            include_str!("../test_support.rs"),
            include_str!("lease_driver.rs"),
        ] {
            assert!(!source.contains(&obsolete));
        }
    }

    #[test]
    fn f2_cover_starts_immediately_real_worker() {
        immediate("session.cover");
    }
    #[test]
    fn f2_checkpoint_wakes_an_immediate_cycle_real_worker() {
        immediate("session.checkpoint");
    }
    #[test]
    fn f2_trim_wakes_an_immediate_cycle_real_worker() {
        immediate("session.trim");
    }

    fn immediate(method: &str) {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x94; 16];
        let bindings = engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        };
        let Some((worker, _path, state, _, params)) = session_worker_fixture(id, bindings)
        else {
            return;
        };
        let (proxy, target) = observe(&worker, &params);
        set_target(&state, &target);
        let ks = state.enrollment().unwrap();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        door_admit(&state, id, 0, b"aa").unwrap();
        state.drive_session_writer(&target, &ks, id, true).unwrap();
        let store = state.store.as_ref().unwrap();
        let base = if method == "session.trim" {
            json!({"sessionRef":hex16(&id),"start":2,"end":4,"floor":2})
        } else {
            json!({"sessionRef":hex16(&id),"start":0,"end":2,"floor":2})
        };
        door_admit(&state, id, 2, b"bb").unwrap();
        if method == "session.trim" {
            session_door::execute(&state, "reserved:mc", "session.checkpoint", &base).unwrap();
            state.drive_session_writer(&target, &ks, id, true).unwrap();
        }
        while take_wake() {}
        proxy.take_requests();
        session_door::execute(&state, "reserved:mc", method, &base).unwrap();
        if method == "session.cover" {
            assert_eq!(read_session_token_fields(&target, &ks, id, crate::ObjectReadCaller::Other).unwrap().1, 2);
        } else {
            assert!(
                take_wake(),
                "the request must wake the scheduler without its 30-second tick"
            );
            assert!(
                proxy
                    .take_requests()
                    .iter()
                    .all(|r| r.method != "PUT" && !operation(r, "v3.session_cas")),
                "retention requests must not wait on uploads"
            );
            state.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
            assert!(proxy
                .take_requests()
                .iter()
                .any(|r| operation(r, "v3.session_cas")));
            if method == "session.trim" {
                assert_eq!(
                    store
                        .session_trim_status(id, "reserved:mc")
                        .unwrap()
                        .committed_floor,
                    2
                );
            }
        }
    }

    #[test]
    fn f2_backlog_runs_back_to_back_without_the_cadence_wait_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x97; 16];
        let Some((worker, _path, state, _, params)) = session_v3_worker(id) else {
            return;
        };
        let (proxy, target) = observe(&worker, &params);
        let ks = state.enrollment().unwrap();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let bytes = vec![0x5a; 60_000];
        for n in 0..280 {
            door_admit(&state, id, n * 60_000, &bytes).unwrap();
        }
        WRITER_FOLD_LIMITS.with(|v| {
            v.set(Some(session::state::FoldLimits {
                tail_byte_budget: 64 * 1024,
                fanout: 512,
                slots: 512,
            }))
        });
        let mut scheduler = SessionWriterScheduler::default();
        state.session_writer_scheduler_tick(&target, &mut scheduler);
        let first = read_session_token_fields(&target, &ks, id, crate::ObjectReadCaller::Other).unwrap().1;
        assert!(
            first > 0 && first < 280,
            "one bounded cycle must leave a backlog: {first}"
        );
        assert!(
            read_fold_journal(state.store.as_ref().unwrap(), id)
                .unwrap()
                .flush_backlog
        );
        proxy.take_requests();
        state.session_writer_scheduler_tick(&target, &mut scheduler);
        WRITER_FOLD_LIMITS.with(|v| v.set(None));
        assert_eq!(read_session_token_fields(&target, &ks, id, crate::ObjectReadCaller::Other).unwrap().1, 280);
        assert_eq!(
            proxy
                .take_requests()
                .iter()
                .filter(|r| operation(r, "v3.session_cas"))
                .count(),
            1
        );
    }

    #[test]
    fn f2_fold_lost_replies_and_lease_free_read_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x91; 16];
        let Some((worker, _path, state, _, mut params)) = session_v3_worker(id) else {
            return;
        };
        let (proxy, target) = observe(&worker, &params);
        params["workerUrl"] = proxy.url().into();
        let ks = state.enrollment().unwrap();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        door_admit(&state, id, 0, b"folded bytes").unwrap();
        state.drive_session_writer(&target, &ks, id, false).unwrap();
        proxy.take_requests();
        let mut lost_declare = false;
        let mut lost_cas = false;
        proxy.set_fault(Some(Box::new(move |r| {
            if operation(r, "v3.index_declare") && !lost_declare {
                lost_declare = true;
                return Some(ProxyFault::DropResponse);
            }
            if operation(r, "v3.session_cas") && !lost_cas {
                lost_cas = true;
                return Some(ProxyFault::DropResponse);
            }
            None
        })));
        state.drive_session_writer(&target, &ks, id, true).unwrap();
        let requests = proxy.take_requests();
        assert_eq!(
            requests
                .iter()
                .filter(|r| operation(r, "v3.index_declare"))
                .count(),
            2
        );
        assert_eq!(
            requests
                .iter()
                .filter(|r| operation(r, "v3.session_cas"))
                .count(),
            1,
            "a lost CAS reply is read back, not resent"
        );
        let claims: Vec<_> = requests
            .iter()
            .filter_map(|r| r.json_body.as_ref())
            .filter(|b| b["operation"] == "v3.session_claim_batch")
            .collect();
        assert_eq!(
            claims.len(),
            1,
            "the fold objects and token share one claim batch"
        );
        assert!(claims[0]["claims"].as_array().unwrap().len() >= 4);
        let (_, container) = session::device_lease::read(&target, ks.account_id, id).unwrap();
        assert!(container.unwrap().last_cas_was_fold);
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .pending_writer_fold_plan(id)
            .unwrap()
            .is_none());
        session::lease_driver::CloudLeaseTransport {
            target: target.clone(),
            account_id: ks.account_id,
            session_ref: id,
            holder: ks.device_pseudonym,
        }
        .release_bound(
            id,
            state
                .store
                .as_ref()
                .unwrap()
                .get_lease_state(id)
                .unwrap()
                .unwrap()
                .classification_term
                .unwrap(),
            Some(1),
        )
        .unwrap();
        proxy.take_requests();
        let read = state.session_read(&params).unwrap();
        assert_eq!(read["records"][0]["walBytes"], hex_bytes(b"folded bytes"));
        assert!(proxy
            .take_requests()
            .iter()
            .all(|r| !operation(r, "v3.device_lease")));
    }

    #[test]
    fn f2_pending_bytes_do_not_cycle_again_before_five_minutes_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x92; 16];
        let Some((worker, _path, state, _, params)) = session_v3_worker(id) else {
            return;
        };
        let (proxy, target) = observe(&worker, &params);
        let ks = state.enrollment().unwrap();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        door_admit(&state, id, 0, b"aa").unwrap();
        let mut scheduler = SessionWriterScheduler::default();
        state.session_writer_scheduler_tick(&target, &mut scheduler);
        assert_eq!(read_session_token_fields(&target, &ks, id, crate::ObjectReadCaller::Other).unwrap().1, 1);
        door_admit(&state, id, 2, b"bb").unwrap();
        proxy.take_requests();
        for _ in 0..10 {
            state.session_writer_scheduler_tick(&target, &mut scheduler);
        }
        assert!(!proxy
            .take_requests()
            .iter()
            .any(|r| operation(r, "v3.session_claim_batch") || operation(r, "v3.session_cas")));
        let store = state.store.as_ref().unwrap();
        let mut journal = read_fold_journal(store, id).unwrap();
        journal.cycle_started_unix_ms = Some(session_wall_now_ms() - 300_001);
        write_fold_journal(store, id, &journal).unwrap();
        state.session_writer_scheduler_tick(&target, &mut scheduler);
        assert_eq!(read_session_token_fields(&target, &ks, id, crate::ObjectReadCaller::Other).unwrap().1, 2);
    }

    #[test]
    fn f2_idle_hour_does_not_mint_but_pending_bytes_do_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x94; 16];
        let Some((worker, _path, state, _, params)) = session_v3_worker(id) else {
            return;
        };
        let (proxy, target) = observe(&worker, &params);
        let mut scheduler = SessionWriterScheduler::default();
        let mint = |r: &ProxiedRequest| r.method == "POST" && r.path.ends_with("/auth");
        for _ in 0..120 {
            state.session_writer_scheduler_tick(&target, &mut scheduler);
            target.age_worker_token(30);
        }
        assert_eq!(proxy.take_requests().iter().filter(|r| mint(r)).count(), 0);

        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        door_admit(&state, id, 0, b"pending").unwrap();
        target.age_worker_token(900);
        proxy.take_requests();
        state.session_writer_scheduler_tick(&target, &mut scheduler);
        let requests = proxy.take_requests();
        assert_eq!(requests.iter().filter(|r| mint(r)).count(), 1);
        assert!(requests.iter().any(|r| operation(r, "v3.session_cas")));
    }

    #[test]
    fn f2_idle_hour_skips_settled_handoff_but_releases_unsettled_binding_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x95; 16];
        let Some((worker, _path, state, _, params)) = session_v3_worker(id) else {
            return;
        };
        let (proxy, target) = observe(&worker, &params);
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        door_admit(&state, id, 0, b"abc").unwrap();
        let ks = state.enrollment().unwrap();
        state.drive_session_writer(&target, &ks, id, false).unwrap();

        let store = state.store.as_ref().unwrap();
        let cut = [0x96; 16];
        store
            .seal_session_cut(
                cut,
                &[crate::test_support::cut_item(id, b"abc")],
                ks.device_pseudonym,
            )
            .unwrap();
        store
            .resolve_session_cut(cut, engram_store::CutState::Published, None)
            .unwrap();
        store.start_cut_handoff(cut).unwrap();
        assert_eq!(store.session_cut_fence(id).unwrap(), Some((cut, true)));
        let mut row = store.get_lease_state(id).unwrap().unwrap();
        // The handoff left a live cloud binding behind when local writing stopped.
        row.state = engram_store::LeaseState::Inactive;
        store.put_lease_state(&row).unwrap();

        let mut scheduler = SessionWriterScheduler::default();
        let mint = |r: &ProxiedRequest| r.method == "POST" && r.path.ends_with("/auth");
        target.age_worker_token(900);
        proxy.take_requests();
        state.session_writer_scheduler_tick(&target, &mut scheduler);
        let release = proxy.take_requests();
        assert_eq!(release.iter().filter(|r| mint(r)).count(), 1);
        assert!(release.iter().any(|r| operation(r, "v3.container_release")));
        assert_eq!(store.session_cut_fence(id).unwrap(), Some((cut, true)));

        let period = std::time::Duration::from_secs(30);
        for _ in 0..120 {
            target.age_worker_token(period.as_secs());
            scheduler.age_binding_repair_rescan(period);
            state.session_writer_scheduler_tick(&target, &mut scheduler);
        }
        assert_eq!(proxy.take_requests().iter().filter(|r| mint(r)).count(), 0);
    }

    #[test]
    fn f2_idle_final_fold_release_is_request_free_for_a_day_real_worker() {
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = [0x93; 16];
        let Some((worker, _path, state, _, params)) = session_v3_worker(id) else {
            return;
        };
        let (proxy, target) = observe(&worker, &params);
        let ks = state.enrollment().unwrap();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        door_admit(&state, id, 0, b"aa").unwrap();
        state.drive_session_writer(&target, &ks, id, false).unwrap();
        session_idle_age(&state, id);
        let mut scheduler = SessionWriterScheduler::default();
        state.session_writer_scheduler_tick(&target, &mut scheduler);
        state.session_writer_scheduler_tick(&target, &mut scheduler);
        let store = state.store.as_ref().unwrap();
        assert_eq!(
            store.get_lease_state(id).unwrap().unwrap().state,
            engram_store::LeaseState::Inactive
        );
        let requests = proxy.take_requests();
        assert!(requests.iter().any(|r| operation(r, "v3.session_cas")));
        assert!(requests
            .iter()
            .any(|r| operation(r, "v3.container_release")));
        // Drive every 30-second writer tick and every 20-second renewal tick
        // in a day. Released rows have no clock-dependent cloud work left.
        for _ in 0..2_880 {
            state.session_writer_scheduler_tick(&target, &mut scheduler);
        }
        for _ in 0..4_320 {
            state.session_renewal_tick_with_target(&mut None, || Some(target.clone()));
        }
        assert!(proxy.take_requests().is_empty());
        set_target(&state, &target);
        assert_eq!(
            door_admit(&state, id, 2, b"bb").unwrap_err()["error"],
            "lease_acquiring"
        );
        state.session_writer_scheduler_tick(&target, &mut scheduler);
        door_admit(&state, id, 2, b"bb").unwrap();
    }
}
