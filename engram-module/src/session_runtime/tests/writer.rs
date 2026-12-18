use crate::test_support::*;
use crate::*;
use engram_core::cloud::session_lease::LEASE_TTL_MS;

fn session_history_digest(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).into()
}

/// Unenroll clears account-bound cloud coordination and cached ciphertext but
/// leaves local participant records, offsets, indexes, and sequence history
/// intact.
#[test]
fn unenroll_clears_cloud_state_and_read_cache_while_local_history_continues() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    enroll_local_only(&state);
    let old_account = state.enrollment().unwrap().account_id;
    let cache_dir = build_session_door_state(&state);
    // Set only the keystore's cloud-purged flag, which is what unenroll
    // requires, instead of running the purge path. The purge path clears cloud
    // coordination of its own (tested separately), and running it here would
    // hide whether unenroll clears anything itself.
    state
        .keystore
        .as_ref()
        .unwrap()
        .mark_cloud_purged()
        .unwrap();

    let unenrolled = state
        .unenroll(&json!({
            "confirmPhrase": "delete my local engram enrollment",
        }))
        .unwrap();
    assert_eq!(unenrolled["unenrolled"], true);
    assert!(
        cache_files(&cache_dir).is_empty(),
        "cached ciphertext survived unenroll: {:?}",
        cache_files(&cache_dir)
    );

    enroll_local_only(&state);
    assert_ne!(state.enrollment().unwrap().account_id, old_account);
    let store = state.store.as_ref().unwrap();
    assert!(
        store.session_cuts().unwrap().is_empty(),
        "unenroll must clear legacy cloud cuts"
    );
    for session in [[1; 16], [2; 16]] {
        assert_eq!(store.session_cut_fence(session).unwrap(), None);
        assert!(store.get_lease_state(session).unwrap().is_none());
        assert_eq!(
            store.session_stream_offsets(session).unwrap()["reserved:mc"],
            3
        );
        assert_eq!(store.session_wal_watermark(session).unwrap(), 1);
        assert_eq!(store.session_sequence_floor(session).unwrap(), 1);
        assert!(store.read_held_session_wal(session, 1).unwrap().is_some());
        assert_eq!(
            store
                .session_stream_digest(session, "reserved:mc", 3)
                .unwrap()
                .unwrap()
                .digest,
            session_history_digest(b"abc")
        );

        activate_session_lease(&state, session);
        assert_eq!(
            door_admit(&state, session, 3, b"d").unwrap()["durableOffset"],
            4,
            "the retained stream must continue at its durable offset"
        );
        assert_eq!(store.session_wal_watermark(session).unwrap(), 2);
        assert!(store.read_held_session_wal(session, 2).unwrap().is_some());
        assert_eq!(
            store.session_stream_offsets(session).unwrap()["reserved:mc"],
            4
        );
    }
    assert!(cache_files(&cache_dir).is_empty());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// The device stays enrolled in local-only mode after a purge, so the purge
/// path removes cloud cut rows, leases, the markers that block writes after a
/// cloud handoff, and cached ciphertext. Local history and its sequence stay
/// intact.
#[test]
fn completed_purge_keeps_session_history_and_continues_sequence_after_cloud_clear() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    enroll_local_only(&state);
    let account_id = state.enrollment().unwrap().account_id;
    let cache_dir = build_session_door_state(&state);
    let store = state.store.as_ref().unwrap();
    store
        .put_pending_purge(engram_store::PendingPurge { account_id })
        .unwrap();

    let purged = complete_local_purge(
        &state,
        state.keystore.as_ref().unwrap(),
        store,
        account_id,
        json!({"ok": "purged"}),
    )
    .unwrap();
    assert_eq!(purged["cloudCleanup"], "Cloud cleanup from the purge finishes within about 48 hours; re-enabling backup works after that.");

    assert!(state.enrollment().unwrap().cloud_purged);
    assert!(
        cache_files(&cache_dir).is_empty(),
        "cached ciphertext of the purged account survived: {:?}",
        cache_files(&cache_dir)
    );
    assert!(store.session_cuts().unwrap().is_empty());
    for session in [[1; 16], [2; 16]] {
        assert_eq!(store.session_cut_fence(session).unwrap(), None);
        assert!(store.get_lease_state(session).unwrap().is_none());
        assert_eq!(
            store.session_stream_offsets(session).unwrap()["reserved:mc"],
            3
        );
        assert_eq!(store.session_wal_watermark(session).unwrap(), 1);
        assert_eq!(store.session_sequence_floor(session).unwrap(), 1);
        assert!(store.read_held_session_wal(session, 1).unwrap().is_some());
        assert_eq!(
            store
                .session_stream_digest(session, "reserved:mc", 3)
                .unwrap()
                .unwrap()
                .digest,
            session_history_digest(b"abc")
        );

        assert_eq!(
            door_admit(&state, session, 3, b"d").unwrap()["durableOffset"],
            4,
            "a purged cloud cut must not block the retained local history"
        );
        assert_eq!(store.session_wal_watermark(session).unwrap(), 2);
        assert!(store.read_held_session_wal(session, 2).unwrap().is_some());
        assert_eq!(
            store.session_stream_offsets(session).unwrap()["reserved:mc"],
            4
        );
        assert_eq!(
            store
                .session_stream_digest(session, "reserved:mc", 4)
                .unwrap()
                .unwrap()
                .digest,
            session_history_digest(b"abcd")
        );
    }
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn session_renewal_tick_with_worker_url_and_no_jwt_file_builds_target() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    enroll_local_only(&state);
    let session_ref = [0x76; 16];
    activate_session_lease(&state, session_ref);
    door_admit(&state, session_ref, 0, b"pending upload").unwrap();
    let (url, requests) = health_double(vec![(403, "device refused".into())]);
    state.settings.test_cloud_url(&url);
    crate::test_support::mark_cloud_enrollment(&state);
    let ks = state.enrollment().unwrap();
    session::device_lease::bind_fixture(
        &cloud::CloudTarget::new(url, "fixture".into(), None),
        ks.account_id,
        ks.device_pseudonym,
        session_ref,
    );

    let outcome = state.session_scheduler_tick(&mut None);
    // A mint refusal proves renewal built a target and contacted the worker.
    // If a missing account token file stopped target construction, the tick
    // would retry setup without making any request.
    assert!(
        matches!(outcome, session::renewal::Outcome::Refused),
        "renewal must reach worker-token mint rather than stop at target setup"
    );
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn session_scheduler_tick_with_no_renewable_leases_skips_guard_config_and_cloud() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .lease_states()
        .unwrap()
        .is_empty());
    let (url, requests) = health_double(vec![(500, String::new())]);
    let target = cloud::CloudTarget::new(url, "test-jwt".into(), None);
    let mut target_built = false;
    state.session_scheduler_tick_with_target(|| {
        target_built = true;
        Some(target)
    });
    assert!(!target_built, "idle tick must not read cloud configuration");
    assert!(state.run_acquisitions.lock().unwrap().is_empty());
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    let publish = RunGuard::acquire(&state, RunKind::Publish)
        .expect("idle session tick must leave the publish slot free");
    drop(publish);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn poisoned_session_lane_recovers_without_disabling_registration() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = state.session_lane.lock().unwrap();
        panic!("poison lane fixture");
    }));
    let result = session_mutation(
        &state,
        SESSION_FORK_PUBLISH_OP,
        &json!({"sessionRef":hex16(&[7;16]),"baseTokenHash":hex32(&[8;32])}),
    );
    assert!(result.is_ok(), "{result:?}");
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn session_read_does_not_wait_for_the_mutation_lane() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let state = Arc::new(state);
    let guard = state.session_lane.lock().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    let reader = Arc::clone(&state);
    let thread = std::thread::spawn(move || {
        send.send(session_mutation(
            &reader,
            SESSION_READ_OP,
            &json!({"sessionRef":hex16(&[7;16])}),
        ))
        .unwrap();
    });
    let result = receive.recv_timeout(std::time::Duration::from_secs(1));
    drop(guard);
    thread.join().unwrap();
    assert!(
        result.is_ok(),
        "read-only replay was blocked by a mutation lane"
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn session_v3_f1_sweep_halt_degrades_health_and_null_clears_it() {
    let (_path, state) = ceremony_test_state();
    let account = [0xde; 16];
    *state.health_cache.write().unwrap() = HealthSnapshot {
        account_id: Some(account),
        computed_at: Some(std::time::Instant::now()),
        ..Default::default()
    };
    cloud::observe_sweep_health(account, &json!({"sweep_halted":null})).unwrap();
    let before = state.health_report();
    assert!(before.2["sweepHalted"].is_null());
    assert!(!before.1.contains("Cloud cleanup stopped"));
    cloud::observe_sweep_health(
        account,
        &json!({"sweep_halted":{"reason":"C1","at_ms":"9007199254740993"}}),
    )
    .unwrap();
    let (health, detail, metrics) = state.health_report();
    assert_eq!(health, HealthStatus::Degraded);
    assert!(
        detail.contains("Cloud cleanup stopped: C1; it needs an operator"),
        "{detail}"
    );
    assert_eq!(
        metrics["sweepHalted"],
        json!({"reason":"C1","at_ms":"9007199254740993"})
    );
    cloud::observe_sweep_health(account, &json!({"sweep_halted":null})).unwrap();
    let after = state.health_report();
    assert!(after.2["sweepHalted"].is_null());
    assert!(!after.1.contains("Cloud cleanup stopped"));
    assert_eq!(after.0, before.0);
}

#[test]
fn session_v3_f1_idle_lease_does_not_even_resolve_a_cloud_target() {
    let (_path, state) = ceremony_test_state();
    let session = [0xdd; 16];
    state
        .session_register(&json!({"sessionRef":hex16(&session)}))
        .unwrap();
    let store = state.store.as_ref().unwrap();
    let mut row = store.get_lease_state(session).unwrap().unwrap();
    row.state = engram_store::LeaseState::Active;
    store.put_lease_state(&row).unwrap();
    state.session_scheduler_tick_with_target(|| {
        panic!("idle renewal must do no configuration or network work")
    });
}

#[test]
fn session_writer_pass_reads_fold_journals_linearly_real_worker() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    const SESSIONS: usize = 20;
    let Some((_worker, path, state, target, _params)) = session_v3_worker([0; 16]) else {
        return;
    };
    for id in 1..SESSIONS {
        state
            .session_register(&json!({"sessionRef": hex16(&[id as u8; 16])}))
            .unwrap();
    }
    let store = state.store.as_ref().unwrap();
    assert_eq!(store.lease_states().unwrap().len(), SESSIONS);
    let mut scheduler = SessionWriterScheduler::default();
    FOLD_JOURNAL_READS.with(|reads| reads.set(0));
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    let reads = FOLD_JOURNAL_READS.with(|reads| reads.get());
    assert_eq!(
        scheduler.deferrals.len(),
        SESSIONS,
        "every registered session must be visited by the pass"
    );
    assert!(
        (SESSIONS..=3 * SESSIONS).contains(&reads),
        "one pass over {SESSIONS} sessions read {reads} fold journals; expected at most {}",
        3 * SESSIONS
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn session_v3_f1_refusals_reach_door_codes_and_writer_defects_stop() {
    use session::writer::UploadError as E;
    let (_path, state) = ceremony_test_state();
    let store = state.store.as_ref().unwrap();
    for (wire, expected, code) in [
        (
            "device_lease_not_active",
            E::DeviceLeaseNotActive,
            "lease_acquiring",
        ),
        (
            "device_lease_other_instance",
            E::DeviceLeaseOtherInstance,
            "lease_acquiring",
        ),
        (
            "container_not_bound",
            E::ContainerNotBound,
            "lease_acquiring",
        ),
        ("taken_over", E::TakenOver, "lease_held_elsewhere"),
        (
            "container_handed_off",
            E::ContainerHandedOff,
            "container_handed_off",
        ),
        ("set_digest_mismatch", E::SetDigestMismatch, "unavailable"),
        (
            "closure_digest_mismatch",
            E::ClosureDigestMismatch,
            "unavailable",
        ),
        (
            "addition_without_claim",
            E::AdditionWithoutClaim,
            "unavailable",
        ),
        ("claim_batch_conflict", E::ClaimBatchConflict, "unavailable"),
    ] {
        let decoded = E::from_status_body(409, &json!({"code":wire}).to_string());
        assert_eq!(decoded, expected);
        let (door, detail) = session_upload_error(decoded, "unavailable");
        assert_eq!(door, code, "{wire}");
        if matches!(
            wire,
            "set_digest_mismatch"
                | "closure_digest_mismatch"
                | "addition_without_claim"
                | "claim_batch_conflict"
        ) {
            assert!(expected.writer_defect(), "{wire} must stop the writer");
            assert!(detail.starts_with("writer_defect:"));
            let refused = state.persist_session_writer_stop(store, [0xef; 16], detail);
            assert_eq!(refused.0, "unavailable");
            assert!(state.session_history_errors().contains_key(&[0xef; 16]));
        }
        assert!(matches!(
            E::from_status_body(503, &json!({"code":wire}).to_string()),
            E::Rejected(_)
        ));
    }
    for removed in [
        "retired_id",
        "delete_pending_reuse",
        "object_id_bound_differently",
        "claim_seq_conflict",
        "session_root_delete_pending",
        "session_union_foreign_object",
    ] {
        assert!(
            matches!(
                E::from_status_body(409, &json!({"code":removed}).to_string()),
                E::Rejected(_)
            ),
            "{removed}"
        );
    }
}

#[test]
fn session_v3_f1_first_admit_binds_before_write_and_lands_first_cas_real_worker() {
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let session = [0xd1; 16];
    let Some((worker, _path, state, _target, mut params)) = session_v3_worker(session) else {
        return;
    };
    let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
    let mut lose_bind_reply = true;
    proxy.set_fault(Some(Box::new(move |request| {
        if lose_bind_reply
            && request
                .json_body
                .as_ref()
                .is_some_and(|b| b["operation"] == "v3.container_bind")
        {
            lose_bind_reply = false;
            Some(engram_worker_harness::proxy::ProxyFault::DropResponse)
        } else {
            None
        }
    })));
    params["workerUrl"] = json!(proxy.url());
    let target = cloud::CloudTarget::new(
        proxy.url(),
        params["accountJwt"].as_str().unwrap().to_owned(),
        None,
    );
    let ks = state.enrollment().unwrap();
    target.ensure_worker_token(&ks).unwrap();
    params["walBytes"] = json!("68656c6c6f");
    let first = state.session_admit(&params).unwrap_err();
    assert_eq!(first.0, "lease_acquiring", "{first:?}");
    let store = state.store.as_ref().unwrap();
    assert_eq!(store.session_wal_watermark(session).unwrap(), 0);
    let (_, bound) = session::device_lease::read(&target, ks.account_id, session).unwrap();
    assert_eq!(bound.unwrap().bind_gen, 1);
    let requests = proxy.take_requests();
    let binds: Vec<_> = requests
        .iter()
        .filter_map(|r| r.json_body.as_ref())
        .filter(|b| b["operation"] == "v3.container_bind")
        .collect();
    assert_eq!(
        binds.len(),
        2,
        "lost bind reply must replay the same operation"
    );
    assert_eq!(binds[0], binds[1]);
    let admitted = state.session_admit(&params).unwrap();
    assert_eq!(
        store.session_wal_watermark(session).unwrap(),
        1,
        "{admitted}"
    );
    let (_, container) = session::device_lease::read(&target, ks.account_id, session).unwrap();
    assert_eq!(container.unwrap().head.seq, 1, "{admitted}");
    let (blob, token) =
        read_current_session_token(&target, &ks, session, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
    assert_eq!(token.body.last_seq, 1);
    assert!(!store
        .session_upload_receipts_v3(session)
        .unwrap()
        .is_empty());
    let key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let (epoch, bmk) = ks.write_key().unwrap();
    let status = target.session_status(ks.account_id, session).unwrap();
    let context = session::writer::TokenBuildContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        key_epoch: epoch,
        bmk,
        predecessor_header_hash: hex_to_32(status["currentHeaderHash"].as_str().unwrap()).unwrap(),
    };
    let mut body = token.body.clone();
    body.token_seq += 1;
    body.predecessor_token_hash = token.body.plaintext_hash().unwrap();
    let signed = body.sign(&key).unwrap();
    let mut built = session::writer::build_checkpoint_token_v3(&context, body, &key).unwrap();
    built.ancestry_header = engram_core::cloud::token::AncestryHeader::sign(
        built.ancestry_header.body.clone(),
        [0xf0; 32],
        None,
        &key,
    )
    .unwrap();
    assert!(
        verify_v3_token_bytes(&built.blob, &signed, &built.ancestry_header)
            .unwrap_err()
            .contains("do not match")
    );
    let mut union = engram_core::cloud::session_gateway::TokenCasRequest::protected_union_for(
        &built.body,
        None,
    )
    .unwrap();
    union.push(built.blob.object_id);
    union.sort_unstable();
    union.dedup();
    let request =
        session::writer::token_cas_request(token.body.term, blob.object_b3(), built, None, union);
    let mut publisher = session::lease_driver::CloudTokenCasPublisher {
        object_read_caller: crate::ObjectReadCaller::Other,
        token_claim_seq: store.writer_claim_seq(session).unwrap().unwrap_or(0) + 1,
        keystore: &ks,
        store,
        target: target.clone(),
        account_id: ks.account_id,
        session_ref: session,
        account_generation: ks.account_generation,
    };
    let refused = session::writer::TokenCasPublisher::cas(&mut publisher, request).unwrap_err();
    assert!(
        format!("{refused:?}").contains("invalid_input"),
        "{refused:?}"
    );
    assert_eq!(
        target.session_status(ks.account_id, session).unwrap()["tokenSeq"],
        1
    );
}

#[test]
fn session_v3_f1_park_abandon_is_local_and_keeps_wal() {
    let (_path, state) = ceremony_test_state();
    let session = [0xdc; 16];
    state
        .session_register(&json!({"sessionRef":hex16(&session)}))
        .unwrap();
    let store = state.store.as_ref().unwrap();
    let mut row = store.get_lease_state(session).unwrap().unwrap();
    row.state = engram_store::LeaseState::Parked;
    store.put_lease_state(&row).unwrap();
    store.append_session_wal(session, b"local").unwrap();
    let abandoned = state
        .session_park_repair(&json!({"sessionRef":hex16(&session),"abandon":true}))
        .unwrap();
    assert_eq!(abandoned["leaseState"], "inactive");
    assert_eq!(store.session_wal_watermark(session).unwrap(), 1);
    assert!(store.session_written_at_v3(session).unwrap().is_none());
}

#[test]
fn session_v3_f1_verification_reacquires_after_expiry_before_import_real_worker() {
    v3_verification_after_expiry(false);
}

#[test]
fn session_v3_f1_verification_refuses_a_foreign_holder_before_import_real_worker() {
    v3_verification_after_expiry(true);
}

#[test]
fn session_v3_f1_token_object_exists_remints_before_retry_real_worker() {
    f1_token_collision_remints(false);
}

#[test]
fn session_v3_f1_token_object_being_deleted_remints_before_retry_real_worker() {
    f1_token_collision_remints(true);
}

#[test]
fn uploaded_token_enters_the_read_cache_only_after_cas_confirmation_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"pending-head-cas";
    let Some(f) = f1_pending_cas(id) else {
        return;
    };
    let (_worker, path, state, target, _) = f.fixture;
    let _dir = session::TestDirectory(path);
    let ks = state.enrollment().unwrap();
    let cache = session_door::read_cache(&state, &ks, id).unwrap();
    let blob = f.request.new_blob;
    assert!(cache.get(blob.object_id).unwrap().is_none());

    f.proxy.set_refusal(Some(Box::new(|request| {
        request
            .json_body
            .as_ref()
            .is_some_and(|body| body["operation"] == "v3.session_cas")
    })));
    assert!(state
        .drive_session_writer_once(&target, &ks, id, false)
        .is_err());
    assert!(f
        .proxy
        .take_requests()
        .iter()
        .any(|request| request.refused));
    assert_eq!(
        target.session_status(ks.account_id, id).unwrap()["tokenSeq"],
        0
    );
    assert!(cache.get(blob.object_id).unwrap().is_none());

    f.proxy.set_refusal(None);
    state
        .drive_session_writer_once(&target, &ks, id, false)
        .unwrap()
        .require_upload()
        .unwrap();
    let status = target.session_status(ks.account_id, id).unwrap();
    assert_eq!(
        status["currentObjectId"],
        hex16(&blob.object_id),
        "{status}"
    );
    assert_eq!(cache.get(blob.object_id).unwrap(), Some(blob.wire));
}

#[test]
fn session_v3_f1_cas_expired_claims_are_reclaimed_and_reuploaded_real_worker() {
    use engram_core::cloud::v3::session::Hex;
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let session = [0xe9; 16];
    let Some(f) = f1_pending_cas(session) else {
        return;
    };
    let (_worker, _path, state, target, _params) = &f.fixture;
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    let old = store.session_upload_receipts_v3(session).unwrap();
    struct Clock(Option<u64>);
    impl Drop for Clock {
        fn drop(&mut self) {
            cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(self.0));
        }
    }
    let _clock = Clock(cloud::SESSION_TEST_NOW_MS.with(|clock| clock.get()));
    let base = session_wall_now_ms();
    // Advance beyond claim expiry while keeping the same device term live.
    // Otherwise a lease refusal would hide the expired-receipt rule.
    for step in 1..=31 {
        cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(Some(base + step * 30_000)));
        target.v3_session_request(ks.account_id,&json!({"operation":"v3.device_lease_renew","term":f.request.expected_term,"instance_id":Hex(session::device_lease::instance_id())})).unwrap();
    }
    let refused = state
        .drive_session_writer_once(target, &ks, session, false)
        .err()
        .expect("the expired claim must be refused");
    assert!(refused.1.contains("ClaimExpired"), "{refused:?}");
    assert!(store.session_cas_intent_v3(session).unwrap().is_none());
    assert!(store
        .session_upload_receipts_v3(session)
        .unwrap()
        .is_empty());
    assert!(store.completed_tail_uploads(session).unwrap().is_empty());
    assert_eq!(store.session_wal_watermark(session).unwrap(), 1);
    f.proxy.take_requests();
    f.proxy.set_refusal(Some(Box::new(|request| {
        request
            .json_body
            .as_ref()
            .is_some_and(|body| body["operation"] == "v3.session_claim_batch")
    })));
    assert!(state
        .drive_session_writer_once(target, &ks, session, false)
        .is_err());
    let failed_refresh = f.proxy.take_requests();
    assert!(failed_refresh.iter().any(|request| request
        .json_body
        .as_ref()
        .is_some_and(|body| body["operation"] == "v3.session_claim_batch")));
    assert!(
        !failed_refresh.iter().any(|request| request.method == "PUT"),
        "failed reclaims must not upload unclaimed bytes"
    );
    assert_eq!(store.session_wal_watermark(session).unwrap(), 1);
    assert!(store
        .session_upload_receipts_v3(session)
        .unwrap()
        .is_empty());
    f.proxy.set_refusal(None);
    state
        .drive_session_writer_once(target, &ks, session, false)
        .unwrap();
    let requests = f.proxy.take_requests();
    assert!(
        requests.iter().filter(|r| r.method == "PUT").count() >= 2,
        "both tail and token require fresh uploads"
    );
    let new = store.session_upload_receipts_v3(session).unwrap();
    assert_eq!(new.len(), 2);
    assert!(new
        .iter()
        .all(|proof| old.iter().all(|old| old.batch_id != proof.batch_id)));
    let (_, current) = session::device_lease::read(target, ks.account_id, session).unwrap();
    assert_eq!(current.unwrap().head.seq, 1);
}

/// An unfinished backup wipe journal holds the session writer back before
/// any upload: the records stay in the local log and the cloud token does
/// not move.
#[test]
fn session_writer_waits_for_unfinished_backup_wipe_real_worker() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"wipe-wait-writer";
    let Some((_worker, path, state, target, _params)) = session_fix_worker(id) else {
        return;
    };
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    door_admit(&state, id, 0, b"aa").unwrap();
    state.drive_session_writer(&target, &ks, id, true).unwrap();
    let (_, before) = read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
        .unwrap()
        .unwrap();
    store
        .prepare_backup_wipe(ks.account_id, b"recorded act", false)
        .unwrap();
    door_admit(&state, id, 2, b"bb").unwrap();
    let refused = match state.drive_session_writer(&target, &ks, id, true) {
        Err(refused) => refused,
        Ok(_) => panic!("the session writer uploaded during an unfinished backup wipe"),
    };
    assert_eq!(refused.0, BACKUP_WIPE_PENDING_CODE, "{refused:?}");
    let (_, after) = read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
        .unwrap()
        .unwrap();
    assert_eq!(after.body.token_seq, before.body.token_seq);
    assert_eq!(after.body.last_seq, before.body.last_seq);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn session_takeover_reconciles_uncommitted_union_and_reopens_admission_real_worker() {
    run_takeover_with_speculative_union(false);
}

#[test]
fn session_takeover_ignores_another_active_speculative_union_real_worker() {
    run_takeover_with_speculative_union(true);
}

#[test]
fn session_idle_release_reacquires_on_admit_real_worker() {
    use engram_worker_harness::proxy::RecordingProxy;
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"idle-lease-00001";
    let Some((worker, path, state, target, params)) = session_fix_worker(marker) else {
        return;
    };
    session_fix_acquire(&state, &target, marker);
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    door_admit(&state, marker, 0, b"aa").unwrap();
    session_idle_settle(&state, &target, marker);
    let store = state.store.as_ref().unwrap();
    let term = store
        .get_lease_state(marker)
        .unwrap()
        .unwrap()
        .classification_term
        .unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let bind_gen = target
        .session_runtime(state.enrollment().unwrap().account_id)
        .unwrap()
        .lock()
        .unwrap()
        .bind_generation(marker)
        .unwrap();
    let observed = cloud::CloudTarget::new(
        proxy.url(),
        params["accountJwt"].as_str().unwrap().into(),
        None,
    );
    session::device_lease::alias_fixture(
        &observed,
        state.enrollment().unwrap().account_id,
        state.enrollment().unwrap().device_pseudonym,
    );
    state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    assert_eq!(
        store.get_lease_state(marker).unwrap().unwrap().state,
        engram_store::LeaseState::Active,
        "a fresh observation must not release a recently admitted stream"
    );
    session_idle_age(&state, marker);
    state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    assert_eq!(
            store.get_lease_state(marker).unwrap().unwrap().state,
            engram_store::LeaseState::Inactive,
            "an idle, settled, folded session must release its writer lease: journal={} durable={:?} uploaded={:?} fold={:?} tail={:?} completed={} cursor={:?} status={}",
            String::from_utf8(store.writer_fold_recovery_journal(marker).unwrap().unwrap()).unwrap(),
            store.durable_watermark(marker).unwrap(), store.writer_uploaded_through(marker).unwrap(),
            store.writer_fold_state(marker).unwrap(), store.pending_tail_claim(marker).unwrap(),
            store.completed_tail_uploads(marker).unwrap().len(), store.compaction_cursor(marker).unwrap(),
            target.session_status(state.enrollment().unwrap().account_id, marker).unwrap(),
        );
    let released = target
        .session_status(state.enrollment().unwrap().account_id, marker)
        .unwrap();
    assert_eq!(released["unexpired"], false);
    assert!(
        session::device_lease::read(&target, state.enrollment().unwrap().account_id, marker)
            .unwrap()
            .1
            .unwrap()
            .released
    );
    assert!(proxy.take_requests().iter().any(|request| request
        .json_body
        .as_ref()
        .is_some_and(|body| body["operation"] == "v3.container_release")));
    assert!(!state.session_backup_blocked());
    for _ in 0..3 {
        assert!(matches!(
            state.session_renewal_tick_with_target(&mut None, || Some(observed.clone())),
            session::renewal::Outcome::Idle
        ));
    }
    assert!(
        proxy.take_requests().is_empty(),
        "released sessions must not make renewal requests"
    );
    assert_eq!(
        state.session_read(&params).unwrap()["records"],
        json!([{"stream":"reserved:mc","offset":0,"walBytes":hex_bytes(b"aa")}]),
        "release must leave all cloud data readable"
    );

    state.settings.test_cloud_url(&proxy.url());
    let read = session_door::execute(
        &state,
        "reserved:mc",
        "session.read",
        &json!({"sessionRef":hex16(&marker),"fromOffset":0,"limit":4}),
    )
    .unwrap();
    assert_eq!(read["bytes"], hex_bytes(b"aa"));
    let digest = session_door::execute(
        &state,
        "reserved:mc",
        "session.digest",
        &json!({"sessionRef":hex16(&marker)}),
    )
    .unwrap();
    use sha2::{Digest, Sha256};
    assert_eq!(digest["digest"], hex_bytes(&Sha256::digest(b"aa")));
    // Released only after everything was in the cloud, so cover answers
    // from local offsets and leaves the lease released.
    let covered = session_door::execute(
        &state,
        "reserved:mc",
        "session.cover",
        &json!({"sessionRef":hex16(&marker)}),
    )
    .unwrap();
    assert_eq!(covered["durableOffset"], 2);
    assert_eq!(covered["cloudOffset"], 2);
    assert_eq!(covered["cloudBackup"], true);
    assert_eq!(
        store.get_lease_state(marker).unwrap().unwrap().state,
        engram_store::LeaseState::Inactive
    );
    assert!(proxy.take_requests().iter().all(|request| request
        .json_body
        .as_ref()
        .is_none_or(|body| body["operation"] != "v3.container_bind")));

    assert_eq!(
        door_admit(&state, marker, 2, b"bb").unwrap_err()["error"],
        "lease_acquiring"
    );
    assert_eq!(
        store.session_wal_watermark(marker).unwrap(),
        1,
        "acquisition must verify the head before appending"
    );
    state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    assert_eq!(
        door_admit(&state, marker, 2, b"bb").unwrap()["durableOffset"],
        4
    );
    session_idle_settle(&state, &observed, marker);
    let row = store.get_lease_state(marker).unwrap().unwrap();
    assert_eq!(row.state, engram_store::LeaseState::Active);
    assert!(row.classification_term.unwrap() >= term);
    assert!(
        target
            .session_runtime(state.enrollment().unwrap().account_id)
            .unwrap()
            .lock()
            .unwrap()
            .bind_generation(marker)
            .unwrap()
            > bind_gen
    );
    assert!(proxy.take_requests().iter().any(|request| request
        .json_body
        .as_ref()
        .is_some_and(|body| body["operation"] == "v3.container_bind")));
    assert_eq!(
        state.session_read(&params).unwrap()["records"],
        json!([
            {"stream":"reserved:mc","offset":0,"walBytes":hex_bytes(b"aa")},
            {"stream":"reserved:mc","offset":2,"walBytes":hex_bytes(b"bb")},
        ]),
        "the reacquired stream must contain each record exactly once"
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn session_idle_release_keeps_unuploaded_bytes_and_pending_cut_real_worker() {
    use engram_worker_harness::proxy::RecordingProxy;
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"idle-lease-00002";
    let Some((worker, path, state, target, params)) = session_fix_worker(marker) else {
        return;
    };
    session_fix_acquire(&state, &target, marker);
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    door_admit(&state, marker, 0, b"aa").unwrap();
    session_idle_settle(&state, &target, marker);
    door_admit(&state, marker, 2, b"bb").unwrap();
    session_idle_age(&state, marker);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(
        proxy.url(),
        params["accountJwt"].as_str().unwrap().into(),
        None,
    );
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    assert!(
        store.writer_uploaded_through(marker).unwrap().unwrap()
            < store.session_wal_watermark(marker).unwrap()
    );
    let lane = state.session_lane_for(marker);
    {
        let _lane = lane.lock().unwrap();
        assert_eq!(
            state.release_idle_session(&observed, &ks, marker).unwrap(),
            IdleSessionRelease::NotReady
        );
    }
    session_idle_settle(&state, &target, marker);
    session_idle_age(&state, marker);
    use sha2::{Digest, Sha256};
    let cut = [0x78; 16];
    let sealed = cut_ops::execute_with_identity(
        &state,
        "reserved:entorhinal",
        "cut.seal",
        &json!({"cutId":hex16(&cut),"receiver":hex16(&[2; 16]),"items":[{"sessionRef":hex16(&marker),"stream":"reserved:mc",
                "endOffset":4,"digest":hex_bytes(&Sha256::digest(b"aabb"))}]}),
        || Ok([1; 16]),
    )
    .unwrap();
    assert_eq!(sealed["state"], "pending");
    assert!(!store.session_reserving_cuts(marker).unwrap().is_empty());
    {
        let _lane = lane.lock().unwrap();
        assert_eq!(
            state.release_idle_session(&observed, &ks, marker).unwrap(),
            IdleSessionRelease::NotReady
        );
    }
    assert_eq!(
        store.get_lease_state(marker).unwrap().unwrap().state,
        engram_store::LeaseState::Active
    );
    assert_eq!(
        target.session_status(ks.account_id, marker).unwrap()["unexpired"],
        true
    );
    assert!(!proxy.take_requests().iter().any(|request| request
        .json_body
        .as_ref()
        .is_some_and(|body| body["operation"] == "v3.container_release")));
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn session_idle_release_cloud_preflight_is_bounded_real_worker() {
    use engram_worker_harness::proxy::RecordingProxy;
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"idle-lease-00003";
    let Some((worker, path, state, target, params)) = session_fix_worker(marker) else {
        return;
    };
    session_fix_acquire(&state, &target, marker);
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    door_admit(&state, marker, 0, b"aa").unwrap();
    let store = state.store.as_ref().unwrap();
    let ks = state.enrollment().unwrap();
    state
        .drive_session_writer(&target, &ks, marker, true)
        .unwrap()
        .require_upload()
        .unwrap();
    session_idle_settle_publications(&state, &target, marker);
    state
        .drive_session_writer(&target, &ks, marker, false)
        .unwrap()
        .require_upload()
        .unwrap();
    assert_eq!(
        target.session_status(ks.account_id, marker).unwrap()["lastCasWasFold"],
        false
    );
    assert_eq!(
        store.writer_fold_state(marker).unwrap().unwrap().tail_bytes,
        0
    );
    session_idle_age(&state, marker);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let blocked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let checked = Arc::clone(&blocked);
    proxy.set_fault(Some(Box::new(move |request| {
        if request
            .json_body
            .as_ref()
            .is_some_and(|body| body["operation"] == "v3.container_read")
            && session_door::VERIFY_LEASE_LANE.try_lock().is_err()
        {
            checked.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        None
    })));
    let observed = cloud::CloudTarget::new(
        proxy.url(),
        params["accountJwt"].as_str().unwrap().into(),
        None,
    );
    observed.ensure_worker_token(&ks).unwrap();
    session::device_lease::alias_fixture(&observed, ks.account_id, ks.device_pseudonym);
    proxy.take_requests();
    let lane = state.session_lane_for(marker);
    let _lane = lane.lock().unwrap();
    assert_eq!(
        state.release_idle_session(&observed, &ks, marker).unwrap(),
        IdleSessionRelease::Deferred
    );
    assert_eq!(
        store.get_lease_state(marker).unwrap().unwrap().state,
        engram_store::LeaseState::Active
    );
    assert!(
        !proxy.take_requests().iter().any(|request| request
            .json_body
            .as_ref()
            .is_some_and(|body| body["operation"] == "v3.container_release")),
        "a demanded final fold must be confirmed on a later tick before release"
    );
    session_idle_settle_publications(&state, &target, marker);
    assert_eq!(
        target.session_status(ks.account_id, marker).unwrap()["lastCasWasFold"],
        true,
        "idle release must demand a final fold even when no tail bytes remain"
    );

    proxy.take_requests();
    state
        .drive_session_writer(&observed, &ks, marker, false)
        .unwrap()
        .require_upload()
        .unwrap();
    let ordinary = proxy.take_requests();
    println!(
        "idle Active post-fold writer requests: {} {:?}",
        ordinary.len(),
        ordinary
            .iter()
            .map(|request| (
                request.method.as_str(),
                request.path.as_str(),
                request
                    .json_body
                    .as_ref()
                    .and_then(|body| body["operation"].as_str())
            ))
            .collect::<Vec<_>>()
    );
    state
        .drive_session_writer(&observed, &ks, marker, false)
        .unwrap()
        .require_upload()
        .unwrap();
    let steady = proxy.take_requests();
    println!(
        "idle Active steady writer requests: {} {:?}",
        steady.len(),
        steady
            .iter()
            .map(|request| (
                request.method.as_str(),
                request.path.as_str(),
                request
                    .json_body
                    .as_ref()
                    .and_then(|body| body["operation"].as_str())
            ))
            .collect::<Vec<_>>()
    );

    let term = store
        .get_lease_state(marker)
        .unwrap()
        .unwrap()
        .classification_term
        .unwrap();
    use session::lease_driver::LeaseTransport;
    session::lease_driver::CloudLeaseTransport {
        target: target.clone(),
        account_id: ks.account_id,
        session_ref: marker,
        holder: ks.device_pseudonym,
    }
    .release(marker, term)
    .unwrap();
    session_idle_age(&state, marker);
    let before = read_fold_journal(store, marker)
        .unwrap()
        .idle_observation
        .unwrap()
        .since_unix_ms;
    assert_eq!(
        state.release_idle_session(&observed, &ks, marker).unwrap(),
        IdleSessionRelease::Deferred
    );
    assert!(
        !proxy.take_requests().is_empty(),
        "the first negative cloud preflight must actually run"
    );
    assert!(
        read_fold_journal(store, marker)
            .unwrap()
            .idle_observation
            .unwrap()
            .since_unix_ms
            > before
    );
    for _ in 0..5 {
        assert_eq!(
            state.release_idle_session(&observed, &ks, marker).unwrap(),
            IdleSessionRelease::NotReady
        );
    }
    assert!(
        proxy.take_requests().is_empty(),
        "negative preflight must not poll again inside the quiet window"
    );
    assert!(
        !blocked.load(std::sync::atomic::Ordering::SeqCst),
        "cloud preflight must not hold the global lease lane"
    );
    session_idle_age(&state, marker);
    assert_eq!(
        state.release_idle_session(&observed, &ks, marker).unwrap(),
        IdleSessionRelease::Deferred
    );
    assert!(
        !proxy.take_requests().is_empty(),
        "a later quiet window must permit another attempt"
    );
    drop(_lane);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn session_idle_release_recovers_a_refused_release_real_worker() {
    idle_release_recovers(*b"idle-lease-00004", ReleaseFailure::Refused);
}

#[test]
fn session_idle_release_recovers_a_lost_release_reply_real_worker() {
    idle_release_recovers(*b"idle-lease-00005", ReleaseFailure::ReplyLost);
}

#[test]
fn session_idle_release_recovers_an_interrupted_release_real_worker() {
    idle_release_recovers(*b"idle-lease-00006", ReleaseFailure::Interrupted);
}

/// Losing only the local binding while the Worker keeps this device's
/// term must not make the stream's own container look held elsewhere.
#[test]
fn session_same_term_rebind_after_lost_local_binding_real_worker() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"same-term-rebind";
    let Some((worker, path, state, target, params)) = session_fix_worker(marker) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    session_fix_acquire(&state, &target, marker);
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    door_admit(&state, marker, 0, b"aa").unwrap();
    let runtime = target.session_runtime(ks.account_id).unwrap();
    let (term, generation) = {
        let lease = runtime.lock().unwrap();
        (
            lease.writer().unwrap().0,
            lease.bind_generation(marker).unwrap(),
        )
    };
    runtime.lock().unwrap().invalidate(marker);
    state.settings.test_cloud_url(&worker.base_url());
    let refused = door_admit(&state, marker, 2, b"bb").unwrap_err();
    assert_eq!(
        refused["error"], "lease_acquiring",
        "rebinding this device's own container must not report it held elsewhere: {refused}"
    );
    state.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    assert_eq!(
        door_admit(&state, marker, 2, b"bb").unwrap()["durableOffset"],
        4
    );
    {
        let lease = runtime.lock().unwrap();
        assert_eq!(lease.writer().unwrap().0, term);
        assert_eq!(
            lease.bind_generation(marker),
            Some(generation),
            "the existing binding is recognised, not replaced"
        );
    }
    session_idle_settle(&state, &target, marker);
    assert_eq!(
        state.session_read(&params).unwrap()["records"],
        json!([
            {"stream":"reserved:mc","offset":0,"walBytes":hex_bytes(b"aa")},
            {"stream":"reserved:mc","offset":2,"walBytes":hex_bytes(b"bb")},
        ])
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn session_recovery_failures_are_rate_limited_per_session() {
    let state = EngramState::default();
    let first = [1; 16];
    let second = [2; 16];
    state.log_session_recovery_failure(first, "lease acquire refused");
    let logged_at = state
        .session_progress_health
        .lock()
        .unwrap()
        .recovery_logged_at[&first];
    state.log_session_recovery_failure(first, "verification failed");
    state.log_session_recovery_failure(second, "latch clear failed");
    let progress = state.session_progress_health.lock().unwrap();
    assert_eq!(progress.recovery_logged_at.len(), 2);
    assert_eq!(progress.recovery_logged_at[&first], logged_at);
    assert!(progress.renewal_errors.contains(&first));
    assert!(progress.renewal_errors.contains(&second));
}

#[test]
fn session_expired_backlog_recovers_on_writer_tick_real_worker() {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(None));
        }
    }
    let _reset = Reset;
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"session-fix-0002";
    let Some((_worker, path, state, target, mut params)) = session_fix_worker(marker) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    session_fix_acquire(&state, &target, marker);
    params["walBytes"] = "deadbeef".into();
    let reply = state.session_admit(&params).unwrap();
    assert_eq!(reply["writerUpload"]["deferred"], "publication_blocked");
    cloud::SESSION_TEST_NOW_MS
        .with(|clock| clock.set(Some(session_wall_now_ms() + LEASE_TTL_MS + 60_000)));
    target
        .session_runtime(ks.account_id)
        .unwrap()
        .lock()
        .unwrap()
        .expire_for_test();
    state.session_scheduler_tick_with_target(|| Some(target.clone()));
    let store = state.store.as_ref().unwrap();
    assert_eq!(
        store.get_lease_state(marker).unwrap().unwrap().state,
        engram_store::LeaseState::LocalOnly
    );
    assert_eq!(
        store.lease_loss_cause(marker).unwrap(),
        Some(engram_store::LeaseLossCause::Expired)
    );
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    state.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    assert_eq!(
        store.get_lease_state(marker).unwrap().unwrap().state,
        engram_store::LeaseState::Active
    );
    assert_eq!(store.lease_loss_cause(marker).unwrap(), None);
    assert_eq!(
        state.session_read(&params).unwrap()["records"][0]["walBytes"],
        "deadbeef"
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn consecutive_writer_passes_reuse_their_confirmed_heads_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"own-writer-head!";
    let Some((_worker, path, state, mut target, _params)) = session_fix_worker(marker) else {
        return;
    };
    let _dir = session::TestDirectory(path);
    session_fix_acquire(&state, &target, marker);
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    let ks = state.enrollment().unwrap();
    for (index, record) in [b"first", b"again", b"third"].into_iter().enumerate() {
        door_admit(&state, marker, (index * record.len()) as u64, record).unwrap();
        target.isolate_object_read_metrics();
        state
            .drive_session_writer(&target, &ks, marker, index == 1)
            .unwrap()
            .require_upload()
            .unwrap();
        let status = target.session_status(ks.account_id, marker).unwrap();
        assert_eq!(status["tokenSeq"], index + 1, "{status}");
        assert_eq!(status["lastCasWasFold"], index == 1, "{status}");
        let reads = target.object_read_metrics().json();
        if index != 0 {
            assert_eq!(reads["writer_head"]["getAttempts"], 0, "{reads}");
            assert_eq!(reads["writer_head"]["cacheHits"], 1, "{reads}");
        }
    }
}

#[test]
fn session_handoff_covers_records_after_previous_fold_real_worker() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"session-fix-0003";
    let Some((_worker, path, state, mut target, mut params)) = session_fix_worker(marker) else {
        return;
    };
    session_fix_acquire(&state, &target, marker);
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    params["walBytes"] = "aa".into();
    state.session_admit(&params).unwrap();
    let ks = state.enrollment().unwrap();
    session_door::read_cache(&state, &ks, marker)
        .unwrap()
        .clear()
        .unwrap();
    target.isolate_object_read_metrics();
    state
        .drive_session_writer(&target, &ks, marker, true)
        .unwrap()
        .require_upload()
        .unwrap();
    let reads = target.object_read_metrics().json();
    assert_eq!(reads["writer_head"]["getAttempts"], 1, "{reads}");
    assert_eq!(reads["writer_publish_recheck"]["getAttempts"], 0, "{reads}");
    assert_eq!(reads["writer_publish_recheck"]["cacheHits"], 1, "{reads}");
    // Admission clears a transient entitlement block before projecting the
    // writer status, including when cadence prevents an upload attempt.
    session_fix_pub(&state, marker, engram_store::LeasePubOk::EntitlementBlocked);
    let mut poll = params.clone();
    poll.as_object_mut().unwrap().remove("walBytes");
    let cleared = state.session_admit(&poll).unwrap();
    assert!(cleared["writerUpload"]["deferred"].is_null(), "{cleared}");
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .get_lease_state(marker)
            .unwrap()
            .unwrap()
            .pub_ok,
        engram_store::LeasePubOk::Ok
    );
    session_fix_pub(&state, marker, engram_store::LeasePubOk::QuotaBlocked);
    params["walBytes"] = "bbcc".into();
    assert_eq!(
        state.session_admit(&params).unwrap()["writerUpload"]["deferred"],
        "publication_blocked"
    );
    let blocked = state.session_handoff(&params).unwrap_err();
    assert_eq!(blocked.0, "publication_blocked");
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .get_lease_state(marker)
            .unwrap()
            .unwrap()
            .state,
        engram_store::LeaseState::Active
    );
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    let handed = state.session_handoff(&params).unwrap();
    assert_eq!(handed["leaseState"], "inactive");
    let read = state.session_read(&params).unwrap();
    assert_eq!(read["records"].as_array().unwrap().len(), 2);
    assert_eq!(read["records"][1]["walBytes"], "bbcc");
    assert_eq!(
        read_session_token_fields(
            &target,
            &state.enrollment().unwrap(),
            marker,
            crate::ObjectReadCaller::Other
        )
        .unwrap()
        .1,
        2
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn session_v3_f1_admit_answers_during_scheduler_upload_real_worker() {
    admit_during_scheduler_upload();
}

#[test]
fn session_v3_f2_handoff_admit_is_covered_or_refused_real_worker() {
    handoff_admit_race();
}

/// A session with an upload due whose container another computer has just
/// force-taken.
fn taken_over_elsewhere(marker: [u8; 16]) -> Option<SessionFixFixture> {
    use session::lease_driver::LeaseTransport;
    let (worker, path, state, target, params) = session_fix_worker(marker)?;
    session_fix_acquire(&state, &target, marker);
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    door_admit(&state, marker, 0, b"taken").unwrap();
    request_session_flush(&state, marker).unwrap();
    let other = fold_scale_worker::second_device(&worker, &state);
    let elsewhere = cloud::CloudTarget::new(
        worker.base_url(),
        params["accountJwt"].as_str().unwrap().to_owned(),
        None,
    );
    elsewhere.ensure_worker_token(&other).unwrap();
    session::lease_driver::CloudLeaseTransport {
        target: elsewhere,
        account_id: other.account_id,
        session_ref: marker,
        holder: other.device_pseudonym,
    }
    .acquire(marker, [0x7a; 16], true)
    .unwrap();
    Some((worker, path, state, target, params))
}

/// A scheduled pass that finds its container taken by another computer
/// records the foreign-holder loss and leaves the check of that computer's
/// history to the verification queue, instead of walking its headers inside
/// the upload slot. The next tick's recovery runs the queued check as a job.
#[test]
fn a_scheduled_pass_queues_the_foreign_history_check_real_worker() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"foreign-queued!!";
    let Some((_worker, path, state, target, _params)) = taken_over_elsewhere(marker) else {
        return;
    };
    let store = state.store.as_ref().unwrap();
    let jobs = std::sync::Arc::new(AtomicUsize::new(0));
    let mut scheduler = SessionWriterScheduler::default();
    scheduler.before_verification = Some({
        let jobs = std::sync::Arc::clone(&jobs);
        std::sync::Arc::new(move || {
            jobs.fetch_add(1, Ordering::SeqCst);
        })
    });
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    let row = store.get_lease_state(marker).unwrap().unwrap();
    assert_eq!(
        (row.state, store.lease_loss_cause(marker).unwrap()),
        (
            engram_store::LeaseState::LocalOnly,
            Some(engram_store::LeaseLossCause::ForeignHolder)
        ),
        "the pass records the foreign-holder loss"
    );
    assert!(
        state.session_lane_for(marker).has_queued_verification(),
        "the foreign history check waits on the lane for the queue"
    );
    assert_eq!(jobs.load(Ordering::SeqCst), 0, "no job ran in the upload");

    state.session_writer_scheduler_tick(&target, &mut scheduler);
    assert_eq!(jobs.load(Ordering::SeqCst), 1, "the queue runs the check");
    assert!(!state.session_lane_for(marker).has_queued_verification());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// When the lease row changes between the signed read and the guarded loss
/// record, the scheduled pass records nothing and queues nothing; the row is
/// left as the concurrent change wrote it, for the next recovery to handle.
#[test]
fn a_changed_row_leaves_the_foreign_loss_to_recovery_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"foreign-changed!";
    let Some((_worker, path, state, target, _params)) = taken_over_elsewhere(marker) else {
        return;
    };
    let store = state.store.as_ref().unwrap();
    let mut changed = store.get_lease_state(marker).unwrap().unwrap();
    changed.renewal_deadline_unix_ms = Some(changed.renewal_deadline_unix_ms.unwrap_or(0) + 1);
    let changed_deadline = changed.renewal_deadline_unix_ms;
    let racing = state.store.as_ref().unwrap().clone();
    BEFORE_FOREIGN_LOSS_RECORD.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || racing.put_lease_state(&changed).unwrap()))
    });
    let mut scheduler = SessionWriterScheduler::default();
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    assert!(
        BEFORE_FOREIGN_LOSS_RECORD.with(|hook| hook.borrow().is_none()),
        "the pass reached the guarded loss record"
    );
    assert!(!state.session_lane_for(marker).has_queued_verification());
    let row = store.get_lease_state(marker).unwrap().unwrap();
    assert_eq!(
        (row.state, row.renewal_deadline_unix_ms),
        (engram_store::LeaseState::Active, changed_deadline),
        "the concurrent change stands"
    );
    assert_eq!(store.lease_loss_cause(marker).unwrap(), None);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
