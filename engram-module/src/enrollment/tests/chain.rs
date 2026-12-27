use super::test_cloud::TestCloud;
use crate::test_support::*;
use crate::*;
use engram_core::control::{self, LifecycleAct, RecordBody};

#[test]
fn daemon_sync_folds_a_chain_with_delete_generations() {
    let _kdf_slot = kdf();
    let (path, state) = ceremony_test_state();
    let _home = crate::session::TestDirectory(path);
    let claims =
        engram_core::jwt::b64url_encode(json!({"sub": "ab".repeat(16)}).to_string().as_bytes());
    state
        .enroll_legacy(&json!({"accountJwt": format!("h.{claims}.s"), "quotaBytes": 10_000_000}))
        .unwrap();
    let kf = state.keystore.as_ref().unwrap();
    let ks = kf.load().unwrap().unwrap();
    let genesis = control::record_from_bytes(&ks.genesis_wire).unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let deletion = control::sign_record(
        control::record_hash(&genesis),
        1,
        &signer,
        RecordBody::Lifecycle(LifecycleAct::DeleteGenerations {
            device: ks.device_pseudonym,
            ranks: vec![(3, [0xA1; 16])],
        }),
    );
    let head = control::record_hash(&deletion);
    let cloud = TestCloud::start(
        vec![genesis, deletion],
        Some(signer.verifying_key().to_bytes()),
    );
    let target = cloud::CloudTarget::new(cloud.url.clone(), "test-jwt".into(), None);

    assert_eq!(sync_chain(&target, &ks, kf).unwrap(), head);
    let updated = kf.load().unwrap().unwrap();
    assert_eq!(updated.control_head, head);
    assert_eq!(updated.control_seq, 1);
}

/// A sync asks for the head, for a sign-in at that head, for the history and for
/// the list of computers in turn. If another computer changes the account between two of them, the
/// answers differ, but they don't contradict each other. A history that was
/// replaced does.
#[test]
fn a_history_that_grew_during_a_sync_is_no_contradiction() {
    let _kdf_slot = kdf();
    let (path, state) = ceremony_test_state();
    let _home = crate::session::TestDirectory(path);
    let claims =
        engram_core::jwt::b64url_encode(json!({"sub": "ac".repeat(16)}).to_string().as_bytes());
    state
        .enroll_legacy(&json!({"accountJwt": format!("h.{claims}.s"), "quotaBytes": 10_000_000}))
        .unwrap();
    let kf = state.keystore.as_ref().unwrap();
    let ks = kf.load().unwrap().unwrap();
    let genesis = control::record_from_bytes(&ks.genesis_wire).unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let change = |after: &control::ControlRecord, keep_generations| {
        control::sign_record(
            control::record_hash(after),
            after.seq + 1,
            &signer,
            RecordBody::Lifecycle(LifecycleAct::RetentionPolicySet {
                keep_generations,
                keep_days: None,
            }),
        )
    };
    let first = change(&genesis, 5);
    let cloud = TestCloud::start(
        vec![genesis.clone(), first.clone()],
        Some(signer.verifying_key().to_bytes()),
    );
    // Refuse a sign-in at an older head, as the Worker does.
    cloud.state.lock().unwrap().judge_by_key = true;
    let sync = || {
        let target = cloud::CloudTarget::new(cloud.url.clone(), "test-jwt".into(), None);
        sync_chain(&target, &ks, kf)
    };

    for answered in ["sync", "auth", "chain"] {
        cloud.state.lock().unwrap().chain = vec![genesis.clone(), first.clone()];
        let next = change(&first, 6);
        let head = control::record_hash(&next);
        cloud.state.lock().unwrap().after_answer = Some((
            answered,
            Box::new(move |chain: &mut Vec<control::ControlRecord>| chain.push(next)),
        ));
        assert_eq!(sync(), Ok(head), "after {answered}");
    }

    for answered in ["sync", "auth", "chain"] {
        cloud.state.lock().unwrap().chain = vec![genesis.clone(), first.clone()];
        let forked = change(&genesis, 7);
        cloud.state.lock().unwrap().after_answer = Some((
            answered,
            Box::new(move |chain: &mut Vec<control::ControlRecord>| chain[1] = forked),
        ));
        assert_eq!(
            sync().unwrap_err().0,
            "chain_equivocation_detected",
            "after {answered}"
        );
    }
}

#[test]
fn sync_defers_staging_cleanup_during_a_running_restore() {
    let _kdf_slot = kdf();
    let (path, state, ks, _) = staged_successor_after_published_head();
    let _home = crate::session::TestDirectory(path.clone());
    let state = Arc::new(state);
    let store = state.store.as_ref().unwrap();
    let row = store.newest_published_generation().unwrap().unwrap();
    let kf = state.keystore.as_ref().unwrap();
    let stage = kf.data_dir().join("staging").join(hex16(&row.pub_id));
    assert!(stage.is_dir());
    let genesis = control::record_from_bytes(&ks.genesis_wire).unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let deletion = control::sign_record(
        control::record_hash(&genesis),
        1,
        &signer,
        RecordBody::Lifecycle(LifecycleAct::DeleteGenerations {
            device: ks.device_pseudonym,
            ranks: vec![(row.device_seq, row.manifest_object_id)],
        }),
    );
    let head = control::record_hash(&deletion);
    let worker = TestCloud::start(
        vec![genesis, deletion],
        Some(signer.verifying_key().to_bytes()),
    );
    let target = state
        .cloud_target(&json!({"workerUrl": worker.url}))
        .unwrap();
    let marked = || {
        store
            .restore_point_marked_deleted(
                ks.account_id,
                ks.device_pseudonym,
                row.device_seq,
                row.manifest_object_id,
            )
            .unwrap()
    };

    let synced_during_restore = Arc::new(std::sync::atomic::AtomicBool::new(false));
    RESTORE_BEFORE_ENTRY_INSTALL.with(|hook| {
        let state = Arc::clone(&state);
        let target = target.clone();
        let stage = stage.clone();
        let synced = Arc::clone(&synced_during_restore);
        *hook.borrow_mut() = Some(Box::new(move |_, _| {
            let updated = sync_cloud(&state, &target, state.keystore.as_ref().unwrap()).unwrap();
            assert_eq!(updated.control_head, head);
            assert!(
                stage.is_dir(),
                "sync must not remove staging under a running restore"
            );
            synced.store(true, std::sync::atomic::Ordering::Relaxed);
        }));
    });
    let result =
        state.restore_run(&json!({"generation":row.device_seq,"targetRoot":path.join("restored")}));
    RESTORE_BEFORE_ENTRY_INSTALL.with(|hook| hook.borrow_mut().take());
    assert_eq!(result.unwrap()["restored"], json!(["configs/tree"]));
    assert!(synced_during_restore.load(std::sync::atomic::Ordering::Relaxed));
    assert!(!marked());

    sync_cloud(&state, &target, kf).unwrap();
    assert!(!stage.exists());
    assert!(marked());
}

#[test]
fn the_persisted_root_is_accepted_at_its_own_sequence_number() {
    let _kdf_slot = crate::test_support::kdf();
    assert!(check_persisted_root(&chain_hashes(5), 3, [3; 32]).is_ok());
    assert!(check_persisted_root(&chain_hashes(5), 4, [4; 32]).is_ok());
}

#[test]
fn a_head_saved_ahead_of_its_sequence_number_is_repaired_not_refused() {
    let _kdf_slot = crate::test_support::kdf();
    // A sync stored the head of record 4, then failed before storing that
    // record's sequence number, so the stored sequence number is still 2.
    assert!(check_persisted_root(&chain_hashes(5), 2, [4; 32]).is_ok());
    assert!(check_persisted_root(&chain_hashes(5), 0, [1; 32]).is_ok());
}

#[test]
fn a_served_chain_that_rolled_back_past_the_persisted_root_is_refused() {
    let _kdf_slot = crate::test_support::kdf();
    let refused = |chain: &[[u8; 32]], seq, head| {
        check_persisted_root(chain, seq, head)
            .expect_err("rollback evidence must be refused")
            .0
    };
    // Shorter than what this device verified: the head is not served.
    assert_eq!(
        refused(&chain_hashes(3), 4, [4; 32]),
        "chain_rollback_detected"
    );
    // The head and its sequence number agree, but neither is served.
    assert_eq!(
        refused(&chain_hashes(4), 4, [4; 32]),
        "chain_rollback_detected"
    );
    // A fork: the sequence number is served, under a different record.
    assert_eq!(
        refused(&chain_hashes(5), 3, [0xEE; 32]),
        "chain_rollback_detected"
    );
    // The head is served, but earlier than this device recorded it.
    assert_eq!(
        refused(&chain_hashes(5), 3, [1; 32]),
        "chain_rollback_detected"
    );
    // A sequence number too large to index any chain held in memory.
    assert_eq!(
        refused(&chain_hashes(5), u64::MAX, [4; 32]),
        "chain_rollback_detected"
    );
}

#[cfg(unix)]
#[test]
fn startup_io_uncertainty_preserves_generation_and_does_not_block_module() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, ks, generation) = staged_successor_after_published_head();
    let descriptor = ceremony_test_storage_descriptor(&path);
    let staging_dir = path.join("staging").join(hex16(&generation.pub_id));
    let expected_journal = make_staged_generation_stale(&path, &state, &ks, &generation);
    drop(state);
    let mut unreadable = UnreadablePathGuard::new(&staging_dir);
    let fault = std::fs::read_dir(&staging_dir)
        .expect_err("mode 000 must make the staging directory unreadable");
    assert_eq!(fault.kind(), std::io::ErrorKind::PermissionDenied);

    let startup = production_startup_result_blocking(&descriptor);

    assert!(
        startup.is_ok(),
        "an uncertain staging read must not prevent module startup: {startup:?}"
    );
    let store = engram_store::EngramStore::open(&descriptor).unwrap();
    assert!(
        store
            .generation(Some(generation.device_seq))
            .unwrap()
            .is_some(),
        "I/O uncertainty must not authorize durable row deletion at startup"
    );
    unreadable.restore();
    let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
    let staging = engram_core::staging::Staging {
        bmk: &bmk,
        chunker_bmk_epoch0: &bmk,
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        key_epoch: generation.key_epoch,
        dir: staging_dir,
    };
    assert_eq!(
        staging.resume().unwrap(),
        expected_journal,
        "startup deferral must preserve the exact staged journal"
    );

    drop(store);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn fork_registration_retry_preserves_advanced_lease() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let params = json!({"sessionRef": hex16(&[7;16]), "baseTokenHash": hex32(&[8;32])});
    let first = state.session_fork_publish(&params).unwrap();
    let id = hex_to_16(first["forkSessionRef"].as_str().unwrap()).unwrap();
    let store = state.store.as_ref().unwrap();
    let mut row = store.get_lease_state(id).unwrap().unwrap();
    row.state = engram_store::LeaseState::Active;
    row.classification_term = Some(5);
    store.put_lease_state(&row).unwrap();
    assert_eq!(state.session_fork_publish(&params).unwrap(), first);
    assert_eq!(store.get_lease_state(id).unwrap().unwrap(), row);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn takeover_import_guard_names_changed_fields_and_values() {
    let status = json!({
        "term": 7,
        "holder": hex16(&[1; 16]),
        "expiryDoMs": 200,
        "nowDoMs": 100,
        "tokenSeq": 9,
        "currentObjectId": hex16(&[2; 16]),
        "currentBlobB3": hex32(&[3; 32]),
    });
    let changes = |status: &serde_json::Value| {
        takeover_import_status_changes(status, 7, [1; 16], 9, [2; 16], [3; 32])
    };
    assert!(changes(&status).is_empty());
    for field in [
        "term",
        "holder",
        "tokenSeq",
        "currentObjectId",
        "currentBlobB3",
    ] {
        let mut changed = status.clone();
        changed[field] = serde_json::Value::Null;
        assert_eq!(
            changes(&changed),
            [format!("{field} expected={} observed=null", status[field])]
        );
    }
    for (expiry, now) in [
        (json!(100), json!(100)),
        (json!(200), json!(null)),
        (json!(null), json!(100)),
    ] {
        let mut changed = status.clone();
        changed["expiryDoMs"] = expiry.clone();
        changed["nowDoMs"] = now.clone();
        assert_eq!(changes(&changed), [format!(
                "expiryDoMs expected=>nowDoMs (unsigned clock) observed={expiry}; nowDoMs observed={now}"
            )]);
    }
}

#[test]
fn incomplete_staging_with_absent_journal_bin_is_still_swept() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, keystore, generation) = staged_successor_after_published_head();
    make_staged_generation_stale(&path, &state, &keystore, &generation);
    let journal = path
        .join("staging")
        .join(hex16(&generation.pub_id))
        .join("journal.bin");
    std::fs::remove_file(journal).unwrap();
    state.sweep_stale_generations(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
    );
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(generation.device_seq))
        .unwrap()
        .is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[cfg(unix)]
#[test]
fn unreadable_staging_defers_sweep_and_resumes_same_journal_after_permissions_return() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, keystore, generation) = staged_successor_after_published_head();
    make_staged_generation_stale(&path, &state, &keystore, &generation);
    let staging = path.join("staging").join(hex16(&generation.pub_id));
    let mut unreadable = UnreadablePathGuard::new(&staging);
    state.sweep_stale_generations(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
    );
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(generation.device_seq))
        .unwrap()
        .is_some());
    unreadable.restore();
    state.sweep_stale_generations(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
    );
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(generation.device_seq))
        .unwrap()
        .is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn only_a_typed_stale_head_refusal_is_retried_by_a_signed_op() {
    let _kdf_slot = crate::test_support::kdf();
    assert!(is_stale_control_head_refusal(
        r#"{"code":"control_head_mismatch"}"#
    ));
    assert!(is_stale_control_head_refusal(
        r#"{"error":"control_head_stale"}"#
    ));
    assert!(is_stale_control_head_refusal("control_head_mismatch"));
    // Free text that mentions a head or staleness is not the typed code.
    assert!(!is_stale_control_head_refusal(
        r#"{"code":"quota_below_used","detail":"stale usage head"}"#
    ));
    assert!(!is_stale_control_head_refusal("header too large"));
}
