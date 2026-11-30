use crate::test_support::*;
use crate::*;

pub(super) fn assert_no_ceremony_bytes(path: &std::path::Path, stage: &str, secrets: &[&[u8]]) {
    for name in ["store.db", "store.db-wal", "store.db-shm"] {
        match std::fs::read(path.join(name)) {
            Ok(bytes) => assert!(
                secrets
                    .iter()
                    .all(|secret| !bytes.windows(secret.len()).any(|window| &window == secret)),
                "ceremony bytes reached {name} at {stage}"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => panic!("read {name}: {error}"),
        }
    }
}

#[test]
fn second_device_request_does_not_put_secrets_in_sqlite() {
    let (path, state) = ceremony_test_state();
    state
        .enroll_request(&json!({ "accountId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }))
        .unwrap();
    let row = state
        .store
        .as_ref()
        .unwrap()
        .pending_enrollment()
        .unwrap()
        .unwrap();
    {
        let guard = crate::keystore::ceremony::lock();
        let ceremonies = guard.open(state.keystore.as_ref().unwrap()).unwrap();
        let secrets = ceremonies.requester(row.request_digest).unwrap();
        assert_no_ceremony_bytes(
            &path,
            "pending request",
            &[
                secrets.device_seed.as_slice(),
                secrets.ephemeral_secret.as_slice(),
            ],
        );
    }
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// The unblock. A directory copy of an enrolled module's data dir used to
/// fail fleet capture for EVERY module on the box, because a rejected
/// descriptor then refused the whole run. The module the copy names is captured
/// from its own directory, so the copy is passed over and every module
/// (including the one it names) is still captured.
#[test]
fn fleet_capture_proceeds_past_a_copy_of_an_enrolled_module() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module_entries(
        &data_home,
        "claustrum",
        &[
            ("claustrum/store", "store", 0x11),
            ("claustrum/trust", "trust", 0x22),
        ],
    );
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x33);
    // The copy declares an entry the live module no longer has, so a plan
    // sourced from the copy would be visible in what got captured.
    write_fleet_directory_copy(
        &data_home,
        "claustrum-premigration-20260919-185240",
        "claustrum",
        &[
            ("claustrum/store", "store", 0x44),
            ("claustrum/trust", "trust", 0x55),
            ("claustrum/premigration-scratch", "scratch", 0x66),
        ],
    );

    let result = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert_eq!(
        result["entries"],
        json!(3),
        "alpha plus claustrum's own two entries, nothing from the copy: {result}"
    );
    let fleet = result["fleet"].as_array().unwrap();
    let copy_row = fleet
        .iter()
        .find(|module| module["module"] == json!("claustrum-premigration-20260919-185240"))
        .unwrap_or_else(|| panic!("the copy must still be reported: {fleet:?}"));
    assert_eq!(copy_row["status"], json!("skipped_copy"));
    assert_eq!(copy_row["claimedModule"], json!("claustrum"));
    assert!(
        copy_row["reason"]
            .as_str()
            .unwrap()
            .contains("separately enrolled"),
        "{copy_row}"
    );
    assert!(
        fleet
            .iter()
            .any(|module| module["module"] == json!("claustrum")
                && module["status"] == json!("captured")),
        "the named module is captured from its own directory: {fleet:?}"
    );
    assert!(
        fleet
            .iter()
            .any(|module| module["module"] == json!("alpha")
                && module["status"] == json!("captured")),
        "the unrelated module the copy used to block is captured: {fleet:?}"
    );

    // The plan claustrum was captured under is the one in its OWN
    // directory: the copy's extra entry appears nowhere.
    let status = state.status(&json!({}));
    let planned = status["fleet"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["module"] == json!("claustrum"))
        .unwrap()["plannedEntries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["entryId"].as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    assert_eq!(planned, vec!["claustrum/store", "claustrum/trust"]);
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .list_unpublished_generations()
            .unwrap()
            .len(),
        1
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// The control that matters. With no enrolled `claustrum`, this descriptor
/// may belong to a module that was RENAMED. Nothing is captured under the
/// name it claims: the directory is reported as a rejected module (carried
/// forward, here with nothing to carry) and stays loud on status, while the
/// rest of the fleet is captured.
#[test]
fn descriptor_naming_an_unenrolled_module_is_rejected_and_not_captured() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
    write_fleet_directory_copy(
        &data_home,
        "claustrum-premigration-20260919-185240",
        "claustrum",
        &[("claustrum/store", "store", 0x22)],
    );

    let result = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("a rejected descriptor no longer stops the fleet");
    assert_rejected_module_not_captured(
        &state,
        &result,
        &["claustrum-premigration-20260919-185240"],
        "renamed module",
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// Two directories naming the same module with no enrolled owner: nothing
/// says which one is the module, so neither is captured under the claimed
/// name, both are reported, and the rest of the fleet is captured.
#[test]
fn two_copies_of_an_unenrolled_module_are_both_rejected_and_not_captured() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
    write_fleet_directory_copy(
        &data_home,
        "claustrum-copy-a",
        "claustrum",
        &[("claustrum/store", "store", 0x22)],
    );
    write_fleet_directory_copy(
        &data_home,
        "claustrum-copy-b",
        "claustrum",
        &[("claustrum/store", "store", 0x33)],
    );

    let result = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("rejected descriptors no longer stop the fleet");
    assert_rejected_module_not_captured(
        &state,
        &result,
        &["claustrum-copy-a", "claustrum-copy-b"],
        "does not match directory",
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn unenroll_wrong_phrase_names_the_required_confirmation() {
    let _kdf_slot = crate::test_support::kdf();
    let error = EngramState::default()
        .unenroll(&json!({ "confirmPhrase": "no" }))
        .unwrap_err();
    assert_eq!(error.0, "confirmation_required");
    assert!(error.1.contains("delete my local engram enrollment"));
}

#[test]
fn live_enrollment_refuses_unenroll_and_keeps_the_keystore_readable() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let enrolled = state.enroll(&json!({"localOnly": true})).unwrap();
    state
        .recovery_confirm(&json!({"recoveryCode": enrolled["recoveryCode"]}))
        .unwrap();
    let account_id = state.enrollment().unwrap().account_id;

    let error = state
        .unenroll(&json!({
            "confirmPhrase": "delete my local engram enrollment",
        }))
        .unwrap_err();

    assert_eq!(error.0, "account_still_live");
    let retained = state
        .keystore
        .as_ref()
        .unwrap()
        .load()
        .unwrap()
        .expect("refused unenroll must retain a readable keystore");
    assert_eq!(retained.account_id, account_id);
    assert!(retained.genesis_recovery_confirmed);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn unenroll_fences_inflight_cut_lease_writes_before_fresh_enrolment() {
    use session::lease_driver::{
        AcquireReply, LeaseRead, LeaseTransport, RenewReply, TransportError,
    };
    use sha2::Digest;

    struct PausedLease {
        holder: [u8; 16],
        pause_on_acquire: bool,
        entered: Option<std::sync::mpsc::Sender<()>>,
        resume: std::sync::mpsc::Receiver<()>,
    }
    impl PausedLease {
        fn pause(&mut self) {
            if let Some(entered) = self.entered.take() {
                entered.send(()).unwrap();
                self.resume.recv().unwrap();
            }
        }
    }
    impl LeaseTransport for PausedLease {
        fn holder(&self) -> [u8; 16] {
            self.holder
        }
        fn signed_read(&mut self, _: [u8; 16]) -> Result<LeaseRead, TransportError> {
            if !self.pause_on_acquire {
                self.pause();
            }
            Ok(LeaseRead {
                term: 1,
                acquire_id: None,
                holder: [8; 16],
                released: false,
                unexpired: false,
                expiry_do_ms: 0,
                now_do_ms: 1,
                token_seq: 0,
                token_hash: [0; 32],
            })
        }
        fn acquire(
            &mut self,
            _: [u8; 16],
            _: [u8; 16],
            _: bool,
        ) -> Result<AcquireReply, TransportError> {
            if self.pause_on_acquire {
                self.pause();
            }
            // This simulated refusal keeps the old job from reaching cloud-head
            // verification even if the lease-write enrolment-generation check
            // is missing. That check must prevent old jobs from installing
            // leases under a new enrolment.
            Err(TransportError::Rejected("old account purged".into()))
        }
        fn renew(&mut self, _: [u8; 16], _: u64) -> Result<RenewReply, TransportError> {
            unreachable!()
        }
        fn release(&mut self, _: [u8; 16], _: u64) -> Result<(), TransportError> {
            unreachable!()
        }
    }

    let _kdf_slot = crate::test_support::kdf();
    // Cover both a job that has not loaded a lease yet and one whose
    // acquisition was durably recorded before its network call stalled.
    for pause_on_acquire in [false, true] {
        let (path, state) = ceremony_test_state();
        enroll_local_only(&state);
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        let old_scope = store.enrollment_scope().unwrap();
        activate_session_lease(&state, [2; 16]);
        let old_lease = store.get_lease_state([2; 16]).unwrap().unwrap();
        store
            .start_cut_takeover(
                [9; 16],
                &[engram_core::cut::CutItem {
                    session_ref: [1; 16],
                    stream: "reserved:mc".into(),
                    end_offset: 0,
                    digest: sha2::Sha256::digest(b"").into(),
                }],
                [8; 16],
            )
            .unwrap();
        state
            .keystore
            .as_ref()
            .unwrap()
            .mark_cloud_purged()
            .unwrap();
        let target = cloud::CloudTarget::new("http://unused.invalid".into(), "unused".into(), None);
        let (entered, paused) = std::sync::mpsc::channel();
        let (resume, continued) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let state = &state;
            let ks = &ks;
            let target = &target;
            let worker = scope.spawn(move || {
                let _job = cut_ops::JOB_LANE
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut transport = Some(PausedLease {
                    holder: ks.device_pseudonym,
                    pause_on_acquire,
                    entered: Some(entered),
                    resume: continued,
                });
                cut_ops::tick_in_lane(state, target, ks, |_, _, _| transport.take().unwrap());
            });
            paused
                .recv_timeout(std::time::Duration::from_secs(60))
                .unwrap();
            let (done, finished) = std::sync::mpsc::channel();
            let unenroll = scope.spawn(move || {
                let result =
                    state.unenroll(&json!({"confirmPhrase":"delete my local engram enrollment"}));
                done.send(()).unwrap();
                result
            });
            let outcome = finished.recv_timeout(std::time::Duration::from_millis(250));
            resume.send(()).unwrap();
            worker.join().unwrap();
            assert!(
                outcome.is_err(),
                "unenroll overtook an in-flight lease operation"
            );
            assert_eq!(unenroll.join().unwrap().unwrap()["unenrolled"], true);
            enroll_local_only(state);
            assert_ne!(state.enrollment().unwrap().account_id, ks.account_id);
        });
        assert!(
            store.get_lease_state([1; 16]).unwrap().is_none(),
            "a stale cut driver recreated a lease after unenroll"
        );
        assert!(store.session_cuts().unwrap().is_empty());
        // Reuse the entire row, including its deadline, so the generation
        // fence alone rejects an otherwise matching stale lease mutation.
        store.put_lease_state(&old_lease).unwrap();
        assert!(
            old_scope
                .record_cut_lease_loss(&old_lease, 2, [3; 32], true)
                .is_err(),
            "old enrolment lease loss modified the fresh lease"
        );
        assert!(
            old_scope
                .compare_lease_state(&old_lease, &old_lease)
                .is_err(),
            "old enrolment lease CAS matched the fresh lease"
        );
        let fresh = store.enrollment_scope().unwrap();
        assert!(fresh.compare_lease_state(&old_lease, &old_lease).unwrap());
        assert_eq!(
            store.get_lease_state([2; 16]).unwrap().unwrap().state,
            engram_store::LeaseState::Active
        );
        // Every store handle must close before Windows lets the files go.
        drop(fresh);
        drop(old_scope);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn enrollment_challenge_expiry_and_concurrent_cap_are_enforced() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let store = state.store.as_ref().unwrap();
    let now = (now_micros() / 1_000_000) as i64;
    let expired = engram_store::EnrollmentChallengeRow {
        challenge_id: [90; 32],
        account_id: [91; 16],
        request_digest: [92; 32],
        request_blob: vec![1],
        challenge_blob: vec![2],
        transcript_hash: [94; 32],
        responder_signing_public: [95; 32],
        created_at: now - 901,
        expires_at: now - 1,
    };
    store.put_enrollment_challenge(&expired).unwrap();
    assert!(store
        .enrollment_challenge(expired.challenge_id)
        .unwrap()
        .is_none());
    for index in 0..4u8 {
        store
            .put_enrollment_challenge(&engram_store::EnrollmentChallengeRow {
                challenge_id: [index; 32],
                account_id: [1; 16],
                request_digest: [2; 32],
                request_blob: vec![3],
                challenge_blob: vec![4],
                transcript_hash: [6; 32],
                responder_signing_public: [7; 32],
                created_at: now,
                expires_at: now + 900,
            })
            .unwrap();
    }
    let cap_error = store.put_enrollment_challenge(&engram_store::EnrollmentChallengeRow {
        challenge_id: [8; 32],
        account_id: [1; 16],
        request_digest: [2; 32],
        request_blob: vec![3],
        challenge_blob: vec![4],
        transcript_hash: [6; 32],
        responder_signing_public: [7; 32],
        created_at: now,
        expires_at: now + 900,
    });
    assert!(cap_error.is_err());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn status_flags_an_enrolled_but_empty_store() {
    let _kdf_slot = crate::test_support::kdf();
    let (home, state) = fleet_backup_test_fixture();
    let module = home.join("emptymod");
    std::fs::create_dir_all(module.join("tree")).unwrap();
    std::fs::write(module.join("tree").join("f"), b"x").unwrap();
    // A real database with content, and a 0-byte husk beside it.
    let live = rusqlite::Connection::open(module.join("live.db")).unwrap();
    live.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY);")
        .unwrap();
    drop(live);
    std::fs::write(module.join("husk.db"), b"").unwrap();
    std::fs::write(
            module.join("engram-catalog.json"),
            r#"{"schema_version":1,"module_id":"emptymod","entries":[
                {"entry_id":"emptymod/live","class":"portable","mechanism":"whole-db","path":"live.db","writer_interaction":"backup-api-live"},
                {"entry_id":"emptymod/husk","class":"portable","mechanism":"whole-db","path":"husk.db","writer_interaction":"backup-api-live"},
                {"entry_id":"emptymod/tree","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
        )
        .unwrap();

    let status = state.status(&json!({}));
    let row = (status["fleet"].as_array().expect("fleet"))
        .iter()
        .find(|row| row["module"] == json!("emptymod"))
        .expect("the fixture module must be discovered")
        .clone();
    let entries = row["plannedEntries"].as_array().expect("plannedEntries");
    let flag = |id: &str| {
        entries
            .iter()
            .find(|entry| entry["entryId"] == json!(id))
            .unwrap_or_else(|| panic!("{id} must be planned"))["empty"]
            .clone()
    };

    assert_eq!(
        flag("emptymod/husk"),
        json!(true),
        "a 0-byte declared database must be flagged; it captures successfully forever"
    );
    assert_eq!(
        flag("emptymod/live"),
        json!(false),
        "control: a populated database must not be flagged"
    );
    assert_eq!(
        flag("emptymod/tree"),
        json!(null),
        "a filetree has no single size, so unmeasured must stay distinct from empty"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn enroll_approve_resumes_after_append_without_double_roster_add() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let store = state.store.as_ref().unwrap();
    let intent = enrollment_intent_fixture([0x40; 32]);
    store
        .put_enrollment_challenge(&engram_store::EnrollmentChallengeRow {
            challenge_id: intent.challenge_id,
            account_id: intent.account_id,
            request_digest: intent.request_digest,
            request_blob: intent.request_blob.clone(),
            challenge_blob: intent.challenge_blob.clone(),
            transcript_hash: intent.transcript_hash,
            responder_signing_public: intent.responder_signing_public,
            created_at: intent.created_at,
            expires_at: intent.expires_at,
        })
        .unwrap();
    store.put_enrollment_intent(&intent).unwrap();
    store.put_enrollment_intent(&intent).unwrap();
    assert_eq!(
        store.enrollment_intent(intent.challenge_id).unwrap(),
        Some(intent)
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn enroll_approve_does_not_resume_from_roster_membership_alone() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let store = state.store.as_ref().unwrap();
    assert!(store.enrollment_intent([0x41; 32]).unwrap().is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn enrollment_ops_require_challenge_reference_and_explicit_confirmation() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let requested = state
        .enroll_request(&json!({ "accountId": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }))
        .unwrap();
    assert!(requested.get("sas").is_none());
    let request_blob = requested["requestBlob"].as_str().unwrap().to_string();
    let no_confirm = state.enroll_approve(&json!({
        "requestBlob": request_blob,
    }));
    assert_eq!(no_confirm.unwrap_err().0, "confirmation_required");

    // The former request-only approval shape has no downgrade path.  A
    // caller must name a persisted challenge session instead.
    let legacy_shape = state.enroll_approve(&json!({
        "confirm": true,
        "requestBlob": requested["requestBlob"],
    }));
    assert_eq!(legacy_shape.unwrap_err().0, "not_enrolled");
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_weak_enrolling_key_is_refused_before_anything_is_persisted_or_sent() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({ "localOnly": true })).unwrap();
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    // The identity point: a valid encoding that is a weak Ed25519 key.
    let mut weak = [0u8; 32];
    weak[0] = 1;
    let mut ephemeral = [0u8; 32];
    ephemeral[0] = 9;
    let request_wire =
        engram_core::enrollment::EnrollmentRequest::new(ks.account_id, weak, ephemeral).encode();
    let responder_public = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
        .verifying_key()
        .to_bytes();
    let responder_secret = [0x42; 32];
    let material =
        engram_core::enrollment::build_challenge(&request_wire, responder_public, responder_secret)
            .unwrap();
    crate::keystore::ceremony::lock()
        .open(state.keystore.as_ref().unwrap())
        .unwrap()
        .insert_responder(
            material.challenge_digest,
            zeroize::Zeroizing::new(responder_secret),
        )
        .unwrap();
    let now = (now_micros() / 1_000_000) as i64;
    store
        .put_enrollment_challenge(&engram_store::EnrollmentChallengeRow {
            challenge_id: material.challenge_digest,
            account_id: ks.account_id,
            request_digest: engram_core::enrollment::EnrollmentRequest::digest(&request_wire),
            request_blob: request_wire.clone(),
            challenge_blob: material.challenge_wire.clone(),
            transcript_hash: material.transcript_hash,
            responder_signing_public: responder_public,
            created_at: now,
            expires_at: now + 900,
        })
        .unwrap();
    let server = ChainOnlyServer::start(vec![ks.genesis_wire.clone()]);

    let refused = state
        .enroll_approve(&json!({
            "confirm": true,
            "challengeId": engram_core::jwt::b64url_encode(&material.challenge_digest),
            "workerUrl": server.url,
        }))
        .unwrap_err();
    assert_eq!(refused.0, "new_key_refused", "{refused:?}");
    assert!(
        store
            .enrollment_intent(material.challenge_digest)
            .unwrap()
            .is_none(),
        "a refused key never becomes a durable intent"
    );
    // The refusal is decided against the one chain read; the append
    // (which re-reads the chain and then posts the record) never starts.
    let requests = server.requests.lock().unwrap().clone();
    let chain_reads: Vec<usize> = requests
        .iter()
        .enumerate()
        .filter(|(_, request)| request.starts_with("GET ") && request.contains("/chain"))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(chain_reads.len(), 1, "{requests:?}");
    assert_eq!(
        chain_reads[0],
        requests.len() - 1,
        "nothing was sent after the chain read: {requests:?}"
    );
    drop(server);
    let _ = std::fs::remove_dir_all(path);
}

#[cfg(unix)]
#[test]
fn an_unreadable_keystore_is_named_on_health_and_status_not_read_as_unenrolled() {
    let _kdf_slot = crate::test_support::kdf();
    use std::os::unix::fs::PermissionsExt;
    let (path, state, source, descriptor) = backup_test_fixture();
    // A keystore another user can read is refused by the loader, which is
    // one of the ways an existing keystore becomes unreadable.
    std::fs::set_permissions(
        path.join("keystore.json"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();

    state.refresh_health_cache();
    let (health, detail, metrics) = state.health_report();
    assert_eq!(detail, "The backup keystore could not be read.");
    assert_eq!(health, HealthStatus::Degraded);
    assert!(metrics["enrolled"].is_null(), "{metrics}");
    assert!(metrics["keystoreError"].as_str().is_some(), "{metrics}");

    let status = state.status(&json!({}));
    assert!(status["enrolled"].is_null(), "{status}");
    assert!(status["keystoreError"].as_str().is_some(), "{status}");
    assert_eq!(status["stage"]["backup"], "keystore_unreadable");
    assert_eq!(status["staleness"], "keystore_unreadable");

    // Neither a capture nor an enrollment ceremony may take the unreadable
    // file for an empty slot.
    let refused = state
        .backup_run_management(&json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }))
        .unwrap_err();
    assert_eq!(refused.0, "keystore_unreadable", "{refused:?}");
    let refused = state.enroll_request(&json!({})).unwrap_err();
    assert_eq!(refused.0, "keystore_unreadable", "{refused:?}");
    let _ = std::fs::remove_dir_all(path);
}
