use crate::test_support::*;
use crate::*;

/// `backup.status` performs several independent cloud reads. Each
/// `CloudTarget` it builds mints its own worker token, so building one per
/// read made a single status call cost six mints plus a chain download and
/// took 193 seconds against the live account — long enough that the only
/// operator surface read as a transport failure whenever the module was
/// busy. The reads must stay live (status reports what the cloud actually
/// holds, so none of it may be cached); what must not repeat is the
/// credential.
///
/// Both bounds are asserted, and the lower one is what makes the upper one
/// meaningful: a status call that reached the cloud must mint at least
/// once, so "exactly one" alone would also pass on a status that never
/// talked to the cloud at all. A `params` shape that suppresses cloud
/// construction produces precisely that, and it looks identical to a
/// perfectly shared target.
/// The inventory walk gates GC and takes hours across ~52 slices, so an
/// operator needs to tell "progressing" from "wedged at page 45". Before
/// this the only way to know was to open the SQLite file directly, which is
/// how the resumption after an unplanned restart had to be verified.
///
/// Two arms over one fixture. The absent arm is the control and it carries
/// the real risk: reporting zeroes for a walk that has never run would make
/// "not started" and "started, no progress" identical, which is the
/// unmeasured-versus-measured-zero confusion this store has been bitten by
/// before.
/// A module can be enrolled, its descriptor valid, its capture successful
/// and its manifest entry legitimate while the file it names holds nothing.
/// `PRAGMA integrity_check` returns ok on a 0-byte database, so engram's
/// deepest gate certifies it -- the gate answers "is this corrupt", and an
/// empty file is not corrupt.
///
/// Three arms over one fleet root so the only variable is what each entry
/// names. The populated arm is the control: without it, reporting `empty`
/// unconditionally would satisfy the husk arm. The filetree arm pins that
/// unmeasurable reports absent rather than false, because a directory has no
/// single size to read.
/// Three arms over one fixture, because the diagnostic hole this closes was
/// not "which failure" -- it was that IDLE, HALTED and LOOP-DEAD were one
/// observation. A halt must latch and classify as halted; a routine outcome
/// must latch and NOT read as halted, since an alarm that fires in the
/// normal case is one an operator learns to ignore, which is how a real halt
/// sat unread in a log for eleven hours; and an unknown code must fail
/// TOWARD alarm, because an unknown code reading as routine is that same
/// failure reborn.
/// A caller refused by the run guard did not execute the capture pipeline and
/// therefore cannot replace the state of the capture that owns the guard.
#[test]
fn busy_refusal_preserves_running_capture_latch() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({"localOnly": true})).unwrap();
    let store = state.store.as_ref().expect("fixture store");

    store
        .record_capture_attempt_with_cost(
            Some("dedup_map_unreadable"),
            Some("slabs unresolvable"),
            None,
            None,
            engram_store::CaptureCaller::Scheduler,
        )
        .expect("seed the previous capture outcome");
    let held =
        RunGuard::acquire(&state, RunKind::Backup).expect("actor A must own the capture guard");
    store
        .record_capture_phase("capturing")
        .expect("record actor A's live phase");
    let while_running = store.capture_attempt().unwrap().expect("running latch row");

    let _refused = state.backup_run_management(&json!({"captureOnly": true}));

    let after_refusal = store
        .capture_attempt()
        .unwrap()
        .expect("surviving latch row");
    assert_eq!(
        after_refusal.outcome_code, while_running.outcome_code,
        "a caller that captured nothing must not replace the owner's outcome"
    );
    assert_eq!(
        after_refusal.detail, while_running.detail,
        "the surviving outcome must keep its diagnosis"
    );
    assert_eq!(
        after_refusal.consecutive_failures, while_running.consecutive_failures,
        "guard contention is not a capture-pipeline failure"
    );
    assert_eq!(
        after_refusal.phase.as_deref(),
        Some("capturing"),
        "the running owner's phase must survive a concurrent refusal"
    );
    assert_eq!(
        after_refusal.phase_at, while_running.phase_at,
        "the refusal must not make the running phase appear newer"
    );
    assert_eq!(
        after_refusal.attempted_at, while_running.attempted_at,
        "the refused caller must not claim a capture-attempt timestamp"
    );

    drop(held);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn boot_reclaim_removes_only_unindexed_generation_directories() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({"localOnly": true})).unwrap();
    let ks = state.enrollment().unwrap();
    let (key_epoch, bmk) = ks.write_key().unwrap();
    let staging_root = state.keystore.as_ref().unwrap().data_dir().join("staging");
    let orphan_pub_id = [0x31; 16];
    let indexed_pub_id = [0x32; 16];
    let journal = engram_core::staging::Journal {
        module_id: "fleet".into(),
        complete: true,
        ..Default::default()
    };
    for (pub_id, journal_id) in [(orphan_pub_id, [0x41; 16]), (indexed_pub_id, [0x42; 16])] {
        let dir = staging_root.join(hex16(&pub_id));
        std::fs::create_dir_all(&dir).unwrap();
        let staging = engram_core::staging::Staging {
            bmk: &bmk,
            chunker_bmk_epoch0: &bmk,
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch,
            dir,
        };
        let mut mint = || journal_id;
        staging.write_journal(&journal, &mut mint, &[]).unwrap();
    }
    state
        .store
        .as_ref()
        .unwrap()
        .record_generation_full(
            state.store.as_ref().unwrap().reserve_generation().unwrap(),
            indexed_pub_id,
            [0x51; 32],
            [0x52; 16],
            key_epoch,
            engram_store::ChunkPolicy::ContentDefined,
            1,
            1,
            &[],
            None,
        )
        .unwrap();

    let removed = state.reclaim_unindexed_staging();
    let orphan_dir = staging_root.join(hex16(&orphan_pub_id));
    let indexed_dir = staging_root.join(hex16(&indexed_pub_id));
    assert_eq!(removed, vec![orphan_dir.clone()]);
    assert!(
        !orphan_dir.exists(),
        "a complete journal without a generation row is unreachable and must be reclaimed"
    );
    assert!(
        indexed_dir.is_dir(),
        "a generation row must protect its complete staging directory"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn a_scheduled_verify_that_cannot_run_is_recorded_as_skipped_never_ok() {
    let _kdf_slot = crate::test_support::kdf();
    let fixture = MixedGeneration::new();
    let state = &fixture.state;
    let now = 1_900_000_000u64;

    // The run guard is held by a capture: the check does not run.
    let busy = RunGuard::acquire(state, RunKind::Backup).unwrap();
    let skipped = state
        .scheduled_verify_tick(&json!({}), now, true)
        .expect("due, so the attempt is recorded");
    drop(busy);
    assert_eq!(
        skipped.outcome,
        engram_store::ScheduledVerifyOutcome::Skipped
    );
    assert!(
        skipped.skip_reason.as_deref().unwrap().contains("busy"),
        "{skipped:?}"
    );
    assert_eq!(fixture.cloud.reads(), 0, "a skipped check reads nothing");
    let status = state.status(&json!({}));
    assert_eq!(
        status["lastVerify"]["outcome"],
        json!("skipped"),
        "{status}"
    );
    assert_eq!(status["lastVerify"]["lastRun"], json!(null));
    let (_, _, metrics) = state.health_report();
    assert_eq!(metrics["lastVerify"]["outcome"], json!("skipped"));
    assert!(metrics["lastVerify"]["skipReason"]
        .as_str()
        .unwrap()
        .contains("busy"));

    // A skip is retried after the retry delay, not after a full interval,
    // and not on the very next tick.
    assert!(state
        .scheduled_verify_tick(&json!({}), now + 300, true)
        .is_none());
    let offline = state
        .scheduled_verify_tick(&json!({}), now + SCHEDULED_VERIFY_RETRY_SECS, false)
        .expect("retried after the delay");
    assert_eq!(
        offline.outcome,
        engram_store::ScheduledVerifyOutcome::Skipped
    );
    assert!(offline.skip_reason.as_deref().unwrap().contains("metered"));
    let ran = state
        .scheduled_verify_tick(&json!({}), now + 2 * SCHEDULED_VERIFY_RETRY_SECS, true)
        .expect("retried after the delay");
    assert_eq!(
        ran.outcome,
        engram_store::ScheduledVerifyOutcome::Ok,
        "{ran:?}"
    );
}

/// A clock that ran ahead for a while dates a check far in the future. After the
/// clock is right again, that check must not count as a recent one.
#[test]
fn a_check_dated_in_the_future_does_not_stop_the_daily_check() {
    use engram_store::ScheduledVerifyOutcome as Outcome;
    let _kdf_slot = crate::test_support::kdf();
    let now = 1_900_000_000u64;
    for outcome in [Outcome::Skipped, Outcome::Ok] {
        let fixture = MixedGeneration::new();
        let state = &fixture.state;
        state
            .store
            .as_ref()
            .unwrap()
            .record_scheduled_verify(&engram_store::ScheduledVerifyRow {
                attempted_at: now + 30 * 86_400,
                outcome,
                generation: Some(1),
                source: Some("cloud".into()),
                scope: None,
                objects_checked: None,
                encodings_json: None,
                failure_count: 0,
                failures_json: None,
                skip_reason: (outcome == Outcome::Skipped)
                    .then(|| "the clock was wrong".to_string()),
            })
            .unwrap();
        let ran = state
            .scheduled_verify_tick(&json!({}), now, true)
            .unwrap_or_else(|| panic!("the check after {outcome:?} never ran"));
        assert_eq!(ran.outcome, Outcome::Ok, "{ran:?}");
        assert!(
            state
                .scheduled_verify_tick(&json!({}), now + 300, true)
                .is_none(),
            "a check with the right date counts again"
        );
    }
}

#[test]
fn door_admit_refuses_once_the_device_grant_lapses_before_the_append() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    enroll_local_only(&state);
    let ks = state.enrollment().unwrap();
    let session = [0x4d; 16];
    activate_session_lease(&state, session);
    let (account, device) = (ks.account_id, ks.device_pseudonym);
    // The grant is live when the door checks it and lapses before the
    // store append runs; the durable lease row still says Active.
    session_door::ADMIT_BEFORE_APPEND.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let target = cloud::CloudTarget::new(
                "http://offline-session-fixture".into(),
                "fixture".into(),
                None,
            );
            session::device_lease::runtime(&target, account, device)
                .lock()
                .unwrap()
                .expire_for_test();
        }))
    });
    let admitted = door_admit(&state, session, 0, b"late");
    session_door::ADMIT_BEFORE_APPEND.with(|hook| hook.borrow_mut().take());
    assert!(admitted.is_err(), "{admitted:?}");
    let store = state.store.as_ref().unwrap();
    assert_eq!(store.session_wal_watermark(session).unwrap(), 0);
    assert!(store.session_stream_offsets(session).unwrap().is_empty());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn active_tail_replaces_orphaned_union_and_commits_set_real_worker() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"tail-orphan!!!!!";
    let Some((_worker, path, state, target, _params)) = session_fix_worker(id) else {
        return;
    };
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    // Keep the small publications on the tail path rather than triggering
    // the age-based fold, which has a separate confirmation path.
    store
        .put_writer_fold_state(&engram_store::WriterFoldState {
            session_ref: id,
            barrier_count: 0,
            tail_bytes: 0,
            last_fold_unix_ms: session_wall_now_ms(),
        })
        .unwrap();
    door_admit(&state, id, 0, b"aa").unwrap();
    state.drive_session_writer(&target, &ks, id, false).unwrap();
    let (_, before) = read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
        .unwrap()
        .unwrap();
    assert!(before.body.folded_commit.is_none());
    assert!(store.pending_writer_fold_plan(id).unwrap().is_none());
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        engram_store::LeaseState::Active
    );
    // Older writers could leave an unaccepted next-token binding behind
    // after discarding a refused publication's plan.
    store
        .put_session_protected_union(id, [0xee; 16], before.body.token_seq + 1, &[[0xee; 16]])
        .unwrap();
    door_admit(&state, id, 2, b"bb").unwrap();
    let outcome = state.drive_session_writer(&target, &ks, id, false);
    let (blob, confirmed) =
        read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
    assert_eq!(confirmed.body.token_seq, before.body.token_seq + 1);
    assert!(confirmed.body.folded_commit.is_none());
    assert_eq!(confirmed.body.tails.len(), 2);
    assert!(
        outcome.is_ok(),
        "readback-confirmed tail must replace the orphan after CAS: {:?}",
        outcome.as_ref().err()
    );
    assert!(store.pending_writer_fold_plan(id).unwrap().is_none());
    let union = store.session_protected_union(id).unwrap().unwrap();
    assert_eq!(union.token_seq, confirmed.body.token_seq);
    assert_eq!(union.token_object_id, blob.object_id);
    let mut expected_roots = vec![blob.object_id];
    expected_roots.extend(confirmed.body.tails.iter().map(|tail| tail.object_id));
    expected_roots.sort_unstable();
    assert_eq!(union.roots, expected_roots);
    let (_, container) = session::device_lease::read(&target, ks.account_id, id).unwrap();
    let container = container.unwrap();
    assert_eq!(container.head.token_object_id.unwrap().0, blob.object_id);
    let mut cloud_objects: Vec<_> = container.set.into_iter().map(|id| id.0).collect();
    cloud_objects.push(blob.object_id);
    cloud_objects.sort_unstable();
    assert_eq!(cloud_objects, expected_roots);
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        engram_store::LeaseState::Active
    );
    assert_eq!(
        door_admit(&state, id, 4, b"cc").unwrap()["durableOffset"],
        6
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn active_fold_replaces_orphaned_union_and_commits_set_real_worker() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"active-orphan!!!";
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
    assert!(store.pending_writer_fold_plan(id).unwrap().is_none());
    // An older writer could discard its plan after a refused CAS but leave
    // this next-sequence binding behind while the session became Active.
    store
        .put_session_protected_union(id, [0xee; 16], before.body.token_seq + 1, &[[0xee; 16]])
        .unwrap();
    assert!(!store.writer_fold_cas_sent(id).unwrap());
    door_admit(&state, id, 2, b"bb").unwrap();
    let outcome = state.drive_session_writer(&target, &ks, id, true);
    let (blob, confirmed) =
        read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
    assert_eq!(confirmed.body.token_seq, before.body.token_seq + 1);
    assert!(
        outcome.is_ok(),
        "ancestry-confirmed fold must replace the orphan after CAS: {:?}",
        outcome.as_ref().err()
    );
    assert!(store.pending_writer_fold_plan(id).unwrap().is_none());
    let union = store.session_protected_union(id).unwrap().unwrap();
    assert_eq!(union.token_seq, confirmed.body.token_seq);
    assert_eq!(union.token_object_id, blob.object_id);
    let (_, container) = session::device_lease::read(&target, ks.account_id, id).unwrap();
    let container = container.unwrap();
    assert_eq!(container.head.token_object_id.unwrap().0, blob.object_id);
    let mut cloud_objects: Vec<_> = container.set.into_iter().map(|id| id.0).collect();
    cloud_objects.push(blob.object_id);
    cloud_objects.sort_unstable();
    assert_eq!(cloud_objects, union.roots);
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        engram_store::LeaseState::Active
    );
    assert_eq!(
        door_admit(&state, id, 4, b"cc").unwrap()["durableOffset"],
        6
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn export_generation_reports_an_unfetchable_closure_object_in_missing() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation) = staged_local_publication();
    let object_id = staged_payload_id(&path, &state, &generation);
    std::fs::remove_file(
        path.join("staging")
            .join(hex16(&generation.pub_id))
            .join(hex16(&object_id)),
    )
    .unwrap();
    let result = export::export_generation(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
        &state.enrollment().unwrap(),
        &ExportObjectReader::default(),
        generation.device_seq,
        &path.join("missing-export"),
    )
    .unwrap();
    assert_eq!(result.missing, vec![hex16(&object_id)]);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn export_generation_refuses_a_non_file_staged_payload() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation) = staged_local_publication();
    let object_id = staged_payload_id(&path, &state, &generation);
    let object_path = path
        .join("staging")
        .join(hex16(&generation.pub_id))
        .join(hex16(&object_id));
    std::fs::remove_file(&object_path).unwrap();
    std::fs::create_dir(&object_path).unwrap();
    let error = export::export_generation(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
        &state.enrollment().unwrap(),
        &ExportObjectReader::default(),
        generation.device_seq,
        &path.join("bad-payload-export"),
    )
    .unwrap_err();
    assert!(matches!(error, export::ExportError::Io { .. }));
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn legacy_genesis_without_a_pending_seed_reports_confirmation_pending() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    let params = json!({ "localOnly": true });
    let enrolled = state.enroll_legacy(&params).unwrap();
    let code = enrolled["recoveryCode"].as_str().unwrap().to_string();
    state
        .recovery_confirm(&json!({ "recoveryCode": code }))
        .unwrap();

    // Removing the persisted `genesis_recovery_confirmed` marker reproduces
    // a pre-change keystore. With no pending recovery row, the module has no
    // stored seed from which it can safely regenerate the recovery code.
    let keystore_path = state
        .keystore
        .as_ref()
        .unwrap()
        .data_dir()
        .join("keystore.json");
    let mut stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&keystore_path).unwrap()).unwrap();
    stored
        .as_object_mut()
        .unwrap()
        .remove("genesis_recovery_confirmed");
    std::fs::write(&keystore_path, serde_json::to_vec_pretty(&stored).unwrap()).unwrap();
    drop(state);
    let (_, state) = crate::test_support::ceremony_test_state_at(path.clone());
    state.reconcile_ceremony_vault().unwrap();
    assert!(!state.enrollment().unwrap().genesis_recovery_confirmed);

    let retry = state.enroll(&params).unwrap_err();
    assert_eq!(retry.0, "recovery_confirmation_pending");
    assert!(retry.1.contains("cannot be displayed again"));
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .pending_recovery_confirm()
        .unwrap()
        .is_none());

    // A retained recovery code can still be validated by the persisted
    // recovery-code wrapper; the module does not invent a replacement from
    // a missing derivation seed.
    let confirmed = state
        .recovery_confirm(&json!({ "recoveryCode": code }))
        .unwrap();
    assert_eq!(confirmed["complete"], json!(true));
    assert!(state.enrollment().unwrap().genesis_recovery_confirmed);
    assert_eq!(state.enroll(&params).unwrap_err().0, "already_enrolled");

    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn lifecycle_ops_and_a_manual_verify_refuse_while_another_run_holds_the_guard() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, _) = enrolled_local_state();
    let publish = RunGuard::acquire(&state, RunKind::Publish).unwrap();
    let purge = state
        .purge(&json!({ "confirmPhrase": "delete my cloud backups permanently" }))
        .unwrap_err();
    assert_eq!(purge.0, "busy", "{purge:?}");
    assert!(purge.1.contains("publish"), "{purge:?}");
    let revoke = state.revoke(&json!({ "confirm": true })).unwrap_err();
    assert_eq!(revoke.0, "busy", "{revoke:?}");
    let verify = state.backup_verify(&json!({})).unwrap_err();
    assert_eq!(verify.0, "busy", "{verify:?}");
    drop(publish);
    let _ = std::fs::remove_dir_all(path);
}

/// Between the end of a stopped upload and the request's turn, the scheduler
/// must not start the next backup.
#[test]
fn a_waiting_request_gets_the_slot_before_anything_else() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, _) = enrolled_local_state();
    let state = Arc::new(state);
    let upload = RunGuard::acquire(&state, RunKind::Backup).unwrap();
    let uploading = state.begin_upload();
    assert!(state.upload_must_step_aside().is_none(), "nobody has asked");
    let waiting = {
        let state = Arc::clone(&state);
        std::thread::spawn(move || RunGuard::acquire_over_upload(&state, RunKind::Restore))
    };
    while state.upload_must_step_aside().is_none() {
        assert!(!waiting.is_finished(), "the request didn't ask");
        std::thread::yield_now();
    }
    // The run still has its result to save after the upload stopped.
    drop(uploading);
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(
        !waiting.is_finished(),
        "the request waits for the whole run"
    );
    drop(upload);
    for _ in 0..1_000 {
        assert_eq!(
            RunGuard::acquire(&state, RunKind::Backup).err().unwrap().0,
            "busy"
        );
    }
    drop(waiting.join().unwrap().unwrap());
    drop(RunGuard::acquire(&state, RunKind::Backup).unwrap());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// Reading the modules would have to start over, a project backup answers a
/// person who waits for it, and one request doesn't push another one aside.
#[test]
fn everything_but_an_upload_answers_busy_at_once() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, _) = enrolled_local_state();
    let refused_at_once = |state: &EngramState| {
        let asked = std::time::Instant::now();
        let refusal = RunGuard::acquire_over_upload(state, RunKind::Restore);
        assert_eq!(refusal.err().unwrap().0, "busy");
        assert!(asked.elapsed() < std::time::Duration::from_secs(2));
        assert!(RunGuard::check_available_over_upload(state).is_err());
        assert!(state.upload_must_step_aside().is_none());
    };
    let reading = RunGuard::acquire(&state, RunKind::Backup).unwrap();
    refused_at_once(&state);
    drop(state.begin_upload());
    refused_at_once(&state);
    drop(reading);
    let project = RunGuard::acquire(&state, RunKind::Backup).unwrap();
    project.keep_slot();
    let uploading = state.begin_upload();
    refused_at_once(&state);
    drop(uploading);
    drop(project);
    let restore = RunGuard::acquire_over_upload(&state, RunKind::Restore).unwrap();
    refused_at_once(&state);
    drop(restore);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// The daemon reads the account by itself for a moment, for example after another
/// computer joined. Only a run of the schedule gives up at once then, because it
/// comes back by itself.
#[test]
fn a_backup_that_somebody_asked_for_waits_for_short_account_work() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, _) = enrolled_local_state();
    let state = Arc::new(state);
    let missing = path.join("missing-catalog.json");
    let run = move |state: &EngramState, caller| {
        let params = json!({"captureOnly": true, "descriptorPath": missing, "sourceRoot": missing});
        state
            .backup_run(&params, caller, [0; 32])
            .unwrap_or_else(|error| json!(error.0))
    };
    let work = RunGuard::acquire(&state, RunKind::Lifecycle).unwrap();
    assert_eq!(
        run(&state, engram_store::CaptureCaller::Scheduler),
        "busy",
        "the schedule doesn't wait"
    );
    let asked = {
        let state = Arc::clone(&state);
        std::thread::spawn(move || run(&state, engram_store::CaptureCaller::Management))
    };
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(!asked.is_finished(), "the request waits");
    drop(work);
    assert_ne!(asked.join().unwrap(), "busy");

    let claim = |limit| RunGuard::acquire_after_account_work(&state, RunKind::Backup, limit);
    let work = RunGuard::acquire(&state, RunKind::Lifecycle).unwrap();
    let refusal = claim(std::time::Duration::from_millis(100)).err().unwrap();
    assert!(refusal.1.contains("lifecycle"), "{refusal:?}");
    drop(work);
    let restore = RunGuard::acquire(&state, RunKind::Restore).unwrap();
    let asked = std::time::Instant::now();
    assert_eq!(
        claim(std::time::Duration::from_secs(60)).err().unwrap().0,
        "busy"
    );
    assert!(
        asked.elapsed() < std::time::Duration::from_secs(10),
        "any other run refuses at once"
    );
    drop(restore);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_restore_and_the_look_before_its_question_wait_for_short_account_work() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, _) = enrolled_local_state();
    let state = Arc::new(state);
    for look in [false, true] {
        let work = RunGuard::acquire(&state, RunKind::Lifecycle).unwrap();
        let asked = {
            let state = Arc::clone(&state);
            std::thread::spawn(move || {
                if look {
                    RunGuard::wait_for_account_work(&state);
                    RunGuard::check_available_over_upload(&state)
                } else {
                    RunGuard::acquire_over_upload(&state, RunKind::Restore).map(drop)
                }
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!asked.is_finished(), "the request waits");
        drop(work);
        asked.join().unwrap().unwrap();
    }
    let restore = RunGuard::acquire(&state, RunKind::Restore).unwrap();
    let asked = std::time::Instant::now();
    RunGuard::wait_for_account_work(&state);
    assert!(asked.elapsed() < std::time::Duration::from_secs(10));
    drop(restore);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// Pausing is an event: it stops the upload that runs now, also one that has
/// not begun, and nothing that starts later.
#[test]
fn a_pause_stops_only_the_run_that_was_in_the_slot() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, account) = enrolled_local_state();
    let pause = |until_at_ms| {
        let started_at_ms = crate::backup_app::now_ms();
        let store = state.store.as_ref().unwrap();
        store
            .with_backup_app_write(account, |write| {
                write.clear_pause()?;
                write.put_pause(engram_store::BackupPause {
                    started_at_ms,
                    until_at_ms,
                })
            })
            .unwrap();
        state.pause_running_upload();
    };
    let stops = || state.upload_must_step_aside().is_some();

    pause(None);
    let by_hand = RunGuard::acquire(&state, RunKind::Backup).unwrap();
    let uploading = state.begin_upload();
    assert!(!stops(), "an earlier pause doesn't stop it");
    pause(None);
    assert!(stops(), "pressing pause again does");
    drop(uploading);
    drop(by_hand);

    let reading = RunGuard::acquire(&state, RunKind::Backup).unwrap();
    pause(None);
    assert!(!stops(), "there is no upload yet");
    let uploading = state.begin_upload();
    assert!(stops(), "its upload waits for the end of the pause");
    drop(uploading);
    drop(reading);

    let reading = RunGuard::acquire(&state, RunKind::Backup).unwrap();
    pause(Some(crate::backup_app::now_ms() + 1));
    std::thread::sleep(std::time::Duration::from_millis(5));
    drop(state.begin_upload());
    assert!(!stops(), "the pause was over before the upload began");
    drop(reading);

    // A person waits for a project's answer, but pausing has no exception.
    let project = RunGuard::acquire(&state, RunKind::Backup).unwrap();
    project.keep_slot();
    let uploading = state.begin_upload();
    assert!(!stops(), "an earlier pause doesn't stop it");
    pause(None);
    assert!(stops(), "a pause stops a project's upload, too");
    assert!(state.upload_is_paused());
    drop(uploading);
    drop(project);
    let project = RunGuard::acquire(&state, RunKind::Backup).unwrap();
    project.keep_slot();
    pause(None);
    assert!(!stops(), "it still reads");
    let uploading = state.begin_upload();
    assert!(stops());
    drop(uploading);
    drop(project);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// Only what the schedule started stops when the computer changes to a metered
/// network. An upload asks several times a second, and all of that needs one look.
#[test]
fn a_metered_network_stops_only_an_upload_that_nobody_asked_for() {
    use signals::Network;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let _kdf_slot = crate::test_support::kdf();
    let (path, mut state, _) = enrolled_local_state();
    let looks = Arc::new(AtomicUsize::new(0));
    let network = Arc::new(std::sync::Mutex::new(Network::Unmetered));
    let (counted, answer) = (Arc::clone(&looks), Arc::clone(&network));
    *state.signals.test_network.lock().unwrap() = Some(Box::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        *answer.lock().unwrap()
    }));
    let stops = |state: &EngramState| (0..100).any(|_| state.upload_must_step_aside().is_some());
    let changes_to = |state: &EngramState, to| {
        *network.lock().unwrap() = to;
        // The last look was more than a minute ago.
        state.signals.last.lock().unwrap().take();
    };

    let by_hand = RunGuard::acquire(&state, RunKind::Backup).unwrap();
    let uploading = state.begin_upload();
    changes_to(&state, Network::Metered);
    assert!(!stops(&state), "a person asked for it");
    assert_eq!(state.upload_stop_reason(), UploadStopReason::Unknown);
    assert_eq!(looks.load(Ordering::SeqCst), 0);
    drop(uploading);
    drop(by_hand);

    let scheduled = RunGuard::acquire(&state, RunKind::Publish).unwrap();
    scheduled.nobody_asked();
    changes_to(&state, Network::Unknown);
    assert!(!stops(&state), "there is no upload yet");
    let uploading = state.begin_upload();
    assert!(!stops(&state), "unknown counts as not metered");
    assert_eq!(looks.load(Ordering::SeqCst), 1, "one look for all of them");
    changes_to(&state, Network::Metered);
    assert!(stops(&state));
    assert_eq!(looks.load(Ordering::SeqCst), 2);
    assert_eq!(state.upload_stopped_by(), Some(UploadHold::MeteredNetwork));
    assert!(!state.upload_is_paused());
    assert_eq!(state.upload_stop_reason(), UploadStopReason::Metered);
    state.pause_running_upload();
    assert_eq!(
        state.upload_stop_reason(),
        UploadStopReason::Metered,
        "a later pause cannot change the event that caused the stop"
    );
    drop(uploading);
    drop(scheduled);

    state.settings = Arc::new(settings::Current::for_test(config::EngramConfig {
        metered_upload_optin: true,
        ..Default::default()
    }));
    let scheduled = RunGuard::acquire(&state, RunKind::Publish).unwrap();
    scheduled.nobody_asked();
    let uploading = state.begin_upload();
    assert!(!stops(&state), "the person allowed it");
    drop(uploading);
    drop(scheduled);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// The allocator is asked to give memory back exactly once per run, whatever
/// the outcome, and not by a caller that never ran.
#[test]
fn every_finished_run_releases_free_memory_once() {
    let _kdf_slot = kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let releases = |run: &dyn Fn()| {
        let before = MEMORY_RELEASES.with(std::cell::Cell::get);
        run();
        MEMORY_RELEASES.with(std::cell::Cell::get) - before
    };
    let backup = |descriptor: &std::path::Path| {
        state.backup_run_management(&json!({
            "descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true,
        }))
    };
    let descriptor = std::path::Path::new(&descriptor);
    assert_eq!(
        releases(&|| assert_eq!(
            backup(&path.join("missing")).unwrap_err().0,
            "capture_failed"
        )),
        1
    );
    assert_eq!(releases(&|| drop(backup(descriptor).unwrap())), 1);
    assert_eq!(
        releases(&|| drop(state.backup_verify(&json!({})).unwrap())),
        1
    );
    for kind in [RunKind::Restore, RunKind::Publish, RunKind::BootRecovery] {
        assert_eq!(
            releases(&|| drop(RunGuard::acquire(&state, kind).unwrap())),
            1,
            "{kind:?}"
        );
    }
    let guard = RunGuard::acquire(&state, RunKind::Verify).unwrap();
    assert_eq!(
        releases(&|| assert_eq!(backup(descriptor).unwrap_err().0, "busy")),
        0
    );
    drop(guard);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
