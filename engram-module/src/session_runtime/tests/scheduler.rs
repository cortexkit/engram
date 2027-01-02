use crate::test_support::*;
use crate::*;
use engram_core::cloud::session_lease::LEASE_TTL_MS;

pub(super) struct RecoveryClock;

impl Drop for RecoveryClock {
    fn drop(&mut self) {
        cloud::SESSION_TEST_NOW_MS.set(None);
        session::device_lease::TEST_INSTANCE_ID.set(None);
    }
}

struct TakeoverTestHooks;

impl Drop for TakeoverTestHooks {
    fn drop(&mut self) {
        TAKEOVER_VERIFY_BEFORE_HISTORY_CHECK.with(|hook| hook.borrow_mut().take());
        session::lease_driver::TOKEN_CAS_TEST_HOOK.with(|hook| hook.borrow_mut().take());
    }
}

fn observe_lease_updates(path: &std::path::Path) -> rusqlite::Connection {
    let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    db.execute_batch(
        "CREATE TABLE observed_lease_updates(session_ref BLOB NOT NULL);
         CREATE TRIGGER observe_lease_updates AFTER UPDATE ON lease_state
         BEGIN INSERT INTO observed_lease_updates VALUES(NEW.session_ref); END;",
    )
    .unwrap();
    db
}

fn observed_lease_updates(db: &rusqlite::Connection) -> Vec<[u8; 16]> {
    db.prepare("SELECT session_ref FROM observed_lease_updates ORDER BY session_ref")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn renewal_tick_writes_only_covered_lease_rows_real_worker() {
    use engram_store::LeaseState;
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"renewal-writes!!";
    let Some((_worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    let store = state.store.as_ref().unwrap();
    let mut active = (1..=15).map(|i| [i; 16]).collect::<Vec<_>>();
    active.push(id);
    for session in &active {
        session_fix_acquire(&state, &target, *session);
    }
    door_admit(&state, id, 0, b"busy").unwrap();
    for session in &active {
        let mut row = store.get_lease_state(*session).unwrap().unwrap();
        assert_eq!(row.state, LeaseState::Active);
        row.renewal_deadline_unix_ms = None;
        store.put_lease_state(&row).unwrap();
    }

    let mut unbound = store.get_lease_state(id).unwrap().unwrap();
    unbound.session_ref = [0x81; 16];
    store.put_lease_state(&unbound).unwrap();
    let local = [0x82; 16];
    session_fix_acquire(&state, &target, local);
    let mut local_row = store.get_lease_state(local).unwrap().unwrap();
    local_row.state = LeaseState::LocalOnly;
    local_row.renewal_deadline_unix_ms = None;
    store.put_lease_state(&local_row).unwrap();

    let mut db = observe_lease_updates(&path);
    let tx = db.transaction().unwrap();
    for n in 1..=550_u16 {
        let mut session = [0x83; 16];
        session[..2].copy_from_slice(&n.to_le_bytes());
        tx.execute(
            "INSERT INTO lease_state(session_ref,state,updated_at) VALUES(?1,'inactive',0)",
            [session],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    let row_count = store.lease_states().unwrap().len();
    assert_eq!(row_count, 568);
    let outcome = state.session_renewal_tick_with_target(&mut None, || Some(target.clone()));
    assert!(matches!(
        outcome,
        session::renewal::Outcome::Scheduled { .. }
    ));

    let written = observed_lease_updates(&db);
    println!(
        "renewal tick: {} lease_state UPDATEs for {row_count} rows",
        written.len()
    );
    assert_eq!(written.len(), active.len());
    assert_eq!(written, active);
    for session in active {
        let row = store.get_lease_state(session).unwrap().unwrap();
        assert!(row.renewal_deadline_unix_ms.is_some());
    }
    drop(db);
    close_state_and_remove_dir(state, &path);
}

#[test]
fn renewal_keeps_an_idle_holder_with_a_pending_discard_during_a_slow_read() {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
    use std::{sync::mpsc, time::Duration};

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"renew-discard-v3";
    let Some((worker, path, state, target, _)) = session_fix_worker_with_bindings(
        id,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    ) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    door_admit(&state, id, 0, b"already backed").unwrap();
    session_idle_settle(&state, &target, id);
    let mut row = store.get_lease_state(id).unwrap().unwrap();
    row.ack_through_seq = store.session_wal_watermark(id).unwrap();
    let prior_deadline = session_wall_now_ms() + 10_000;
    row.renewal_deadline_unix_ms = Some(prior_deadline);
    store.put_lease_state(&row).unwrap();
    rusqlite::Connection::open(path.join("store.db"))
        .unwrap()
        .execute(
            "UPDATE session_activity_v3 SET written_at_ms=1 WHERE session_ref=?1",
            [id],
        )
        .unwrap();

    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    observed.ensure_worker_token(&ks).unwrap();
    session::device_lease::alias_fixture(&observed, ks.account_id, ks.device_pseudonym);
    let renew = || state.session_renewal_tick_with_target(&mut None, || Some(observed.clone()));
    assert!(matches!(renew(), session::renewal::Outcome::Idle));
    session_door::execute(
        &state,
        "reserved:mc",
        "session.discard",
        &json!({"sessionRef":hex16(&id)}),
    )
    .unwrap();
    assert!(store.session_discard_upload_pending(id).unwrap());

    let (read_started, waiting_for_read) = mpsc::channel();
    let mut read_started = Some(read_started);
    proxy.set_fault(Some(Box::new(move |request| {
        if request.method == "GET" && request.path.starts_with("/o/") {
            if let Some(started) = read_started.take() {
                started.send(()).unwrap();
                return Some(ProxyFault::DelayResponse(Duration::from_secs(8)));
            }
        }
        None
    })));
    std::thread::scope(|threads| {
        let upload = threads.spawn(|| {
            let lane = state.session_lane_for(id);
            let _guard = lane.lock().unwrap();
            state.drive_session_writer(&observed, &ks, id, false)
        });
        waiting_for_read
            .recv_timeout(Duration::from_secs(10))
            .unwrap();
        assert!(matches!(
            renew(),
            session::renewal::Outcome::Scheduled { .. }
        ));
        assert!(!upload.is_finished(), "renewal waited for the upload lane");
        let renewed = store.get_lease_state(id).unwrap().unwrap();
        assert_eq!(renewed.classification_term, row.classification_term);
        assert!(renewed.renewal_deadline_unix_ms.unwrap() > prior_deadline);
        upload.join().unwrap().unwrap();
    });
    close_state_and_remove_dir(state, &path);
}

#[test]
fn successful_renewal_clears_an_earlier_renewal_failure_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"renewal-clears!!";
    let Some((_worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    session_fix_acquire(&state, &target, id);
    door_admit(&state, id, 0, b"busy").unwrap();
    // A dropped connection to the cloud records a renewal failure for every
    // live session, which marks session backup blocked in health.
    state.log_session_renewal_skip(id, "renewal target unavailable: timed out");
    assert_eq!(state.health_report().2["sessionBackupBlocked"], true);
    let outcome = state.session_renewal_tick_with_target(&mut None, || Some(target.clone()));
    assert!(matches!(
        outcome,
        session::renewal::Outcome::Scheduled { .. }
    ));
    assert_eq!(
        state.health_report().2["sessionBackupBlocked"],
        false,
        "a successful renewal must end the earlier failure"
    );
    close_state_and_remove_dir(state, &path);
}

#[test]
fn renewal_reconciles_its_own_term_after_the_local_grant_expires_real_worker() {
    use engram_store::{LeaseLossCause, LeaseState};
    use session::renewal::Outcome;

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _clock = RecoveryClock;
    let id = *b"renew-own-expiry";
    let Some((_worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session_fix_acquire(&state, &target, id);
    door_admit(&state, id, 0, b"busy").unwrap();
    let store = state.store.as_ref().unwrap();
    let ks = state.enrollment().unwrap();
    let before = store.get_lease_state(id).unwrap().unwrap();
    target
        .session_runtime(ks.account_id)
        .unwrap()
        .lock()
        .unwrap()
        .expire_for_test();
    let renew = || state.session_renewal_tick_with_target(&mut None, || Some(target.clone()));
    // The failed tick clears the process-local grant, but the cloud still
    // says the lease is live. A later tick must still reconcile this term.
    assert!(matches!(renew(), Outcome::RetrySetup));
    assert_eq!(store.get_lease_state(id).unwrap(), Some(before.clone()));
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    assert!(matches!(renew(), Outcome::RetrySetup));
    let expired = store.get_lease_state(id).unwrap().unwrap();
    assert_eq!(expired.state, LeaseState::LocalOnly);
    assert_eq!(expired.classification_term, before.classification_term);
    assert_eq!(expired.renewal_deadline_unix_ms, None);
    assert_eq!(
        store.lease_loss_cause(id).unwrap(),
        Some(LeaseLossCause::Expired)
    );
    close_state_and_remove_dir(state, &path);
}

#[test]
fn renewal_deadline_refresh_skips_equal_values() {
    use crate::session_runtime::scheduler::refresh_renewal_deadlines;
    let (path, state) = ceremony_test_state();
    let store = state.store.as_ref().unwrap();
    let db = observe_lease_updates(&path);
    let session = [0x91; 16];
    db.execute(
        "INSERT INTO lease_state(session_ref,state,updated_at,renewal_deadline_unix_ms)
         VALUES(?1,'active',0,123)",
        [session],
    )
    .unwrap();
    let row = store.get_lease_state(session).unwrap().unwrap();
    refresh_renewal_deadlines(store, [&row], 123).unwrap();
    assert!(observed_lease_updates(&db).is_empty());
    refresh_renewal_deadlines(store, [&row], 124).unwrap();
    assert_eq!(observed_lease_updates(&db), [session]);
    drop(db);
    close_state_and_remove_dir(state, &path);
}

fn recover_previous_instance(lease_state: engram_store::LeaseState, sibling: bool) {
    use engram_store::LeaseState;
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"restart-recovery";
    let other = *b"restart-sibling!";
    let Some((worker, path, state, target, mut params)) = session_fix_worker(id) else {
        return;
    };
    let _clock = RecoveryClock;
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    session_fix_acquire(&state, &target, id);
    door_admit(&state, id, 0, b"unuploaded").unwrap();
    let mut old = store.get_lease_state(id).unwrap().unwrap();
    let old_term = old.classification_term.unwrap();
    old.state = lease_state;
    old.acquire_id = (lease_state == LeaseState::AcquireAmbiguous).then_some([0xa1; 16]);
    store.put_lease_state(&old).unwrap();
    if lease_state == LeaseState::LocalOnly {
        store
            .put_lease_loss_cause(id, Some(engram_store::LeaseLossCause::Expired))
            .unwrap();
    }

    session::device_lease::TEST_INSTANCE_ID.set(Some([0xa2; 16]));
    assert!(!session::device_lease::admits(
        ks.account_id,
        ks.device_pseudonym,
        id
    ));
    let mut scheduler = SessionWriterScheduler::default();
    if !sibling {
        // A previous instance is still authoritative just before expiry. The
        // scheduler should wait, then try again on its short retry deadline.
        cloud::SESSION_TEST_NOW_MS.set(Some(started + (LEASE_TTL_MS - 1_000)));
        state.session_writer_scheduler_tick(&target, &mut scheduler);
        let progress = state.session_progress_health.lock().unwrap();
        assert!(progress.previous_lease_waits.contains(&id));
        assert!(!progress.renewal_errors.contains(&id));
        drop(progress);
        use crate::state::SessionPhase;
        let verifying = state.track_session_phase([0x42; 16], SessionPhase::Verifying);
        let uploading =
            [0x43, 0x44].map(|byte| state.track_session_phase([byte; 16], SessionPhase::Uploading));
        let (_, reason, _) = state.health_report();
        for phase in [
            "1 session waiting for the previous lease to expire.",
            "1 session verifying history.",
            "2 sessions uploading.",
        ] {
            assert!(reason.contains(phase), "{reason}");
        }
        drop((verifying, uploading));
        assert!(!session::device_lease::admits(
            ks.account_id,
            ks.device_pseudonym,
            id
        ));
        assert_eq!(scheduler.retry_after[&id], started + LEASE_TTL_MS + 4_000);
        cloud::SESSION_TEST_NOW_MS.set(Some(scheduler.retry_after[&id]));
    } else {
        cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1));
        // The sibling reactivates the shared device lease, but only binds itself.
        params["sessionRef"] = json!(hex16(&other));
        state.session_register(&params).unwrap();
        session_fix_acquire(&state, &target, other);
        let before = target.session_status(ks.account_id, id).unwrap();
        assert_eq!(before["term"], old_term);
        assert_eq!(before["unexpired"], true, "the new device lease is live");
    }

    let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    observed.ensure_worker_token(&ks).unwrap();
    session::device_lease::alias_fixture(&observed, ks.account_id, ks.device_pseudonym);
    state.session_writer_scheduler_tick(&observed, &mut scheduler);
    let requests = proxy.take_requests();
    assert!(requests
        .iter()
        .any(|r| r.json_body.as_ref().is_some_and(
            |b| b["operation"] == "v3.container_bind" && b["session_ref"] == hex16(&id)
        )));
    assert!(!requests.iter().any(|r| r
        .json_body
        .as_ref()
        .is_some_and(|b| b["operation"] == "v3.container_take" || b["force"] == true)));

    let row = store.get_lease_state(id).unwrap().unwrap();
    assert_eq!(row.state, LeaseState::Active, "recovery did not verify");
    assert!(
        row.classification_term.unwrap() > old_term,
        "old bind survived recovery"
    );
    assert!(row.acquire_id.is_none());
    assert!(session::device_lease::admits(
        ks.account_id,
        ks.device_pseudonym,
        id
    ));
    assert!(!state
        .session_progress_health
        .lock()
        .unwrap()
        .previous_lease_waits
        .contains(&id));
    close_state_and_remove_dir(state, &path);
}

#[test]
fn restart_recovery_active_real_worker() {
    recover_previous_instance(engram_store::LeaseState::Active, true);
}

#[test]
fn restart_renewal_does_not_demote_inherited_lease_during_recovery_real_worker() {
    use crate::session_runtime::scheduler::AFTER_RECOVERY_DRIVER_LOAD;
    use engram_store::LeaseState;

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _clock = RecoveryClock;
    let id = *b"restart-renewal!";
    let Some((_worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x59; 16]));
    let store = state.store.as_ref().unwrap();
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    door_admit(&state, id, 0, b"already backed up").unwrap();
    session_idle_settle(&state, &target, id);
    let before = store.get_lease_state(id).unwrap().unwrap();
    assert_eq!(before.state, LeaseState::Active);
    assert_eq!(
        store.writer_uploaded_through(id).unwrap(),
        Some(store.session_wal_watermark(id).unwrap())
    );

    session::device_lease::TEST_INSTANCE_ID.set(Some([0x5a; 16]));
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    let ran = std::rc::Rc::new(std::cell::Cell::new(false));
    let marked = ran.clone();
    let renewal_target = target.clone();
    AFTER_RECOVERY_DRIVER_LOAD.with(|hook| {
        hook.replace(Some(Box::new(move |state| {
            // Renewal reads the old row and sees the expired cloud grant
            // after recovery loaded the lease row it will compare and replace.
            state.session_scheduler_tick_with_target(|| Some(renewal_target));
            marked.set(true);
        })));
    });
    state.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    AFTER_RECOVERY_DRIVER_LOAD.with(|hook| hook.borrow_mut().take());
    assert!(
        ran.get(),
        "the renewal tick must run before recovery persists"
    );

    let after = store.get_lease_state(id).unwrap().unwrap();
    assert_eq!(after.state, LeaseState::Active, "{after:?}");
    assert!(after.classification_term.unwrap() > before.classification_term.unwrap());
    assert_eq!(state.health_report().2["sessionBackupBlocked"], false);
    close_state_and_remove_dir(state, &path);
}

#[test]
fn restart_retries_a_lost_lease_cas_without_new_wal_real_worker() {
    use crate::session_runtime::scheduler::AFTER_RECOVERY_DRIVER_LOAD;
    use engram_store::{LeaseLossCause, LeaseState};

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _clock = RecoveryClock;
    let id = *b"restart-cas-miss";
    let Some((_worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x5b; 16]));
    session_fix_acquire(&state, &target, id);
    let store = state.store.as_ref().unwrap();
    let before = store.get_lease_state(id).unwrap().unwrap();
    assert_eq!(before.state, LeaseState::Active);
    assert_eq!(store.session_wal_watermark(id).unwrap(), 0);

    let mut old_expired = before.clone();
    old_expired.session_ref = [0x5b; 16];
    old_expired.state = LeaseState::LocalOnly;
    old_expired.renewal_deadline_unix_ms = None;
    store.put_lease_state(&old_expired).unwrap();
    store
        .put_lease_loss_cause(old_expired.session_ref, Some(LeaseLossCause::Expired))
        .unwrap();

    session::device_lease::TEST_INSTANCE_ID.set(Some([0x5c; 16]));
    let restart = started + LEASE_TTL_MS + 1_000;
    cloud::SESSION_TEST_NOW_MS.set(Some(restart));
    let mut updated = before.clone();
    updated.renewal_deadline_unix_ms = Some(1);
    let concurrent = updated.clone();
    AFTER_RECOVERY_DRIVER_LOAD.with(|hook| {
        hook.replace(Some(Box::new(move |state| {
            let store = state.store.as_ref().unwrap();
            assert!(store.compare_lease_state(&before, &concurrent).unwrap());
        })));
    });
    // The hook above is thread-local. With a second session to recover, the
    // tick would move both to threads that don't have it.
    let mut scheduler = SessionWriterScheduler::without_idle_lapse_recovery();
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    AFTER_RECOVERY_DRIVER_LOAD.with(|hook| hook.borrow_mut().take());
    assert_eq!(store.get_lease_state(id).unwrap(), Some(updated.clone()));
    assert_eq!(scheduler.retry_after[&id], restart + 1_000);
    let (_, detail, metrics) = state.health_report();
    assert!(
        detail.contains("1 session retrying lease recovery."),
        "{detail}"
    );
    assert!(!detail.contains("lease renewal error"), "{detail}");
    assert_eq!(metrics["sessionBackupBlocked"], false);

    // Nothing advances without the retry deadline; the following pass then
    // binds from the fresh row and verifies without a participant write.
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    assert_eq!(store.get_lease_state(id).unwrap(), Some(updated.clone()));
    cloud::SESSION_TEST_NOW_MS.set(Some(scheduler.retry_after[&id]));
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    let recovered = store.get_lease_state(id).unwrap().unwrap();
    assert_eq!(recovered.state, LeaseState::Active);
    assert!(recovered.classification_term.unwrap() > updated.classification_term.unwrap());
    assert!(!scheduler.retry_after.contains_key(&id));
    let (_, detail, metrics) = state.health_report();
    assert!(!detail.contains("retrying lease recovery"), "{detail}");
    assert_eq!(metrics["sessionBackupBlocked"], false);
    assert_eq!(
        store.get_lease_state(old_expired.session_ref).unwrap(),
        Some(old_expired)
    );
    close_state_and_remove_dir(state, &path);
}

#[test]
fn deletions_are_queued_for_the_cloud_before_their_records_are_cleared() {
    const ID: [u8; 16] = *b"order-of-discard";
    let _kdf = kdf();
    let (path, state) = ceremony_test_state();
    let store = state.store.as_ref().unwrap();
    // One more than the queue takes in one step.
    let streams: Vec<_> = (0..33).map(|i| format!("reserved:s{i:02}")).collect();
    for stream in &streams {
        store
            .append_session_record(ID, stream, None, 1, |offset| {
                session::records::encode(&session::records::Record {
                    stream: stream.clone(),
                    offset,
                    bytes: vec![7],
                })
            })
            .unwrap();
        store
            .discard_session_stream(ID, stream, false, false)
            .unwrap();
    }
    store.put_writer_uploaded_through(ID, 33).unwrap();
    let database = rusqlite::Connection::open(path.join("store.db")).unwrap();
    let kept = || -> i64 {
        database
            .query_row(
                &format!(
                    "SELECT COUNT(*) FROM {}",
                    engram_store::test_history_tables().records
                ),
                [],
                |row| row.get(0),
            )
            .unwrap()
    };

    let mut scheduler = SessionWriterScheduler::default();
    for queued in [32, 33] {
        scheduler.continue_discards(store);
        let targets = streams
            .iter()
            .filter(|stream| {
                store
                    .session_cloud_discard_target(ID, stream)
                    .unwrap()
                    .is_some()
            })
            .count();
        assert_eq!((targets, kept()), (queued, 33));
    }

    drop(database);
    close_state_and_remove_dir(state, &path);
}

#[test]
fn restart_recovery_acquire_ambiguous_real_worker() {
    recover_previous_instance(engram_store::LeaseState::AcquireAmbiguous, true);
}

#[test]
fn restart_recovery_takeover_verify_real_worker() {
    recover_previous_instance(engram_store::LeaseState::TakeoverVerify, true);
}

#[test]
fn restart_recovery_ignores_the_new_terms_live_device_lease_real_worker() {
    recover_previous_instance(engram_store::LeaseState::LocalOnly, true);
}

#[test]
fn restart_recovery_waits_only_for_previous_instance_expiry_real_worker() {
    recover_previous_instance(engram_store::LeaseState::Active, false);
}

#[test]
fn restart_exact_head_jobs_refill_before_next_writer_pass_real_worker() {
    restart_exact_head_queue(false);
}

#[test]
fn restart_exact_head_queue_does_not_verify_a_changed_term_real_worker() {
    restart_exact_head_queue(true);
}

fn restart_exact_head_queue(change_queued_term: bool) {
    use engram_store::{LeasePubOk, LeaseState};
    use std::sync::{mpsc, Mutex};

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sessions = std::array::from_fn::<_, 12, _>(|index| [0x60 + index as u8; 16]);
    // lease_states lists sessions in key order, so the last one cannot have
    // reserved one of the four initial slots.
    let changed = sessions[sessions.len() - 1];
    let Some((_worker, path, state, target, mut params)) = session_fix_worker(sessions[0]) else {
        return;
    };
    let _path = session::TestDirectory(path.clone());
    let _clock = RecoveryClock;
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session::device_lease::TEST_INSTANCE_ID.set(Some([0xd1; 16]));
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    let mut old_terms = Vec::new();
    for (index, id) in sessions.into_iter().enumerate() {
        if index != 0 {
            params["sessionRef"] = json!(hex16(&id));
            state.session_register(&params).unwrap();
        }
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, LeasePubOk::Ok);
        door_admit(&state, id, 0, b"confirmed history").unwrap();
        state.drive_session_writer(&target, &ks, id, true).unwrap();
        assert!(store.session_history_receipt(id).unwrap().is_some());
        let row = store.get_lease_state(id).unwrap().unwrap();
        assert_eq!(row.state, LeaseState::Active);
        old_terms.push(row.classification_term.unwrap());
    }
    release_store_device_leases(&state);
    drop(state);
    session::device_lease::TEST_INSTANCE_ID.set(Some([0xd2; 16]));
    let (_, restarted) = ceremony_test_state_at(path);
    let restarted = Arc::new(restarted);
    let recovered = move |state: &EngramState| {
        let store = state.store.as_ref().unwrap();
        sessions
            .into_iter()
            .zip(&old_terms)
            .filter(|(id, term)| {
                let row = store.get_lease_state(*id).unwrap().unwrap();
                row.state == LeaseState::Active && row.classification_term.unwrap() > **term
            })
            .count()
    };
    let recovered = Arc::new(recovered);
    let mut scheduler = SessionWriterScheduler::default();
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    scheduler.before_verification = Some(Arc::new(move || {
        let _ = gate.lock().unwrap().recv();
    }));
    let (report, first_pass) = mpsc::channel();
    scheduler.before_uploads = Some(Box::new({
        let restarted = Arc::clone(&restarted);
        let recovered = Arc::clone(&recovered);
        move || {
            // All binds have been offered to the scheduler, but no verifier
            // has finished. Let the jobs drain while the writer tick is still
            // on the stack and the injected clock is frozen.
            let jobs = &restarted.session_background.verification;
            assert_eq!(jobs.running_count(), 4);
            if change_queued_term {
                let store = restarted.store.as_ref().unwrap();
                let mut row = store.get_lease_state(changed).unwrap().unwrap();
                assert_eq!(row.state, LeaseState::TakeoverVerify);
                row.classification_term = row.classification_term.map(|term| term + 1);
                store.put_lease_state(&row).unwrap();
            }
            drop(release);
            jobs.wait_until_idle();
            report.send(recovered(&restarted)).unwrap();
        }
    }));
    let expired = started + LEASE_TTL_MS + 1;
    cloud::SESSION_TEST_NOW_MS.set(Some(expired));
    let (first, lines) = capture_history_log(|| {
        restarted.session_writer_scheduler_tick_detached(&target, &mut scheduler);
        first_pass.try_recv().unwrap()
    });
    let expected = sessions.len() - usize::from(change_queued_term);
    let mut activation_by_pass = vec![first];
    if first < expected && !change_queued_term {
        cloud::SESSION_TEST_NOW_MS.set(Some(expired + SESSION_WRITER_INTERVAL.as_millis() as u64));
        restarted.session_writer_scheduler_tick_detached(&target, &mut scheduler);
        restarted.session_background.verification.wait_until_idle();
        activation_by_pass.push(recovered(&restarted));
    }
    assert_eq!(
        activation_by_pass,
        [expected],
        "eligible exact-head sessions should recover during the first pass; cumulative activations by pass"
    );
    assert_eq!(lines.len(), expected, "{lines:?}");
    assert!(
        lines
            .iter()
            .all(|line| line.contains("checked newest state")),
        "{lines:?}"
    );
    if change_queued_term {
        assert!(!lines.iter().any(|line| line.contains(&hex16(&changed))));
        // Verification on the stale plan would read the cloud, find that the
        // process binding no longer matches the row, and log a failure.
        assert!(!restarted
            .session_progress_health
            .lock()
            .unwrap()
            .renewal_errors
            .contains(&changed));
    }
}

#[test]
fn restart_recovery_twelve_sessions_with_history_real_worker() {
    restart_recovery_with_history(1, 64 * 1024, std::time::Duration::from_secs(75));
}

#[test]
#[ignore = "production-scale history transfer"]
fn restart_recovery_twelve_large_histories_real_worker() {
    restart_recovery_with_history(24, 100 * 1024 * 1024, std::time::Duration::from_secs(420));
}

fn restart_read_inventory(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session: [u8; 16],
    mut add: impl FnMut([u8; 16], usize),
) {
    use engram_core::commit::{SessionIndexChildKind as ChildKind, SessionIndexLevel as Level};
    let (blob, token) =
        read_current_session_token(target, ks, session, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
    add(blob.object_id, 0);
    let status = target.session_status(ks.account_id, session).unwrap();
    for archive in session_archive_ids(&status).unwrap() {
        add(archive, 1);
    }
    for tail in token.body.tails {
        add(tail.object_id, 2);
    }
    let Some(reference) = token.body.folded_commit else {
        return;
    };
    add(reference.object_id, 0);
    let commit = session::state::read_authenticated_commit(
        target,
        ks,
        &reference,
        None,
        crate::ObjectReadCaller::Other,
    )
    .unwrap();
    let history = commit.history();
    if let Some(slab) = &history.open_slab {
        add(slab.object_id, 2);
    }
    let mut leaves = history.open_leaf.iter().cloned().collect::<Vec<_>>();
    for super_index in history
        .closed_super_indexes
        .iter()
        .chain(history.open_super_index.iter())
    {
        add(super_index.object_id, 1);
        leaves.extend(
            session::state::read_index(
                target,
                ks,
                super_index,
                Level::Super,
                crate::ObjectReadCaller::Other,
            )
            .unwrap()
            .entries
            .into_iter()
            .map(|entry| entry.obj),
        );
    }
    for leaf in leaves {
        add(leaf.object_id, 1);
        for entry in session::state::read_index(
            target,
            ks,
            &leaf,
            Level::Leaf,
            crate::ObjectReadCaller::Other,
        )
        .unwrap()
        .entries
        {
            add(
                entry.obj.object_id,
                if entry.kind == ChildKind::Slab { 2 } else { 1 },
            );
        }
    }
}

fn release_for_idle_wake(state: &EngramState, target: &cloud::CloudTarget, id: [u8; 16]) {
    let store = state.store.as_ref().unwrap();
    session_idle_age(state, id);
    let lane = state.session_lane_for(id);
    let _lane = lane.lock().unwrap();
    assert_eq!(
        state
            .release_idle_session(target, &state.enrollment().unwrap(), id)
            .unwrap(),
        IdleSessionRelease::Released
    );
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        engram_store::LeaseState::Inactive
    );
}

fn idle_wake_slab_paths(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    id: [u8; 16],
) -> Vec<String> {
    let mut slabs = Vec::new();
    restart_read_inventory(target, ks, id, |object, kind| {
        if kind == 2 {
            slabs.push(format!("/o/{}", hex16(&object)));
        }
    });
    assert!(!slabs.is_empty());
    slabs
}

fn observe_idle_wake(
    worker: &engram_worker_harness::WorkerHarness,
    state: &EngramState,
    target: &cloud::CloudTarget,
) -> engram_worker_harness::proxy::RecordingProxy {
    use engram_worker_harness::proxy::RecordingProxy;
    let ks = state.enrollment().unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    observed.ensure_worker_token(&ks).unwrap();
    session::device_lease::alias_fixture(&observed, ks.account_id, ks.device_pseudonym);
    state.settings.test_cloud_url(&proxy.url());
    proxy
}

fn count_idle_wake_slab_gets(
    proxy: &engram_worker_harness::proxy::RecordingProxy,
    slabs: &[String],
) -> usize {
    proxy
        .take_requests()
        .iter()
        .filter(|r| r.method == "GET" && slabs.contains(&r.path))
        .count()
}

fn capture_history_log<T>(wake: impl FnOnce() -> T) -> (T, Vec<String>) {
    let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
    HISTORY_VERIFICATION_LOG.with(|log| log.replace(Some(Arc::clone(&lines))));
    let outcome = wake();
    HISTORY_VERIFICATION_LOG.with(|log| log.take());
    let lines = std::mem::take(&mut *lines.lock().unwrap());
    (outcome, lines)
}

fn finish_door_wake(state: &EngramState) -> Vec<String> {
    let scheduled_target = state.cloud_target(&json!({})).unwrap();
    capture_history_log(|| {
        state.session_writer_scheduler_tick(
            &scheduled_target,
            &mut SessionWriterScheduler::default(),
        );
    })
    .1
}

const WRITER_INITIAL_HISTORY: &[u8] = b"initial history";
const WRITER_RECORD_BYTES: usize = 512 * 1024;

fn publish_and_prune_writer_history(
    worker: &engram_worker_harness::WorkerHarness,
    state: &EngramState,
    target: &cloud::CloudTarget,
    id: [u8; 16],
) -> u64 {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    session_fix_acquire(state, target, id);
    session_fix_pub(state, id, engram_store::LeasePubOk::Ok);
    door_admit(state, id, 0, WRITER_INITIAL_HISTORY).unwrap();
    session_idle_settle(state, target, id);
    assert!(store.session_history_receipt(id).unwrap().is_some());

    // Fill one production-size upload piece before settling the remaining
    // tail, so the local write-ahead log has an uploaded prefix to prune.
    let mut offset = WRITER_INITIAL_HISTORY.len() as u64;
    for _ in 0..12 {
        door_admit(state, id, offset, &vec![b'x'; WRITER_RECORD_BYTES]).unwrap();
        offset += WRITER_RECORD_BYTES as u64;
    }
    state.drive_session_writer(target, &ks, id, false).unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    observed.ensure_worker_token(&ks).unwrap();
    session::device_lease::alias_fixture(&observed, ks.account_id, ks.device_pseudonym);
    let mut lost_cas = false;
    proxy.set_fault(Some(Box::new(move |r| {
        if !lost_cas
            && r.json_body
                .as_ref()
                .is_some_and(|body| body["operation"] == "v3.session_cas")
        {
            lost_cas = true;
            return Some(ProxyFault::DropResponse);
        }
        None
    })));
    session_idle_settle(state, &observed, id);
    assert!(proxy.take_requests().iter().any(|r| r
        .json_body
        .as_ref()
        .is_some_and(|body| body["operation"] == "v3.session_cas")));
    let (first, _) = store.session_wal_held_range(id).unwrap().unwrap();
    assert!(first > 1, "ordinary folds did not prune the uploaded WAL");
    assert_eq!(store.writer_uploaded_through(id).unwrap(), Some(13));
    offset
}

fn assert_exact_writer_history(id: [u8; 16], slab_gets: usize, lines: &[String]) {
    assert_eq!(
        slab_gets, 0,
        "verification replayed folded history: {lines:?}"
    );
    assert_eq!(
        lines,
        [format!("session {} checked newest state", hex16(&id))]
    );
}

#[test]
fn writer_history_survives_lost_cas_reply_at_idle_wake_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"writer-idle-wake";
    let Some((worker, path, state, target, _)) = session_fix_worker_with_bindings(
        id,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    ) else {
        return;
    };
    let offset = publish_and_prune_writer_history(&worker, &state, &target, id);
    let slabs = idle_wake_slab_paths(&target, &state.enrollment().unwrap(), id);
    release_for_idle_wake(&state, &target, id);
    let proxy = observe_idle_wake(&worker, &state, &target);
    let wake = door_admit(&state, id, offset, b"wake");
    assert_eq!(wake.unwrap_err()["error"], "lease_acquiring");
    let lines = finish_door_wake(&state);
    assert_eq!(
        door_admit(&state, id, offset, b"wake").unwrap()["durableOffset"],
        offset + 4
    );
    let slab_gets = count_idle_wake_slab_gets(&proxy, &slabs);
    close_state_and_remove_dir(state, &path);
    assert_exact_writer_history(id, slab_gets, &lines);
}

#[test]
fn writer_history_survives_lost_cas_reply_at_restart_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"writer-restart!!";
    let Some((worker, path, state, target, _)) = session_fix_worker_with_bindings(
        id,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    ) else {
        return;
    };
    let _clock = RecoveryClock;
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x12; 16]));
    publish_and_prune_writer_history(&worker, &state, &target, id);
    let ks = state.enrollment().unwrap();
    let slabs = idle_wake_slab_paths(&target, &ks, id);
    let old_term = state
        .store
        .as_ref()
        .unwrap()
        .get_lease_state(id)
        .unwrap()
        .unwrap()
        .classification_term;

    release_store_device_leases(&state);
    drop(state);
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x13; 16]));
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    let (path, restarted) = ceremony_test_state_at(path);
    let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt, None);
    let ((), lines) = capture_history_log(|| {
        restarted.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    });
    let row = restarted
        .store
        .as_ref()
        .unwrap()
        .get_lease_state(id)
        .unwrap()
        .unwrap();
    assert_eq!(row.state, engram_store::LeaseState::Active);
    assert!(row.classification_term > old_term);
    let slab_gets = count_idle_wake_slab_gets(&proxy, &slabs);
    close_state_and_remove_dir(restarted, &path);
    assert_exact_writer_history(id, slab_gets, &lines);
}

#[test]
fn recovery_retries_exact_head_after_own_cas_race_real_worker() {
    use engram_store::LeaseState;
    use engram_worker_harness::proxy::RecordingProxy;

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _hooks = TakeoverTestHooks;
    let id = [0xd4; 16];
    let Some((worker, path, state, target, _)) = session_fix_worker_with_bindings(
        id,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    ) else {
        return;
    };
    let state = Arc::new(state);
    let ks = state.enrollment().unwrap();
    let offset = publish_and_prune_writer_history(&worker, &state, &target, id);
    let store = state.store.as_ref().unwrap();
    let before = store.session_history_receipt(id).unwrap().unwrap();
    let slabs = idle_wake_slab_paths(&target, &ks, id);

    // Prepare a real own-device CAS, including its uploaded token and durable
    // intent, but stop before the CAS request. The race hook below resumes this
    // exact write after takeover verification has made its final cloud checks.
    door_admit(&state, id, offset, b"raced").unwrap();
    store.put_writer_schedule(id, 0, 250).unwrap();
    session::lease_driver::TOKEN_CAS_TEST_HOOK.with(|hook| {
        hook.replace(Some(Box::new(|| {
            panic!("interrupt after token upload before CAS")
        })));
    });
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        state.drive_session_writer_once(&target, &ks, id, false)
    }))
    .is_err());
    assert!(store.session_cas_intent_v3(id).unwrap().is_some());
    assert_eq!(
        target.session_status(ks.account_id, id).unwrap()["tokenSeq"].as_u64(),
        Some(before.token_seq)
    );
    assert_eq!(
        store.session_history_receipt(id).unwrap().as_ref(),
        Some(&before)
    );

    let mut row = store.get_lease_state(id).unwrap().unwrap();
    row.state = LeaseState::TakeoverVerify;
    store.put_lease_state(&row).unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    observed.ensure_worker_token(&ks).unwrap();
    session::device_lease::alias_fixture(&observed, ks.account_id, ks.device_pseudonym);
    proxy.take_requests();

    let calls = std::rc::Rc::new(std::cell::Cell::new(0));
    let observed_calls = calls.clone();
    let race_state = Arc::clone(&state);
    let race_ks = state.enrollment().unwrap();
    let race_target = target.clone();
    TAKEOVER_VERIFY_BEFORE_HISTORY_CHECK.with(|hook| {
        hook.replace(Some(Box::new(move || {
            observed_calls.set(observed_calls.get() + 1);
            if observed_calls.get() != 1 {
                return;
            }
            // A writer already in flight can confirm its CAS in the small
            // window between the verifier's last cloud fence and the store's
            // atomic receipt comparison. Keep the local row writable only for
            // the resumed writer, then restore the state being verified.
            let store = race_state.store.as_ref().unwrap();
            let mut row = store.get_lease_state(id).unwrap().unwrap();
            row.state = LeaseState::Active;
            store.put_lease_state(&row).unwrap();
            let uploaded = race_state.drive_session_writer_once(&race_target, &race_ks, id, false);
            row.state = LeaseState::TakeoverVerify;
            store.put_lease_state(&row).unwrap();
            uploaded.unwrap();
            assert_eq!(
                store
                    .session_history_receipt(id)
                    .unwrap()
                    .unwrap()
                    .token_seq,
                before.token_seq + 1
            );
        })));
    });
    let (verified, lines) =
        capture_history_log(|| state.complete_recovery_verify(&observed, &ks, id, store));
    TAKEOVER_VERIFY_BEFORE_HISTORY_CHECK.with(|hook| hook.borrow_mut().take());
    verified.unwrap();

    let requests = proxy.take_requests();
    let object_gets = requests
        .iter()
        .filter(|request| request.method == "GET" && request.path.starts_with("/o/"))
        .count();
    let slab_gets = requests
        .iter()
        .filter(|request| request.method == "GET" && slabs.contains(&request.path))
        .count();
    assert_eq!(calls.get(), 2, "verification was not bounded to one retry");
    assert!(
        object_gets <= 6,
        "receipt retry downloaded history instead of a constant number of heads: {object_gets} GETs; {lines:?}"
    );
    assert_exact_writer_history(id, slab_gets, &lines);
    assert_eq!(
        store
            .session_history_receipt(id)
            .unwrap()
            .unwrap()
            .token_seq,
        before.token_seq + 1
    );
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        LeaseState::Active
    );
    close_state_and_remove_dir(state, &path);
}

#[test]
fn recovery_full_walks_when_receipt_disappears_during_activation_real_worker() {
    use engram_store::LeaseState;
    use engram_worker_harness::proxy::RecordingProxy;

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _hooks = TakeoverTestHooks;
    let id = [0xd5; 16];
    let Some((worker, path, state, target, _)) = session_fix_worker_with_bindings(
        id,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    ) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    publish_and_prune_writer_history(&worker, &state, &target, id);
    let store = state.store.as_ref().unwrap();
    let slabs = idle_wake_slab_paths(&target, &ks, id);
    let mut row = store.get_lease_state(id).unwrap().unwrap();
    row.state = LeaseState::TakeoverVerify;
    store.put_lease_state(&row).unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    observed.ensure_worker_token(&ks).unwrap();
    session::device_lease::alias_fixture(&observed, ks.account_id, ks.device_pseudonym);
    proxy.take_requests();

    let calls = std::rc::Rc::new(std::cell::Cell::new(0));
    let observed_calls = calls.clone();
    let invalidating = store.clone();
    TAKEOVER_VERIFY_BEFORE_HISTORY_CHECK.with(|hook| {
        hook.replace(Some(Box::new(move || {
            observed_calls.set(observed_calls.get() + 1);
            if observed_calls.get() == 1 {
                // Handoff, import, trim and the other destructive transitions
                // invalidate the same receipt. Leave the test lease intact so
                // the retry can prove that a missing proof still replays history.
                invalidating.invalidate_session_history(id).unwrap();
            }
        })));
    });
    let (verified, lines) =
        capture_history_log(|| state.complete_recovery_verify(&observed, &ks, id, store));
    TAKEOVER_VERIFY_BEFORE_HISTORY_CHECK.with(|hook| hook.borrow_mut().take());
    verified.unwrap();

    let requests = proxy.take_requests();
    let slab_gets = requests
        .iter()
        .filter(|request| request.method == "GET" && slabs.contains(&request.path))
        .count();
    assert!(
        slab_gets > 0,
        "a deleted receipt must not activate from the stale exact proof: {lines:?}"
    );
    assert_eq!(calls.get(), 2);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("checked whole history:")),
        "{lines:?}"
    );
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        LeaseState::Active
    );
    close_state_and_remove_dir(state, &path);
}

#[test]
fn fresh_takeover_after_failed_restart_reuses_own_receipt_real_worker() {
    use engram_store::{LeaseLossCause, LeaseState};
    use engram_worker_harness::proxy::RecordingProxy;
    use session::lease_driver::{CloudLeaseTransport, LeaseDriver};

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _clock = RecoveryClock;
    let id = [0xd6; 16];
    let Some((worker, path, state, target, _)) = session_fix_worker_with_bindings(
        id,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    ) else {
        return;
    };
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x21; 16]));
    let ks = state.enrollment().unwrap();
    publish_and_prune_writer_history(&worker, &state, &target, id);
    let store = state.store.as_ref().unwrap();
    let slabs = idle_wake_slab_paths(&target, &ks, id);
    let transport = |target: &cloud::CloudTarget| CloudLeaseTransport {
        target: target.clone(),
        account_id: ks.account_id,
        session_ref: id,
        holder: ks.device_pseudonym,
    };

    // Load the lease driver from the active row, then change that row before
    // the driver persists its takeover intent. Its compare fails before any
    // cloud bind, leaving LocalOnly for the fresh acquisition below.
    let mut stale = LeaseDriver::load(store, id, transport(&target)).unwrap();
    let mut local_only = store.get_lease_state(id).unwrap().unwrap();
    local_only.state = LeaseState::LocalOnly;
    local_only.acquire_id = None;
    store.put_lease_state(&local_only).unwrap();
    store
        .put_lease_loss_cause(id, Some(LeaseLossCause::Expired))
        .unwrap();
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x22; 16]));
    let failure = stale.recover_binding().unwrap_err().to_string();
    assert!(
        failure.contains("lease row changed before persist"),
        "{failure}"
    );
    let row = store.get_lease_state(id).unwrap().unwrap();
    assert_eq!(row.state, LeaseState::LocalOnly);
    assert!(matches!(
        session::WriterDeferral::for_row(&row),
        Some(session::WriterDeferral::LeaseNotActive(
            LeaseState::LocalOnly
        ))
    ));

    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    observed.ensure_worker_token(&ks).unwrap();
    session::device_lease::alias_fixture(&observed, ks.account_id, ks.device_pseudonym);
    proxy.take_requests();
    let mut fresh = LeaseDriver::load(store, id, transport(&observed)).unwrap();
    let (verified, lines) = capture_history_log(|| {
        fresh.acquire(false).unwrap();
        assert!(store.session_history_receipt(id).unwrap().is_some());
        state.complete_takeover_verify(&observed, &ks, id)
    });
    verified.unwrap();

    let requests = proxy.take_requests();
    let object_gets = requests
        .iter()
        .filter(|request| request.method == "GET" && request.path.starts_with("/o/"))
        .count();
    let slab_gets = requests
        .iter()
        .filter(|request| request.method == "GET" && slabs.contains(&request.path))
        .count();
    assert!(
        object_gets <= 6,
        "fresh same-device acquisition downloaded history: {object_gets} GETs; {lines:?}"
    );
    assert_exact_writer_history(id, slab_gets, &lines);
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        LeaseState::Active
    );
    drop((stale, fresh));
    close_state_and_remove_dir(state, &path);
}

#[test]
fn stale_control_head_after_exact_head_restart_real_worker() {
    use engram_core::cloud::session_gateway::TokenCasRequest;
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"restart-cas-head";
    let Some((worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    let _clock = RecoveryClock;
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x12; 16]));
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    door_admit(&state, id, 0, b"before").unwrap();
    session_idle_settle(&state, &target, id);
    assert!(store.session_history_receipt(id).unwrap().is_some());
    let slabs = idle_wake_slab_paths(&target, &ks, id);
    let old_seq = store.session_root(id).unwrap().unwrap().token_seq;

    let lost = observe_idle_wake(&worker, &state, &target);
    lost.set_fault(Some(Box::new(|r| {
        r.json_body
            .as_ref()
            .is_some_and(|b| b["operation"] == "v3.session_cas")
            .then_some(ProxyFault::DropRequest)
    })));
    let unreliable = cloud::CloudTarget::new(lost.url(), target.jwt.clone(), None);
    unreliable.ensure_worker_token(&ks).unwrap();
    session::device_lease::alias_fixture(&unreliable, ks.account_id, ks.device_pseudonym);
    store.put_writer_schedule(id, 0, 250).unwrap();
    door_admit(&state, id, 6, b"after").unwrap();
    assert!(state
        .drive_session_writer(&unreliable, &ks, id, false)
        .is_err());
    let saved =
        TokenCasRequest::decode(&store.session_cas_intent_v3(id).unwrap().unwrap()).unwrap();
    assert_eq!(saved.ancestry_header.body.token_seq, old_seq + 1);
    assert_eq!(
        target.session_status(ks.account_id, id).unwrap()["tokenSeq"],
        old_seq
    );

    release_store_device_leases(&state);
    drop(state);
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x13; 16]));
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    let (path, restarted) = ceremony_test_state_at(path);
    let _dir = session::TestDirectory(path);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    let lifecycle = cloud::CloudTarget::new(worker.base_url(), target.jwt, None);
    lifecycle.ensure_worker_token(&ks).unwrap();
    let (account, seed) = (ks.account_id, ks.device_seed);
    // A control append between the lost reply and the restart, then another
    // while recovery runs: the saved CAS predates both, and recovery must sync
    // past every record rather than only the first.
    lifecycle.retention_set(account, seed, 6, None).unwrap();
    session::lease_driver::TOKEN_CAS_TEST_HOOK.with(|hook| {
        hook.replace(Some(Box::new(move || {
            lifecycle.retention_set(account, seed, 7, None).unwrap();
        })));
    });
    let ((), lines) = capture_history_log(|| {
        restarted.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    });
    let requests = proxy.take_requests();
    let cas = requests
        .iter()
        .filter_map(|r| r.json_body.as_ref())
        .filter(|b| b["operation"] == "v3.session_cas")
        .collect::<Vec<_>>();
    assert_eq!(
        cas.len(),
        2,
        "one new-term refusal, one new-term success: {cas:?}"
    );
    let store = restarted.store.as_ref().unwrap();
    let row = store.get_lease_state(id).unwrap().unwrap();
    assert!(row.classification_term > Some(saved.expected_term));
    for body in cas {
        assert_eq!(body["term"].as_u64(), row.classification_term);
        assert_ne!(body["token"]["object_id"], hex16(&saved.new_blob.object_id));
    }
    assert_eq!(
        store.session_root(id).unwrap().unwrap().token_seq,
        old_seq + 1
    );
    assert!(store.session_cas_intent_v3(id).unwrap().is_none());
    assert!(restarted.session_history_errors().is_empty());
    let slab_gets = requests
        .iter()
        .filter(|r| r.method == "GET" && slabs.contains(&r.path))
        .count();
    assert_exact_writer_history(id, slab_gets, &lines);
}

/// How a restart test continues after the edge stored a tail whose upload
/// receipt was never saved.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StoredTailRestart {
    /// Restart while the claim batch is open, with no newer records.
    Reuse,
    /// Admit a newer record before the restart.
    NewerRecords,
    /// Restart after the claim batch expired.
    ExpiredBatch,
}

/// The session claim batches a proxy saw, as their client keys and claims.
fn session_claims(
    requests: &[engram_worker_harness::proxy::ProxiedRequest],
) -> Vec<(String, Vec<engram_core::client_ops::PublishClaim>)> {
    requests
        .iter()
        .filter_map(|r| r.json_body.as_ref())
        .filter(|body| body["operation"] == "v3.session_claim_batch")
        .map(|body| {
            (
                body["client_key"].as_str().unwrap().to_owned(),
                serde_json::from_value(body["claims"].clone()).unwrap(),
            )
        })
        .collect()
}

/// A daemon can stop after the edge stored a prepared tail but before the
/// writer saved its upload receipt. The restarted daemon has a new instance id
/// and lease term while the old claim batch is still open; its first writer
/// pass must replay that batch and publish the stored tail, not be refused
/// with `ObjectExists`, and the account must not charge the tail twice.
#[test]
fn stored_tail_without_receipt_publishes_after_restart_real_worker() {
    stored_tail_restart(*b"restart-tail-put", StoredTailRestart::Reuse);
}

/// Records admitted after the lost receipt wait until the stored tail is
/// published: claiming them with it would be a different batch, which the
/// account refuses while the stored tail's batch is open.
#[test]
fn stored_tail_publishes_before_newer_records_after_restart_real_worker() {
    stored_tail_restart(*b"restart-tail-new", StoredTailRestart::NewerRecords);
}

/// Once the stored tail's claim batch has expired, the replay is refused with
/// `ClaimExpired`; the writer then seals the same records under a fresh id.
#[test]
fn stored_tail_with_expired_batch_reseals_after_restart_real_worker() {
    stored_tail_restart(*b"restart-tail-exp", StoredTailRestart::ExpiredBatch);
}

fn stored_tail_restart(id: [u8; 16], case: StoredTailRestart) {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    let _clock = RecoveryClock;
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x12; 16]));
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    door_admit(&state, id, 0, b"before").unwrap();
    session_idle_settle(&state, &target, id);
    let old_seq = store.session_root(id).unwrap().unwrap().token_seq;
    let used = |target: &cloud::CloudTarget| {
        target.get_state(&ks.account_id).unwrap()["used_bytes"]
            .as_u64()
            .unwrap()
    };
    let used_before = used(&target);

    // The edge stores the first object PUT but its reply is lost; the retry
    // is answered with an error, so the pass ends before saving a receipt.
    let lost = observe_idle_wake(&worker, &state, &target);
    let mut puts = 0;
    lost.set_fault(Some(Box::new(move |r| {
        if r.method != "PUT" {
            return None;
        }
        puts += 1;
        Some(if puts == 1 {
            ProxyFault::DropResponse
        } else {
            ProxyFault::Status(400)
        })
    })));
    let unreliable = cloud::CloudTarget::new(lost.url(), target.jwt.clone(), None);
    unreliable.ensure_worker_token(&ks).unwrap();
    session::device_lease::alias_fixture(&unreliable, ks.account_id, ks.device_pseudonym);
    store.put_writer_schedule(id, 0, 250).unwrap();
    door_admit(&state, id, 6, b"after").unwrap();
    // Seed the released writer's pre-CAS shape: it uploaded the prepared
    // tails before sealing or claiming a token. Keep the restart assertions
    // about that exact single-tail batch, not a new combined checkpoint.
    let (key_epoch, bmk) = ks.write_key().unwrap();
    let now = std::time::Instant::now();
    let mut legacy = session::writer::WriterLoop::new_with_state(
        id,
        session::writer::StoreWalSource::new(store, id),
        session::lease_driver::CycleTailUploader {
            inner: session::lease_driver::CloudTailUploader {
                target: unreliable.clone(),
                account_id: ks.account_id,
                account_generation: ks.account_generation,
                keyset_id: ks.keyset_id,
                key_epoch,
                bmk,
            },
        },
        now,
        store.writer_claim_seq(id).unwrap().unwrap(),
        store.writer_uploaded_through(id).unwrap().unwrap(),
    );
    legacy.barrier().unwrap();
    legacy.persist_watermark(store).unwrap();
    assert_eq!(legacy.upload_after_barrier(store, now).unwrap(), 1);
    let failed = upload_prepared_tails_v3(store, &unreliable, &ks, id, 1)
        .expect_err("the pass must fail before saving the tail receipt");
    assert_eq!(failed.0, "writer_upload_failed", "{failed:?}");
    let prepared = store.completed_tail_uploads(id).unwrap();
    assert_eq!(prepared.len(), 1, "{prepared:?}");
    let tail = prepared[0].claim.object_id;
    let tail_path = format!("/o/{}", hex16(&tail));
    let first = lost.take_requests();
    assert!(
        first.iter().any(|r| r.method == "PUT"
            && r.path == tail_path
            && r.fault == Some(ProxyFault::DropResponse)),
        "the edge must have received the tail PUT before its reply was lost"
    );
    let first_claims = session_claims(&first);
    assert_eq!(first_claims.len(), 1, "{first_claims:?}");
    assert_eq!(first_claims[0].1.len(), 1);
    assert_eq!(first_claims[0].1[0].object_id, tail);
    let tail_wire_len = first_claims[0].1[0].wire_len;
    assert!(store
        .session_upload_receipts_v3(id)
        .unwrap()
        .iter()
        .all(|proof| proof.object_id.0 != tail));
    assert_eq!(store.session_root(id).unwrap().unwrap().token_seq, old_seq);
    if case == StoredTailRestart::NewerRecords {
        door_admit(&state, id, 11, b"later").unwrap();
    }

    drop(state);
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x13; 16]));
    let restart_at = if case == StoredTailRestart::ExpiredBatch {
        started + 16 * 60_000
    } else {
        started + LEASE_TTL_MS + 1_000
    };
    cloud::SESSION_TEST_NOW_MS.set(Some(restart_at));
    let (path, restarted) = ceremony_test_state_at(path);
    let _dir = session::TestDirectory(path);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    restarted.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    let store = restarted.store.as_ref().unwrap();
    let restart_claims = session_claims(&proxy.take_requests());
    let tail_claims: Vec<_> = restart_claims
        .iter()
        .filter(|(_, claims)| {
            claims
                .iter()
                .any(|c| c.object_type == engram_core::envelope::ObjectType::Slab as u8)
        })
        .collect();
    if case == StoredTailRestart::ExpiredBatch {
        // The expired batch refuses the replay and the tail is cleared; the
        // following pass seals the same records under a fresh id.
        assert_eq!(tail_claims.len(), 1, "{restart_claims:?}");
        assert_eq!(tail_claims[0].0, first_claims[0].0);
        assert_eq!(store.session_root(id).unwrap().unwrap().token_seq, old_seq);
        assert!(store.completed_tail_uploads(id).unwrap().is_empty());
        store.put_writer_schedule(id, 0, 250).unwrap();
        if let Err(error) = restarted.drive_session_writer(&observed, &ks, id, false) {
            panic!("the pass after the expired batch must publish: {error:?}");
        }
        let resealed = session_claims(&proxy.take_requests());
        let slabs: Vec<_> = resealed
            .iter()
            .flat_map(|(_, claims)| claims)
            .filter(|c| c.object_type == engram_core::envelope::ObjectType::Slab as u8)
            .collect();
        assert_eq!(slabs.len(), 1, "{resealed:?}");
        assert_ne!(slabs[0].object_id, tail);
        assert_eq!(
            store.session_root(id).unwrap().unwrap().token_seq,
            old_seq + 1
        );
        assert!(store.completed_tail_uploads(id).unwrap().is_empty());
        return;
    }
    assert!(
        restarted.session_history_errors().is_empty(),
        "{:?}",
        restarted.session_history_errors()
    );
    assert_eq!(
        store.session_root(id).unwrap().unwrap().token_seq,
        old_seq + 1,
        "the first writer pass after the restart must publish the stored tail"
    );
    // The restarted daemon replayed the first process's batch: the same key
    // and the same single tail, so the stored object was reused.
    assert_eq!(tail_claims.len(), 1, "{restart_claims:?}");
    assert_eq!(tail_claims[0].0, first_claims[0].0);
    assert_eq!(tail_claims[0].1, first_claims[0].1);
    if case == StoredTailRestart::Reuse {
        assert!(store.completed_tail_uploads(id).unwrap().is_empty());
        // An exact replay admits nothing new, so only the tail, charged once
        // by the first process, and the new token add to the account's usage.
        let token_wire_len: u64 = restart_claims
            .iter()
            .flat_map(|(_, claims)| claims)
            .filter(|c| c.object_type == engram_core::envelope::ObjectType::Token as u8)
            .map(|c| c.wire_len)
            .sum();
        assert!(token_wire_len > 0, "{restart_claims:?}");
        assert_eq!(
            used(&observed) - used_before,
            tail_wire_len + token_wire_len
        );
        return;
    }
    // The newer record was left for the next pass, which publishes it.
    let durable = store.durable_watermark(id).unwrap().unwrap();
    assert!(store.writer_uploaded_through(id).unwrap().unwrap_or(0) < durable);
    store.put_writer_schedule(id, 0, 250).unwrap();
    if let Err(error) = restarted.drive_session_writer(&observed, &ks, id, false) {
        panic!("the pass after the stored tail must publish the newer record: {error:?}");
    }
    assert_eq!(
        store.session_root(id).unwrap().unwrap().token_seq,
        old_seq + 2
    );
    assert_eq!(store.writer_uploaded_through(id).unwrap(), Some(durable));
    assert!(store.completed_tail_uploads(id).unwrap().is_empty());
}

/// A participant that writes right after a restart can reach the door before
/// the scheduler recovers its session. The door then re-acquires the lease
/// itself and queues takeover verification. That is still this computer
/// resuming its own unchanged history after an ordinary restart, so the
/// history receipt must spare the slab walk exactly as scheduler recovery does.
#[test]
fn writer_history_survives_restart_when_the_door_acquires_first_real_worker() {
    door_resumes_restart(*b"door-restart!!!!", false);
}

/// The scheduler's restart recovery can find the previous instance's device
/// lease still live and leave the session's acquisition ambiguous. When a
/// participant's admit then resumes that acquisition through the door, it is
/// still the same restart, so the receipt must spare the slab walk.
#[test]
fn writer_history_survives_restart_when_the_door_resumes_scheduler_recovery_real_worker() {
    door_resumes_restart(*b"door-resumes!!!!", true);
}

fn door_resumes_restart(id: [u8; 16], scheduler_waits_first: bool) {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, target, _)) = session_fix_worker_with_bindings(
        id,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    ) else {
        return;
    };
    let _clock = RecoveryClock;
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x12; 16]));
    let offset = publish_and_prune_writer_history(&worker, &state, &target, id);
    let slabs = idle_wake_slab_paths(&target, &state.enrollment().unwrap(), id);

    release_store_device_leases(&state);
    drop(state);
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x13; 16]));
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    let (path, restarted) = ceremony_test_state_at(path);
    assert!(
        restarted
            .store
            .as_ref()
            .unwrap()
            .session_history_receipt(id)
            .unwrap()
            .is_some(),
        "the restart must keep the history receipt"
    );
    let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
    restarted.settings.test_cloud_url(&proxy.url());
    if scheduler_waits_first {
        // The previous instance's device lease is still live a second before
        // it expires, so the scheduler's recovery bind is refused.
        cloud::SESSION_TEST_NOW_MS.set(Some(started + (LEASE_TTL_MS - 1_000)));
        restarted.session_writer_scheduler_tick(
            &restarted.cloud_target(&json!({})).unwrap(),
            &mut SessionWriterScheduler::default(),
        );
        assert_eq!(
            restarted
                .store
                .as_ref()
                .unwrap()
                .get_lease_state(id)
                .unwrap()
                .unwrap()
                .state,
            engram_store::LeaseState::AcquireAmbiguous
        );
        cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    }
    let wake = door_admit(&restarted, id, offset, b"wake");
    assert_eq!(wake.unwrap_err()["error"], "lease_acquiring");
    assert!(
        restarted.session_lane_for(id).has_queued_verification(),
        "the door should have acquired the lease and queued its verification"
    );
    let lines = finish_door_wake(&restarted);
    assert_eq!(
        door_admit(&restarted, id, offset, b"wake").unwrap()["durableOffset"],
        offset + 4
    );
    let slab_gets = count_idle_wake_slab_gets(&proxy, &slabs);
    close_state_and_remove_dir(restarted, &path);
    assert_exact_writer_history(id, slab_gets, &lines);
}

#[derive(Debug, PartialEq)]
enum StalledWalkEvent {
    SlabReadHeld,
    SlabReadRetried,
    SiblingBound,
    SiblingRequest,
    TickReturned,
}

/// After a restart, sessions that found the previous instance's device lease
/// still live wait for a retry deadline. Once this process holds the device
/// lease, the scheduler drains those waits at once. A session whose history
/// needs a full walk must not hold that drain behind its cloud reads: here one
/// slab read never answers, and the waiting sibling must still bind before the
/// client gives up on that read. The order of requests at the proxy decides
/// the outcome, so the test needs no timer of its own; when the drain is held,
/// the stalled read's own request timeout ends it.
#[test]
fn restart_drain_is_not_held_by_a_stalled_history_walk_real_worker() {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let walked = *b"stalled-walk!!!!";
    let waiting = *b"drained-sibling!";
    let Some((worker, path, state, target, mut params)) = session_fix_worker_with_bindings(
        walked,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    ) else {
        return;
    };
    let _clock = RecoveryClock;
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x12; 16]));
    publish_and_prune_writer_history(&worker, &state, &target, walked);
    let slabs = idle_wake_slab_paths(&target, &state.enrollment().unwrap(), walked);
    params["sessionRef"] = json!(hex16(&waiting));
    state.session_register(&params).unwrap();
    session_fix_acquire(&state, &target, waiting);
    door_admit(&state, waiting, 0, b"pending at restart").unwrap();
    drop(state);
    // Without a history receipt (for example, a session last verified by a
    // build that predates receipts) recovery has to read the session's
    // history slabs from the cloud.
    rusqlite::Connection::open(path.join("store.db"))
        .unwrap()
        .execute(
            "DELETE FROM session_verified_heads WHERE session_ref=?1",
            [walked],
        )
        .unwrap();

    session::device_lease::TEST_INSTANCE_ID.set(Some([0x13; 16]));
    cloud::SESSION_TEST_NOW_MS.set(Some(started + (LEASE_TTL_MS - 1_000)));
    let (path, restarted) = ceremony_test_state_at(path);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    let mut scheduler = SessionWriterScheduler::default();
    restarted.session_writer_scheduler_tick(&observed, &mut scheduler);
    {
        let progress = restarted.session_progress_health.lock().unwrap();
        assert!(
            progress.previous_lease_waits.contains(&walked)
                && progress.previous_lease_waits.contains(&waiting),
            "both sessions should first wait for the previous instance's device lease"
        );
    }
    // The walked session's retry comes due first; the sibling's is still
    // ahead, so only the drain after a successful bind can serve it early.
    scheduler
        .retry_after
        .insert(walked, started + LEASE_TTL_MS + 1_000);
    assert!(scheduler.retry_after[&waiting] > started + LEASE_TTL_MS + 1_000);

    let (events, observed_events) = std::sync::mpsc::channel();
    let tick_events = events.clone();
    let sibling = hex16(&waiting);
    let mut held: Option<String> = None;
    let mut retried = false;
    proxy.set_fault(Some(Box::new(move |request| {
        if request.method == "GET" && slabs.contains(&request.path) {
            if held.is_none() {
                held = Some(request.path.clone());
                let _ = events.send(StalledWalkEvent::SlabReadHeld);
                // Longer than the client's request timeout: no reply arrives
                // for this attempt.
                return Some(ProxyFault::DelayResponse(std::time::Duration::from_secs(
                    600,
                )));
            }
            if !retried && held.as_deref() == Some(request.path.as_str()) {
                retried = true;
                let _ = events.send(StalledWalkEvent::SlabReadRetried);
            }
        }
        if request.json_body.as_ref().is_some_and(|body| {
            body["operation"] == "v3.container_bind" && body["session_ref"] == sibling
        }) {
            let _ = events.send(StalledWalkEvent::SiblingBound);
        }
        None
    })));
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    let (first, after_hold, health) = std::thread::scope(|threads| {
        threads.spawn(|| {
            cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
            session::device_lease::TEST_INSTANCE_ID.set(Some([0x13; 16]));
            restarted.session_writer_scheduler_tick(&observed, &mut scheduler);
            let _ = tick_events.send(StalledWalkEvent::TickReturned);
        });
        // The sibling may bind before the walk even reaches its first slab;
        // that too is a bind the stalled read did not hold up.
        let mut bound_before_hold = false;
        let first = loop {
            match observed_events.recv().unwrap() {
                StalledWalkEvent::SiblingBound => bound_before_hold = true,
                event => break event,
            }
        };
        let health = restarted.health_report().1;
        let after_hold = (first == StalledWalkEvent::SlabReadHeld).then(|| {
            if bound_before_hold {
                StalledWalkEvent::SiblingBound
            } else {
                observed_events.recv().unwrap()
            }
        });
        // Forward everything from here on so a held drain can finish.
        proxy.set_fault(None);
        (first, after_hold, health)
    });
    let sibling_row = restarted
        .store
        .as_ref()
        .unwrap()
        .get_lease_state(waiting)
        .unwrap()
        .unwrap();
    close_state_and_remove_dir(restarted, &path);
    assert_eq!(
        first,
        StalledWalkEvent::SlabReadHeld,
        "recovery never walked the receipt-less session's slabs"
    );
    assert_eq!(
        after_hold,
        Some(StalledWalkEvent::SiblingBound),
        "the waiting sibling was not bound while one slab read was stalled; health then read: {health}"
    );
    assert_eq!(sibling_row.state, engram_store::LeaseState::Active);
}

#[test]
fn writer_loop_serves_a_newly_ready_session_while_a_sibling_upload_waits() {
    use engram_worker_harness::proxy::ProxyFault;
    use std::{sync::mpsc, time::Duration};

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let slow = [1; 16];
    let ready = [2; 16];
    let Some((worker, path, state, target, _)) = session_fix_worker(slow) else {
        return;
    };
    for id in [slow, ready] {
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    }
    door_admit(&state, slow, 0, b"slow").unwrap();
    // This test holds an ordinary container's head read. Ask for explicit
    // container saves without disabling journals for the scheduler.
    request_session_flush(&state, slow).unwrap();
    let proxy = observe_idle_wake(&worker, &state, &target);
    let (slow_started, slow_request) = mpsc::channel();
    let (ready_started, ready_request) = mpsc::channel();
    let mut slow_started = Some(slow_started);
    let slow_ref = hex16(&slow);
    let ready_ref = hex16(&ready);
    proxy.set_fault(Some(Box::new(move |request| {
        let body = request.json_body.as_ref()?;
        if body["operation"] == "v3.container_read" && body["session_ref"] == slow_ref {
            if let Some(started) = slow_started.take() {
                started.send(()).unwrap();
                return Some(ProxyFault::DelayResponse(Duration::from_secs(8)));
            }
        }
        if body["operation"] == "v3.session_cas" && body["session_ref"] == ready_ref {
            let _ = ready_started.send(());
        }
        None
    })));
    let state = Arc::new(state);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let scheduler = runtime.spawn(session_writer_scheduler_loop(Arc::clone(&state)));
    slow_request.recv_timeout(Duration::from_secs(10)).unwrap();
    door_admit(&state, ready, 0, b"ready").unwrap();
    request_session_flush(&state, ready).unwrap();
    SESSION_WRITER_WAKE.notify_one();
    // The second session is due at this wake. Check it can send its
    // `session_cas` request
    // before the first head read responds, without waiting out a cadence.
    let progressed = ready_request.recv_timeout(Duration::from_secs(5));
    scheduler.abort();
    let _ = runtime.block_on(scheduler);
    for id in [slow, ready] {
        drop(state.session_lane_for(id).lock().unwrap());
    }
    runtime.shutdown_timeout(Duration::from_secs(5));
    proxy.set_fault(None);
    assert_eq!(
        state
            .session_background
            .verification
            .stop(Duration::from_secs(30)),
        0,
        "verification jobs must drain before store teardown"
    );
    assert_eq!(
        state
            .session_background
            .uploads
            .stop(Duration::from_secs(30)),
        0,
        "upload jobs must drain before store teardown"
    );
    drop(proxy);
    close_state_and_remove_dir(state, &path);
    progressed.expect("the next ready session missed its turn while the first pass was blocked");
}

/// The writer loop must keep ticking while one session's history walk waits on
/// the cloud. Here the walk's first slab read never answers; meanwhile a second
/// session wakes through the door and asks the scheduler to verify it. The
/// scheduler must reach that session before the client gives up on the stalled
/// read, which it can only do if the walk no longer holds its tick.
#[test]
fn writer_loop_keeps_ticking_while_a_history_walk_is_stalled_real_worker() {
    use engram_worker_harness::proxy::ProxyFault;
    use std::sync::atomic::{AtomicBool, Ordering};
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let walked = *b"loop-walked!!!!!";
    let woken = *b"loop-woken!!!!!!";
    let Some((worker, path, state, target, mut params)) = session_fix_worker_with_bindings(
        walked,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    ) else {
        return;
    };
    let walked_offset = publish_and_prune_writer_history(&worker, &state, &target, walked);
    let slabs = idle_wake_slab_paths(&target, &state.enrollment().unwrap(), walked);
    params["sessionRef"] = json!(hex16(&woken));
    state.session_register(&params).unwrap();
    session_fix_acquire(&state, &target, woken);
    session_fix_pub(&state, woken, engram_store::LeasePubOk::Ok);
    door_admit(&state, woken, 0, WRITER_INITIAL_HISTORY).unwrap();
    session_idle_settle(&state, &target, woken);
    for id in [walked, woken] {
        release_for_idle_wake(&state, &target, id);
    }
    // Without a history receipt the walked session's wake reads its slabs.
    rusqlite::Connection::open(path.join("store.db"))
        .unwrap()
        .execute(
            "DELETE FROM session_verified_heads WHERE session_ref=?1",
            [walked],
        )
        .unwrap();
    let proxy = observe_idle_wake(&worker, &state, &target);
    let (events, observed_events) = std::sync::mpsc::channel();
    let watch_woken = Arc::new(AtomicBool::new(false));
    let watching = Arc::clone(&watch_woken);
    let woken_hex = hex16(&woken);
    let mut held: Option<String> = None;
    let mut retried = false;
    proxy.set_fault(Some(Box::new(move |request| {
        if request.method == "GET" && slabs.contains(&request.path) {
            if held.is_none() {
                held = Some(request.path.clone());
                let _ = events.send(StalledWalkEvent::SlabReadHeld);
                // Longer than the client's request timeout: no reply arrives
                // for this attempt.
                return Some(ProxyFault::DelayResponse(std::time::Duration::from_secs(
                    600,
                )));
            }
            if !retried && held.as_deref() == Some(request.path.as_str()) {
                retried = true;
                let _ = events.send(StalledWalkEvent::SlabReadRetried);
            }
        }
        if watching.load(Ordering::Acquire)
            && (request.path.contains(&woken_hex)
                || request
                    .json_body
                    .as_ref()
                    .is_some_and(|body| body["session_ref"] == woken_hex))
        {
            let _ = events.send(StalledWalkEvent::SiblingRequest);
        }
        None
    })));

    let wake = door_admit(&state, walked, walked_offset, b"wake");
    assert_eq!(wake.unwrap_err()["error"], "lease_acquiring");
    let state = Arc::new(state);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let scheduler = runtime.spawn(session_writer_scheduler_loop(Arc::clone(&state)));
    let first = observed_events.recv().unwrap();
    let after_hold = (first == StalledWalkEvent::SlabReadHeld).then(|| {
        let wake = door_admit(&state, woken, WRITER_INITIAL_HISTORY.len() as u64, b"wake");
        assert_eq!(wake.unwrap_err()["error"], "lease_acquiring");
        // Only the scheduler's own work for the woken session counts: the
        // door made its acquisition requests before returning.
        watch_woken.store(true, Ordering::Release);
        observed_events.recv().unwrap()
    });
    // Forward everything from here on, then wait until the walk lets go of
    // its session before stopping the loop.
    proxy.set_fault(None);
    drop(state.session_lane_for(walked).lock().unwrap());
    scheduler.abort();
    let _ = runtime.block_on(scheduler);
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    assert_eq!(
        state
            .session_background
            .verification
            .stop(std::time::Duration::from_secs(30)),
        0,
        "verification jobs must drain before store teardown"
    );
    assert_eq!(
        state
            .session_background
            .uploads
            .stop(std::time::Duration::from_secs(30)),
        0,
        "upload jobs must drain before store teardown"
    );
    drop(proxy);
    close_state_and_remove_dir(state, &path);
    assert_eq!(first, StalledWalkEvent::SlabReadHeld);
    assert_eq!(
        after_hold,
        Some(StalledWalkEvent::SiblingRequest),
        "the scheduler did not reach the woken session while another session's slab read was stalled"
    );
}

/// "Waiting for the previous lease to expire" must describe a real wait. Once
/// this process holds the device lease, no session waits for the previous
/// instance any more, even one the tick could not retry yet because its lane
/// was busy.
#[test]
fn restart_health_drops_previous_lease_waits_once_this_process_holds_the_lease_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let first = [0x74; 16];
    let second = [0x75; 16];
    let Some((_worker, path, state, target, mut params)) = session_fix_worker(first) else {
        return;
    };
    let _clock = RecoveryClock;
    let start = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(start));
    params["sessionRef"] = json!(hex16(&second));
    state.session_register(&params).unwrap();
    for id in [first, second] {
        session_fix_acquire(&state, &target, id);
        door_admit(&state, id, 0, b"not yet uploaded").unwrap();
    }
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x76; 16]));
    cloud::SESSION_TEST_NOW_MS.set(Some(start + (LEASE_TTL_MS - 2_000)));
    let mut scheduler = SessionWriterScheduler::default();
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    state.record_capture_failure_gate_evaluation(false);
    let (waiting_status, waiting, _, waiting_summary) = state.health_report_with_summary();
    assert_eq!(waiting_status, HealthStatus::Ok, "{waiting}");
    assert_eq!(waiting_summary.as_deref(), Some(STARTING_UP_HEALTH_SUMMARY));
    assert!(
        waiting.contains("2 sessions waiting for the previous lease to expire"),
        "{waiting}"
    );
    // Something else holds the second session's lane (an upload, say), so this
    // tick cannot retry it.
    let lane = state.session_lane_for(second);
    let busy = lane.lock().unwrap();
    scheduler
        .retry_after
        .insert(first, start + LEASE_TTL_MS + 1);
    cloud::SESSION_TEST_NOW_MS.set(Some(start + LEASE_TTL_MS + 1));
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    drop(busy);
    let first_state = state
        .store
        .as_ref()
        .unwrap()
        .get_lease_state(first)
        .unwrap()
        .unwrap()
        .state;
    let reason = state.health_report().1;
    close_state_and_remove_dir(state, &path);
    assert_eq!(
        first_state,
        engram_store::LeaseState::Active,
        "this process should hold the device lease"
    );
    assert!(
        !reason.contains("waiting for the previous lease"),
        "health still reports a previous-lease wait: {reason}"
    );
}

/// Every renewal tick builds its cloud target afresh. Its worker token must
/// still carry over between ticks until it nears expiry: each mint costs the
/// cloud reads, and on a slow cloud each one is another chance to time out.
#[test]
fn renewal_reuses_its_worker_token_across_ticks_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"renewal-token!!!";
    let Some((worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    session_fix_acquire(&state, &target, id);
    door_admit(&state, id, 0, b"busy").unwrap();
    let proxy = observe_idle_wake(&worker, &state, &target);
    proxy.take_requests();
    for _ in 0..3 {
        assert!(matches!(
            state.session_scheduler_tick(&mut None),
            session::renewal::Outcome::Scheduled { .. }
        ));
    }
    let mints = proxy
        .take_requests()
        .iter()
        .filter(|request| request.method == "POST" && request.path.ends_with("/auth"))
        .count();
    close_state_and_remove_dir(state, &path);
    assert_eq!(mints, 1, "each renewal tick minted its own worker token");
}

#[test]
fn writer_history_full_walks_on_forced_take_after_lost_cas_reply_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"writer-forced!!!";
    let Some((worker, path, state, target, mut params)) = session_fix_worker_with_bindings(
        id,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    ) else {
        return;
    };
    publish_and_prune_writer_history(&worker, &state, &target, id);
    let slabs = idle_wake_slab_paths(&target, &state.enrollment().unwrap(), id);
    let proxy = observe_idle_wake(&worker, &state, &target);
    params["workerUrl"] = json!(proxy.url());
    params["confirm"] = json!(true);

    let (taken, lines) = capture_history_log(|| state.session_force_take(&params));
    assert_eq!(taken.unwrap()["leaseState"], "active");
    let slab_gets = count_idle_wake_slab_gets(&proxy, &slabs);
    assert!(
        slab_gets > 0,
        "forced take reused folded history: {lines:?}"
    );
    assert_eq!(
        lines,
        [format!(
            "session {} checked whole history: full verification required for this acquisition",
            hex16(&id)
        )]
    );
    close_state_and_remove_dir(state, &path);
}

#[test]
fn door_retries_stale_control_head_until_scheduler_syncs_real_worker() {
    use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};
    use engram_worker_harness::V2Credential;

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0xc8; 16];
    let sibling = [0xc9; 16];
    let Some((worker, path, state, _, _)) = session_fix_worker(id) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
    state.settings.test_cloud_url(&proxy.url());
    let target = state.cloud_target(&json!({})).unwrap();
    target.ensure_worker_token(&ks).unwrap();

    // Change cloud authority while this daemon and its scheduler still have
    // the preceding head. A cached scheduler bearer must not postpone sync.
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let peer_key = ed25519_dalek::SigningKey::from_bytes(&[0xb7; 32])
        .verifying_key()
        .to_bytes();
    let peer = engram_core::cloud::sync::device_pseudonym(&peer_key);
    let record = sign_record(
        ks.control_head,
        ks.control_seq + 1,
        &signer,
        RecordBody::RosterAdd {
            new_pubkey: peer_key,
            device_pseudonym: peer,
            ts: session_wall_now_ms(),
        },
    );
    let head = record_hash(&record);
    let mut client = worker.client_for_account(ks.account_id).unwrap();
    client
        .mint_worker_token(
            ks.account_id,
            &signer,
            ks.control_head,
            ks.account_generation,
        )
        .unwrap();
    let reply = client
        .post_v2(
            ks.account_id,
            "roster",
            &json!({"operation": "control_head_cas", "expected_head": ks.control_head,
                "new_head": head, "seq": ks.control_seq + 1, "record": record_to_bytes(&record),
                "devices": [ks.device_pseudonym, peer]}),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());

    proxy.take_requests();
    for session in [id, sibling, id] {
        assert_eq!(
            door_admit(&state, session, 0, b"abc").unwrap_err()["error"],
            "lease_acquiring"
        );
        assert_eq!(
            state
                .store
                .as_ref()
                .unwrap()
                .session_wal_watermark(session)
                .unwrap(),
            0
        );
    }
    assert_eq!(state.enrollment().unwrap().control_head, ks.control_head);
    let door_requests = proxy.take_requests();
    assert_eq!(door_requests.len(), 1, "only the first door should mint");
    assert!(door_requests[0].path.ends_with("/auth"));

    let mut scheduler = SessionWriterScheduler::default();
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    assert_eq!(state.enrollment().unwrap().control_head, head);
    assert_eq!(
        proxy
            .take_requests()
            .iter()
            .filter(|r| r.path.ends_with("/sync"))
            .count(),
        1,
        "both sessions must share one scheduler sync"
    );
    assert_eq!(
        door_admit(&state, id, 0, b"abc").unwrap_err()["error"],
        "lease_acquiring"
    );
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    assert_eq!(
        door_admit(&state, id, 0, b"abc").unwrap()["durableOffset"],
        3
    );
    drop(target);
    close_state_and_remove_dir(state, &path);
}

#[test]
fn door_idle_wake_answers_while_verification_is_blocked_real_worker() {
    use std::sync::mpsc;
    use std::time::Duration;

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"idle-door-lane!!";
    let Some((_worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    state.settings.test_cloud_url(&target.base_url);
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    door_admit(&state, id, 0, b"abc").unwrap();
    session_idle_settle(&state, &target, id);
    release_for_idle_wake(&state, &target, id);

    const DOOR_DEADLINE: Duration = Duration::from_millis(750);
    let state_ref = &state;
    std::thread::scope(|scope| {
        let (first_reply, first) = mpsc::channel();
        let (release_inline, inline_wait) = mpsc::channel::<()>();
        scope.spawn(move || {
            // Any verification that runs inline blocks the admit. Dropping
            // the sender on unwind makes even that failure safe to join.
            TAKEOVER_VERIFY_BEFORE_IMPORT.with(|hook| {
                hook.replace(Some(Box::new(move || {
                    let _ = inline_wait.recv();
                })));
            });
            let _ = first_reply.send(door_admit(state_ref, id, 3, b"d"));
        });
        assert_eq!(
            first
                .recv_timeout(DOOR_DEADLINE)
                .expect("first door admit waited for the history verifier")
                .unwrap_err()["error"],
            "lease_acquiring"
        );
        drop(release_inline);

        let (entered, blocked) = mpsc::channel();
        let (release_background, background_wait) = mpsc::channel::<()>();
        let verify = scope.spawn(move || {
            TAKEOVER_VERIFY_BEFORE_IMPORT.with(|hook| {
                hook.replace(Some(Box::new(move || {
                    entered.send(()).unwrap();
                    let _ = background_wait.recv();
                })));
            });
            state_ref
                .session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
        });
        blocked
            .recv_timeout(Duration::from_secs(5))
            .expect("scheduler never entered verification");

        let (replied, replies) = mpsc::channel();
        scope.spawn(move || {
            let request = json!({"sessionRef": hex16(&id)});
            replied
                .send((
                    door_admit(state_ref, id, 3, b"d"),
                    session_door::execute(state_ref, "reserved:mc", "session.cover", &request),
                    session_door::execute(
                        state_ref,
                        "reserved:mc",
                        "session.checkpoint",
                        &json!({"sessionRef": hex16(&id), "start": 0, "end": 3}),
                    ),
                    session_door::execute(
                        state_ref,
                        "reserved:mc",
                        "session.trim",
                        &json!({"sessionRef": hex16(&id), "floor": 0}),
                    ),
                    session_door::execute(state_ref, "reserved:mc", "session.offsets", &request),
                ))
                .unwrap();
        });
        let (admit, cover, checkpoint, trim, offsets) = replies
            .recv_timeout(DOOR_DEADLINE)
            .expect("a door call waited for the blocked background verifier");
        for result in [admit, cover, checkpoint, trim] {
            assert_eq!(result.unwrap_err()["error"], "lease_acquiring");
        }
        assert_eq!(offsets.unwrap()["durableOffset"], 3);
        drop(release_background);
        verify.join().unwrap();
        assert!(
            blocked.try_recv().is_err(),
            "the wake verified history twice"
        );
        assert_eq!(
            door_admit(state_ref, id, 3, b"d").unwrap()["durableOffset"],
            4
        );
    });
    close_state_and_remove_dir(state, &path);
}

#[test]
fn receipt_ancestry_bounds_writer_and_wake_gets_after_200_folds_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"ancestry-reads!!";
    let Some((_worker, path, state, mut target, _)) = session_fix_worker(id) else {
        return;
    };
    let _dir = session::TestDirectory(path);
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    state.settings.test_cloud_url(&target.base_url);
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    const FOLDS: u64 = 200;
    for offset in 0..FOLDS {
        door_admit(&state, id, offset, b"a").unwrap();
        session_idle_settle(&state, &target, id);
    }
    let status = target.session_status(ks.account_id, id).unwrap();
    assert_eq!(status["lastCasWasFold"], true);
    let receipt = store.session_history_receipt(id).unwrap().unwrap();
    assert_eq!(receipt.covered_seq, FOLDS);
    assert_eq!(status["tokenSeq"], receipt.token_seq);
    assert!(receipt.token_seq >= FOLDS);

    let cache = session_door::read_cache(&state, &ks, id).unwrap();
    cache.clear().unwrap();
    target.isolate_object_read_metrics();
    state
        .drive_session_writer(&target, &ks, id, false)
        .unwrap()
        .require_upload()
        .unwrap();
    let writer = target.object_read_metrics().json();

    cache.clear().unwrap();
    target.isolate_object_read_metrics();
    release_for_idle_wake(&state, &target, id);
    let release = target.object_read_metrics().json();

    cache.clear().unwrap();
    target.isolate_object_read_metrics();
    let waiting = door_admit(&state, id, FOLDS, b"wake").unwrap_err();
    assert_eq!(waiting["error"], "lease_acquiring", "{waiting}");
    let (_, lines) = capture_history_log(|| {
        state.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    });
    assert!(
        lines
            .iter()
            .any(|line| line.contains("checked newest state")),
        "{lines:?}"
    );
    assert_eq!(
        door_admit(&state, id, FOLDS, b"wake").unwrap()["durableOffset"],
        FOLDS + 4
    );
    let wake = target.object_read_metrics().json();

    let writer_ancestry = &writer["writer_ancestry"]["getAttempts"];
    let release_verify = release["lease_verify"]["getAttempts"].as_u64().unwrap();
    let wake_verify = wake["lease_verify"]["getAttempts"].as_u64().unwrap();
    let counts = format!(
        "cold GETs after {FOLDS} folds: writer_ancestry={writer_ancestry}, idle_release={release_verify}, wake={wake_verify}"
    );
    eprintln!("{counts}");
    assert!(
        *writer_ancestry == 0 && release_verify <= 1 && wake_verify <= 4,
        "{counts}"
    );
    assert!(
        writer["writer_head"]["getAttempts"].as_u64().unwrap() <= 1,
        "{writer}"
    );
}

/// A writer pass reads a session's signed headers back to what this computer
/// has proven. That must not depend on how often another computer folded the
/// session before it was fetched here.
#[test]
fn receipt_ancestry_is_saved_when_a_session_is_fetched_from_the_cloud_real_worker() {
    const FOLDS: [u64; 2] = [3, 12];
    struct Instance;
    impl Drop for Instance {
        fn drop(&mut self) {
            session::device_lease::TEST_INSTANCE_ID.set(None);
        }
    }
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _instance = Instance;
    let mut reads = Vec::new();
    for folds in FOLDS {
        session::device_lease::TEST_INSTANCE_ID.set(None);
        let id = [0x70 + folds as u8; 16];
        let Some((worker, path, state, target, _)) = session_fix_worker(id) else {
            return;
        };
        let _dir = session::TestDirectory(path);
        state.settings.test_cloud_url(&target.base_url);
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        for offset in 0..folds {
            door_admit(&state, id, offset, b"a").unwrap();
            session_idle_settle(&state, &target, id);
        }
        let keys = super::fold::fold_scale_worker::second_device(&worker, &state);
        release_for_idle_wake(&state, &target, id);

        session::device_lease::TEST_INSTANCE_ID.set(Some([0x71; 16]));
        let (path, other) = ceremony_test_state();
        let _other_dir = session::TestDirectory(path);
        other.settings.test_cloud_url(&target.base_url);
        let accounts = other.keystore.as_ref().unwrap();
        accounts.write_legacy_for_test(&keys);
        let mut fetched =
            cloud::CloudTarget::new(target.base_url.clone(), target.jwt.clone(), None);
        fetched.ensure_worker_token(&keys).unwrap();
        let store = other.store.as_ref().unwrap();
        let first = state.enrollment().unwrap().device_pseudonym;
        goes_on_for(&other, first);
        assert_eq!(
            door_admit(&other, id, 0, b"b").unwrap_err()["error"],
            "lease_acquiring"
        );
        other.session_writer_scheduler_tick(&fetched, &mut SessionWriterScheduler::default());
        assert_eq!(
            store.get_lease_state(id).unwrap().unwrap().state,
            engram_store::LeaseState::Active
        );
        let receipt = store.session_history_receipt(id).unwrap();

        door_admit(&other, id, folds, b"b").unwrap();
        session_door::read_cache(&other, &keys, id)
            .unwrap()
            .clear()
            .unwrap();
        fetched.isolate_object_read_metrics();
        other
            .drive_session_writer(&fetched, &keys, id, false)
            .unwrap()
            .require_upload()
            .unwrap();
        let pass = fetched.object_read_metrics().json();
        let attempts = |caller: &str| pass[caller]["getAttempts"].as_u64().unwrap();
        reads.push((
            folds,
            receipt.is_some(),
            attempts("writer_ancestry") + attempts("writer_commit_index"),
        ));
    }
    eprintln!("cold ancestry GETs of the first pass (folds, proof, reads): {reads:?}");
    for (folds, proof, reads) in reads {
        assert!(proof && reads <= 1, "{folds} folds: {proof} {reads}");
    }
}

#[test]
fn receipt_ancestry_falls_back_after_mismatch_and_invalidation_real_worker() {
    use engram_store::LeasePubOk;
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (i, event) in ["mismatch", "missing", "handoff", "forced take", "wipe"]
        .into_iter()
        .enumerate()
    {
        let id = [0x61 + i as u8; 16];
        let Some((_worker, path, state, mut target, params)) = session_fix_worker(id) else {
            return;
        };
        let _dir = session::TestDirectory(path.clone());
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, LeasePubOk::Ok);
        for offset in 0..4 {
            door_admit(&state, id, offset, b"a").unwrap();
            session_idle_settle(&state, &target, id);
        }
        let mut receipt = store.session_history_receipt(id).unwrap().unwrap();
        let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
        match event {
            "mismatch" => {
                receipt.header_hash[0] ^= 1;
                db.execute(
                    "UPDATE session_verified_heads SET receipt=?1 WHERE session_ref=?2",
                    rusqlite::params![serde_json::to_vec(&receipt).unwrap(), id],
                )
                .unwrap();
                assert_eq!(store.session_history_receipt(id).unwrap(), Some(receipt));
            }
            "missing" => store.invalidate_session_history(id).unwrap(),
            "handoff" => {
                assert_eq!(
                    state.session_handoff(&params).unwrap()["leaseState"],
                    "inactive"
                );
            }
            "forced take" => {
                let transport = session::lease_driver::CloudLeaseTransport {
                    target: target.clone(),
                    account_id: ks.account_id,
                    session_ref: id,
                    holder: ks.device_pseudonym,
                };
                session::lease_driver::LeaseDriver::load(store, id, transport)
                    .unwrap()
                    .acquire_takeover(true)
                    .unwrap();
            }
            // Exercise the same local transaction as the wipe without also
            // destroying the cloud head needed to observe the next walk.
            "wipe" => store.wipe_backup_plane().unwrap(),
            _ => unreachable!(),
        }
        if event != "mismatch" {
            let count: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM session_verified_heads WHERE session_ref=?1",
                    [id],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 0, "{event} did not delete the receipt");
        }
        let cache = session_door::read_cache(&state, &ks, id).unwrap();
        cache.clear().unwrap();
        target.isolate_object_read_metrics();
        let head = read_verified_session_head(
            &target,
            &ks,
            id,
            Some(store),
            Some(&cache),
            ObjectReadCaller::WriterHead,
        )
        .unwrap()
        .token
        .unwrap();
        assert_eq!(head.1.body.last_seq, 4, "{event}");
        let reads = target.object_read_metrics().json();
        assert!(
            reads["writer_ancestry"]["getAttempts"].as_u64().unwrap() >= 3,
            "{event} did not read every archived predecessor: {reads}"
        );
    }
}

#[test]
fn receipt_ancestry_refuses_tampered_live_interval_for_fold_real_worker() {
    use engram_core::cloud::token::AncestryHeader;

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"ancestry-archive";
    let Some((_worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    let _dir = session::TestDirectory(path);
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    door_admit(&state, id, 0, b"a").unwrap();
    session_idle_settle(&state, &target, id);
    let receipt = store.session_history_receipt(id).unwrap().unwrap();
    let mut status = target.session_status(ks.account_id, id).unwrap();
    assert_eq!(status["currentHeaderHash"], hex32(&receipt.header_hash));
    let headers = verified_live_header_interval(&target, &status, &ks, id).unwrap();
    let mut header = AncestryHeader::decode(&headers[0]).unwrap();
    header.sig[0] ^= 1;
    status["headerInterval"][0] = json!(hex_bytes(&header.canonical_bytes().unwrap()));
    assert_eq!(
        verified_live_header_interval(&target, &status, &ks, id).unwrap_err(),
        "invalid ancestry signature or session binding"
    );
}

#[test]
fn idle_wake_reuses_exact_head_without_slab_gets_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"idle-exact-head!";
    let Some((worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);

    // Model a multi-fold transcript with large tool outputs, some of which
    // compress poorly. Use the production slab size rather than small limits.
    const RECORD_BYTES: usize = 512 * 1024;
    let mut offset = 0;
    let mut random = 1u64;
    for _ in 0..4 {
        for _ in 0..6 {
            let mut payload = vec![b'x'; RECORD_BYTES];
            for chunk in payload[..RECORD_BYTES / 4].as_chunks_mut::<8>().0 {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                *chunk = random.to_le_bytes();
            }
            door_admit(&state, id, offset, &payload).unwrap();
            offset += RECORD_BYTES as u64;
        }
        session_idle_settle(&state, &target, id);
    }
    let slabs = idle_wake_slab_paths(&target, &ks, id);
    assert!(slabs.len() > 1, "expected multiple folded slabs: {slabs:?}");
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .session_history_receipt(id)
        .unwrap()
        .is_some());
    release_for_idle_wake(&state, &target, id);
    let proxy = observe_idle_wake(&worker, &state, &target);

    let wake = door_admit(&state, id, offset, b"wake");
    assert_eq!(wake.unwrap_err()["error"], "lease_acquiring");
    let lines = finish_door_wake(&state);
    assert_eq!(
        door_admit(&state, id, offset, b"wake").unwrap()["durableOffset"],
        offset + 4
    );
    let slab_gets = count_idle_wake_slab_gets(&proxy, &slabs);
    eprintln!(
        "idle wake of {offset} bytes ({} slabs): {slab_gets} slab GETs; {lines:?}",
        slabs.len()
    );
    close_state_and_remove_dir(state, &path);
    assert_eq!(slab_gets, 0, "idle wake replayed folded history: {lines:?}");
    assert_eq!(
        lines,
        [format!("session {} checked newest state", hex16(&id))]
    );
}

#[test]
fn idle_wake_after_handoff_and_take_reuses_exact_head_real_worker() {
    use engram_core::cloud::v3::{
        session::Hex,
        session_wire::{Envelope, Request},
    };
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"idle-taken-head!";
    let Some((worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    let _dir = session::TestDirectory(path);
    let foreign = super::fold::fold_scale_worker::second_device(&worker, &state);
    let ks = state.enrollment().unwrap();
    let offset = publish_and_prune_writer_history(&worker, &state, &target, id);
    let slabs = idle_wake_slab_paths(&target, &ks, id);
    let (_, current) = session::device_lease::read(&target, ks.account_id, id).unwrap();
    let current = current.unwrap();
    let handoff = Envelope {
        session_ref: Hex(id),
        term: current.holder_term,
        instance_id: current.holder_instance_id,
        request: Request::Handoff {
            receiver: Hex(foreign.device_pseudonym),
            cut_id: Hex([7; 16]),
            expected_seq: current.head.seq,
            expected_bind_gen: current.bind_gen,
        },
    };
    target
        .v3_session_request(ks.account_id, &serde_json::to_value(handoff).unwrap())
        .unwrap();
    // Retake the binding without touching the head: the saved proof still
    // names the exact token, and only the handoff metadata should change.
    target
        .session_runtime(ks.account_id)
        .unwrap()
        .lock()
        .unwrap()
        .bind(
            &target,
            ks.account_id,
            id,
            [8; 16],
            session::device_lease::BindMode::Forced,
        )
        .unwrap();
    release_for_idle_wake(&state, &target, id);
    let proxy = observe_idle_wake(&worker, &state, &target);
    assert_eq!(
        door_admit(&state, id, offset, b"wake").unwrap_err()["error"],
        "lease_acquiring"
    );
    let lines = finish_door_wake(&state);
    assert_eq!(count_idle_wake_slab_gets(&proxy, &slabs), 0, "{lines:?}");
    assert!(
        lines
            .iter()
            .any(|line| line.contains("checked newest state")),
        "{lines:?}"
    );
    assert_eq!(
        door_admit(&state, id, offset, b"wake").unwrap()["durableOffset"],
        offset + 4
    );
}

#[test]
fn idle_wake_reads_a_foreign_head_whole_only_until_it_is_proven_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"idle-peer-write!";
    let Some((worker, path, state, target, params)) = session_fix_worker_with_bindings(
        id,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    ) else {
        return;
    };
    let foreign_ks = super::fold::fold_scale_worker::second_device(&worker, &state);
    let ks = state.enrollment().unwrap();
    let offset = publish_and_prune_writer_history(&worker, &state, &target, id);
    let receipt = state
        .store
        .as_ref()
        .unwrap()
        .session_history_receipt(id)
        .unwrap()
        .unwrap();
    release_for_idle_wake(&state, &target, id);

    let (foreign_path, foreign) = ceremony_test_state();
    foreign
        .keystore
        .as_ref()
        .unwrap()
        .store_recovered(&foreign_ks)
        .unwrap();
    let foreign_target = cloud::CloudTarget::new(target.base_url.clone(), target.jwt.clone(), None);
    foreign.session_register(&params).unwrap();
    session_fix_acquire(&foreign, &foreign_target, id);
    session_fix_pub(&foreign, id, engram_store::LeasePubOk::Ok);
    door_admit(&foreign, id, offset, b"bb").unwrap();
    session_idle_settle(&foreign, &foreign_target, id);
    release_for_idle_wake(&foreign, &foreign_target, id);
    let (cloud_blob, cloud_head) =
        read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
    assert_eq!(cloud_head.body.holder, foreign_ks.device_pseudonym);
    assert!(cloud_head.body.token_seq > receipt.token_seq);

    let foreign_head_path = format!("/o/{}", hex16(&cloud_blob.object_id));
    let slabs = idle_wake_slab_paths(&target, &ks, id);
    let proxy = observe_idle_wake(&worker, &state, &target);
    let wake = door_admit(&state, id, offset, b"cc");
    assert_eq!(wake.unwrap_err()["error"], "lease_acquiring");
    let lines = finish_door_wake(&state);
    let reads = proxy.take_requests();
    assert!(reads
        .iter()
        .any(|request| request.method == "GET" && request.path == foreign_head_path));
    assert!(reads
        .iter()
        .any(|request| request.method == "GET" && slabs.contains(&request.path)));
    assert_eq!(
        lines,
        [format!(
            "session {} checked whole history: receipt names a different cloud head",
            hex16(&id)
        )]
    );

    // Wakes and returns what the check said and how many slabs it read.
    let wake = |end: u64| {
        release_for_idle_wake(&state, &target, id);
        proxy.take_requests();
        let refusal = door_admit(&state, id, end, b"zz").unwrap_err();
        assert_eq!(refusal["error"], "lease_acquiring");
        let lines = finish_door_wake(&state);
        (lines, count_idle_wake_slab_gets(&proxy, &slabs))
    };
    let newest = vec![format!("session {} checked newest state", hex16(&id))];
    // Nobody has written here, so the head still has the other computer's
    // signature. The first check compared the history, imported its last
    // record and saved the proof, and from then on the history must not be
    // read again at every wake.
    assert_eq!(wake(offset + 2), (newest.clone(), 0));
    // This computer's own next head continues that proof.
    assert_eq!(
        door_admit(&state, id, offset + 2, b"cc").unwrap()["durableOffset"],
        offset + 4
    );
    session_idle_settle(&state, &target, id);
    assert_eq!(wake(offset + 4), (newest, 0));

    // Another write over there ends it: the history is read again.
    release_for_idle_wake(&state, &target, id);
    session_fix_acquire(&foreign, &foreign_target, id);
    session_fix_pub(&foreign, id, engram_store::LeasePubOk::Ok);
    door_admit(&foreign, id, offset + 4, b"dd").unwrap();
    session_idle_settle(&foreign, &foreign_target, id);
    release_for_idle_wake(&foreign, &foreign_target, id);
    let refusal = door_admit(&state, id, offset + 4, b"ee").unwrap_err();
    assert_eq!(refusal["error"], "lease_acquiring");
    assert_eq!(
        finish_door_wake(&state),
        [format!(
            "session {} checked whole history: receipt names a different cloud head",
            hex16(&id)
        )]
    );
    assert_eq!(
        door_admit(&state, id, offset + 6, b"ee").unwrap()["durableOffset"],
        offset + 8
    );
    close_state_and_remove_dir(foreign, &foreign_path);
    close_state_and_remove_dir(state, &path);
}

#[test]
fn idle_released_session_discards_in_background_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"idle-discard-v3!";
    let Some((worker, path, state, target, _)) = session_fix_worker_with_bindings(
        id,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    ) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    let payload = b"idle retired data";
    door_admit(&state, id, 0, payload).unwrap();
    session_idle_settle(&state, &target, id);
    release_for_idle_wake(&state, &target, id);
    let mut old_payload = None;
    restart_read_inventory(&target, &ks, id, |object, kind| {
        if kind == 2 {
            old_payload = Some(object);
        }
    });
    let old_payload = old_payload.expect("the idle head has a payload slab");
    let closure = || {
        let (db, _) =
            engram_worker_harness::open_account_do(worker.persist_dir(), ks.account_id).unwrap();
        super::fold::fold_scale_worker::stored_closure(&db, id)
    };
    assert!(closure().contains(&old_payload));
    let proxy = observe_idle_wake(&worker, &state, &target);
    proxy.take_requests();
    let reply = session_door::execute(
        &state,
        "reserved:mc",
        "session.discard",
        &json!({"sessionRef":hex16(&id)}),
    )
    .unwrap();
    assert_eq!(reply, json!({"floor":payload.len()}));
    assert!(
        proxy.take_requests().is_empty(),
        "the door must not reacquire synchronously"
    );
    assert!(store.session_discard_upload_pending(id).unwrap());
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        engram_store::LeaseState::Inactive
    );

    release_store_device_leases(&state);
    drop(state);
    let (path, restarted) = ceremony_test_state_at(path);
    restarted.settings.test_cloud_url(&proxy.url());
    let store = restarted.store.as_ref().unwrap();
    assert!(store.session_discard_upload_pending(id).unwrap());
    let scheduled_target = restarted.cloud_target(&json!({})).unwrap();
    let mut scheduler = SessionWriterScheduler::default();
    for _ in 0..8 {
        restarted.session_writer_scheduler_tick(&scheduled_target, &mut scheduler);
        if !session_trim_pending(store, id).unwrap() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    assert!(!session_trim_pending(store, id).unwrap());
    assert!(!closure().contains(&old_payload));
    let confirmed = store.session_confirmed_state(id).unwrap().unwrap();
    assert_eq!(confirmed.streams[0].floor, payload.len() as u64);
    drop(scheduled_target);
    close_state_and_remove_dir(restarted, &path);
}

#[test]
fn idle_wake_for_trim_walks_slabs_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"idle-trim-wake!!";
    let Some((worker, path, state, target, _)) = session_fix_worker_with_bindings(
        id,
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    ) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    publish_and_prune_writer_history(&worker, &state, &target, id);
    let floor = WRITER_INITIAL_HISTORY.len() as u64;
    store
        .declare_session_checkpoint(
            id,
            "reserved:mc",
            floor,
            floor + WRITER_RECORD_BYTES as u64,
            3,
        )
        .unwrap();
    assert!(store.session_history_receipt(id).unwrap().is_some());
    release_for_idle_wake(&state, &target, id);

    let slabs = idle_wake_slab_paths(&target, &ks, id);
    let proxy = observe_idle_wake(&worker, &state, &target);
    let trim = || {
        session_door::execute(
            &state,
            "reserved:mc",
            "session.trim",
            &json!({"sessionRef": hex16(&id), "floor": floor}),
        )
    };
    let wake = trim();
    assert_eq!(wake.unwrap_err()["error"], "lease_not_active");
    let lines = finish_door_wake(&state);
    assert!(count_idle_wake_slab_gets(&proxy, &slabs) > 0);
    assert!(
        lines
            .iter()
            .any(|line| line.contains("checked whole history:")),
        "{lines:?}"
    );
    assert_eq!(trim().unwrap()["requestedFloor"], floor);
    assert!(store.session_history_receipt(id).unwrap().is_none());
    close_state_and_remove_dir(state, &path);
}

#[test]
fn restart_recovery_walks_slabs_when_any_exact_head_condition_fails_real_worker() {
    use engram_store::{LeasePubOk, LeaseState};
    use engram_worker_harness::proxy::RecordingProxy;
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (index, cause) in ["different signer", "head ahead", "index digest", "forced"]
        .into_iter()
        .enumerate()
    {
        let id = [0x68 + index as u8; 16];
        let Some((worker, path, state, target, _)) = session_fix_worker(id) else {
            return;
        };
        let ks = state.enrollment().unwrap();
        let store = state.store.as_ref().unwrap();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, LeasePubOk::Ok);
        door_admit(&state, id, 0, b"the folded history").unwrap();
        state.drive_session_writer(&target, &ks, id, true).unwrap();
        let mut receipt = store
            .session_history_receipt(id)
            .unwrap()
            .expect("a confirmed own writer CAS creates a receipt");
        let union = store.session_protected_union(id).unwrap().unwrap();
        let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
        match cause {
            "different signer" => {
                // Everything else in the receipt is right, but it was made
                // for a head that another device signed.
                receipt.device = [0xc1; 16];
            }
            "head ahead" => {
                door_admit(&state, id, 18, b" with a new tail").unwrap();
                state.drive_session_writer(&target, &ks, id, false).unwrap();
                let advanced = target.session_status(ks.account_id, id).unwrap();
                assert_eq!(advanced["tokenSeq"].as_u64(), Some(receipt.token_seq + 1));
                // Model a process whose store still has the last confirmed
                // older head, but whose write-ahead log already has the new record.
                let roots: Vec<u8> = union.roots.into_iter().flatten().collect();
                db.execute("UPDATE session_protected_unions SET token_seq=?1,token_object_id=?2,roots=?3 WHERE session_ref=?4", rusqlite::params![i64::try_from(union.token_seq).unwrap(),union.token_object_id,roots,id]).unwrap();
            }
            "index digest" => {
                db.execute(
                    &format!(
                        "UPDATE {index} SET sha_chaining=zeroblob(32) WHERE session_ref=?1",
                        index = engram_store::test_history_tables().index
                    ),
                    [id],
                )
                .unwrap();
            }
            "forced" => {}
            _ => unreachable!(),
        }
        let mut row = store.get_lease_state(id).unwrap().unwrap();
        row.state = LeaseState::TakeoverVerify;
        store.put_lease_state(&row).unwrap();
        if cause == "forced" {
            db.execute("UPDATE lease_state SET forced=1 WHERE session_ref=?1", [id])
                .unwrap();
        }
        // Keep a stale receipt visible even on paths that normally delete
        // it, so the verification predicate itself has to reject it.
        db.execute(
            "INSERT OR REPLACE INTO session_verified_heads(session_ref,receipt) VALUES(?1,?2)",
            rusqlite::params![id, serde_json::to_vec(&receipt).unwrap()],
        )
        .unwrap();
        let mut slabs = Vec::new();
        restart_read_inventory(&target, &ks, id, |object, kind| {
            if kind == 2 {
                slabs.push(format!("/o/{}", hex16(&object)));
            }
        });
        assert!(!slabs.is_empty());
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
        observed.ensure_worker_token(&ks).unwrap();
        session::device_lease::alias_fixture(&observed, ks.account_id, ks.device_pseudonym);
        state
            .complete_recovery_verify(&observed, &ks, id, store)
            .unwrap();
        assert!(
            proxy
                .take_requests()
                .iter()
                .any(|r| r.method == "GET" && slabs.contains(&r.path)),
            "{cause} did not replay a slab"
        );
        assert_eq!(
            store.get_lease_state(id).unwrap().unwrap().state,
            LeaseState::Active
        );
        if cause == "head ahead" {
            assert_eq!(
                store
                    .session_history_receipt(id)
                    .unwrap()
                    .unwrap()
                    .token_seq,
                receipt.token_seq + 1,
                "verified replay must confirm the replacement receipt"
            );
        }
        drop(db);
        close_state_and_remove_dir(state, &path);
    }
}

fn restart_recovery_with_history(folds: usize, bytes: usize, limit: std::time::Duration) {
    use engram_store::{LeasePubOk, LeaseState};
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
    use std::time::{Duration, Instant};

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sessions = std::array::from_fn::<_, 12, _>(|index| [0x40 + index as u8; 16]);
    let Some((worker, path, state, target, mut params)) =
        session_worker_fixture_with_quota(sessions[0], Default::default(), 8_000_000_000)
    else {
        return;
    };
    let _clock = RecoveryClock;
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x12; 16]));
    let ks = state.enrollment().unwrap();
    let mut inventory = std::collections::HashMap::new();
    for (index, id) in sessions.into_iter().enumerate() {
        if index != 0 {
            params["sessionRef"] = json!(hex16(&id));
            state.session_register(&params).unwrap();
        }
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, LeasePubOk::Ok);
        let store = state.store.as_ref().unwrap();
        let mut random = index as u64 + 1;
        for fold in 0..folds {
            let stream = format!("runner:{fold}");
            let fold_bytes = (fold + 1) * bytes / folds - fold * bytes / folds;
            let mut offset = 0;
            while offset < fold_bytes {
                let len = (fold_bytes - offset).min(700_000);
                let mut payload = vec![b'x'; len];
                // Mix compressible transcript bytes and high-entropy blobs.
                // Leave quota for the fixture's superseded publications.
                for chunk in payload[..len / 4].chunks_mut(8) {
                    random ^= random << 13;
                    random ^= random >> 7;
                    random ^= random << 17;
                    chunk.copy_from_slice(&random.to_le_bytes()[..chunk.len()]);
                }
                store
                    .append_session_record(id, &stream, Some(offset as u64), len as u64, |at| {
                        session::records::encode(&session::records::Record {
                            stream: stream.clone(),
                            offset: at,
                            bytes: payload.clone(),
                        })
                    })
                    .unwrap();
                offset += len;
            }
            state.drive_session_writer(&target, &ks, id, true).unwrap();
        }
        let head = target.session_status(ks.account_id, id).unwrap();
        assert!(head["currentObjectId"].is_string(), "missing cloud history");
        restart_read_inventory(&target, &ks, id, |object, kind| {
            inventory.insert(format!("/o/{}", hex16(&object)), (index, kind));
        });
        door_admit(&state, id, 0, b"pending at restart").unwrap();
    }
    let old_term = state
        .store
        .as_ref()
        .unwrap()
        .get_lease_state(sessions[0])
        .unwrap()
        .unwrap()
        .classification_term
        .unwrap();
    let expiry = target.session_status(ks.account_id, sessions[0]).unwrap()["expiryDoMs"]
        .as_u64()
        .unwrap();
    release_store_device_leases(&state);
    drop(state);
    session::device_lease::TEST_INSTANCE_ID.set(None);
    let (path, restarted) = ceremony_test_state_at(path);
    let store = restarted.store.as_ref().unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    // Loopback otherwise makes serial cloud round trips almost free.
    let seen = Arc::new(std::sync::Mutex::new(std::collections::HashMap::<
        String,
        usize,
    >::new()));
    let observed_store = store.enrollment_scope().unwrap();
    let observe = Arc::clone(&seen);
    let observe_inventory = inventory.clone();
    proxy.set_fault(Some(Box::new(move |request| {
        let object_get = request.method == "GET" && request.path.starts_with("/o/");
        if object_get {
            if let Some(&(index, _)) = observe_inventory.get(&request.path) {
                if observed_store
                    .get_lease_state(sessions[index])
                    .unwrap()
                    .is_some_and(|row| row.state == LeaseState::TakeoverVerify)
                {
                    *observe
                        .lock()
                        .unwrap()
                        .entry(request.path.clone())
                        .or_default() += 1;
                }
            }
        }
        Some(ProxyFault::DelayResponse(Duration::from_millis(
            if object_get { 86 } else { 30 },
        )))
    })));
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt, None);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let started = Instant::now();
    let finished = std::thread::scope(|threads| {
        let monitor = threads.spawn(|| {
            let mut states = [(LeaseState::Active, Some(old_term)); 12];
            let mut activated = [None; 12];
            while started.elapsed() < limit && activated.iter().any(Option::is_none) {
                for (index, id) in sessions.into_iter().enumerate() {
                    let row = store.get_lease_state(id).unwrap().unwrap();
                    let observed = (row.state, row.classification_term);
                    if states[index] != observed {
                        states[index] = observed;
                        eprintln!(
                            "restart +{:.3}s session {}: {observed:?}",
                            started.elapsed().as_secs_f64(),
                            index + 1
                        );
                    }
                    if row.state == LeaseState::Active
                        && row.classification_term.is_some_and(|term| term > old_term)
                    {
                        activated[index].get_or_insert_with(|| started.elapsed());
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            activated
        });
        let mut scheduler = SessionWriterScheduler::default();
        let mut ticker = runtime.block_on(async { tokio::time::interval(SESSION_WRITER_INTERVAL) });
        while started.elapsed() < limit {
            let due = runtime.block_on(async {
                let retry = scheduler.next_retry_at();
                tokio::select! {
                    _ = ticker.tick() => true,
                    _ = async {
                        if let Some(deadline) = retry {
                            tokio::time::sleep_until(deadline).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => true,
                    _ = tokio::time::sleep_until((started + limit).into()) => false,
                }
            });
            if !due {
                break;
            }
            // Measure history recovery after the old grant lapses, without
            // spending the lease lifetime waiting on a wall clock.
            cloud::SESSION_TEST_NOW_MS.set(Some(expiry + started.elapsed().as_millis() as u64));
            restarted.session_writer_scheduler_tick(&observed, &mut scheduler);
            if store
                .lease_states()
                .unwrap()
                .iter()
                .filter(|row| {
                    row.state == LeaseState::Active
                        && row.classification_term.is_some_and(|term| term > old_term)
                })
                .count()
                == sessions.len()
            {
                break;
            }
        }
        monitor.join().unwrap()
    });
    let requests = proxy.take_requests();
    let mut seen = seen.lock().unwrap();
    let mut reads = [[(0, 0); 3]; 12];
    for request in &requests {
        if request.method != "GET" {
            continue;
        }
        if let Some(remaining) = seen.get_mut(&request.path).filter(|n| **n > 0) {
            *remaining -= 1;
            let (index, kind) = inventory[&request.path];
            reads[index][kind].0 += 1;
            reads[index][kind].1 += request.response_body_bytes.unwrap();
        }
    }
    for (index, counts) in reads.into_iter().enumerate() {
        eprintln!("restart session {} verification GETs/wire bytes: head+commit {:?}; indexes+archives {:?}; slabs {:?}", index+1, counts[0], counts[1], counts[2]);
    }
    assert!(!requests
        .iter()
        .any(|request| request.json_body.as_ref().is_some_and(|body| {
            body["force"] == true || body["operation"] == "v3.container_take"
        })));
    drop(proxy);
    close_state_and_remove_dir(restarted, &path);
    assert!(
        finished
            .iter()
            .all(|time| time.is_some_and(|time| time <= Duration::from_secs(30))),
        "each session must be Active on a new term within 30s of expiry; observed: {finished:?}"
    );
    assert!(
        reads.iter().all(|reads| reads[2].0 == 0),
        "an unchanged confirmed own head must not read slab payloads: {reads:?}"
    );
}

#[test]
fn restart_recovery_drains_siblings_before_their_wait_deadlines_real_worker() {
    use engram_store::LeaseState;
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let first = [0x71; 16];
    let second = [0x72; 16];
    let Some((_worker, path, state, target, mut params)) = session_fix_worker(first) else {
        return;
    };
    let _clock = RecoveryClock;
    let start = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(start));
    params["sessionRef"] = json!(hex16(&second));
    state.session_register(&params).unwrap();
    for id in [first, second] {
        session_fix_acquire(&state, &target, id);
        door_admit(&state, id, 0, b"not yet uploaded").unwrap();
    }
    let store = state.store.as_ref().unwrap();
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x73; 16]));
    cloud::SESSION_TEST_NOW_MS.set(Some(start + (LEASE_TTL_MS - 2_000)));
    let mut scheduler = SessionWriterScheduler::default();
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    assert_eq!(scheduler.retry_after[&second], start + LEASE_TTL_MS + 3_000);
    scheduler
        .retry_after
        .insert(first, start + LEASE_TTL_MS + 1);
    cloud::SESSION_TEST_NOW_MS.set(Some(start + LEASE_TTL_MS + 1));
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    for id in [first, second] {
        assert_eq!(
            store.get_lease_state(id).unwrap().unwrap().state,
            LeaseState::Active,
            "a waiting sibling should recover immediately once this process holds the device lease"
        );
    }
    close_state_and_remove_dir(state, &path);
}

#[test]
fn restart_recovery_never_takes_a_foreign_binding_real_worker() {
    use engram_store::LeaseState;
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"restart-foreign!";
    let Some((worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    let _clock = RecoveryClock;
    let start = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(start));
    session_fix_acquire(&state, &target, id);
    door_admit(&state, id, 0, b"unuploaded").unwrap();
    let store = state.store.as_ref().unwrap();
    let old = store.get_lease_state(id).unwrap().unwrap();

    let foreign = super::fold::fold_scale_worker::second_device(&worker, &state);
    cloud::SESSION_TEST_NOW_MS.set(Some(start + LEASE_TTL_MS + 1));
    let foreign_target = target
        .session_renewal_target(&foreign, Default::default())
        .unwrap();
    let mut foreign_transport = session::lease_driver::CloudLeaseTransport {
        target: foreign_target.clone(),
        account_id: foreign.account_id,
        session_ref: id,
        holder: foreign.device_pseudonym,
    };
    session::lease_driver::LeaseTransport::acquire(&mut foreign_transport, id, [0x77; 16], false)
        .unwrap();
    let before = foreign_target
        .session_status(foreign.account_id, id)
        .unwrap();
    assert_eq!(before["holder"], hex16(&foreign.device_pseudonym));
    assert_eq!(before["unexpired"], true);

    session::device_lease::TEST_INSTANCE_ID.set(Some([0xa3; 16]));
    let ks = state.enrollment().unwrap();
    let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    observed.ensure_worker_token(&ks).unwrap();
    for state_before in [
        LeaseState::Active,
        LeaseState::AcquireAmbiguous,
        LeaseState::TakeoverVerify,
    ] {
        let mut row = old.clone();
        row.state = state_before;
        row.acquire_id = (state_before == LeaseState::AcquireAmbiguous).then_some([0x99; 16]);
        store.put_lease_state(&row).unwrap();
        let mut scheduler = SessionWriterScheduler::default();
        state.session_writer_scheduler_tick(&observed, &mut scheduler);
        if state_before == LeaseState::TakeoverVerify {
            // A stopped import must leave verification so a later write can
            // request a normal takeover. Recovery never takes ownership back.
            row.state = LeaseState::LocalOnly;
            assert_eq!(
                store.lease_loss_cause(id).unwrap(),
                Some(engram_store::LeaseLossCause::ForeignHolder)
            );
        }
        assert_eq!(store.get_lease_state(id).unwrap(), Some(row));
        assert_eq!(scheduler.retry_after[&id], start + LEASE_TTL_MS + 30_001);
        let progress = state.session_progress_health.lock().unwrap();
        assert!(progress.held_elsewhere.contains(&id));
        assert!(!progress.renewal_errors.contains(&id));
        assert!(!progress.recovery_retries.contains_key(&id));
        drop(progress);
        assert!(!session::device_lease::admits(
            ks.account_id,
            ks.device_pseudonym,
            id
        ));
        let requests = proxy.take_requests();
        assert!(requests.iter().any(|r| r
            .json_body
            .as_ref()
            .is_some_and(|b| b["operation"] == "v3.container_read")));
        assert!(!requests
            .iter()
            .any(|r| r.json_body.as_ref().is_some_and(|b| {
                matches!(
                    b["operation"].as_str(),
                    Some("v3.container_bind" | "v3.container_take")
                )
            })));
    }
    let mut expired = old.clone();
    expired.state = LeaseState::LocalOnly;
    store.put_lease_state(&expired).unwrap();
    store
        .put_lease_loss_cause(id, Some(engram_store::LeaseLossCause::Expired))
        .unwrap();
    state
        .session_progress_health
        .lock()
        .unwrap()
        .held_elsewhere
        .remove(&id);
    assert!(state.session_backup_blocked());
    state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    assert_eq!(
        state.health_report().2["sessionBackupBlocked"],
        false,
        "recovery's foreign-holder refusal must suppress a stale local expiry warning"
    );
    assert_eq!(
        foreign_target.session_status(ks.account_id, id).unwrap(),
        before
    );
    close_state_and_remove_dir(state, &path);
}

#[test]
fn failed_restart_flush_retries_without_pending_wal() {
    check_restart_flush_retry(false);
}

#[test]
fn persistent_restart_flush_failure_backs_off_to_five_minutes() {
    check_restart_flush_retry(true);
}

fn check_restart_flush_retry(persistent_fault: bool) {
    use engram_store::{LeasePubOk, LeaseState};
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = if persistent_fault {
        *b"restart-backoff!"
    } else {
        *b"restart-flusherr"
    };
    let Some((worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    let _dir = session::TestDirectory(path.clone());
    let _clock = RecoveryClock;
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session::device_lease::TEST_INSTANCE_ID.set(Some([0xb1; 16]));
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, LeasePubOk::Ok);
    let old_term = state
        .store
        .as_ref()
        .unwrap()
        .get_lease_state(id)
        .unwrap()
        .unwrap()
        .classification_term;
    request_session_flush(&state, id).unwrap();
    release_store_device_leases(&state);
    drop(state);

    session::device_lease::TEST_INSTANCE_ID.set(Some([0xb2; 16]));
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    let (_, restarted) = ceremony_test_state_at(path);
    let state = Arc::new(restarted);
    let store = state.store.as_ref().unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt, None);
    proxy.set_fault(Some(Box::new({
        let state = Arc::clone(&state);
        move |request| {
            let reading_container = request
                .json_body
                .as_ref()
                .is_some_and(|body| body["operation"] == "v3.container_read");
            // Let lease verification succeed; fail only reads made by the writer pass.
            (reading_container
                && state
                    .session_progress_health
                    .lock()
                    .unwrap()
                    .uploading
                    .contains_key(&id))
            .then_some(ProxyFault::InternalError)
        }
    })));
    let tick = || state.session_writer_scheduler_tick(&observed, &mut Default::default());
    tick();
    assert!(proxy
        .take_requests()
        .iter()
        .any(|request| request.fault.is_some()));
    let row = store.get_lease_state(id).unwrap().unwrap();
    assert_eq!(row.state, LeaseState::Active);
    assert!(row.classification_term > old_term);
    let journal = read_fold_journal(store, id).unwrap();
    assert!(!journal.flush_backlog && !journal.replan_pending);
    assert_eq!(
        store.session_wal_watermark(id).unwrap(),
        journal.confirmed_last_seq
    );
    assert_eq!(
        store.writer_uploaded_through(id).unwrap().unwrap_or(0),
        journal.confirmed_last_seq
    );
    let upload_failed = || {
        state
            .session_progress_health
            .lock()
            .unwrap()
            .upload_errors
            .contains_key(&id)
    };
    assert!(upload_failed());
    let first_log = state
        .session_progress_health
        .lock()
        .unwrap()
        .upload_failure_logged_at[&id];

    if !persistent_fault {
        proxy.set_fault(None);
    }
    // Nothing requests another flush; even extra scheduler wakeups must
    // respect the persisted deadline, including after the cap is reached.
    let retry_delays: &[u64] = if persistent_fault {
        &[30_000, 60_000, 120_000, 240_000, 300_000, 300_000]
    } else {
        &[30_000]
    };
    let mut failed_at = started + LEASE_TTL_MS + 1_000;
    for (index, &delay) in retry_delays.iter().enumerate() {
        let last_attempt = read_fold_journal(store, id).unwrap().cycle_started_unix_ms;
        for early in [failed_at, failed_at + delay - 1] {
            cloud::SESSION_TEST_NOW_MS.set(Some(early));
            tick();
            assert_eq!(
                read_fold_journal(store, id).unwrap().cycle_started_unix_ms,
                last_attempt,
                "the writer retried before its {delay}ms deadline"
            );
            assert!(upload_failed());
            assert!(proxy
                .take_requests()
                .iter()
                .all(|request| request.fault.is_none()));
        }

        failed_at += delay;
        cloud::SESSION_TEST_NOW_MS.set(Some(failed_at));
        tick();
        assert!(
            read_fold_journal(store, id).unwrap().cycle_started_unix_ms > last_attempt,
            "the scheduler did not run the writer at its {delay}ms deadline"
        );
        assert_eq!(upload_failed(), persistent_fault);
        assert_eq!(
            proxy
                .take_requests()
                .iter()
                .any(|request| request.fault.is_some()),
            persistent_fault
        );
        let retry = read_fold_journal(store, id).unwrap().writer_retry;
        if persistent_fault {
            let retry = retry.expect("the next retry survives in the journal");
            assert_eq!(retry.consecutive_failures, index as u8 + 2);
            assert!(retry.force_fold, "the flush retry keeps its fold request");
        } else {
            assert!(retry.is_none(), "success clears the persisted retry");
        }
    }

    if !persistent_fault {
        let progress = state.session_progress_health.lock().unwrap();
        assert_eq!(progress.upload_failure_logged_at[&id], first_log);
    }
}

#[test]
fn writer_tick_sql_work_follows_actionable_sessions_not_settled_idle_rows() {
    use rusqlite::trace::TraceEvent;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, path, state, target, _)) = session_fix_worker([1; 16]) else {
        return;
    };
    let store = state.store.as_ref().unwrap();
    for id in (1..=20).map(|id| [id; 16]) {
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    }
    let mut scheduler = SessionWriterScheduler::default();
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    let measure = |run: &mut dyn FnMut()| {
        let counts = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
        let observed = Arc::clone(&counts);
        store
            .with_test_sql_trace(
                move |event| match event {
                    TraceEvent::Stmt(_, _) => {
                        observed[0].fetch_add(1, Ordering::Relaxed);
                    }
                    TraceEvent::Row(stmt)
                        if stmt.sql().contains("classification_cloud_durable") =>
                    {
                        observed[1].fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                },
                run,
            )
            .unwrap();
        (
            counts[0].load(Ordering::Relaxed),
            counts[1].load(Ordering::Relaxed),
        )
    };
    let mut writer_tick = || state.session_writer_scheduler_tick(&target, &mut scheduler);
    let active_only = measure(&mut writer_tick);
    let mut db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    let tx = db.transaction().unwrap();
    let journal = serde_json::to_vec(&FoldRecoveryJournal {
        idle_release_term: Some(1),
        ..Default::default()
    })
    .unwrap();
    for number in 1..=570u16 {
        let mut id = [0xaa; 16];
        id[..2].copy_from_slice(&number.to_le_bytes());
        tx.execute("INSERT INTO lease_state(session_ref,state,classification_term,updated_at) VALUES(?1,'inactive',1,0)", [id]).unwrap();
        tx.execute(
            "INSERT INTO writer_fold_state(session_ref,fold_recovery_journal) VALUES(?1,?2)",
            rusqlite::params![id, journal],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    let with_settled = measure(&mut writer_tick);
    let idle_renewal = measure(&mut || {
        assert!(matches!(
            state.session_renewal_tick_with_target(&mut None, || panic!(
                "idle renewal reached the cloud"
            )),
            session::renewal::Outcome::Idle
        ));
    });
    println!("(SQL statements, lease rows): writer {active_only:?} with 20 active, {with_settled:?} with 570 additional settled; idle renewal {idle_renewal:?}");
    assert!(
        active_only.0 > 20,
        "the counter did not see per-session work"
    );
    assert!(
        with_settled.0 <= active_only.0 + 5,
        "settled rows added per-row SQL"
    );
    assert_eq!(with_settled.1, active_only.1, "settled rows were decoded");
    assert_eq!(idle_renewal.1, 0, "idle renewal decoded lease rows");
    // One snapshot: its start and end, two statements that find the history
    // tables, one that looks for the table of older cloud copies, and the two
    // probes over all rows at once.
    assert!(idle_renewal.0 <= 7, "idle renewal did not use a bulk probe");
    drop(db);
    close_state_and_remove_dir(state, &path);
}

/// A cloud read that fails while takeover verification reads the head is
/// not evidence against the head: the lease stays in TakeoverVerify and a
/// later attempt verifies, with no operator repair.
#[test]
fn takeover_verification_retries_a_transient_head_read_failure_real_worker() {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"verify-transient";
    let Some((worker, path, state, target, params)) = session_fix_worker(marker) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    session_fix_acquire(&state, &target, marker);
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    door_admit(&state, marker, 0, b"aa").unwrap();
    session_idle_settle(&state, &target, marker);
    session_idle_age(&state, marker);
    {
        let lane = state.session_lane_for(marker);
        let _lane = lane.lock().unwrap();
        assert_eq!(
            state.release_idle_session(&target, &ks, marker).unwrap(),
            IdleSessionRelease::Released
        );
    }
    let mut driver = session::lease_driver::LeaseDriver::load(
        store,
        marker,
        session::lease_driver::CloudLeaseTransport {
            target: target.clone(),
            account_id: ks.account_id,
            session_ref: marker,
            holder: ks.device_pseudonym,
        },
    )
    .unwrap();
    driver.acquire(false).unwrap();
    assert_eq!(
        store.get_lease_state(marker).unwrap().unwrap().state,
        engram_store::LeaseState::TakeoverVerify
    );
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(
        proxy.url(),
        params["accountJwt"].as_str().unwrap().into(),
        None,
    );
    observed.ensure_worker_token(&ks).unwrap();
    session::device_lease::alias_fixture(&observed, ks.account_id, ks.device_pseudonym);
    // The liveness check reads the container under the verify lease lane;
    // the head read that follows does not. Fail only that first head read.
    let mut armed = true;
    proxy.set_fault(Some(Box::new(move |request| {
        let read = request
            .json_body
            .as_ref()
            .is_some_and(|b| b["operation"] == "v3.container_read");
        (read && session_door::VERIFY_LEASE_LANE.try_lock().is_ok() && std::mem::take(&mut armed))
            .then_some(ProxyFault::InternalError)
    })));
    assert!(state
        .complete_takeover_verify(&observed, &ks, marker)
        .is_err());
    assert!(
        proxy.take_requests().iter().any(|r| r.fault.is_some()),
        "the head read must actually fail"
    );
    assert_eq!(
        store.get_lease_state(marker).unwrap().unwrap().state,
        engram_store::LeaseState::TakeoverVerify,
        "a failed cloud read must not park the lease"
    );
    proxy.set_fault(None);
    state
        .complete_takeover_verify(&observed, &ks, marker)
        .unwrap();
    assert_eq!(
        store.get_lease_state(marker).unwrap().unwrap().state,
        engram_store::LeaseState::Active
    );
    drop(driver);
    close_state_and_remove_dir(state, &path);
}

/// An idle release whose cloud release and readback both fail leaves the row
/// in Handoff or Ambiguous with the same idle term. Each finished upload job
/// wakes the writer loop, so without a persisted backoff the loop retried the
/// release hundreds of times a second.
#[test]
fn a_failing_idle_release_waits_out_its_backoff_real_worker() {
    use engram_worker_harness::proxy::ProxyFault;
    use std::time::Duration;

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _clock = RecoveryClock;
    let id = [0x5a; 16];
    let Some((worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    door_admit(&state, id, 0, b"idle").unwrap();
    state.drive_session_writer(&target, &ks, id, true).unwrap();
    let store = state.store.as_ref().unwrap();
    // The state an interrupted idle release leaves behind.
    let mut row = store.get_lease_state(id).unwrap().unwrap();
    let term = row.classification_term;
    row.state = engram_store::LeaseState::Handoff;
    store.put_lease_state(&row).unwrap();
    {
        let _journal = FOLD_RECOVERY_LANE.lock().unwrap();
        let mut journal = read_fold_journal(store, id).unwrap();
        journal.idle_release_term = term;
        write_fold_journal(store, id, &journal).unwrap();
    }

    let proxy = observe_idle_wake(&worker, &state, &target);
    let reference = hex16(&id);
    let faulted = reference.clone();
    proxy.set_fault(Some(Box::new(move |request| {
        let body = request.json_body.as_ref()?;
        (body["session_ref"] == faulted).then_some(ProxyFault::InternalError)
    })));
    let session_reads = |proxy: &engram_worker_harness::proxy::RecordingProxy| {
        proxy
            .take_requests()
            .iter()
            .filter(|r| {
                r.json_body.as_ref().is_some_and(|b| {
                    b["session_ref"] == reference && b["operation"] == "v3.container_read"
                })
            })
            .count()
    };
    let state = Arc::new(state);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let scheduler = runtime.spawn(session_writer_scheduler_loop(Arc::clone(&state)));
    std::thread::sleep(Duration::from_secs(5));
    scheduler.abort();
    let _ = runtime.block_on(scheduler);
    runtime.shutdown_timeout(Duration::from_secs(5));
    let reads = session_reads(&proxy);
    let store = state.store.as_ref().unwrap();
    let retry = read_fold_journal(store, id)
        .unwrap()
        .idle_release_retry
        .expect("the failed release persists a backoff");
    assert!(
        (1..=3).contains(&reads),
        "the writer loop retried a failing idle release {reads} times in five seconds"
    );
    assert_eq!(retry.consecutive_failures as usize, reads);

    // A tick inside the backoff does not try again, even with the fault gone.
    proxy.set_fault(None);
    let scheduled = state.cloud_target(&json!({})).unwrap();
    let mut writer = SessionWriterScheduler::default();
    cloud::SESSION_TEST_NOW_MS.set(Some(retry.not_before_unix_ms - 1));
    state.session_writer_scheduler_tick(&scheduled, &mut writer);
    assert_eq!(session_reads(&proxy), 0, "the tick ignored the backoff");

    // Once it has passed, the release completes and clears the backoff.
    cloud::SESSION_TEST_NOW_MS.set(Some(retry.not_before_unix_ms));
    state.session_writer_scheduler_tick(&scheduled, &mut writer);
    assert_eq!(
        store.get_lease_state(id).unwrap().unwrap().state,
        engram_store::LeaseState::Inactive
    );
    assert!(read_fold_journal(store, id)
        .unwrap()
        .idle_release_retry
        .is_none());
    drop(scheduled);
    assert_eq!(
        state
            .session_background
            .verification
            .stop(Duration::from_secs(30)),
        0,
        "verification jobs must drain before store teardown"
    );
    assert_eq!(
        state
            .session_background
            .uploads
            .stop(Duration::from_secs(30)),
        0,
        "upload jobs must drain before store teardown"
    );
    drop(proxy);
    close_state_and_remove_dir(state, &path);
}

#[test]
fn idle_release_backoff_doubles_to_five_minutes_and_a_newer_lease_clears_it() {
    let mut retry = None;
    let mut delays = Vec::new();
    for _ in 0..6 {
        let next = WriterRetry::after_failure(retry, false, 1_000);
        delays.push(next.not_before_unix_ms - 1_000);
        retry = Some(next);
    }
    assert_eq!(delays, [30_000, 60_000, 120_000, 240_000, 300_000, 300_000]);
    assert_eq!(retry.unwrap().consecutive_failures, 6);

    let (path, state) = ceremony_test_state();
    let store = state.store.as_ref().unwrap();
    let id = [0x5b; 16];
    store
        .put_lease_state(&engram_store::LeaseRow {
            session_ref: id,
            state: engram_store::LeaseState::Active,
            classification_term: Some(2),
            classification_token_hash: None,
            classification_cloud_durable: None,
            pub_ok: engram_store::LeasePubOk::Ok,
            last_token_hash: None,
            acquire_id: None,
            ack_through_seq: 0,
            renewal_deadline_unix_ms: None,
        })
        .unwrap();
    let mut journal = read_fold_journal(store, id).unwrap();
    journal.idle_release_term = Some(1);
    journal.idle_release_retry = retry;
    write_fold_journal(store, id, &journal).unwrap();

    // The session holds a newer lease, so the failed release's backoff no
    // longer applies to anything.
    assert!(state.idle_session_release_candidate(id).unwrap().is_none());
    let journal = read_fold_journal(store, id).unwrap();
    assert!(journal.idle_release_term.is_none());
    assert!(journal.idle_release_retry.is_none());
    close_state_and_remove_dir(state, &path);
}

/// A retry time that was saved while the clock ran ahead can lie days in the
/// future once the clock is right again. New records must not wait for it.
#[test]
fn a_clock_that_was_put_back_does_not_stop_uploads_until_the_old_time() {
    use crate::session_runtime::scheduler::writer_ready;
    const DAY_MS: u64 = 24 * 60 * 60 * 1_000;
    let (path, state) = ceremony_test_state();
    let store = state.store.as_ref().unwrap();
    let id = [0x5c; 16];
    let now = 1_900_000_000_000;
    let save = |journal: FoldRecoveryJournal| write_fold_journal(store, id, &journal).unwrap();
    let ready = || writer_ready(store, id, now).is_some();

    let longest = WriterRetry {
        consecutive_failures: 6,
        ..WriterRetry::after_failure(None, false, now)
    };
    let longest = WriterRetry::after_failure(Some(longest), false, now);
    save(FoldRecoveryJournal {
        writer_retry: Some(longest),
        ..Default::default()
    });
    assert!(!ready(), "the longest real wait is kept");
    save(FoldRecoveryJournal {
        writer_retry: Some(WriterRetry {
            not_before_unix_ms: now + DAY_MS,
            ..longest
        }),
        ..Default::default()
    });
    assert!(ready());

    // The same for the time that the cloud asked for.
    save(FoldRecoveryJournal {
        replan_pending: true,
        ..Default::default()
    });
    store.put_writer_schedule(id, now + 300_000, 250).unwrap();
    assert!(!ready());
    store.put_writer_schedule(id, now + DAY_MS, 250).unwrap();
    assert!(ready());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// A session in TakeoverVerify after a completed acquisition, with no door
/// verification queued (the state restart recovery leaves once it rebinds a
/// lease), whose verification job then failed, must wait out the 30 s retry
/// deadline the job reported before it is verified again. The job's completion
/// wakes the writer loop at once, so without the wait a lasting failure retried
/// in a tight loop. The clock is pinned, so the second tick runs at the same
/// instant.
#[test]
fn a_failed_scheduled_verification_waits_for_its_retry_deadline_real_worker() {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"verify-retry-due";
    let Some((worker, path, state, target, params)) = session_fix_worker(marker) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    session_fix_acquire(&state, &target, marker);
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    door_admit(&state, marker, 0, b"aa").unwrap();
    session_idle_settle(&state, &target, marker);
    session_idle_age(&state, marker);
    {
        let lane = state.session_lane_for(marker);
        let _lane = lane.lock().unwrap();
        assert_eq!(
            state.release_idle_session(&target, &ks, marker).unwrap(),
            IdleSessionRelease::Released
        );
    }
    let mut driver = session::lease_driver::LeaseDriver::load(
        store,
        marker,
        session::lease_driver::CloudLeaseTransport {
            target: target.clone(),
            account_id: ks.account_id,
            session_ref: marker,
            holder: ks.device_pseudonym,
        },
    )
    .unwrap();
    driver.acquire(false).unwrap();
    drop(driver);
    assert_eq!(
        store.get_lease_state(marker).unwrap().unwrap().state,
        engram_store::LeaseState::TakeoverVerify
    );
    let _clock = RecoveryClock;
    let now = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(now));
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(
        proxy.url(),
        params["accountJwt"].as_str().unwrap().into(),
        None,
    );
    observed.ensure_worker_token(&ks).unwrap();
    session::device_lease::alias_fixture(&observed, ks.account_id, ks.device_pseudonym);
    // Fail the verification's head read (the first container read made
    // outside the verify lease lane), as a transient Worker error would.
    let mut armed = true;
    proxy.set_fault(Some(Box::new(move |request| {
        let read = request
            .json_body
            .as_ref()
            .is_some_and(|b| b["operation"] == "v3.container_read");
        (read && session_door::VERIFY_LEASE_LANE.try_lock().is_ok() && std::mem::take(&mut armed))
            .then_some(ProxyFault::InternalError)
    })));
    let mut scheduler = SessionWriterScheduler::default();
    state.session_writer_scheduler_tick(&observed, &mut scheduler);
    let first = proxy.take_requests();
    assert!(
        first.iter().any(|r| r.fault.is_some()),
        "the verification head read must fail"
    );
    assert_eq!(
        store.get_lease_state(marker).unwrap().unwrap().state,
        engram_store::LeaseState::TakeoverVerify
    );
    assert_eq!(
        scheduler.retry_after.get(&marker).copied(),
        Some(now + 30_000),
        "the failed job reports a 30 s retry deadline"
    );
    proxy.set_fault(None);
    // Same pinned clock: the deadline is still 30 s away. In the daemon this
    // tick is the one the failed job's own completion wakes.
    state.session_writer_scheduler_tick(&observed, &mut scheduler);
    let second = proxy.take_requests();
    let ops: Vec<String> = second
        .iter()
        .filter_map(|r| r.json_body.as_ref().map(|b| b["operation"].to_string()))
        .collect();
    let after = store.get_lease_state(marker).unwrap().unwrap().state;
    eprintln!(
        "second tick at +0 ms made {} requests {ops:?}; lease state {:?}",
        second.len(),
        after
    );
    assert_eq!(
        after,
        engram_store::LeaseState::TakeoverVerify,
        "verification ran again before its retry deadline: {ops:?}"
    );
    // Once the deadline passes, the next tick verifies the session.
    cloud::SESSION_TEST_NOW_MS.set(Some(now + 30_000));
    state.session_writer_scheduler_tick(&observed, &mut scheduler);
    assert_eq!(
        store.get_lease_state(marker).unwrap().unwrap().state,
        engram_store::LeaseState::Active,
        "the session verifies once its retry deadline has passed"
    );
    close_state_and_remove_dir(state, &path);
}

/// A hub session waiting for its source device keeps an already-due retry
/// deadline when a tick stops before it reaches the bind step. Without a
/// network the tick stops at the Worker token, so that deadline must not make
/// the writer loop wake every second; the regular tick is soon enough.
#[test]
fn an_offline_tick_does_not_wake_every_second_for_a_due_hub_retry_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"offline-hub-wait";
    let Some((_worker, path, state, target, _params)) = session_fix_worker(id) else {
        return;
    };
    // A live lease gives the tick work that needs a Worker token.
    session_fix_acquire(&state, &target, id);
    let waiting = [0x48; 16];
    let mut scheduler = SessionWriterScheduler::default();
    scheduler.set_hub_retry_delay(waiting, 1_000);
    scheduler
        .retry_after
        .insert(waiting, session_wait_now_ms().saturating_sub(1));
    // Nothing listens on the discard port, so minting a token fails.
    let offline = cloud::CloudTarget::new("http://127.0.0.1:9".into(), target.jwt.clone(), None);
    state.session_writer_scheduler_tick(&offline, &mut scheduler);
    let soonest =
        tokio::time::Instant::now() + SESSION_WRITER_INTERVAL - std::time::Duration::from_secs(1);
    assert!(
        scheduler.next_retry_at().is_none_or(|wake| wake >= soonest),
        "an offline tick asked for a wake before the regular tick: {:?}",
        scheduler
            .next_retry_at()
            .map(|wake| wake.saturating_duration_since(tokio::time::Instant::now()))
    );
    close_state_and_remove_dir(state, &path);
}

/// A session with a flush due is skipped when a door call (here an admit)
/// holds its upload lane as the writer tick reaches it. The admit's release
/// must wake the writer loop, so the flush runs then rather than at the next
/// periodic tick.
#[test]
fn a_due_flush_skipped_for_a_held_lane_runs_when_the_lane_is_released_real_worker() {
    use std::future::Future;
    fn take_wake() -> bool {
        let mut wake = std::pin::pin!(SESSION_WRITER_WAKE.notified());
        wake.as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            .is_ready()
    }
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = *b"held-lane-flush!";
    let Some((_worker, path, state, target, _params)) = session_fix_worker(id) else {
        return;
    };
    let store = state.store.as_ref().unwrap();
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    door_admit(&state, id, 0, b"due").unwrap();
    request_session_flush(&state, id).unwrap();
    let mut scheduler = SessionWriterScheduler::default();
    let lane = state.session_lane_for(id);
    {
        let admit = lane.lock().unwrap();
        while take_wake() {}
        state.session_writer_scheduler_tick(&target, &mut scheduler);
        assert!(
            read_fold_journal(store, id).unwrap().flush_requested,
            "the tick cannot run the flush while the admit holds the lane"
        );
        while take_wake() {}
        drop(admit);
    }
    assert!(take_wake(), "releasing the lane must wake the writer loop");
    state.session_writer_scheduler_tick(&target, &mut scheduler);
    assert!(!read_fold_journal(store, id).unwrap().flush_requested);
    assert_eq!(
        store.writer_uploaded_through(id).unwrap(),
        Some(store.session_wal_watermark(id).unwrap())
    );
    close_state_and_remove_dir(state, &path);
}
