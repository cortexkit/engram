use crate::test_support::*;
use crate::*;

pub(super) struct RecoveryClock;

impl Drop for RecoveryClock {
    fn drop(&mut self) {
        cloud::SESSION_TEST_NOW_MS.set(None);
        session::device_lease::TEST_INSTANCE_ID.set(None);
    }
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
        cloud::SESSION_TEST_NOW_MS.set(Some(started + 59_000));
        state.session_writer_scheduler_tick(&target, &mut scheduler);
        let progress = state.session_progress_health.lock().unwrap();
        assert!(progress.previous_lease_waits.contains(&id));
        assert!(!progress.renewal_errors.contains(&id));
        drop(progress);
        let (_, reason, _) = state.health_report();
        assert!(
            reason.contains("waiting for the previous lease to expire"),
            "{reason}"
        );
        assert!(!session::device_lease::admits(
            ks.account_id,
            ks.device_pseudonym,
            id
        ));
        assert_eq!(scheduler.retry_after[&id], started + 64_000);
        cloud::SESSION_TEST_NOW_MS.set(Some(scheduler.retry_after[&id]));
    } else {
        cloud::SESSION_TEST_NOW_MS.set(Some(started + 60_001));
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
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn restart_recovery_active_real_worker() {
    recover_previous_instance(engram_store::LeaseState::Active, true);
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
    cloud::SESSION_TEST_NOW_MS.set(Some(start + 60_001));
    let foreign_target = target.session_renewal_target(&foreign).unwrap();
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
        assert_eq!(store.get_lease_state(id).unwrap(), Some(row));
        assert_eq!(scheduler.retry_after[&id], start + 90_001);
        assert!(state
            .session_progress_health
            .lock()
            .unwrap()
            .renewal_errors
            .contains(&id));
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
    assert_eq!(
        foreign_target.session_status(ks.account_id, id).unwrap(),
        before
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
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
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
