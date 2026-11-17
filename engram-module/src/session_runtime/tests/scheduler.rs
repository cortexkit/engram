use crate::test_support::*;
use crate::*;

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
