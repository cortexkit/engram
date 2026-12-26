//! Session lease renewal after the Worker refuses a token mint. A refusal that
//! describes the Worker's state of the moment, or a control head that moved
//! since this computer last synced, must not stop renewal for the rest of the
//! process's life.

use crate::test_support::*;
use crate::*;
use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

fn mint(request: &engram_worker_harness::proxy::ProxiedRequest) -> bool {
    request.method == "POST" && request.path.ends_with("/auth")
}

/// A busy session with a live lease, and a target that reaches the same
/// Worker through a recording proxy and holds no worker token yet, so the
/// first renewal tick has to mint through the proxy.
fn busy_lease_behind_proxy(
    marker: [u8; 16],
) -> Option<(
    engram_worker_harness::WorkerHarness,
    std::path::PathBuf,
    EngramState,
    cloud::CloudTarget,
    RecordingProxy,
    cloud::CloudTarget,
)> {
    let (worker, path, state, target, _) = session_fix_worker(marker)?;
    let ks = state.enrollment().unwrap();
    session_fix_acquire(&state, &target, marker);
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    door_admit(&state, marker, 0, b"pending upload").unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    session::device_lease::alias_fixture(&observed, ks.account_id, ks.device_pseudonym);
    Some((worker, path, state, target, proxy, observed))
}

#[test]
fn renewal_defers_while_a_door_mint_is_in_flight_real_worker() {
    use std::{sync::mpsc, time::Duration};

    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, path, state, _target, proxy, _observed)) =
        busy_lease_behind_proxy(*b"renew-door-mint!")
    else {
        return;
    };
    let ks = state.enrollment().unwrap();
    state.settings.test_cloud_url(&proxy.url());

    let (held_tx, held) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let mut release_rx = Some(release_rx);
    proxy.hold_responses(Box::new(move |request| {
        if !mint(request) {
            return None;
        }
        let release_rx = release_rx.take()?;
        let held_tx = held_tx.clone();
        Some(Box::new(move || {
            let _ = held_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(15));
        }))
    }));

    std::thread::scope(|scope| {
        let door = scope.spawn(|| state.session_door_cloud_target(&ks));
        held.recv_timeout(Duration::from_secs(10)).unwrap();
        let (outcome_tx, outcome) = mpsc::channel();
        let state = &state;
        scope.spawn(move || {
            let _ = outcome_tx.send(state.session_scheduler_tick(&mut None));
        });
        let while_held = outcome.recv_timeout(Duration::from_secs(5));
        release.send(()).unwrap();
        assert!(door.join().unwrap().is_some());
        assert!(
            matches!(while_held, Ok(session::renewal::Outcome::RetrySetup)),
            "renewal must return RetrySetup before the door's mint reply is released"
        );
    });

    assert!(matches!(
        state.session_scheduler_tick(&mut None),
        session::renewal::Outcome::Scheduled { .. }
    ));
    assert_eq!(
        proxy
            .take_requests()
            .iter()
            .filter(|request| mint(request))
            .count(),
        1
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn renewal_retries_after_a_server_side_mint_failure_real_worker() {
    for (status, marker) in [
        (500, *b"renew-mint-500!!"),
        (503, *b"renew-mint-503!!"),
        (429, *b"renew-mint-429!!"),
        (408, *b"renew-mint-408!!"),
    ] {
        let _kdf = kdf();
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((_worker, path, state, _target, proxy, observed)) =
            busy_lease_behind_proxy(marker)
        else {
            return;
        };
        let mut failed = false;
        proxy.set_fault(Some(Box::new(move |request| {
            (mint(request) && !std::mem::replace(&mut failed, true))
                .then_some(ProxyFault::Status(status))
        })));
        let mut refused = None;
        let first = state.session_renewal_tick_with_target(&mut refused, || Some(observed.clone()));
        assert!(
            matches!(first, session::renewal::Outcome::RetrySetup),
            "a {status} mint answer is a retry, not a refusal"
        );
        let second =
            state.session_renewal_tick_with_target(&mut refused, || Some(observed.clone()));
        assert!(
            matches!(second, session::renewal::Outcome::Scheduled { .. }),
            "the tick after a {status} mint answer must mint again and renew"
        );
        let mints = proxy.take_requests().into_iter().filter(mint).count();
        assert_eq!(
            mints, 2,
            "one failed and one successful mint after {status}"
        );
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn renewal_syncs_and_renews_after_another_append_moves_the_head_real_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"renew-stale-head";
    let Some((worker, path, state, target, proxy, observed)) = busy_lease_behind_proxy(marker)
    else {
        return;
    };
    let ks = state.enrollment().unwrap();
    // Append a record without this computer syncing after it, as another
    // computer's change to the account would.
    let lifecycle = cloud::CloudTarget::new(worker.base_url(), target.jwt.clone(), None);
    lifecycle.ensure_worker_token(&ks).unwrap();
    lifecycle
        .retention_set(ks.account_id, ks.device_seed, 6, None)
        .unwrap();
    let stale_head = ks.control_head;

    let outcome = state.session_renewal_tick_with_target(&mut None, || Some(observed.clone()));
    assert!(
        matches!(outcome, session::renewal::Outcome::Scheduled { .. }),
        "renewal must sync past the moved head and renew in the same tick"
    );
    assert_ne!(state.enrollment().unwrap().control_head, stale_head);
    let requests = proxy.take_requests();
    assert!(
        requests
            .iter()
            .any(|request| request.method == "POST" && request.path.ends_with("/sync")),
        "the stale-head refusal was not followed by a sync"
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// The Worker's membership refusal does not change on resend, so renewal
/// waits for the enrollment to change instead of asking again every tick.
#[test]
fn renewal_still_stops_after_device_not_enrolled() {
    let _kdf = kdf();
    let (path, state) = ceremony_test_state();
    enroll_local_only(&state);
    let session_ref = [0x78; 16];
    activate_session_lease(&state, session_ref);
    door_admit(&state, session_ref, 0, b"pending upload").unwrap();
    let (url, requests) = health_double(vec![
        (403, r#"{"code":"device_not_enrolled"}"#.into()),
        (500, String::new()),
        (500, String::new()),
    ]);
    state.settings.test_cloud_url(&url);
    mark_cloud_enrollment(&state);
    let ks = state.enrollment().unwrap();
    session::device_lease::bind_fixture(
        &cloud::CloudTarget::new(url, "fixture".into(), None),
        ks.account_id,
        ks.device_pseudonym,
        session_ref,
    );
    let mut refused = None;
    for _ in 0..3 {
        assert!(matches!(
            state.session_scheduler_tick(&mut refused),
            session::renewal::Outcome::Refused
        ));
    }
    assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
