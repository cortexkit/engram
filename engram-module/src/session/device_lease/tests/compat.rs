use super::*;

#[test]
fn daemon_lease_round_trips_real_worker() {
    let (ttl, cadence) = match std::env::var("ENGRAM_DEVICE_LEASE_COMPAT").as_deref() {
        Ok("older-worker") => (60_000, 20_000),
        Ok("older-daemon") => (300_000, 20_000),
        Err(std::env::VarError::NotPresent) => (300_000, 120_000),
        other => panic!("unknown device lease compatibility scenario: {other:?}"),
    };
    let session = *b"lease-wir-compat";
    with_bound_session(session, |state, target, clock| {
        let account = state.enrollment().unwrap().account_id;
        let runtime = target.session_runtime(account).unwrap();
        let mut lease = runtime.lock().unwrap();
        let original = read(target, account, session).unwrap().1.unwrap();
        assert_eq!(original.holder_lease_expires_at, clock.0.wall_ms + ttl);
        assert_eq!(lease.next_renewal(), Duration::from_millis(cadence));

        clock.set(cadence - 1, cadence - 1, cadence - 1);
        lease.renew(target, account).unwrap();
        let early = read(target, account, session).unwrap().1.unwrap();
        assert_eq!(
            early.holder_lease_expires_at,
            original.holder_lease_expires_at
        );

        clock.set(cadence, cadence, cadence);
        lease.renew(target, account).unwrap();
        let renewed = read(target, account, session).unwrap().1.unwrap();
        assert_eq!(
            renewed.holder_lease_expires_at,
            original.holder_lease_expires_at + cadence
        );
        assert_eq!(renewed.holder_term, original.holder_term);
        assert_eq!(renewed.bind_gen, original.bind_gen);
    });
}

#[test]
fn daemon_takeover_waits_for_crashed_devices_full_grant_real_worker() {
    use crate::session_runtime::tests::fold::fold_scale_worker::second_device;
    use crate::test_support::{kdf, session_fix_acquire, session_fix_worker, SESSION_FIX_TESTS};
    let _kdf_slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let session = *b"lease-mixed-macs";
    let Some((worker, path, state, target, _)) = session_fix_worker(session) else {
        return;
    };
    let _path = crate::session::TestDirectory(path);
    let clock = Clock::start();
    session_fix_acquire(&state, &target, session);
    let other = second_device(&worker, &state);
    let account = other.account_id;
    let successor = target
        .session_renewal_target(&other, Default::default())
        .unwrap();
    // The first holder sends nothing more after the bind, as on a crash.
    let first = read(&successor, account, session).unwrap().1.unwrap();
    assert_eq!(first.holder_lease_expires_at, clock.0.wall_ms + 300_000);

    let runtime = successor.session_runtime(account).unwrap();
    let mut lease = runtime.lock().unwrap();
    let mut bind = || lease.bind(&successor, account, session, [0x93; 16], BindMode::Ordinary);
    for offset in [60_000, 299_999] {
        clock.set(offset, offset, offset);
        let refused = bind();
        assert!(
            matches!(refused, Err(CloudError::Rejected(409, ref body)) if body.contains("taken_over")),
            "{refused:?}"
        );
        let still_first = read(&successor, account, session).unwrap().1.unwrap();
        assert_eq!(still_first.holder_device, first.holder_device);
        assert_eq!(still_first.bind_gen, first.bind_gen);
    }
    clock.set(300_000, 300_000, 300_000);
    bind().unwrap();
    let taken = read(&successor, account, session).unwrap().1.unwrap();
    assert_eq!(taken.holder_device.0, other.device_pseudonym);
    assert_eq!(taken.bind_gen, first.bind_gen + 1);
}
