use super::*;

const MINUTE: u64 = 60 * 1_000;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
const SECOND: (&str, &str) = (
    "836086ad6a1e16b78352ad7296d2aab",
    "01KPN6DWE00000000000000002",
);

fn check_at(home: &Home, now: u64, list: Option<ComputerList>) {
    backup_app::with_test_clock(now, || with_test_reply(VAULT, || home.check(list))).unwrap();
}

fn removed_rows(registrations: &[(&str, &str)]) -> ComputerList {
    let rows: Vec<_> = registrations.iter().map(|(fingerprint, enrollment_id)| {
        json!({"fingerprint":fingerprint,"enrollment_id":enrollment_id})
    }).collect();
    serde_json::from_value(json!({
        "self":{"machine_id":"11111111111111111111111111111111","fingerprint":"local-fingerprint"},
        "computers":[], "removed":rows,
    }))
    .unwrap()
}

fn check_count(proxy: &RecordingProxy) -> usize {
    let calls = proxy.take_requests();
    assert!(
        !calls.is_empty(),
        "the Worker was not asked to check the history"
    );
    calls
        .iter()
        .filter(|request| request.method == "POST" && request.path.ends_with("/sync"))
        .count()
}

#[test]
fn ten_quiet_rounds_make_no_worker_requests() {
    let _slot = kdf();
    let Some(backup) = Backup::new([0xcc; 16]) else {
        return;
    };
    backup.proxy.take_requests();
    let now = backup_app::now_ms();
    for tick in 0..10 {
        check_at(&backup.a, now + tick * 5 * MINUTE, Some(account(false)));
        assert!(
            backup.proxy.take_requests().is_empty(),
            "quiet round {tick} called the Worker"
        );
    }
    let row = backup
        .a
        .list()
        .into_iter()
        .find(|row| row["computer"] == hex16(&backup.lost.id()))
        .unwrap();
    assert_eq!(
        row["leavesWithAccount"], true,
        "the local pairing answer is still used"
    );
}

#[test]
fn an_old_removal_costs_one_check_and_a_new_row_still_acts_on_round_eleven() {
    let _slot = kdf();
    let Some(mut backup) = Backup::new([0xcd; 16]) else {
        return;
    };
    backup.publish_as(
        &backup.b,
        "Desk",
        Registration::from_parts(SECOND.0, SECOND.1),
    );
    with_test_reply(VAULT, || backup.a.check(Some(account(true)))).unwrap();
    assert_eq!(backup.counts(), (1, 1));
    backup.restart_a();
    backup.proxy.take_requests();
    let now = backup_app::now_ms();
    check_at(&backup.a, now, Some(account(true)));
    assert_eq!(check_count(&backup.proxy), 1);
    for tick in 1..10 {
        check_at(&backup.a, now + tick * 5 * MINUTE, Some(account(true)));
        assert!(
            backup.proxy.take_requests().is_empty(),
            "decided round {tick} called the Worker"
        );
    }
    let second = backup.b.id();
    let list = removed_rows(&[(FP, ID), SECOND]);
    check_at(&backup.a, now + 50 * MINUTE, Some(list));
    assert!(backup.proxy.take_requests().iter().any(is_removal));
    let current = backup.a.ks();
    assert!(!current.roster_devices.iter().any(|(_, id)| *id == second));
    assert_eq!(current.verified_key_epoch, Some(2));
}

#[test]
fn missing_metadata_is_rechecked_after_a_held_head_change_or_a_day() {
    let _slot = kdf();
    for (marker, move_head) in [(0xce, true), (0xcf, false)] {
        let Some(backup) = Backup::without_registration([marker; 16]) else {
            return;
        };
        let now = backup_app::now_ms();
        backup.proxy.take_requests();
        check_at(&backup.a, now, Some(account(true)));
        assert_eq!(check_count(&backup.proxy), 1);
        let head = backup.a.ks().control_head;
        backup.publish_registration(ID);

        // The metadata alone doesn't advance the signed history. Hold the
        // test clock just short of the deadline to prove this look is quiet.
        check_at(&backup.a, now + DAY - 1, Some(account(true)));
        assert!(backup.proxy.take_requests().is_empty());
        let due = if move_head {
            let joining = Home::new(&backup.worker.base_url());
            device_names::join(
                &backup.a.state,
                &joining.state,
                &backup.worker,
                backup.account,
                "New desk",
            );
            backup.a.state.check_membership();
            assert_ne!(backup.a.ks().control_head, head);
            backup.proxy.take_requests();
            now + DAY - 1
        } else {
            assert_eq!(backup.a.ks().control_head, head);
            now + DAY
        };
        check_at(&backup.a, due, Some(account(true)));
        assert!(backup.proxy.take_requests().iter().any(is_removal));
        assert_eq!(backup.counts(), (1, 1));
    }
}

#[test]
fn ambiguity_costs_at_most_one_check_an_hour_at_the_same_head() {
    let _slot = kdf();
    let Some(backup) = Backup::new([0xd0; 16]) else {
        return;
    };
    backup.publish_as(&backup.b, "Desk", Registration::from_parts(FP, ID));
    backup.proxy.take_requests();
    let now = backup_app::now_ms();
    check_at(&backup.a, now, Some(account(true)));
    assert_eq!(check_count(&backup.proxy), 1);
    for tick in 1..12 {
        check_at(&backup.a, now + tick * 5 * MINUTE, Some(account(true)));
        assert!(backup.proxy.take_requests().is_empty());
    }
    check_at(&backup.a, now + HOUR - 1, None);
    assert!(backup
        .a
        .state
        .health_report()
        .1
        .contains(account_removal::AMBIGUOUS_SENTENCE));
    assert!(backup.proxy.take_requests().is_empty());
    check_at(&backup.a, now + HOUR, Some(account(true)));
    assert_eq!(check_count(&backup.proxy), 1);
    check_at(&backup.a, now + HOUR + MINUTE, Some(account(false)));
    assert!(!backup
        .a
        .state
        .health_report()
        .1
        .contains(account_removal::AMBIGUOUS_SENTENCE));
    assert!(backup.proxy.take_requests().is_empty());
}

#[test]
fn ambiguity_for_one_registration_does_not_stop_an_independent_removal() {
    let _slot = kdf();
    let Some(backup) = Backup::new([0xd1; 16]) else {
        return;
    };
    backup.publish_as(&backup.b, "Desk", Registration::from_parts(FP, ID));
    let other = Home::new(&backup.worker.base_url());
    device_names::join(
        &backup.a.state,
        &other.state,
        &backup.worker,
        backup.account,
        "Second laptop",
    );
    backup.publish_as(
        &other,
        "Second laptop",
        Registration::from_parts(SECOND.0, SECOND.1),
    );
    check_at(
        &backup.a,
        backup_app::now_ms(),
        Some(removed_rows(&[(FP, ID), SECOND])),
    );
    assert_eq!(backup.counts(), (1, 1));
    let own = backup.a.ks();
    assert!(!own.roster_devices.iter().any(|(_, id)| *id == other.id()));
    for home in [&backup.b, &backup.lost] {
        assert!(own.roster_devices.iter().any(|(_, id)| *id == home.id()));
    }
    assert!(backup
        .a
        .state
        .health_report()
        .1
        .contains(account_removal::AMBIGUOUS_SENTENCE));
}

#[test]
fn a_failed_decision_does_not_hide_the_removal_next_round() {
    let _slot = kdf();
    let Some(backup) = Backup::new([0xd2; 16]) else {
        return;
    };
    backup.proxy.set_fault(Some(Box::new(|request| {
        is_removal(request).then_some(ProxyFault::DropRequest)
    })));
    let now = backup_app::now_ms();
    assert!(
        backup_app::with_test_clock(now, || with_test_reply(VAULT, || backup
            .a
            .check(Some(account(true)))))
        .is_err()
    );
    assert!(backup
        .proxy
        .take_requests()
        .iter()
        .any(|request| request.fault == Some(ProxyFault::DropRequest)));
    assert_eq!(backup.counts(), (0, 0));
    backup.proxy.set_fault(None);
    check_at(&backup.a, now + 5 * MINUTE, Some(account(true)));
    assert!(backup.proxy.take_requests().iter().any(is_removal));
    assert_eq!(backup.counts(), (1, 1));
}

#[test]
fn an_unlanded_receipt_with_no_signal_rechecks_after_a_day_not_every_round() {
    let _slot = kdf();
    let Some(backup) = Backup::new([0xd3; 16]) else {
        return;
    };
    backup.proxy.set_fault(Some(Box::new(|request| {
        is_removal(request).then_some(ProxyFault::DropRequest)
    })));
    let now = backup_app::now_ms();
    assert!(backup_app::with_test_clock(now, || backup.a.check(Some(account(true)))).is_err());
    assert!(backup.a.ks().persisted().has_unchecked_account_removal());
    backup.proxy.set_fault(None);
    backup.proxy.take_requests();
    for next in [now + 5 * MINUTE, now + HOUR, now + DAY - 1] {
        check_at(&backup.a, next, Some(account(false)));
        assert!(backup.proxy.take_requests().is_empty());
    }
    check_at(&backup.a, now + DAY, Some(account(false)));
    assert_eq!(check_count(&backup.proxy), 1);
    assert_eq!(backup.counts(), (0, 0));
    assert!(backup.a.ks().persisted().has_unchecked_account_removal());
}
