use super::*;
use std::collections::BTreeSet;

const MINUTE: u64 = 60_000;

fn tick_at(rig: &Rig, scheduler: &mut SessionWriterScheduler, now: u64) {
    cloud::SESSION_TEST_NOW_MS.set(Some(now));
    rig.state
        .session_writer_scheduler_tick(&rig.target, scheduler);
}

/// Leave the token, and at least one referenced object, readable.
fn interrupt_walk(rig: &Rig, fault: ProxyFault, once: bool) {
    interrupt_walk_at(rig, 3, fault, once);
}

/// Every retry of the object that is read in place `nth` gets the same fault
/// until the proxy rule is removed.
fn interrupt_walk_at(rig: &Rig, nth: usize, fault: ProxyFault, once: bool) {
    let mut objects = BTreeSet::new();
    let mut blocked = None;
    rig.proxy.set_fault(Some(Box::new(move |request| {
        if request.method != "GET" || !request.path.starts_with("/o/") {
            return None;
        }
        if blocked.as_ref() == Some(&request.path) {
            return (!once).then_some(fault);
        }
        if blocked.is_none() && objects.insert(request.path.clone()) && objects.len() == nth {
            blocked = Some(request.path.clone());
            return Some(fault);
        }
        None
    })));
}

#[test]
fn an_unanswered_replacement_readback_waits_instead_of_uploading_again_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    let now = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(now));
    let (mut rig, mut second) = computers!(*b"repl-no-answer--");
    prepare(&mut rig, &mut second);
    rig.bound();
    rig.settle();
    let intent = rig.replacement_intent().unwrap();
    let head = rig.container().unwrap().head;
    let mut scheduler = SessionWriterScheduler::default();
    for (after, fault) in [
        (0, ProxyFault::DropResponse),
        (MINUTE, ProxyFault::Status(503)),
    ] {
        interrupt_walk(&rig, fault, false);
        let sent = rig.requests(|| tick_at(&rig, &mut scheduler, now + after));
        assert!(
            sent.iter()
                .any(|request| request.path.starts_with("/o/") && request.fault == Some(fault)),
            "{sent:?}"
        );
        assert_eq!(rig.replacement_intent(), Some(intent.clone()));
        assert_eq!(rig.container().unwrap().head, head);
        assert!(!sent.iter().any(is_replace));
        assert!(!sent.iter().any(|request| request.method == "PUT"));
        assert!(!rig.state.health_report().1.contains("read-back"));
    }
    cloud::SESSION_TEST_NOW_MS.set(Some(now + 10 * MINUTE));
    assert!(rig.state.health_report().1.contains("answer a read-back"));
    rig.proxy.set_fault(None);
    let sent = rig.requests(|| tick_at(&rig, &mut scheduler, now + 2 * MINUTE));
    assert!(!sent.iter().any(is_replacement_read), "{sent:?}");
    assert_eq!(rig.replacement_intent(), Some(intent));
    // One spurious 404 is not a verdict. The second GET can read this object.
    interrupt_walk(&rig, ProxyFault::Status(404), true);
    let sent = rig.requests(|| tick_at(&rig, &mut scheduler, now + 3 * MINUTE));
    let missing = sent
        .iter()
        .find(|request| request.fault == Some(ProxyFault::Status(404)))
        .unwrap();
    assert!(sent
        .iter()
        .any(|request| request.path == missing.path && request.fault.is_none()));
    assert!(!sent.iter().any(is_replace));
    assert!(!sent.iter().any(|request| request.method == "PUT"));
    assert_eq!(rig.replacement_intent(), None);
    assert_eq!(rig.container().unwrap().head, head);
    rig.proxy.set_fault(None);
    second.close();
    rig.close();
}

#[test]
fn an_unanswered_read_of_any_object_keeps_the_replacement_open_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    let now = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(now));
    let (mut rig, mut second) = computers!(*b"repl-any-object-");
    prepare(&mut rig, &mut second);
    rig.bound();
    rig.settle();
    let intent = rig.replacement_intent().unwrap();
    let head = rig.container().unwrap().head;
    let mut scheduler = SessionWriterScheduler::default();
    let fault = ProxyFault::Status(503);
    let mut interrupted = 0;
    for tick in 0.. {
        assert!(tick < 60, "stopped after {interrupted} objects");
        interrupt_walk_at(&rig, interrupted + 1, fault, false);
        // Half a minute is the shortest time between two looks.
        let at = now + tick * 31_000;
        let sent = rig.requests(|| tick_at(&rig, &mut scheduler, at));
        if sent.iter().any(|request| request.fault == Some(fault)) {
            assert_eq!(rig.replacement_intent(), Some(intent.clone()), "{sent:?}");
            interrupted += 1;
            // The pause between two looks has its own test.
            let mut health = rig.state.session_progress_health.lock().unwrap();
            health.replacement_readback_retries.clear();
        } else if rig.replacement_intent().is_none() {
            break;
        }
    }
    // The token, its commit, the history's index and the records themselves.
    assert!(interrupted >= 4, "only {interrupted} objects were read");
    assert_eq!(rig.container().unwrap().head, head);
    rig.proxy.set_fault(None);
    second.close();
    rig.close();
}

#[test]
fn an_idle_replacement_reads_at_most_four_times_an_hour_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    let now = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(now));
    let (mut rig, mut second) = computers!(*b"repl-poll-count-");
    prepare(&mut rig, &mut second);
    rig.proxy.set_fault(Some(Box::new(|request| {
        (operation(request) == Some("v3.session_claim_batch")).then_some(ProxyFault::Status(507))
    })));
    rig.bound();
    rig.pause(true);
    let mut scheduler = SessionWriterScheduler::default();
    let assert_four_polls = |scheduler: &mut SessionWriterScheduler, first_minute| {
        let sent = rig.requests(|| {
            for minute in first_minute..first_minute + 60 {
                tick_at(&rig, scheduler, now + minute * MINUTE);
            }
        });
        let count = sent
            .iter()
            .filter(|request| is_replacement_read(request))
            .count();
        assert_eq!(count, 4, "{sent:?}");
    };
    assert_four_polls(&mut scheduler, 0);
    let intent = rig.replacement_intent().unwrap();
    let mut waiting = intent.clone();
    waiting.failure = Some("different record".into());
    waiting.retry_at_ms = now + 180 * MINUTE;
    assert!(rig
        .store()
        .update_session_replacement(rig.id, &intent, &waiting, false)
        .unwrap());
    assert_four_polls(&mut scheduler, 60);
    assert!(rig.replacement_intent().unwrap().started);
    assert_eq!(rig.door("session.offsets", json!({}))["cloudOffset"], 0);
    rig.pause(false);
    rig.proxy.set_fault(None);
    second.close();
    rig.close();
}

#[test]
fn unenroll_abandons_an_unsent_replacement_and_local_discard_prunes_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"repl-unenroll---");
    prepare(&mut rig, &mut second);
    rig.proxy.set_fault(Some(Box::new(|request| {
        is_replace(request).then_some(ProxyFault::DropRequest)
    })));
    rig.ticks_until(|| {
        rig.replacement_intent()
            .is_some_and(|intent| !intent.started)
    });
    assert_eq!(rig.lease(), None);
    rig.proxy.set_fault(None);
    // Closing the state can't find the cached lease once the enrollment is
    // gone, and Windows deletes no folder with an open file.
    test_support::release_store_device_leases(&rig.state);
    // The erasure of the cloud account is already known locally; the
    // management operation still has to clear the enrollment and its rows.
    rig.state
        .keystore
        .as_ref()
        .unwrap()
        .mark_cloud_purged()
        .unwrap();
    assert_eq!(
        dispatch_management_op(
            &rig.state,
            UNENROLL_OP,
            &json!({"confirmPhrase":"delete my local engram enrollment"})
        )
        .unwrap()["unenrolled"],
        true
    );
    assert_eq!(rig.replacement_intent(), None);
    assert_eq!(rows(&rig), (OLD as u64, OLD as u64));
    rig.admit(OLD * LEN, &said(OLD, OLD + 1));
    assert_eq!(
        rig.door("session.trim", json!({"floor":LEN}))["error"],
        "cloud_backup_off"
    );
    assert_eq!(
        rig.door("session.discard", json!({}))["floor"],
        (OLD + 1) * LEN
    );
    while rig
        .store()
        .prune_session_discard_batch(rig.id, "reserved:mc")
        .unwrap()
    {}
    assert_eq!(rows(&rig), (0, 0));
    second.close();
    rig.close();
}

#[test]
fn a_wipe_elsewhere_abandons_an_empty_started_replacement_and_allows_trim_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"repl-remote-wipe");
    prepare(&mut rig, &mut second);
    rig.proxy.set_fault(Some(Box::new(|request| {
        (operation(request) == Some("v3.session_claim_batch")).then_some(ProxyFault::Status(507))
    })));
    rig.bound();
    assert!(rig
        .replacement_intent()
        .is_some_and(|intent| intent.started));
    assert_eq!(rig.container().unwrap().head.seq, 0);
    rig.proxy.set_fault(None);
    rig.switch(&mut second);
    rig.wipes(&second.state);
    rig.switch(&mut second);
    rig.ticks_until(|| rig.replacement_intent().is_none());
    rig.assert_whole(OLD);
    trim_after_first_copy(&rig);
    second.close();
    rig.close();
}

#[test]
fn replaced_enrollment_forgets_readback_proof_and_writes_a_fresh_copy_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"repl-new-account");
    prepare(&mut rig, &mut second);
    rig.proxy.set_fault(Some(Box::new(|request| {
        (operation(request) == Some(FINISH)).then_some(ProxyFault::DropRequest)
    })));
    rig.bound();
    rig.settle();
    rig.ticks_until(|| {
        rig.replacement_intent()
            .is_some_and(|intent| intent.finish.is_some())
    });
    rig.proxy.set_fault(None);
    rig.enter_other_account(&mut second, true);
    assert_eq!(rig.replacement_intent(), None);
    assert_eq!(rig.container(), None);
    rig.assert_whole(OLD);
    let sent = rig.requests(|| trim_after_first_copy(&rig));
    assert!(!sent
        .iter()
        .any(|request| is_replace(request) || operation(request) == Some(FINISH)));
    second.close();
    rig.close();
}

fn trim_after_first_copy(rig: &Rig) {
    rig.bound();
    rig.settle();
    assert_eq!(
        rig.door("session.offsets", json!({}))["cloudOffset"],
        OLD * LEN
    );
    assert_eq!(
        rig.door("session.checkpoint", json!({"start":LEN, "end":OLD * LEN}))["error"],
        Value::Null
    );
    let trim = rig.door("session.trim", json!({"floor":LEN}));
    assert_eq!(trim["requestedFloor"], LEN, "{trim}");
    rig.settle();
    assert_eq!(rig.floor(), 1);
}
