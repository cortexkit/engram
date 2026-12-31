use super::*;

fn is_note_read(request: &ProxiedRequest) -> bool {
    operation(request) == Some("v3.container_read")
        && request
            .json_body
            .as_ref()
            .is_some_and(|body| body["with_note"] == true)
}

fn is_noted_cas(request: &ProxiedRequest) -> bool {
    operation(request) == Some("v3.session_cas")
        && request
            .json_body
            .as_ref()
            .is_some_and(|body| body["note"].is_string())
}

fn no_note_answer(staged: bool, fault: ProxyFault, id: [u8; 16]) {
    let (mut rig, mut second) = computers!(id);
    rig.on_both(&mut second);
    rig.wipes(&second.state);
    let floor = rig.makes_a_short_copy(&second);
    let end = if staged { OLD + 2 } else { OLD };
    if staged {
        rig.goes_on(OLD, end);
        rig.released();
    }
    let short = rig.container().unwrap().head;
    let note = lookup_note(&rig);
    assert!(note.is_string());
    rig.switch(&mut second);
    if staged {
        staged_return::staged_receive(&rig, 0);
    }

    let seen = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    rig.proxy.set_fault(Some(Box::new({
        let seen = seen.clone();
        move |request| {
            is_note_read(request).then(|| {
                seen.store(true, std::sync::atomic::Ordering::Release);
                fault
            })
        }
    })));
    let sent = rig.requests(|| {
        for _ in 0..8 {
            rig.tick();
            if seen.load(std::sync::atomic::Ordering::Acquire) {
                break;
            }
            if !staged {
                rig.asks_to_write();
            }
        }
    });
    assert!(
        sent.iter().any(is_note_read),
        "no opt-in read in {:?}; lease: {:?}",
        sent.iter()
            .map(|r| operation(r).unwrap_or(&r.method))
            .collect::<Vec<_>>(),
        rig.lease()
    );
    assert!(!sent.iter().any(replacement::is_replace));
    assert!(!sent.iter().any(is_noted_cas));
    assert!(rig.replacement_intent().is_none());
    assert_eq!(held_aside(&rig), 0);
    if staged {
        assert_eq!(
            rig.store().session_old_container_status(rig.id).unwrap(),
            Some(false)
        );
    } else {
        let refused =
            door_admit(&rig.state, rig.id, (end * LEN) as u64, &said(end, end + 1)).unwrap_err();
        assert_eq!(refused["error"], "lease_acquiring", "{refused}");
    }
    assert!(rig
        .store()
        .session_prefix_note(rig.id, short.token_object_id.unwrap().0)
        .unwrap()
        .is_none());
    rig.proxy.set_fault(None);
    assert_eq!(rig.container().unwrap().head, short);
    assert_eq!(lookup_note(&rig), note);
    assert_eq!(rig.floor(), 0);

    let recovered = rig.requests(|| {
        if staged {
            for _ in 0..8 {
                rig.tick();
            }
        } else {
            rig.bound();
        }
        rig.goes_on(end, end + 1);
    });
    assert!(recovered.iter().any(replacement::is_replace));
    assert_eq!(
        (rig.floor(), rig.signed_floor()),
        (0, 0),
        "previous floor was {floor}"
    );
    rig.assert_whole(end + 1);
    second.close();
    rig.close();
}

#[test]
fn takeover_with_no_note_answer_retries_without_holding_payload_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    no_note_answer(false, ProxyFault::DropResponse, *b"note-take-drop--");
    no_note_answer(false, ProxyFault::Status(503), *b"note-take-503---");
}

#[test]
fn hub_receiver_with_no_note_answer_retries_without_losing_proof_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    no_note_answer(true, ProxyFault::DropResponse, *b"note-move-drop--");
    no_note_answer(true, ProxyFault::Status(503), *b"note-move-503---");
}

#[test]
fn rollback_to_a_worker_without_notes_keeps_writing_and_proof_resumes_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"note-worker-roll");
    rig.on_both(&mut second);
    rig.wipes(&second.state);
    let floor = rig.makes_a_short_copy(&second);
    rig.bound();
    assert!(lookup_note(&rig).is_string());

    rig.proxy.set_fault(Some(Box::new(|r| {
        (is_note_read(r) || is_noted_cas(r)).then_some(ProxyFault::UnknownMember)
    })));
    let first = rig.requests(|| rig.goes_on(OLD, OLD + 1));
    assert_eq!(first.iter().filter(|r| is_note_read(r)).count(), 1);
    let mut attempted = first
        .iter()
        .find(|r| is_noted_cas(r))
        .unwrap()
        .json_body
        .clone()
        .unwrap();
    attempted.as_object_mut().unwrap().remove("note");
    assert!(
        first
            .iter()
            .any(|r| r.json_body.as_ref() == Some(&attempted)),
        "only the optional note should change"
    );
    let second_legacy = rig.requests(|| rig.goes_on(OLD + 1, OLD + 2));
    assert!(!second_legacy.iter().any(is_note_read));
    assert!(!second_legacy.iter().any(is_noted_cas));
    assert_eq!(rig.signed_floor(), floor);

    rig.proxy.set_fault(None);
    assert!(lookup_note(&rig).is_null());
    session::device_lease::worker_features::age_answers(std::time::Duration::from_secs(
        6 * 60 * 60 + 1,
    ));
    let upgraded = rig.requests(|| rig.goes_on(OLD + 2, OLD + 3));
    assert!(upgraded.iter().any(is_noted_cas));
    assert!(lookup_note(&rig).is_string());
    rig.released();
    rig.switch(&mut second);
    rig.bound();
    rig.assert_whole(OLD + 3);
    second.close();
    rig.close();
}
