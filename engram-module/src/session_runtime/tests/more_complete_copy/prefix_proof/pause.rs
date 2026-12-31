use super::*;

fn set_pause(store: &engram_store::EngramStore, account: [u8; 16], paused: bool) {
    store
        .with_backup_app_write(account, |write| {
            if paused {
                write.put_pause(engram_store::BackupPause {
                    started_at_ms: backup_app::now_ms(),
                    until_at_ms: None,
                })?;
            } else {
                write.clear_pause()?;
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn a_pause_after_saving_the_intent_does_not_hold_admission_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"note-pause-start");
    rig.on_both(&mut second);
    rig.wipes(&second.state);
    rig.makes_a_short_copy(&second);
    rig.switch(&mut second);
    let store = rig.store().clone();
    let account = rig.ks().account_id;
    let id = rig.id;
    crate::session_runtime::container_replacement::AFTER_REPLACEMENT_INTENT.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            assert!(store
                .session_replacement_intent(id)
                .unwrap()
                .is_some_and(|intent| !intent.started));
            set_pause(&store, account, true);
        }));
    });
    let sent = rig.requests(|| rig.bound());
    assert!(sent.iter().any(replacement::is_replace));
    assert!(!sent.iter().any(|r| operation(r) == Some("v3.session_cas")));
    assert_eq!(
        rig.state.upload_gate().hold(account),
        Some(UploadHold::Paused)
    );
    door_admit(&rig.state, rig.id, (OLD * LEN) as u64, &said(OLD, OLD + 1)).unwrap();
    rig.assert_whole(OLD + 1);
    set_pause(rig.store(), account, false);
    rig.settle();
    rig.ticks_until(|| rig.replacement_intent().is_none());
    assert_eq!(rig.signed_floor(), 0);
    second.close();
    rig.close();
}

fn receiver_waits_for_uploads(id: [u8; 16], pause: bool) {
    let (mut rig, mut second) = computers!(id);
    rig.on_both(&mut second);
    rig.wipes(&second.state);
    let floor = rig.makes_a_short_copy(&second);
    let end = OLD + 2;
    rig.goes_on(OLD, end);
    rig.released();
    let short = rig.container().unwrap().head;
    rig.switch(&mut second);
    let account = rig.ks().account_id;
    if pause {
        set_pause(rig.store(), account, true);
    } else {
        rig.limit(rig.used());
    }
    staged_return::staged_receive(&rig, 0);
    let held_requests = rig.requests(|| {
        for _ in 0..8 {
            rig.tick();
            if rig
                .store()
                .deferred_receiver_replacement(rig.id)
                .unwrap()
                .is_some()
            {
                break;
            }
        }
    });
    assert!(!held_requests.iter().any(replacement::is_replace));
    assert!(rig.replacement_intent().is_none());
    assert_eq!(
        rig.store().deferred_receiver_replacement(rig.id).unwrap(),
        short.token_object_id.map(|id| id.0)
    );
    assert_eq!(rig.signed_floor(), floor);
    door_admit(&rig.state, rig.id, (end * LEN) as u64, &said(end, end + 1)).unwrap();
    rig.assert_whole(end + 1);

    if pause {
        set_pause(rig.store(), account, false);
    } else {
        rig.limit(1_000_000_000);
        cloud::SESSION_TEST_NOW_MS.set(Some(session_wall_now_ms() + 180_000));
    }
    let resumed = rig.requests(|| {
        for _ in 0..8 {
            rig.tick();
        }
        assert!(rig
            .store()
            .deferred_receiver_replacement(rig.id)
            .unwrap()
            .is_none());
        rig.settle();
        rig.ticks_until(|| rig.replacement_intent().is_none());
    });
    assert_eq!(
        resumed
            .iter()
            .filter(|r| replacement::is_replace(r))
            .count(),
        1
    );
    assert!(!resumed
        .iter()
        .any(|r| operation(r) == Some("v3.container_release")));
    assert_eq!(rig.signed_floor(), 0);
    rig.assert_whole(end + 1);
    second.close();
    rig.close();
}

#[test]
fn a_receiver_admits_during_pause_and_resumes_its_comparison_once_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    receiver_waits_for_uploads(*b"note-move-paused", true);
}

#[test]
fn a_receiver_admits_without_cloud_room_and_retries_when_it_fits_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    receiver_waits_for_uploads(*b"note-move-noroom", false);
}
