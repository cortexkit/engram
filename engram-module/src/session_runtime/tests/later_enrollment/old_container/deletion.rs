use super::*;
use engram_worker_harness::proxy::{ProxiedRequest, ProxyFault, RecordingProxy};
use serde_json::Value;

const READ: &str = "v3.container_read";
const BIND: &str = "v3.container_bind";
const REMOVE: &str = "v3.container_discard";
const SIX_HOURS: u64 = 6 * 60 * 60 * 1_000;

fn discard(state: &EngramState, session: [u8; 16], end: usize) {
    assert_eq!(
        session_door::execute(
            state,
            A,
            "session.discard",
            &json!({"sessionRef":hex16(&session)}),
        )
        .unwrap(),
        json!({"floor":end})
    );
}

fn local_status(state: &EngramState, session: [u8; 16]) -> Value {
    session_door::execute(
        state,
        A,
        "session.status",
        &json!({"sessionRef":hex16(&session)}),
    )
    .unwrap()
}

fn assert_isolation_display(state: &EngramState, id: [u8; 16], older: Option<bool>) {
    let door = local_status(state, id);
    // The ordinary door still reports this computer for a discarded stream,
    // whose stored end remains. There is no longer an isolation warning.
    assert_eq!(door["place"], "this_computer");
    assert_eq!(door["olderCopyInBackup"].as_bool(), older);
    assert_eq!(door["cloudBackup"].as_bool(), older.map(|_| false));
    let status = state
        .session_status(&json!({"sessionRef":hex16(&id)}))
        .unwrap();
    assert_eq!(status["sessions"][0]["olderCopyInBackup"].as_bool(), older);
    assert_eq!(
        status["sessions"][0]["cloudBackup"].as_bool(),
        older.map(|_| false)
    );
    assert_eq!(
        state
            .session_backup_status()
            .not_backed_up
            .get(&id)
            .copied(),
        older
    );
}

fn seed_saved_copy(state: &EngramState, path: &Path, target: &cloud::CloudTarget, id: [u8; 16]) {
    let keys = state.enrollment().unwrap();
    target.ensure_worker_token(&keys).unwrap();
    session_fix_acquire(state, target, id);
    session_fix_pub(state, id, engram_store::LeasePubOk::Ok);
    admit(state, id, A, 0, b"agrees").unwrap();
    state
        .drive_session_writer(target, &keys, id, false)
        .unwrap();
    release(state, target, id);
    staged_accept(state, path, [0x88; 16], id, &[b"agrees"]);
}

fn saved_copy(state: &EngramState, path: &Path, target: &cloud::CloudTarget, id: [u8; 16]) {
    seed_saved_copy(state, path, target, id);
    let keys = state.enrollment().unwrap();
    discard(state, id, 6);
    let notes = state
        .store
        .as_ref()
        .unwrap()
        .pending_old_container_deletions(keys.account_id)
        .unwrap();
    let cloud = session::device_lease::read(target, keys.account_id, id)
        .unwrap()
        .1
        .unwrap();
    assert_eq!(notes.len(), 1);
    assert!(notes[0].saved_head.is_some());
    assert_eq!(notes[0].saved_head, cloud.head.token_object_id.map(|x| x.0));
    assert_isolation_display(state, id, Some(true));
}

#[test]
fn staged_old_container_deletion_respects_a_new_head_from_the_same_device() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0x9a; 16];
    let (worker, path, state, direct, cloud_params) =
        held_fixture(3, id).expect("isolated Worker required");
    saved_copy(&state, &path, &direct, id);
    let keys = state.enrollment().unwrap();
    let saved = state
        .store
        .as_ref()
        .unwrap()
        .pending_old_container_deletions(keys.account_id)
        .unwrap()
        .pop()
        .unwrap();

    let (copy_path, copy) = ceremony_test_state();
    admit(&copy, id, A, 0, b"agrees").unwrap();
    install_enrollment(&copy, &keys);
    session_fix_acquire(&copy, &direct, id);
    session_fix_pub(&copy, id, engram_store::LeasePubOk::Ok);
    admit(&copy, id, A, 6, b" newer").unwrap();
    copy.drive_session_writer(&direct, &keys, id, false)
        .unwrap();
    release(&copy, &direct, id);
    let before = session::device_lease::read(&direct, keys.account_id, id)
        .unwrap()
        .1
        .unwrap();
    assert_eq!(before.holder_device.0, keys.device_pseudonym);
    assert!(before.released);
    assert_ne!(
        before.head.token_object_id.map(|head| head.0),
        saved.saved_head
    );

    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), direct.jwt.clone(), None);
    state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    let requests = proxy.take_requests();
    assert!(ops(&requests).contains(&READ), "{requests:?}");
    assert!(
        !ops(&requests).iter().any(|op| matches!(*op, BIND | REMOVE)),
        "{requests:?}"
    );
    let after = session::device_lease::read(&direct, keys.account_id, id)
        .unwrap()
        .1
        .unwrap();
    assert_eq!(after.head, before.head);
    assert_eq!(after.bind_gen, before.bind_gen);
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .pending_old_container_deletions(keys.account_id)
            .unwrap(),
        vec![saved]
    );
    assert_isolation_display(&state, id, Some(true));
    copy.settings.test_cloud_url(&worker.base_url());
    assert_eq!(
        copy.session_read(&cloud_params).unwrap()["records"],
        json!([
            {"stream":A,"offset":0,"walBytes":hex_bytes(b"agrees")},
            {"stream":A,"offset":6,"walBytes":hex_bytes(b" newer")},
        ])
    );
    close_state_and_remove_dir(copy, &copy_path);
    close_state_and_remove_dir(state, &path);
}

fn ops(requests: &[ProxiedRequest]) -> Vec<&str> {
    requests.iter().filter_map(session_operation).collect()
}

#[test]
fn staged_old_container_deletion_retries_on_start_and_after_six_hours() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _clock = super::super::super::scheduler::RecoveryClock;
    let id = [0x8b; 16];
    let Some((worker, path, state, direct, _)) = held_fixture(3, id) else {
        return;
    };
    saved_copy(&state, &path, &direct, id);
    let ks = state.enrollment().unwrap();
    let (now, before) = session::device_lease::read(&direct, ks.account_id, id).unwrap();
    assert!(before.unwrap().released);
    drop(state);

    let (_, state) = ceremony_test_state_at(path.clone());
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    state.settings.test_cloud_url(&proxy.url());
    let observed = cloud::CloudTarget::new(proxy.url(), direct.jwt.clone(), None);
    proxy.set_fault(Some(Box::new(|r| {
        (session_operation(r) == Some(REMOVE)).then_some(ProxyFault::UnknownOperation)
    })));
    let mut scheduler = SessionWriterScheduler::default();
    let started = std::time::Instant::now();
    let mut tick = |at| {
        cloud::SESSION_TEST_NOW_MS.set(Some(at));
        session::device_lease::TEST_ADMISSION_CLOCK.set(Some((
            at,
            started + std::time::Duration::from_millis(at - now),
        )));
        state.session_writer_scheduler_tick(&observed, &mut scheduler);
        proxy.take_requests()
    };
    let first = tick(now);
    let operations = ops(&first);
    let read = operations.iter().position(|op| *op == READ).unwrap();
    let bind = operations.iter().position(|op| *op == BIND).unwrap();
    let remove = operations.iter().position(|op| *op == REMOVE).unwrap();
    assert!(read < bind && bind < remove, "{operations:?}");
    assert!(
        !first
            .iter()
            .any(|r| r.method == "PUT" || r.path.starts_with("/o/")),
        "{first:?}"
    );
    assert!(!operations.iter().any(|op| matches!(
        *op,
        "v3.container_take" | "v3.container_release" | "v3.session_cas"
    )));
    assert_isolation_display(&state, id, Some(true));
    assert!(!ops(&tick(now + SIX_HOURS - 1)).contains(&READ));
    proxy.set_fault(None);
    assert!(ops(&tick(now + SIX_HOURS)).contains(&REMOVE));
    assert_isolation_display(&state, id, None);
    assert_eq!(
        state
            .session_status(&json!({"sessionRef":hex16(&id)}))
            .unwrap()["sessions"],
        json!([])
    );
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .get_lease_state(id)
        .unwrap()
        .is_none());
    // The following tick can notice the absent head, but cannot create a new copy.
    let next = tick(now + SIX_HOURS + 1);
    assert!(!ops(&next)
        .iter()
        .any(|op| matches!(*op, BIND | "v3.container_take")));
    assert!(session::device_lease::read(&direct, ks.account_id, id)
        .unwrap()
        .1
        .is_none());

    admit(&state, id, B, 0, b"other live stream").unwrap();
    assert_isolation_display(&state, id, Some(false));
    proxy.set_fault(Some(Box::new(|r| {
        (session_operation(r) == Some(BIND)).then_some(ProxyFault::Status(409))
    })));
    assert!(ops(&tick(now + SIX_HOURS + 2)).contains(&BIND));
    // Confirming absence does not suppress status for the live sibling.
    assert_isolation_display(&state, id, Some(false));
    proxy.set_fault(None);
    assert!(ops(&tick(now + SIX_HOURS + 30_003)).contains(&BIND));
    assert!(!state
        .store
        .as_ref()
        .unwrap()
        .session_has_old_container(id)
        .unwrap());
    assert_isolation_display(&state, id, None);
    session::device_lease::TEST_ADMISSION_CLOCK.set(None);
    close_state_and_remove_dir(state, &path);
}

fn pause_reply(
    proxy: &RecordingProxy,
    op: &'static str,
) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (arrived, wait_for_reply) = std::sync::mpsc::channel();
    let (resume, wait_for_resume) = std::sync::mpsc::channel();
    let mut pause = Some((arrived, wait_for_resume));
    proxy.hold_responses(Box::new(move |r| {
        if session_operation(r) != Some(op) {
            return None;
        }
        let (arrived, wait_for_resume) = pause.take()?;
        Some(Box::new(move || {
            arrived.send(()).unwrap();
            wait_for_resume
                .recv_timeout(std::time::Duration::from_secs(30))
                .unwrap();
        }))
    }));
    (wait_for_reply, resume)
}

#[test]
fn staged_old_container_deletion_drops_delayed_confirmation_after_another_discard() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0x8c; 16];
    let Some((worker, path, state, direct, _)) = held_fixture(3, id) else {
        return;
    };
    saved_copy(&state, &path, &direct, id);
    let account = state.enrollment().unwrap().account_id;
    let store = state.store.as_ref().unwrap();
    let first = store
        .pending_old_container_deletions(account)
        .unwrap()
        .remove(0);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), direct.jwt.clone(), None);
    let (arrived, resume) = pause_reply(&proxy, REMOVE);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default())
        });
        arrived
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        assert!(session::device_lease::read(&direct, account, id)
            .unwrap()
            .1
            .is_none());
        admit(&state, id, A, 6, b"new").unwrap();
        discard(&state, id, 9);
        resume.send(()).unwrap();
    });
    let second = store
        .pending_old_container_deletions(account)
        .unwrap()
        .remove(0);
    assert!(second.number > first.number);
    assert_eq!(second.saved_head, first.saved_head);
    assert_eq!(local_status(&state, id)["olderCopyInBackup"], true);
    assert_eq!(
        ops(&proxy.take_requests())
            .iter()
            .filter(|op| **op == REMOVE)
            .count(),
        1
    );
    drop(state);

    let (_, state) = ceremony_test_state_at(path.clone());
    let store = state.store.as_ref().unwrap();
    assert_eq!(
        store.pending_old_container_deletions(account).unwrap(),
        vec![second]
    );
    proxy.set_fault(None);
    state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    let requests = proxy.take_requests();
    assert!(ops(&requests).contains(&READ));
    assert!(!ops(&requests).iter().any(|op| matches!(*op, BIND | REMOVE)));
    assert!(store
        .pending_old_container_deletions(account)
        .unwrap()
        .is_empty());
    assert!(store.get_lease_state(id).unwrap().is_none());
    close_state_and_remove_dir(state, &path);
}

#[test]
fn staged_old_container_deletion_respects_an_unchanged_head_taken_and_released_by_a_peer() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0x8d; 16];
    let Some((worker, path, state, direct, cloud_params)) = held_fixture(3, id) else {
        return;
    };
    let (peer_path, peer) = ceremony_test_state();
    let keys = fold_scale_worker::second_device(&worker, &state);
    install_enrollment(&peer, &keys);
    saved_copy(&state, &path, &direct, id);
    let peer_target = cloud::CloudTarget::new(worker.base_url(), direct.jwt.clone(), None);
    peer_target.ensure_worker_token(&keys).unwrap();

    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), direct.jwt.clone(), None);
    let (arrived, resume) = pause_reply(&proxy, READ);
    let before = session::device_lease::read(&direct, keys.account_id, id)
        .unwrap()
        .1
        .unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default())
        });
        arrived
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        session_fix_acquire(&peer, &peer_target, id);
        release(&peer, &peer_target, id);
        resume.send(()).unwrap();
    });
    let after = session::device_lease::read(&direct, keys.account_id, id)
        .unwrap()
        .1
        .unwrap();
    assert_eq!(after.holder_device.0, keys.device_pseudonym);
    assert!(after.released && after.bind_gen > before.bind_gen);
    assert_eq!(before.head, after.head);
    let attempt = proxy.take_requests();
    assert!(ops(&attempt).contains(&BIND));
    assert!(!ops(&attempt).contains(&REMOVE));
    proxy.set_fault(None);
    state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    let retry = proxy.take_requests();
    assert!(ops(&retry).contains(&READ));
    assert!(!ops(&retry)
        .iter()
        .any(|op| matches!(*op, BIND | REMOVE | "v3.device_lease")));
    assert_eq!(local_status(&state, id)["olderCopyInBackup"], true);
    peer.settings.test_cloud_url(&worker.base_url());
    assert_eq!(
        peer.session_read(&cloud_params).unwrap()["records"],
        json!([
            {"stream":A,"offset":0,"walBytes":hex_bytes(b"agrees")},
        ])
    );
    close_state_and_remove_dir(peer, &peer_path);
    close_state_and_remove_dir(state, &path);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DuringComparison {
    NoteAtExistingFloor,
    NoteAtNewFloor,
    ContainerRemoved,
    RemovalWaitingForJobSlot,
}

fn discard_then_append_during_comparison(id: [u8; 16], change: DuringComparison) {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, direct, cloud_params)) = held_fixture(3, id) else {
        return;
    };
    seed_saved_copy(&state, &path, &direct, id);
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    if change != DuringComparison::NoteAtNewFloor {
        assert_eq!(
            store
                .discard_waiting_session_stream(id, A, false, false)
                .unwrap(),
            6
        );
    }
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    state.settings.test_cloud_url(&proxy.url());
    let observed = cloud::CloudTarget::new(proxy.url(), direct.jwt.clone(), None);

    let (arrived, wait_for_walk) = std::sync::mpsc::channel();
    let (resume, wait_for_writes) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let state = &state;
        let observed = &observed;
        scope.spawn(move || {
            crate::session_runtime::old_container::AFTER_COMPARED_CONTAINER_WALK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    arrived.send(()).unwrap();
                    wait_for_writes
                        .recv_timeout(std::time::Duration::from_secs(30))
                        .unwrap();
                }));
            });
            state.session_writer_scheduler_tick(observed, &mut SessionWriterScheduler::default());
        });
        wait_for_walk
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap();
        proxy.take_requests();
        discard(state, id, 6);
        assert_isolation_display(state, id, Some(true));
        if change == DuringComparison::ContainerRemoved {
            // A request from outside this scheduler wins the race in the
            // Worker, without clearing the note on this computer.
            let note = store
                .pending_old_container_deletions(ks.account_id)
                .unwrap()
                .remove(0);
            let result = direct
                .session_runtime(ks.account_id)
                .unwrap()
                .lock()
                .unwrap()
                .remove_noted_container(&direct, ks.account_id, id, note.saved_head)
                .unwrap();
            assert_eq!(result, session::device_lease::removal::Removal::Gone);
            assert!(session::device_lease::read(&direct, ks.account_id, id)
                .unwrap()
                .1
                .is_none());
        } else if change == DuringComparison::RemovalWaitingForJobSlot {
            state.session_writer_scheduler_tick(observed, &mut SessionWriterScheduler::default());
            assert!(!ops(&proxy.take_requests()).contains(&REMOVE));
        }
        if change != DuringComparison::RemovalWaitingForJobSlot {
            admit(state, id, A, 6, b"new").unwrap();
        }
        resume.send(()).unwrap();
    });
    let resumed = proxy.take_requests();
    assert!(!ops(&resumed).contains(&REMOVE));
    if change == DuringComparison::RemovalWaitingForJobSlot {
        assert!(!ops(&resumed).contains(&BIND));
        assert_isolation_display(&state, id, Some(true));
        state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
        assert!(ops(&proxy.take_requests()).contains(&REMOVE));
        assert_isolation_display(&state, id, None);
        close_state_and_remove_dir(state, &path);
        return;
    }
    if change == DuringComparison::NoteAtExistingFloor {
        assert!(ops(&resumed).contains(&BIND));
        assert!(!store.session_has_old_container(id).unwrap());
    } else {
        assert!(store.session_has_old_container(id).unwrap());
        assert!(store.get_lease_state(id).unwrap().is_none());
        if change == DuringComparison::NoteAtNewFloor {
            assert!(!ops(&resumed).contains(&BIND));
        }
        state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
        let fresh = proxy.take_requests();
        assert!(ops(&fresh).contains(&BIND));
        assert!(!ops(&fresh).contains(&REMOVE));
        assert!(!store.session_has_old_container(id).unwrap());
    }
    let lease = store.get_lease_state(id).unwrap().unwrap();
    assert_eq!(lease.state, LeaseState::Active);
    let live = session_door::execute(
        &state,
        A,
        "session.read",
        &json!({"sessionRef":hex16(&id),"fromOffset":6,"limit":100}),
    )
    .unwrap();
    assert_eq!(live["bytes"], hex_bytes(b"new"));
    assert_eq!(live["streamEnd"], 9);
    for _ in 0..2 {
        state
            .drive_session_writer(&observed, &ks, id, false)
            .unwrap();
    }
    let read = state.session_read(&cloud_params).unwrap();
    let appended: Vec<_> = read["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["offset"] == 6)
        .collect();
    assert_eq!(
        appended,
        vec![&json!({"stream":A,"offset":6,"walBytes":hex_bytes(b"new")})]
    );
    close_state_and_remove_dir(state, &path);
}

#[test]
fn staged_old_container_deletion_same_floor_can_keep_a_current_comparison_after_append() {
    discard_then_append_during_comparison([0x8e; 16], DuringComparison::NoteAtExistingFloor);
}

#[test]
fn staged_old_container_deletion_changed_floor_requires_a_new_comparison_after_append() {
    discard_then_append_during_comparison([0x8f; 16], DuringComparison::NoteAtNewFloor);
}

#[test]
fn staged_old_container_deletion_confirmed_removal_requires_a_new_container_after_append() {
    discard_then_append_during_comparison([0x90; 16], DuringComparison::ContainerRemoved);
}

#[test]
fn staged_old_container_deletion_waits_for_the_comparison_job_slot() {
    discard_then_append_during_comparison([0x91; 16], DuringComparison::RemovalWaitingForJobSlot);
}

#[test]
fn staged_old_container_deletion_lost_reply_then_restart_and_append_rebinds_empty() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [0x92; 16];
    let Some((worker, path, state, direct, cloud_params)) = held_fixture(3, id) else {
        return;
    };
    saved_copy(&state, &path, &direct, id);
    let ks = state.enrollment().unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(proxy.url(), direct.jwt.clone(), None);
    // The connection is gone after the deletion, so a look at the cloud can't tell
    // what became of it either.
    let deleted = std::sync::atomic::AtomicBool::new(false);
    proxy.set_fault(Some(Box::new(move |r| {
        if deleted.load(std::sync::atomic::Ordering::Relaxed) {
            return Some(ProxyFault::DropRequest);
        }
        let is_removal = session_operation(r) == Some(REMOVE);
        deleted.store(is_removal, std::sync::atomic::Ordering::Relaxed);
        is_removal.then_some(ProxyFault::DropResponse)
    })));
    state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    assert!(ops(&proxy.take_requests()).contains(&REMOVE));
    assert!(session::device_lease::read(&direct, ks.account_id, id)
        .unwrap()
        .1
        .is_none());
    assert_isolation_display(&state, id, Some(true));
    drop(state);

    let (_, state) = ceremony_test_state_at(path.clone());
    state.settings.test_cloud_url(&proxy.url());
    assert_isolation_display(&state, id, Some(true));
    admit(&state, id, A, 6, b"new").unwrap();
    assert_isolation_display(&state, id, Some(false));
    proxy.set_fault(None);
    state.session_writer_scheduler_tick(&observed, &mut SessionWriterScheduler::default());
    let requests = proxy.take_requests();
    let operations = ops(&requests);
    assert!(operations.contains(&READ) && operations.contains(&BIND));
    assert!(!operations.contains(&REMOVE) && !operations.contains(&"v3.container_take"));
    let store = state.store.as_ref().unwrap();
    assert!(store
        .pending_old_container_deletions(ks.account_id)
        .unwrap()
        .is_empty());
    assert!(!store.session_has_old_container(id).unwrap());
    assert_isolation_display(&state, id, None);
    for _ in 0..2 {
        state
            .drive_session_writer(&observed, &ks, id, false)
            .unwrap();
    }
    assert_eq!(
        state.session_read(&cloud_params).unwrap()["records"],
        json!([
            {"stream":A,"offset":6,"walBytes":hex_bytes(b"new")},
        ])
    );
    close_state_and_remove_dir(state, &path);
}
