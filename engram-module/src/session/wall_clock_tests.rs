use super::{device_lease::TEST_ADMISSION_CLOCK, TestDirectory};
use crate::{session_door::ADMIT_BEFORE_APPEND, test_support::*, *};
use engram_worker_harness::proxy::RecordingProxy;

struct Clock;

impl Clock {
    fn pause_at(now: u64) -> Self {
        TEST_ADMISSION_CLOCK.set(Some((now, std::time::Instant::now())));
        Self
    }

    fn set_wall(now: u64) {
        let (_, paused) = TEST_ADMISSION_CLOCK.get().unwrap();
        TEST_ADMISSION_CLOCK.set(Some((now, paused)));
    }
}

impl Drop for Clock {
    fn drop(&mut self) {
        TEST_ADMISSION_CLOCK.set(None);
        ADMIT_BEFORE_APPEND.with(|hook| hook.borrow_mut().take());
    }
}

fn set_deadline(state: &EngramState, id: [u8; 16], deadline: Option<u64>) {
    let store = state.store.as_ref().unwrap();
    let mut row = store.get_lease_state(id).unwrap().unwrap();
    row.renewal_deadline_unix_ms = deadline;
    store.put_lease_state(&row).unwrap();
}

fn assert_refused(state: &EngramState, id: [u8; 16]) {
    let store = state.store.as_ref().unwrap();
    let before = store.get_lease_state(id).unwrap().unwrap();
    let wal = store.session_wal_watermark(id).unwrap();
    let offsets = store.session_stream_offsets(id).unwrap();
    let from = offsets.get("reserved:mc").copied().unwrap_or_default();
    assert_eq!(
        door_admit(state, id, from, b"x").unwrap_err()["error"],
        "lease_acquiring"
    );
    assert_eq!(store.session_wal_watermark(id).unwrap(), wal);
    assert_eq!(store.session_stream_offsets(id).unwrap(), offsets);
    assert_eq!(store.get_lease_state(id).unwrap().unwrap(), before);
    let keys = state.enrollment().unwrap();
    assert!(!session::device_lease::admits(
        keys.account_id,
        keys.device_pseudonym,
        id
    ));
    assert!(!state.session_lane_for(id).restart_resume());
}

#[test]
fn past_persisted_deadline_refuses_admission() {
    let _kdf_slot = kdf();
    let (path, state, _) = enrolled_local_state();
    let _path = TestDirectory(path);
    let id = [0xe1; 16];
    let now = session_wall_now_ms();
    let _clock = Clock::pause_at(now);
    activate_session_lease(&state, id);
    set_deadline(&state, id, Some(now - 1));
    assert_refused(&state, id);
}

fn assert_clock_step_refuses(step: i64, id: [u8; 16]) {
    let _kdf_slot = kdf();
    let (path, state, _) = enrolled_local_state();
    let _path = TestDirectory(path);
    let now = session_wall_now_ms();
    let _clock = Clock::pause_at(now);
    activate_session_lease(&state, id);
    set_deadline(&state, id, Some(now + 60_000));
    assert_eq!(door_admit(&state, id, 0, b"a").unwrap()["durableOffset"], 1);
    Clock::set_wall(now.checked_add_signed(step).unwrap());
    assert_refused(&state, id);
}

#[test]
fn forward_clock_step_invalidates_grant() {
    assert_clock_step_refuses(6_000, [0xe2; 16]);
}

#[test]
fn backward_clock_step_invalidates_grant() {
    assert_clock_step_refuses(-6_000, [0xe3; 16]);
}

#[derive(Clone, Copy)]
enum IdleRefusal {
    DuringAppend,
    ClockStep,
    MissingDeadline,
}

fn assert_idle_recovery(id: [u8; 16], refusal: IdleRefusal) {
    let _kdf_slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, path, state, target, _)) = session_fix_worker(id) else {
        return;
    };
    let _path = TestDirectory(path);
    let proxy = RecordingProxy::start(target.base_url.clone()).unwrap();
    state.settings.test_worker_url(&proxy.url());
    let target = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
    let now = session_wall_now_ms();
    let _clock = Clock::pause_at(now);
    session_fix_acquire(&state, &target, id);
    session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
    door_admit(&state, id, 0, b"a").unwrap();
    session_idle_settle(&state, &target, id);
    let store = state.store.as_ref().unwrap();
    assert_eq!(store.session_wal_watermark(id).unwrap(), 1);
    assert_eq!(store.writer_uploaded_through(id).unwrap(), Some(1));
    proxy.take_requests();

    match refusal {
        IdleRefusal::DuringAppend => {
            set_deadline(&state, id, Some(now + 1));
            ADMIT_BEFORE_APPEND.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    Clock::set_wall(now + 1);
                }));
            });
        }
        IdleRefusal::ClockStep => {
            set_deadline(&state, id, Some(now + 60_000));
            Clock::set_wall(now + 6_000);
        }
        IdleRefusal::MissingDeadline => set_deadline(&state, id, None),
    }
    assert_refused(&state, id);
    let refused_at = TEST_ADMISSION_CLOCK.get().map(|(wall, _)| wall);
    if matches!(refusal, IdleRefusal::DuringAppend) {
        assert_eq!(
            refused_at,
            Some(now + 1),
            "the outer check let append start"
        );
    }
    assert!(
        proxy.take_requests().is_empty(),
        "refusal did no cloud work"
    );

    assert_eq!(
        door_admit(&state, id, 1, b"x").unwrap_err()["error"],
        "lease_acquiring"
    );
    assert_eq!(store.session_wal_watermark(id).unwrap(), 1);
    assert!(!state.session_lane_for(id).restart_resume());
    assert!(state.session_verification_pending(id));
    let operations: Vec<_> = proxy
        .take_requests()
        .into_iter()
        .filter_map(|request| Some(request.json_body?["operation"].as_str()?.to_owned()))
        .collect();
    let read = operations.iter().position(|op| op == "v3.container_read");
    let bind = operations.iter().position(|op| op == "v3.container_bind");
    assert!(
        matches!((read, bind), (Some(read), Some(bind)) if read < bind),
        "{operations:?}"
    );

    state.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    assert!(!state.session_lane_for(id).restart_resume());
    assert_eq!(door_admit(&state, id, 1, b"x").unwrap()["durableOffset"], 2);
    assert_eq!(store.session_wal_watermark(id).unwrap(), 2);
}

#[test]
fn transaction_deadline_refuses_without_append_and_next_call_recovers() {
    assert_idle_recovery(*b"door-clock-txn!!", IdleRefusal::DuringAppend);
}

#[test]
fn idle_clock_refusal_recovers_without_restart_resume() {
    assert_idle_recovery(*b"door-clock-idle!", IdleRefusal::ClockStep);
}

#[test]
fn missing_persisted_deadline_refuses_and_recovers() {
    assert_idle_recovery(*b"door-clock-null!", IdleRefusal::MissingDeadline);
}
