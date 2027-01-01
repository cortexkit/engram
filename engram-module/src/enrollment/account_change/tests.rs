use super::*;
use crate::backup_join::ports::computers_test_transport::Computers;
use crate::enrollment::recovery_seal::{vault_genesis, RecoverySealKey};
use crate::test_support::ceremony_test_state_at;
use serde_json::{json, Value};

pub(crate) const OLD: [u8; 16] = [
    0x01, 0x92, 0x3e, 0x39, 0x92, 0x85, 0xa9, 0xac, 0x7b, 0xa3, 0x09, 0xc8, 0x34, 0x1d, 0x8b, 0x83,
];
pub(crate) const NEW: [u8; 16] = [
    0x01, 0x92, 0x3e, 0x39, 0x92, 0x85, 0xa9, 0xac, 0x7b, 0xa3, 0x09, 0xc8, 0x34, 0x1d, 0x8b, 0x84,
];

pub(crate) fn recording(name: &str) -> Value {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../tests/vectors/callosum-computers-read-v1.10/cases.json"
    ))
    .unwrap();
    let row = vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == name)
        .unwrap();
    assert_eq!(row["caller"], "reserved:engram");
    assert_eq!(
        row["request"],
        json!({"method": "callosum.computers_read", "params": {}})
    );
    row["reply"].clone()
}

pub(crate) fn install(state: &EngramState, account: [u8; 16]) {
    let keys = vault_genesis(
        account,
        Some(1_000_000_000),
        RecoverySealKey {
            id: [4; 16],
            key: zeroize::Zeroizing::new([5; 32]),
        },
    )
    .unwrap();
    let file = state.keystore.as_ref().unwrap();
    file.install(&keys).unwrap();
    file.mark_cloud_account(account).unwrap();
    state.settings.test_cloud_url("http://127.0.0.1:9");
}

pub(crate) fn apply(state: &EngramState, reply: Value) {
    let identity = state.account_to_check().unwrap();
    state.note_account(identity, Some(&serde_json::from_value(reply).unwrap()));
}

fn fixture() -> (tempfile::TempDir, EngramState) {
    let dir = tempfile::tempdir().unwrap();
    let (_, state) = ceremony_test_state_at(dir.path().into());
    install(&state, OLD);
    (dir, state)
}

#[test]
fn only_the_recorded_members_in_self_can_change_the_backup_account_verdict() {
    for (name, expected) in [
        ("in_an_account", Verdict::Belongs),
        ("left_or_removed", Verdict::Left(MovedTo::NoAccount)),
        ("in_another_account", Verdict::Left(MovedTo::Another(NEW))),
        ("account_deleted", Verdict::Unknown),
    ] {
        let reply = serde_json::from_value(recording(name)).unwrap();
        assert_eq!(verdict(OLD, Some(&reply)), expected, "{name}");
    }
    let left_somewhere_else = serde_json::from_value(recording("left_or_removed")).unwrap();
    assert_eq!(verdict(NEW, Some(&left_somewhere_else)), Verdict::Unknown);
    assert_eq!(verdict(OLD, None), Verdict::Unknown);

    let mut older = recording("account_deleted");
    older.as_object_mut().unwrap().remove("removed");
    older["computers"] = json!([recording("in_another_account")["self"].clone()]);
    let older = serde_json::from_value(older).unwrap();
    assert_eq!(verdict(OLD, Some(&older)), Verdict::Unknown);

    let mut malformed = recording("account_deleted");
    malformed["self"]["account_id"] = json!("not an account id");
    malformed["self"]["left_account_id"] = json!(37);
    let malformed = serde_json::from_value(malformed).unwrap();
    assert_eq!(verdict(OLD, Some(&malformed)), Verdict::Unknown);
}

/// Whether the schedule was told to look again before its next regular time.
fn schedule_looks_now(state: &EngramState) -> bool {
    use std::{future::Future, pin::pin, task};
    pin!(state.backup_activity.pause_changed.notified())
        .poll(&mut task::Context::from_waker(task::Waker::noop()))
        .is_ready()
}

#[tokio::test]
async fn restart_waits_for_connected_devices_and_relearns_each_account_state() {
    let (dir, installed) = fixture();
    drop(installed);
    let computers = Computers::install();
    for (name, destination) in [
        ("left_or_removed", Some(MovedTo::NoAccount)),
        ("in_another_account", Some(MovedTo::Another(NEW))),
        ("in_an_account", None),
        ("account_deleted", None),
    ] {
        let (_, state) = ceremony_test_state_at(dir.path().into());
        let state = Arc::new(state);
        assert!(
            state.backup_account_changed().is_none(),
            "not saved on disk"
        );
        state
            .membership
            .begin_startup_check(tokio::time::Instant::now());
        assert!(state.upload_gate().hold(OLD).is_some());
        computers.answer(recording(name));
        check_at_startup(Arc::clone(&state)).await;
        assert!(!state.membership.waiting_at_startup());
        assert_eq!(state.backup_account_changed(), destination, "{name}");
        if destination.is_none() {
            assert!(
                !schedule_looks_now(&state),
                "a start must not begin a due backup minutes early"
            );
        }
        assert_eq!(
            state.enrollment_checked().unwrap().unwrap().cloud_purged,
            destination.is_some()
        );
        assert_eq!(
            state.enrollment_for_writing().unwrap().is_none(),
            destination.is_some()
        );
        assert_eq!(
            state.upload_gate().hold(OLD).is_some(),
            destination.is_some()
        );
    }
    assert_eq!(computers.calls(), 4, "including the one-computer backup");
}

#[tokio::test(start_paused = true)]
async fn unanswered_startup_check_holds_uploads_at_most_one_minute() {
    let state = EngramState::default();
    state
        .membership
        .begin_startup_check(tokio::time::Instant::now());
    let membership = state.membership.clone();
    let wait = tokio::spawn(async move { membership.wait_at_startup().await });
    tokio::time::advance(Duration::from_secs(59)).await;
    assert!(!wait.is_finished());
    assert_eq!(
        state.upload_gate().hold(OLD),
        Some(crate::UploadHold::CheckingAccount)
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    wait.await.unwrap();
    assert_ne!(
        state.upload_gate().hold(OLD),
        Some(crate::UploadHold::CheckingAccount)
    );
}

#[test]
fn leaving_stops_uploads_and_keeps_writing_here_until_the_computer_comes_back() {
    let (_dir, state) = fixture();
    let file = state.keystore.as_ref().unwrap();
    let keys = std::fs::read(file.data_dir().join("keystore.json")).unwrap();
    let session = [7; 16];
    let stop = state.upload_stop(OLD);
    assert!(stop.since().is_none());
    let run = crate::RunGuard::acquire(&state, crate::RunKind::Publish).unwrap();
    let uploading = state.begin_upload();
    assert!(state.upload_must_step_aside().is_none());

    apply(&state, recording("left_or_removed"));
    assert!(stop.since().is_some(), "the session upload is in flight");
    assert!(
        state.upload_must_step_aside().is_some(),
        "the backup is in flight"
    );
    assert_eq!(
        state.upload_stop_reason(),
        crate::state::UploadStopReason::AccountChanged
    );
    assert!(state.cloud_target_for_read(&Value::Null).unwrap().is_none());
    let accepted = state
        .session_admit(&json!({"sessionRef": crate::hex16(&session), "walBytes": "ff"}))
        .unwrap();
    assert_eq!(accepted["durableOffset"], 1);
    assert_eq!(accepted["classification"]["cloudDurable"], false);

    let page = state.backup_overview(&Value::Null).unwrap();
    assert_eq!(page["code"], "account_changed");
    assert_eq!(page["sentence"], IN_NO_ACCOUNT);
    let status = state.status(&Value::Null);
    assert_eq!(
        status["backupProblem"],
        json!({"code": "account_changed", "sentence": IN_NO_ACCOUNT})
    );
    assert_eq!(status["cloudPurged"], false);
    let (_, _, health) = state.health_report();
    assert_eq!(health["backupProblem"]["code"], "account_changed");
    assert_eq!(health["backupProblem"]["sentence"], IN_NO_ACCOUNT);

    drop(uploading);
    drop(run);
    for refused in [
        state
            .backup_run(&json!({}), engram_store::CaptureCaller::Management, [0; 32])
            .unwrap_err()
            .0,
        state.backup_publish(&json!({})).unwrap_err().0,
    ] {
        assert_eq!(refused, "account_changed");
    }

    apply(&state, recording("account_deleted"));
    assert_eq!(
        state.backup_account_changed(),
        Some(MovedTo::NoAccount),
        "doubt cannot clear a verdict"
    );
    let identity = state.account_to_check().unwrap();
    assert_eq!(state.note_account(identity, None), Verdict::Unknown);
    assert!(state.enrollment_for_writing().unwrap().is_none());
    assert_eq!(
        std::fs::read(file.data_dir().join("keystore.json")).unwrap(),
        keys
    );

    schedule_looks_now(&state);
    apply(&state, recording("in_an_account"));
    assert!(
        schedule_looks_now(&state),
        "what waited is uploaded at once after the return"
    );
    assert!(
        stop.since().is_some(),
        "the stopped pass must end even on return"
    );
    assert!(
        state.upload_stop(OLD).since().is_none(),
        "a new pass may start"
    );
    assert!(state.enrollment_for_writing().unwrap().is_some());
    assert_ne!(
        state.backup_overview(&Value::Null).unwrap()["code"],
        "account_changed"
    );
    assert_ne!(
        state.health_report().2["backupProblem"]["code"],
        "account_changed"
    );
}

#[test]
fn a_locked_vault_is_no_evidence_but_a_recorded_departure_still_counts() {
    let (_dir, state) = fixture();
    let file = state.keystore.as_ref().unwrap();
    file.forget_cached_keys();
    file.test_vault().state().unreachable = Some(crate::keystore::vault::VaultError::Unavailable(
        "locked".into(),
    ));
    assert!(state.enrollment_checked().is_err());
    apply(&state, recording("account_deleted"));
    assert!(state.backup_account_changed().is_none());
    assert!(state.enrollment_for_writing().is_err());
    apply(&state, recording("in_another_account"));
    assert_eq!(state.backup_account_changed(), Some(MovedTo::Another(NEW)));
    assert!(state.enrollment_for_writing().unwrap().is_none());
}

#[test]
fn accepting_new_setup_rechecks_connected_devices_and_keeps_both_chats_and_archive_keys() {
    use super::super::account_gone::{
        ACCOUNT_EXISTS, ACCOUNT_MEMBERSHIP_UNAVAILABLE, SETUP_ACCOUNT_CHANGED,
    };

    let (_dir, state) = fixture();
    let file = state.keystore.as_ref().unwrap();
    let old = file.load().unwrap().unwrap();
    let before = std::fs::read(file.data_dir().join("keystore.json")).unwrap();
    let computers = Computers::install();
    for (answer, refusal) in [
        ("account_deleted", ACCOUNT_MEMBERSHIP_UNAVAILABLE),
        ("left_or_removed", SETUP_ACCOUNT_CHANGED),
        ("in_an_account", ACCOUNT_EXISTS),
    ] {
        apply(&state, recording("in_another_account"));
        computers.answer(recording(answer));
        assert_eq!(
            state.set_old_setup_aside_for(Some(NEW)).unwrap_err().0,
            refusal
        );
        assert_eq!(
            std::fs::read(file.data_dir().join("keystore.json")).unwrap(),
            before
        );
    }
    assert!(
        state.enrollment_for_writing().unwrap().is_some(),
        "the last reply brought it back"
    );

    apply(&state, recording("in_another_account"));
    assert!(
        !state.accepts_setup_account(OLD),
        "the vault's stale sign-in cannot start backup"
    );
    assert!(state.accepts_setup_account(NEW));
    let chat = [42; 16];
    for (at, bytes) in ["abcd", "ef"].into_iter().enumerate() {
        state
            .session_admit(&json!({"sessionRef": crate::hex16(&chat), "walBytes": bytes}))
            .unwrap_or_else(|error| panic!("record {at}: {error:?}"));
    }
    let store = state.store.as_ref().unwrap();
    let through = store.session_wal_watermark(chat).unwrap();
    assert!(through > 0);
    assert_eq!(
        std::fs::read(file.data_dir().join("keystore.json")).unwrap(),
        before,
        "showing the page doesn't clear the setup"
    );
    computers.answer(recording("in_another_account"));
    state.set_old_setup_aside_for(Some(NEW)).unwrap();
    assert_eq!(
        computers.calls(),
        4,
        "each confirmation used Connected Devices"
    );
    assert!(file.load().unwrap().is_none());
    install(&state, NEW);
    assert_eq!(
        state.enrollment_for_writing().unwrap().unwrap().account_id,
        NEW
    );
    assert_eq!(store.session_wal_watermark(chat).unwrap(), through);
    assert_eq!(store.session_stream_offsets(chat).unwrap()["host"], 3);
    let earlier = file.earlier_keys().unwrap();
    assert!(earlier
        .iter()
        .any(|entry| entry.account_id == OLD && entry.bmk(0).copied() == old.bmk_for_epoch(0)));
    assert!(state.backup_account_changed().is_none());
}
