use super::Fixture;
use crate::enrollment::recovery_seal::with_test_reply;
use crate::test_support::{backup_test_source, count_generations_as_full, kdf};
use crate::*;

const HOUR: std::time::Duration = std::time::Duration::from_secs(60 * 60);

fn waiting(state: &EngramState) -> Vec<(u64, u32)> {
    let store = state.store.as_ref().unwrap();
    store
        .list_unpublished_generations()
        .unwrap()
        .iter()
        .map(|row| (row.device_seq, row.key_epoch))
        .collect()
}

/// Run the scheduler as the daemon does, on virtual time.
fn schedule(state: &Arc<EngramState>, params: &serde_json::Value, time: std::time::Duration) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let scheduler = tokio::spawn(scheduler_loop_with_params(
            Arc::clone(state),
            params.clone(),
        ));
        tokio::time::sleep(time).await;
        assert!(!scheduler.is_finished());
        scheduler.abort();
    });
}

/// Three backups wait on a computer that was offline while somebody removed
/// another computer. The cloud takes none of them any more, and they must not
/// keep the one backup away that it would take.
#[test]
fn three_waiting_backups_with_a_retired_key_let_a_new_backup_through() {
    let _kdf = kdf();
    let mut f = Fixture::new(3);
    let (source, descriptor) = backup_test_source(&f.path);
    let params = json!({
        "workerUrl": f.cloud.url,
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    for _ in 0..3 {
        f.state.backup_run_management(&params).unwrap();
    }
    with_test_reply(super::VAULT_RECOVERY_KEY, || f.revoke()).unwrap();
    count_generations_as_full(&f.state);
    let database = f.path.join("store.db");
    rusqlite::Connection::open(&database)
        .unwrap()
        .execute(
            "UPDATE generations SET created_at = created_at - 172800",
            [],
        )
        .unwrap();
    let ks = f.state.enrollment().unwrap();
    assert_eq!(ks.verified_key_epoch, Some(1));

    let state = Arc::new(f.state);
    state.refresh_health_cache();
    let (_, detail, _) = state.health_report();
    assert!(!detail.contains("await upload"), "{detail}");
    schedule(&state, &params, HOUR);
    // Nothing is deleted before the new backup is safe in the cloud, and a
    // waiting backup that can upload holds back the next one as before.
    assert_eq!(waiting(&state), [(1, 0), (2, 0), (3, 0), (4, 1)]);
    let (_, detail, _) = state.health_report();
    assert!(
        detail.contains("Capture halted while 4 backups await upload"),
        "{detail}"
    );
    f.state = Arc::into_inner(state).expect("the scheduler has stopped");
    f.finish();
}

/// Removing a computer stops an upload, and the cloud no longer takes that
/// backup. It is made again right away, not when the next one would be due.
#[test]
fn a_backup_that_waits_under_a_retired_key_is_made_again_at_once() {
    let _kdf = kdf();
    let mut f = Fixture::new(3);
    let (source, descriptor) = backup_test_source(&f.path);
    let params = json!({
        "workerUrl": f.cloud.url,
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    f.state.backup_run_management(&params).unwrap();
    with_test_reply(super::VAULT_RECOVERY_KEY, || f.revoke()).unwrap();
    count_generations_as_full(&f.state);
    let state = Arc::new(f.state);
    schedule(&state, &params, HOUR / 4);
    assert_eq!(waiting(&state)[..2], [(1, 0), (2, 1)]);
    count_generations_as_full(&state);
    let made = waiting(&state).len();
    schedule(&state, &params, HOUR);
    assert_eq!(waiting(&state).len(), made, "and only once");
    f.state = Arc::into_inner(state).expect("the scheduler has stopped");
    f.finish();
}

/// Without a cloud, each scheduled backup would only leave another copy of all
/// data on this computer's own disk.
#[test]
fn the_schedule_makes_no_backup_once_the_account_is_gone() {
    let _kdf = kdf();
    let mut f = Fixture::new(3);
    let (source, descriptor) = backup_test_source(&f.path);
    let params = json!({
        "workerUrl": f.cloud.url,
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    let state = Arc::new(f.state);
    let a_backup_is_due = || {
        count_generations_as_full(&state);
        rusqlite::Connection::open(f.path.join("store.db"))
            .unwrap()
            .execute(
                "UPDATE generations SET created_at = created_at - 172800",
                [],
            )
            .unwrap();
    };
    // The schedule looks every five minutes, and stops at three waiting backups.
    let one_look = HOUR / 10;
    schedule(&state, &params, one_look);
    assert_eq!(waiting(&state).len(), 1, "with its account it makes one");
    a_backup_is_due();
    schedule(&state, &params, one_look);
    assert_eq!(waiting(&state).len(), 2, "and another when it is due");

    a_backup_is_due();
    let file = state.keystore.as_ref().unwrap();
    file.mark_cloud_purged().unwrap();
    schedule(&state, &params, HOUR);
    assert_eq!(waiting(&state).len(), 2, "without it, none");
    f.state = Arc::into_inner(state).expect("the scheduler has stopped");
    f.finish();
}

#[test]
fn the_schedule_stops_after_leaving_and_resumes_only_after_returning() {
    use crate::enrollment::account_change::tests::{apply, recording};

    let _kdf = kdf();
    let mut f = Fixture::new(3);
    crate::test_support::mark_cloud_enrollment(&f.state);
    let (source, descriptor) = backup_test_source(&f.path);
    let params = json!({
        "workerUrl": f.cloud.url,
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    let state = Arc::new(f.state);
    let one_look = HOUR / 10;
    apply(&state, recording("account_deleted"));
    schedule(&state, &params, one_look);
    assert_eq!(
        waiting(&state).len(),
        1,
        "uncertainty did not stop a due backup"
    );
    count_generations_as_full(&state);
    rusqlite::Connection::open(f.path.join("store.db"))
        .unwrap()
        .execute(
            "UPDATE generations SET created_at = created_at - 172800",
            [],
        )
        .unwrap();

    apply(&state, recording("in_another_account"));
    schedule(&state, &params, one_look);
    assert_eq!(waiting(&state).len(), 1, "leaving stopped the schedule");
    apply(&state, recording("account_deleted"));
    schedule(&state, &params, one_look);
    assert_eq!(
        waiting(&state).len(),
        1,
        "uncertainty did not start it again"
    );
    let before_return = waiting(&state);

    let mut back = recording("in_an_account");
    back["self"]["account_id"] = json!(engram_core::ulid::encode(
        state.enrollment().unwrap().account_id
    ));
    apply(&state, back);
    schedule(&state, &params, one_look);
    let resumed = waiting(&state);
    assert!(resumed.starts_with(&before_return), "the old backup stays");
    assert!(
        resumed.len() > before_return.len(),
        "returning resumed backup without setup: {resumed:?}"
    );
    f.state = Arc::into_inner(state).expect("the scheduler has stopped");
    f.finish();
}
