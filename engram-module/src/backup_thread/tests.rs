use super::{run, spawn, SamePriority};
use crate::test_support::*;
use crate::*;
use engram_core::low_priority::system_says_lowered;

/// A runtime with one pooled thread, so each task gets the one before it had.
fn one_pooled_thread() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap()
}

fn runs(state: &EngramState) -> Vec<(RunKind, bool)> {
    std::mem::take(&mut *state.run_acquisitions.lock().unwrap())
}

#[test]
fn a_pooled_thread_is_normal_again_after_a_backup() {
    one_pooled_thread().block_on(async {
        let outside = tokio::task::spawn_blocking(|| std::thread::current().id())
            .await
            .unwrap();
        let (lowered, in_runtime, lane) = spawn(|| {
            // On Linux a pooled thread started from here would stay lowered.
            let in_runtime = tokio::runtime::Handle::try_current().is_ok();
            let priority = SamePriority::as_this_thread();
            let lane = std::thread::spawn(move || {
                priority.apply();
                system_says_lowered()
            });
            // Nested backup work stays on this thread.
            assert_eq!(
                run(|| std::thread::current().id()),
                std::thread::current().id()
            );
            (system_says_lowered(), in_runtime, lane.join().unwrap())
        })
        .await
        .unwrap();
        assert!(lowered && lane, "a backup's threads give way");
        assert!(!in_runtime);
        let (after, lowered) =
            tokio::task::spawn_blocking(|| (std::thread::current().id(), system_says_lowered()))
                .await
                .unwrap();
        assert_eq!(after, outside, "the task got the backup's pooled thread");
        assert!(!lowered);
    });
}

/// The vault answers conversations as well as backups, through threads that
/// stay for the life of the program.
#[test]
fn a_backup_that_uses_the_vault_first_leaves_its_threads_normal() {
    let lowered = run(|| keystore::vault::run(async { system_says_lowered() }));
    assert_eq!(lowered, Ok(false));
}

#[test]
fn a_panic_in_a_backup_reaches_the_caller() {
    let panic = std::panic::catch_unwind(|| run(|| panic!("the backup broke"))).unwrap_err();
    assert_eq!(panic.downcast_ref(), Some(&"the backup broke"));
}

#[test]
fn what_a_person_waits_for_is_not_lowered_and_a_backup_they_ask_for_is() {
    let _kdf = kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let state = Arc::new(state);
    let runtime = one_pooled_thread();
    let operate = |method: &str, params: serde_json::Value| {
        let mut body = serde_json::to_vec(&json!({"method": method, "params": params})).unwrap();
        let (request, secrets) = management::decode_request(&mut body).unwrap();
        let approval = approval::prepare_call(&state, method, &request.params).unwrap();
        runtime.block_on(management::run_management_op(
            Arc::clone(&state),
            request.method,
            request.params,
            approval,
            secrets,
            false,
        ))
    };
    runs(&state);
    operate(
        BACKUP_RUN_OP,
        json!({"descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true}),
    )
    .unwrap();
    assert_eq!(runs(&state), [(RunKind::Backup, true)]);
    // There is no cloud to upload to; the run is what counts.
    let _ = operate(BACKUP_PUBLISH_OP, json!({}));
    assert_eq!(runs(&state), [(RunKind::Publish, true)]);
    operate(VERIFY_OP, json!({})).unwrap();
    assert_eq!(runs(&state), [(RunKind::Verify, false)]);
    operate(RESTORE_RUN_OP, json!({"targetRoot": path.join("restored")})).unwrap();
    assert_eq!(runs(&state), [(RunKind::Restore, false)]);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn what_the_scheduler_starts_is_lowered() {
    let _kdf = kdf();
    let mut fixture = MixedGeneration::new();
    let state = Arc::new(std::mem::take(&mut fixture.state));
    let backup = json!({
        "descriptorPath": fixture.data_home.join("mixed-catalog.json"),
        "sourceRoot": fixture.data_home.join("mixed-source"),
        "captureOnly": true,
    });
    runs(&state);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(async {
            // One backup waits to upload and the next one is due, as is the check.
            let staged = Arc::clone(&state);
            run(move || staged.backup_run_management(&backup)).unwrap();
            assert_eq!(runs(&state), [(RunKind::Backup, true)]);
            assert!(!drain_staged_backlog(Arc::clone(&state), json!({})).await);
            assert_eq!(runs(&state), [(RunKind::Publish, true)]);
            fleet_scheduler_tick(&state).await;
            assert_eq!(runs(&state), [(RunKind::Backup, true)]);

            let scheduler = tokio::spawn(scheduler_loop_with_params(
                Arc::clone(&state),
                json!({"captureOnly": true}),
            ));
            tokio::time::sleep(std::time::Duration::from_secs(6 * 60)).await;
            scheduler.abort();
            let runs = runs(&state);
            assert!(runs.contains(&(RunKind::Verify, true)), "{runs:?}");
            assert!(runs.iter().all(|(_, lowered)| *lowered), "{runs:?}");
        });
    drop(state);
}
