use super::*;
use crate::restore_runtime::{RESTORE_AFTER_ENTRY_SWAP, RESTORE_AT_CLEANUP_HANDOFF};
use crate::test_support::{enrolled_local_state, restore_safety_fixture};
use std::time::Duration;
use subc_protocol::{session::OperatorConfirmReply, Flags, FrameType, FLAG_SUBSCRIPTION};

mod reply_causes;

pub(super) struct InstallHooks;

impl InstallHooks {
    pub(super) fn set(state: &EngramState) -> Option<Self> {
        state
            .backup_jobs
            .test_before_run
            .lock()
            .unwrap()
            .take()
            .map(|install| {
                install();
                Self
            })
    }
}

impl Drop for InstallHooks {
    fn drop(&mut self) {
        RESTORE_AT_CLEANUP_HANDOFF.with(|hook| hook.borrow_mut().take());
        RESTORE_AFTER_ENTRY_SWAP.with(|hook| hook.borrow_mut().take());
    }
}

async fn request(
    state: &Arc<EngramState>,
    writer: &mpsc::Sender<Frame>,
    corr: u64,
    method: &str,
    params: Value,
) {
    let flags = Flags(
        crate::control_flags().0
            | if method == WATCH {
                FLAG_SUBSCRIPTION
            } else {
                0
            },
    );
    let frame = Frame::build(
        FrameType::Request,
        flags,
        10,
        2,
        corr,
        serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
    )
    .unwrap();
    crate::test_support::bind_operator(state, 10, 2);
    crate::handle_frame(frame, writer, state).await.unwrap();
}

async fn next(reader: &mut mpsc::Receiver<Frame>, ty: FrameType) -> (u64, Value) {
    let frame = tokio::time::timeout(Duration::from_secs(8), reader.recv())
        .await
        .expect("expected a job frame")
        .unwrap();
    assert_eq!(
        frame.header.ty,
        ty,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let mut value: Value = serde_json::from_slice(&frame.body).unwrap();
    if ty == FrameType::Response {
        value = value["result"].take();
    }
    (frame.header.corr, value)
}

fn approve(state: &EngramState, corr: u64, prompt: Value) {
    assert_eq!(prompt["op"], "operator.confirm");
    assert!(prompt.get("kind").is_none());
    let frame = Frame::build(
        FrameType::Response,
        crate::control_flags(),
        0,
        0,
        corr,
        serde_json::to_vec(&OperatorConfirmReply::confirmed()).unwrap(),
    )
    .unwrap();
    assert!(state.operator.reply(&frame));
}

#[tokio::test]
async fn validation_and_synchronous_guard_refuse_without_a_job_and_replay() {
    let (path, mut state, account) = enrolled_local_state();
    state.operator = crate::operator_confirm::Connection::new(&["operator.confirm".into()]);
    let state = Arc::new(state);
    let (tx, mut rx) = mpsc::channel(10);
    request(&state, &tx, 1, RESTORE_START, json!({"dryRun":true})).await;
    let missing_key = next(&mut rx, FrameType::Error).await.1;
    assert_eq!(missing_key["code"], "invalid_request");
    assert_eq!(
        missing_key["detail"]["causes"],
        json!([{"code":"invalid_request", "group":"input"}])
    );
    request(
        &state,
        &tx,
        2,
        RESTORE_START,
        json!({"dryRun":true, "requestKey":"dry"}),
    )
    .await;
    let mut first = next(&mut rx, FrameType::Error).await.1;
    assert_eq!(first["code"], "invalid_request");
    assert_eq!(
        first["detail"]["causes"],
        json!([{"code":"invalid_request", "group":"input", "started":"no"}])
    );
    first["detail"]["causes"][0]
        .as_object_mut()
        .unwrap()
        .remove("started");
    request(
        &state,
        &tx,
        3,
        RESTORE_START,
        json!({"requestKey":"dry", "dryRun":true}),
    )
    .await;
    assert_eq!(next(&mut rx, FrameType::Error).await.1, first);
    request(&state, &tx, 4, RESTORE_START, json!({"requestKey":"dry"})).await;
    assert_eq!(
        next(&mut rx, FrameType::Error).await.1["code"],
        "request_key_reused"
    );
    request(&state, &tx, 5, EXPORT_START, json!({"requestKey":"export", "device":"abcdabcdabcdabcdabcdabcdabcdabcd", "generationSeq":1, "dir":path.join("export")})).await;
    assert_eq!(
        next(&mut rx, FrameType::Error).await.1["code"],
        "device_not_local"
    );
    request(&state, &tx, 6, WATCH, json!({"jobId":hex16(&[91; 16])})).await;
    assert_eq!(
        next(&mut rx, FrameType::Error).await.1["code"],
        "unknown_job"
    );
    let guard = RunGuard::acquire(&state, RunKind::Restore).unwrap();
    let busy = RunGuard::check_available(&state).unwrap_err();
    request(&state, &tx, 7, RESTORE_START, json!({"requestKey":"guard"})).await;
    let response = next(&mut rx, FrameType::Error).await.1;
    assert_eq!(response["code"], busy.0);
    assert_eq!(response["message"], busy.1);
    assert!(response["detail"].get("jobId").is_none());
    drop(guard);
    let export = json!({"requestKey":"bad-export", "generationSeq":"not-an-integer"});
    request(&state, &tx, 8, EXPORT_START, export.clone()).await;
    let mut first = next(&mut rx, FrameType::Error).await.1;
    assert_eq!(first["code"], "invalid_request");
    assert_eq!(
        first["detail"]["causes"],
        json!([{"code":"invalid_request", "group":"input", "started":"no"}])
    );
    first["detail"]["causes"][0]
        .as_object_mut()
        .unwrap()
        .remove("started");
    request(&state, &tx, 9, EXPORT_START, export).await;
    assert_eq!(next(&mut rx, FrameType::Error).await.1, first);
    for (index, method) in [RESTORE_CANCEL, EXPORT_CANCEL].into_iter().enumerate() {
        let params = json!({"requestKey":"cancel-missing", "jobId":hex16(&[91; 16])});
        request(&state, &tx, 10 + index as u64 * 2, method, params.clone()).await;
        let first = next(&mut rx, FrameType::Error).await.1;
        assert_eq!(first["code"], "unknown_job");
        assert_eq!(
            first["detail"]["causes"],
            json!([{"code":"unknown_job", "group":"not_found"}])
        );
        request(&state, &tx, 11 + index as u64 * 2, method, params).await;
        assert_eq!(next(&mut rx, FrameType::Error).await.1, first);
    }
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .backup_jobs(account, now_ms())
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn simultaneous_starts_share_one_prompt_and_cancel_before_install_keeps_target() {
    let (_path, mut state, generation, target, entry) = restore_safety_fixture(true);
    state.operator = crate::operator_confirm::Connection::new(&["operator.confirm".into()]);
    let (arrive, arrived) = tokio::sync::oneshot::channel();
    let (resume, paused) = std::sync::mpsc::channel();
    let (begin, admitted) = std::sync::mpsc::channel();
    *state.backup_jobs.test_before_run.lock().unwrap() = Some(Box::new(move || {
        admitted.recv_timeout(Duration::from_secs(15)).unwrap();
        let mut arrive = Some(arrive);
        RESTORE_AT_CLEANUP_HANDOFF.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |_, _| {
                arrive.take().unwrap().send(()).unwrap();
                paused.recv_timeout(Duration::from_secs(15)).unwrap();
            }))
        });
    }));
    let state = Arc::new(state);
    let (tx, mut rx) = mpsc::channel(10);
    let mut params = json!({"requestKey":"once", "generation": generation, "targetRoot": target, "overwrite": true});
    // The person is asked as usual when the daemon is only busy for a moment.
    crate::RunGuard::short_account_work(&state);
    request(&state, &tx, 1, RESTORE_START, params.clone()).await;
    request(&state, &tx, 2, RESTORE_START, params.clone()).await;
    let (corr, prompt) = next(&mut rx, FrameType::Request).await;
    approve(&state, corr, prompt);
    let (a, first) = next(&mut rx, FrameType::Response).await;
    let (b, duplicate) = next(&mut rx, FrameType::Response).await;
    assert_eq!([a.min(b), a.max(b)], [1, 2]);
    assert_eq!(first, duplicate);
    let id = first["jobId"].clone();
    // The recovery gate runs before looking up the key of the recorded job.
    use std::sync::atomic::Ordering;
    state.unrecovered_restore_runs.store(1, Ordering::Release);
    request(&state, &tx, 11, RESTORE_START, params.clone()).await;
    let gated = next(&mut rx, FrameType::Error).await.1;
    assert_eq!(gated["code"], "restore_recovery_pending");
    assert_eq!(
        gated["detail"]["causes"],
        json!([{"code":"restore_recovery_pending", "group":"other"}])
    );
    state.unrecovered_restore_runs.store(0, Ordering::Release);
    request(&state, &tx, 12, RESTORE_START, params.clone()).await;
    assert_eq!(next(&mut rx, FrameType::Response).await.1, first);
    params["requestKey"] = "second".into();
    request(&state, &tx, 3, RESTORE_START, params).await;
    let busy = next(&mut rx, FrameType::Error).await.1;
    assert_eq!(busy["code"], "busy");
    assert_eq!(busy["detail"]["jobId"], id);
    request(&state, &tx, 4, WATCH, json!({"jobId":id})).await;
    let planning = next(&mut rx, FrameType::StreamData).await.1;
    assert_eq!(planning["phase"], "planning");
    assert_eq!(planning["bytesDone"], 0);
    assert!(planning.get("bytesTotal").is_none());
    begin.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(8), arrived)
        .await
        .unwrap()
        .unwrap();
    let progress = next(&mut rx, FrameType::StreamData).await.1;
    assert_eq!(progress["phase"], "downloading");
    assert_eq!(progress["bytesDone"], progress["bytesTotal"]);
    assert!(progress["bytesDone"].as_u64().unwrap() > 0);
    request(
        &state,
        &tx,
        5,
        RESTORE_CANCEL,
        json!({"jobId":id,"requestKey":"cancel"}),
    )
    .await;
    let cancel = next(&mut rx, FrameType::Response).await.1;
    assert_eq!(cancel["phase"], "downloading");
    resume.send(()).unwrap();
    let terminal = next(&mut rx, FrameType::StreamData).await.1;
    assert_eq!(terminal["phase"], "cancelled");
    assert_eq!(next(&mut rx, FrameType::StreamEnd).await.0, 4);
    assert_eq!(
        std::fs::read(entry.join("extra")).unwrap(),
        b"newer live data"
    );
    assert_eq!(
        std::fs::read(entry.join("data.bin")).unwrap(),
        vec![0x5a; 96_000]
    );
    request(&state, &tx, 6, WATCH, json!({"jobId":id})).await;
    assert_eq!(
        next(&mut rx, FrameType::StreamData).await,
        (6, terminal.clone())
    );
    assert_eq!(next(&mut rx, FrameType::StreamEnd).await.0, 6);
    request(
        &state,
        &tx,
        7,
        RESTORE_CANCEL,
        json!({"jobId":id,"requestKey":"cancel"}),
    )
    .await;
    assert_eq!(next(&mut rx, FrameType::Response).await.1, cancel);
    request(
        &state,
        &tx,
        8,
        RESTORE_CANCEL,
        json!({"jobId":id,"requestKey":"late"}),
    )
    .await;
    assert_eq!(next(&mut rx, FrameType::Response).await.1, terminal);
    let scope = Scope::read(&state).unwrap();
    assert_eq!(
        scope
            .store
            .backup_jobs(scope.account, now_ms())
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn progress_counts_only_unique_planned_objects() {
    let (_path, state, _) = crate::test_support::enrolled_local_state();
    let job = Job::new([1; 16], Scope::read(&state).unwrap());
    job.satisfied([2; 16]);
    job.plan([([2; 16], 25), ([3; 16], 40)].into());
    job.satisfied([2; 16]);
    job.satisfied([4; 16]);
    assert_eq!(job.status().bytes_done, 25);
    job.satisfied([3; 16]);
    job.satisfied([3; 16]);
    let status = job.status();
    assert_eq!((status.bytes_done, status.bytes_total), (65, Some(65)));
    assert_eq!((status.objects_done, status.objects_total), (2, Some(2)));
}

#[tokio::test]
async fn cancel_after_journal_intent_refuses_and_restore_finishes() {
    let (_path, mut state, generation, target, entry) = restore_safety_fixture(true);
    state.operator = crate::operator_confirm::Connection::new(&["operator.confirm".into()]);
    let (arrive, arrived) = tokio::sync::oneshot::channel();
    let (resume, paused) = std::sync::mpsc::channel();
    *state.backup_jobs.test_before_run.lock().unwrap() = Some(Box::new(move || {
        let mut arrive = Some(arrive);
        RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |_, _| {
                arrive.take().unwrap().send(()).unwrap();
                paused.recv_timeout(Duration::from_secs(15)).unwrap();
                Ok(())
            }))
        });
    }));
    let state = Arc::new(state);
    let (tx, mut rx) = mpsc::channel(10);
    request(&state, &tx, 1, RESTORE_START, json!({"requestKey":"start", "generation": generation, "targetRoot": target, "overwrite": true})).await;
    let (corr, prompt) = next(&mut rx, FrameType::Request).await;
    approve(&state, corr, prompt);
    let id = next(&mut rx, FrameType::Response).await.1["jobId"].clone();
    tokio::time::timeout(Duration::from_secs(8), arrived)
        .await
        .unwrap()
        .unwrap();
    request(&state, &tx, 2, RESTORE_STATUS, json!({"jobId":id})).await;
    assert_eq!(
        next(&mut rx, FrameType::Response).await.1["phase"],
        "installing"
    );
    request(
        &state,
        &tx,
        3,
        RESTORE_CANCEL,
        json!({"jobId":id, "requestKey":"cancel"}),
    )
    .await;
    let refusal = next(&mut rx, FrameType::Error).await.1;
    assert_eq!(refusal["code"], "restore_installing");
    assert_eq!(
        refusal["detail"]["causes"],
        json!([{"code":"restore_installing", "group":"wait"}])
    );
    request(
        &state,
        &tx,
        5,
        RESTORE_CANCEL,
        json!({"jobId":id, "requestKey":"cancel"}),
    )
    .await;
    assert_eq!(next(&mut rx, FrameType::Error).await.1, refusal);
    request(&state, &tx, 4, WATCH, json!({"jobId":id})).await;
    assert_eq!(
        next(&mut rx, FrameType::StreamData).await.1["phase"],
        "installing"
    );
    resume.send(()).unwrap();
    let terminal = next(&mut rx, FrameType::StreamData).await.1;
    assert_eq!(terminal["phase"], "done");
    assert!(terminal.get("causes").is_none());
    assert!(terminal["result"]["warnings"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(terminal["result"]["restored"], json!(["configs/tree"]));
    assert!(!entry.join("extra").exists());
    assert_eq!(next(&mut rx, FrameType::StreamEnd).await.0, 4);
}

#[tokio::test]
async fn boot_reconciles_job_states_and_replays_an_unanswered_start() {
    use crate::test_support::{
        enroll_local_only, startup_restore_fixture, startup_restore_proofs, startup_restore_state,
    };
    // Each run starts with a durable Planning job row. Vary only the
    // journal, including a crash before the Installing status was recorded.
    for (journal, parked, phase, code) in [
        ("prepared", false, "failed", Some("interrupted_by_restart")),
        ("installed", true, "failed", Some("restore_failed")),
        ("committed", false, "done", None),
    ] {
        let id = [94; 16];
        let (path, descriptor, live) = startup_restore_fixture(id, journal, parked, true);
        // A current journal stores the preimage plan and verification proof
        // separately. Legacy rows alone cannot prove the installed tree is
        // the one recovery may safely replace.
        let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
        db.execute(
            "INSERT INTO restore_run_details(restore_id,detail_blob,plan_recorded)
             SELECT restore_id,detail_blob,1 FROM restore_journal WHERE restore_id=?1",
            [id],
        )
        .unwrap();
        db.execute(
            "UPDATE restore_journal SET detail_blob=?2 WHERE restore_id=?1",
            rusqlite::params![
                id,
                serde_json::to_vec(&startup_restore_proofs("configs/tree").1).unwrap()
            ],
        )
        .unwrap();
        drop(db);
        let state = startup_restore_state(&path, &descriptor);
        enroll_local_only(&state);
        let scope = Scope::read(&state).unwrap();
        let params = json!({"requestKey":"lost-reply", "targetRoot": live.parent().unwrap()});
        let key = RequestKey::parse(RESTORE_START, &mut params.clone()).unwrap();
        assert_eq!(
            key.commit(&scope, |tx, now| {
                tx.insert_job(
                    &BackupJob {
                        job_id: id,
                        kind: BackupJobKind::Restore,
                        started_at_ms: now,
                        status: Status::planning(now).encode(),
                    },
                    now,
                )?;
                Ok(Ok(json!({"jobId":hex16(&id)})))
            })
            .unwrap()["jobId"],
            hex16(&id)
        );
        drop(scope);
        drop(state);
        let state = Arc::new(startup_restore_state(&path, &descriptor));
        state.recover_pending_restore_runs().unwrap();
        recover_jobs(&state).unwrap();
        let (tx, mut rx) = mpsc::channel(10);
        request(&state, &tx, 1, RESTORE_START, params).await;
        assert_eq!(
            next(&mut rx, FrameType::Response).await.1["jobId"],
            hex16(&id)
        );
        request(&state, &tx, 2, RESTORE_STATUS, json!({"jobId":hex16(&id)})).await;
        let status = next(&mut rx, FrameType::Response).await.1;
        assert_eq!(status["phase"], phase);
        assert_eq!(status["refusal"]["code"].as_str(), code);
        if let Some(code) = code {
            assert_eq!(
                status["causes"],
                json!([{"code":code,"group":"other","started":"yes"}])
            );
        } else {
            assert!(status.get("causes").is_none());
        }
        assert!(status.get("result").is_none());
        if parked {
            assert_eq!(
                std::fs::read(live.join("data.bin")).unwrap(),
                b"pre-restore data"
            );
        }
        if phase == "done" {
            assert_eq!(status["recovered"], true);
        }
        let scope = Scope::read(&state).unwrap();
        assert_eq!(
            scope
                .store
                .backup_jobs(scope.account, now_ms())
                .unwrap()
                .len(),
            1
        );
    }
}

#[test]
fn boot_recovers_restore_and_export_jobs_even_after_more_than_a_week() {
    let (_directory, state, _) = enrolled_local_state();
    let scope = Scope::read(&state).unwrap();
    let then = now_ms() - 8 * 24 * 60 * 60 * 1000;
    for (job_id, kind) in [
        ([91; 16], BackupJobKind::Restore),
        ([92; 16], BackupJobKind::Export),
    ] {
        scope
            .store
            .with_backup_app_write(scope.account, |tx| {
                tx.insert_job(
                    &BackupJob {
                        job_id,
                        kind,
                        started_at_ms: then,
                        status: Status::planning(then).encode(),
                    },
                    then,
                )
            })
            .unwrap();
    }
    recover_jobs(&state).unwrap();
    for job_id in [[91; 16], [92; 16]] {
        let row = scope
            .store
            .backup_job(scope.account, job_id, now_ms())
            .unwrap()
            .unwrap();
        let status = serde_json::from_slice::<Status>(&row.status)
            .unwrap()
            .json();
        assert_eq!(status["startedAt"], then);
        assert_eq!(status["phase"], "failed");
        assert_eq!(status["refusal"]["code"], "interrupted_by_restart");
    }
}

#[tokio::test]
async fn a_failed_restore_job_reports_only_damage_in_committed_entries_after_restart() {
    use crate::restore_runtime::tests::damaged::{backed_up, Damaged};
    let _kdf_slot = crate::test_support::kdf();
    let (home, mut state, generation) = {
        let Damaged {
            home,
            state,
            generation,
            ..
        } = backed_up("b");
        (home, state, generation)
    };
    state.operator = crate::operator_confirm::Connection::new(&["operator.confirm".into()]);
    let mut recorded = Vec::new();
    let state = Arc::new(state);
    for (index, error_entry) in ["healthy/files", "cingulate/approvals"]
        .into_iter()
        .enumerate()
    {
        let target = home.join(format!("restored-{index}"));
        *state.backup_jobs.test_before_run.lock().unwrap() = Some(Box::new(move || {
            RESTORE_AFTER_ENTRY_SWAP.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |id, _| {
                    if id == error_entry {
                        return Err("injected: replacement failed validation".into());
                    }
                    Ok(())
                }));
            });
        }));
        let (tx, mut rx) = mpsc::channel(10);
        request(
            &state,
            &tx,
            1,
            RESTORE_START,
            json!({
                "generation": generation, "targetRoot": target,
                "requestKey": format!("partial-{index}"),
            }),
        )
        .await;
        let (corr, prompt) = next(&mut rx, FrameType::Request).await;
        approve(&state, corr, prompt);
        let started = next(&mut rx, FrameType::Response).await.1;
        let id = crate::hex_to_16(started["jobId"].as_str().unwrap()).unwrap();
        request(&state, &tx, 2, WATCH, json!({"jobId": started["jobId"]})).await;
        let status = loop {
            let (_, status) = next(&mut rx, FrameType::StreamData).await;
            if status["phase"] == "failed" {
                break status;
            }
        };
        assert_eq!(next(&mut rx, FrameType::StreamEnd).await.0, 2);
        assert_eq!(status["refusal"]["code"], "restore_failed", "{status}");
        assert!(!target.join("healthy_files").exists());
        let committed_damaged = error_entry == "healthy/files";
        assert_eq!(
            target.join("cingulate_approvals/approvals.db").is_file(),
            committed_damaged
        );
        if committed_damaged {
            let damaged = status["damaged"]
                .as_array()
                .expect("the committed database warning");
            assert_eq!(damaged.len(), 1);
            assert_eq!(damaged[0]["entryId"], "cingulate/approvals");
            assert_eq!(damaged[0]["path"], "approvals.db");
            assert_eq!(
                damaged[0]["causes"][0]["code"],
                "restore_database_damaged_as_is"
            );
        } else {
            assert!(status.get("damaged").is_none(), "{status}");
        }
        recorded.push((id, status));
    }
    drop(state);
    let (_, state) = crate::test_support::ceremony_test_state_at(home.join("engram"));
    let state = Arc::new(state);
    state.recover_pending_restore_runs().unwrap();
    recover_jobs(&state).unwrap();
    for (id, status) in recorded {
        assert_eq!(
            reply_causes::observe_status_and_watch(&state, id, RESTORE_STATUS).await,
            status
        );
    }
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

/// The daemon can stop between the check of a restored database and the reply.
#[tokio::test]
async fn a_crash_after_the_restore_doesnt_lose_that_a_database_was_damaged() {
    use crate::restore_runtime::tests::damaged::{backed_up, Damaged};
    let _kdf_slot = crate::test_support::kdf();
    // A partial-move remainder (`..`) keeps its source database connection open
    // until the end of `f`'s scope. End that scope here so the source database
    // closes before restore writes into `home` and cleanup removes `home`.
    let (home, state, interrupted, uninterrupted) = {
        let f = backed_up("b");
        let (interrupted, uninterrupted) = (
            f.request(&f.home.join("interrupted")),
            f.request(&f.home.join("uninterrupted")),
        );
        let Damaged { home, state, .. } = f;
        (home, state, interrupted, uninterrupted)
    };
    let restore = |state: &EngramState, id, params: &Value| {
        let scope = Scope::read(state).unwrap();
        let now = now_ms();
        scope
            .store
            .with_backup_app_write(scope.account, |tx| {
                tx.insert_job(
                    &BackupJob {
                        job_id: id,
                        kind: BackupJobKind::Restore,
                        started_at_ms: now,
                        status: Status::planning(now).encode(),
                    },
                    now,
                )
            })
            .unwrap();
        let job = Arc::new(Job::new(id, scope));
        let result = state.restore_run_inner(params, Some(&job)).unwrap();
        assert_eq!(result["damaged"][0]["entryId"], "cingulate/approvals");
        (job, result)
    };
    let stored = |state: &EngramState, id| {
        let scope = Scope::read(state).unwrap();
        let rows = scope.store.backup_jobs(scope.account, now_ms()).unwrap();
        let row = rows.iter().find(|row| row.job_id == id).unwrap();
        serde_json::from_slice::<Status>(&row.status)
            .unwrap()
            .json()
    };

    // The job never learns how this restore ended.
    let (job, result) = restore(&state, [95; 16], &interrupted);
    assert!(stored(&state, [95; 16]).get("damaged").is_none());
    drop((job, state));
    let (_, state) = crate::test_support::ceremony_test_state_at(home.join("engram"));
    let state = Arc::new(state);
    state.recover_pending_restore_runs().unwrap();
    recover_jobs(&state).unwrap();
    let recovered = stored(&state, [95; 16]);
    assert_eq!(recovered["phase"], "done", "{recovered}");
    assert_eq!(recovered["recovered"], true);
    assert!(recovered.get("result").is_none());
    assert_eq!(recovered["damaged"], result["damaged"]);

    let (job, result) = restore(&state, [96; 16], &uninterrupted);
    job.finish(Ok(result.clone()), &uninterrupted, BackupJobKind::Restore);
    let finished = stored(&state, [96; 16]);
    assert_eq!(finished["phase"], "done");
    assert_eq!(finished["damaged"], result["damaged"]);
    assert_eq!(finished["result"], result);

    let expected_cause = json!([{
        "code":"restore_database_damaged_as_is", "group":"other",
        "values":{"module":{"id":"cingulate"}}
    }]);
    for (id, legacy, has_result) in [([95; 16], recovered, false), ([96; 16], finished, true)] {
        let mut observed = reply_causes::observe_status_and_watch(&state, id, RESTORE_STATUS).await;
        assert_eq!(observed["damaged"][0].get("causes"), Some(&expected_cause));
        observed["damaged"][0]
            .as_object_mut()
            .unwrap()
            .remove("causes");
        if has_result {
            let result_row = observed["result"]["damaged"][0].as_object_mut().unwrap();
            assert_eq!(result_row.get("causes"), Some(&expected_cause));
            result_row.remove("causes");
        } else {
            assert!(observed.get("result").is_none());
        }
        assert_eq!(observed, legacy);
    }
    drop((job, state));
    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn cancelled_export_removes_the_new_directory() {
    use crate::export::{CloudObjectReader, ExportError};
    struct CancelAtObject<'a> {
        job: &'a Job,
        dir: &'a std::path::Path,
        root: Vec<u8>,
    }
    impl CloudObjectReader for CancelAtObject<'_> {
        fn get_object(&self, _: &[u8; 16]) -> Result<Option<Vec<u8>>, crate::cloud::CloudError> {
            assert!(self.dir.is_dir());
            let key = RequestKey::parse(
                EXPORT_CANCEL,
                &mut json!({"requestKey":"stop", "jobId":hex16(&self.job.id())}),
            )
            .unwrap();
            self.job.cancel(&key).unwrap();
            Ok(Some(self.root.clone()))
        }
    }
    let (path, state, generation) = crate::test_support::staged_local_publication();
    let root = crate::test_support::staging_dir_of(&state, &generation)
        .join(hex16(&generation.manifest_object_id));
    let dir = path.join("new-export");
    let job = Job::new([95; 16], Scope::read(&state).unwrap());
    let reader = CancelAtObject {
        job: &job,
        dir: &dir,
        root: std::fs::read(&root).unwrap(),
    };
    std::fs::remove_file(root).unwrap();
    let result = crate::export::export_generation_inner(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
        &state.enrollment().unwrap(),
        &reader,
        generation.device_seq,
        &dir,
        Some(&job),
    );
    // A piece read may surface the cancellation through the manifest resolver.
    assert!(
        matches!(
            result,
            Err(ExportError::Cancelled | ExportError::ManifestInvalid { .. })
        ),
        "{result:?}"
    );
    job.finish(
        Err(Refusal::new("export_failed", "test cancelled")),
        &json!({}),
        BackupJobKind::Export,
    );
    assert_eq!(job.status().phase, Phase::Cancelled);
    assert_eq!(
        job.status().json()["detail"]["message"],
        "Export cancelled; no export was left behind."
    );
    assert!(!dir.exists());
}

/// A newer build may have written job rows that this one can't read. They
/// stay as they are, so that build still finds them after the next update.
#[test]
fn a_job_row_this_build_cannot_read_neither_stops_startup_nor_changes() {
    let (path, state) = crate::test_support::ceremony_test_state();
    crate::test_support::enroll_local_only(&state);
    let account = Scope::read(&state).unwrap().account;
    let now = now_ms();
    let interrupted = Status::planning(now).encode();
    let newer = br#"{"phase":"resuming","startedAt":1}"#;
    let db = rusqlite::Connection::open(path.join("store.db")).unwrap();
    db.execute_batch("PRAGMA ignore_check_constraints=ON")
        .unwrap();
    let rows = [
        ([1u8; 16], "export", newer.as_slice()),
        ([2; 16], "transfer", interrupted.as_slice()),
        ([3; 16], "export", interrupted.as_slice()),
    ];
    for (id, kind, status) in rows {
        db.execute(
            "INSERT INTO backup_jobs(account_id,job_id,kind,started_at_ms,status) VALUES(?1,?2,?3,?4,?5)",
            rusqlite::params![account, id, kind, i64::try_from(now).unwrap(), status],
        )
        .unwrap();
    }

    crate::boot_recovery(&state).unwrap();
    let stored = |id: [u8; 16]| {
        db.query_row(
            "SELECT kind,status FROM backup_jobs WHERE job_id=?1",
            [id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .unwrap()
    };
    for (id, kind, status) in &rows[..2] {
        assert_eq!(stored(*id), (kind.to_string(), status.to_vec()));
    }
    let closed: Status = serde_json::from_slice(&stored(rows[2].0).1).unwrap();
    assert_eq!(closed.phase, Phase::Failed);
    drop(db);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
