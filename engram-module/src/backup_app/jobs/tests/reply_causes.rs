use super::*;
use crate::test_support::ceremony_test_state_at;

fn record(state: &EngramState, id: [u8; 16], kind: BackupJobKind, status: &Status) {
    let scope = Scope::read(state).unwrap();
    scope
        .store
        .with_backup_app_write(scope.account, |write| {
            write.insert_job(
                &BackupJob {
                    job_id: id,
                    kind,
                    started_at_ms: status.started_at,
                    status: status.encode(),
                },
                now_ms(),
            )
        })
        .unwrap();
}

pub(super) async fn observe_status_and_watch(
    state: &Arc<EngramState>,
    id: [u8; 16],
    method: &str,
) -> Value {
    let (writer, mut reader) = mpsc::channel(4);
    let params = json!({"jobId":hex16(&id)});
    request(state, &writer, 1, method, params.clone()).await;
    let polled = next(&mut reader, FrameType::Response).await.1;
    request(state, &writer, 2, WATCH, params).await;
    assert_eq!(
        next(&mut reader, FrameType::StreamData).await,
        (2, polled.clone())
    );
    assert_eq!(
        next(&mut reader, FrameType::StreamEnd).await,
        (2, json!({}))
    );
    polled
}

#[tokio::test]
async fn failed_job_egress_uses_only_recorded_facts_live_and_after_restart() {
    use crate::https::LocalFault;

    let (path, state, _) = enrolled_local_state();
    let state = Arc::new(state);
    let transport = LocalFault::Refused;
    let named_transport = Refusal::from(("cloud_unreachable".into(), transport.mark("failed")));
    assert_eq!(named_transport.code, transport.code());
    let failures = [
        (
            Refusal::new("restore_failed", "Installation may have changed files."),
            Some("restore_failed"),
        ),
        (
            Refusal::new("export_failed", "The output folder may be incomplete."),
            Some("export_failed"),
        ),
        (named_transport, None),
        (
            Refusal::new("clock_wrong", "A legacy clock diagnosis."),
            None,
        ),
        (
            Refusal::new(
                "publish_storage_ceiling_exceeded",
                "A legacy quota diagnosis.",
            ),
            None,
        ),
        (
            Refusal::with_detail(
                transport.code(),
                json!({
                    "message":"A legacy transport diagnosis.",
                    "causes":[{"module":"cortexkit-tls","code":"proxy_refused","group":"connection","started":"no"}]
                }),
            ),
            None,
        ),
    ];
    let mut expected = Vec::new();
    for (index, (refusal, cause)) in failures.into_iter().enumerate() {
        let id = [1 + index as u8; 16];
        let (kind, method) = if index == 0 {
            (BackupJobKind::Restore, RESTORE_STATUS)
        } else {
            (BackupJobKind::Export, EXPORT_STATUS)
        };
        let job = Arc::new(Job::new(id, Scope::read(&state).unwrap()));
        record(&state, id, kind, &job.status());
        *state.backup_jobs.active.lock().unwrap() = Some(Arc::clone(&job));
        job.finish(Err(refusal.uncertain()), &json!({}), kind);

        let mut observed = observe_status_and_watch(&state, id, method).await;
        expected.push((id, method, observed.clone()));
        let actual = observed.as_object_mut().unwrap().remove("causes");
        assert_eq!(
            actual,
            cause.map(|code| json!([{"code":code,"group":"other","started":"yes"}]))
        );
        let scope = Scope::read(&state).unwrap();
        let stored = scope
            .store
            .backup_job(scope.account, id, now_ms())
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&stored.status).unwrap(),
            observed
        );
        *state.backup_jobs.active.lock().unwrap() = None;
    }
    // Drop the entire state (including the active job and its store handle).
    // Its replacement can only obtain the recorded status from disk.
    drop(state);
    let (_, reopened) = ceremony_test_state_at(path);
    let state = Arc::new(reopened);
    recover_jobs(&state).unwrap();
    for (id, method, original) in expected {
        assert_eq!(observe_status_and_watch(&state, id, method).await, original);
    }
}

#[tokio::test]
async fn successful_cancel_never_enriches_a_finished_result_or_its_replay() {
    let (_path, state, _) = enrolled_local_state();
    let state = Arc::new(state);
    let id = [1; 16];
    let mut status = Status::planning(now_ms());
    status.phase = Phase::Done;
    let damaged = json!([{
        "entryId":"configs/database", "path":"old.db", "detail":"not sound",
        "sentence":"The database was restored as it is."
    }]);
    status.damaged = serde_json::from_value(damaged.clone()).unwrap();
    let origin = crate::restore_runtime::RestoreOrigin {
        author: [3; 16],
        this_machine: None,
    };
    status.result = Some(json!({"damaged":damaged, "warnings":[origin.warning().unwrap()]}));
    record(&state, id, BackupJobKind::Restore, &status);

    let mut observed = observe_status_and_watch(&state, id, RESTORE_STATUS).await;
    assert!(observed.get("causes").is_none());
    assert_eq!(
        observed["result"]["warnings"][0]
            .as_object_mut()
            .unwrap()
            .remove("causes"),
        Some(json!([{"code":"restore_origin_unknown","group":"other"}]))
    );
    assert_eq!(
        observed["damaged"][0]
            .as_object_mut()
            .unwrap()
            .remove("causes"),
        Some(
            json!([{"code":"restore_database_damaged_as_is","group":"other","values":{"module":{"id":"configs"}}}])
        )
    );
    assert_eq!(
        observed["result"]["damaged"][0]
            .as_object_mut()
            .unwrap()
            .remove("causes"),
        Some(
            json!([{"code":"restore_database_damaged_as_is","group":"other","values":{"module":{"id":"configs"}}}])
        )
    );
    assert_eq!(observed, status.json());

    let (writer, mut reader) = mpsc::channel(4);
    let params = json!({"jobId":hex16(&id),"requestKey":"finished"});
    for corr in [1, 2] {
        request(&state, &writer, corr, RESTORE_CANCEL, params.clone()).await;
        assert_eq!(
            next(&mut reader, FrameType::Response).await,
            (corr, status.json())
        );
    }
}

#[tokio::test]
async fn status_and_watch_keep_the_original_frame_when_causes_do_not_fit() {
    let (_path, state, _) = enrolled_local_state();
    let state = Arc::new(state);
    let id = [1; 16];
    let mut status = Status::planning(now_ms());
    status.fail(Refusal::new("restore_failed", ""));
    let limit = crate::reply::MAX_BODY_BYTES;
    let original_len = serde_json::to_vec(&json!({"result":status.json()}))
        .unwrap()
        .len();
    status.refusal.as_mut().unwrap().detail["message"] = json!("x".repeat(limit - original_len));
    record(&state, id, BackupJobKind::Restore, &status);

    let (writer, mut reader) = mpsc::channel(4);
    let params = json!({"jobId":hex16(&id)});
    request(&state, &writer, 1, RESTORE_STATUS, params.clone()).await;
    let response = reader.recv().await.unwrap();
    assert_eq!(
        (response.header.ty, response.header.corr),
        (FrameType::Response, 1)
    );
    assert_eq!(response.body.len(), limit);
    assert_eq!(
        response.body,
        serde_json::to_vec(&json!({"result":status.json()})).unwrap()
    );

    request(&state, &writer, 2, WATCH, params).await;
    let event = reader.recv().await.unwrap();
    assert_eq!(
        (event.header.ty, event.header.corr),
        (FrameType::StreamData, 2)
    );
    assert!(event.body.len() < limit);
    assert_eq!(event.body, serde_json::to_vec(&status.json()).unwrap());
    assert_eq!(
        next(&mut reader, FrameType::StreamEnd).await,
        (2, json!({}))
    );
}
