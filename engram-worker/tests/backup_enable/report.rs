use super::*;

const HOUR_MS: u64 = 3_600_000;
const DRAIN_SLACK_MS: u64 = 300_000;
const MISSING_RPC: &str = "usage-ingest-without-backup-started";

fn samples() -> Value {
    serde_json::from_str(include_str!(
        "../fixtures/backup-enable-vectors-v1/rpc.json"
    ))
    .unwrap()
}

fn stub(worker: &WorkerHarness, setup: &Setup, path: &str, body: Value) -> Value {
    let mut body = body;
    body["account"] = engram_core::ulid::encode(setup.account).into();
    control(
        worker,
        setup.account,
        json!({"op":"stub", "path":format!("/__stub/{path}"),"body":body}),
    )
}

fn received(worker: &WorkerHarness, setup: &Setup) -> Vec<Value> {
    stub(worker, setup, "received", json!({}))["backupStarts"]
        .as_array()
        .unwrap()
        .clone()
}

fn enable(worker: &WorkerHarness, setup: &Setup) {
    let att = setup.permission(now_secs(), "report");
    check(
        sent(setup.put(worker).body(setup.wrapper.clone()), &att),
        200,
        Some("stored"),
    );
    check(
        sent(setup.post(worker, MIN_QUOTA), &att),
        200,
        Some(r#"{"applied":true}"#),
    );
}

fn hour(worker: &WorkerHarness, setup: &Setup, now: u64) {
    control(worker, setup.account, json!({"op":"drain","now":now}));
}

fn wait_for_attempt(worker: &WorkerHarness, setup: &Setup) -> Vec<Value> {
    let expires = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let calls = received(worker, setup);
        if !calls.is_empty() {
            return calls;
        }
        assert!(
            std::time::Instant::now() < expires,
            "the genesis commit did not report immediately"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

#[test]
fn backup_started_retries_a_refusal_once_and_stops_on_unknown() {
    let Some(worker) = runtime() else { return };
    let mut id = [0; 16];
    id[15] = 1;
    let setup = Setup::new(id, 0x49);
    let samples = samples();
    let failure = &samples["account_not_active"]["reply"];
    let unknown = &samples["unknown"]["reply"];
    stub(
        &worker,
        &setup,
        "rules",
        json!({"backupStartedReplies":[failure, unknown]}),
    );
    let now = now_secs() * 1000;
    enable(&worker, &setup);
    let args = json!([samples["known"]["args"][0], b64url_encode(&setup.head)]);
    let initial = json!({"args":args,"reply":failure});
    assert_eq!(wait_for_attempt(&worker, &setup), vec![initial.clone()]);
    check(
        sent(
            setup.post(&worker, MIN_QUOTA),
            &setup.permission(now_secs(), "replay"),
        ),
        200,
        None,
    );
    assert_eq!(received(&worker, &setup), vec![initial.clone()]);
    hour(&worker, &setup, now + HOUR_MS + DRAIN_SLACK_MS);
    let expected = vec![initial, json!({"args":args,"reply":unknown})];
    assert_eq!(received(&worker, &setup), expected);
    hour(&worker, &setup, now + 2 * HOUR_MS + DRAIN_SLACK_MS);
    assert_eq!(received(&worker, &setup), expected);

    let legacy = Setup::new([0xb1; 16], 0x4a);
    let jwt = worker.client_for_account(legacy.account).unwrap();
    check(
        legacy
            .post(&worker, MIN_QUOTA)
            .bearer_auth(jwt.account_jwt())
            .send()
            .unwrap(),
        200,
        None,
    );
    hour(&worker, &legacy, now + HOUR_MS + DRAIN_SLACK_MS);
    assert!(received(&worker, &legacy).is_empty());
}

#[test]
fn backup_started_cannot_hold_up_the_genesis_reply() {
    let Some(worker) = runtime() else { return };
    let setup = Setup::new([0xb3; 16], 0x4c);
    stub(
        &worker,
        &setup,
        "rules",
        json!({"backupStartedDelayMs":4_500}),
    );
    let att = setup.permission(now_secs(), "slow-account-service");
    check(
        sent(setup.put(&worker).body(setup.wrapper.clone()), &att),
        200,
        Some("stored"),
    );
    // The request deadline expires before the stub answers backupStarted.
    check(
        sent(
            setup
                .post(&worker, MIN_QUOTA)
                .timeout(std::time::Duration::from_secs(3)),
            &att,
        ),
        200,
        Some(r#"{"applied":true}"#),
    );
    assert_eq!(wait_for_attempt(&worker, &setup).len(), 1);
}

#[test]
fn backup_started_survives_missing_rpc_and_retries_after_restart() {
    let Some(mut worker) = runtime() else { return };
    worker
        .with_worker_stopped(|dir| {
            std::fs::write(dir.join(MISSING_RPC), "").map_err(|error| error.to_string())
        })
        .unwrap();
    let setup = Setup::new([0xb2; 16], 0x4b);
    let now = now_secs() * 1000;
    enable(&worker, &setup);
    assert!(
        received(&worker, &setup).is_empty(),
        "the older service has no backupStarted RPC"
    );
    hour(&worker, &setup, now + HOUR_MS + DRAIN_SLACK_MS);
    assert!(received(&worker, &setup).is_empty());

    worker
        .with_worker_stopped(|dir| {
            std::fs::remove_file(dir.join(MISSING_RPC)).map_err(|error| error.to_string())
        })
        .unwrap();
    let samples = samples();
    let known = &samples["known"]["reply"];
    stub(
        &worker,
        &setup,
        "rules",
        json!({"backupStartedReplies":[known]}),
    );
    hour(&worker, &setup, now + 2 * HOUR_MS + DRAIN_SLACK_MS);
    let expected = vec![
        json!({"args":[engram_core::ulid::encode(setup.account), b64url_encode(&setup.head)],"reply":known}),
    ];
    assert_eq!(received(&worker, &setup), expected);
    hour(&worker, &setup, now + 3 * HOUR_MS + DRAIN_SLACK_MS);
    assert_eq!(received(&worker, &setup), expected);
}
