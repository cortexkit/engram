use super::*;

fn quiet_sql(acct: &Acct, action: &str, sql: &str) -> Value {
    let result = quiet_alarm_hook(
        acct,
        json!({"operation":"sweep_fixture","data":{"action":action,"sql":sql}}),
    );
    serde_json::from_str(&result).unwrap_or(Value::Null)
}

fn request_count(acct: &Acct) -> u64 {
    quiet_sql(
        acct,
        "query",
        "SELECT COALESCE(SUM(worker_requests),0) AS n FROM v2_usage_open",
    )[0]["n"]
        .as_u64()
        .unwrap()
}

fn read(acct: &Acct) {
    let response = acct.post_json(
        "session",
        &json!({"operation":"v3.container_read","session_ref":hex_of(&CANDIDATE_SESSION)}),
    );
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());
}

#[test]
fn deferred_read_usage_survives_a_failed_write_but_not_eviction() {
    let mut h =
        WorkerHarness::start(runtime_or_skip().expect("alarms require workerd"), &[]).unwrap();
    let acct = open(&h, [0xb4; 16], [0xb4; 32]);
    let _ = session_candidate(&acct, 1);
    let acquire = || {
        let response = acct.post_json(
            "session",
            &json!({"operation":"v3.device_lease","instance_id":hex_of(&CANDIDATE_INSTANCE)}),
        );
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    };
    acquire(); // Persist the setup's probe requests before taking the baseline.
    let before = request_count(&acct);
    read(&acct);
    read(&acct);
    assert_eq!(request_count(&acct), before);

    quiet_sql(&acct, "sql", "CREATE TRIGGER broken_meter BEFORE INSERT ON v2_usage_open BEGIN SELECT RAISE(ABORT,'meter write failed'); END");
    acquire();
    assert_eq!(request_count(&acct), before);
    quiet_sql(&acct, "sql", "DROP TRIGGER broken_meter");
    acquire();
    assert_eq!(request_count(&acct), before + 3);

    read(&acct);
    assert_eq!(request_count(&acct), before + 3);
    h.restart().unwrap();
    quiet_alarm_hook(&acct, json!({"operation":"manual_alarms","paused":true}));
    acquire();
    assert_eq!(request_count(&acct), before + 4);
}
