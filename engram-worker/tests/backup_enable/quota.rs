use super::*;
use engram_core::control::LifecycleAct;

/// A `quota_set` with the account sign-in writes the account's whole row of
/// settings and counters back, not only the limit. A retention policy that a
/// computer signed is saved while the request is on its way, and it has to stay.
#[test]
fn an_unsigned_quota_change_undoes_nothing_that_was_committed_meanwhile() {
    let Some(mut worker) = runtime() else { return };
    let id = [0xb5; 16];
    let setup = Setup::new(id, 0x4b);
    let att = setup.permission(now_secs(), "quota");
    check(
        sent(setup.put(&worker).body(setup.wrapper.clone()), &att),
        200,
        None,
    );
    check(sent(setup.post(&worker, MIN_QUOTA), &att), 200, None);
    let client = worker.client_for_account(id).unwrap();
    let pause = |armed| {
        let mut body = json!({"op":"purge_pause", "stage":"quota_commit"});
        if let Some(armed) = armed {
            body["armed"] = Value::Bool(armed);
        }
        control(&worker, id, body)["entered"] == true
    };
    let send = |body: Value| {
        let sent = client.post_v2(id, "lifecycle", &body, V2Credential::AccountJwt);
        let sent = sent.unwrap();
        assert_eq!(sent.status, 200, "{}", sent.text());
    };
    pause(Some(true));
    std::thread::scope(|scope| {
        let raise = json!({"operation":"quota_set", "quota_bytes": MIN_QUOTA + 1});
        let pending = scope.spawn(|| send(raise));
        let until = std::time::Instant::now() + std::time::Duration::from_secs(8);
        while !pause(None) {
            assert!(
                std::time::Instant::now() < until,
                "the request did not reach the pause"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let policy = sign_record(
            setup.head,
            1,
            &setup.signer,
            RecordBody::Lifecycle(LifecycleAct::RetentionPolicySet {
                keep_generations: 3,
                keep_days: Some(90),
            }),
        );
        send(json!({"operation":"signed_act", "record":record_to_bytes(&policy)}));
        pause(Some(false));
        pending.join().unwrap();
    });
    let sql = "SELECT quota_bytes,retention_keep_generations,retention_keep_days FROM v2_registers";
    let rows = worker.account_rows(id, sql).unwrap();
    let row: Vec<_> = rows[0].iter().map(|value| value.as_deref()).collect();
    let quota = (MIN_QUOTA + 1).to_string();
    assert_eq!(row, [Some(quota.as_str()), Some("3"), Some("90")]);
}
