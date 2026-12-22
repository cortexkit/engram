use super::*;

fn upload(worker: &WorkerHarness, setup: &Setup, permission: &str) {
    check(
        sent(setup.put(worker).body(setup.wrapper.clone()), permission),
        200,
        Some("stored"),
    );
}

fn wrapper_status(worker: &WorkerHarness, setup: &Setup) -> u16 {
    worker
        .client_for_account(setup.account)
        .unwrap()
        .get_wrapper(&setup.locator, V2Credential::AccountJwt)
        .unwrap()
        .status
}

fn wait_for_deleted(worker: &WorkerHarness, setup: &Setup) {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(8);
    while wrapper_status(worker, setup) != 404 {
        assert!(
            std::time::Instant::now() < until,
            "retired recovery copy remained in R2"
        );
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

#[test]
fn abandoned_wrappers_make_room_and_genesis_only_charges_its_own_copy() {
    let Some(worker) = runtime() else { return };
    let id = [0xbb; 16];
    let mut a = Setup::new(id, 0x80);
    let b = Setup::new(id, 0x7f);
    let c = Setup::new(id, 0x7e);
    let a_att = a.permission(now_secs(), "a");
    upload(&worker, &a, &a_att);
    std::thread::sleep(std::time::Duration::from_millis(20));
    upload(&worker, &b, &b.permission(now_secs(), "b"));
    upload(&worker, &c, &c.permission(now_secs(), "c"));
    wait_for_deleted(&worker, &a);
    assert_eq!(
        wrapper_status(&worker, &b),
        200,
        "the newer abandoned copy stays"
    );
    check(
        sent(a.post(&worker, MIN_QUOTA), &a_att),
        409,
        Some("recovery_copy_missing"),
    );

    upload(&worker, &a, &a_att);
    wait_for_deleted(&worker, &b);
    a.wrapper[4] ^= 1;
    check(
        sent(
            a.post(&worker, MIN_QUOTA),
            &a.permission(now_secs(), "different-hash"),
        ),
        409,
        Some("recovery_copy_missing"),
    );
    check(
        sent(a.post(&worker, MIN_QUOTA), &a_att),
        200,
        Some(r#"{"applied":true}"#),
    );
    wait_for_deleted(&worker, &c);
    assert_eq!(wrapper_status(&worker, &a), 200);
    let client = worker.client_for_account(id).unwrap();
    assert_eq!(
        client.state(id).unwrap().json().unwrap()["used_bytes"].as_u64(),
        Some(a.wrapper.len() as u64)
    );
}

fn leftovers(worker: &WorkerHarness, id: [u8; 16]) -> (Setup, Setup) {
    let a = Setup::new(id, 0x65);
    let b = Setup::new(id, 0x64);
    upload(worker, &a, &a.permission(now_secs(), "leftover-a"));
    std::thread::sleep(std::time::Duration::from_millis(20));
    upload(worker, &b, &b.permission(now_secs(), "leftover-b"));
    (a, b)
}

#[test]
fn abandoned_wrapper_cleanup_survives_restart_after_ownership_changes() {
    let Some(mut worker) = runtime() else { return };
    let id = [0xbc; 16];
    let (a, b) = leftovers(&worker, id);
    let c = Setup::new(id, 0x63);
    control(
        &worker,
        id,
        json!({"op":"purge_pause", "stage":"wrapper_retirement", "armed":true}),
    );
    let upload = c
        .put(&worker)
        .body(c.wrapper.clone())
        .header(HEADER, c.permission(now_secs(), "replacement"));
    std::thread::scope(|scope| {
        let interrupted = scope.spawn(move || upload.send());
        let until = std::time::Instant::now() + std::time::Duration::from_secs(8);
        while control(
            &worker,
            id,
            json!({"op":"purge_pause", "stage":"wrapper_retirement"}),
        )["entered"]
            != true
        {
            assert!(
                std::time::Instant::now() < until,
                "replacement did not reach post-commit pause"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert_eq!(
            wrapper_status(&worker, &a),
            200,
            "R2 delete has not run yet"
        );
        assert_eq!(
            wrapper_status(&worker, &c),
            200,
            "replacement bytes are stored"
        );
        worker.restart().unwrap();
        assert!(
            interrupted.join().unwrap().is_err(),
            "restart interrupted the eviction request"
        );
    });
    wait_for_deleted(&worker, &a);
    assert_eq!(wrapper_status(&worker, &b), 200);
    assert_eq!(wrapper_status(&worker, &c), 200);
}

#[test]
fn abandoned_wrapper_cleanup_retries_an_r2_delete_on_the_unenrolled_alarm() {
    let Some(worker) = runtime() else { return };
    let id = [0xbd; 16];
    let (a, b) = leftovers(&worker, id);
    let c = Setup::new(id, 0x62);
    let client = worker.client_for_account(id).unwrap();
    let response = client
        .post_v2(
            id,
            "test-usage?quiet=1",
            &json!({"op":"wrapper_delete_fail_once"}),
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    upload(
        &worker,
        &c,
        &c.permission(now_secs(), "replacement-with-delete-failure"),
    );
    wait_for_deleted(&worker, &a);
    let logs = worker.logs();
    assert!(
        logs.contains("deleting replaced bootstrap recovery copy"),
        "the request must have exercised the failed R2 delete"
    );
    assert!(
        logs.contains(r#""route":"bootstrap-wrapper-retirement""#),
        "the alarm must have retired the copy before enrollment"
    );
    assert_eq!(wrapper_status(&worker, &b), 200);
    assert_eq!(wrapper_status(&worker, &c), 200);
    assert_eq!(client.state(id).unwrap().status, 404);
}

#[test]
fn stale_legacy_genesis_cannot_replace_a_standalone_commit() {
    let Some(worker) = runtime() else { return };
    let id = [0xbe; 16];
    let legacy = Setup::new(id, 0x61);
    let setup = Setup::new(id, 0x60);
    let att = setup.permission(now_secs(), "standalone-winner");
    upload(&worker, &setup, &att);
    let mut client = worker.client_for_account(id).unwrap();
    let pause = |armed| {
        let mut body = json!({"op":"purge_pause", "stage":"legacy_genesis_commit"});
        if let Some(armed) = armed {
            body["armed"] = Value::Bool(armed);
        }
        control(&worker, id, body)["entered"] == true
    };
    pause(Some(true));
    let legacy_request = legacy
        .post(&worker, MIN_QUOTA)
        .bearer_auth(client.account_jwt());
    std::thread::scope(|scope| {
        let pending = scope.spawn(move || legacy_request.send().unwrap());
        let until = std::time::Instant::now() + std::time::Duration::from_secs(8);
        while !pause(None) {
            assert!(
                std::time::Instant::now() < until,
                "legacy request did not reach the pre-commit pause"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let first = sent(setup.post(&worker, MIN_QUOTA), &att);
        pause(Some(false));
        check(first, 200, Some(r#"{"applied":true}"#));
        check(pending.join().unwrap(), 409, Some("genesis_exists"));
    });
    client
        .mint_worker_token(id, &setup.signer, setup.head, 1)
        .unwrap();
}
