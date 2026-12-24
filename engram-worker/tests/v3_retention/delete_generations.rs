use super::*;

#[path = "delete_generations/reclamation.rs"]
mod reclamation;
#[path = "delete_generations/removed_computer.rs"]
mod removed_computer;

fn report(t: &Test, key: &SigningKey, version: u32) {
    let pubkey = hex(key.verifying_key().as_bytes());
    t.sql(format!(
        "INSERT INTO v2_control_readers VALUES(x'{pubkey}',{version}) \
         ON CONFLICT(pubkey) DO UPDATE SET control_reader=excluded.control_reader"
    ));
}

fn wire(t: &Test, ranks: &[(u64, [u8; 16])]) -> Vec<u8> {
    control::record_to_bytes(&control::sign_record(
        t.head,
        t.seq + 1,
        &t.key,
        RecordBody::Lifecycle(LifecycleAct::DeleteGenerations {
            device: DEVICE,
            ranks: ranks.to_vec(),
        }),
    ))
}

fn send(t: &Test, record: &[u8]) -> HttpResponse {
    t.client
        .post_v2(
            t.account,
            "lifecycle",
            &json!({"operation":"signed_act","record":record}),
            V2Credential::WorkerToken,
        )
        .unwrap()
}

fn snapshot(t: &Test) -> [Value; 4] {
    [
        t.query("SELECT rank,state,quarantined_at,hex(manifest_id) AS manifest FROM v3_generations ORDER BY device,rank"),
        t.query("SELECT seq,hex(wire) AS wire FROM v2_control_chain ORDER BY seq"),
        t.query("SELECT hex(control_head) AS head FROM v2_control_meta"),
        t.query("SELECT kind,cursor,deadline FROM v2_tasks WHERE kind=100"),
    ]
}

fn refused(t: &Test, record: &[u8], code: &str, detail: Value) {
    let before = snapshot(t);
    assert_eq!(
        expect(&send(t, record), 409),
        json!({"code":code,"detail":detail})
    );
    assert_eq!(
        snapshot(t),
        before,
        "refusal must not change rows, chain, or retention wake"
    );
}

fn rank_refusal(generation: u64, reason: &str) -> Value {
    json!({"generation":generation,"reason":reason})
}

#[test]
fn delete_generations_refuses_pin_open_source_overflow_and_manifest_races() {
    let (_h, t) = setup();
    let now = t.now();
    t.pause_at(now);
    report(&t, &t.key, 1);
    t.seed(DEVICE, 1, 0, None, now, false, false);
    t.seed(DEVICE, 2, 0, None, now, true, false);
    t.seed(DEVICE, 3, 0, None, now, false, false);
    let record = wire(&t, &[(3, id16(3)), (1, id16(1))]);

    expect(&t.pin(60, 1, now + HOUR), 200);
    refused(
        &t,
        &record,
        "restore_point_in_use",
        json!({"ranks":[rank_refusal(1,"in_use")]}),
    );
    t.release(60);

    t.fixture(json!({"action":"source","device":DEVICE,"rank":1,"open":true}));
    refused(
        &t,
        &record,
        "restore_point_in_use",
        json!({"ranks":[rank_refusal(1,"in_use")]}),
    );

    // The rank-1 reservation expires later than every one of the 40
    // reservations naming only rank 2, so the index scan cannot see it.
    t.fixture(json!({"action":"legacy_sources","device":DEVICE,"rank":2,"expires_at":now+HOUR}));
    let prefix = t.query("SELECT hex(pub_id) AS id FROM v3_reservations INDEXED BY v3_reservations_state_expires_at WHERE state=0 LIMIT 33");
    assert_eq!(prefix.as_array().unwrap().len(), 33);
    assert!(prefix
        .as_array()
        .unwrap()
        .iter()
        .all(|row| row["id"] != "63".repeat(16)));
    refused(
        &t,
        &record,
        "restore_point_in_use",
        json!({"ranks":[rank_refusal(3,"in_use"),rank_refusal(1,"in_use")]}),
    );
    t.sql("DELETE FROM v3_reservations");

    t.sql("UPDATE v3_generations SET manifest_id=zeroblob(16) WHERE rank=1");
    refused(
        &t,
        &record,
        "restore_point_changed",
        json!({"ranks":[rank_refusal(1,"changed")]}),
    );
}

#[test]
fn delete_generations_reports_first_reason_per_rank_and_highest_code() {
    let (_h, t) = setup();
    t.enroll(DEVICE);
    let now = t.now();
    t.pause_at(now);
    report(&t, &t.key, 1);
    t.seed(DEVICE, 1, 2, None, now, false, true);
    t.seed(DEVICE, 2, 0, None, now, true, false);
    t.seed(DEVICE, 3, 3, Some(17), now, false, false);
    t.seed(DEVICE, 4, 0, None, now, false, false);
    t.seed(DEVICE, 5, 0, None, now, false, false);
    t.seed(DEVICE, 7, 3, Some(18), now, false, false);
    t.fixture(json!({"action":"source","device":DEVICE,"rank":4,"open":true}));
    t.fixture(json!({"action":"floors","device":DEVICE,"rank":4,"entries":[[id16(22),0]]}));

    // Rank 7 is Removing, but the wrong manifest takes precedence. Rank 4
    // has both an open source and an active floor; rank 5 could be deleted.
    let targets = [
        (1, id16(1)),
        (4, id16(4)),
        (2, id16(2)),
        (3, id16(3)),
        (7, id16(0)),
        (6, id16(6)),
    ];
    let reasons = [
        "holds_last_copy",
        "in_use",
        "newest",
        "removing",
        "changed",
        "changed",
    ];
    let codes = [
        "restore_point_holds_last_copy",
        "restore_point_in_use",
        "restore_point_is_newest",
        "restore_point_deleted",
        "restore_point_changed",
        "restore_point_changed",
    ];
    for (count, code) in codes.into_iter().enumerate() {
        let mut selected = targets[..=count].to_vec();
        let failed: Vec<_> = selected
            .iter()
            .zip(reasons)
            .map(|((rank, _), reason)| rank_refusal(*rank, reason))
            .collect();
        selected.push((5, id16(5)));
        refused(&t, &wire(&t, &selected), code, json!({"ranks":failed}));
    }
    assert_eq!(snapshot(&t)[0][2]["quarantined_at"], 17);
}

fn append_roster(t: &mut Test, body: RecordBody, devices: &[[u8; 16]]) {
    let record = control::sign_record(t.head, t.seq + 1, &t.key, body);
    let new_head = control::record_hash(&record);
    expect(
        &t.client
            .post_v2(
                t.account,
                "roster",
                &json!({
                    "operation":"control_head_cas", "expected_head":t.head,
                    "new_head":new_head, "seq":record.seq,
                    "record":control::record_to_bytes(&record), "devices":devices,
                }),
                V2Credential::WorkerToken,
            )
            .unwrap(),
        200,
    );
    t.head = new_head;
    t.seq = record.seq;
}

#[test]
fn delete_generations_checks_every_active_devices_latest_control_reader() {
    let (_h, mut t) = setup();
    let now = t.now();
    t.pause_at(now);
    let other = SigningKey::from_bytes(&[44; 32]);
    let other_pubkey = other.verifying_key().to_bytes();
    let other_id = engram_core::cloud::sync::device_pseudonym(&other_pubkey);
    let own = engram_core::cloud::sync::device_pseudonym(t.key.verifying_key().as_bytes());
    append_roster(
        &mut t,
        RecordBody::RosterAdd {
            new_pubkey: other_pubkey,
            device_pseudonym: other_id,
            ts: 2,
        },
        &[own, other_id],
    );
    t.seed(DEVICE, 1, 0, None, now, false, false);
    let record = wire(&t, &[(1, id16(1))]);
    let mut missing = [own, other_id];
    missing.sort_unstable();
    let code = "delete_not_supported_by_all_computers";
    refused(
        &t,
        &record,
        code,
        json!({"computers":missing.iter().map(|id| hex(id)).collect::<Vec<_>>()}),
    );
    report(&t, &t.key, 1);
    let detail = json!({"computers":[hex(&other_id)]});
    refused(&t, &record, code, detail.clone());
    report(&t, &other, 2);
    report(&t, &other, 0);
    refused(&t, &record, code, detail);

    append_roster(
        &mut t,
        RecordBody::RosterRevoke {
            revoked_pubkey: other_pubkey,
            reason_class: 1,
            ts: 3,
        },
        &[own],
    );
    let record = control::sign_record(
        t.head,
        t.seq + 1,
        &t.key,
        RecordBody::Lifecycle(LifecycleAct::DeleteGenerations {
            device: other_id,
            ranks: vec![(1, id16(1))],
        }),
    );
    t.seed(other_id, 1, 2, None, now, false, false);
    expect(&send(&t, &control::record_to_bytes(&record)), 200);
    assert_eq!(
        t.state(other_id, 1),
        Some(3),
        "an active signer may target a revoked device"
    );
    assert_eq!(t.state(DEVICE, 1), Some(0));
}

#[test]
fn delete_generations_stamps_current_scan_and_replays_after_a_cold_fold() {
    let (mut harness, mut t) = setup();
    let now = t.now();
    t.pause_at(now);
    report(&t, &t.key, 1);
    t.seed(DEVICE, 1, 0, None, now, false, false);
    t.seed(DEVICE, 2, 1, Some(now - 1), now, false, false);
    t.seed(DEVICE, 3, 2, None, now, false, false);
    t.seed(DEVICE, 4, 0, None, now, true, false);
    t.sql("DELETE FROM v2_tasks WHERE kind=100");
    t.sql(format!(
        "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(100,'','41',{})",
        now + HOUR
    ));
    let event_seq = t.query("SELECT event_seq FROM v2_registers");
    let record = wire(&t, &[(1, id16(1)), (2, id16(2)), (3, id16(3))]);
    let different = wire(&t, &[(1, id16(1))]);
    let committed = expect(&send(&t, &record), 200);
    let head = control::record_hash(&control::record_from_bytes(&record).unwrap());
    assert_eq!(committed, json!({"applied":true,"control_head":hex(&head)}));
    let after = snapshot(&t);
    for row in &after[0].as_array().unwrap()[..3] {
        assert_eq!(row["state"], 3);
        assert_eq!(row["quarantined_at"], 41);
    }
    assert_eq!(after[0][3]["state"], 0);
    assert_eq!(after[1][1]["wire"], hex(&record).to_uppercase());
    assert_eq!(after[1].as_array().unwrap().len(), 2);
    assert_eq!(after[3], json!([{"kind":100,"cursor":"41","deadline":now}]));
    assert_eq!(t.query("SELECT event_seq FROM v2_registers"), event_seq);

    assert_eq!(expect(&send(&t, &record), 200), committed);
    assert_eq!(
        expect(&send(&t, &different), 409)["code"],
        "control_head_mismatch"
    );
    assert_eq!(snapshot(&t), after);

    t.head = head;
    t.seq = 1;
    harness.with_worker_stopped(|_| Ok(())).unwrap();
    t.pause_at(now);
    expect(
        &t.signed(LifecycleAct::QuotaRaise {
            quota_bytes: 2_000_000,
        }),
        200,
    );
    assert_eq!(
        t.query("SELECT quota_bytes FROM v2_registers")[0]["quota_bytes"],
        2_000_000
    );

    let after_quota = snapshot(&t);
    assert_eq!(after_quota[1].as_array().unwrap().len(), 3);
    assert_eq!(expect(&send(&t, &record), 200), committed);
    assert_eq!(snapshot(&t), after_quota);
}

#[test]
fn delete_generations_rolls_back_the_transition_and_wake_if_append_fails() {
    let (_h, t) = setup();
    let now = t.now();
    t.pause_at(now);
    report(&t, &t.key, 1);
    t.seed(DEVICE, 1, 0, None, now, false, false);
    t.sql("DELETE FROM v2_tasks WHERE kind=100");
    t.sql(
        "CREATE TRIGGER refuse_control_append BEFORE INSERT ON v2_control_chain \
         WHEN NEW.seq=1 BEGIN SELECT RAISE(ABORT,'test append failure'); END",
    );

    let record = wire(&t, &[(1, id16(1))]);
    let before = snapshot(&t);
    expect(&send(&t, &record), 500);
    assert_eq!(snapshot(&t), before);

    t.sql("DROP TRIGGER refuse_control_append");
    expect(&send(&t, &record), 200);
    assert_eq!(t.state(DEVICE, 1), Some(3));
}
