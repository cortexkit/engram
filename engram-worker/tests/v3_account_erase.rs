//! Account service orders use a named binding to the real local Worker.
use ed25519_dalek::SigningKey;
use engram_core::{
    client_ops::PublishClaim,
    cloud::{
        sync::device_pseudonym,
        v3::{claim::*, publish_wire, session::Hex},
    },
    control::{self, RecordBody},
    envelope::{self, Encoding, ObjectContext, ObjectType},
    ulid,
};
use engram_worker_harness::{
    self as runtime, HttpResponse, V2Credential, WorkerClient, WorkerHarness,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

const CLOCK: &str = "x-engram-test-now-ms";
const HOUR: u64 = 3_600_000;
const UPLOAD_WINDOW: u64 = 180_000;
const ACCOUNT: [u8; 16] = [0x73; 16];
const DELETE: [u8; 16] = [0x72; 16];

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn expect(reply: HttpResponse, status: u16) -> Value {
    assert_eq!(reply.status, status, "{}: {}", reply.path, reply.text());
    reply.json().unwrap_or(Value::Null)
}

fn fixture(harness: &WorkerHarness, operation: &str, body: Value, status: u16) -> Value {
    let response = runtime::local_http_client()
        .build()
        .unwrap()
        .post(format!(
            "{}/__account-erase-test/{operation}",
            harness.base_url()
        ))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .unwrap();
    let actual = response.status().as_u16();
    let text = response.text().unwrap();
    assert_eq!(actual, status, "{operation}: {text}");
    serde_json::from_str(&text).unwrap()
}

fn order(account: [u8; 16], deletion: [u8; 16]) -> Value {
    json!({"account_id":ulid::encode(account), "deletion_id":ulid::encode(deletion), "started_at_ms": 0})
}

fn assert_erased_at_call(reply: Value, before: u64) -> u64 {
    let erased_at = reply["erased_at_ms"].as_u64().unwrap();
    assert_eq!(reply, json!({"state":"erased", "erased_at_ms":erased_at}));
    assert!(
        (before..=now()).contains(&erased_at),
        "not the time of this call: {erased_at}"
    );
    erased_at
}

fn complete_erase_call(harness: &WorkerHarness, order: Value) -> u64 {
    let before = now();
    assert_erased_at_call(fixture(harness, "erase", order, 200), before)
}

fn start() -> Option<WorkerHarness> {
    let wrangler = runtime::runtime_or_skip()?;
    Some(
        WorkerHarness::start_with_bindings(
            wrangler,
            &[],
            runtime::HarnessBindings {
                cloud_plane_version: 3,
                ..Default::default()
            },
        )
        .unwrap(),
    )
}

fn mark(harness: &WorkerHarness, marker: &str) {
    std::fs::write(harness.persist_dir().join(marker), "").unwrap();
}

fn post_object_count(
    harness: &WorkerHarness,
    account: [u8; 16],
    body: Value,
    at: u64,
) -> reqwest::blocking::Response {
    runtime::local_http_client()
        .build()
        .unwrap()
        .post(format!(
            "{}/__read-analytics-test/count?account={}",
            harness.base_url(),
            runtime::hex(&account)
        ))
        .header(CLOCK, at.to_string())
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .unwrap()
}

struct Account {
    client: WorkerClient,
    genesis: Value,
    head: [u8; 32],
}

impl Account {
    fn enroll(harness: &WorkerHarness) -> Self {
        let mut client = harness.client_for_account(ACCOUNT).unwrap();
        let key = SigningKey::from_bytes(&[32; 32]);
        let device = device_pseudonym(&key.verifying_key().to_bytes());
        let locator = [43; 32];
        let mut wrapper = vec![0; 80];
        wrapper[..4].copy_from_slice(b"ENGW");
        expect(
            client
                .put_wrapper(&locator, &wrapper, V2Credential::AccountJwt)
                .unwrap(),
            200,
        );
        let record = control::sign_record(
            [0; 32],
            0,
            &key,
            RecordBody::Genesis {
                account_id: ACCOUNT,
                keyset_id: [2; 16],
                device_pseudonym: device,
                recovery_authority_pubkey: SigningKey::from_bytes(&[33; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [3; 32],
                wrapper_locator: locator,
                ts: 1,
            },
        );
        let head = control::record_hash(&record);
        let genesis = json!({"operation":"genesis_create","account_generation":1,
            "quota_bytes":1_000_000,"control_head":head,
            "control_record":control::record_to_bytes(&record),"device":device});
        expect(
            client
                .post_v2(ACCOUNT, "lifecycle", &genesis, V2Credential::AccountJwt)
                .unwrap(),
            200,
        );
        client.mint_worker_token(ACCOUNT, &key, head, 1).unwrap();
        Self {
            client,
            genesis,
            head,
        }
    }

    fn publish(&self, request: publish_wire::Request, at: u64) -> publish_wire::Reply {
        let body = serde_json::to_value(publish_wire::Envelope {
            control_head: Hex(self.head),
            request,
        })
        .unwrap();
        serde_json::from_value(expect(
            self.client
                .post_v2_with_header(
                    ACCOUNT,
                    "publish",
                    &body,
                    V2Credential::WorkerToken,
                    CLOCK,
                    &at.to_string(),
                )
                .unwrap(),
            200,
        ))
        .unwrap()
    }

    fn alarm(&self, at: u64) {
        expect(
            self.client
                .post_v2_with_header(
                    ACCOUNT,
                    "test-usage?erase-alarm=1",
                    &json!({}),
                    V2Credential::AccountJwt,
                    CLOCK,
                    &at.to_string(),
                )
                .unwrap(),
            200,
        );
    }

    fn assert_deleted_routes(&self) {
        let genesis = self
            .client
            .post_v2(
                ACCOUNT,
                "lifecycle",
                &self.genesis,
                V2Credential::AccountJwt,
            )
            .unwrap();
        assert_eq!(expect(genesis, 403)["code"], "account_deleted");
        let device = self
            .client
            .get_v2(ACCOUNT, "generations", V2Credential::WorkerToken)
            .unwrap();
        assert_eq!(expect(device, 403)["code"], "account_deleted");
        let mut wrapper = vec![0; 80];
        wrapper[..4].copy_from_slice(b"ENGW");
        let put = self
            .client
            .put_wrapper(&[45; 32], &wrapper, V2Credential::AccountJwt)
            .unwrap();
        assert_eq!(expect(put, 403)["code"], "account_deleted");
    }
}

fn object(marker: u8) -> (PublishClaim, Vec<u8>) {
    let wire = envelope::seal(
        &[19; 32],
        &ObjectContext {
            account_id: ACCOUNT,
            keyset_id: [2; 16],
            key_epoch: 0,
            object_type: ObjectType::Chunk,
            object_id: [marker; 16],
            encoding: Encoding::Raw,
        },
        &[marker; 24],
        &[marker; 32],
    )
    .unwrap();
    (
        PublishClaim {
            object_id: [marker; 16],
            object_type: ObjectType::Chunk as u8,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        },
        wire,
    )
}

fn put(
    harness: &WorkerHarness,
    account: &Account,
    object: &(PublishClaim, Vec<u8>),
    header: ClaimHeader,
) {
    let response = runtime::local_http_client()
        .build()
        .unwrap()
        .put(format!(
            "{}/o/{}",
            harness.base_url(),
            runtime::hex(&object.0.object_id)
        ))
        .bearer_auth(account.client.worker_token().unwrap())
        .header(CLAIM_HEADER, header.encode())
        .body(object.1.clone())
        .send()
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());
}

#[test]
fn account_service_erases_rows_and_late_uploads_through_named_rpc() {
    let Some(mut harness) = start() else { return };
    use publish_wire::{Reply, Request};
    mark(&harness, "account-erase-test");
    mark(&harness, "read-analytics-test");
    mark(&harness, "account-state-enabled");
    harness.restart().unwrap();
    let account = Account::enroll(&harness);
    let erase = order(ACCOUNT, DELETE);
    let disabled = fixture(&harness, "erase", erase.clone(), 409);
    assert_eq!(disabled["code"], "account_erase_not_enabled");
    expect(account.client.state(ACCOUNT).unwrap(), 200);

    mark(&harness, "account-erase-enabled");
    harness.restart().unwrap();
    for path in [
        "/internal/account-erase".to_owned(),
        format!("/a/{}/account-erase", runtime::hex(&ACCOUNT)),
        "/internal/cleanup-control".to_owned(),
        format!("/a/{}/cleanup-control", runtime::hex(&ACCOUNT)),
        format!("/a/{}/internal/cleanup-control", runtime::hex(&ACCOUNT)),
    ] {
        let public = runtime::local_http_client()
            .build()
            .unwrap()
            .post(format!("{}{path}", harness.base_url()))
            .bearer_auth(account.client.account_jwt())
            .body(erase.to_string())
            .send()
            .unwrap();
        assert_eq!(public.status(), 404, "{path}: {}", public.text().unwrap());
    }
    let unknown_id = [0x71; 16];
    let unknown_order = order(unknown_id, DELETE);
    let unknown_erased = complete_erase_call(&harness, unknown_order.clone());
    let unknown_client = harness.client_for_account(unknown_id).unwrap();
    assert_eq!(
        expect(unknown_client.state(unknown_id).unwrap(), 403)["code"],
        "account_deleted"
    );
    // Let the wall clock advance so a saved first-reply timestamp cannot pass.
    std::thread::sleep(std::time::Duration::from_millis(2));
    assert!(complete_erase_call(&harness, unknown_order.clone()) > unknown_erased);
    let mut invalid = erase.clone();
    invalid["orgs"] = json!(["not-an-organization-id"]);
    assert_eq!(
        fixture(&harness, "erase", invalid, 409)["code"],
        "invalid_account_erase_order"
    );
    let mut missing_time = erase.clone();
    missing_time
        .as_object_mut()
        .unwrap()
        .remove("started_at_ms");
    assert_eq!(
        fixture(&harness, "erase", missing_time, 409)["code"],
        "invalid_account_erase_order"
    );
    for bad_time in [json!(-1), json!(1.5), json!("1"), Value::Null] {
        let mut invalid = erase.clone();
        invalid["started_at_ms"] = bad_time;
        assert_eq!(
            fixture(&harness, "erase", invalid, 409)["code"],
            "invalid_account_erase_order"
        );
    }

    expect(
        account
            .client
            .post_v2(
                ACCOUNT,
                "test-v3?quiet_wipe=1",
                &json!({"operation":"manual_alarms","paused":true}),
                V2Credential::AccountJwt,
            )
            .unwrap(),
        200,
    );
    let received = json!({"account":ulid::encode(ACCOUNT)});
    let initial_drain = now() + HOUR;
    expect(
        account
            .client
            .post_v2(
                ACCOUNT,
                "test-usage?quiet=1",
                &json!({"op":"drain","now":initial_drain}),
                V2Credential::AccountJwt,
            )
            .unwrap(),
        200,
    );
    let sent = fixture(&harness, "received", received.clone(), 200);
    for property in ["batches", "accountStates"] {
        assert!(!sent[property].as_array().unwrap().is_empty(), "{sent}");
    }

    let objects = [object(0x20), object(0x21)];
    let claims = objects.iter().map(|o| o.0.clone()).collect::<Vec<_>>();
    let pub_id = Hex([0x13; 16]);
    let claim_at = initial_drain + HOUR;
    account.publish(
        Request::Reserve {
            pub_id,
            bytes: claims.iter().map(|c| c.wire_len).sum(),
            expires_at: claim_at + 600_000,
            sources: vec![],
        },
        claim_at,
    );
    let Reply::Claimed {
        batch_id,
        expires_at,
        receipts,
    } = account.publish(
        Request::ClaimBatch {
            pub_id,
            batch_seq: 0,
            claims,
        },
        claim_at,
    )
    else {
        panic!("expected a claim reply")
    };
    let header = |index: usize| ClaimHeader {
        batch_id: batch_id.0,
        object_type: objects[index].0.object_type,
        wire_len: objects[index].0.wire_len,
        wire_b3: objects[index].0.wire_b3,
        expires_at,
        mac: receipts[index].0,
    };
    put(&harness, &account, &objects[0], header(0));
    let prefix = json!({"prefix":format!("{}/", runtime::hex(&ACCOUNT))});
    assert_eq!(
        fixture(&harness, "bucket", prefix.clone(), 200)["keys"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let erasing = json!({"state":"erasing"});
    let other_id = order(ACCOUNT, [0x77; 16]);
    let accepted_before = now();
    let mut with_orgs = erase.clone();
    with_orgs["orgs"] = json!([ulid::encode([0x34; 16])]);
    assert_eq!(fixture(&harness, "erase", with_orgs, 200), erasing);
    assert_eq!(fixture(&harness, "erase", erase.clone(), 200), erasing);
    assert_eq!(fixture(&harness, "erase", other_id.clone(), 200), erasing);
    account.assert_deleted_routes();

    account.alarm(accepted_before);
    assert_eq!(
        fixture(&harness, "bucket", prefix.clone(), 200)["keys"],
        json!([])
    );
    // The edge is stateless: a claim and token minted before the order can
    // still land bytes after both admission closed and the first pass ran.
    put(&harness, &account, &objects[1], header(1));
    assert_eq!(
        fixture(&harness, "bucket", prefix.clone(), 200)["keys"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    account.alarm(expires_at + UPLOAD_WINDOW - 1);
    assert_eq!(fixture(&harness, "erase", erase.clone(), 200), erasing);
    let deadline = format!("\"deadline_ms\":{}", expires_at + UPLOAD_WINDOW);
    assert!(harness
        .logs()
        .lines()
        .any(|line| line.contains("engram_erase_wait")
            && line.contains("late_uploads")
            && line.contains(&deadline)));
    assert_eq!(
        fixture(&harness, "bucket", prefix.clone(), 200)["keys"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let mut first_erased_at = None;
    for _ in 0..10 {
        account.alarm(expires_at + UPLOAD_WINDOW + 1);
        let before = now();
        let reply = fixture(&harness, "erase", erase.clone(), 200);
        if reply["state"] == "erased" {
            first_erased_at = Some(assert_erased_at_call(reply, before));
            break;
        }
        assert_eq!(reply, erasing);
    }
    let first_erased_at = first_erased_at.expect("the final sweep must finish the erase");
    assert_eq!(
        fixture(&harness, "bucket", prefix, 200),
        json!({"keys":[], "truncated":false})
    );
    assert_eq!(fixture(&harness, "received", received, 200), sent);

    let source = (now() / HOUR + 1) * HOUR;
    let late_count = post_object_count(
        &harness,
        ACCOUNT,
        json!({"sourceHour": source, "workerRequests": 17, "r2ClassAOps": 3, "r2ClassBOps": 19}),
        source + HOUR + 1,
    );
    assert_eq!(late_count.status(), 403);
    let reply: Value = serde_json::from_str(&late_count.text().unwrap()).unwrap();
    assert_eq!(reply["code"], "account_deleted");

    harness.with_worker_stopped(|dir| {
        let (db, _) = runtime::open_account_do(dir, ACCOUNT)?;
        let mut query = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND substr(name,1,3) IN ('v2_','v3_')").unwrap();
        let tables = query.query_map([], |row| row.get::<_, String>(0)).unwrap().map(Result::unwrap).collect::<Vec<_>>();
        for required in ["v2_registers", "v2_wrappers", "v3_claim_batches", "v2_usage_open"] {
            assert!(tables.iter().any(|name| name == required), "missing table {required}");
        }
        for table in tables {
            let rows: i64 = db.query_row(&format!("SELECT count(*) FROM \"{table}\""), [], |row| row.get(0)).unwrap();
            assert_eq!(rows, 0, "{table} survived the erase");
        }
        let mut refuse_record = db.prepare("SELECT * FROM account_erase").unwrap();
        assert_eq!(refuse_record.column_names().collect::<Vec<_>>(), ["id", "finished"]);
        let tombstone: (i64, i64) = refuse_record.query_row([], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
        assert_eq!(tombstone, (1, 1));
        Ok(())
    }).unwrap();
    let erased_on_retry = complete_erase_call(&harness, erase);
    assert!(erased_on_retry > first_erased_at);
    assert!(complete_erase_call(&harness, other_id) >= erased_on_retry);
    assert!(complete_erase_call(&harness, unknown_order) > unknown_erased);
    account.assert_deleted_routes();
}

fn account_tables(db: &rusqlite::Connection) -> BTreeSet<String> {
    db.prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND (substr(name,1,3) IN ('v2_','v3_') OR name='account_erase')",
    )
    .unwrap()
    .query_map([], |row| row.get::<_, String>(0))
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

fn erase_without_credit(has_device_names: bool) {
    let Some(mut harness) = start() else { return };
    mark(&harness, "account-erase-test");
    mark(&harness, "account-erase-enabled");
    harness.restart().unwrap();
    let account = Account::enroll(&harness);
    let mut before = harness
        .with_worker_stopped(|dir| {
            let (db, _) = runtime::open_account_do(dir, ACCOUNT)?;
            if has_device_names {
                assert_eq!(
                    db.execute(
                        "INSERT INTO v3_device_names SELECT device,1,x'01',1 FROM v2_roster",
                        []
                    )
                    .unwrap(),
                    1
                );
            } else {
                // Genesis now includes names; reproduce a database from before that schema.
                db.execute("DROP TABLE v3_device_names", []).unwrap();
            }
            Ok(account_tables(&db))
        })
        .unwrap();
    assert_eq!(before.contains("v3_device_names"), has_device_names);
    assert!(!before.contains("v3_credit"));
    assert!(!before.contains("v2_receipt_deadline"));
    assert!(before.insert("account_erase".into()));

    let erase = order(ACCOUNT, DELETE);
    assert_eq!(
        fixture(&harness, "erase", erase.clone(), 200)["state"],
        "erasing"
    );
    let at = now() + HOUR;
    for _ in 0..10 {
        account.alarm(at);
        if fixture(&harness, "erase", erase.clone(), 200)["state"] == "erased" {
            break;
        }
    }
    complete_erase_call(&harness, erase);
    account.assert_deleted_routes();

    harness
        .with_worker_stopped(|dir| {
            let (db, _) = runtime::open_account_do(dir, ACCOUNT)?;
            let after = account_tables(&db);
            assert_eq!(
                after, before,
                "erase must not create data tables or drop schema"
            );
            for table in after {
                if table == "account_erase" {
                    let mut record = db
                        .prepare("SELECT id, finished FROM account_erase ORDER BY id")
                        .unwrap();
                    let rows = record
                        .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))
                        .unwrap()
                        .map(Result::unwrap)
                        .collect::<Vec<_>>();
                    assert_eq!(rows, [(1, 1)]);
                } else {
                    let name = table.replace('"', "\"\"");
                    let count: i64 = db
                        .query_row(&format!("SELECT count(*) FROM \"{name}\""), [], |row| {
                            row.get(0)
                        })
                        .unwrap();
                    assert_eq!(count, 0, "{table} survived the erase");
                }
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn account_erase_leaves_both_absent_metadata_tables_absent() {
    erase_without_credit(false);
}

#[test]
fn account_erase_empties_device_names_without_creating_credit() {
    erase_without_credit(true);
}

#[test]
fn unpinned_object_reads_and_hourly_counts() {
    let Some(mut harness) = start() else { return };
    mark(&harness, "read-analytics-test");
    harness.restart().unwrap();
    let before_enrollment = now() / HOUR * HOUR - HOUR;
    let account = Account::enroll(&harness);
    let http = runtime::local_http_client().build().unwrap();
    let account_id = runtime::hex(&ACCOUNT);
    let object = runtime::hex(&[5; 16]);
    let path = |id: &str| format!("{}/o/{id}", harness.base_url());
    let get = |id| {
        http.get(path(id))
            .bearer_auth(account.client.worker_token().unwrap())
    };
    let fixture = |name| format!("{}/__read-analytics-test/{name}", harness.base_url());
    let read_points = || -> Value {
        let body = http.get(fixture("points")).send().unwrap().text().unwrap();
        serde_json::from_str(&body).unwrap()
    };
    let body = "some object bytes";
    let seed = http
        .put(fixture("seed-object"))
        .query(&[("key", format!("{account_id}/{object}"))])
        .body(body)
        .send()
        .unwrap();
    assert_eq!(seed.status(), 200);

    let hit = get(&object).send().unwrap();
    assert_eq!(hit.status(), 200);
    assert!(hit.headers().get("x-engram-test-meter-scheduled").is_none());
    assert_eq!(hit.text().unwrap(), body);
    let hit_point = json!({"indexes":[account_id], "doubles":[1,body.len()], "blobs":[]});
    assert_eq!(read_points(), json!([hit_point]));

    let missing = runtime::hex(&[6; 16]);
    assert_eq!(get(&missing).send().unwrap().status(), 404);
    let points = json!([hit_point, {"indexes":[account_id], "doubles":[1,0], "blobs":[]}]);
    assert_eq!(read_points(), points);

    assert_eq!(http.get(path(&object)).send().unwrap().status(), 401);
    assert_eq!(get("invalid-object").send().unwrap().status(), 400);
    let pinned = get(&object)
        .header("x-engram-restore-pin", runtime::hex(&[8; 16]))
        .send()
        .unwrap();
    assert_eq!(pinned.status(), 200);
    assert_eq!(pinned.headers()["x-engram-test-meter-scheduled"], "1");
    let failed = get(&object)
        .header("x-test-fail-analytics", "1")
        .send()
        .unwrap();
    assert_eq!(failed.status(), 200);
    assert_eq!(failed.text().unwrap(), body);
    assert_eq!(read_points(), points);

    let source = (now() / HOUR + 1) * HOUR;
    let open = source + HOUR;
    let report = |body, at| {
        let response = post_object_count(&harness, ACCOUNT, body, at);
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    };
    let public = http
        .post(format!("{}/a/{account_id}/meter-reads", harness.base_url()))
        .bearer_auth(account.client.worker_token().unwrap())
        .header(CLOCK, (open + 1).to_string())
        .header("content-type", "application/json")
        .body(json!({"sourceHour": source, "reads": 101}).to_string())
        .send()
        .unwrap();
    assert_eq!(public.status(), 404);
    let mixed = |hour| json!({"sourceHour": hour, "workerRequests": 11, "r2ClassAOps": 3, "r2ClassBOps": 13});
    report(mixed(before_enrollment), open + 1);
    report(json!({"sourceHour": source, "reads": 7}), open + 1);
    // A receipt for a reads-only report also deduplicates a combined report.
    report(mixed(source), open + 2);
    report(mixed(open), open + HOUR + 1);
    report(mixed(open), open + HOUR + 2);
    let later = open + 48 * HOUR;
    report(json!({"sourceHour": later - HOUR, "reads": 13}), later + 1);

    harness.with_worker_stopped(|dir| {
        let (db, _) = runtime::open_account_do(dir, ACCOUNT)?;
        let counts: Vec<(i64, i64, i64, i64, i64)> = db
            .prepare("SELECT hour,r2_class_a_ops,r2_class_b_ops,worker_requests,egress_bytes FROM v2_usage_open WHERE hour>=? ORDER BY hour").unwrap()
            .query_map([source as i64], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)))
            .unwrap().collect::<Result<_, _>>().unwrap();
        assert_eq!(counts, [(open as i64, 0, 7, 7, 0), ((open + HOUR) as i64, 3, 13, 11, 0), (later as i64, 0, 13, 13, 0)]);
        let receipts = db.prepare("SELECT source_hour FROM v2_usage_read_receipts ORDER BY source_hour").unwrap()
            .query_map([], |row| row.get::<_, i64>(0)).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(receipts, [(later - HOUR) as i64]);
        Ok(())
    }).unwrap();
}

#[test]
fn deployed_worker_reads_and_writes_the_new_workers_database() {
    if std::env::var_os("ENGRAM_TEST_ROLLBACK_WORKER_BUILD").is_none() {
        eprintln!("skipped: supply the build/ directory of the deployed Worker via ENGRAM_TEST_ROLLBACK_WORKER_BUILD");
        return;
    }
    let Some(mut harness) = start() else { return };
    let account = Account::enroll(&harness);
    let before = expect(account.client.state(ACCOUNT).unwrap(), 200);
    expect(
        account
            .client
            .get_wrapper(&[43; 32], V2Credential::AccountJwt)
            .unwrap(),
        200,
    );

    mark(&harness, "account-erase-test-rollback");
    harness.restart().unwrap();
    let old = expect(account.client.state(ACCOUNT).unwrap(), 200);
    assert_eq!(old["used_bytes"], before["used_bytes"]);
    let mut another_wrapper = vec![1; 81];
    another_wrapper[..4].copy_from_slice(b"ENGW");
    let locator = [44; 32];
    let mut request = runtime::local_http_client()
        .build()
        .unwrap()
        .put(format!(
            "{}/wrapper/{}",
            harness.base_url(),
            runtime::hex(&locator)
        ))
        .bearer_auth(account.client.worker_token().unwrap());
    for (name, value) in runtime::signed_wrapper_headers(
        ACCOUNT,
        &SigningKey::from_bytes(&[32; 32]),
        &locator,
        &another_wrapper,
        1,
    ) {
        request = request.header(name, value);
    }
    let uploaded = request.body(another_wrapper).send().unwrap();
    assert_eq!(uploaded.status(), 200, "{}", uploaded.text().unwrap());
    let written = expect(account.client.state(ACCOUNT).unwrap(), 200);
    assert_eq!(
        written["used_bytes"].as_u64().unwrap(),
        old["used_bytes"].as_u64().unwrap() + 81
    );

    std::fs::remove_file(harness.persist_dir().join("account-erase-test-rollback")).unwrap();
    harness.restart().unwrap();
    assert_eq!(
        expect(account.client.state(ACCOUNT).unwrap(), 200)["used_bytes"],
        written["used_bytes"]
    );
}
