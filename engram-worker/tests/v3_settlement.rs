//! Quota transitions are exercised through the real edge, account SQL and R2.
use ed25519_dalek::SigningKey;
use engram_core::{
    client_ops::PublishClaim,
    cloud::v3::{
        claim::{ClaimHeader, CLAIM_HEADER},
        decide::{MAX_EDGE_UPLOAD_MS, MAX_RESERVATION_MS},
        publication::{self, Counts, Declaration, Entry, Page, Upload},
        publish_wire::{Begin, Envelope, Reply, Request, Stored},
        session::Hex,
    },
    envelope::{self, Encoding, ObjectContext, ObjectType},
};
use engram_worker_harness::{self as runtime, V2Credential, WorkerClient, WorkerHarness};
use reqwest::blocking::Response;
use serde_json::{json, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
fn hex(bytes: &[u8]) -> String {
    runtime::hex(bytes)
}
struct Account {
    harness: WorkerHarness,
    client: WorkerClient,
    id: [u8; 16],
    device: [u8; 16],
    head: [u8; 32],
    at: u64,
}
impl Account {
    fn new() -> Self {
        let harness =
            WorkerHarness::start(runtime::runtime_or_skip().expect("workerd required"), &[])
                .unwrap();
        let id = [0x41; 16];
        let signer = SigningKey::from_bytes(&[0x42; 32]);
        let device = engram_core::cloud::sync::device_pseudonym(&signer.verifying_key().to_bytes());
        let record = engram_core::control::sign_record(
            [0; 32],
            0,
            &signer,
            engram_core::control::RecordBody::Genesis {
                account_id: id,
                keyset_id: [0x43; 16],
                device_pseudonym: device,
                recovery_authority_pubkey: SigningKey::from_bytes(&[0x44; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [0x45; 32],
                wrapper_locator: [0x46; 32],
                ts: 1,
            },
        );
        let head = engram_core::control::record_hash(&record);
        let mut client = harness.client_for_account(id).unwrap();
        let response=client.post_v2(id,"lifecycle",&json!({"operation":"genesis_create","account_generation":0,"quota_bytes":1_000_000,"control_head":head,"control_record":engram_core::control::record_to_bytes(&record),"device":device}),V2Credential::AccountJwt).unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        client.mint_worker_token(id, &signer, head, 0).unwrap();
        Self {
            harness,
            client,
            id,
            device,
            head,
            at: now(),
        }
    }
    fn url(&self, route: &str) -> String {
        format!("{}/a/{}/{}", self.harness.base_url(), hex(&self.id), route)
    }
    fn http(&self) -> reqwest::blocking::Client {
        runtime::local_http_client().build().unwrap()
    }
    fn post(&self, request: Request) -> Response {
        self.http()
            .post(self.url("publish"))
            .bearer_auth(self.client.worker_token().unwrap())
            .header("x-engram-test-now-ms", self.at)
            .header("content-type", "application/json")
            .body(
                serde_json::to_vec(&Envelope {
                    control_head: Hex(self.head),
                    request,
                })
                .unwrap(),
            )
            .send()
            .unwrap()
    }
    fn ok(&self, request: Request) -> Reply {
        serde_json::from_value(success(self.post(request))).unwrap()
    }
    fn reserve(&self, p: u8, bytes: u64, expires_at: u64) {
        self.ok(Request::Reserve {
            pub_id: Hex([p; 16]),
            bytes,
            expires_at,
            sources: vec![],
        });
    }
    fn claim(&self, p: u8, claims: Vec<PublishClaim>) -> (Hex<16>, u64, Vec<Hex<16>>) {
        match self.ok(Request::ClaimBatch {
            pub_id: Hex([p; 16]),
            batch_seq: 0,
            claims,
        }) {
            Reply::Claimed {
                batch_id,
                expires_at,
                receipts,
            } => (batch_id, expires_at, receipts),
            r => panic!("{r:?}"),
        }
    }
    fn put(&self, claim: &PublishClaim, bytes: &[u8], header: &ClaimHeader) -> Response {
        self.http()
            .put(format!(
                "{}/o/{}",
                self.harness.base_url(),
                hex(&claim.object_id)
            ))
            .bearer_auth(self.client.worker_token().unwrap())
            .header("x-engram-test-now-ms", self.at)
            .header(CLAIM_HEADER, header.encode())
            .body(bytes.to_vec())
            .send()
            .unwrap()
    }
    fn upload(&self, p: u8, objects: &[(PublishClaim, Vec<u8>)]) -> Vec<Upload> {
        let (batch_id, expires_at, receipts) =
            self.claim(p, objects.iter().map(|o| o.0.clone()).collect());
        objects
            .iter()
            .zip(receipts)
            .map(|((claim, body), receipt)| {
                let header = ClaimHeader {
                    batch_id: batch_id.0,
                    object_type: claim.object_type,
                    wire_len: claim.wire_len,
                    wire_b3: claim.wire_b3,
                    expires_at,
                    mac: receipt.0,
                };
                let stored: Stored =
                    serde_json::from_value(success(self.put(claim, body, &header))).unwrap();
                Upload {
                    claim: claim.clone(),
                    batch_id: batch_id.0,
                    receipt: stored.receipt.0,
                }
            })
            .collect()
    }
    fn stage(
        &self,
        p: u8,
        rank: u64,
        manifest: [u8; 16],
        expected: Option<[u8; 16]>,
        entries: Vec<Entry>,
        uploads: Vec<Upload>,
    ) -> (Begin, Vec<u8>) {
        let d = Declaration { entries, uploads };
        let counts = Counts {
            entries: d.entries.len() as u64,
            members: d.entries.iter().map(|e| e.members.len() as u64).sum(),
            uploads: d.uploads.len() as u64,
        };
        let page = Page {
            pub_id: [p; 16],
            page_index: 0,
            control_head: self.head,
            payload: d.encode().unwrap(),
        }
        .encode()
        .unwrap();
        let b = Begin {
            size_bytes: None,
            pub_id: Hex([p; 16]),
            device: Hex(self.device),
            rank,
            manifest_id: Hex(manifest),
            expected_manifest_id: expected.map(Hex),
            head_hash: Hex([p; 32]),
            entry_count: counts.entries,
            member_count: counts.members,
            upload_count: counts.uploads,
            page_count: 1,
            commitment: Hex(publication::commitment(
                [p; 16],
                self.device,
                rank,
                counts,
                self.head,
                std::slice::from_ref(&page),
            )
            .unwrap()),
        };
        self.ok(Request::CommitBegin(b.clone()));
        success(self.page(&page));
        (b, page)
    }
    fn page(&self, page: &[u8]) -> Response {
        self.http()
            .post(self.url("publish"))
            .bearer_auth(self.client.worker_token().unwrap())
            .header("x-engram-test-now-ms", self.at)
            .header("content-type", "application/octet-stream")
            .header("x-engram-operation", "v3.commit_page")
            .body(page.to_vec())
            .send()
            .unwrap()
    }
    fn commit(&self, b: &Begin) -> Response {
        self.post(Request::Commit {
            pub_id: b.pub_id,
            device: b.device,
            rank: b.rank,
            manifest_id: b.manifest_id,
            head_hash: b.head_hash,
        })
    }
    fn hook_response(&self, value: Value) -> Response {
        self.http()
            .post(self.url("test-v3"))
            .bearer_auth(self.client.worker_token().unwrap())
            .header("x-engram-test-now-ms", self.at)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&value).unwrap())
            .send()
            .unwrap()
    }
    fn hook(&self, value: Value) -> Value {
        success(self.hook_response(value))
    }
    fn run(&self, task: &str) -> Value {
        self.hook(json!({"operation":"run_alarm","task":task}))
    }
    fn sql(&mut self, sql: &str) -> Vec<Vec<String>> {
        self.harness
            .account_rows(self.id, sql)
            .unwrap()
            .into_iter()
            .map(|r| r.into_iter().map(|v| v.unwrap_or_default()).collect())
            .collect()
    }
    fn registers(&mut self) -> Vec<u64> {
        self.sql("SELECT used_bytes,unspent_allotment,claimed_bytes,pending_claim_bytes,abandoned_kept_bytes,deleting_bytes,uploaded_bytes,wrapper_bytes FROM v2_registers")[0].iter().map(|s|s.parse().unwrap()).collect()
    }
    fn usage(&self) -> [u64; 4] {
        let value = self.sweep_fixture(json!({"action":"usage"}));
        [
            "r2_class_a_ops",
            "r2_class_b_ops",
            "worker_requests",
            "do_requests",
        ]
        .map(|key| value[key].as_u64().unwrap())
    }
    fn usage_since(&self, before: [u64; 4]) -> [u64; 4] {
        let after = self.usage();
        // The first usage probe itself is a forwarded request.
        std::array::from_fn(|i| after[i] - before[i] - u64::from(i >= 2))
    }
    fn sweep_fixture(&self, data: Value) -> Value {
        self.hook(json!({"operation":"sweep_fixture","data":data}))
    }
    fn write_sql(&self, sql: impl Into<String>) {
        self.sweep_fixture(json!({"action":"sql","sql":sql.into()}));
    }
    /// Unlike `sql`, this leaves the Worker running, so its test clock stays.
    fn query(&self, sql: &str) -> Value {
        self.sweep_fixture(json!({"action":"query","sql":sql}))
    }
    fn pause_alarms(&self) {
        self.hook(json!({"operation":"manual_alarms","paused":true}));
        self.hook(json!({"operation":"freeze_clock","now":self.at}));
    }
    fn alarm(&self) -> Response {
        self.hook_response(json!({"operation":"wipe_fixture","data":{"action":"alarm"}}))
    }
    fn clock(&mut self, at: u64) {
        self.at = at;
        self.hook(json!({"operation":"freeze_clock","now":at}));
    }
}
fn success(response: Response) -> Value {
    let status = response.status();
    let body = response.text().unwrap();
    assert_eq!(status, 200, "{body}");
    serde_json::from_str(&body).unwrap_or(Value::String(body))
}
fn refusal(response: Response, code: &str) {
    let status = response.status();
    let body = response.text().unwrap();
    assert!(!status.is_success(), "expected {code}, got {body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], code);
}

#[test]
fn dispatcher_sweep_advances_one_page_at_a_time() {
    let a = Account::new();
    a.pause_alarms();
    a.sweep_fixture(json!({"action":"init"}));
    a.sweep_fixture(json!({"action":"objects","count":3}));
    a.sweep_fixture(json!({"action":"list_limit","limit":1}));
    a.write_sql("UPDATE v2_registers SET used_bytes=21 WHERE id=1");
    a.write_sql("DELETE FROM v2_tasks");
    a.write_sql(format!(
        "INSERT INTO v2_tasks(kind,task_key,deadline) VALUES(110,'',{})",
        a.at
    ));
    assert_eq!(success(a.alarm()), "sweep marked");
    for n in 1..=3 {
        success(a.alarm());
        let p = &a.sweep_fixture(json!({"action":"inspect"}))["progress"];
        assert_eq!(p["list_steps"], n, "one list page per alarm");
        assert_eq!(p["listed"], n * 7);
    }
}

#[test]
fn dispatcher_overdue_settlement_gets_second_alarm_despite_requests() {
    let mut a = Account::new();
    a.pause_alarms();
    a.sweep_fixture(json!({"action":"init"}));
    a.sweep_fixture(json!({"action":"objects","count":5}));
    a.sweep_fixture(json!({"action":"list_limit","limit":1}));
    a.write_sql("UPDATE v2_registers SET used_bytes=35 WHERE id=1");
    a.write_sql("DELETE FROM v2_tasks");
    let start = a.at;
    a.write_sql(format!(
        "INSERT INTO v2_tasks(kind,task_key,deadline) VALUES(110,'',{start})"
    ));
    assert_eq!(success(a.alarm()), "sweep marked");
    let expiry = start + 1_000;
    a.reserve(1, 0, expiry);
    a.clock(expiry + 1_000);
    a.reserve(2, 0, a.at + 20_000);
    assert_eq!(success(a.alarm()), "sweep advanced");
    a.clock(a.at + 1);
    a.reserve(3, 0, a.at + 20_000);
    assert_eq!(
        success(a.alarm()),
        "publication expiry and reservation pruning"
    );
    assert_eq!(
        a.sql("SELECT state FROM v3_reservations ORDER BY pub_id"),
        [["2"], ["0"], ["0"]]
    );
    assert_eq!(
        a.sweep_fixture(json!({"action":"inspect"}))["progress"]["list_steps"],
        1
    );
}

#[test]
fn dispatcher_breaks_equal_deadlines_by_task_order() {
    let a = Account::new();
    a.pause_alarms();
    a.sweep_fixture(json!({"action":"init"}));
    a.write_sql("DELETE FROM v2_tasks");
    let at = a.at;
    a.write_sql(format!("INSERT INTO v2_tasks(kind,task_key,deadline) VALUES(110,'',{at}),(103,'',{at}),(100,'',{at}),(101,'v3',{at})"));
    assert_eq!(
        success(a.alarm()),
        "publication expiry and reservation pruning"
    );
    assert_eq!(success(a.alarm()), "retention complete");
    assert_eq!(success(a.alarm()), "pin sweep complete");
    assert_eq!(success(a.alarm()), "sweep marked");
}

#[test]
fn dispatcher_open_reservation_cap_allows_exact_replay() {
    let a = Account::new();
    a.pause_alarms();
    let expiry = a.at + 20_000;
    for p in 1..=32 {
        a.reserve(p, 0, expiry);
    }
    a.reserve(1, 0, expiry);
    let response = a.post(Request::Reserve {
        pub_id: Hex([33; 16]),
        bytes: 0,
        expires_at: expiry,
        sources: vec![],
    });
    assert_eq!(response.status().as_u16(), 409);
    refusal(response, "too_many_open_reservations");
}

#[test]
fn an_upload_of_six_days_extends_its_reservation_and_commits_every_object_once() {
    const HOUR: u64 = 60 * 60 * 1_000;
    let mut a = Account::new();
    a.pause_alarms();
    let started = a.at;
    let objects = (0..8)
        .map(|n| {
            object(
                &a,
                0x50 + n,
                if n == 0 {
                    ObjectType::Manifest
                } else {
                    ObjectType::Chunk
                },
            )
        })
        .collect::<Vec<_>>();
    let claims = objects.iter().map(|o| o.0.clone()).collect::<Vec<_>>();
    let bytes = claims.iter().map(|c| c.wire_len).sum();
    a.reserve(1, bytes, a.at + MAX_RESERVATION_MS);
    // The cap on open reservations must not stop one that is already open.
    for p in 2..=32 {
        a.reserve(p, 0, a.at + MAX_RESERVATION_MS);
    }
    let first_expiry = a.at + MAX_RESERVATION_MS;
    let (batch, _, first_receipts) = a.claim(1, claims.clone());

    // One object every 20 hours. The daily cleanup and the expiry alarm run
    // before each, as they would in the cloud.
    let mut uploads = Vec::new();
    for (n, (claim, body)) in objects.iter().enumerate() {
        let alarms = |a: &Account| {
            for _ in 0..40 {
                success(a.alarm());
            }
        };
        alarms(&a);
        let expiry = a.at + MAX_RESERVATION_MS;
        a.reserve(1, bytes, expiry);
        // An older request that arrives last shortens nothing.
        a.reserve(1, bytes, expiry - HOUR);
        let (same_batch, claim_expiry, receipts) = a.claim(1, claims.clone());
        assert_eq!((same_batch, claim_expiry), (batch, expiry));
        let stored: Stored = serde_json::from_value(success(a.put(
            claim,
            body,
            &header(claim, batch, claim_expiry, receipts[n]),
        )))
        .unwrap();
        uploads.push(Upload {
            claim: claim.clone(),
            batch_id: batch.0,
            receipt: stored.receipt.0,
        });
        assert_eq!(
            a.query("SELECT claim_expiry_high_water AS at FROM v2_registers"),
            json!([{"at":expiry}]),
            "a purge would not wait for the newest receipt"
        );
        if n == 3 {
            assert!(a.at > first_expiry);
            refusal(
                a.put(
                    claim,
                    body,
                    &header(claim, batch, first_expiry, first_receipts[n]),
                ),
                "claim_expired",
            );
            // The other reservations ended in the meantime, this one didn't.
            assert_eq!(
                a.query("SELECT COUNT(*) AS n FROM v3_reservations WHERE state=0"),
                json!([{"n":1}])
            );
        }
        a.clock(a.at + 20 * HOUR);
        alarms(&a);
    }
    assert!(a.at - started >= 3 * MAX_RESERVATION_MS);

    let manifest = claims[0].object_id;
    let members = claims[1..].iter().map(|c| c.object_id).collect();
    let (begin, _) = a.stage(1, 1, manifest, None, vec![entry(1, 0, members)], uploads);
    success(a.commit(&begin));
    assert_eq!(
        a.query("SELECT used_bytes,unspent_allotment FROM v2_registers"),
        json!([{"used_bytes":bytes,"unspent_allotment":0}])
    );
    // The declaration only commits with a receipt for every object, and the
    // cleanup has deleted none of them since.
    a.clock(a.at + 72 * HOUR);
    for _ in 0..200 {
        success(a.alarm());
    }
    for claim in &claims {
        let read = a
            .http()
            .get(format!(
                "{}/o/{}",
                a.harness.base_url(),
                hex(&claim.object_id)
            ))
            .bearer_auth(a.client.worker_token().unwrap())
            .send()
            .unwrap();
        assert_eq!(read.status(), 200, "{} is gone", hex(&claim.object_id));
    }
}

#[test]
fn an_extension_never_reopens_a_reservation_that_has_ended() {
    let mut a = Account::new();
    a.pause_alarms();
    let (claim, _) = object(&a, 0x51, ObjectType::Chunk);
    let expiry = a.at + 60_000;
    a.reserve(1, claim.wire_len, expiry);
    a.claim(1, vec![claim.clone()]);
    let extend = |a: &Account, bytes| {
        a.post(Request::Reserve {
            pub_id: Hex([1; 16]),
            bytes,
            expires_at: a.at + 120_000,
            sources: vec![],
        })
    };
    refusal(extend(&a, claim.wire_len + 1), "claim_batch_conflict");
    // The request arrives in the same moment as the expiry, once before the
    // alarm has seen it and once after.
    a.clock(expiry);
    refusal(extend(&a, claim.wire_len), "claim_batch_conflict");
    a.run("PublishExpiry");
    assert_eq!(
        a.query("SELECT state FROM v3_reservations"),
        json!([{"state":2}])
    );
    refusal(extend(&a, claim.wire_len), "claim_batch_conflict");
    assert_eq!(
        a.query("SELECT state,expires_at FROM v3_claim_batches"),
        json!([{"state":2,"expires_at":expiry}])
    );
}

fn due_resolution() -> Account {
    let mut a = Account::new();
    a.pause_alarms();
    let expiry = a.at + 20_000;
    a.reserve(1, 10_000, expiry);
    let claim = object(&a, 0x51, ObjectType::Chunk).0;
    a.claim(1, vec![claim]);
    a.clock(expiry);
    a.run("PublishExpiry");
    a.clock(expiry + MAX_EDGE_UPLOAD_MS);
    a
}

#[test]
fn dispatcher_interrupted_task_retries_at_its_durable_deadline() {
    let mut a = due_resolution();
    let retry = a.at + 60_000;
    a.hook(json!({"operation":"crash_after","point":"ResolutionHead"}));
    assert!(a.alarm().status().is_server_error());
    assert_eq!(
        a.sql("SELECT deadline FROM v2_tasks WHERE kind=102"),
        [[retry.to_string()]]
    );
    a.clock(retry - 1);
    success(a.alarm());
    assert_eq!(a.sql("SELECT state FROM v3_claim_batches"), [["2"]]);
    a.clock(retry);
    assert_eq!(success(a.alarm())["heads"], 1);
    assert_eq!(a.sql("SELECT state FROM v3_claim_batches"), [["3"]]);
}

#[test]
fn dispatcher_keeps_the_arm_from_a_request_during_task_io() {
    let mut a = due_resolution();
    let armed_at = a.at + 1_000;
    a.hook(json!({"operation":"resolution_pause","armed":true}));
    std::thread::scope(|scope| {
        let alarm = scope.spawn(|| a.alarm());
        let mut entered = false;
        for _ in 0..200 {
            entered =
                a.hook(json!({"operation":"resolution_pause","armed":null}))["entered"] == true;
            if entered {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        a.hook(json!({"operation":"freeze_clock","now":armed_at}));
        let request = a
            .http()
            .post(a.url("publish"))
            .bearer_auth(a.client.worker_token().unwrap())
            .header("x-engram-test-now-ms", armed_at)
            .header("content-type", "application/json")
            .body(
                serde_json::to_vec(&Envelope {
                    control_head: Hex(a.head),
                    request: Request::Reserve {
                        pub_id: Hex([2; 16]),
                        bytes: 0,
                        expires_at: armed_at + 60_000,
                        sources: vec![],
                    },
                })
                .unwrap(),
            )
            .send();
        let lowered = a.sweep_fixture(
            json!({"action":"query","sql":"SELECT deadline FROM v2_tasks WHERE kind=102"}),
        );
        a.hook(json!({"operation":"resolution_pause","armed":false}));
        assert!(entered, "alarm did not pause after R2 HEAD");
        success(request.unwrap());
        assert_eq!(lowered[0]["deadline"], armed_at);
        assert_eq!(success(alarm.join().unwrap())["heads"], 1);
    });
    assert_eq!(
        a.sql("SELECT deadline FROM v2_tasks WHERE kind=102"),
        [[armed_at.to_string()]]
    );
    a.clock(armed_at - 1);
    assert!(success(a.alarm())["heads"].is_null());
    a.clock(armed_at);
    assert_eq!(success(a.alarm())["heads"], 0);
}
fn object(a: &Account, id: u8, kind: ObjectType) -> (PublishClaim, Vec<u8>) {
    let wire = envelope::seal(
        &[9; 32],
        &ObjectContext {
            account_id: a.id,
            keyset_id: [0x43; 16],
            key_epoch: 0,
            object_type: kind,
            object_id: [id; 16],
            encoding: Encoding::Raw,
        },
        &[id; 24],
        &[id; 32],
    )
    .unwrap();
    (
        PublishClaim {
            object_id: [id; 16],
            object_type: kind as u8,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        },
        wire,
    )
}
fn entry(id: u8, disposition: u8, members: Vec<[u8; 16]>) -> Entry {
    Entry {
        pseudonym: [id; 16],
        disposition,
        members,
    }
}

fn header(claim: &PublishClaim, batch_id: Hex<16>, expires_at: u64, mac: Hex<16>) -> ClaimHeader {
    ClaimHeader {
        batch_id: batch_id.0,
        object_type: claim.object_type,
        wire_len: claim.wire_len,
        wire_b3: claim.wire_b3,
        expires_at,
        mac: mac.0,
    }
}

#[test]
fn claim_admission_caps_reservation_and_account_and_drains_across_restart() {
    let mut a = Account::new();
    a.hook(json!({"operation":"manual_alarms","paused":true}));
    let at = a.at;
    let claim = |a: &Account, owner: u8, seq, id| {
        a.post(Request::ClaimBatch {
            pub_id: Hex([owner; 16]),
            batch_seq: seq,
            claims: vec![object(a, id, ObjectType::Chunk).0],
        })
    };
    for owner in 1..=5 {
        let (bytes, lifetime) = if owner == 1 {
            (200_000, 100)
        } else {
            (100_000, 600_000)
        };
        a.reserve(owner, bytes, at + lifetime);
    }
    // One publication holds the most it may, and two others hold the rest of the
    // account's 64.
    let mut id = 16;
    for (owner, batches) in [(1, 32), (2, 16), (3, 16)] {
        for seq in 0..batches {
            success(claim(&a, owner, seq, id));
            id += 1;
        }
        if owner == 1 {
            let reply = success(claim(&a, owner, 0, 16));
            assert_eq!(reply, success(claim(&a, owner, 0, 16)));
            let denied = claim(&a, owner, batches, 100);
            assert_eq!(denied.status(), 409);
            refusal(denied, "too_many_open_claims");
        }
    }
    let denied = claim(&a, 5, 0, 101);
    assert_eq!(denied.status(), 409);
    refusal(denied, "too_many_open_claims");
    a.harness
        .with_worker_stopped(|root| {
            let (db, _) = runtime::open_account_do(root, a.id)?;
            db.execute_batch("ALTER TABLE v2_registers DROP COLUMN claim_expiry_high_water")
                .unwrap();
            Ok(())
        })
        .unwrap();
    let denied = claim(&a, 5, 0, 101);
    assert_eq!(denied.status(), 409);
    refusal(denied, "too_many_open_claims");
    a.at = at + 100;
    a.run("PublishExpiry");
    assert_eq!(
        a.sql("SELECT count(*) FROM v3_claim_batches WHERE state=2")[0][0],
        "32"
    );
    a.harness.with_worker_stopped(|_| Ok(())).unwrap();
    refusal(claim(&a, 5, 0, 101), "too_many_open_claims");
    a.at += MAX_EDGE_UPLOAD_MS;
    assert_eq!(a.run("ResolveAbandoned")["heads"], 32);
    success(claim(&a, 5, 0, 101));
    assert_eq!(
        a.sql("SELECT count(*) FROM v3_claim_batches WHERE state=0")[0][0],
        "33"
    );
    assert_eq!(
        a.sql("SELECT count(*) FROM v3_claim_batches WHERE state=3")[0][0],
        "32"
    );
    // An absent upload now belongs to the uncharged set, not an active batch.
    refusal(claim(&a, 5, 1, 16), "object_exists");
}

#[test]
fn claim_admission_rejects_zero_wire_length() {
    let a = Account::new();
    a.reserve(1, 10_000, a.at + 60_000);
    let mut c = object(&a, 60, ObjectType::Chunk).0;
    c.wire_len = 0;
    let denied = a.post(Request::ClaimBatch {
        pub_id: Hex([1; 16]),
        batch_seq: 0,
        claims: vec![c],
    });
    assert_eq!(denied.status(), 400);
    refusal(denied, "invalid_input");
}

#[test]
fn claim_admission_raises_publish_expiry_high_water() {
    let mut a = Account::new();
    let expiry = a.at + 60_000;
    for (owner, expires) in [(1, expiry), (2, expiry - 10_000)] {
        let c = object(&a, owner, ObjectType::Chunk).0;
        a.reserve(owner, c.wire_len, expires);
        assert_eq!(a.claim(owner, vec![c]).1, expires);
        assert_eq!(
            a.sql("SELECT claim_expiry_high_water FROM v2_registers")[0][0],
            expiry.to_string()
        );
    }
}

#[test]
fn claim_admission_uncharged_minimum_removal_arms_successor_without_repacking() {
    const RETAIN: u64 = 30 * 24 * 60 * 60 * 1000;
    let mut a = Account::new();
    a.hook(json!({"operation":"manual_alarms","paused":true}));
    let recorded = a.at;
    a.harness
        .with_worker_stopped(|root| {
            let (db, _) = runtime::open_account_do(root, a.id)?;
            // Put the sole minimum in the middle chunk. Neither neighbour
            // should be rewritten when the resolver removes it.
            for (chunk, (id, at)) in [
                (0x60u8, recorded + 200),
                (0x61, recorded),
                (0x62, recorded + 100),
            ]
            .into_iter()
            .enumerate()
            {
                let mut bytes = vec![1];
                bytes.extend(1u64.to_le_bytes());
                bytes.extend([id; 16]);
                bytes.extend(at.to_le_bytes());
                db.execute(
                    "INSERT INTO v3_uncharged(chunk,first_id,bytes,min_deadline) VALUES(?,?,?,?)",
                    rusqlite::params![chunk as i64, &[id; 16], bytes, (at + RETAIN) as i64],
                )
                .unwrap();
            }
            db.execute(
                "UPDATE v2_registers SET uncharged_deadline=?",
                [(recorded + RETAIN) as i64],
            )
            .unwrap();
            // Normally the write creating the uncharged page also arms this task.
            db.execute(
                "INSERT INTO v2_tasks(kind,task_key,deadline) VALUES(102,'v3',?)",
                [(recorded + RETAIN) as i64],
            )
            .unwrap();
            Ok(())
        })
        .unwrap();
    a.at = recorded + RETAIN;
    a.run("ResolveAbandoned");
    let successor = a.at + 100;
    assert_eq!(
        a.sql("SELECT deadline FROM v2_tasks WHERE kind=102")[0][0],
        successor.to_string()
    );
    assert_eq!(
        a.sql("SELECT chunk FROM v3_uncharged ORDER BY chunk")
            .concat(),
        ["0", "2"]
    );
    assert_eq!(
        a.sql("SELECT uncharged_deadline FROM v2_registers")[0][0],
        successor.to_string()
    );
    a.reserve(1, 10_000, a.at + 60_000);
    refusal(
        a.post(Request::ClaimBatch {
            pub_id: Hex([1; 16]),
            batch_seq: 0,
            claims: vec![object(&a, 0x62, ObjectType::Chunk).0],
        }),
        "object_exists",
    );
    a.claim(1, vec![object(&a, 0x61, ObjectType::Chunk).0]);
}

#[test]
fn cold_account_upgrades_claims_and_uncharged_before_its_first_request() {
    let mut a = Account::new();
    a.hook(json!({"operation":"manual_alarms","paused":true}));

    let historical = object(&a, 0x50, ObjectType::Chunk).0;
    let resolving = object(&a, 0x51, ObjectType::Chunk).0;
    let open = object(&a, 0x52, ObjectType::Chunk).0;
    a.reserve(1, historical.wire_len, a.at + 100);
    a.claim(1, vec![historical]);
    a.at += 100;
    a.run("PublishExpiry");
    a.at += MAX_EDGE_UPLOAD_MS;
    assert_eq!(a.run("ResolveAbandoned")["heads"], 1);

    a.reserve(2, resolving.wire_len, a.at + 100);
    a.claim(2, vec![resolving.clone()]);
    a.at += 100;
    a.run("PublishExpiry");
    a.reserve(3, 10_000, a.at + MAX_RESERVATION_MS);
    let receipt = a.claim(3, vec![open.clone()]);

    let recorded_at = a.at;
    let deadline = recorded_at + 30 * 24 * 60 * 60 * 1000;
    a.harness
        .with_worker_stopped(|root| {
            let (db, _) = runtime::open_account_do(root, a.id)?;
            // Restore the deployed schema regardless of which Worker built the fixture.
            db.execute_batch(
                "DROP INDEX IF EXISTS v3_reservations_state_expires_at;
                 DROP INDEX IF EXISTS v3_claim_batches_state_domain_expires_at;
                 DROP INDEX IF EXISTS v3_uncharged_min_deadline;
                 DROP INDEX IF EXISTS v3_uncharged_first_id;
                 DELETE FROM v3_uncharged;",
            )
            .unwrap();
            for (table, column) in [
                ("v2_registers", "claim_expiry_high_water"),
                ("v2_registers", "uncharged_deadline"),
                ("v3_uncharged", "min_deadline"),
                ("v3_uncharged", "first_id"),
            ] {
                let count: i64 = db
                    .query_row(
                        &format!("SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name=?"),
                        [column],
                        |row| row.get(0),
                    )
                    .unwrap();
                if count == 1 {
                    db.execute_batch(&format!("ALTER TABLE {table} DROP COLUMN {column}"))
                        .unwrap();
                }
            }
            // The old chunks store version 1 followed by a count and (id, recorded time) pairs.
            for (chunk, values) in [
                [(0x60, recorded_at + 200), (0x61, recorded_at + 100)],
                [(0x62, recorded_at), (0x63, recorded_at + 300)],
            ]
            .into_iter()
            .enumerate()
            {
                let mut bytes = vec![1];
                bytes.extend(2u64.to_le_bytes());
                for (id, at) in values {
                    bytes.extend([id; 16]);
                    bytes.extend(at.to_le_bytes());
                }
                db.execute(
                    "INSERT INTO v3_uncharged(chunk,bytes) VALUES(?,?)",
                    rusqlite::params![chunk as i64, bytes],
                )
                .unwrap();
            }
            Ok(())
        })
        .unwrap();

    assert_eq!(a.claim(3, vec![open.clone()]), receipt);
    for (index, columns) in [
        (
            "v3_reservations_state_expires_at",
            vec!["state", "expires_at"],
        ),
        (
            "v3_claim_batches_state_domain_expires_at",
            vec!["state", "domain", "expires_at"],
        ),
        ("v3_uncharged_min_deadline", vec!["min_deadline"]),
        ("v3_uncharged_first_id", vec!["first_id"]),
    ] {
        let actual = a.sql(&format!(
            "SELECT name FROM pragma_index_info('{index}') ORDER BY seqno"
        ));
        assert_eq!(actual.concat(), columns, "migration must install {index}");
    }
    assert_eq!(
        a.sql("SELECT min_deadline FROM v3_uncharged ORDER BY chunk")
            .concat(),
        vec![(deadline + 100).to_string(), deadline.to_string()]
    );
    assert_eq!(
        a.sql("SELECT uncharged_deadline,claim_expiry_high_water FROM v2_registers"),
        vec![vec![deadline.to_string(), receipt.1.to_string()]]
    );
    for claim in [open, resolving, object(&a, 0x62, ObjectType::Chunk).0] {
        refusal(
            a.post(Request::ClaimBatch {
                pub_id: Hex([3; 16]),
                batch_seq: 1,
                claims: vec![claim],
            }),
            "object_exists",
        );
    }
}

#[test]
fn idle_settlement_prunes_reservation_at_seven_day_boundary() {
    const SEVEN_DAYS_MS: u64 = 7 * 24 * 60 * 60 * 1_000;
    const RESERVATIONS: &str = "SELECT state FROM v3_reservations";
    const SETTLEMENT_DEADLINES: &str =
        "SELECT deadline FROM v2_tasks WHERE kind IN (101, 102) ORDER BY deadline";

    let mut a = Account::new();
    a.hook(json!({"operation":"manual_alarms","paused":true}));
    let expires_at = a.at + 60_000;
    a.reserve(1, 10_000, expires_at);

    // No publish traffic follows admission. Only alarm invocations advance the reservation.
    a.at = expires_at;
    a.run("PublishExpiry");
    let prune_at = expires_at + SEVEN_DAYS_MS;
    assert_eq!(a.sql(RESERVATIONS), vec![vec!["2"]]);
    assert_eq!(
        a.sql(SETTLEMENT_DEADLINES),
        vec![vec![prune_at.to_string()]],
        "the idle account must schedule its future prune"
    );

    a.at = prune_at - 1;
    a.run("PublishExpiry");
    assert_eq!(a.sql(RESERVATIONS), vec![vec!["2"]]);
    assert_eq!(
        a.sql(SETTLEMENT_DEADLINES),
        vec![vec![prune_at.to_string()]]
    );

    a.at = prune_at;
    a.run("PublishExpiry");
    assert!(a.sql(RESERVATIONS).is_empty());
    assert!(a.sql(SETTLEMENT_DEADLINES).is_empty());

    a.at = prune_at + 1;
    a.run("PublishExpiry");
    assert!(a.sql(RESERVATIONS).is_empty());
    assert!(a.sql(SETTLEMENT_DEADLINES).is_empty());
}

#[test]
fn expiry_refunds_allotment_and_resolution_crash_retries_each_outcome_once() {
    let mut a = Account::new();
    let own = object(&a, 0x50, ObjectType::Manifest);
    let absent = object(&a, 0x51, ObjectType::Chunk);
    let expiry = a.at + 60_000;
    a.reserve(1, 10_000, expiry);
    let (batch, expires, macs) = a.claim(1, vec![own.0.clone(), absent.0.clone()]);
    success(a.put(&own.0, &own.1, &header(&own.0, batch, expires, macs[0])));
    let (b, _) = a.stage(1, 1, own.0.object_id, None, vec![], vec![]);
    a.at = expiry;
    a.run("PublishExpiry");
    assert_eq!(
        a.sql("SELECT state,unspent_allotment FROM v3_reservations")[0],
        vec!["2", "0"]
    );
    assert_eq!(a.sql("SELECT count(*) FROM v3_staging")[0][0], "0");
    refusal(a.commit(&b), "claim_expired");
    assert_eq!(a.registers()[0], own.0.wire_len + absent.0.wire_len);
    a.at = expiry + MAX_EDGE_UPLOAD_MS - 1;
    assert_eq!(a.run("ResolveAbandoned")["heads"], 0);
    a.at += 1;
    a.hook(json!({"operation":"crash_after","point":"ResolutionHead"}));
    assert!(a
        .hook_response(json!({"operation":"run_alarm","task":"ResolveAbandoned"}))
        .status()
        .is_server_error());
    assert_eq!(a.registers()[0], own.0.wire_len + absent.0.wire_len);
    assert_eq!(a.run("ResolveAbandoned")["heads"], 2);
    assert_eq!(a.sql("SELECT state FROM v3_claim_batches")[0][0], "3");
    let r = a.registers();
    assert_eq!(
        &r[..7],
        &[own.0.wire_len, 0, own.0.wire_len, 0, own.0.wire_len, 0, 0]
    );
    assert_eq!(a.sql("SELECT count(*) FROM v3_uncharged")[0][0], "1");
    assert_eq!(a.sql("SELECT count(*) FROM v3_abandoned")[0][0], "1");
    assert_eq!(a.run("ResolveAbandoned")["heads"], 0);
    assert_eq!(a.registers(), r);
}

#[test]
fn structural_page_refusal_expires_staging_and_refunds_immediately() {
    let mut a = Account::new();
    a.reserve(2, 10_000, a.at + 60_000);
    let o = object(&a, 0x52, ObjectType::Manifest);
    let uploads = a.upload(2, std::slice::from_ref(&o));
    let (b, mut page) = a.stage(2, 1, o.0.object_id, None, vec![], uploads);
    *page.last_mut().unwrap() ^= 1;
    refusal(a.page(&page), "claim_batch_conflict");
    assert_eq!(
        a.sql("SELECT state,unspent_allotment FROM v3_reservations")[0],
        vec!["2", "0"]
    );
    assert_eq!(a.sql("SELECT count(*) FROM v3_staging")[0][0], "0");
    assert_eq!(a.sql("SELECT state FROM v3_claim_batches")[0][0], "2");
    assert_eq!(a.registers()[0], o.0.wire_len);
    refusal(a.commit(&b), "claim_expired");
    a.reserve(13, 1_000, a.at + 60_000);
    let (_, page) = a.stage(13, 1, o.0.object_id, None, vec![], vec![]);
    refusal(a.page(&page[..20]), "invalid_input");
    assert_eq!(
        a.sql("SELECT count(*) FROM v3_reservations WHERE state=0")[0][0],
        "0"
    );
    assert_eq!(a.sql("SELECT count(*) FROM v3_staging")[0][0], "0");
    assert_eq!(a.registers()[0], o.0.wire_len);
}

#[test]
fn foreign_bind_refund_does_not_mark_another_claims_object_uncharged() {
    let mut a = Account::new();
    let o = object(&a, 0x53, ObjectType::Chunk);
    let expiry = a.at + 60_000;
    a.reserve(3, 10_000, expiry);
    a.upload(3, std::slice::from_ref(&o));
    a.at = expiry + MAX_EDGE_UPLOAD_MS;
    a.run("PublishExpiry");
    a.run("ResolveAbandoned");
    a.reserve(4, 10_000, a.at + 60_000);
    a.claim(4, vec![o.0.clone()]);
    a.at += 60_000 + MAX_EDGE_UPLOAD_MS;
    a.run("PublishExpiry");
    a.hook(json!({"operation":"crash_after","point":"ResolutionHead"}));
    assert!(a
        .hook_response(json!({"operation":"run_alarm","task":"ResolveAbandoned"}))
        .status()
        .is_server_error());
    assert_eq!(a.run("ResolveAbandoned")["heads"], 1);
    assert_eq!(a.registers()[0], o.0.wire_len);
    assert_eq!(a.registers()[4], o.0.wire_len);
    assert_eq!(a.sql("SELECT count(*) FROM v3_uncharged")[0][0], "0");
    assert!(a
        .sql("SELECT state FROM v3_claim_batches")
        .iter()
        .all(|r| r[0] == "3"));
}

#[test]
fn absence_refund_survives_late_put_and_marker_expires_after_thirty_days() {
    let mut a = Account::new();
    let o = object(&a, 0x54, ObjectType::Chunk);
    let started = a.at;
    let expiry = a.at + 60_000;
    a.reserve(5, 10_000, expiry);
    let (batch_id, expires_at, mac) = a.claim(5, vec![o.0.clone()]);
    let h = header(&o.0, batch_id, expires_at, mac[0]);
    let refunded = expiry + MAX_EDGE_UPLOAD_MS;
    a.at = refunded;
    a.run("PublishExpiry");
    a.hook(json!({"operation":"crash_after","point":"ResolutionHead"}));
    assert!(a
        .hook_response(json!({"operation":"run_alarm","task":"ResolveAbandoned"}))
        .status()
        .is_server_error());
    a.run("ResolveAbandoned");
    assert_eq!(a.registers()[0], 0);
    // Reuse the edge admission time to model an already-admitted PUT whose
    // R2 write lands after the absence refund.
    a.at = started;
    success(a.put(&o.0, &o.1, &h));
    assert_eq!(a.registers()[0], 0);
    a.at = refunded + 1;
    a.reserve(6, 10_000, a.at + 60_000);
    refusal(
        a.post(Request::ClaimBatch {
            pub_id: Hex([6; 16]),
            batch_seq: 0,
            claims: vec![o.0.clone()],
        }),
        "object_exists",
    );
    a.at = refunded + 30 * 24 * 60 * 60 * 1000 - 1;
    a.run("ResolveAbandoned");
    assert_eq!(a.sql("SELECT count(*) FROM v3_uncharged")[0][0], "1");
    a.at += 1;
    a.run("ResolveAbandoned");
    assert_eq!(a.sql("SELECT count(*) FROM v3_uncharged")[0][0], "0");
}

#[test]
fn reserve_cap_is_48_hours_and_resolver_heads_at_most_100_claims() {
    let mut a = Account::new();
    a.reserve(7, 10_000, a.at + MAX_RESERVATION_MS);
    refusal(
        a.post(Request::Reserve {
            pub_id: Hex([8; 16]),
            bytes: 10_000,
            expires_at: a.at + MAX_RESERVATION_MS + 1,
            sources: vec![],
        }),
        "reservation_too_long",
    );
    let expiry = a.at + 60_000;
    a.reserve(9, 10_000, expiry);
    a.claim(
        9,
        (1..=101)
            .map(|n| PublishClaim {
                object_id: [n; 16],
                object_type: ObjectType::Chunk as u8,
                wire_len: 1,
                wire_b3: [0; 32],
            })
            .collect(),
    );
    a.at = expiry + MAX_EDGE_UPLOAD_MS;
    a.run("PublishExpiry");
    assert_eq!(a.run("ResolveAbandoned")["heads"], 100);
    assert_eq!(a.sql("SELECT state FROM v3_claim_batches")[0][0], "2");
    assert_eq!(a.run("ResolveAbandoned")["heads"], 1);
    assert_eq!(a.sql("SELECT state FROM v3_claim_batches")[0][0], "3");
}

#[test]
fn abandoned_claim_resolves_by_production_alarm_without_run_now() {
    let mut a = Account::new();
    let expiry = now() + 2_000;
    a.at = now();
    a.reserve(10, 10_000, expiry);
    a.claim(
        10,
        vec![PublishClaim {
            object_id: [0x55; 16],
            object_type: ObjectType::Chunk as u8,
            wire_len: 9,
            wire_b3: [0; 32],
        }],
    );
    std::thread::sleep(Duration::from_millis(MAX_EDGE_UPLOAD_MS + 5_000));
    assert_eq!(a.sql("SELECT state FROM v3_claim_batches")[0][0], "3");
    assert_eq!(a.registers()[0], 0);
}

#[test]
fn wrapper_bind_charges_family_registers_atomically() {
    let mut a = Account::new();
    // The account's device; `Account::new` enrolls it from this seed.
    let signer = SigningKey::from_bytes(&[0x42; 32]);
    let before = a.registers();
    let mut wrapper = vec![7; 96];
    wrapper[..4].copy_from_slice(b"ENGW");
    let response = a
        .client
        .put_device_wrapper(a.id, &signer, &[0x56; 32], &wrapper, 1)
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    let bound = a.registers();
    assert_eq!(bound[0] - before[0], 96);
    assert_eq!(bound[7] - before[7], 96);
    let response = a
        .client
        .put_device_wrapper(a.id, &signer, &[0x56; 32], &wrapper, 1)
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    assert_eq!(a.registers(), bound);
}

#[test]
fn backup_commit_adds_no_upload_operation_counts() {
    let a = Account::new();
    a.pause_alarms();
    let manifest = object(&a, 0x57, ObjectType::Manifest);
    let chunk = object(&a, 0x58, ObjectType::Chunk);
    a.reserve(11, 10_000, a.at + 60_000);
    let claims = vec![manifest.0.clone(), chunk.0.clone()];

    let before = a.usage();
    let first = a.claim(11, claims.clone());
    assert_eq!(a.usage_since(before), [0, 0, 1, 1], "initial claim");
    let before = a.usage();
    assert_eq!(a.claim(11, claims), first);
    assert_eq!(a.usage_since(before), [0, 0, 1, 1], "claim replay");

    let uploads = a.upload(11, &[manifest.clone(), chunk.clone()]);
    let (begin, _) = a.stage(
        11,
        1,
        manifest.0.object_id,
        None,
        vec![entry(0x90, 0, vec![chunk.0.object_id])],
        uploads,
    );
    a.hook(json!({"operation":"crash_after","point":"MirrorPut"}));
    let before = a.usage();
    assert!(a.commit(&begin).status().is_server_error());
    let [class_a, class_b, _, _] = a.usage_since(before);
    assert!(class_a <= 1, "preflight must not charge either object PUT");
    assert_eq!(class_b, 0, "preflight must not charge upload HEADs");

    let before = a.usage();
    success(a.commit(&begin));
    // Only the generation mirror PUT and the commit request count here.
    assert_eq!(a.usage_since(before), [1, 0, 1, 1], "backup commit");
    let before = a.usage();
    success(a.commit(&begin));
    assert_eq!(a.usage_since(before), [0, 0, 1, 1], "commit replay");
}

#[test]
fn expired_backup_claim_can_be_reclaimed_without_charging_uploads_at_commit() {
    let mut a = Account::new();
    a.pause_alarms();
    let manifest = object(&a, 0x59, ObjectType::Manifest);
    let expiry = a.at + 60_000;
    a.reserve(11, 10_000, expiry);
    let before = a.usage();
    a.claim(11, vec![manifest.0.clone()]);
    assert_eq!(a.usage_since(before), [0, 0, 1, 1], "abandoned claim");

    a.clock(expiry + MAX_EDGE_UPLOAD_MS);
    a.run("PublishExpiry");
    let before = a.usage();
    assert_eq!(a.run("ResolveAbandoned")["heads"], 1);
    let [class_a, class_b, _, _] = a.usage_since(before);
    assert_eq!([class_a, class_b], [0, 1], "expiry settlement HEAD");
    // When settlement finds no object, it refunds the claim but blocks reuse
    // of the ID for 30 days in case a delayed PUT lands after the refund.
    a.clock(a.at + 30 * 24 * 60 * 60 * 1000);
    a.run("ResolveAbandoned");

    a.reserve(12, 10_000, a.at + 60_000);
    let before = a.usage();
    let uploads = a.upload(12, std::slice::from_ref(&manifest));
    assert_eq!(a.usage_since(before), [0, 0, 1, 1], "replacement claim");
    let (begin, _) = a.stage(12, 1, manifest.0.object_id, None, vec![], uploads);
    let before = a.usage();
    success(a.commit(&begin));
    assert_eq!(a.usage_since(before), [1, 0, 1, 1], "replacement commit");
}

#[test]
fn named_claims_meter_once_and_live_byte_hours_exclude_unspent_allotments() {
    let mut a = Account::new();
    let flag = a.harness.persist_dir().join("product-meters-enabled");
    a.harness
        .with_worker_stopped(|_| std::fs::write(&flag, b"1").map_err(|e| e.to_string()))
        .unwrap();
    a.sql("UPDATE v2_registers SET v3_ready=1 RETURNING v3_ready");
    a.at = (now() / 3_600_000 + 1) * 3_600_000;
    let manifest = object(&a, 0x57, ObjectType::Manifest);
    let chunk = object(&a, 0x58, ObjectType::Chunk);
    a.reserve(11, 10_000, a.at + 60_000);
    let uploads = a.upload(11, &[manifest.clone(), chunk.clone()]);
    let (b, _) = a.stage(
        11,
        1,
        manifest.0.object_id,
        None,
        vec![entry(0x90, 0, vec![chunk.0.object_id])],
        uploads,
    );
    let total = manifest.0.wire_len + chunk.0.wire_len;
    success(a.commit(&b));
    success(a.commit(&b));
    assert_eq!(a.registers()[6], total);
    assert_eq!(
        a.sql("SELECT level FROM v2_usage_live")[0][0],
        total.to_string()
    );
    assert_eq!(
        a.sql("SELECT SUM(quantity) FROM v2_usage_product_open WHERE resource='uploaded_bytes'")[0]
            [0],
        total.to_string()
    );
    a.at += 3_600_000;
    a.reserve(12, 10_000, a.at + 60_000);
    assert_eq!(
        a.sql("SELECT level FROM v2_usage_live")[0][0],
        total.to_string()
    );
    assert_eq!(
        a.sql("SELECT quantity FROM v2_usage_facts WHERE resource='stored_live_byte_hours'")[0][0],
        total.to_string()
    );
}

fn recorded_mirror_key(a: &mut Account, rank: u64) -> String {
    let encoded = &a.sql(&format!(
        "SELECT hex(payload) FROM v3_generations WHERE rank={rank}"
    ))[0][0];
    let bytes = (0..encoded.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&encoded[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(&bytes[..2], &[0xfd, 1]);
    let len = u32::from_le_bytes(bytes[2..6].try_into().unwrap()) as usize;
    String::from_utf8(bytes[6..6 + len].to_vec()).unwrap()
}

#[test]
fn commit_records_true_floor_rank_dispositions_and_exact_mirror_key() {
    use engram_core::control::{self, EntryFloor, LifecycleAct, RecordBody};
    let mut a = Account::new();
    a.sql("UPDATE v2_registers SET v3_ready=1 RETURNING v3_ready");
    a.at = now() + 3_600_000;
    let first = object(&a, 0x60, ObjectType::Manifest);
    a.reserve(20, 10_000, a.at + 60_000);
    let uploads = a.upload(20, std::slice::from_ref(&first));
    let (b, _) = a.stage(
        20,
        1,
        first.0.object_id,
        None,
        vec![entry(0x90, 0, vec![])],
        uploads,
    );
    success(a.commit(&b));
    let second = object(&a, 0x61, ObjectType::Manifest);
    a.reserve(21, 10_000, a.at + 60_000);
    let uploads = a.upload(21, std::slice::from_ref(&second));
    let (b, _) = a.stage(
        21,
        2,
        second.0.object_id,
        Some(first.0.object_id),
        vec![
            entry(0x90, 1, vec![]),
            entry(0x91, 0, vec![]),
            entry(0x92, 2, vec![]),
        ],
        uploads,
    );
    success(a.commit(&b));
    let recorded = recorded_mirror_key(&mut a, 2);
    assert_eq!(
        recorded,
        format!(
            "{}/gen/{}/{:016}/{}",
            hex(&a.id),
            hex(&a.device),
            2,
            hex(&[21; 16])
        )
    );
    assert_eq!(
        a.hook(json!({"operation":"retention_fixture","data":{"action":"mirror","key":recorded}}))
            ["exists"],
        true
    );
    let generations = success(
        a.http()
            .get(a.url(&format!("generations?device={}&rank=2", hex(&a.device))))
            .bearer_auth(a.client.worker_token().unwrap())
            .header("x-engram-protocol", "3")
            .send()
            .unwrap(),
    );
    assert_eq!(
        generations["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| (
                row["entry_pseudonym"].as_str().unwrap().to_owned(),
                row["disposition"].as_u64().unwrap()
            ))
            .collect::<Vec<_>>(),
        vec![
            (hex(&[0x90; 16]), 1),
            (hex(&[0x91; 16]), 0),
            (hex(&[0x92; 16]), 2)
        ]
    );
    let release = |a: &Account, rank| {
        let record = control::sign_record(
            a.head,
            1,
            &SigningKey::from_bytes(&[0x42; 32]),
            RecordBody::Lifecycle(LifecycleAct::ReleaseEntryFloors {
                floors: vec![EntryFloor {
                    device: a.device,
                    rank,
                    entry: [0x90; 16],
                }],
            }),
        );
        a.client
            .post_v2(
                a.id,
                "lifecycle",
                &json!({"operation":"signed_act","record":control::record_to_bytes(&record)}),
                V2Credential::AccountJwt,
            )
            .unwrap()
    };
    let stale = release(&a, 2);
    assert_eq!(stale.status, 409, "{}", stale.text());
    assert_eq!(stale.json().unwrap()["code"], "floor_rank_stale");
    let live = release(&a, 1);
    assert_eq!(live.status, 409, "{}", live.text());
    assert_eq!(live.json().unwrap()["code"], "floor_entry_live");
    let third = object(&a, 0x62, ObjectType::Manifest);
    a.reserve(22, 10_000, a.at + 60_000);
    let uploads = a.upload(22, std::slice::from_ref(&third));
    let (b, _) = a.stage(
        22,
        3,
        third.0.object_id,
        Some(second.0.object_id),
        vec![entry(0x91, 0, vec![])],
        uploads,
    );
    success(a.commit(&b));
    let accepted = release(&a, 1);
    assert_eq!(accepted.status, 200, "{}", accepted.text());
}

#[test]
fn successful_commit_arms_retention_that_retires_an_old_generation() {
    use engram_core::cloud::v3::decide::QUARANTINE_GRACE_MS;
    let mut a = Account::new();
    a.sql("UPDATE v2_registers SET v3_ready=1 RETURNING v3_ready");
    a.at = now() + 3_600_000;
    let first = object(&a, 0x62, ObjectType::Manifest);
    a.reserve(22, 10_000, a.at + 60_000);
    let uploads = a.upload(22, std::slice::from_ref(&first));
    let (b, _) = a.stage(
        22,
        1,
        first.0.object_id,
        None,
        vec![entry(0x90, 0, vec![])],
        uploads,
    );
    success(a.commit(&b));
    a.hook(
        json!({"operation":"retention_fixture","data":{"action":"policy","keep":1,"days":null}}),
    );
    a.sql(&format!(
        "UPDATE v3_generations SET state=1,quarantined_at={} WHERE rank=1 RETURNING rank",
        a.at - QUARANTINE_GRACE_MS - 1
    ));
    a.sql("DELETE FROM v2_tasks WHERE kind=100 RETURNING kind");
    let second = object(&a, 0x63, ObjectType::Manifest);
    a.reserve(23, 10_000, a.at + 60_000);
    let uploads = a.upload(23, std::slice::from_ref(&second));
    let (b, _) = a.stage(
        23,
        2,
        second.0.object_id,
        Some(first.0.object_id),
        vec![entry(0x90, 0, vec![])],
        uploads,
    );
    success(a.commit(&b));
    assert_eq!(
        a.sql("SELECT deadline FROM v2_tasks WHERE kind=100"),
        vec![vec![a.at.to_string()]]
    );
    a.run("Retention");
    assert_eq!(
        a.sql("SELECT state FROM v3_generations WHERE rank=1")[0][0],
        "2"
    );
}
