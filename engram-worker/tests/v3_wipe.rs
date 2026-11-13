//! The wipe fixture writes raw SQL/R2; it does not depend on v2 publishers.
use ed25519_dalek::SigningKey;
use engram_core::control::{self, LifecycleAct, RecordBody};
#[path = "../src/v3/wipe_limits.rs"]
mod wipe_limits;
use engram_worker_harness::{
    self as runtime, HttpResponse, V2Credential, WorkerClient, WorkerHarness,
};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Mutex, MutexGuard, OnceLock,
};
use wipe_limits::DELETE_PAGE;

fn harness() -> MutexGuard<'static, WorkerHarness> {
    static H: OnceLock<Mutex<WorkerHarness>> = OnceLock::new();
    H.get_or_init(|| {
        let mut h = WorkerHarness::start(
            runtime::runtime_or_skip().expect("wipe tests require workerd"),
            &[],
        )
        .unwrap();
        let flag = h.persist_dir().join("product-meters-enabled");
        h.with_worker_stopped(|_| std::fs::write(&flag, b"1").map_err(|e| e.to_string()))
            .unwrap();
        Mutex::new(h)
    })
    .lock()
    .unwrap_or_else(|p| p.into_inner())
}
struct Account {
    client: WorkerClient,
    id: [u8; 16],
    device: [u8; 16],
    key: SigningKey,
    head: [u8; 32],
    seq: u64,
    base: String,
}
fn expect(r: &HttpResponse, status: u16) -> Value {
    assert_eq!(r.status, status, "{}", r.text());
    r.json().unwrap_or(Value::Null)
}
impl Account {
    fn new(h: &WorkerHarness) -> Self {
        Self::with_old_plan(h, false)
    }
    fn with_old_plan(h: &WorkerHarness, old_plan: bool) -> Self {
        static NEXT: AtomicU8 = AtomicU8::new(140);
        let id = [NEXT.fetch_add(1, Ordering::Relaxed); 16];
        let key = SigningKey::from_bytes(&[42; 32]);
        let device = engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes());
        let genesis = control::sign_record(
            [0; 32],
            0,
            &key,
            RecordBody::Genesis {
                account_id: id,
                keyset_id: [2; 16],
                device_pseudonym: device,
                recovery_authority_pubkey: SigningKey::from_bytes(&[43; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [3; 32],
                wrapper_locator: [4; 32],
                ts: 1,
            },
        );
        let head = control::record_hash(&genesis);
        let mut client = h.client_for_account(id).unwrap();
        expect(&client.post_v2(id,"lifecycle",&json!({"operation":"genesis_create","account_generation":1,"quota_bytes":1000000,"control_head":head,"control_record":control::record_to_bytes(&genesis),"device":device}),V2Credential::AccountJwt).unwrap(),200);
        client.mint_worker_token(id, &key, head, 1).unwrap();
        let a = Self {
            client,
            id,
            device,
            key,
            head,
            seq: 1,
            base: h.base_url(),
        };
        a.fixture(json!({"action":"manual","on":true}));
        if old_plan {
            // An account not yet ready for v3 can only be set up here, by
            // writing `v3_ready=0` directly: production account creation
            // always creates accounts that are already ready.
            a.sql("UPDATE v2_registers SET v3_ready=0 WHERE id=1");
        }
        a
    }
    fn hook(&self, body: Value) -> HttpResponse {
        self.client
            .post_v2(
                self.id,
                "test-v3?quiet_wipe=1",
                &body,
                V2Credential::AccountJwt,
            )
            .unwrap()
    }
    fn fixture(&self, data: Value) -> Value {
        let response = self.hook(json!({"operation":"wipe_fixture","data":data}));
        assert_eq!(response.status, 200, "fixture {data}: {}", response.text());
        response.json().unwrap_or(Value::Null)
    }
    fn sql(&self, sql: impl Into<String>) {
        self.fixture(json!({"action":"sql","sql":sql.into()}));
    }
    fn query(&self, sql: impl Into<String>) -> Value {
        self.fixture(json!({"action":"query","sql":sql.into()}))
    }
    fn count(&self, table: &str) -> u64 {
        self.query(format!("SELECT COUNT(*) AS n FROM {table}"))[0]["n"]
            .as_u64()
            .unwrap()
    }
    fn reg(&self) -> Value {
        self.query("SELECT * FROM v2_registers WHERE id=1")[0].clone()
    }
    fn start(&mut self) {
        let record = control::sign_record(
            self.head,
            self.seq,
            &self.key,
            RecordBody::Lifecycle(LifecycleAct::BackupWipe),
        );
        expect(
            &self
                .client
                .post_v2(
                    self.id,
                    "lifecycle",
                    &json!({"operation":"signed_act","record":control::record_to_bytes(&record)}),
                    V2Credential::AccountJwt,
                )
                .unwrap(),
            200,
        );
        self.head = control::record_hash(&record);
        self.seq += 1;
    }
    fn page(&self) -> HttpResponse {
        self.hook(json!({"operation":"wipe_fixture","data":{"action":"page"}}))
    }
    fn finish(&self) {
        for _ in 0..150 {
            let result = expect(&self.page(), 200);
            if result["complete"] == true {
                return;
            }
            assert!(result["rows_deleted"].as_u64().unwrap() <= DELETE_PAGE as u64);
        }
        panic!("wipe did not finish");
    }
    fn snapshot(&self, table: &str) -> Value {
        let columns = self.query(format!("PRAGMA table_info({table})"));
        let expressions = columns
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                format!(
                    "quote(\"{}\") AS \"{}\"",
                    c["name"].as_str().unwrap(),
                    c["name"].as_str().unwrap()
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        self.query(format!(
            "SELECT {expressions} FROM {table} ORDER BY {}",
            (1..=columns.as_array().unwrap().len())
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(",")
        ))
    }
    fn seed(&self, table: &str) {
        if self.count(table) > 0 {
            return;
        }
        let columns = self.query(format!("PRAGMA table_info({table})"));
        let columns = columns.as_array().unwrap();
        let names = columns
            .iter()
            .map(|c| format!("\"{}\"", c["name"].as_str().unwrap()))
            .collect::<Vec<_>>()
            .join(",");
        let values = columns
            .iter()
            .map(
                |c| match c["type"].as_str().unwrap().to_ascii_uppercase().as_str() {
                    "BLOB" => "x'010203'",
                    "TEXT" => "'1'",
                    _ => "1",
                },
            )
            .collect::<Vec<_>>()
            .join(",");
        self.sql(format!("INSERT INTO {table} ({names}) VALUES({values})"));
    }
    fn key(&self, suffix: &str) -> String {
        format!("{}/{suffix}", runtime::hex(&self.id))
    }
}

fn success(r: reqwest::blocking::Response) -> Value {
    let status = r.status();
    let body = r.text().unwrap();
    assert_eq!(status, 200, "{body}");
    serde_json::from_str(&body).unwrap_or(Value::Null)
}

#[test]
fn g1a_ordinary_request_reads_do_not_grow_with_schema_inventory() {
    let h = harness();
    // The warm 20-read path covers the checks that the calling device is
    // enrolled and that the account is not purging and is still the same
    // incarnation (a random id per account life, so a request that started
    // before a purge and re-creation cannot write into the new account); the
    // state registers, roster, control head and reseed state; the shared
    // state-register snapshot; and request bookkeeping plus alarm rearming. Object counts reuse the
    // snapshot; there is no separate old object-total read. An armed sweep
    // adds one progress row, and unrelated schema tables must add none.
    for (old_plan, sweep_armed, expected) in
        [(true, false, 20), (false, false, 20), (false, true, 21)]
    {
        let a = Account::with_old_plan(&h, old_plan);
        assert_eq!(
            a.reg()["v3_ready"],
            u64::from(!old_plan),
            "the budget fixture must exercise the requested readiness"
        );
        if sweep_armed {
            expect(
                &a.hook(json!({"operation":"sweep_fixture","data":{"action":"init"}})),
                200,
            );
            assert_eq!(
                a.query("SELECT COUNT(*) AS n FROM v2_tasks WHERE kind=110 AND task_key=''")[0]
                    ["n"],
                1
            );
        }
        // Warm the ordinary state route before comparing identical requests.
        expect(&a.client.state(a.id).unwrap(), 200);
        let before = a.client.state(a.id).unwrap();
        expect(&before, 200);
        let before = before.row_counters().expect("state row counters").rows_read;
        for n in 0..100 {
            a.sql(format!(
                "CREATE TABLE v2_cost_probe_{n:03}(id INTEGER PRIMARY KEY)"
            ));
        }
        let after = a.client.state(a.id).unwrap();
        expect(&after, 200);
        let after = after.row_counters().expect("state row counters").rows_read;
        println!(
        "ordinary state rows read: old_plan={old_plan}, sweep_armed={sweep_armed}, before={before}, after 100 unrelated schema tables={after}"
    );
        // An armed sweep adds the progress row from SELECT cursor,deadline FROM
        // v2_tasks WHERE kind=110 AND task_key=''. Old-plan state skips that
        // query; a ready account without a sweep row pays no returned-row cost.
        assert_eq!(
            before, expected,
            "ordinary state keeps its exact old-plan or ready-account row-read budget"
        );
        assert_eq!(
            after, before,
            "the backup-wipe fence must not scan the account schema on ordinary requests"
        );
    }
}

#[test]
fn g1a_wipe_sql_page_latency_and_write_amplification() {
    let h = harness();
    let mut a = Account::new(&h);
    a.fixture(json!({"action":"init"}));
    a.sql("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<60000) INSERT INTO v2_objects(object_id,object_type,state,wire_len,wire_b3,upload_seq,refcount,unreferenced_since,session_provenance,claim_expiry,session_claim_fate) SELECT randomblob(16),1,1,1000,zeroblob(32),x,1,NULL,NULL,NULL,0 FROM n");
    a.start();
    for limit in [256, 1024, 4096] {
        let mut timings = Vec::new();
        let mut writes = 0;
        for _ in 0..8 {
            let start = std::time::Instant::now();
            let result = a.fixture(json!({"action":"benchmark_page","limit":limit}));
            timings.push(start.elapsed().as_secs_f64() * 1000.0);
            assert_eq!(result["rows_deleted"], limit);
            writes += result["rows_written"].as_u64().unwrap();
        }
        let mean = timings.iter().sum::<f64>() / timings.len() as f64;
        let max = timings.iter().copied().fold(0.0, f64::max);
        println!("wipe SQL page sample: limit={limit}, samples=8, mean_roundtrip_ms={mean:.3}, max_roundtrip_ms={max:.3}, rows_written={writes}, rows_deleted={}",limit*8);
    }
    a.finish();
    let keys = (0..8000)
        .map(|n| a.key(&format!("data/{n:05}")))
        .collect::<Vec<_>>();
    for chunk in keys.chunks(250) {
        a.fixture(json!({"action":"objects","keys":chunk}));
    }
    a.start();
    while a.fixture(json!({"action":"progress"}))["progress"]["wrappers_done"] != true {
        expect(&a.page(), 200);
    }
    let mut timings = Vec::new();
    for _ in 0..8 {
        let start = std::time::Instant::now();
        expect(&a.page(), 200);
        timings.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    let mean = timings.iter().sum::<f64>() / timings.len() as f64;
    let max = timings.iter().copied().fold(0.0, f64::max);
    assert_eq!(a.fixture(json!({"action":"keys"})), json!([]));
    println!("wipe R2 page sample: keys_per_page=1000, samples=8, mean_roundtrip_ms={mean:.3}, max_roundtrip_ms={max:.3}, keys_deleted=8000");
    a.finish();
}
impl Account {
    fn http(&self) -> reqwest::blocking::Client {
        runtime::local_http_client().build().unwrap()
    }
    fn url(&self, endpoint: &str) -> String {
        format!("{}/a/{}/{endpoint}", self.base, runtime::hex(&self.id))
    }
    fn publish(&self, p: u8) -> u64 {
        use engram_core::{
            client_ops::PublishClaim,
            cloud::v3::{
                claim::{ClaimHeader, CLAIM_HEADER},
                publication::{self, Counts, Declaration, Entry, Page, Upload},
                publish_wire::{Begin, Envelope, Reply, Request, Stored},
                session::Hex,
            },
            envelope::{self, Encoding, ObjectContext, ObjectType},
        };
        let post = |request: Request| -> Reply {
            serde_json::from_value(success(
                self.http()
                    .post(self.url("publish"))
                    .bearer_auth(self.client.worker_token().unwrap())
                    .header("content-type", "application/json")
                    .body(
                        serde_json::to_vec(&Envelope {
                            control_head: Hex(self.head),
                            request,
                        })
                        .unwrap(),
                    )
                    .send()
                    .unwrap(),
            ))
            .unwrap()
        };
        let objects = [(p, ObjectType::Manifest), (p + 1, ObjectType::Chunk)].map(|(id, kind)| {
            let wire = envelope::seal(
                &[9; 32],
                &ObjectContext {
                    account_id: self.id,
                    keyset_id: [2; 16],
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
        });
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let total = objects.iter().map(|o| o.0.wire_len).sum();
        post(Request::Reserve {
            pub_id: Hex([p; 16]),
            bytes: total,
            expires_at: now + 60000,
            sources: vec![],
        });
        let Reply::Claimed {
            batch_id,
            expires_at,
            receipts,
        } = post(Request::ClaimBatch {
            pub_id: Hex([p; 16]),
            batch_seq: 0,
            claims: objects.iter().map(|o| o.0.clone()).collect(),
        })
        else {
            panic!("expected claim")
        };
        let uploads = objects
            .iter()
            .zip(receipts)
            .map(|((claim, wire), receipt)| {
                let header = ClaimHeader {
                    batch_id: batch_id.0,
                    object_type: claim.object_type,
                    wire_len: claim.wire_len,
                    wire_b3: claim.wire_b3,
                    expires_at,
                    mac: receipt.0,
                };
                let stored: Stored = serde_json::from_value(success(
                    self.http()
                        .put(format!(
                            "{}/o/{}",
                            self.base,
                            runtime::hex(&claim.object_id)
                        ))
                        .bearer_auth(self.client.worker_token().unwrap())
                        .header(CLAIM_HEADER, header.encode())
                        .body(wire.clone())
                        .send()
                        .unwrap(),
                ))
                .unwrap();
                Upload {
                    claim: claim.clone(),
                    batch_id: batch_id.0,
                    receipt: stored.receipt.0,
                }
            })
            .collect();
        let declaration = Declaration {
            entries: vec![Entry {
                pseudonym: [0x90; 16],
                disposition: 0,
                members: vec![[p + 1; 16]],
            }],
            uploads,
        };
        let counts = Counts {
            entries: 1,
            members: 1,
            uploads: 2,
        };
        let page = Page {
            pub_id: [p; 16],
            page_index: 0,
            control_head: self.head,
            payload: declaration.encode().unwrap(),
        }
        .encode()
        .unwrap();
        let begin = Begin {
            pub_id: Hex([p; 16]),
            device: Hex(self.device),
            rank: 1,
            manifest_id: Hex([p; 16]),
            expected_manifest_id: None,
            head_hash: Hex([p; 32]),
            entry_count: 1,
            member_count: 1,
            upload_count: 2,
            page_count: 1,
            commitment: Hex(publication::commitment(
                [p; 16],
                self.device,
                1,
                counts,
                self.head,
                std::slice::from_ref(&page),
            )
            .unwrap()),
        };
        post(Request::CommitBegin(begin));
        success(
            self.http()
                .post(self.url("publish"))
                .bearer_auth(self.client.worker_token().unwrap())
                .header("content-type", "application/octet-stream")
                .header("x-engram-operation", "v3.commit_page")
                .body(page)
                .send()
                .unwrap(),
        );
        assert_eq!(
            post(Request::Commit {
                pub_id: Hex([p; 16]),
                device: Hex(self.device),
                rank: 1,
                manifest_id: Hex([p; 16]),
                head_hash: Hex([p; 32])
            }),
            Reply::HeadCasCommitted {
                manifest_id: Hex([p; 16]),
                rank: 1
            }
        );
        total
    }
    fn uploaded_meter(&self) -> u64 {
        self.query("SELECT COALESCE(SUM(quantity),0) AS n FROM v2_usage_product_open WHERE resource='uploaded_bytes'")[0]["n"].as_u64().unwrap()
    }
}

#[test]
fn g1a_publish_wipe_publish_resets_upload_meter_mark_and_charges_kept_families() {
    use engram_core::device_stream::*;
    let h = harness();
    let mut a = Account::new(&h);
    // Start from a ready account to isolate erasure from account enrollment.
    a.sql("UPDATE v2_registers SET v3_ready=1 WHERE id=1");
    let first = a.publish(50);
    assert_eq!(a.uploaded_meter(), first);
    a.start();
    a.finish();
    assert_eq!(a.reg()["uploaded_bytes"], 0);
    let meter = a.uploaded_meter();
    let second = a.publish(60);
    assert_eq!(a.uploaded_meter() - meter, second);
    assert_eq!(a.reg()["uploaded_bytes"], second);
    assert_eq!(a.reg()["current_rank"], 1);
    assert_eq!(
        a.count("v2_journal"),
        0,
        "v3 commit leaves the retired journal at sequence zero"
    );
    let keys = StreamStableKeys::from_epoch_zero(Some(&[9; 32])).unwrap();
    let tag = keys.module_tag("magic-context");
    let plaintext = b"memory stream";
    let wire = seal_stream(
        StreamHeader {
            common: CommonHeader {
                envelope_version: STREAM_VERSION,
                account_id: a.id,
                signer: a.key.verifying_key().to_bytes(),
                control_head: a.head,
                control_seq: a.seq - 1,
                key_id: KeyId { epoch: 0 },
                nonce: [7; 24],
            },
            writer: a.device,
            module_tag: tag,
            seq: 1,
            entry_digest: keys.entry_digest(&a.device, &tag, 1, plaintext).unwrap(),
        },
        plaintext,
        &[9; 32],
        &a.key,
    )
    .unwrap()
    .encode();
    let append = StreamAppendRequest {
        module_tag: tag,
        seq: 1,
        fence: None,
        entries: vec![wire.clone()],
    }
    .encode()
    .unwrap();
    let before = a.reg();
    success(
        a.http()
            .post(a.url("stream/append"))
            .bearer_auth(a.client.worker_token().unwrap())
            .body(append)
            .send()
            .unwrap(),
    );
    let stream = a.reg();
    assert_eq!(
        stream["used_bytes"].as_u64().unwrap() - before["used_bytes"].as_u64().unwrap(),
        wire.len() as u64
    );
    assert_eq!(
        stream["stream_bytes"].as_u64().unwrap() - before["stream_bytes"].as_u64().unwrap(),
        wire.len() as u64
    );
    let mut wrapper = vec![7; 96];
    wrapper[..4].copy_from_slice(b"ENGW");
    expect(
        &a.client
            .put_wrapper(&[0x56; 32], &wrapper, V2Credential::AccountJwt)
            .unwrap(),
        200,
    );
    let bound = a.reg();
    assert_eq!(
        bound["used_bytes"].as_u64().unwrap() - stream["used_bytes"].as_u64().unwrap(),
        96
    );
    assert_eq!(
        bound["wrapper_bytes"].as_u64().unwrap() - stream["wrapper_bytes"].as_u64().unwrap(),
        96
    );
}

fn assert_backup_inventory(inventory: &Value) {
    let expected_backup = [
        "v2_objects",
        "v2_object_totals",
        "v2_pending",
        "v2_reservation_holds",
        "v2_retired",
        "v2_reservations",
        "v2_heads",
        "v2_staged_settlements",
        "v2_publication_pages",
        "v2_generations",
        "v2_generation_entries",
        "v2_floor_releases",
        "v2_support",
        "v2_entry_support",
        "v2_deletes",
        "v2_refunded_objects",
        "v2_reclamation_meta",
        "v2_pending_revokes",
        "v2_session_roots",
        "v2_session_watermarks",
        "v2_session_objects",
        "v2_session_hold_sets",
        "v2_session_hold_roots",
        "v2_session_max_settled_seq",
        "v2_index_registrations",
        "v2_index_members",
        "v2_index_declaration_times",
        "v2_session_claim_expiry_sweep",
        "v2_session_candidate_generations",
        "v2_session_attested_seq",
    ]
    .into_iter()
    .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        inventory["backup"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<std::collections::BTreeSet<_>>(),
        expected_backup
    );
}

#[test]
fn g1a_unknown_task_refuses_before_deletion_and_purge_covers_without_rowid_v3_inventory() {
    let h = harness();
    let mut a = Account::new(&h);
    let inventory = a.fixture(json!({"action":"init"}));
    assert_backup_inventory(&inventory);
    a.seed("v2_objects");
    let before = a.snapshot("v2_objects");
    let registers = a.reg();
    let chain = a.snapshot("v2_control_chain");
    a.sql("INSERT INTO v2_tasks VALUES(999,'future',NULL,9999999999999)");
    let record = control::sign_record(
        a.head,
        a.seq,
        &a.key,
        RecordBody::Lifecycle(LifecycleAct::BackupWipe),
    );
    let response = a
        .client
        .post_v2(
            a.id,
            "lifecycle",
            &json!({"operation":"signed_act","record":control::record_to_bytes(&record)}),
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(response.status, 409, "{}", response.text());
    assert!(
        response
            .text()
            .contains("backup_wipe_unknown_task_kind:999"),
        "{}",
        response.text()
    );
    assert_eq!(a.snapshot("v2_objects"), before);
    assert_eq!(a.reg(), registers, "refusal must not fence the account");
    assert_eq!(
        a.snapshot("v2_control_chain"),
        chain,
        "refusal must not append the act"
    );
    assert_eq!(
        a.query("SELECT COUNT(*) AS n FROM v2_tasks WHERE kind=999")[0]["n"],
        1
    );
    a.sql("DELETE FROM v2_tasks WHERE kind=999");
    a.start();
    a.finish();
    for table in inventory["v3"].as_array().unwrap() {
        a.seed(table.as_str().unwrap());
    }
    a.sql("WITH RECURSIVE n(x) AS (VALUES(2) UNION ALL SELECT x+1 FROM n WHERE x<600) INSERT INTO v3_session_index_chunks SELECT x'01',x,'1' FROM n");
    let result = a.fixture(json!({"action":"purge"}));
    assert_eq!(result["done"], true);
    assert!(
        result["pages"].as_u64().unwrap() >= 3,
        "600 rows must still require at least three bounded delete pages"
    );
    for (table, count) in result["v3"].as_object().unwrap() {
        assert_eq!(count[0]["n"], 0, "purge {table}");
    }
    assert_eq!(
        result["registers"],
        json!([]),
        "purge removes every register including uploaded_bytes"
    );
}

#[test]
fn overdue_legacy_tasks_do_not_spin_the_real_alarm() {
    let h = harness();
    let mut a = Account::with_old_plan(&h, true);
    a.fixture(json!({"action":"init"}));
    for kind in (0..100)
        .filter(|kind| ![20, 22].contains(kind))
        .chain([999])
    {
        a.sql(format!(
            "INSERT INTO v2_tasks VALUES({kind},'retired',NULL,1)"
        ));
    }
    let before = a.fixture(json!({"action":"alarm_status"}))["passes"]
        .as_u64()
        .unwrap();
    a.fixture(json!({"action":"alarm"}));
    std::thread::sleep(std::time::Duration::from_millis(300));
    let after = a.fixture(json!({"action":"alarm_status"}));
    assert_eq!(
        after["passes"].as_u64().unwrap(),
        before + 1,
        "retired rows must not schedule another alarm: {after}"
    );
    assert_eq!(
        a.query("SELECT COUNT(*) AS n FROM v2_tasks WHERE task_key='retired'")[0]["n"],
        99,
        "alarm must not run or delete retired/unknown work"
    );
    // Each executor's future deadline remains eligible, including usage work
    // in the otherwise retired namespace.
    for kind in [20, 22, 100, 101, 102, 110, 120, 121] {
        a.sql(format!(
            "INSERT INTO v2_tasks VALUES({kind},'live',NULL,1000)"
        ));
        assert_eq!(
            a.fixture(json!({"action":"alarm_deadline"})),
            json!(1000),
            "live kind {kind}"
        );
        a.sql(format!(
            "DELETE FROM v2_tasks WHERE kind={kind} AND task_key='live'"
        ));
    }
    a.sql("DELETE FROM v2_tasks WHERE kind=999");
    let usage = a.query("SELECT COUNT(*) AS n FROM v2_tasks WHERE kind IN (20,22)");
    a.start();
    a.finish();
    assert_eq!(
        a.query("SELECT COUNT(*) AS n FROM v2_tasks WHERE task_key='retired'")[0]["n"],
        0
    );
    assert_eq!(
        a.query("SELECT COUNT(*) AS n FROM v2_tasks WHERE kind IN (20,22)"),
        usage,
        "the wipe keeps usage tasks"
    );
}

#[test]
fn g1a_wipe_crashes_every_page_keeps_inventory_and_recounts_quota() {
    let h = harness();
    let mut a = Account::new(&h);
    let inventory = a.fixture(json!({"action":"init"}));
    assert_backup_inventory(&inventory);
    let erased = inventory["backup"]
        .as_array()
        .unwrap()
        .iter()
        .chain(inventory["emptied"].as_array().unwrap())
        .chain(inventory["v3"].as_array().unwrap())
        .map(|v| v.as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    let tables = a.query(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'v%_%' ORDER BY name",
    );
    let mut kept = Vec::new();
    for table in tables.as_array().unwrap() {
        let name = table["name"].as_str().unwrap();
        if matches!(name, "v2_tasks" | "v2_registers") {
            continue;
        }
        a.seed(name);
        if !erased.iter().any(|e| e == name) {
            kept.push(name.to_string());
        }
    }
    for name in [
        "v2_session_meta",
        "v2_reseed_pending",
        "v2_stream_entries",
        "v2_wrappers",
        "v2_usage_origin",
        "v2_usage_product_origin",
    ] {
        assert!(kept.iter().any(|n| n == name), "missing kept {name}");
    }
    for name in &erased {
        assert!(a.count(name) > 0, "unseeded {name}");
    }
    let retired_rows = DELETE_PAGE + 1;
    a.sql(format!("WITH RECURSIVE n(x) AS (VALUES(2) UNION ALL SELECT x+1 FROM n WHERE x<{retired_rows}) INSERT INTO v2_retired SELECT printf('%08d',x),x FROM n"));
    assert_eq!(a.count("v2_retired"), retired_rows as u64);
    a.sql("WITH RECURSIVE n(x) AS (VALUES(2) UNION ALL SELECT x+1 FROM n WHERE x<600) INSERT INTO v2_stream_entries SELECT x'01',x'02',x,x'03',zeroblob(5) FROM n");
    a.sql("WITH RECURSIVE n(x) AS (VALUES(2) UNION ALL SELECT x+1 FROM n WHERE x<600) INSERT INTO v2_wrappers SELECT CAST(printf('%08d',x) AS BLOB),x'03',7 FROM n");
    for kind in (0..=14).chain([100, 101, 102, 110, 120, 121]) {
        a.sql(format!(
            "INSERT OR REPLACE INTO v2_tasks VALUES({kind},'fixture',NULL,9999999999999)"
        ));
    }
    a.sql("UPDATE v2_registers SET used_bytes=99999,current_rank=82,delete_episode_seq=73,retention_keep_generations=5,retention_keep_days=17,stream_bytes=88,wrapper_bytes=99,unspent_allotment=7,claimed_bytes=8,claimed_objects=9,pending_claim_bytes=10,pending_claim_objects=11,abandoned_kept_bytes=12,abandoned_kept_objects=13,deleting_bytes=14,deleting_objects=15,uploaded_bytes=12345,open_claim_count=16,in_flight_deletion_count=17,event_seq=18,watermark=19,halted=1");
    a.fixture(json!({"action":"kv_put","value":{"enrollment":"unchanged"}}));
    let mut keys = (0..1002)
        .map(|n| a.key(&format!("data/{n:04}")))
        .collect::<Vec<_>>();
    keys.extend([
        a.key("retired/old"),
        a.key("wrapper/kept"),
        a.key("wrapper-not-kept"),
    ]);
    for chunk in keys.chunks(250) {
        a.fixture(json!({"action":"objects","keys":chunk}));
    }
    assert_eq!(
        a.fixture(json!({"action":"keys"}))
            .as_array()
            .unwrap()
            .len(),
        1005
    );
    a.start();
    let kept_before = kept
        .iter()
        .map(|t| (t.clone(), a.snapshot(t)))
        .collect::<Vec<_>>();
    let reg_before = a.reg();
    let kept_tasks = a.query("SELECT * FROM v2_tasks WHERE kind IN(20,22) ORDER BY kind,task_key");
    assert_eq!(reg_before["v3_ready"], 0);
    let total_sql = format!(
        "SELECT {} AS n",
        erased
            .iter()
            .chain(std::iter::once(&"v2_tasks".to_string()))
            .map(|t| format!("(SELECT COUNT(*) FROM {t})"))
            .collect::<Vec<_>>()
            .join("+")
    );
    let mut pages = 0;
    let mut r2_retries = 0;
    let mut retired_delete_pages = 0;
    loop {
        let p = a.fixture(json!({"action":"progress"}));
        if p["wiping"] == false {
            break;
        }
        assert!(pages < 150, "wipe stuck");
        let before = a.query(&total_sql)[0]["n"].as_u64().unwrap();
        let retired_before = a.count("v2_retired");
        let cursor = p["progress"]["r2_cursor"].clone();
        expect(
            &a.hook(json!({"operation":"crash_after","point":"WipePage"})),
            200,
        );
        let crashed = a.page();
        expect(&crashed, 500);
        assert!(
            crashed.text().contains("injected v3 crash after WipePage"),
            "{}",
            crashed.text()
        );
        let after = a.query(&total_sql)[0]["n"].as_u64().unwrap();
        assert!(
            after <= before,
            "page {pages} increased rows {before}->{after}; progress {p}; result {}",
            crashed.text()
        );
        assert!(
            before - after <= DELETE_PAGE as u64,
            "unbounded delete page"
        );
        if a.count("v2_retired") < retired_before {
            retired_delete_pages += 1;
        }
        println!("wipe page {pages}: {} SQL rows deleted", before - after);
        let next = a.fixture(json!({"action":"progress"}));
        if p["progress"]["wrappers_done"] == true && p["progress"]["r2_done"] == false {
            assert_eq!(
                next["progress"]["r2_cursor"], cursor,
                "R2 crash must not commit cursor"
            );
            // Let the identical R2 page commit, then crash the next page.
            expect(&a.page(), 200);
            r2_retries += 1;
        }
        pages += 1;
    }
    assert!(pages > 50 && r2_retries >= 1);
    assert!(
        retired_delete_pages > 1,
        "a table larger than DELETE_PAGE must take multiple crashed alarms"
    );
    for (table, bytes) in kept_before {
        assert_eq!(a.snapshot(&table), bytes, "kept table {table}");
    }
    for table in &erased {
        assert_eq!(a.count(table), 0, "erased table {table}");
    }
    assert_eq!(
        a.query("SELECT COUNT(*) AS n FROM v2_tasks WHERE kind NOT IN(20,22)")[0]["n"],
        0
    );
    assert_eq!(
        a.query("SELECT * FROM v2_tasks WHERE kind IN(20,22) ORDER BY kind,task_key"),
        kept_tasks
    );
    assert_eq!(
        a.fixture(json!({"action":"kv_get"})),
        json!({"enrollment":"unchanged"})
    );
    let r = a.reg();
    for field in [
        "quota_bytes",
        "account_generation",
        "delete_episode_seq",
        "purging",
        "retention_keep_generations",
        "retention_keep_days",
    ] {
        assert_eq!(r[field], reg_before[field], "kept register {field}");
    }
    assert_eq!(r["stream_bytes"], 3 + 599 * 5);
    assert_eq!(r["wrapper_bytes"], 1 + 599 * 7);
    assert_eq!(r["used_bytes"], 3 + 599 * 5 + 1 + 599 * 7);
    assert_eq!(r["v3_ready"], 1);
    assert_eq!(r["backup_wiping"], 0);
    assert_eq!(r["backup_wipe_progress"], Value::Null);
    for field in [
        "current_rank",
        "unspent_allotment",
        "claimed_bytes",
        "claimed_objects",
        "pending_claim_bytes",
        "pending_claim_objects",
        "abandoned_kept_bytes",
        "abandoned_kept_objects",
        "deleting_bytes",
        "deleting_objects",
        "uploaded_bytes",
        "unknown_bytes",
        "unknown_objects",
        "open_claim_count",
        "in_flight_deletion_count",
        "event_seq",
        "watermark",
        "halted",
    ] {
        assert_eq!(r[field], 0, "reset register {field}");
    }
    assert_eq!(
        a.fixture(json!({"action":"keys"})),
        json!([a.key("wrapper/kept")])
    );
}

#[test]
fn g1a_wipe_gates_routes_fences_writes_and_freezes_due_sweep() {
    let h = harness();
    let mut a = Account::new(&h);
    a.fixture(json!({"action":"init"}));
    // Accounts created before v3 begin with readiness unset.
    a.sql("UPDATE v2_registers SET v3_ready=0 WHERE id=1");
    for operation in [
        "v3.reserve",
        "v3.claim_batch",
        "v3.commit_begin",
        "v3.commit",
        "v3.journal_append",
        "v3.device_lease",
        "v3.container_bind",
        "v3.container_release",
        "v3.container_take",
        "v3.session_claim_batch",
        "v3.session_cas",
        "v3.index_declare",
        "v3.index_chunk",
        "v3.index_finalize",
    ] {
        let endpoint = if [
            "v3.reserve",
            "v3.claim_batch",
            "v3.commit_begin",
            "v3.commit",
            "v3.journal_append",
        ]
        .contains(&operation)
        {
            "publish"
        } else {
            "session"
        };
        let r = a
            .client
            .post_v2(
                a.id,
                endpoint,
                &if endpoint == "publish" {
                    json!({"op":operation})
                } else {
                    json!({"operation":operation})
                },
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(
            expect(&r, 409)["code"],
            "backup_wipe_required",
            "{operation}"
        );
    }
    // A ready account must reach normal request validation rather than the gate.
    a.sql("UPDATE v2_registers SET v3_ready=1 WHERE id=1");
    let r = a
        .client
        .post_v2(
            a.id,
            "publish",
            &json!({"operation":"v3.reserve"}),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert!(!r.text().contains("backup_wipe_required"));
    for kind in [100, 101, 102, 110, 120, 121] {
        a.sql(format!(
            "INSERT OR REPLACE INTO v2_tasks VALUES({kind},'','invalid',0)"
        ));
    }
    a.start();
    let tasks = a.snapshot("v2_tasks");
    assert_eq!(a.fixture(json!({"action":"frozen"})), true);
    let before = a.fixture(json!({"action":"progress"}))["progress"]["table"]
        .as_u64()
        .unwrap();
    let alarm = a.fixture(json!({"action":"alarm"}));
    assert_eq!(
        alarm["table"],
        before + 1,
        "the real alarm must resume the wipe before every due v3 task"
    );
    expect(
        &a.hook(json!({"operation":"run_alarm","task":"Sweep"})),
        200,
    );
    expect(
        &a.hook(json!({"operation":"run_sweep_phase","phase":"Mark"})),
        200,
    );
    assert_eq!(a.snapshot("v2_tasks"), tasks);
    assert_eq!(a.count("v3_sweep"), 0);
    for endpoint in [
        "publish",
        "session",
        "restore",
        "lifecycle",
        "stream/append",
    ] {
        let r = a
            .client
            .post_v2(
                a.id,
                endpoint,
                &json!({}),
                if endpoint == "lifecycle" {
                    V2Credential::AccountJwt
                } else {
                    V2Credential::WorkerToken
                },
            )
            .unwrap();
        assert_eq!(
            expect(&r, 409)["code"],
            "backup_wipe_in_progress",
            "{endpoint}"
        );
    }
    assert_eq!(
        expect(&a.client.state(a.id).unwrap(), 409)["code"],
        "backup_wipe_in_progress"
    );
    a.finish();
    assert_eq!(a.fixture(json!({"action":"frozen"})), false);
}
