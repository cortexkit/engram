//! Deleting by hand a backup that nobody can open any more, on the real local
//! Worker. The `CleanupControl` calls arrive through a named service binding,
//! as they do in production.
#![cfg(not(target_arch = "wasm32"))]

use ed25519_dalek::SigningKey;
use engram_core::{
    client_ops::PublishClaim,
    cloud::{
        sync::device_pseudonym,
        v3::{
            claim::{ClaimHeader, CLAIM_HEADER},
            publication::{self, Counts, Declaration, Entry, Page, Upload},
            publish_wire::{self, Begin, Reply, Request, Stored},
            session::Hex,
        },
    },
    control::{self, LifecycleAct, RecordBody},
    envelope::{self, Encoding, ObjectContext, ObjectType},
    ulid,
};
use engram_worker_harness::{
    self as runtime, HttpResponse, V2Credential, WorkerClient, WorkerHarness,
};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Mutex, MutexGuard, OnceLock,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CLOCK: &str = "x-engram-test-now-ms";
const UPLOAD_WINDOW: u64 = 180_000;
/// When every backup here was begun, in the microseconds of a control record.
const BEGAN_US: u64 = 1_700_000_000_123_456;

fn harness() -> MutexGuard<'static, WorkerHarness> {
    static H: OnceLock<Mutex<WorkerHarness>> = OnceLock::new();
    H.get_or_init(|| {
        let wrangler = runtime::runtime_or_skip().expect("these tests require workerd");
        let mut harness = WorkerHarness::start(wrangler, &[]).unwrap();
        for marker in ["account-erase-test", "account-erase-enabled"] {
            std::fs::write(harness.persist_dir().join(marker), "").unwrap();
        }
        harness.restart().unwrap();
        Mutex::new(harness)
    })
    .lock()
    .unwrap_or_else(|p| p.into_inner())
}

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

fn refusal(code: &str) -> Value {
    json!({"ok": false, "code": code})
}

/// Call the stand-in account service, which holds the service bindings.
fn service(h: &WorkerHarness, operation: &str, body: Value, status: u16) -> Value {
    let response = runtime::local_http_client()
        .build()
        .unwrap()
        .post(format!("{}/__account-erase-test/{operation}", h.base_url()))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .unwrap();
    let actual = response.status().as_u16();
    let text = response.text().unwrap();
    assert_eq!(actual, status, "{operation}: {text}");
    serde_json::from_str(&text).unwrap()
}

fn show(h: &WorkerHarness, id: [u8; 16]) -> Value {
    let body = json!({"account_id": ulid::encode(id)});
    service(h, "cleanup-backup", body, 200)
}

/// Delete the backup as it is now, although its computers were here just now.
fn start_over(h: &WorkerHarness, id: [u8; 16], genesis: &str) -> Value {
    let mut shown = show(h, id)["computers"].take();
    if shown.is_null() {
        shown = json!([]);
    }
    let named: Vec<_> = shown
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["device"].clone())
        .collect();
    ask_to_start_over(h, id, genesis, &shown, json!(named))
}

fn ask_to_start_over(
    h: &WorkerHarness,
    id: [u8; 16],
    genesis: &str,
    shown: &Value,
    although_recent: Value,
) -> Value {
    let body = json!({"account_id": ulid::encode(id), "expected_genesis": genesis,
        "shown": shown, "although_recent": although_recent});
    service(h, "cleanup-start_over", body, 200)
}

fn erase(h: &WorkerHarness, id: [u8; 16]) -> Value {
    let body = json!({"account_id": ulid::encode(id), "deletion_id": ulid::encode([0x72; 16]),
        "started_at_ms": 0});
    service(h, "erase", body, 200)["state"].clone()
}

/// The keys of everything the cloud stores for the account.
fn stored(h: &WorkerHarness, id: [u8; 16]) -> Vec<String> {
    let prefix = format!("{}/", runtime::hex(&id));
    let listed = service(h, "bucket", json!({"prefix": prefix}), 200);
    assert_eq!(listed["truncated"], false);
    serde_json::from_value(listed["keys"].clone()).unwrap()
}

fn new_account() -> [u8; 16] {
    static NEXT: AtomicU8 = AtomicU8::new(90);
    [NEXT.fetch_add(1, Ordering::Relaxed); 16]
}

fn wrapper(marker: u8) -> Vec<u8> {
    let mut wire = vec![marker; 80];
    wire[..4].copy_from_slice(b"ENGW");
    wire
}

/// One computer and the backup that it began.
struct Computer {
    client: WorkerClient,
    base: String,
    id: [u8; 16],
    key: SigningKey,
    device: [u8; 16],
    record: Vec<u8>,
    genesis: String,
    head: [u8; 32],
}

struct Permission {
    object: (PublishClaim, Vec<u8>),
    header: ClaimHeader,
}

impl Computer {
    /// `seed` makes the key, the recovery copy and the first record.
    fn new(h: &WorkerHarness, id: [u8; 16], seed: u8) -> Self {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let device = device_pseudonym(&key.verifying_key().to_bytes());
        let record = control::sign_record(
            [0; 32],
            0,
            &key,
            RecordBody::Genesis {
                account_id: id,
                keyset_id: [2; 16],
                device_pseudonym: device,
                recovery_authority_pubkey: SigningKey::from_bytes(&[seed + 1; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [3; 32],
                wrapper_locator: [seed; 32],
                ts: BEGAN_US,
            },
        );
        let head = control::record_hash(&record);
        Self {
            client: h.client_for_account(id).unwrap(),
            base: h.base_url(),
            id,
            key,
            device,
            record: control::record_to_bytes(&record),
            genesis: runtime::hex(&head),
            head,
        }
    }

    fn enrolled(h: &WorkerHarness, id: [u8; 16], seed: u8) -> Self {
        let mut computer = Self::new(h, id, seed);
        computer.turn_on_backup();
        computer
    }

    fn turn_on_backup(&mut self) {
        let locator = [self.key.to_bytes()[0]; 32];
        let copy = self
            .client
            .put_wrapper(&locator, &wrapper(1), V2Credential::AccountJwt);
        expect(copy.unwrap(), 200);
        expect(self.send_genesis(), 200);
        self.client
            .mint_worker_token(self.id, &self.key, self.head, 1)
            .unwrap();
    }

    fn send_genesis(&self) -> HttpResponse {
        let body = json!({"operation":"genesis_create","account_generation":1,
            "quota_bytes":1_000_000,"control_head":self.head,
            "control_record":self.record,"device":self.device});
        self.client
            .post_v2(self.id, "lifecycle", &body, V2Credential::AccountJwt)
            .unwrap()
    }

    fn sign(&mut self, act: LifecycleAct) {
        let record = control::sign_record(self.head, 1, &self.key, RecordBody::Lifecycle(act));
        let body = json!({"operation":"signed_act","record":control::record_to_bytes(&record)});
        let sent = self
            .client
            .post_v2(self.id, "lifecycle", &body, V2Credential::AccountJwt);
        expect(sent.unwrap(), 200);
        self.head = control::record_hash(&record);
    }

    fn hook(&self, body: Value) -> Value {
        let sent = self.client.post_v2(
            self.id,
            "test-v3?quiet_wipe=1",
            &body,
            V2Credential::AccountJwt,
        );
        expect(sent.unwrap(), 200)
    }

    /// Let nothing but `alarm` wake the account, so that every step can be seen.
    fn pause_alarms(&self) {
        self.hook(json!({"operation":"manual_alarms","paused":true}));
    }

    /// Everything the account decides from, and the names of its objects.
    fn everything(&self, h: &WorkerHarness) -> Value {
        let query = |sql: &str| {
            self.hook(
                json!({"operation":"wipe_fixture","data":{"action":"query_existing","sql":sql}}),
            )
        };
        json!([
            query("SELECT * FROM v2_registers"),
            query("SELECT kind,task_key,cursor,deadline FROM v2_tasks ORDER BY kind,task_key"),
            query("SELECT seq,hex(wire) AS wire FROM v2_control_chain ORDER BY seq"),
            query("SELECT hex(locator) AS locator FROM v2_wrappers"),
            query("SELECT hex(device) AS device,rank,state FROM v3_generations"),
            query("SELECT hex(batch_id) AS batch,state FROM v3_claim_batches"),
            query("SELECT name FROM sqlite_master ORDER BY name"),
            stored(h, self.id),
        ])
    }

    /// The account's real alarm handler, as if it fired at `at`.
    fn alarm(&self, at: u64) {
        let sent = self.client.post_v2_with_header(
            self.id,
            "test-usage?erase-alarm=1",
            &json!({}),
            V2Credential::AccountJwt,
            CLOCK,
            &at.to_string(),
        );
        expect(sent.unwrap(), 200);
    }

    fn alarms_until(&self, what: &str, at: u64, done: impl Fn() -> bool) {
        for _ in 0..40 {
            if done() {
                return;
            }
            self.alarm(at);
        }
        panic!("{what} never happened");
    }

    fn object(&self, marker: u8, kind: ObjectType) -> (PublishClaim, Vec<u8>) {
        let context = ObjectContext {
            account_id: self.id,
            keyset_id: [2; 16],
            key_epoch: 0,
            object_type: kind,
            object_id: [marker; 16],
            encoding: Encoding::Raw,
        };
        let wire = envelope::seal(&[9; 32], &context, &[marker; 24], &[marker; 32]).unwrap();
        let claim = PublishClaim {
            object_id: [marker; 16],
            object_type: kind as u8,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        };
        (claim, wire)
    }

    fn try_publish(&self, request: Request) -> HttpResponse {
        let body = serde_json::to_value(publish_wire::Envelope {
            control_head: Hex(self.head),
            request,
        })
        .unwrap();
        self.client
            .post_v2(self.id, "publish", &body, V2Credential::WorkerToken)
            .unwrap()
    }

    fn publish(&self, request: Request) -> Reply {
        serde_json::from_value(expect(self.try_publish(request), 200)).unwrap()
    }

    fn reserve(&self, marker: u8, bytes: u64) -> Request {
        Request::Reserve {
            pub_id: Hex([marker; 16]),
            bytes,
            expires_at: now() + 600_000,
            sources: vec![],
        }
    }

    /// Get the cloud's permission to upload `objects`.
    fn claim(&self, marker: u8, objects: &[(PublishClaim, Vec<u8>)]) -> Vec<Permission> {
        self.publish(self.reserve(marker, objects.iter().map(|o| o.0.wire_len).sum()));
        let Reply::Claimed {
            batch_id,
            expires_at,
            receipts,
        } = self.publish(Request::ClaimBatch {
            pub_id: Hex([marker; 16]),
            batch_seq: 0,
            claims: objects.iter().map(|o| o.0.clone()).collect(),
        })
        else {
            panic!("not claimed")
        };
        objects
            .iter()
            .zip(receipts)
            .map(|(object, mac)| Permission {
                object: object.clone(),
                header: ClaimHeader {
                    batch_id: batch_id.0,
                    object_type: object.0.object_type,
                    wire_len: object.0.wire_len,
                    wire_b3: object.0.wire_b3,
                    expires_at,
                    mac: mac.0,
                },
            })
            .collect()
    }

    fn put(&self, upload: &Permission, at: Option<u64>) -> (u16, Value) {
        let mut request = runtime::local_http_client()
            .build()
            .unwrap()
            .put(format!(
                "{}/o/{}",
                self.base,
                runtime::hex(&upload.object.0.object_id)
            ))
            .bearer_auth(self.client.worker_token().unwrap())
            .header(CLAIM_HEADER, upload.header.encode())
            .body(upload.object.1.clone());
        if let Some(at) = at {
            request = request.header(CLOCK, at.to_string());
        }
        let response = request.send().unwrap();
        let status = response.status().as_u16();
        let text = response.text().unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or_else(|_| panic!("{status}: {text}")),
        )
    }

    /// Publish a whole backup of two objects, `n` and `n + 1`.
    fn back_up(&self, n: u8) {
        let objects = [
            self.object(n, ObjectType::Manifest),
            self.object(n + 1, ObjectType::Chunk),
        ];
        let uploads = self
            .claim(n, &objects)
            .into_iter()
            .map(|upload| {
                let (status, stored) = self.put(&upload, None);
                assert_eq!(status, 200, "{stored}");
                let stored: Stored = serde_json::from_value(stored).unwrap();
                Upload {
                    claim: upload.object.0,
                    batch_id: upload.header.batch_id,
                    receipt: stored.receipt.0,
                }
            })
            .collect();
        let page = Page {
            pub_id: [n; 16],
            page_index: 0,
            control_head: self.head,
            payload: Declaration {
                entries: vec![Entry {
                    pseudonym: [0x90; 16],
                    disposition: 0,
                    members: vec![[n + 1; 16]],
                }],
                uploads,
            }
            .encode()
            .unwrap(),
        }
        .encode()
        .unwrap();
        let counts = Counts {
            entries: 1,
            members: 1,
            uploads: 2,
        };
        let pages = std::slice::from_ref(&page);
        self.publish(Request::CommitBegin(Begin {
            size_bytes: None,
            pub_id: Hex([n; 16]),
            device: Hex(self.device),
            rank: 1,
            manifest_id: Hex([n; 16]),
            expected_manifest_id: None,
            head_hash: Hex([n; 32]),
            entry_count: 1,
            member_count: 1,
            upload_count: 2,
            page_count: 1,
            commitment: Hex(publication::commitment(
                [n; 16],
                self.device,
                1,
                counts,
                self.head,
                pages,
            )
            .unwrap()),
        }));
        let sent = runtime::local_http_client()
            .build()
            .unwrap()
            .post(format!(
                "{}/a/{}/publish",
                self.base,
                runtime::hex(&self.id)
            ))
            .bearer_auth(self.client.worker_token().unwrap())
            .header("content-type", "application/octet-stream")
            .header("x-engram-operation", "v3.commit_page")
            .body(page)
            .send()
            .unwrap();
        assert_eq!(sent.status(), 200, "{}", sent.text().unwrap());
        let committed = self.publish(Request::Commit {
            pub_id: Hex([n; 16]),
            device: Hex(self.device),
            rank: 1,
            manifest_id: Hex([n; 16]),
            head_hash: Hex([n; 32]),
        });
        assert!(
            matches!(committed, Reply::HeadCasCommitted { rank: 1, .. }),
            "{committed:?}"
        );
    }

    fn open_a_conversation(&self) {
        let instance = runtime::hex(&[0x44; 16]);
        for body in [
            json!({"operation":"v3.device_lease","instance_id":instance}),
            json!({"operation":"v3.container_bind","session_ref":runtime::hex(&[0x33; 16]),
                "term":1,"instance_id":instance,"expected_bind_gen":0,
                "expected_head":{"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}}),
        ] {
            let sent = self
                .client
                .post_v2(self.id, "session", &body, V2Credential::WorkerToken);
            expect(sent.unwrap(), 200);
        }
    }

    /// What a computer can still try with what it got before the deletion: write
    /// rows, upload a recovery copy, and use its permission for an object.
    /// Returns how each was answered.
    fn try_old_credentials(&self, late: &Permission, at: u64) -> [(u16, String); 3] {
        let word = |status, body: &Value, text: String| {
            let code = body["code"].as_str().map(str::to_owned);
            (status, code.unwrap_or(text))
        };
        let row = self.try_publish(self.reserve(70, 100));
        let copy = self
            .client
            .put_device_wrapper(self.id, &self.key, &[71; 32], &wrapper(2), 1)
            .unwrap();
        let (status, object) = self.put(late, Some(at));
        let [row, copy] =
            [row, copy].map(|r| word(r.status, &r.json().unwrap_or(Value::Null), r.text()));
        [row, copy, word(status, &object, object.to_string())]
    }
}

fn answers(expected: [(u16, &str); 3]) -> [(u16, String); 3] {
    expected.map(|(status, word)| (status, word.to_owned()))
}

#[test]
fn a_backup_that_nobody_can_open_is_deleted_and_another_one_can_start() {
    let mut h = harness();
    let id = new_account();
    let old = Computer::enrolled(&h, id, 32);
    old.pause_alarms();
    let before = now();
    old.back_up(20);
    old.open_a_conversation();
    let late = old
        .claim(40, &[old.object(40, ObjectType::Chunk)])
        .remove(0);
    let deadline = late.header.expires_at + UPLOAD_WINDOW;

    // Looking changes nothing.
    let rows = old.everything(&h);
    let shown = show(&h, id);
    assert_eq!(old.everything(&h), rows);
    let used = rows[0][0]["used_bytes"].clone();
    assert!(used.as_u64().unwrap() > 80, "{used}");
    let computer = &shown["computers"][0];
    for time in ["newest_backup_at_ms", "last_contact_at_ms"] {
        let at = computer[time].as_u64().unwrap();
        assert!((before..=now()).contains(&at), "{time}: {at}");
    }
    assert_eq!(
        shown,
        json!({"ok":true,"state":"present","genesis":old.genesis,
            "began_at_ms":BEGAN_US / 1_000,"backups":1,"sessions":1,"used_bytes":used,
            "computers":[{"device":runtime::hex(&old.device),
                "newest_backup_at_ms":computer["newest_backup_at_ms"],
                "last_contact_at_ms":computer["last_contact_at_ms"]}]})
    );
    // The two objects, the backup's own record, and the recovery copy.
    assert_eq!(stored(&h, id).len(), 4);

    let running = |step: &str, until: Value| {
        json!({"ok":true,"state":"running","genesis":old.genesis,"step":step,
            "late_uploads_until_ms":until})
    };
    let started = running("objects", Value::Null);
    assert_eq!(start_over(&h, id, &old.genesis), started);
    assert_eq!(start_over(&h, id, &old.genesis), started);
    assert_eq!(show(&h, id), started);
    let other = "ab".repeat(32);
    assert_eq!(start_over(&h, id, &other), refusal("genesis_changed"));
    let refused = expect(old.try_publish(old.reserve(60, 100)), 409);
    assert_eq!(refused["code"], "account_purging");

    // Every step is one alarm. No computer asks for anything.
    let waiting = running("late_uploads", json!(deadline));
    old.alarms_until("the end of the rows", now(), || show(&h, id) == waiting);
    assert_eq!(start_over(&h, id, &old.genesis), waiting);
    assert_eq!(stored(&h, id), Vec::<String>::new());
    let state = old.client.state(id).unwrap();
    assert_eq!(
        (state.status, state.text()),
        (404, "account not found".into())
    );

    // The cloud's edge still takes an upload that was allowed before. A new
    // backup has to wait until that has ended.
    assert_eq!(
        old.try_old_credentials(&late, now())[..2],
        answers([
            (409, "purge_followup_pending"),
            (409, "purge_followup_pending"),
            (0, "")
        ])[..2]
    );
    let late_key = format!("{}/{}", runtime::hex(&id), runtime::hex(&[40; 16]));
    assert_eq!(stored(&h, id), [late_key]);
    let mut new = Computer::new(&h, id, 52);
    let early = expect(new.send_genesis(), 409);
    assert_eq!(early["code"], "purge_followup_pending");
    assert_eq!(early["cleanupUntilMs"], deadline);
    old.alarm(deadline - 1);
    assert_eq!(show(&h, id), waiting);

    let gone = refusal("unknown_account");
    old.alarms_until("the end", deadline + 1, || show(&h, id) == gone);
    assert_eq!(start_over(&h, id, &old.genesis), gone);
    assert_eq!(stored(&h, id), Vec::<String>::new());
    assert_eq!(
        old.try_old_credentials(&late, deadline + 1),
        answers([
            (404, "account not found"),
            (403, "wrapper_signer_inactive"),
            (409, "claim_expired"),
        ])
    );
    assert_eq!(stored(&h, id), Vec::<String>::new());
    h.with_worker_stopped(|dir| {
        let (db, _) = runtime::open_account_do(dir, id)?;
        let tables = db
            .prepare("SELECT name FROM sqlite_master WHERE type='table'")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect::<Vec<_>>();
        for required in ["v2_registers", "v2_wrappers", "v3_claim_batches"] {
            assert!(tables.iter().any(|name| name == required), "{required}");
        }
        assert!(
            !tables.iter().any(|name| name == "account_erase"),
            "a permanent refusal was left behind"
        );
        for table in tables
            .iter()
            .filter(|t| t.starts_with("v2_") || t.starts_with("v3_"))
        {
            let sql = format!("SELECT count(*) FROM \"{table}\"");
            let rows: i64 = db.query_row(&sql, [], |row| row.get(0)).unwrap();
            assert_eq!(rows, 0, "{table} was left");
        }
        Ok(())
    })
    .unwrap();

    // The person's next computer begins with keys of its own.
    new.turn_on_backup();
    new.pause_alarms();
    new.back_up(30);
    assert_ne!(new.genesis, old.genesis);

    // Neither the old hash nor an old credential changes anything about it.
    let rows = new.everything(&h);
    assert_eq!(start_over(&h, id, &old.genesis), refusal("genesis_changed"));
    assert_eq!(
        old.try_old_credentials(&late, deadline + 1),
        answers([
            (403, "device_not_enrolled"),
            (403, "wrapper_signer_inactive"),
            (409, "claim_expired"),
        ])
    );
    assert_eq!(new.everything(&h), rows);
    let shown = show(&h, id);
    assert_eq!(shown["genesis"], new.genesis);
    assert_eq!(shown["backups"], 1);
    assert_eq!(
        shown["computers"][0]["device"],
        json!(runtime::hex(&new.device))
    );
    let object = new.client.get_object(&runtime::hex(&[31; 16])).unwrap();
    assert_eq!(object.status, 200);
    assert_eq!(object.body, new.object(31, ObjectType::Chunk).1);
}

#[test]
fn the_accounts_own_alarm_deletes_the_backup() {
    let h = harness();
    let id = new_account();
    let old = Computer::enrolled(&h, id, 32);
    // More than one page of objects.
    let keys = (0..1_001)
        .map(|n| format!("{}/page/{n:04}", runtime::hex(&id)))
        .collect::<Vec<_>>();
    old.hook(json!({"operation":"wipe_fixture","data":{"action":"objects","keys":keys}}));
    assert_eq!(start_over(&h, id, &old.genesis)["state"], "running");
    let started = Instant::now();
    while show(&h, id) != refusal("unknown_account") {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "{}",
            show(&h, id)
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(stored(&h, id), Vec::<String>::new());
    Computer::enrolled(&h, id, 52);
}

#[test]
fn a_backup_that_was_not_named_exactly_stays() {
    let h = harness();
    let id = new_account();
    let old = Computer::enrolled(&h, id, 32);
    old.pause_alarms();
    old.back_up(20);
    let rows = old.everything(&h);
    for genesis in ["00".repeat(32), "ab".repeat(32)] {
        assert_eq!(start_over(&h, id, &genesis), refusal("genesis_changed"));
    }
    let account = ulid::encode(id);
    let valid = json!({"account_id":account,"expected_genesis":old.genesis,
        "shown":[],"although_recent":[]});
    let mut invalid = vec![];
    for (member, value) in [
        ("expected_genesis", json!(null)),
        ("expected_genesis", json!(&old.genesis[..62])),
        ("expected_genesis", json!(old.genesis.to_uppercase())),
        ("force", json!(true)),
        ("account_id", json!(runtime::hex(&id))),
        ("although_recent", json!(true)),
        ("shown", json!([{"device":runtime::hex(&old.device)}])),
    ] {
        let mut request = valid.clone();
        request[member] = value;
        invalid.push(request);
    }
    for member in ["expected_genesis", "shown", "although_recent"] {
        let mut request = valid.clone();
        request.as_object_mut().unwrap().remove(member);
        invalid.push(request);
    }
    for invalid in invalid {
        let refused = service(&h, "cleanup-start_over", invalid, 409);
        assert_eq!(refused["code"], "invalid_cleanup_control_request");
    }
    assert_eq!(old.everything(&h), rows);
    // Not even the next alarm finds something to delete.
    old.alarm(now());
    assert_eq!(show(&h, id)["backups"], 1);
    assert_eq!(stored(&h, id).len(), 4);

    let unknown = new_account();
    let none = refusal("unknown_account");
    assert_eq!(show(&h, unknown), none);
    assert_eq!(start_over(&h, unknown, &old.genesis), none);
    // A recovery copy alone, from a setup that never finished, is no backup.
    let client = h.client_for_account(unknown).unwrap();
    let copy = client.put_wrapper(&[7; 32], &wrapper(1), V2Credential::AccountJwt);
    expect(copy.unwrap(), 200);
    assert_eq!(show(&h, unknown), none);
    assert_eq!(start_over(&h, unknown, &old.genesis), none);
    assert_eq!(stored(&h, unknown).len(), 1);
}

/// The account itself looks once more when it deletes, whatever the maintainer
/// saw before.
#[test]
fn a_backup_with_a_computer_that_may_still_be_used_stays() {
    const DAY: i64 = 24 * 60 * 60 * 1_000;
    let mut h = harness();
    let id = new_account();
    let old = Computer::enrolled(&h, id, 32);
    old.pause_alarms();
    let device = runtime::hex(&old.device);
    let refused = |code: &str| json!({"ok":false,"code":code,"computers":[device]});
    let quiet = show(&h, id)["computers"].clone();
    assert_eq!(
        quiet,
        json!([{"device":device,"newest_backup_at_ms":null,"last_contact_at_ms":null}])
    );
    // It was here after the maintainer looked, and a moment ago.
    old.back_up(20);
    let rows = old.everything(&h);
    let ask = |h: &WorkerHarness, shown: &Value, named: &[&str]| {
        ask_to_start_over(h, id, &old.genesis, shown, json!(named))
    };
    for shown in [&json!([]), &quiet] {
        assert_eq!(ask(&h, shown, &[]), refused("computers_changed"));
    }
    let shown = show(&h, id)["computers"].clone();
    let other = runtime::hex(&[9; 16]);
    assert_eq!(ask(&h, &shown, &[]), refused("computer_recent"));
    assert_eq!(ask(&h, &shown, &[&other]), refused("computer_recent"));
    old.open_a_conversation();
    let with_contact = show(&h, id)["computers"].clone();
    assert_eq!(ask(&h, &shown, &[]), refused("computers_changed"));
    assert_eq!(ask(&h, &with_contact, &[]), refused("computer_recent"));
    assert_eq!(old.everything(&h)[7], rows[7], "nothing was deleted");
    assert_eq!(show(&h, id)["state"], "present");

    // Both are longer ago now, to the millisecond, so that a time that isn't
    // changed on purpose stays the same.
    let today = now() as i64;
    let age = |h: &mut WorkerHarness, backup_days: i64, contact_days: i64| {
        h.with_worker_stopped(|dir| {
            let (db, _) = runtime::open_account_do(dir, id)?;
            for (sql, days) in [
                ("UPDATE v3_generations SET published_at=?1", backup_days),
                ("UPDATE v3_device_leases SET renewed_at=?1", contact_days),
            ] {
                let at = today - days * DAY;
                db.execute(sql, [at]).map_err(|error| error.to_string())?;
            }
            Ok(())
        })
        .unwrap();
        show(h, id)["computers"].clone()
    };
    let shown = age(&mut h, 13, 13);
    let old_client = Computer::new(&h, id, 32);
    old_client.pause_alarms();
    assert_eq!(ask(&h, &shown, &[]), refused("computer_recent"));
    // One of the two is newer than shown, and the other one is newer still.
    for (earlier, later) in [((15, 20), (15, 17)), ((20, 15), (17, 15))] {
        let shown = age(&mut h, earlier.0, earlier.1);
        age(&mut h, later.0, later.1);
        old_client.pause_alarms();
        assert_eq!(ask(&h, &shown, &[]), refused("computers_changed"));
    }
    let shown = age(&mut h, 15, 15);
    assert_eq!(ask(&h, &shown, &[])["state"], "running");
}

#[test]
fn a_deletion_that_a_computer_signed_is_not_taken_over() {
    let h = harness();
    for (act, code) in [
        (LifecycleAct::PurgeRequest, "account_purging"),
        (LifecycleAct::BackupWipe, "backup_wipe_running"),
    ] {
        let id = new_account();
        let mut old = Computer::enrolled(&h, id, 32);
        old.pause_alarms();
        old.back_up(20);
        let purge = act == LifecycleAct::PurgeRequest;
        old.sign(act);
        let refused = |when: &str| {
            assert_eq!(show(&h, id), refusal(code), "{when}");
            assert_eq!(start_over(&h, id, &old.genesis), refusal(code), "{when}");
        };
        let rows = old.everything(&h);
        refused("right after it was signed");
        assert_eq!(old.everything(&h), rows);
        let deadline = rows[0][0]["claim_expiry_high_water"].as_u64().unwrap() + UPLOAD_WINDOW;
        if purge {
            old.alarms_until("the end of the rows", now(), || {
                old.client.state(id).unwrap().status == 404
            });
            refused("while late uploads can arrive");
            let gone = refusal("unknown_account");
            old.alarms_until("the end", deadline + 1, || show(&h, id) == gone);
        } else {
            let mut waiting = refusal(code);
            waiting["late_uploads_until_ms"] = json!(deadline);
            // More pages than `alarms_until` tries: every table is one.
            let page = json!({"operation":"wipe_fixture","data":{"action":"page"}});
            for _ in 0..200 {
                if show(&h, id) == waiting {
                    break;
                }
                old.hook(page.clone());
            }
            assert_eq!(show(&h, id), waiting);
            assert_eq!(start_over(&h, id, &old.genesis), waiting);
            // Without any computer left, the empty backup can go after that.
            old.alarms_until("the end", deadline + 1, || show(&h, id)["backups"] == 0);
            assert_eq!(start_over(&h, id, &old.genesis)["state"], "running");
        }
    }
}

#[test]
fn an_erase_order_stays_final() {
    let h = harness();
    // One account is erased while its backup is being started over.
    for started_over in [false, true] {
        let id = new_account();
        let old = Computer::enrolled(&h, id, 32);
        old.pause_alarms();
        if started_over {
            assert_eq!(start_over(&h, id, &old.genesis)["state"], "running");
        }
        assert_eq!(erase(&h, id), "erasing");
        let deleted = refusal("account_deleted");
        assert_eq!(show(&h, id), deleted);
        assert_eq!(start_over(&h, id, &old.genesis), deleted);
        assert_eq!(erase(&h, id), "erasing");
        // The erase waits until the last sign-in from before it has expired.
        let at = now() + 3_600_000;
        old.alarms_until("the end of the erase", at, || erase(&h, id) == "erased");
        assert_eq!(show(&h, id), deleted);
        assert_eq!(start_over(&h, id, &old.genesis), deleted);
        assert_eq!(erase(&h, id), "erased");
        assert_eq!(stored(&h, id), Vec::<String>::new());
        assert_eq!(expect(old.send_genesis(), 403)["code"], "account_deleted");
    }
}
