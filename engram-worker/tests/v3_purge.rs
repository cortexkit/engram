//! Account purge erases all data and metadata, including v3 state.
use ed25519_dalek::SigningKey;
use engram_core::{
    client_ops::PublishClaim,
    cloud::{
        sync::device_pseudonym,
        token::{AncestryHeader, TokenHeaderBody},
        v3::{
            claim::{ClaimHeader, CLAIM_HEADER},
            idset,
            publication::{self, Counts, Declaration, Entry, Page, Upload},
            publish_wire::{self, Begin, Stored},
            session::{Header, Hex, SessionRequest, SetUpdate, Uploaded},
        },
    },
    control::{self, LifecycleAct, RecordBody},
    envelope::{self, Encoding, ObjectContext, ObjectType},
};
use engram_worker_harness::{
    self as runtime, HttpResponse, V2Credential, WorkerClient, WorkerHarness,
};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

const SESSION: [u8; 16] = [0x33; 16];
const INSTANCE: [u8; 16] = [0x44; 16];

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
fn expect(r: &HttpResponse, status: u16) -> Value {
    assert_eq!(r.status, status, "{}", r.text());
    r.json().unwrap_or(Value::Null)
}
fn success(r: reqwest::blocking::Response) -> Value {
    let status = r.status();
    let text = r.text().unwrap();
    assert_eq!(status, 200, "{text}");
    serde_json::from_str(&text).unwrap()
}
struct Account {
    client: WorkerClient,
    id: [u8; 16],
    key: SigningKey,
    device: [u8; 16],
    head: [u8; 32],
    base: String,
}
struct PendingUpload {
    object: (PublishClaim, Vec<u8>),
    batch: [u8; 16],
    expiry: u64,
    mac: [u8; 16],
}
impl Account {
    fn new(h: &WorkerHarness, marker: u8) -> Self {
        let a = Self::enroll(h, marker);
        a.fixture(json!({"action":"init"}));
        a
    }
    fn enroll(h: &WorkerHarness, marker: u8) -> Self {
        let id = [marker; 16];
        let key = SigningKey::from_bytes(&[42; 32]);
        let device = device_pseudonym(&key.verifying_key().to_bytes());
        let mut a = Self {
            client: h.client_for_account(id).unwrap(),
            id,
            key,
            device,
            head: [0; 32],
            base: h.base_url(),
        };
        expect(&a.genesis(), 200);
        a.client.mint_worker_token(id, &a.key, a.head, 1).unwrap();
        a.hook(json!({"operation":"manual_alarms","paused":true}));
        a
    }
    fn genesis(&mut self) -> HttpResponse {
        let record = control::sign_record(
            [0; 32],
            0,
            &self.key,
            RecordBody::Genesis {
                account_id: self.id,
                keyset_id: [2; 16],
                device_pseudonym: self.device,
                recovery_authority_pubkey: SigningKey::from_bytes(&[43; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [3; 32],
                wrapper_locator: [4; 32],
                ts: 1,
            },
        );
        self.head = control::record_hash(&record);
        self.client.post_v2(self.id,"lifecycle",&json!({"operation":"genesis_create","account_generation":1,"quota_bytes":1_000_000,"control_head":self.head,"control_record":control::record_to_bytes(&record),"device":self.device}),V2Credential::AccountJwt).unwrap()
    }
    fn hook(&self, body: Value) -> Value {
        expect(
            &self
                .client
                .post_v2(
                    self.id,
                    "test-v3?quiet_wipe=1",
                    &body,
                    V2Credential::AccountJwt,
                )
                .unwrap(),
            200,
        )
    }
    fn fixture(&self, data: Value) -> Value {
        self.hook(json!({"operation":"wipe_fixture","data":data}))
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
    fn http(&self) -> reqwest::blocking::Client {
        runtime::local_http_client().build().unwrap()
    }
    fn url(&self, endpoint: &str) -> String {
        format!("{}/a/{}/{endpoint}", self.base, runtime::hex(&self.id))
    }
    fn post(&self, endpoint: &str, body: Value) -> Value {
        success(
            self.http()
                .post(self.url(endpoint))
                .bearer_auth(self.client.worker_token().unwrap())
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&body).unwrap())
                .send()
                .unwrap(),
        )
    }
    fn object(&self, n: u8, kind: ObjectType) -> (PublishClaim, Vec<u8>) {
        let wire = envelope::seal(
            &[9; 32],
            &ObjectContext {
                account_id: self.id,
                keyset_id: [2; 16],
                key_epoch: 0,
                object_type: kind,
                object_id: [n; 16],
                encoding: Encoding::Raw,
            },
            &[n; 24],
            &[n; 32],
        )
        .unwrap();
        (
            PublishClaim {
                object_id: [n; 16],
                object_type: kind as u8,
                wire_len: wire.len() as u64,
                wire_b3: *blake3::hash(&wire).as_bytes(),
            },
            wire,
        )
    }
    fn put(
        &self,
        object: &(PublishClaim, Vec<u8>),
        batch: [u8; 16],
        expiry: u64,
        mac: [u8; 16],
    ) -> reqwest::blocking::Response {
        let header = ClaimHeader {
            batch_id: batch,
            object_type: object.0.object_type,
            wire_len: object.0.wire_len,
            wire_b3: object.0.wire_b3,
            expires_at: expiry,
            mac,
        };
        self.http()
            .put(format!(
                "{}/o/{}",
                self.base,
                runtime::hex(&object.0.object_id)
            ))
            .bearer_auth(self.client.worker_token().unwrap())
            .header(CLAIM_HEADER, header.encode())
            .body(object.1.clone())
            .send()
            .unwrap()
    }
    fn publish_request(&self, request: publish_wire::Request) -> publish_wire::Reply {
        serde_json::from_value(
            self.post(
                "publish",
                serde_json::to_value(publish_wire::Envelope {
                    control_head: Hex(self.head),
                    request,
                })
                .unwrap(),
            ),
        )
        .unwrap()
    }
    fn publish(&self, n: u8) -> PendingUpload {
        use publish_wire::{Reply, Request};
        let objects = [
            self.object(n, ObjectType::Manifest),
            self.object(n + 1, ObjectType::Chunk),
        ];
        self.publish_request(Request::Reserve {
            pub_id: Hex([n; 16]),
            bytes: objects.iter().map(|o| o.0.wire_len).sum(),
            expires_at: now() + 600_000,
            sources: vec![],
        });
        let Reply::Claimed {
            batch_id,
            expires_at,
            receipts,
        } = self.publish_request(Request::ClaimBatch {
            pub_id: Hex([n; 16]),
            batch_seq: 0,
            claims: objects.iter().map(|o| o.0.clone()).collect(),
        })
        else {
            panic!("not claimed")
        };
        let late = PendingUpload {
            object: objects[0].clone(),
            batch: batch_id.0,
            expiry: expires_at,
            mac: receipts[0].0,
        };
        let uploads = objects
            .iter()
            .zip(receipts)
            .map(|(object, mac)| {
                let stored: Stored = serde_json::from_value(success(
                    self.put(object, batch_id.0, expires_at, mac.0),
                ))
                .unwrap();
                Upload {
                    claim: object.0.clone(),
                    batch_id: batch_id.0,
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
        self.publish_request(Request::CommitBegin(Begin {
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
                std::slice::from_ref(&page),
            )
            .unwrap()),
        }));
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
            self.publish_request(Request::Commit {
                pub_id: Hex([n; 16]),
                device: Hex(self.device),
                rank: 1,
                manifest_id: Hex([n; 16]),
                head_hash: Hex([n; 32])
            }),
            Reply::HeadCasCommitted {
                manifest_id: Hex([n; 16]),
                rank: 1
            }
        );
        late
    }

    fn session_cas(&self) {
        self.post(
            "session",
            json!({"operation":"v3.device_lease","instance_id":runtime::hex(&INSTANCE)}),
        );
        self.post("session",json!({"operation":"v3.container_bind","session_ref":runtime::hex(&SESSION),"term":1,"instance_id":runtime::hex(&INSTANCE),"expected_bind_gen":0,"expected_head":{"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}}));
        let objects = [
            self.object(1, ObjectType::Slab),
            self.object(2, ObjectType::Token),
        ];
        use engram_core::cloud::v3::session_wire::{Envelope, Reply, Request};
        let reply = self.post(
            "session",
            serde_json::to_value(Envelope {
                session_ref: Hex(SESSION),
                term: 1,
                instance_id: Hex(INSTANCE),
                request: Request::ClaimBatch {
                    client_key: Hex([1; 16]),
                    claims: objects.iter().map(|o| o.0.clone()).collect(),
                },
            })
            .unwrap(),
        );
        let Reply::Claimed {
            batch_id,
            expires_at: expiry,
            receipts,
        } = serde_json::from_value(reply).unwrap()
        else {
            panic!("not claimed")
        };
        let uploads = objects
            .iter()
            .zip(receipts)
            .map(|(object, mac)| {
                let stored: Stored =
                    serde_json::from_value(success(self.put(object, batch_id.0, expiry, mac.0)))
                        .unwrap();
                Uploaded {
                    object_id: Hex(object.0.object_id),
                    batch_id,
                    receipt: stored.receipt,
                }
            })
            .collect::<Vec<_>>();
        let header = AncestryHeader::sign(
            TokenHeaderBody {
                fmt: 1,
                account_id: self.id,
                session_ref: SESSION,
                term: 1,
                account_generation: 1,
                holder: self.device,
                token_seq: 1,
                predecessor_token_hash: [0; 32],
                predecessor_header_hash: [0; 32],
                control_head: self.head,
                lineage_id: [0; 16],
                last_seq: 0,
                fence_epoch: 0,
                folded_commit: None,
            },
            objects[1].0.wire_b3,
            None,
            &self.key,
        )
        .unwrap();
        let request = SessionRequest::SessionCas {
            session_ref: Hex(SESSION),
            term: 1,
            instance_id: Hex(INSTANCE),
            expected_seq: 0,
            seq: 1,
            token: uploads[1].clone(),
            header: Box::new(Header(header)),
            fold_marker: None,
            set: SetUpdate::Full(vec![Hex([1; 16])]),
            receipts: vec![uploads[0].clone()],
            new_set_digest: Hex(idset::content_digest(&[[1; 16]])),
            closure_digest: Hex(idset::content_digest(&[[1; 16], [2; 16]])),
        };
        let mut body = serde_json::to_value(request).unwrap();
        body.as_object_mut().unwrap().remove("op");
        body["operation"] = "v3.session_cas".into();
        self.post("session", body);
        assert_eq!(
            self.query("SELECT token_seq FROM v3_containers")[0]["token_seq"],
            1
        );
    }

    fn sign_purge(&mut self) {
        let record = control::sign_record(
            self.head,
            1,
            &self.key,
            RecordBody::Lifecycle(LifecycleAct::PurgeRequest),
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
    }
    fn delete(&self) -> HttpResponse {
        self.client
            .delete_v2(self.id, "purge", V2Credential::WorkerToken)
            .unwrap()
    }
    fn wipe(&self) {
        for _ in 0..32 {
            if expect(&self.delete(), 200)["complete"] == true {
                return;
            }
        }
        panic!("purge wipe did not converge");
    }
    fn followup_response(&self, at: u64) -> HttpResponse {
        self.client
            .post_v2_with_header(
                self.id,
                "test-usage?quiet=1",
                &json!({"op":"followup"}),
                V2Credential::AccountJwt,
                "x-engram-test-now-ms",
                &at.to_string(),
            )
            .unwrap()
    }
    fn followup_at(&self, at: u64) -> Value {
        expect(&self.followup_response(at), 200)
    }
    fn usage_op(&self, body: Value) -> Value {
        expect(
            &self
                .client
                .post_v2(
                    self.id,
                    "test-usage?quiet=1",
                    &body,
                    V2Credential::AccountJwt,
                )
                .unwrap(),
            200,
        )
    }
    fn finish(&self) {
        self.finish_at(now() + 900_000);
    }
    fn finish_at(&self, at: u64) {
        for _ in 0..32 {
            if self.followup_at(at)["pending"] == false {
                return;
            }
        }
        panic!("purge follow-up did not converge");
    }
    fn capture_pause(&self, armed: Option<bool>) -> bool {
        expect(
            &self
                .client
                .post_v2(
                    self.id,
                    "test-usage?quiet=1",
                    &json!({"op":"purge_pause","stage":"followup_capture","armed":armed}),
                    V2Credential::AccountJwt,
                )
                .unwrap(),
            200,
        )["entered"]
            == true
    }
    fn assert_object(&self, object: &(PublishClaim, Vec<u8>)) {
        let response = self
            .client
            .get_object(&runtime::hex(&object.0.object_id))
            .unwrap();
        expect(&response, 200);
        assert_eq!(response.body, object.1, "new-account bytes changed");
    }
    fn ownership_fenced(&mut self) {
        let head = self.head;
        assert_eq!(
            expect(&self.genesis(), 409)["code"],
            "purge_followup_pending"
        );
        self.head = head;
        for endpoint in ["publish", "session"] {
            let response = self
                .client
                .post_v2(self.id, endpoint, &json!({}), V2Credential::WorkerToken)
                .unwrap();
            assert_eq!(
                expect(&response, 409)["code"],
                "purge_followup_pending",
                "{endpoint}"
            );
        }
    }
    fn key(&self, suffix: &str) -> String {
        format!("{}/{suffix}", runtime::hex(&self.id))
    }
    fn post_raw(&self, endpoint: &str, body: &Value) -> (u16, Value) {
        let response = self
            .http()
            .post(self.url(endpoint))
            .bearer_auth(self.client.worker_token().unwrap())
            .header("content-type", "application/json")
            .body(serde_json::to_vec(body).unwrap())
            .send()
            .unwrap();
        let status = response.status().as_u16();
        let text = response.text().unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }
    fn lease_and_bind(&self) {
        self.post(
            "session",
            json!({"operation":"v3.device_lease","instance_id":runtime::hex(&INSTANCE)}),
        );
        self.post("session",json!({"operation":"v3.container_bind","session_ref":runtime::hex(&SESSION),"term":1,"instance_id":runtime::hex(&INSTANCE),"expected_bind_gen":0,"expected_head":{"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}}));
    }
    fn session_claim(&self, n: u8) -> Value {
        use engram_core::cloud::v3::session_wire::{Envelope, Request};
        serde_json::to_value(Envelope {
            session_ref: Hex(SESSION),
            term: 1,
            instance_id: Hex(INSTANCE),
            request: Request::ClaimBatch {
                client_key: Hex([n; 16]),
                claims: vec![self.object(n, ObjectType::Slab).0],
            },
        })
        .unwrap()
    }
    fn reserve(&self, n: u8) -> Value {
        serde_json::to_value(publish_wire::Envelope {
            control_head: Hex(self.head),
            request: publish_wire::Request::Reserve {
                pub_id: Hex([n; 16]),
                bytes: 100,
                expires_at: now() + 600_000,
                sources: vec![],
            },
        })
        .unwrap()
    }
    fn sign_act(&mut self, act: LifecycleAct) {
        let record = control::sign_record(self.head, 1, &self.key, RecordBody::Lifecycle(act));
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
    }
    fn body_pause(&self, armed: Option<bool>) -> bool {
        self.hook(json!({"operation":"body_pause","armed":armed}))["entered"] == true
    }
    fn exists(&self, key: &str) -> bool {
        self.hook(json!({"operation":"retention_fixture","data":{"action":"mirror","key":key}}))
            ["exists"]
            .as_bool()
            .unwrap()
    }
    fn seed_empty(&self, table: &str) {
        if self.count(table) != 0 {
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
            .map(|c| match c["type"].as_str().unwrap() {
                "BLOB" => "x'010203'",
                "TEXT" => "'1'",
                _ => "1",
            })
            .collect::<Vec<_>>()
            .join(",");
        self.sql(format!("INSERT INTO {table} ({names}) VALUES({values})"));
    }
    fn inserts(&self, table: &str) -> Vec<String> {
        let columns = self.query(format!("PRAGMA table_info({table})"));
        let values = columns
            .as_array()
            .unwrap()
            .iter()
            .map(|c| format!("quote(\"{}\")", c["name"].as_str().unwrap()))
            .collect::<Vec<_>>()
            .join(" || ',' || ");
        self.query(format!(
            "SELECT 'INSERT INTO {table} VALUES(' || {values} || ')' AS stmt FROM {table}"
        ))
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["stmt"].as_str().unwrap().to_owned())
        .collect()
    }
}

fn harness() -> WorkerHarness {
    WorkerHarness::start(
        runtime::runtime_or_skip().expect("purge tests require workerd"),
        &[],
    )
    .unwrap()
}

#[test]
fn g1b_purge_has_no_session_do_dependency() {
    // A namespace lookup would fail once the deployment deletes the old class,
    // even if a legacy account still has session-directory rows.
    let source = include_str!("../src/purge_lifecycle.rs");
    assert!(
        !source.contains("ENGRAM_SESSION"),
        "purge must not contact a session DO"
    );
}

#[test]
fn signed_purge_leaves_absent_account_metadata_tables_absent() {
    let h = harness();
    let mut a = Account::enroll(&h, 0xda);
    // Model an account from before names were installed at genesis.
    a.sql("DROP TABLE v3_device_names");
    let metadata = "SELECT name FROM sqlite_master WHERE name IN ('v3_credit','v3_device_names','v2_receipt_deadline')";
    let metadata = json!({"action":"query_existing","sql":metadata});
    assert_eq!(a.fixture(metadata.clone()), json!([]));
    let key = a.key("no-metadata-backup");
    a.fixture(json!({"action":"objects","keys":[key]}));

    a.sign_purge();
    a.wipe();
    a.finish();

    assert_eq!(a.fixture(metadata.clone()), json!([]));
    let inventory = a.fixture(json!({"action":"purge"}));
    assert_eq!(inventory["done"], true);
    for table in ["v3_credit", "v3_device_names"] {
        assert_eq!(inventory["v3"][table], json!([{"n": 0}]), "{table}");
    }
    assert_eq!(a.fixture(metadata), json!([]));
    assert!(!a.exists(&key));
}

#[test]
fn g1b_signed_purge_crashes_resumes_and_restarts_same_id() {
    let mut h = harness();
    let mut a = Account::new(&h, 0xa1);
    let inventory = a.fixture(json!({"action":"init"}))["v3"]
        .as_array()
        .unwrap()
        .clone();
    let late = a.publish(20);
    a.session_cas();
    let pin = [7; 16];
    expect(&a.client.post_v2_with_header(a.id,"restore",&json!({"operation":"pin_set","pin_id":pin,"device":a.device,"rank":1,"expires_at":now()+60_000}),V2Credential::WorkerToken,"x-engram-protocol","3").unwrap(),200);
    assert!(a.count("v2_pins") > 0);
    let deadline = a.query("SELECT MAX(expires_at) AS expiry FROM v3_claim_batches")[0]["expiry"]
        .as_u64()
        .unwrap()
        + 180_000;
    // Persist a valid Claimed deletion record with one unreferenced member;
    // its intent write and R2 deletion are still outstanding when purge starts.
    let mut deletion = vec![0, 1]; // Inline storage tag and record version.
    deletion.extend([0x91; 16]);
    deletion.extend(1u64.to_le_bytes());
    deletion.extend([99; 16]);
    deletion.extend(7u64.to_le_bytes());
    deletion.extend([0; 16]); // uploaded_at and first_seen.
    deletion.extend([0, 0, 0, 0, 0]); // flags, Claimed, decremented, deleted_at.
    a.sql(format!(
        "INSERT INTO v3_deletion_batches VALUES(x'01',0,x'{}',0,x'{}',7,0,1,NULL)",
        runtime::hex(&[0x91; 16]),
        runtime::hex(&deletion)
    ));
    a.sql("INSERT INTO v2_session_objects(session_ref) VALUES(zeroblob(16))");
    // More than one SQL page proves that retry resumes rather than starting over.
    a.sql("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<600) INSERT INTO v3_staging SELECT zeroblob(16),x,x'00',zeroblob(32) FROM n");
    for table in &inventory {
        a.seed_empty(table.as_str().unwrap());
    }
    let keys = [
        a.key(&runtime::hex(&[20; 16])),
        a.key("retired/intent"),
        a.key("wrapper/old"),
    ];
    for key in &keys {
        h.put_r2_fixture(key, b"old account bytes").unwrap();
    }
    h.put_r2_fixture(&a.key(&runtime::hex(&[99; 16])), &[1; 7])
        .unwrap();
    let foreign = format!("{}/{}", runtime::hex(&[0xa2; 16]), runtime::hex(&[20; 16]));
    h.put_r2_fixture(&foreign, b"another account").unwrap();
    let original_keys = a.fixture(json!({"action":"keys"}));
    a.hook(json!({"operation":"crash_after","point":"WipePage"}));
    a.sign_purge();
    let failed = a.delete();
    assert_eq!(
        failed.status,
        500,
        "a committed purge page must hit the crash hook: {}",
        failed.text()
    );
    a.ownership_fenced();
    h.restart().unwrap();
    a.wipe();
    for table in inventory {
        let table = table.as_str().unwrap();
        assert_eq!(a.count(table), 0, "purge left {table}");
    }
    assert_eq!(a.count("v2_pins"), 0);
    a.ownership_fenced();
    let late_key = a.key(&runtime::hex(&late.object.0.object_id));
    assert!(
        !a.exists(&late_key),
        "initial purge must remove the original upload"
    );
    // The edge accepts unexpired receipts without a Durable Object lookup.
    // Their bytes must remain fenced until the delayed sweep reclaims them.
    success(a.put(&late.object, late.batch, late.expiry, late.mac));
    assert!(
        a.exists(&late_key),
        "genuine late receipt did not land in R2"
    );
    let before = a.followup_at(deadline - 1);
    assert_eq!(
        before["ran"], false,
        "follow-up ran before the v3 upload window closed"
    );
    assert_eq!(before["pending"], true);
    a.ownership_fenced();
    a.finish_at(deadline + 1);
    for key in original_keys.as_array().unwrap() {
        let key = key.as_str().unwrap();
        assert!(!a.exists(key), "purge left {key}");
    }
    assert!(
        !a.exists(&late_key),
        "final sweep left the receipted late upload"
    );
    assert!(a.exists(&foreign), "purge crossed the account prefix");
    expect(&a.genesis(), 200);
    a.client.mint_worker_token(a.id, &a.key, a.head, 1).unwrap();
    assert_eq!(a.count("v3_generations"), 0);
    assert_eq!(a.count("v3_floors"), 0);
    assert_eq!(a.count("v3_containers"), 0);
    a.publish(30);
    assert_eq!(a.query("SELECT rank FROM v3_generations")[0]["rank"], 1);
}

fn followup_ownership(generations: bool) {
    let mut h = harness();
    let mut a = Account::new(&h, if generations { 0xb1 } else { 0xb2 });
    a.publish(20);
    let tables = if generations {
        vec!["v3_generations", "v3_floors", "v3_set_chunks"]
    } else {
        vec!["v3_claim_batches", "v3_set_chunks"]
    };
    let inserts = tables
        .iter()
        .flat_map(|table| a.inserts(table))
        .collect::<Vec<_>>();
    a.sign_purge();
    a.wipe();
    // Production genesis remains fenced until the final sweep. Raw fixtures
    // isolate the ownership lookup from that fence, as if ownership from the
    // next incarnation had already committed before the listing checkpoint.
    for sql in inserts {
        a.sql(sql);
    }
    let owned = a.key(&runtime::hex(&[21; 16]));
    let manifest = a.key(&runtime::hex(&[20; 16]));
    let orphan = a.key(&runtime::hex(&[99; 16]));
    let foreign = format!("{}/{}", runtime::hex(&[0xb3; 16]), runtime::hex(&[21; 16]));
    for key in [&owned, &manifest, &orphan, &foreign] {
        h.put_r2_fixture(key, b"late bytes").unwrap();
    }
    // A legacy object row is not ownership in a v3 incarnation.
    a.sql(format!("INSERT INTO v2_objects(object_id,object_type,state,wire_len,wire_b3,upload_seq,refcount) VALUES(x'{}',1,1,10,zeroblob(32),0,1)",runtime::hex(&[99;16])));
    a.finish();
    assert!(
        a.exists(&owned),
        "v3 ownership did not preserve generation member/claim"
    );
    assert!(
        a.exists(&manifest),
        "v3 ownership did not preserve manifest/claim"
    );
    assert!(
        !a.exists(&orphan),
        "legacy v2_objects must not protect a late key"
    );
    assert!(a.exists(&foreign), "follow-up crossed the account prefix");
}

#[test]
fn g1b_followup_preserves_v3_claim_ownership_not_v2_objects() {
    followup_ownership(false);
}

#[test]
fn g1b_followup_preserves_v3_generation_ownership_without_claims() {
    followup_ownership(true);
}

#[test]
fn g1b_purge_fences_new_ownership_until_final_sweep() {
    let h = harness();
    let mut a = Account::new(&h, 0xc1);
    a.publish(20);
    let deadline = a.query("SELECT MAX(expires_at) AS expiry FROM v3_claim_batches")[0]["expiry"]
        .as_u64()
        .unwrap()
        + 180_000;
    a.sign_purge();
    a.wipe();
    let checkpoint = a.followup_at(deadline - 1);
    assert_eq!(checkpoint["cleanupUntilMs"], deadline);
    let completed = expect(&a.delete(), 200);
    assert_eq!(completed["complete"], true);
    assert_eq!(completed["cleanupUntilMs"], checkpoint["cleanupUntilMs"]);
    let head = a.head;
    let refused = expect(&a.genesis(), 409);
    a.head = head;
    assert_eq!(refused["code"], "purge_followup_pending");
    assert_eq!(refused["cleanupUntilMs"], checkpoint["cleanupUntilMs"]);
    a.ownership_fenced();
    a.finish();
    expect(&a.genesis(), 200);
}

#[test]
fn signed_purge_finishes_without_its_computer() {
    let h = harness();
    let mut a = Account::new(&h, 0xe5);
    let late = a.publish(20);
    let key = a.key(&runtime::hex(&late.object.0.object_id));
    // One object more than a page holds, so the first request isn't the last.
    let more = (0..1_000)
        .map(|n| a.key(&format!("page/{n:04}")))
        .collect::<Vec<_>>();
    a.fixture(json!({"action":"objects","keys":more}));
    let scheduled = |a: &Account| {
        a.usage_op(json!({"op":"scheduled_alarm"}))["scheduled"]
            .as_u64()
            .expect("a signed purge has an alarm")
    };

    // The computer gets time to read the new head and to ask for its pages.
    a.sign_purge();
    let first = scheduled(&a);
    assert!(first > now() + 30_000 && first <= now() + 61_000, "{first}");
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!(expect(&a.delete(), 200)["complete"], false);
    let after_page = scheduled(&a);
    assert!(after_page > first, "a page must postpone the Worker's turn");

    // It never asks again. Each of these calls is one alarm.
    let alarm = |a: &Account, at: u64| {
        expect(
            &a.client
                .post_v2_with_header(
                    a.id,
                    "test-usage?quiet=1",
                    &json!({"op":"maintenance_alarm"}),
                    V2Credential::AccountJwt,
                    "x-engram-test-now-ms",
                    &at.to_string(),
                )
                .unwrap(),
            200,
        );
    };
    for _ in 0..32 {
        alarm(&a, now());
    }
    assert!(
        !a.exists(&key),
        "the backup stays in storage after its computer is gone"
    );
    assert!(!a.exists(&more[999]));
    a.ownership_fenced();
    let deadline = late.expiry + 180_000;
    for _ in 0..32 {
        alarm(&a, deadline + 1);
    }
    expect(&a.genesis(), 200);
}

#[test]
fn signed_purge_keeps_its_alarm() {
    let h = harness();
    let mut a = Account::new(&h, 0xe6);
    let late = a.publish(20);
    let key = a.key(&runtime::hex(&late.object.0.object_id));
    let soon = |a: &Account, when: &str| {
        let scheduled = a.usage_op(json!({"op":"scheduled_alarm"}))["scheduled"].clone();
        assert!(
            scheduled.as_u64().is_some_and(|at| at <= now() + 61_000),
            "{when}, the purge goes on at {scheduled}, now is {}",
            now()
        );
    };
    a.sign_purge();

    // A maintenance page that was running at that moment ends by scheduling the
    // next maintenance, which is hours away.
    a.usage_op(json!({"op":"atomicity_probe","mode":"alarm_cost"}));
    soon(&a, "after a maintenance page");

    // The runtime clears an alarm when it fires, and storage may fail then.
    a.usage_op(json!({"op":"scheduled_alarm","drop":true}));
    a.usage_op(json!({"op":"purge_list_failure","on":true}));
    let fire = || {
        a.client
            .post_v2(
                a.id,
                "test-usage?quiet=1",
                &json!({"op":"maintenance_alarm"}),
                V2Credential::AccountJwt,
            )
            .unwrap()
    };
    assert_eq!(fire().status, 500);
    soon(&a, "after a storage failure");
    assert!(a.exists(&key));

    a.usage_op(json!({"op":"purge_list_failure","on":false}));
    // Each of these calls is one alarm. Until the purge has ended, the account
    // answers nothing else.
    for _ in 0..32 {
        expect(&fire(), 200);
    }
    assert!(!a.exists(&key));
}

fn purge_outlasts_a_ledger_that_never_acknowledges(marker: u8, mut rules: Value) {
    const DAY: u64 = 24 * 60 * 60 * 1_000;
    let h = harness();
    let mut a = Account::new(&h, marker);
    rules["account"] = engram_core::ulid::encode(a.id).into();
    a.usage_op(json!({"op":"stub","path":"/__stub/rules","body":rules}));
    a.sign_purge();
    let signed = now();
    assert_eq!(expect(&a.delete(), 200)["complete"], false);

    // Waiting costs a wake an hour, not a loop without a pause.
    let next = a.usage_op(json!({"op":"scheduled_alarm"}))["scheduled"].clone();
    assert!(
        next.as_u64().is_some_and(|next| next > now() + 4 * 60_000),
        "the purge wakes again at {next}, now is {}",
        now()
    );

    assert_eq!(a.followup_at(signed + 29 * DAY)["pending"], true);
    assert_eq!(
        expect(&a.delete(), 200)["complete"],
        false,
        "usage was dropped before the ledger had its thirty days"
    );
    for _ in 0..32 {
        a.followup_at(signed + 31 * DAY);
    }
    assert_eq!(a.followup_at(signed + 31 * DAY)["pending"], false);
    expect(&a.genesis(), 200);
}

#[test]
fn purge_finishes_when_the_ledger_rejected_a_fact() {
    purge_outlasts_a_ledger_that_never_acknowledges(0xf7, json!({"worker_requests":"rejected"}));
}

#[test]
fn purge_finishes_when_the_ledger_does_not_know_the_account() {
    purge_outlasts_a_ledger_that_never_acknowledges(
        0xf8,
        json!({"batchStatus":409,"batchCode":"account_not_active"}),
    );
}

#[test]
fn purge_followup_keeps_an_alarm_when_storage_fails() {
    let h = harness();
    let mut a = Account::new(&h, 0xc8);
    let late = a.publish(20);
    let deadline = late.expiry + 180_000;
    a.sign_purge();
    a.wipe();
    // The wipe leaves one alarm, for the end of the upload window.
    let waiting = a.usage_op(json!({"op":"scheduled_alarm"}))["scheduled"]
        .as_u64()
        .expect("the follow-up has an alarm");
    assert!(waiting > now() + 300_000, "{waiting}");

    a.usage_op(json!({"op":"purge_list_failure","on":true}));
    let failed = a.followup_response(deadline + 1);
    assert_eq!(failed.status, 500, "{}", failed.text());
    let retry = a.usage_op(json!({"op":"scheduled_alarm"}))["scheduled"]
        .as_u64()
        .expect("a failed follow-up has an alarm");
    assert!(
        retry <= now() + 61_000,
        "a failed follow-up runs again only at {retry}"
    );

    a.usage_op(json!({"op":"purge_list_failure","on":false}));
    a.finish_at(deadline + 1);
    expect(&a.genesis(), 200);
}

#[test]
fn refused_upload_restarts_a_purge_followup_without_an_alarm() {
    let h = harness();
    let mut a = Account::new(&h, 0xc9);
    a.publish(20);
    a.sign_purge();
    a.wipe();
    let dropped = a.usage_op(json!({"op":"scheduled_alarm","drop":true}));
    assert_eq!(dropped["scheduled"], Value::Null);

    a.ownership_fenced();

    let scheduled = a.usage_op(json!({"op":"scheduled_alarm"}))["scheduled"].clone();
    assert!(
        scheduled.is_u64(),
        "a refused upload left the account without an alarm: {scheduled}"
    );
}

#[test]
fn claim_admission_purge_preserves_expiry_without_batch_rows() {
    let h = harness();
    let mut a = Account::new(&h, 0xc7);
    a.publish(20);
    let expiry = a.query("SELECT MAX(expires_at) AS expiry FROM v3_claim_batches")[0]["expiry"]
        .as_u64()
        .unwrap();
    a.query("DELETE FROM v3_claim_batches RETURNING expires_at");
    a.sign_purge();
    a.wipe();
    let deadline = expiry + 180_000;
    assert_eq!(a.followup_at(deadline - 1)["cleanupUntilMs"], deadline);
    assert_eq!(expect(&a.delete(), 200)["cleanupUntilMs"], deadline);
}

#[test]
fn genesis_after_old_claim_purge_starts_with_no_claim_expiry() {
    use engram_core::cloud::v3::decide::MAX_EDGE_UPLOAD_MS;
    use publish_wire::{Reply, Request};

    let h = harness();
    let mut a = Account::new(&h, 0xc4);
    let register = |a: &Account| {
        a.query("SELECT claim_expiry_high_water,v3_ready,backup_wipe_progress FROM v2_registers")[0]
            .clone()
    };
    assert_eq!(register(&a)["claim_expiry_high_water"], 0);
    let (claim, _) = a.object(20, ObjectType::Chunk);
    let pub_id = Hex([20; 16]);
    a.publish_request(Request::Reserve {
        pub_id,
        bytes: claim.wire_len,
        expires_at: now() + 600_000,
        sources: vec![],
    });
    let Reply::Claimed { expires_at, .. } = a.publish_request(Request::ClaimBatch {
        pub_id,
        batch_seq: 0,
        claims: vec![claim],
    }) else {
        panic!("old claim was not admitted");
    };
    assert_eq!(a.query("SELECT state FROM v3_claim_batches")[0]["state"], 0);
    assert_eq!(
        a.hook(json!({"operation":"check_active_batch_directory"})),
        json!({"active":1})
    );
    // Give the old incarnation a nonzero mark so re-enrollment must discard it.
    a.sql(format!(
        "UPDATE v2_registers SET claim_expiry_high_water={expires_at} WHERE id=1"
    ));
    a.sign_purge();
    a.wipe();

    let deadline = expires_at + MAX_EDGE_UPLOAD_MS;
    assert_eq!(a.followup_at(deadline - 1)["pending"], true);
    a.ownership_fenced();
    a.finish_at(deadline + 1);
    expect(&a.genesis(), 200);
    assert_eq!(register(&a)["claim_expiry_high_water"], 0);
    assert_eq!(a.count("v3_claim_batches"), 0);
    assert_eq!(
        a.hook(json!({"operation":"check_active_batch_directory"})),
        json!({"active":0})
    );

    a.fixture(json!({"action":"manual","on":true}));
    let record = control::sign_record(
        a.head,
        1,
        &a.key,
        RecordBody::Lifecycle(LifecycleAct::BackupWipe),
    );
    expect(
        &a.client
            .post_v2(
                a.id,
                "lifecycle",
                &json!({"operation":"signed_act","record":control::record_to_bytes(&record)}),
                V2Credential::AccountJwt,
            )
            .unwrap(),
        200,
    );
    for _ in 0..150 {
        if a.fixture(json!({"action":"page"}))["complete"] == true {
            let register = register(&a);
            assert_eq!(register["claim_expiry_high_water"], 0);
            assert_eq!(register["v3_ready"], 1);
            assert_eq!(register["backup_wipe_progress"], Value::Null);
            return;
        }
    }
    panic!("backup wipe did not finish for the new incarnation");
}

#[test]
fn g1b_purge_rechecks_v3_session_cohorts() {
    let mut h = harness();
    let mut a = Account::new(&h, 0xc2);
    a.session_cas();
    let deadline = a.query("SELECT MAX(expires_at) AS expiry FROM v3_claim_batches")[0]["expiry"]
        .as_u64()
        .unwrap()
        + 180_001;
    a.seed_empty("v2_session_hold_roots");
    assert_eq!(a.count("v2_session_hold_roots"), 1);
    assert_eq!(a.count("v3_containers"), 1);
    let late_session = runtime::hex(&[0x55; 16]);
    let late_row = a.inserts("v3_containers")[0].replace(&runtime::hex(&SESSION), &late_session);
    let late_count =
        format!("SELECT COUNT(*) AS n FROM v3_containers WHERE session_ref=x'{late_session}'");
    assert_eq!(a.query(&late_count)[0]["n"], 0);
    // Keep the first committed slice in legacy SQL so the v3 session rows are
    // still pending when a second cohort lands after the purge checkpoint.
    a.sql("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<600) INSERT INTO v2_session_objects(session_ref) SELECT CAST(printf('%016d',x) AS BLOB) FROM n");
    a.hook(json!({"operation":"crash_after","point":"WipePage"}));
    a.sign_purge();
    expect(&a.delete(), 500);
    a.ownership_fenced();
    // Insert offline because full purge deliberately fences the SQL test route.
    // The harness restarts the Worker after the insert. Raw SQL models admitted
    // work; cleanup must read current cohorts, not an initial snapshot.
    let inserted = h
        .account_rows(
            a.id,
            &format!("{late_row} RETURNING (SELECT COUNT(*) FROM v3_containers)"),
        )
        .unwrap();
    assert_eq!(inserted[0][0].as_deref(), Some("2"));
    a.wipe();
    // Inspect before a SQL test request prepares fresh schema singleton rows.
    let residue = h.v2_row_residue(a.id).unwrap().unwrap();
    assert!(
        residue.iter().all(|(_, count)| *count == 0),
        "purge must wipe holds and every account row family: {residue:?}"
    );
    assert_eq!(
        a.query(&late_count)[0]["n"],
        0,
        "purge missed the late v3 session cohort"
    );
    assert_eq!(a.count("v3_containers"), 0);
    a.ownership_fenced();
    a.finish_at(deadline);
}

#[test]
fn g1b_late_upload_sweep_preserves_recreated_account_objects() {
    let h = harness();
    let mut a = Account::new(&h, 0xc3);
    let late = a.publish(20);
    let deadline = late.expiry + 180_000;
    a.sign_purge();
    a.wipe();
    let late_key = a.key(&runtime::hex(&late.object.0.object_id));
    assert!(!a.exists(&late_key));
    success(a.put(&late.object, late.batch, late.expiry, late.mac));
    assert!(a.exists(&late_key));
    assert_eq!(a.followup_at(deadline - 1)["ran"], false);

    // Pause an earlier follow-up before it rechecks the stored purge progress.
    // A second follow-up finishes the sweep before real genesis and publication.
    a.capture_pause(Some(true));
    let client = h.client_for_account(a.id).unwrap();
    let id = a.id;
    let stale = std::thread::spawn(move || {
        client.post_v2_with_header(
            id,
            "test-usage?quiet=1",
            &json!({"op":"followup","capture":true}),
            V2Credential::AccountJwt,
            "x-engram-test-now-ms",
            &(deadline + 1).to_string(),
        )
    });
    // Always release and join the captured request, even if a race assertion
    // panics, so a failed test cannot leave a blocked Worker request behind.
    let race = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let timeout = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while !a.capture_pause(None) {
            assert!(
                std::time::Instant::now() < timeout,
                "follow-up was not captured"
            );
        }
        assert_eq!(a.followup_at(deadline + 1)["ran"], true);
        a.finish_at(deadline + 1);
        assert!(!a.exists(&late_key), "final sweep left the old late upload");
        expect(&a.genesis(), 200);
        a.client.mint_worker_token(a.id, &a.key, a.head, 1).unwrap();
        a.publish(30);
        let objects = [
            a.object(30, ObjectType::Manifest),
            a.object(31, ObjectType::Chunk),
        ];
        for object in &objects {
            a.assert_object(object);
        }
        objects
    }));
    a.capture_pause(Some(false));
    let response = stale.join().unwrap().unwrap();
    let objects = race.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    assert_eq!(
        expect(&response, 200)["pending"],
        false,
        "stale final sweep resurrected a completed purge"
    );
    assert_eq!(a.followup_at(deadline + 1)["pending"], false);
    for object in &objects {
        a.assert_object(object);
    }
}

#[test]
fn g1b_purge_request_refuses_new_ownership_before_its_first_page() {
    let h = harness();
    let mut a = Account::new(&h, 0xc1);
    let late = a.publish(20);
    a.lease_and_bind();
    let deadline = a.query("SELECT MAX(expires_at) AS expiry FROM v3_claim_batches")[0]["expiry"]
        .as_u64()
        .unwrap()
        + 180_000;
    a.sign_purge();
    // No purge page has run, so the follow-up checkpoint that fences
    // ownership at request entry does not exist yet. The admission
    // transaction itself must refuse once the purge request has committed.
    let (status, claim) = a.post_raw("session", &a.session_claim(30));
    assert_eq!(
        (status, &claim["code"]),
        (409, &json!("account_purging")),
        "{claim}"
    );
    let (status, reserve) = a.post_raw("publish", &a.reserve(40));
    assert_eq!(
        (status, &reserve["code"]),
        (409, &json!("account_purging")),
        "{reserve}"
    );
    assert_eq!(
        a.count("v3_reservations"),
        1,
        "a refused reservation was stored"
    );
    // Settled or pruned batches must not shorten the late-upload wait: the
    // purge request recorded the latest receipt deadline before any page.
    a.sql("DELETE FROM v3_claim_batches");
    a.wipe();
    let late_key = a.key(&runtime::hex(&late.object.0.object_id));
    assert!(!a.exists(&late_key), "initial purge must remove the upload");
    success(a.put(&late.object, late.batch, late.expiry, late.mac));
    assert!(a.exists(&late_key), "the pre-purge receipt did not land");
    let before = a.followup_at(deadline - 1);
    assert_eq!(
        before["ran"], false,
        "follow-up ran before the pre-purge receipt's upload window closed"
    );
    a.finish_at(deadline + 1);
    assert!(
        !a.exists(&late_key),
        "the follow-up left the late upload of a pre-purge receipt"
    );
}

#[test]
fn g1b_session_admission_suspended_across_a_backup_wipe_is_refused() {
    let h = harness();
    let mut a = Account::new(&h, 0xc2);
    a.lease_and_bind();
    a.body_pause(Some(true));
    let request = a
        .http()
        .post(a.url("session"))
        .bearer_auth(a.client.worker_token().unwrap())
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&a.session_claim(30)).unwrap());
    let claim = std::thread::spawn(move || {
        let response = request.send().unwrap();
        (response.status().as_u16(), response.text().unwrap())
    });
    let started = std::time::Instant::now();
    while !a.body_pause(None) {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "claim never reached its body await"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // The wipe commits while the claim is suspended after its entry checks.
    a.sign_act(LifecycleAct::BackupWipe);
    a.body_pause(Some(false));
    let (status, text) = claim.join().unwrap();
    assert_eq!(
        status, 409,
        "a claim admitted after the wipe started: {text}"
    );
    assert!(text.contains("backup_wipe_required"), "{text}");
}
