//! The concurrency cases in the mark-and-sweep safety proof, through workerd.
use ed25519_dalek::SigningKey;
use engram_core::{
    client_ops::PublishClaim,
    cloud::{
        token::{AncestryHeader, TokenHeaderBody},
        v3::{
            claim::{ClaimHeader, CLAIM_HEADER},
            decide::SIGHTING_GRACE_MS,
            idset,
            publication::{self, Counts, Declaration, Entry, Page, Upload},
            publish_wire::{Begin, Envelope, Reply, Request, Source, Stored},
            session::{Header, Hex, SessionRequest, SetUpdate, Uploaded},
            session_wire::{self, IndexKind},
        },
    },
    control::{self, RecordBody},
    envelope::{self, Encoding, ObjectContext, ObjectType},
};
use engram_worker_harness::{self as runtime, V2Credential, WorkerClient, WorkerHarness};
use reqwest::blocking::{RequestBuilder, Response};
use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicU8, Ordering},
        Mutex, MutexGuard, OnceLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};

const DAY: u64 = 86_400_000;
const SESSION: [u8; 16] = [90; 16];
const INSTANCE: [u8; 16] = [91; 16];
fn hex(b: &[u8]) -> String {
    runtime::hex(b)
}
fn id(n: u8) -> [u8; 16] {
    [n; 16]
}
fn success(r: Response) -> Value {
    let status = r.status();
    let text = r.text().unwrap();
    assert_eq!(status, 200, "{text}");
    serde_json::from_str(&text).unwrap_or(Value::String(text))
}
fn refused(r: Response, code: &str) {
    let status = r.status();
    let text = r.text().unwrap();
    assert!(!status.is_success(), "expected {code}, got {text}");
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["code"], code);
}
struct Case {
    h: MutexGuard<'static, WorkerHarness>,
    client: WorkerClient,
    id: [u8; 16],
    key: SigningKey,
    device: [u8; 16],
    head: [u8; 32],
    at: u64,
}
impl Case {
    fn new() -> Self {
        static H: OnceLock<Mutex<WorkerHarness>> = OnceLock::new();
        static NEXT: AtomicU8 = AtomicU8::new(100);
        let h = H
            .get_or_init(|| {
                Mutex::new(
                    WorkerHarness::start(
                        runtime::runtime_or_skip().expect("concurrency cases require workerd"),
                        &[],
                    )
                    .unwrap(),
                )
            })
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let id = [NEXT.fetch_add(1, Ordering::Relaxed); 16];
        let key = SigningKey::from_bytes(&[42; 32]);
        let device = engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes());
        let record = control::sign_record(
            [0; 32],
            0,
            &key,
            RecordBody::Genesis {
                account_id: id,
                keyset_id: [43; 16],
                device_pseudonym: device,
                recovery_authority_pubkey: SigningKey::from_bytes(&[44; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [45; 32],
                wrapper_locator: [46; 32],
                ts: 1,
            },
        );
        let head = control::record_hash(&record);
        let mut client = h.client_for_account(id).unwrap();
        let r = client.post_v2(id, "lifecycle", &json!({"operation":"genesis_create","account_generation":0,"quota_bytes":1_000_000,"control_head":head,"control_record":control::record_to_bytes(&record),"device":device}), V2Credential::AccountJwt).unwrap();
        assert_eq!(r.status, 200, "{}", r.text());
        client.mint_worker_token(id, &key, head, 0).unwrap();
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 30 * DAY;
        let c = Self {
            h,
            client,
            id,
            key,
            device,
            head,
            at,
        };
        c.fixture(json!({"action":"init"}));
        c
    }
    fn http(&self, route: &str) -> RequestBuilder {
        runtime::local_http_client()
            .build()
            .unwrap()
            .post(format!(
                "{}/a/{}/{}",
                self.h.base_url(),
                hex(&self.id),
                route
            ))
            .bearer_auth(self.client.worker_token().unwrap())
            .header("x-engram-test-now-ms", self.at)
            .header("x-engram-protocol", "3")
    }
    fn send(&self, route: &str, body: Value) -> Response {
        self.http(route)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&body).unwrap())
            .send()
            .unwrap()
    }
    fn hook_response(&self, body: Value) -> Response {
        self.send("test-v3", body)
    }
    fn hook(&self, body: Value) -> Value {
        success(self.hook_response(body))
    }
    fn fixture(&self, data: Value) -> Value {
        self.hook(json!({"operation":"sweep_fixture","data":data}))
    }
    fn retention(&self, data: Value) -> Value {
        self.hook(json!({"operation":"retention_fixture","data":data}))
    }
    fn sql(&self, sql: impl Into<String>) {
        self.fixture(json!({"action":"sql","sql":sql.into()}));
    }
    fn query(&self, sql: &str) -> Value {
        self.fixture(json!({"action":"query","sql":sql}))
    }
    fn phase(&self, phase: &str) -> Response {
        self.hook_response(json!({"operation":"run_sweep_phase","phase":phase}))
    }
    fn run(&self, phase: &str) {
        success(self.phase(phase));
    }
    fn cycle(&self) {
        for phase in ["Mark", "Scan", "Delete", "Verify"] {
            self.run(phase);
        }
    }
    fn key(&self, id: [u8; 16]) -> String {
        format!("{}/{}", hex(&self.id), hex(&id))
    }
    fn exists(&self, id: [u8; 16]) -> bool {
        self.fixture(json!({"action":"head","key":self.key(id)}))["exists"]
            .as_bool()
            .unwrap()
    }
    fn candidate(&self, id: [u8; 16], bytes: u64) {
        self.fixture(
            json!({"action":"candidate","id":id,"bytes":bytes,"first_seen":self.at-SIGHTING_GRACE_MS-1000}),
        );
    }
    fn object(&self, n: u8, kind: ObjectType) -> (PublishClaim, Vec<u8>) {
        let wire = envelope::seal(
            &[9; 32],
            &ObjectContext {
                account_id: self.id,
                keyset_id: [43; 16],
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
    fn publish(&self, request: Request) -> Response {
        self.send(
            "publish",
            serde_json::to_value(Envelope {
                control_head: Hex(self.head),
                request,
            })
            .unwrap(),
        )
    }
    fn reserve(&self, p: u8, sources: Vec<Source>) {
        success(self.publish(Request::Reserve {
            pub_id: Hex([p; 16]),
            bytes: 10_000,
            expires_at: self.at + 60_000,
            sources,
        }));
    }
    fn upload(&self, p: u8, objects: &[(PublishClaim, Vec<u8>)]) -> Vec<Upload> {
        let reply: Reply = serde_json::from_value(success(self.publish(Request::ClaimBatch {
            pub_id: Hex([p; 16]),
            batch_seq: 0,
            claims: objects.iter().map(|o| o.0.clone()).collect(),
        })))
        .unwrap();
        let Reply::Claimed {
            batch_id,
            expires_at,
            receipts,
        } = reply
        else {
            panic!("not claimed")
        };
        objects
            .iter()
            .zip(receipts)
            .map(|((claim, bytes), mac)| {
                let stored = self.put(
                    claim,
                    bytes,
                    &ClaimHeader {
                        batch_id: batch_id.0,
                        object_type: claim.object_type,
                        wire_len: claim.wire_len,
                        wire_b3: claim.wire_b3,
                        expires_at,
                        mac: mac.0,
                    },
                );
                let stored: Stored = serde_json::from_value(success(stored)).unwrap();
                Upload {
                    claim: claim.clone(),
                    batch_id: batch_id.0,
                    receipt: stored.receipt.0,
                }
            })
            .collect()
    }
    fn put(&self, c: &PublishClaim, wire: &[u8], header: &ClaimHeader) -> Response {
        runtime::local_http_client()
            .build()
            .unwrap()
            .put(format!("{}/o/{}", self.h.base_url(), hex(&c.object_id)))
            .bearer_auth(self.client.worker_token().unwrap())
            .header("x-engram-test-now-ms", self.at)
            .header(CLAIM_HEADER, header.encode())
            .body(wire.to_vec())
            .send()
            .unwrap()
    }
    fn stage(
        &self,
        p: u8,
        rank: u64,
        manifest: [u8; 16],
        expected: Option<[u8; 16]>,
        members: Vec<[u8; 16]>,
        uploads: Vec<Upload>,
    ) -> Begin {
        let d = Declaration {
            entries: vec![Entry {
                pseudonym: [80; 16],
                disposition: 0,
                members,
            }],
            uploads,
        };
        let counts = Counts {
            entries: 1,
            members: d.entries[0].members.len() as u64,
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
        let begin = Begin {
            size_bytes: None,
            pub_id: Hex([p; 16]),
            device: Hex(self.device),
            rank,
            manifest_id: Hex(manifest),
            expected_manifest_id: expected.map(Hex),
            head_hash: Hex([p; 32]),
            entry_count: 1,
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
        success(self.publish(Request::CommitBegin(begin.clone())));
        success(
            self.http("publish")
                .header("content-type", "application/octet-stream")
                .header("x-engram-operation", "v3.commit_page")
                .body(page)
                .send()
                .unwrap(),
        );
        begin
    }
    fn commit(&self, b: &Begin) -> Response {
        self.publish(Request::Commit {
            pub_id: b.pub_id,
            device: b.device,
            rank: b.rank,
            manifest_id: b.manifest_id,
            head_hash: b.head_hash,
        })
    }
    fn seed(&self, rank: u64, state: u8, at: Option<u64>, captured: bool) {
        self.retention(json!({"action":"seed","device":self.device,"rank":rank,"manifest":id(rank as u8),"full":vec![[10;16],[11;16],[12;16]],"generation_section":vec![[10;16]],"sections":vec![([80;16],vec![[11;16]]),([81;16],vec![[12;16]])],"state":state,"at":at,"published_at":self.at,"head":false,"captured":if captured {vec![[80;16]]}else{vec![]}}));
    }
    fn pin(&self, rank: u64) {
        success(self.send("restore",json!({"operation":"pin_set","pin_id":id(50),"device":self.device,"rank":rank,"expires_at":self.at+DAY})));
    }
    fn release_pin(&self) {
        success(self.send(
            "restore",
            json!({"operation":"pin_release","pin_id":id(50)}),
        ));
    }
    fn session(&self, body: Value) -> Response {
        self.send("session", body)
    }
    fn bind(&self) {
        success(self.session(json!({"operation":"v3.device_lease","instance_id":hex(&INSTANCE)})));
        success(self.session(json!({"operation":"v3.container_bind","session_ref":hex(&SESSION),"term":1,"instance_id":hex(&INSTANCE),"expected_bind_gen":0,"expected_head":{"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}})));
    }
    fn session_request(&self, request: session_wire::Request) -> Value {
        serde_json::to_value(session_wire::Envelope {
            session_ref: Hex(SESSION),
            term: 1,
            instance_id: Hex(INSTANCE),
            request,
        })
        .unwrap()
    }
    fn session_upload(&self, p: u8, objects: &[(PublishClaim, Vec<u8>)]) -> Vec<Uploaded> {
        let r: session_wire::Reply = serde_json::from_value(success(self.session(
            self.session_request(session_wire::Request::ClaimBatch {
                client_key: Hex([p; 16]),
                claims: objects.iter().map(|o| o.0.clone()).collect(),
            }),
        )))
        .unwrap();
        let session_wire::Reply::Claimed {
            batch_id,
            expires_at,
            receipts,
        } = r
        else {
            panic!("not claimed")
        };
        objects
            .iter()
            .zip(receipts)
            .map(|((c, wire), mac)| {
                let stored: Stored = serde_json::from_value(success(self.put(
                    c,
                    wire,
                    &ClaimHeader {
                        batch_id: batch_id.0,
                        object_type: c.object_type,
                        wire_len: c.wire_len,
                        wire_b3: c.wire_b3,
                        expires_at,
                        mac: mac.0,
                    },
                )))
                .unwrap();
                Uploaded {
                    object_id: Hex(c.object_id),
                    batch_id,
                    receipt: stored.receipt,
                }
            })
            .collect()
    }
    #[allow(clippy::too_many_arguments)]
    fn cas(
        &self,
        seq: u64,
        token: &Uploaded,
        hash: [u8; 32],
        set: Vec<[u8; 16]>,
        closure: Vec<[u8; 16]>,
        receipts: Vec<Uploaded>,
        previous: Option<&Value>,
    ) -> Value {
        let old = previous.map(|v| serde_json::from_value::<Header>(v["header"].clone()).unwrap());
        let header = AncestryHeader::sign(
            TokenHeaderBody {
                fmt: 1,
                account_id: self.id,
                session_ref: SESSION,
                term: 1,
                account_generation: 0,
                holder: self.device,
                token_seq: seq,
                predecessor_token_hash: [0; 32],
                predecessor_header_hash: old.map(|h| h.0.hash().unwrap()).unwrap_or([0; 32]),
                control_head: self.head,
                lineage_id: [0; 16],
                last_seq: 0,
                fence_epoch: 0,
                folded_commit: None,
            },
            hash,
            None,
            &self.key,
        )
        .unwrap();
        let request = SessionRequest::SessionCas {
            session_ref: Hex(SESSION),
            term: 1,
            instance_id: Hex(INSTANCE),
            expected_seq: seq - 1,
            seq,
            token: token.clone(),
            header: Box::new(Header(header)),
            fold_marker: None,
            set: SetUpdate::Full(set.iter().copied().map(Hex).collect()),
            receipts,
            new_set_digest: Hex(idset::content_digest(&set)),
            closure_digest: Hex(idset::content_digest(&closure)),
        };
        let mut v = serde_json::to_value(request).unwrap();
        v.as_object_mut().unwrap().remove("op");
        v["operation"] = "v3.session_cas".into();
        v
    }
}

#[test]
fn p1_commit_rechecks_quarantined_reuse_source() {
    let c = Case::new();
    let manifest = c.object(1, ObjectType::Manifest);
    let chunk = c.object(2, ObjectType::Chunk);
    c.reserve(1, vec![]);
    let uploads = c.upload(1, &[manifest.clone(), chunk.clone()]);
    let b = c.stage(1, 1, id(1), None, vec![id(2)], uploads);
    success(c.commit(&b));
    c.reserve(
        2,
        vec![Source {
            device: Hex(c.device),
            rank: 1,
        }],
    );
    let next = c.object(3, ObjectType::Manifest);
    let uploads = c.upload(2, &[next]);
    let b = c.stage(2, 2, id(3), Some(id(1)), vec![id(2)], uploads);
    // Model retention changing after the client planned its reuse, not a
    // missing object: the source bytes and its set still exist.
    c.retention(json!({"action":"seed","device":c.device,"rank":1,"manifest":id(1),"full":vec![id(1),id(2)],"generation_section":vec![id(1)],"sections":vec![(id(80),vec![id(2)])],"state":1,"at":c.at,"published_at":c.at,"head":true,"captured":Vec::<[u8;16]>::new()}));
    refused(c.commit(&b), "reuse_not_in_source");
    assert!(c.exists(id(2)));
    assert_eq!(
        c.query("SELECT COUNT(*) AS n FROM v3_generations WHERE rank=2")[0]["n"],
        0
    );
}

#[test]
fn p2_superseded_tail_between_marks_restarts_grace_after_named_event() {
    let mut c = Case::new();
    c.cycle();
    c.at += DAY + 1000;
    c.bind();
    let objects = [
        c.object(1, ObjectType::Slab),
        c.object(2, ObjectType::Token),
    ];
    let u = c.session_upload(1, &objects);
    let first = c.cas(
        1,
        &u[1],
        objects[1].0.wire_b3,
        vec![id(1)],
        vec![id(1), id(2)],
        vec![u[0].clone()],
        None,
    );
    success(c.session(first.clone()));
    let token = c.object(3, ObjectType::Token);
    let u = c.session_upload(2, std::slice::from_ref(&token));
    let second = c.cas(
        2,
        &u[0],
        token.0.wire_b3,
        vec![],
        vec![id(3)],
        vec![],
        Some(&first),
    );
    success(c.session(second));
    c.cycle();
    assert!(c.exists(id(1)));
    assert_eq!(c.fixture(json!({"action":"stats"}))["candidates"], 0);
    c.at += DAY + 1000;
    c.cycle();
    assert_eq!(
        c.fixture(json!({"action":"stats"}))["first_seen"],
        json!([c.at, c.at])
    );
    assert!(c.exists(id(1)));
}

#[test]
fn p3_released_quarantine_pin_is_still_an_event_at_next_mark() {
    let c = Case::new();
    c.seed(1, 1, Some(c.at - DAY), false);
    c.fixture(json!({"action":"object","key":c.key(id(11)),"bytes":vec![1;7]}));
    c.candidate(id(11), 7);
    c.sql("UPDATE v2_registers SET used_bytes=7 WHERE id=1");
    c.pin(1);
    c.release_pin();
    assert_eq!(c.query("SELECT COUNT(*) AS n FROM v2_pins")[0]["n"], 0);
    c.cycle();
    assert!(c.exists(id(11)));
    assert_eq!(c.fixture(json!({"action":"stats"}))["candidates"], 0);
}

#[test]
fn p4_lost_commit_reply_replays_one_atomic_head_and_settlement() {
    let c = Case::new();
    let object = c.object(1, ObjectType::Manifest);
    c.reserve(1, vec![]);
    let uploads = c.upload(1, std::slice::from_ref(&object));
    let b = c.stage(1, 1, id(1), None, vec![], uploads);
    c.hook(json!({"operation":"crash_after","point":"MirrorPut"}));
    assert_eq!(c.commit(&b).status(), 500);
    assert_eq!(
        c.query("SELECT COUNT(*) AS n FROM v3_generations")[0]["n"],
        0
    );
    let committed = success(c.commit(&b));
    let before =
        c.query("SELECT used_bytes,claimed_bytes,event_seq,uploaded_bytes FROM v2_registers");
    // Discard the first successful reply, as a client would after a timeout.
    assert_eq!(success(c.commit(&b)), committed);
    assert_eq!(
        c.query("SELECT used_bytes,claimed_bytes,event_seq,uploaded_bytes FROM v2_registers"),
        before
    );
    assert_eq!(
        c.query("SELECT hex(head) AS head FROM v3_floors")[0]["head"],
        hex(&id(1)).to_uppercase()
    );
    assert_eq!(before[0]["claimed_bytes"], object.0.wire_len);
    assert_eq!(before[0]["event_seq"], 1);
}

#[test]
fn p5_scan_page_and_its_fenced_retry_commit_together_and_survive_a_delete_crash() {
    let c = Case::new();
    for n in [1, 2] {
        c.fixture(json!({"action":"object","key":c.key(id(n)),"bytes":vec![1;7]}));
    }
    // A scan never deletes inline: a retry of the recorded upload is fenced
    // in the same transaction that advances the listing cursor.
    let uploaded = c.fixture(json!({"action":"head","key":c.key(id(2))}))["uploaded"]
        .as_u64()
        .unwrap();
    c.fixture(json!({"action":"deleted","id":id(2),"deleted_at":c.at,"uploaded_at":uploaded}));
    c.sql("UPDATE v2_registers SET used_bytes=7 WHERE id=1");
    c.fixture(json!({"action":"list_limit","limit":1}));
    c.fixture(json!({"action":"step_limit","steps":1}));
    c.run("Mark");
    c.run("Scan");
    assert_eq!(
        c.fixture(json!({"action":"stats"}))["scan"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let states = |c: &Case| c.query("SELECT state FROM v3_deletion_batches");
    assert_eq!(states(&c), json!([{"state":2}]));
    c.run("Scan");
    let cursor = c.query("SELECT scan_cursor FROM v3_sweep");
    assert!(cursor[0]["scan_cursor"]
        .as_str()
        .unwrap()
        .ends_with(&hex(&id(2))));
    assert_eq!(states(&c), json!([{"state":0}]));
    assert!(c.exists(id(2)));
    c.fixture(json!({"action":"step_limit","steps":30}));
    c.run("Scan");
    c.hook(json!({"operation":"crash_after","point":"R2Delete"}));
    assert_eq!(c.phase("Delete").status(), 500);
    assert!(!c.exists(id(2)));
    assert_eq!(states(&c), json!([{"state":1}]));
    c.run("Delete");
    assert_eq!(states(&c), json!([{"state":2}]));
    let stats = c.fixture(json!({"action":"stats"}));
    assert_eq!(stats["candidates"], 1);
    assert_eq!(stats["first_seen"], json!([c.at]));
    assert_eq!(
        c.query("SELECT used_bytes FROM v2_registers")[0]["used_bytes"],
        7
    );
}

#[test]
fn scan_replays_uncommitted_page_after_eviction_without_changing_sightings() {
    let mut c = Case::new();
    c.hook(json!({"operation":"manual_alarms","paused":true}));
    for n in [1, 2, 3] {
        c.fixture(json!({"action":"object","key":c.key(id(n)),"bytes":vec![1;7]}));
    }
    let set_limits = |c: &Case| {
        c.fixture(json!({"action":"list_limit","limit":1}));
        c.fixture(json!({"action":"step_limit","steps":1}));
    };
    let scan = |c: &Case| c.fixture(json!({"action":"stats"}))["scan"].clone();
    let cursor = |c: &Case| c.query("SELECT scan_cursor FROM v3_sweep");
    set_limits(&c);
    c.run("Mark");
    c.run("Scan");
    let epoch = c.at;
    let first = json!([{"id":id(1),"first_seen":epoch}]);
    assert_eq!(scan(&c), first);
    let first_cursor = cursor(&c);

    // Interrupt the second page after its effects ran but before its cursor
    // could commit. Restarting must list from the first cursor again.
    c.sql("CREATE TRIGGER reject_scan_cursor BEFORE UPDATE OF scan_cursor ON v3_sweep BEGIN SELECT RAISE(ABORT,'interrupted listing'); END");
    assert_eq!(c.phase("Scan").status(), 500);
    assert_eq!(cursor(&c), first_cursor);
    assert_eq!(scan(&c), first);

    c.h.restart().unwrap();
    c.at += 60_000;
    set_limits(&c);
    c.sql("DROP TRIGGER reject_scan_cursor");
    c.run("Scan");
    assert_eq!(
        scan(&c),
        json!([
            {"id":id(1),"first_seen":epoch},
            {"id":id(2),"first_seen":epoch},
        ])
    );
    assert!(cursor(&c)[0]["scan_cursor"]
        .as_str()
        .unwrap()
        .ends_with(&hex(&id(2))));
}

#[test]
fn p6_pending_claim_protects_put_until_expiry_and_resolution() {
    use engram_core::cloud::v3::decide::MAX_EDGE_UPLOAD_MS;
    let mut c = Case::new();
    let o = c.object(1, ObjectType::Chunk);
    c.reserve(1, vec![]);
    let r: Reply = serde_json::from_value(success(c.publish(Request::ClaimBatch {
        pub_id: Hex(id(1)),
        batch_seq: 0,
        claims: vec![o.0.clone()],
    })))
    .unwrap();
    let Reply::Claimed {
        batch_id,
        expires_at,
        receipts,
    } = r
    else {
        panic!("not claimed")
    };
    let h = ClaimHeader {
        batch_id: batch_id.0,
        object_type: o.0.object_type,
        wire_len: o.0.wire_len,
        wire_b3: o.0.wire_b3,
        expires_at,
        mac: receipts[0].0,
    };
    success(c.put(&o.0, &o.1, &h));
    c.candidate(id(1), o.0.wire_len);
    c.cycle();
    assert!(c.exists(id(1)));
    assert_eq!(c.fixture(json!({"action":"stats"}))["candidates"], 0);
    success(c.put(&o.0, &o.1, &h));
    c.at = expires_at + MAX_EDGE_UPLOAD_MS;
    refused(c.put(&o.0, &o.1, &h), "claim_expired");
    c.hook(json!({"operation":"run_alarm","task":"PublishExpiry"}));
    assert_eq!(
        c.hook(json!({"operation":"run_alarm","task":"ResolveAbandoned"}))["heads"],
        1
    );
    c.at += DAY;
    c.cycle();
    assert!(!c.exists(id(1)));
}

#[test]
fn p7_other_devices_generations_claims_and_container_closures_are_live() {
    for contributor in ["C1", "C4", "C5", "C6"] {
        let c = Case::new();
        c.fixture(json!({"action":"object","key":c.key(id(7)),"bytes":vec![1;7]}));
        c.candidate(id(7), 7);
        c.sql("UPDATE v2_registers SET used_bytes=7 WHERE id=1");
        // The fixture uses holder/device 31, distinct from the authenticated
        // device. The sweep must enumerate the account, not just its caller.
        assert_ne!(c.device, id(31));
        c.fixture(json!({"action":"contributor","kind":contributor,"id":id(7)}));
        c.cycle();
        assert!(c.exists(id(7)), "{contributor}");
        assert_eq!(
            c.fixture(json!({"action":"stats"}))["candidates"],
            0,
            "{contributor}"
        );
    }
}

#[test]
fn p8_abandoned_epoch_does_not_consume_released_pin_event() {
    let mut c = Case::new();
    c.seed(1, 1, Some(c.at - DAY), false);
    c.fixture(json!({"action":"object","key":c.key(id(11)),"bytes":vec![1;7]}));
    c.candidate(id(11), 7);
    c.sql("UPDATE v2_registers SET used_bytes=7 WHERE id=1");
    c.pin(1);
    c.release_pin();
    let seq = c.query("SELECT event_seq FROM v2_registers")[0]["event_seq"]
        .as_u64()
        .unwrap();
    c.run("Mark");
    // Abandon before the scan reaches the protected id. Its event must still
    // be above the watermark when the following epoch starts.
    c.at += DAY + 1;
    c.run("Scan");
    assert!(
        c.query("SELECT watermark FROM v2_registers")[0]["watermark"]
            .as_u64()
            .unwrap()
            < seq
    );
    c.cycle();
    assert!(c.exists(id(11)));
    assert_eq!(c.fixture(json!({"action":"stats"}))["candidates"], 0);
    assert_eq!(
        c.query("SELECT watermark FROM v2_registers")[0]["watermark"],
        seq
    );
}

#[test]
fn p9_retired_restore_pin_keeps_recorded_scope_after_floor_moves() {
    let mut c = Case::new();
    c.seed(1, 2, None, true);
    c.fixture(json!({"action":"object","key":c.key(id(11)),"bytes":vec![1;7]}));
    c.candidate(id(11), 7);
    c.sql("UPDATE v2_registers SET used_bytes=7 WHERE id=1");
    c.pin(1);
    let scope = c.retention(json!({"action":"inspect"}))["pins"][0]["scope"].clone();
    assert_eq!(scope, json!([id(10), id(11)]));
    c.retention(json!({"action":"seed","device":c.device,"rank":2,"manifest":id(2),"full":vec![id(10),id(12),id(13)],"generation_section":vec![id(10)],"sections":vec![(id(80),vec![id(13)]),(id(81),vec![id(12)])],"state":0,"at":null,"published_at":c.at,"head":true,"captured":vec![id(80)]}));
    c.cycle();
    c.at += DAY / 2;
    c.pin(1);
    c.at += DAY / 2 + 1;
    // The previous scan consumed the pin event. Only the saved pin scope now
    // protects the old section, since its floor belongs to rank 2.
    c.candidate(id(11), 7);
    c.cycle();
    assert!(c.exists(id(11)));
    assert_eq!(c.fixture(json!({"action":"stats"}))["candidates"], 0);
    assert_eq!(
        c.retention(json!({"action":"inspect"}))["pins"][0]["scope"],
        scope
    );
}

#[test]
fn p10_index_cannot_reattach_member_removed_from_current_closure() {
    let c = Case::new();
    c.bind();
    let objects = [
        c.object(1, ObjectType::Slab),
        c.object(2, ObjectType::Token),
    ];
    let u = c.session_upload(1, &objects);
    let first = c.cas(
        1,
        &u[1],
        objects[1].0.wire_b3,
        vec![id(1)],
        vec![id(1), id(2)],
        vec![u[0].clone()],
        None,
    );
    success(c.session(first.clone()));
    let index = c.object(3, ObjectType::PageMap);
    let u = c.session_upload(2, std::slice::from_ref(&index));
    let digest = Hex(idset::content_digest(&[id(1)]));
    success(
        c.session(c.session_request(session_wire::Request::IndexDeclare {
            index: u[0].clone(),
            kind: IndexKind::Leaf,
            count: 1,
            digest,
        })),
    );
    success(
        c.session(c.session_request(session_wire::Request::IndexChunk {
            index_id: Hex(id(3)),
            chunk: 0,
            members: vec![Hex(id(1))],
            receipts: vec![],
        })),
    );
    success(
        c.session(c.session_request(session_wire::Request::IndexFinalize {
            index_id: Hex(id(3)),
        })),
    );
    let token = c.object(4, ObjectType::Token);
    let next = c.session_upload(3, std::slice::from_ref(&token));
    let second = c.cas(
        2,
        &next[0],
        token.0.wire_b3,
        vec![],
        vec![id(4)],
        vec![],
        Some(&first),
    );
    success(c.session(second.clone()));
    let token = c.object(5, ObjectType::Token);
    let last = c.session_upload(4, std::slice::from_ref(&token));
    let third = c.cas(
        3,
        &last[0],
        token.0.wire_b3,
        vec![id(3)],
        vec![id(1), id(3), id(5)],
        vec![u[0].clone()],
        Some(&second),
    );
    refused(c.session(third), "addition_without_claim");
    let read =
        success(c.session(json!({"operation":"v3.container_read","session_ref":hex(&SESSION)})));
    assert_eq!(read["container"]["head"]["seq"], 2);
}
