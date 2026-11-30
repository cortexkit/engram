//! Real account Durable Object session transactions, including the first bind
//! and token compare-and-swap (CAS).
use ed25519_dalek::SigningKey;
use engram_core::{
    client_ops::PublishClaim,
    cloud::{
        sync::device_pseudonym,
        token::{AncestryHeader, TokenHeaderBody},
        v3::{
            claim::{ClaimHeader, CLAIM_HEADER},
            idset,
            session::{Header, Hex, SessionRequest, SetUpdate, Uploaded},
            session_wire::{Envelope, IndexKind, Reply, Request},
        },
    },
    control::{record_hash, record_to_bytes, sign_record, RecordBody},
    envelope::{self, Encoding, ObjectContext, ObjectType},
};
use engram_worker_harness::{
    runtime_or_skip, HttpResponse, V2Credential, WorkerClient, WorkerHarness,
};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

const ACCOUNT: [u8; 16] = [0xe2; 16];
const SESSION: [u8; 16] = [0x33; 16];
const INSTANCE: [u8; 16] = [0x44; 16];
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn ok(r: HttpResponse) -> Value {
    assert_eq!(r.status, 200, "{}", r.text());
    r.json().unwrap()
}
fn refused(r: HttpResponse, code: &str) {
    assert_ne!(r.status, 200, "{}", r.text());
    assert_eq!(r.json().unwrap()["code"], code, "{}", r.text());
}
struct Fixture {
    harness: WorkerHarness,
    client: WorkerClient,
    second: WorkerClient,
    key: SigningKey,
    device: [u8; 16],
    head: [u8; 32],
    now: u64,
}
impl Fixture {
    fn new() -> Self {
        let harness =
            WorkerHarness::start(runtime_or_skip().expect("workerd required"), &[]).unwrap();
        let key = SigningKey::from_bytes(&[0xe3; 32]);
        let device = device_pseudonym(&key.verifying_key().to_bytes());
        let second_key = SigningKey::from_bytes(&[0xe4; 32]);
        let second_id = device_pseudonym(&second_key.verifying_key().to_bytes());
        let genesis = sign_record(
            [0; 32],
            0,
            &key,
            RecordBody::Genesis {
                account_id: ACCOUNT,
                keyset_id: [0xe5; 16],
                device_pseudonym: device,
                recovery_authority_pubkey: SigningKey::from_bytes(&[0xe6; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [1; 32],
                wrapper_locator: [2; 32],
                ts: 1,
            },
        );
        let head = record_hash(&genesis);
        let mut client = harness.client_for_account(ACCOUNT).unwrap();
        ok(client.post_v2(ACCOUNT,"lifecycle",&json!({"operation":"genesis_create","account_generation":1,"quota_bytes":1_000_000,"control_head":head,"control_record":record_to_bytes(&genesis),"device":device}),V2Credential::AccountJwt).unwrap());
        client.mint_worker_token(ACCOUNT, &key, head, 1).unwrap();
        let add = sign_record(
            head,
            1,
            &key,
            RecordBody::RosterAdd {
                new_pubkey: second_key.verifying_key().to_bytes(),
                device_pseudonym: second_id,
                ts: 2,
            },
        );
        let next = record_hash(&add);
        ok(client.post_v2(ACCOUNT,"roster",&json!({"operation":"control_head_cas","expected_head":head,"new_head":next,"seq":1,"record":record_to_bytes(&add),"devices":[device,second_id]}),V2Credential::WorkerToken).unwrap());
        client.mint_worker_token(ACCOUNT, &key, next, 1).unwrap();
        let mut second = harness.client_for_account(ACCOUNT).unwrap();
        second
            .mint_worker_token(ACCOUNT, &second_key, next, 1)
            .unwrap();
        Self {
            harness,
            client,
            second,
            key,
            device,
            head: next,
            now: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64,
        }
    }
    fn send_with(&self, client: &WorkerClient, now: u64, body: Value) -> HttpResponse {
        client
            .post_v2_with_header(
                ACCOUNT,
                "session",
                &body,
                V2Credential::WorkerToken,
                "x-engram-test-now-ms",
                &now.to_string(),
            )
            .unwrap()
    }
    fn send(&self, body: Value) -> HttpResponse {
        self.send_with(&self.client, self.now, body)
    }
    fn acquire(&self) {
        ok(self.send(json!({"operation":"v3.device_lease","instance_id":hex(&INSTANCE)})));
    }
    fn bind(&self) {
        ok(self.send(json!({"operation":"v3.container_bind","session_ref":hex(&SESSION),"term":1,"instance_id":hex(&INSTANCE),"expected_bind_gen":0,"expected_head":{"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}})));
    }
    fn setup(&self) {
        self.acquire();
        self.bind();
    }
    fn assert_active_directory(&self, count: usize) {
        let reply = self
            .client
            .post_v2(
                ACCOUNT,
                "test-v3",
                &json!({"operation":"check_active_batch_directory"}),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(ok(reply), json!({"active": count}));
    }
    fn request(&self, request: Request) -> Value {
        serde_json::to_value(Envelope {
            session_ref: Hex(SESSION),
            term: 1,
            instance_id: Hex(INSTANCE),
            request,
        })
        .unwrap()
    }
    fn read(&self) -> Value {
        ok(self.send(json!({"operation":"v3.container_read","session_ref":hex(&SESSION)})))
    }
    fn assert_handoff_cleared(&mut self) {
        assert!(self.read()["container"]["cut_id"].is_null());
        assert_eq!(
            self.harness
                .account_rows(
                    ACCOUNT,
                    "SELECT json_extract(CAST(payload AS TEXT), '$.cut_id'), \
                        json_extract(CAST(payload AS TEXT), '$.sender') FROM v3_session_headers",
                )
                .unwrap(),
            vec![vec![None, None]],
        );
    }
    fn object(&self, n: u8, kind: ObjectType) -> (PublishClaim, Vec<u8>) {
        let context = ObjectContext {
            account_id: ACCOUNT,
            keyset_id: [0xe5; 16],
            key_epoch: 0,
            object_type: kind,
            object_id: [n; 16],
            encoding: Encoding::Raw,
        };
        let bytes = envelope::seal(&[9; 32], &context, &[n; 24], &[n; 32]).unwrap();
        (
            PublishClaim {
                object_id: [n; 16],
                object_type: kind as u8,
                wire_len: bytes.len() as u64,
                wire_b3: *blake3::hash(&bytes).as_bytes(),
            },
            bytes,
        )
    }
    fn claim(&self, key: u8, claims: Vec<PublishClaim>) -> Value {
        self.request(Request::ClaimBatch {
            client_key: Hex([key; 16]),
            claims,
        })
    }
    fn upload(&self, key: u8, objects: &[(PublishClaim, Vec<u8>)]) -> Vec<Uploaded> {
        self.upload_for(SESSION, key, objects)
    }
    fn upload_for(
        &self,
        session: [u8; 16],
        key: u8,
        objects: &[(PublishClaim, Vec<u8>)],
    ) -> Vec<Uploaded> {
        let mut claim = self.claim(key, objects.iter().map(|o| o.0.clone()).collect());
        claim["session_ref"] = hex(&session).into();
        let r: Reply = serde_json::from_value(ok(self.send(claim))).unwrap();
        let Reply::Claimed {
            batch_id,
            expires_at,
            receipts,
        } = r
        else {
            panic!("not claimed");
        };
        objects
            .iter()
            .zip(receipts)
            .map(|((c, bytes), mac)| {
                let header = ClaimHeader {
                    batch_id: batch_id.0,
                    object_type: c.object_type,
                    wire_len: c.wire_len,
                    wire_b3: c.wire_b3,
                    expires_at,
                    mac: mac.0,
                };
                let r = engram_worker_harness::local_http_client()
                    .build()
                    .unwrap()
                    .put(format!(
                        "{}/o/{}",
                        self.harness.base_url(),
                        hex(&c.object_id)
                    ))
                    .bearer_auth(self.client.worker_token().unwrap())
                    .header(CLAIM_HEADER, header.encode())
                    .body(bytes.clone())
                    .send()
                    .unwrap();
                let status = r.status();
                let text = r.text().unwrap();
                assert_eq!(status, 200, "{text}");
                let value: Value = serde_json::from_str(&text).unwrap();
                Uploaded {
                    object_id: Hex(c.object_id),
                    batch_id,
                    receipt: serde_json::from_value(value["receipt"].clone()).unwrap(),
                }
            })
            .collect()
    }
    fn cas(
        &self,
        token: &Uploaded,
        token_hash: [u8; 32],
        set: Vec<[u8; 16]>,
        receipts: Vec<Uploaded>,
    ) -> Value {
        let header = AncestryHeader::sign(
            TokenHeaderBody {
                fmt: 1,
                account_id: ACCOUNT,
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
            token_hash,
            None,
            &self.key,
        )
        .unwrap();
        let mut closure = set.clone();
        closure.push(token.object_id.0);
        closure.sort();
        closure.dedup();
        let r = SessionRequest::SessionCas {
            session_ref: Hex(SESSION),
            term: 1,
            instance_id: Hex(INSTANCE),
            expected_seq: 0,
            seq: 1,
            token: token.clone(),
            header: Box::new(Header(header)),
            fold_marker: None,
            set: SetUpdate::Full(set.iter().copied().map(Hex).collect()),
            receipts,
            new_set_digest: Hex(idset::content_digest(&set)),
            closure_digest: Hex(idset::content_digest(&closure)),
        };
        let mut value = serde_json::to_value(r).unwrap();
        value.as_object_mut().unwrap().remove("op");
        value["operation"] = "v3.session_cas".into();
        value
    }
    fn first(&self) -> (Value, Vec<Uploaded>) {
        let objects = vec![
            self.object(1, ObjectType::Slab),
            self.object(2, ObjectType::Token),
        ];
        let uploads = self.upload(1, &objects);
        (
            self.cas(
                &uploads[1],
                objects[1].0.wire_b3,
                vec![[1; 16]],
                vec![uploads[0].clone()],
            ),
            uploads,
        )
    }
}

#[test]
fn d2_first_bind_claim_retry_cas_and_lease_free_read() {
    let mut f = Fixture::new();
    assert!(f.read()["container"].is_null());
    f.setup();
    let (cas, _) = f.first();
    f.assert_active_directory(1);
    let before = f.read();
    assert_eq!(before["container"]["head"]["seq"], 0);
    let committed = ok(f.send(cas));
    f.assert_active_directory(0);
    assert_eq!(committed["head"]["seq"], 1);
    assert_eq!(committed["bind_gen"], 1);
    assert_eq!(
        f.harness
            .account_rows(
                ACCOUNT,
                "SELECT substr(hex(states),-4) FROM v3_claim_batches WHERE domain=1"
            )
            .unwrap(),
        vec![vec![Some("0101".into())]]
    );
    assert_eq!(
        f.harness
            .account_rows(
                ACCOUNT,
                "SELECT named_seq FROM v3_claim_batches WHERE domain=1"
            )
            .unwrap(),
        vec![vec![Some("1".into())]]
    );
    assert_eq!(
        f.harness
            .account_rows(ACCOUNT, "SELECT event_seq FROM v2_registers WHERE id=1")
            .unwrap(),
        vec![vec![Some("1".into())]]
    );
    let read = ok(f.send_with(
        &f.client,
        f.now + 60_001,
        json!({"operation":"v3.container_read","session_ref":hex(&SESSION)}),
    ));
    assert_eq!(read["container"]["head"], committed["head"]);
    assert_eq!(
        read["container"]["header_interval"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(read["container"]["last_cas_was_fold"], false);
    assert_eq!(read["container"]["cumulative_archive_index"], json!([]));
}

#[test]
fn d2_claim_requires_bind_fence_and_idempotent_client_key() {
    let f = Fixture::new();
    let object = f.object(1, ObjectType::Slab).0;
    let claim = f.claim(1, vec![object.clone()]);
    refused(f.send(claim.clone()), "device_lease_not_active");
    f.acquire();
    refused(f.send(claim.clone()), "container_not_bound");
    f.bind();
    let first = ok(f.send(claim.clone()));
    let retry = f.send(claim.clone());
    assert_eq!(retry.row_counters().unwrap().rows_written, 0);
    assert_eq!(ok(retry), first);
    assert_eq!(first["expires_at"], (f.now + 900_000).to_string());
    let mut different = object.clone();
    different.wire_len += 1;
    refused(f.send(f.claim(1, vec![different])), "claim_batch_conflict");
    refused(f.send(f.claim(2, vec![object])), "object_exists");
    let mut stale = f.claim(3, vec![f.object(3, ObjectType::Slab).0]);
    stale["term"] = "0".into();
    refused(f.send(stale), "device_lease_not_active");
    let other_instance = hex(&[0x55; 16]);
    ok(f.send_with(
        &f.second,
        f.now,
        json!({"operation":"v3.device_lease","instance_id":other_instance}),
    ));
    let mut foreign = f.claim(3, vec![f.object(3, ObjectType::Slab).0]);
    foreign["instance_id"] = other_instance.clone().into();
    refused(f.send_with(&f.second, f.now, foreign), "taken_over");
    ok(f.send_with(&f.second,f.now,json!({"operation":"v3.container_take","session_ref":hex(&SESSION),"term":1,"instance_id":other_instance,"expected_seq":0,"expected_bind_gen":1,"force":true})));
    refused(
        f.send(f.claim(3, vec![f.object(3, ObjectType::Slab).0])),
        "taken_over",
    );
}

#[test]
fn d2_claim_refuses_quota_ceiling() {
    let f = Fixture::new();
    f.setup();
    let mut c = f.object(1, ObjectType::Slab).0;
    c.wire_len = 1_000_001;
    refused(
        f.send(f.claim(1, vec![c])),
        "publish_storage_ceiling_exceeded",
    );
}

#[test]
fn d2_cas_refuses_each_digest_sequence_claim_and_receipt_error_atomically() {
    let f = Fixture::new();
    f.setup();
    let (cas, _) = f.first();
    for (field, value, code) in [
        ("expected_seq", json!(1), "head_conflict"),
        (
            "new_set_digest",
            json!(hex(&[0; 16])),
            "set_digest_mismatch",
        ),
        (
            "closure_digest",
            json!(hex(&[0; 16])),
            "closure_digest_mismatch",
        ),
        ("receipts", json!([]), "addition_without_claim"),
    ] {
        let mut bad = cas.clone();
        bad[field] = value;
        refused(f.send(bad), code);
        assert_eq!(f.read()["container"]["head"]["seq"], 0);
    }
    let mut bad = cas.clone();
    bad["token"]["receipt"] = hex(&[0; 16]).into();
    refused(f.send(bad), "receipt_invalid");
    ok(f.send(cas));
}

#[test]
fn d2_cas_requires_binding_and_unexpired_claim() {
    let f = Fixture::new();
    f.acquire();
    let token = Uploaded {
        object_id: Hex([2; 16]),
        batch_id: Hex([3; 16]),
        receipt: Hex([4; 16]),
    };
    refused(
        f.send(f.cas(&token, [0; 32], vec![], vec![])),
        "container_not_bound",
    );
    f.bind();
    let (mut cas, _) = f.first();
    let later = f.now + 900_000;
    ok(f.send_with(
        &f.client,
        later,
        json!({"operation":"v3.device_lease","instance_id":hex(&INSTANCE)}),
    ));
    ok(f.send_with(&f.client,later,json!({"operation":"v3.container_bind","session_ref":hex(&SESSION),"term":2,"instance_id":hex(&INSTANCE),"expected_bind_gen":1,"expected_head":{"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}})));
    cas["term"] = 2.into();
    refused(f.send_with(&f.client, later, cas), "claim_expired");
}

#[test]
fn d2_index_receipts_finalize_and_cas_transitive_additions() {
    let f = Fixture::new();
    f.setup();
    let objects = vec![
        f.object(1, ObjectType::Slab),
        f.object(2, ObjectType::PageMap),
        f.object(3, ObjectType::Token),
    ];
    let uploads = f.upload(1, &objects);
    let declare = Request::IndexDeclare {
        index: uploads[1].clone(),
        kind: IndexKind::Leaf,
        count: 1,
        digest: Hex(idset::content_digest(&[[1; 16]])),
    };
    let mut bad = f.request(declare.clone());
    bad["index"]["receipt"] = hex(&[0; 16]).into();
    refused(f.send(bad), "receipt_invalid");
    ok(f.send(f.request(declare)));
    let mut chunk = f.request(Request::IndexChunk {
        index_id: Hex([2; 16]),
        chunk: 0,
        members: vec![Hex([1; 16])],
        receipts: vec![],
    });
    refused(f.send(chunk.clone()), "addition_without_claim");
    let mut bad_member = uploads[0].clone();
    bad_member.receipt = Hex([0; 16]);
    chunk["receipts"] = serde_json::to_value(vec![bad_member]).unwrap();
    refused(f.send(chunk.clone()), "receipt_invalid");
    chunk["receipts"] = serde_json::to_value(vec![uploads[0].clone()]).unwrap();
    ok(f.send(chunk.clone()));
    let repeated = f.send(chunk.clone());
    assert_eq!(repeated.row_counters().unwrap().rows_written, 0);
    ok(repeated);
    chunk["members"] = json!([]);
    chunk["receipts"] = json!([]);
    refused(f.send(chunk), "invalid_input");
    let finalize = f.request(Request::IndexFinalize {
        index_id: Hex([2; 16]),
    });
    ok(f.send(finalize.clone()));
    let repeated = f.send(finalize);
    assert_eq!(repeated.row_counters().unwrap().rows_written, 0);
    ok(repeated);
    assert_eq!(f.read()["container"]["head"]["seq"], 0);
    let mut cas = f.cas(
        &uploads[2],
        objects[2].0.wire_b3,
        vec![[2; 16]],
        vec![uploads[1].clone()],
    );
    cas["closure_digest"] = hex(&idset::content_digest(&[[1; 16], [2; 16], [3; 16]])).into();
    refused(f.send(cas.clone()), "addition_without_claim");
    cas["receipts"] = serde_json::to_value(vec![uploads[0].clone(), uploads[1].clone()]).unwrap();
    ok(f.send(cas));
    refused(
        f.send(f.request(Request::IndexDeclare {
            index: uploads[0].clone(),
            kind: IndexKind::Leaf,
            count: 0,
            digest: Hex(idset::content_digest(&[])),
        })),
        "addition_without_claim",
    );
}

#[test]
fn f2_lost_index_declare_reply_replays_without_writes_and_folds() {
    let f = Fixture::new();
    f.setup();
    let objects = vec![
        f.object(1, ObjectType::Slab),
        f.object(2, ObjectType::PageMap),
        f.object(3, ObjectType::Token),
    ];
    let uploads = f.upload(1, &objects);
    let claim_replay =
        ok(f.send(f.claim(1, objects.iter().map(|(claim, _)| claim.clone()).collect())));
    assert_eq!(
        claim_replay["expires_at"],
        json!((f.now + 15 * 60 * 1000).to_string())
    );
    let declare = f.request(Request::IndexDeclare {
        index: uploads[1].clone(),
        kind: IndexKind::Leaf,
        count: 1,
        digest: Hex(idset::content_digest(&[[1; 16]])),
    });
    // Ignore the first response, as a client disconnected after admission does.
    drop(f.send(declare.clone()));
    let replay = f.send(declare);
    assert_eq!(replay.row_counters().unwrap().rows_written, 0);
    ok(replay);
    ok(f.send(f.request(Request::IndexChunk {
        index_id: Hex([2; 16]),
        chunk: 0,
        members: vec![Hex([1; 16])],
        receipts: vec![uploads[0].clone()],
    })));
    ok(f.send(f.request(Request::IndexFinalize {
        index_id: Hex([2; 16]),
    })));
    let mut cas = f.cas(
        &uploads[2],
        objects[2].0.wire_b3,
        vec![[2; 16]],
        uploads[..2].to_vec(),
    );
    cas["closure_digest"] = json!(hex(&idset::content_digest(&[[1; 16], [2; 16], [3; 16]])));
    ok(f.send(cas));
    assert_eq!(f.read()["container"]["head"]["seq"], 1);
}

#[test]
fn f2_index_declare_mismatched_or_finalized_replays_are_refused() {
    let f = Fixture::new();
    f.setup();
    let objects = vec![f.object(1, ObjectType::PageMap)];
    let uploads = f.upload(1, &objects);
    let declare = f.request(Request::IndexDeclare {
        index: uploads[0].clone(),
        kind: IndexKind::Leaf,
        count: 0,
        digest: Hex(idset::content_digest(&[])),
    });
    ok(f.send(declare.clone()));
    ok(f.send(declare.clone()));
    for (field, value) in [
        ("kind", json!("super")),
        ("count", json!(1)),
        ("digest", json!(hex(&[9; 16]))),
    ] {
        let mut bad = declare.clone();
        bad[field] = value;
        refused(f.send(bad), "invalid_input");
    }
    let mut bad = declare.clone();
    bad["term"] = json!(2);
    assert_ne!(f.send(bad).status, 200);
    ok(f.send(f.request(Request::IndexFinalize {
        index_id: Hex([1; 16]),
    })));
    refused(f.send(declare), "invalid_input");
}

#[test]
fn d2_index_rejects_unfinalized_super_member_and_wrong_count_digest() {
    let f = Fixture::new();
    f.setup();
    let objects = vec![
        f.object(1, ObjectType::Slab),
        f.object(2, ObjectType::PageMap),
        f.object(3, ObjectType::PageMap),
    ];
    let uploads = f.upload(1, &objects);
    for (i, kind) in [(1, IndexKind::Leaf), (2, IndexKind::Super)] {
        ok(f.send(f.request(Request::IndexDeclare {
            index: uploads[i].clone(),
            kind,
            count: 1,
            digest: Hex(idset::content_digest(&[[1; 16]])),
        })));
    }
    refused(
        f.send(f.request(Request::IndexChunk {
            index_id: Hex([3; 16]),
            chunk: 0,
            members: vec![Hex([2; 16])],
            receipts: vec![uploads[1].clone()],
        })),
        "invalid_input",
    );
    refused(
        f.send(f.request(Request::IndexFinalize {
            index_id: Hex([2; 16]),
        })),
        "set_digest_mismatch",
    );
    ok(f.send(f.request(Request::IndexChunk {
        index_id: Hex([2; 16]),
        chunk: 0,
        members: vec![Hex([1; 16])],
        receipts: vec![uploads[0].clone()],
    })));
    ok(f.send(f.request(Request::IndexFinalize {
        index_id: Hex([2; 16]),
    })));
    let mut cas = f.cas(
        &uploads[0],
        objects[0].0.wire_b3,
        vec![[3; 16]],
        vec![uploads[2].clone()],
    );
    cas["closure_digest"] = hex(&idset::content_digest(&[[1; 16], [3; 16]])).into();
    refused(f.send(cas), "set_corrupt");
}

#[test]
fn d2_handoff_takeover_binds_receiver_and_fences_sender() {
    let mut f = Fixture::new();
    f.setup();
    let (cas, _) = f.first();
    ok(f.send(cas.clone()));
    let receiver = device_pseudonym(
        &SigningKey::from_bytes(&[0xe4; 32])
            .verifying_key()
            .to_bytes(),
    );
    ok(f.send_with(
        &f.second,
        f.now,
        json!({"operation":"v3.device_lease","instance_id":hex(&[0x55;16])}),
    ));
    ok(f.send(f.request(Request::Handoff {
        receiver: Hex(receiver),
        cut_id: Hex([7; 16]),
        expected_seq: 1,
        expected_bind_gen: 1,
    })));
    refused(f.send(cas.clone()), "container_handed_off");
    let mut takeover = f.request(Request::Takeover {
        cut_id: Hex([7; 16]),
        expected_seq: 1,
        expected_bind_gen: 1,
    });
    takeover["instance_id"] = hex(&[0x55; 16]).into();
    ok(f.send_with(&f.second, f.now, takeover));
    let read = f.read();
    assert_eq!(read["container"]["holder_device"], hex(&receiver));
    assert_eq!(read["container"]["bind_gen"], 2);
    refused(f.send(cas.clone()), "taken_over");
    f.assert_handoff_cleared();
    ok(f.send(json!({"operation":"v3.container_take","session_ref":hex(&SESSION),"term":1,"instance_id":hex(&INSTANCE),"expected_seq":1,"expected_bind_gen":2,"force":true})));
    assert_eq!(f.read()["container"]["holder_device"], hex(&f.device));
    refused(f.send(cas), "head_conflict");
}

#[test]
fn handoff_metadata_is_cleared_by_container_take() {
    let mut f = Fixture::new();
    f.setup();
    let receiver = device_pseudonym(
        &SigningKey::from_bytes(&[0xe4; 32])
            .verifying_key()
            .to_bytes(),
    );
    ok(f.send(f.request(Request::Handoff {
        receiver: Hex(receiver),
        cut_id: Hex([7; 16]),
        expected_seq: 0,
        expected_bind_gen: 1,
    })));
    assert_eq!(f.read()["container"]["cut_id"], hex(&[7; 16]));
    ok(f.send_with(
        &f.second,
        f.now,
        json!({"operation":"v3.device_lease","instance_id":hex(&INSTANCE)}),
    ));
    ok(f.send_with(&f.second, f.now, json!({"operation":"v3.container_take","session_ref":hex(&SESSION),"term":1,"instance_id":hex(&INSTANCE),"expected_seq":0,"expected_bind_gen":1,"force":false})));
    f.assert_handoff_cleared();
}

#[test]
fn handoff_metadata_on_legacy_row_does_not_remap_taken_over_and_is_cleared_by_holder_cas() {
    let mut f = Fixture::new();
    f.setup();
    let (cas, _) = f.first();
    let sender = device_pseudonym(
        &SigningKey::from_bytes(&[0xe4; 32])
            .verifying_key()
            .to_bytes(),
    );
    edit_worker_rows(&mut f, |db| {
        db.execute(
            "INSERT INTO v3_session_headers(session_ref,payload) VALUES (?1,?2)",
            rusqlite::params![
                SESSION.as_slice(),
                serde_json::to_vec(&json!({
                    "interval": [], "archives": [], "last_fold": false,
                    "cut_id": hex(&[7; 16]), "sender": hex(&sender)
                }))
                .unwrap()
            ],
        )
        .unwrap();
    });
    ok(f.send_with(
        &f.second,
        f.now,
        json!({"operation":"v3.device_lease","instance_id":hex(&INSTANCE)}),
    ));
    let response = f.send_with(&f.second, f.now, cas.clone());
    let legacy_refusal = response.json().unwrap();
    ok(f.send(cas));
    let stored = edit_worker_rows(&mut f, |db| {
        db.query_row(
            "SELECT payload FROM v3_session_headers WHERE session_ref=?1",
            [SESSION.as_slice()],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .unwrap()
    });
    let headers: Value = serde_json::from_slice(&stored).unwrap();
    assert_eq!(
        (
            response.status,
            legacy_refusal["code"].as_str(),
            headers["cut_id"].as_str(),
            headers["sender"].as_str()
        ),
        (409, Some("taken_over"), None, None),
    );
}

#[test]
fn s17_cas_with_stale_signed_account_generation_is_retryable() {
    let f = Fixture::new();
    f.setup();
    let (mut cas, _) = f.first();
    let Header(header) = serde_json::from_value(cas["header"].clone()).unwrap();
    let mut body = header.body;
    body.account_generation = 0;
    let stale = Header(AncestryHeader::sign(body, header.token_blob_b3, None, &f.key).unwrap());
    let current = cas["header"].clone();
    cas["header"] = serde_json::to_value(stale).unwrap();
    let response = f.send(cas.clone());
    assert_eq!(response.status, 409, "{}", response.text());
    refused(response, "stale_account_generation");
    assert_eq!(f.read()["container"]["head"]["seq"], 0);
    cas["header"] = current;
    ok(f.send(cas));
}

#[test]
fn cas_wrong_predecessor_and_header_interval_overflow_are_invalid_input() {
    let mut f = Fixture::new();
    f.setup();
    let (cas, _) = f.first();
    let Header(header) = serde_json::from_value(cas["header"].clone()).unwrap();
    let mut body = header.body;
    body.predecessor_header_hash = [7; 32];
    let wrong = Header(AncestryHeader::sign(body, header.token_blob_b3, None, &f.key).unwrap());
    let mut malformed = cas.clone();
    malformed["header"] = serde_json::to_value(wrong).unwrap();
    let response = f.send(malformed);
    assert_eq!(response.status, 400);
    refused(response, "invalid_input");

    // Saturate the stored interval without changing the candidate's expected
    // head, so the request reaches the interval check rather than head conflict.
    let full = vec![cas["header"].clone(); engram_core::cloud::token::HEADER_INTERVAL_LIMIT];
    edit_worker_rows(&mut f, |db| {
        db.execute(
            "INSERT INTO v3_session_headers(session_ref,payload) VALUES (?1,?2)",
            rusqlite::params![
                SESSION.as_slice(),
                serde_json::to_vec(&json!({
                    "interval": full, "archives": [], "last_fold": false,
                    "cut_id": null, "sender": null
                }))
                .unwrap()
            ],
        )
        .unwrap();
    });
    let response = f.send(cas);
    assert_eq!(response.status, 400);
    refused(response, "invalid_input");
    assert_eq!(f.read()["container"]["head"]["seq"], 0);
}

#[test]
fn d2_nonempty_bind_release_take_each_write_one_row() {
    let f = Fixture::new();
    f.setup();
    let (cas, _) = f.first();
    ok(f.send(cas));
    let head = f.read()["container"]["head"].clone();
    let release = f.send(json!({"operation":"v3.container_release","session_ref":hex(&SESSION),"term":1,"instance_id":hex(&INSTANCE),"expected_seq":1,"expected_bind_gen":1}));
    assert_eq!(release.row_counters().unwrap().rows_written, 1);
    ok(release);
    let bind = f.send(json!({"operation":"v3.container_bind","session_ref":hex(&SESSION),"term":1,"instance_id":hex(&INSTANCE),"expected_head":head,"expected_bind_gen":2}));
    assert_eq!(bind.row_counters().unwrap().rows_written, 1);
    ok(bind);
    let take = f.send(json!({"operation":"v3.container_take","session_ref":hex(&SESSION),"term":1,"instance_id":hex(&INSTANCE),"expected_seq":1,"expected_bind_gen":3,"force":true}));
    assert_eq!(take.row_counters().unwrap().rows_written, 1);
    ok(take);
    assert_eq!(f.read()["container"]["set"], json!([hex(&[1; 16])]));
}

#[test]
fn first_session_claim_works_after_cold_session_schema_activation() {
    let mut f = Fixture::new();
    f.setup();
    f.harness
        .with_worker_stopped(|root| {
            let (db, _) = engram_worker_harness::open_account_do(root, ACCOUNT)?;
            db.execute_batch(
                "DROP TABLE v3_session_headers;
                 DROP TABLE v3_session_indexes;
                 DROP TABLE v3_session_index_chunks;",
            )
            .unwrap();
            Ok(())
        })
        .unwrap();
    let reply = ok(f.send(f.claim(1, vec![f.object(1, ObjectType::Slab).0])));
    assert!(matches!(
        serde_json::from_value::<Reply>(reply).unwrap(),
        Reply::Claimed { .. }
    ));
    assert_eq!(
        f.harness
            .account_rows(
                ACCOUNT,
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN
                 ('v3_session_headers','v3_session_indexes','v3_session_index_chunks') ORDER BY name",
            )
            .unwrap(),
        [
            [Some("v3_session_headers".into())],
            [Some("v3_session_index_chunks".into())],
            [Some("v3_session_indexes".into())],
        ]
    );
}

#[test]
fn claim_admission_session_cap_counts_resolving_until_settlement() {
    let mut f = Fixture::new();
    f.setup();
    let claim = |f: &Fixture, key, id| f.send(f.claim(key, vec![f.object(id, ObjectType::Slab).0]));
    // One batch fills a resolution page, leaving the other 63 still active.
    let first_request = f.claim(
        1,
        (100..200)
            .map(|id| f.object(id, ObjectType::Slab).0)
            .collect(),
    );
    let first = ok(f.send(first_request.clone()));
    let overlap = claim(&f, 2, 100);
    assert_eq!(overlap.status, 409, "{}", overlap.text());
    assert_eq!(overlap.json().unwrap()["code"], "object_exists");
    for id in 2..=64 {
        ok(claim(&f, id, id));
    }
    f.assert_active_directory(64);
    assert_eq!(ok(f.send(first_request)), first);
    let denied = claim(&f, 65, 65);
    assert_eq!(denied.status, 409, "{}", denied.text());
    assert_eq!(denied.json().unwrap()["code"], "too_many_open_claims");
    let rows = |f: &mut Fixture, sql| f.harness.account_rows(ACCOUNT, sql).unwrap();
    let expiry: u64 = first["expires_at"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        rows(&mut f, "SELECT claim_expiry_high_water FROM v2_registers"),
        [[Some(expiry.to_string())]]
    );
    ok(f.client
        .post_v2_with_header(
            ACCOUNT,
            "test-v3",
            &json!({"operation":"run_alarm","task":"IndexExpiry"}),
            V2Credential::WorkerToken,
            "x-engram-test-now-ms",
            &expiry.to_string(),
        )
        .unwrap());
    assert_eq!(
        rows(
            &mut f,
            "SELECT count(*) FROM v3_claim_batches WHERE state=2"
        ),
        [[Some("64".into())]]
    );
    assert!(rows(&mut f, "SELECT kind FROM v2_tasks WHERE kind=120").is_empty());
    f.assert_active_directory(64);
    refused(claim(&f, 65, 65), "too_many_open_claims");
    ok(f.client
        .post_v2_with_header(
            ACCOUNT,
            "test-v3",
            &json!({"operation":"run_alarm","task":"ResolveAbandoned"}),
            V2Credential::WorkerToken,
            "x-engram-test-now-ms",
            &(expiry + engram_core::cloud::v3::decide::MAX_EDGE_UPLOAD_MS).to_string(),
        )
        .unwrap());
    assert_eq!(
        rows(
            &mut f,
            "SELECT count(*) FROM v3_claim_batches WHERE state=3"
        ),
        [[Some("1".into())]]
    );
    f.assert_active_directory(63);
    refused(claim(&f, 65, 2), "object_exists");
    refused(claim(&f, 65, 100), "object_exists");
    ok(claim(&f, 65, 65));
    f.assert_active_directory(64);
}

#[test]
fn d2_session_claim_expires_to_resolving_by_alarm_alone() {
    let mut f = Fixture::new();
    f.setup();
    ok(f.send(f.claim(1, vec![f.object(1, ObjectType::Slab).0])));
    let tasks = f
        .harness
        .account_rows(ACCOUNT, "SELECT kind FROM v2_tasks WHERE kind=120")
        .unwrap();
    assert_eq!(tasks.len(), 1);
    let before = f
        .harness
        .account_rows(ACCOUNT, "SELECT used_bytes FROM v2_registers WHERE id=1")
        .unwrap();
    ok(f.client
        .post_v2_with_header(
            ACCOUNT,
            "test-v3",
            &json!({"operation":"run_alarm","task":"IndexExpiry"}),
            V2Credential::WorkerToken,
            "x-engram-test-now-ms",
            &(f.now + 900_000).to_string(),
        )
        .unwrap());
    assert_eq!(
        f.harness
            .account_rows(ACCOUNT, "SELECT state FROM v3_claim_batches WHERE domain=1")
            .unwrap(),
        vec![vec![Some("2".into())]]
    );
    assert_eq!(
        f.harness
            .account_rows(ACCOUNT, "SELECT used_bytes FROM v2_registers WHERE id=1")
            .unwrap(),
        before
    );
    assert!(f
        .harness
        .account_rows(ACCOUNT, "SELECT kind FROM v2_tasks WHERE kind=120")
        .unwrap()
        .is_empty());
}

/// Session expiry and abandoned-upload resolution live in different tasks:
/// the session task moves an expired batch to Resolving, and the shared
/// settlement task resolves Resolving batches of every domain. This proves the
/// hand-off between them: expiry arms the settlement task, and resolution then
/// refunds the never-uploaded claim and leaves the batch Resolved.
#[test]
fn session_claim_expiry_arms_shared_resolution_which_refunds_it() {
    let mut f = Fixture::new();
    f.setup();
    let before = f
        .harness
        .account_rows(ACCOUNT, "SELECT used_bytes FROM v2_registers WHERE id=1")
        .unwrap();
    ok(f.send(f.claim(1, vec![f.object(1, ObjectType::Slab).0])));
    let run = |f: &Fixture, task: &str, at: u64| {
        ok(f.client
            .post_v2_with_header(
                ACCOUNT,
                "test-v3",
                &json!({"operation":"run_alarm","task":task}),
                V2Credential::WorkerToken,
                "x-engram-test-now-ms",
                &at.to_string(),
            )
            .unwrap())
    };
    run(&f, "IndexExpiry", f.now + 900_000);
    let armed = f
        .harness
        .account_rows(ACCOUNT, "SELECT deadline FROM v2_tasks WHERE kind=102")
        .unwrap();
    assert_eq!(armed.len(), 1, "expiry must arm the shared resolution task");
    let deadline: u64 = armed[0][0].as_deref().unwrap().parse().unwrap();
    run(&f, "ResolveAbandoned", deadline);
    assert_eq!(
        f.harness
            .account_rows(ACCOUNT, "SELECT state FROM v3_claim_batches WHERE domain=1")
            .unwrap(),
        vec![vec![Some("3".into())]]
    );
    assert_eq!(
        f.harness
            .account_rows(ACCOUNT, "SELECT used_bytes FROM v2_registers WHERE id=1")
            .unwrap(),
        before,
        "a session claim that never uploaded is refunded"
    );
}

#[test]
fn d2_second_delta_cas_reuses_named_members_and_only_keeps_new_set_version() {
    let mut f = Fixture::new();
    f.setup();
    let (mut cas, _) = f.first();
    ok(f.send(cas.clone()));
    let object = f.object(3, ObjectType::Token);
    let upload = f.upload(2, std::slice::from_ref(&object));
    let old: Header = serde_json::from_value(cas["header"].clone()).unwrap();
    let mut body = old.0.body.clone();
    body.token_seq = 2;
    body.predecessor_header_hash = old.0.hash().unwrap();
    body.predecessor_token_hash = [0x77; 32];
    let header = Header(AncestryHeader::sign(body, object.0.wire_b3, None, &f.key).unwrap());
    cas["header"] = serde_json::to_value(header).unwrap();
    cas["token"] = serde_json::to_value(&upload[0]).unwrap();
    cas["expected_seq"] = 1.into();
    cas["seq"] = 2.into();
    cas["receipts"] = json!([]);
    cas["set"] = json!({"delta":{"added":[],"removed":[]}});
    cas["closure_digest"] = hex(&idset::content_digest(&[[1; 16], [3; 16]])).into();
    let reply = ok(f.send(cas));
    assert_eq!(reply["bind_gen"], 1);
    let read = f.read();
    assert_eq!(read["container"]["set_version"], 2);
    assert_eq!(
        read["container"]["header_interval"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    for version in 0..=2 {
        let owner = engram_core::cloud::v3::idset::OwnerKey::container(SESSION, version);
        let rows = f
            .harness
            .account_rows(
                ACCOUNT,
                &format!(
                    "SELECT chunk FROM v3_set_chunks WHERE owner_key=x'{}'",
                    hex(&owner.encode())
                ),
            )
            .unwrap();
        assert_eq!(rows.len(), usize::from(version == 2));
    }
}

#[test]
fn d2_fold_read_returns_interval_cumulative_archives_and_fold_flag() {
    use engram_core::cloud::{
        token::{FoldMarker, ObjRef},
        v3::session::Fold,
    };
    let f = Fixture::new();
    f.setup();
    let objects = vec![
        f.object(1, ObjectType::Slab),
        f.object(2, ObjectType::Token),
        f.object(3, ObjectType::TokenHeaderArchive),
    ];
    let uploads = f.upload(1, &objects);
    let mut cas = f.cas(
        &uploads[1],
        objects[1].0.wire_b3,
        vec![[1; 16], [3; 16]],
        vec![uploads[0].clone(), uploads[2].clone()],
    );
    let archive = ObjRef {
        object_id: [3; 16],
        digest: [0; 32],
        encoding_id: 0,
        key_epoch: 0,
        raw_len: 32,
        wire_len: objects[2].0.wire_len,
        wire_b3: objects[2].0.wire_b3,
    };
    let marker = FoldMarker::new(archive.clone(), vec![archive]).unwrap();
    let old: Header = serde_json::from_value(cas["header"].clone()).unwrap();
    cas["header"] = serde_json::to_value(Header(
        AncestryHeader::sign(old.0.body, objects[1].0.wire_b3, Some(&marker), &f.key).unwrap(),
    ))
    .unwrap();
    cas["fold_marker"] = serde_json::to_value(Fold(marker)).unwrap();
    ok(f.send(cas));
    let read = f.read();
    assert_eq!(
        read["container"]["cumulative_archive_index"],
        json!([hex(&[3; 16])])
    );
    assert_eq!(read["container"]["last_cas_was_fold"], true);
    assert_eq!(
        read["container"]["header_interval"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn d2_mutations_fence_before_binding_and_renew_on_refusals() {
    let f = Fixture::new();
    let upload = Uploaded {
        object_id: Hex([1; 16]),
        batch_id: Hex([2; 16]),
        receipt: Hex([3; 16]),
    };
    let mut bodies = vec![
        f.claim(1, vec![f.object(1, ObjectType::Slab).0]),
        f.request(Request::IndexDeclare {
            index: upload.clone(),
            kind: IndexKind::Leaf,
            count: 0,
            digest: Hex(idset::content_digest(&[])),
        }),
        f.request(Request::IndexChunk {
            index_id: Hex([1; 16]),
            chunk: 0,
            members: vec![],
            receipts: vec![],
        }),
        f.request(Request::IndexFinalize {
            index_id: Hex([1; 16]),
        }),
        f.request(Request::Handoff {
            receiver: Hex([6; 16]),
            cut_id: Hex([7; 16]),
            expected_seq: 0,
            expected_bind_gen: 1,
        }),
        f.request(Request::Takeover {
            cut_id: Hex([7; 16]),
            expected_seq: 0,
            expected_bind_gen: 1,
        }),
        f.cas(&upload, [0; 32], vec![], vec![]),
    ];
    for body in &bodies {
        refused(f.send(body.clone()), "device_lease_not_active");
    }
    for (i, body) in bodies.iter_mut().enumerate() {
        let base = f.now + i as u64 * 90_000;
        let lease = ok(f.send_with(
            &f.client,
            base,
            json!({"operation":"v3.device_lease","instance_id":hex(&INSTANCE)}),
        ));
        body["term"] = if i == 6 {
            lease["term"].clone()
        } else {
            lease["term"].as_u64().unwrap().to_string().into()
        };
        refused(
            f.send_with(&f.client, base + 20_001, body.clone()),
            "container_not_bound",
        );
        let renewed = ok(f.send_with(
            &f.client,
            base + 60_000,
            json!({"operation":"v3.device_lease","instance_id":hex(&INSTANCE)}),
        ));
        assert_eq!(renewed["term"], lease["term"], "{}", body["operation"]);
    }
}

#[test]
fn d2_new_plan_keeps_signed_cut_manifest_and_abort_first_write_wins() {
    use engram_core::{
        agent_sync::{
            self, CommonHeader, CutBody, CutKind, CutRequest, Header as CutHeader, KeyId,
        },
        cut::{items_digest, CutItem},
    };
    let f = Fixture::new();
    f.setup();
    let request = |id: u8, kind: CutKind, end: u64| {
        let items = if kind == CutKind::Manifest {
            vec![CutItem {
                session_ref: SESSION,
                stream: "reserved:broca".into(),
                end_offset: end,
                digest: [9; 32],
            }]
        } else {
            vec![]
        };
        CutRequest {
            digest: if kind == CutKind::Manifest {
                items_digest(&items).unwrap()
            } else {
                [0; 32]
            },
            envelope: agent_sync::seal_cut(
                CutHeader::Cut {
                    common: CommonHeader {
                        envelope_version: 1,
                        account_id: ACCOUNT,
                        signer: f.key.verifying_key().to_bytes(),
                        control_head: f.head,
                        control_seq: 1,
                        key_id: KeyId { epoch: 0 },
                        nonce: [id; 24],
                    },
                    cut_id: [id; 16],
                    kind,
                },
                &CutBody {
                    author: f.device,
                    items,
                },
                &[5; 32],
                &f.key,
            )
            .unwrap(),
        }
    };
    let http = engram_worker_harness::local_http_client().build().unwrap();
    let base = format!("{}/a/{}/cut", f.harness.base_url(), hex(&ACCOUNT));
    let put = |id: u8, request: &CutRequest| {
        let r = http
            .put(format!("{base}/{}", hex(&[id; 16])))
            .bearer_auth(f.client.worker_token().unwrap())
            .body(request.encode())
            .send()
            .unwrap();
        let status = r.status().as_u16();
        let body: Value = serde_json::from_str(&r.text().unwrap()).unwrap();
        (status, body)
    };
    let manifest = request(10, CutKind::Manifest, 20);
    assert_eq!(
        put(10, &manifest),
        (
            200,
            json!({"kind":"manifest","digest":hex(&manifest.digest),"replayed":false})
        )
    );
    assert_eq!(
        put(10, &manifest),
        (
            200,
            json!({"kind":"manifest","digest":hex(&manifest.digest),"replayed":true})
        )
    );
    assert_eq!(
        put(10, &request(10, CutKind::Manifest, 21)),
        (
            409,
            json!({"error":"id_reused","kind":"manifest","digest":hex(&manifest.digest)})
        )
    );
    assert_eq!(
        put(10, &request(10, CutKind::Abort, 0)),
        (
            409,
            json!({"error":"id_reused","kind":"manifest","digest":hex(&manifest.digest)})
        )
    );
    let stored = ok(f
        .client
        .get_v2(
            ACCOUNT,
            &format!("cut/{}", hex(&[10; 16])),
            V2Credential::WorkerToken,
        )
        .unwrap());
    assert_eq!(stored["envelope"], hex(&manifest.envelope.encode()));
    let abort = request(11, CutKind::Abort, 0);
    assert_eq!(
        put(11, &abort),
        (200, json!({"kind":"abort","replayed":false}))
    );
    assert_eq!(
        put(11, &abort),
        (200, json!({"kind":"abort","replayed":true}))
    );
    assert_eq!(
        put(11, &request(11, CutKind::Manifest, 20)),
        (409, json!({"error":"id_reused","kind":"abort"}))
    );
    let read = f
        .client
        .get_v2(
            ACCOUNT,
            &format!("cut/{}", hex(&[11; 16])),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(read.status, 404);
    assert_eq!(read.json().unwrap(), json!({"error":"not_found"}));
}

#[test]
fn d2_edge_rejects_removed_cut_keys_like_unknown_v3_operation() {
    let f = Fixture::new();
    let unknown = f.send(json!({"operation":"v3.unknown_operation"}));
    assert!(!(200..300).contains(&unknown.status));
    let expected = (unknown.status, unknown.body);
    for operation in [
        "v3.cut.seal",
        "v3.cut.accept",
        "v3.cut.abort",
        "v3.cut.release",
    ] {
        let response = f.send(json!({"operation":operation}));
        assert_eq!((response.status, response.body), expected, "{operation}");
    }
}

fn edit_worker_rows<T>(f: &mut Fixture, edit: impl FnOnce(&rusqlite::Connection) -> T) -> T {
    f.harness
        .with_worker_stopped(|root| {
            let (connection, _) = engram_worker_harness::open_account_do(root, ACCOUNT)?;
            Ok(edit(&connection))
        })
        .unwrap()
}

// The claims column is the authoritative Batch record; the other columns are
// query indexes. Keep both representations in sync when seeding refusals.
// Small fixtures use an inline version-1 session record and client key [1; 16].
fn claim_batch_fixture(
    owner: [u8; 16],
    device: [u8; 16],
    expires: u64,
    objects: &[(PublishClaim, Vec<u8>)],
    states: &[u8],
    state: u8,
    batch_id: [u8; 16],
) -> Vec<u8> {
    let mut bytes = vec![0, 1, 1];
    bytes.extend(owner);
    bytes.push(1);
    bytes.extend([1; 16]);
    bytes.extend(batch_id);
    bytes.extend(device);
    bytes.extend(expires.to_le_bytes());
    bytes.extend((objects.len() as u64).to_le_bytes());
    for (claim, _) in objects {
        bytes.extend(claim.object_id);
        bytes.push(claim.object_type);
        bytes.extend(claim.wire_len.to_le_bytes());
        bytes.extend(claim.wire_b3);
    }
    bytes.extend((states.len() as u64).to_le_bytes());
    bytes.extend(states);
    bytes.push(state);
    bytes.extend(0u64.to_le_bytes());
    bytes
}

#[test]
fn d2_worker_claim_state_refusals_and_current_closure_index_admission() {
    let mut f = Fixture::new();
    f.setup();
    let objects = vec![
        f.object(1, ObjectType::Slab),
        f.object(2, ObjectType::PageMap),
        f.object(3, ObjectType::Token),
    ];
    let uploads = f.upload(1, &objects);
    let cas = f.cas(
        &uploads[2],
        objects[2].0.wire_b3,
        vec![[1; 16]],
        vec![uploads[0].clone()],
    );
    let declare = f.request(Request::IndexDeclare {
        index: uploads[1].clone(),
        kind: IndexKind::Leaf,
        count: 1,
        digest: Hex(idset::content_digest(&[[1; 16]])),
    });
    let batch_id = uploads[0].batch_id.0;
    let (original, original_claims): (Vec<u8>, Vec<u8>) = edit_worker_rows(&mut f, |c| {
        c.query_row(
            "SELECT states,claims FROM v3_claim_batches WHERE batch_id=?",
            [batch_id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    });
    let pending = original.len() - 3;
    assert_eq!(&original[pending..], &[0, 0, 0]);
    for variant in 0..5 {
        let owner = if variant == 0 { [0x77; 16] } else { SESSION };
        let device = if variant == 1 { [0x78; 16] } else { f.device };
        let state = if variant == 2 { 2 } else { 0 };
        let expires = if variant == 4 { f.now } else { f.now + 900_000 };
        let mut states = original.clone();
        if variant == 3 {
            states[pending] = 1;
            states[pending + 1] = 1;
        }
        let claims = claim_batch_fixture(
            owner,
            device,
            expires,
            &objects,
            &states[pending..],
            state,
            batch_id,
        );
        edit_worker_rows(&mut f, |c| {
            assert_eq!(c.execute("UPDATE v3_claim_batches SET owner=?,device=?,state=?,expires_at=?,states=?,claims=? WHERE batch_id=?",rusqlite::params![owner.as_slice(),device.as_slice(),state,i64::try_from(expires).unwrap(),states,claims,batch_id.as_slice()]).unwrap(),1);
        });
        let code = if variant == 4 {
            "claim_expired"
        } else {
            "addition_without_claim"
        };
        refused(f.send(cas.clone()), code);
        refused(f.send(declare.clone()), code);
        assert_eq!(f.read()["container"]["head"]["seq"], 0);
    }
    let device = f.device;
    let expires = f.now + 900_000;
    edit_worker_rows(&mut f, |c| {
        c.execute("UPDATE v3_claim_batches SET owner=?,device=?,state=0,expires_at=?,states=?,claims=? WHERE batch_id=?",rusqlite::params![SESSION.as_slice(),device.as_slice(),i64::try_from(expires).unwrap(),original,original_claims,batch_id.as_slice()]).unwrap();
    });
    ok(f.send(declare));
    ok(f.send(f.request(Request::IndexChunk {
        index_id: Hex([2; 16]),
        chunk: 0,
        members: vec![Hex([1; 16])],
        receipts: vec![uploads[0].clone()],
    })));
    for variant in 0..3 {
        let state = if variant == 0 { 2 } else { 0 };
        let expiry = if variant == 2 { f.now } else { f.now + 900_000 };
        let mut states = original.clone();
        if variant == 1 {
            states[pending] = 1;
        }
        let claims = claim_batch_fixture(
            SESSION,
            device,
            expiry,
            &objects,
            &states[pending..],
            state,
            batch_id,
        );
        edit_worker_rows(&mut f, |c| {
            c.execute(
                "UPDATE v3_claim_batches SET state=?,expires_at=?,states=?,claims=? WHERE batch_id=?",
                rusqlite::params![state, i64::try_from(expiry).unwrap(), states,claims, batch_id.as_slice()],
            )
            .unwrap();
        });
        refused(
            f.send(f.request(Request::IndexFinalize {
                index_id: Hex([2; 16]),
            })),
            if variant == 2 {
                "claim_expired"
            } else {
                "addition_without_claim"
            },
        );
    }
    edit_worker_rows(&mut f, |c| {
        c.execute(
            "UPDATE v3_claim_batches SET state=0,expires_at=?,states=?,claims=? WHERE batch_id=?",
            rusqlite::params![
                i64::try_from(expires).unwrap(),
                original,
                original_claims,
                batch_id.as_slice()
            ],
        )
        .unwrap();
    });
    ok(f.send(f.request(Request::IndexFinalize {
        index_id: Hex([2; 16]),
    })));
    ok(f.send(cas));
    let next = f.upload(2, &[f.object(4, ObjectType::PageMap)]);
    ok(f.send(f.request(Request::IndexDeclare {
        index: next[0].clone(),
        kind: IndexKind::Leaf,
        count: 1,
        digest: Hex(idset::content_digest(&[[1; 16]])),
    })));
    ok(f.send(f.request(Request::IndexChunk {
        index_id: Hex([4; 16]),
        chunk: 0,
        members: vec![Hex([1; 16])],
        receipts: vec![],
    })));
    ok(f.send(f.request(Request::IndexFinalize {
        index_id: Hex([4; 16]),
    })));
    assert_eq!(f.read()["container"]["head"]["seq"], 1);
    assert_eq!(
        f.harness
            .account_rows(ACCOUNT, "SELECT event_seq FROM v2_registers WHERE id=1")
            .unwrap(),
        vec![vec![Some("1".into())]]
    );
}

// Small deletion fixtures use the inline storage tag and record version, then
// one Candidate (object, length, upload/first-seen times, and two flags). The
// final bytes are deletion state, decremented=false and deleted_at=None.
fn deletion_fixture(object: [u8; 16], wire_len: u64, state: u8) -> Vec<u8> {
    let mut bytes = vec![0, 1];
    bytes.extend([0x91; 16]);
    bytes.extend(1u64.to_le_bytes());
    bytes.extend(object);
    bytes.extend(wire_len.to_le_bytes());
    bytes.extend([0; 16]);
    bytes.extend([0, 0, state, 0, 0]);
    bytes
}

#[test]
fn d2_worker_deletion_batches_fence_claim_cas_and_index_finalize() {
    let mut f = Fixture::new();
    f.setup();
    let (cas, uploads) = f.first();
    let index = f.upload(2, &[f.object(3, ObjectType::PageMap)]);
    ok(f.send(f.request(Request::IndexDeclare {
        index: index[0].clone(),
        kind: IndexKind::Leaf,
        count: 1,
        digest: Hex(idset::content_digest(&[[1; 16]])),
    })));
    ok(f.send(f.request(Request::IndexChunk {
        index_id: Hex([3; 16]),
        chunk: 0,
        members: vec![Hex([1; 16])],
        receipts: vec![uploads[0].clone()],
    })));
    for state in [0, 1] {
        let wire_len = f.object(1, ObjectType::Slab).0.wire_len;
        let payload = deletion_fixture([1; 16], wire_len, state);
        edit_worker_rows(&mut f, |c| {
            c.execute("INSERT INTO v3_deletion_batches(epoch,seq,batch_id,state,members,bytes,decremented) VALUES(?,0,?,?,?,?,0) ON CONFLICT(epoch,seq) DO UPDATE SET state=excluded.state,members=excluded.members",rusqlite::params![[0x91u8;16].as_slice(),[0x91u8;16].as_slice(),state,payload,i64::try_from(wire_len).unwrap()]).unwrap();
        });
        refused(
            f.send(f.claim(3, vec![f.object(1, ObjectType::Slab).0])),
            "object_being_deleted",
        );
        refused(f.send(cas.clone()), "object_being_deleted");
        refused(
            f.send(f.request(Request::IndexFinalize {
                index_id: Hex([3; 16]),
            })),
            "object_being_deleted",
        );
        assert_eq!(f.read()["container"]["head"]["seq"], 0);
    }
    edit_worker_rows(&mut f, |c| {
        c.execute("DELETE FROM v3_deletion_batches", []).unwrap();
    });
    ok(f.send(f.request(Request::IndexFinalize {
        index_id: Hex([3; 16]),
    })));
    ok(f.send(cas));
}

#[test]
fn d2_worker_super_index_refuses_foreign_nested_and_unfinalized_members() {
    let mut f = Fixture::new();
    f.setup();
    let other = [0x79; 16];
    ok(f.send(json!({"operation":"v3.container_bind","session_ref":hex(&other),"term":1,"instance_id":hex(&INSTANCE),"expected_bind_gen":0,"expected_head":{"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}})));
    let foreign = f.upload_for(other, 1, &[f.object(1, ObjectType::PageMap)]);
    let mut declare = f.request(Request::IndexDeclare {
        index: foreign[0].clone(),
        kind: IndexKind::Leaf,
        count: 0,
        digest: Hex(idset::content_digest(&[])),
    });
    declare["session_ref"] = hex(&other).into();
    ok(f.send(declare));
    let mut finalize = f.request(Request::IndexFinalize {
        index_id: Hex([1; 16]),
    });
    finalize["session_ref"] = hex(&other).into();
    ok(f.send(finalize));
    let objects = (2..=6)
        .map(|i| f.object(i, ObjectType::PageMap))
        .collect::<Vec<_>>();
    let uploads = f.upload(1, &objects);
    for (i, kind) in [(0, IndexKind::Super), (1, IndexKind::Leaf)] {
        ok(f.send(f.request(Request::IndexDeclare {
            index: uploads[i].clone(),
            kind,
            count: 0,
            digest: Hex(idset::content_digest(&[])),
        })));
    }
    ok(f.send(f.request(Request::IndexFinalize {
        index_id: Hex([2; 16]),
    })));
    for child in 1..=3u8 {
        let parent = [child + 3; 16];
        ok(f.send(f.request(Request::IndexDeclare {
            index: uploads[usize::from(child) + 1].clone(),
            kind: IndexKind::Super,
            count: 1,
            digest: Hex(idset::content_digest(&[[child; 16]])),
        })));
        refused(
            f.send(f.request(Request::IndexChunk {
                index_id: Hex(parent),
                chunk: 0,
                members: vec![Hex([child; 16])],
                receipts: vec![],
            })),
            "invalid_input",
        );
        // Finalize must recheck staged members, not trust an earlier chunk's
        // admission. Seed the valid chunk shape while the Worker is stopped.
        let payload =
            serde_json::to_vec(&json!({"members":[hex(&[child;16])],"receipts":[]})).unwrap();
        edit_worker_rows(&mut f, |c| {
            c.execute(
                "INSERT INTO v3_session_index_chunks(index_id,chunk,payload) VALUES(?,0,?)",
                rusqlite::params![parent.as_slice(), payload],
            )
            .unwrap();
        });
        refused(
            f.send(f.request(Request::IndexFinalize {
                index_id: Hex(parent),
            })),
            "invalid_input",
        );
    }
    assert_eq!(f.read()["container"]["head"]["seq"], 0);
}

#[test]
fn d2_worker_unfinished_index_expires_at_twenty_four_hours_by_alarm() {
    let mut f = Fixture::new();
    f.setup();
    let uploads = f.upload(1, &[f.object(1, ObjectType::PageMap)]);
    ok(f.send(f.request(Request::IndexDeclare {
        index: uploads[0].clone(),
        kind: IndexKind::Leaf,
        count: 0,
        digest: Hex(idset::content_digest(&[])),
    })));
    assert_eq!(
        f.harness
            .account_rows(ACCOUNT, "SELECT kind FROM v2_tasks WHERE kind=121")
            .unwrap()
            .len(),
        1
    );
    let day = 24 * 60 * 60 * 1000;
    for (offset, remaining) in [(day - 1, 1), (day, 0)] {
        ok(f.client
            .post_v2_with_header(
                ACCOUNT,
                "test-v3",
                &json!({"operation":"run_alarm","task":"IndexExpiry"}),
                V2Credential::WorkerToken,
                "x-engram-test-now-ms",
                &(f.now + offset).to_string(),
            )
            .unwrap());
        assert_eq!(
            f.harness
                .account_rows(ACCOUNT, "SELECT index_id FROM v3_session_indexes")
                .unwrap()
                .len(),
            remaining
        );
        assert_eq!(
            f.harness
                .account_rows(ACCOUNT, "SELECT index_id FROM v3_index_sets")
                .unwrap()
                .len(),
            remaining
        );
    }
    assert!(f
        .harness
        .account_rows(ACCOUNT, "SELECT kind FROM v2_tasks WHERE kind=121")
        .unwrap()
        .is_empty());
    let now = f.now + day;
    let lease = ok(f.send_with(
        &f.client,
        now,
        json!({"operation":"v3.device_lease","instance_id":hex(&INSTANCE)}),
    ));
    let term = lease["term"].as_u64().unwrap();
    ok(f.send_with(&f.client, now, json!({"operation":"v3.container_bind","session_ref":hex(&SESSION),"term":term,"instance_id":hex(&INSTANCE),"expected_bind_gen":1,"expected_head":{"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}})));
    for request in [
        Request::IndexChunk {
            index_id: uploads[0].object_id,
            chunk: 0,
            members: vec![],
            receipts: vec![],
        },
        Request::IndexFinalize {
            index_id: uploads[0].object_id,
        },
    ] {
        let mut body = f.request(request);
        body["term"] = term.to_string().into();
        let response = f.send_with(&f.client, now, body);
        assert_eq!(response.status, 409, "{}", response.text());
        refused(response, "index_expired");
    }
}
