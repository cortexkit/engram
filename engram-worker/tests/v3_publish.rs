//! Publication tests use the production edge, account SQL and R2 through workerd.
use ed25519_dalek::SigningKey;
use engram_core::{
    client_ops::PublishClaim,
    cloud::v3::{
        claim::{ClaimHeader, CLAIM_HEADER},
        publication::{self, Counts, Declaration, Entry, Page, Upload},
        publish_wire::{Begin, Envelope, Reply, Request, Source, Stored},
        session::Hex,
    },
    envelope::{self, Encoding, ObjectContext, ObjectType},
};
use engram_worker_harness::{self as runtime, V2Credential, WorkerClient, WorkerHarness};
use reqwest::blocking::Response;
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "v3_publish/backup_source.rs"]
mod backup_source;
#[path = "v3_publish/object_cap.rs"]
mod object_cap;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
fn hex(bytes: &[u8]) -> String {
    runtime::hex(bytes)
}

#[test]
fn claim_above_type_limit_leaves_reservation_and_batch_unchanged() {
    let bytes = envelope::wire_cap(ObjectType::Chunk) + 1;
    let mut account = Account::with_quota(bytes + 1024);
    account.reserve(1, bytes, vec![]);
    let response = account.post(Request::ClaimBatch {
        pub_id: Hex([1; 16]),
        batch_seq: 1,
        claims: vec![PublishClaim {
            object_id: [2; 16],
            object_type: ObjectType::Chunk as u8,
            wire_len: bytes,
            wire_b3: [0; 32],
        }],
    });
    let status = response.status();
    let body: serde_json::Value = serde_json::from_str(&response.text().unwrap()).unwrap();
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "invalid_input");

    let ledger = account
        .harness
        .with_worker_stopped(|persist| {
            let (db, _) = runtime::open_account_do(persist, account.id)?;
            db.query_row(
                "SELECT used_bytes, unspent_allotment, claimed_bytes, pending_claim_bytes, \
                 (SELECT COUNT(*) FROM v3_claim_batches) FROM v2_registers WHERE id=1",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .map_err(|error| error.to_string())
        })
        .unwrap();
    let bytes = i64::try_from(bytes).unwrap();
    assert_eq!(ledger, (bytes, bytes, 0i64, 0i64, 0i64));
}

struct Account {
    harness: WorkerHarness,
    client: WorkerClient,
    id: [u8; 16],
    device: [u8; 16],
    head: [u8; 32],
}
impl Account {
    fn new() -> Self {
        Self::with_quota(1_000_000)
    }
    fn with_quota(quota: u64) -> Self {
        let harness =
            WorkerHarness::start(runtime::runtime_or_skip().expect("workerd required"), &[])
                .unwrap();
        let id = [0x31; 16];
        let device = SigningKey::from_bytes(&[0x32; 32]);
        let pseudonym =
            engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
        let record = engram_core::control::sign_record(
            [0; 32],
            0,
            &device,
            engram_core::control::RecordBody::Genesis {
                account_id: id,
                keyset_id: [0x33; 16],
                device_pseudonym: pseudonym,
                recovery_authority_pubkey: SigningKey::from_bytes(&[0x34; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [0x35; 32],
                wrapper_locator: [0x36; 32],
                ts: 1,
            },
        );
        let head = engram_core::control::record_hash(&record);
        let mut client = harness.client_for_account(id).unwrap();
        let response=client.post_v2(id,"lifecycle", &serde_json::json!({"operation":"genesis_create","account_generation":0,"quota_bytes":quota,"control_head":head,"control_record":engram_core::control::record_to_bytes(&record),"device":pseudonym}), V2Credential::AccountJwt).unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        client.mint_worker_token(id, &device, head, 0).unwrap();
        Self {
            harness,
            client,
            id,
            device: pseudonym,
            head,
        }
    }
    fn url(&self, route: &str) -> String {
        format!("{}/a/{}/{}", self.harness.base_url(), hex(&self.id), route)
    }
    fn http(&self) -> reqwest::blocking::Client {
        runtime::local_http_client().build().unwrap()
    }
    fn post(&self, request: Request) -> Response {
        self.request(request).send().unwrap()
    }
    fn request(&self, request: Request) -> reqwest::blocking::RequestBuilder {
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
    }
    fn ok(&self, request: Request) -> Reply {
        let r = self.post(request);
        let status = r.status();
        let text = r.text().unwrap();
        assert_eq!(status, 200, "{text}");
        serde_json::from_str(&text).unwrap()
    }
    fn reserve_request(&self, p: u8, bytes: u64, sources: Vec<Source>) -> Request {
        Request::Reserve {
            pub_id: Hex([p; 16]),
            bytes,
            expires_at: now() + 60_000,
            sources,
        }
    }
    fn reserve(&self, p: u8, bytes: u64, sources: Vec<Source>) {
        self.ok(self.reserve_request(p, bytes, sources));
    }
    fn claim(&self, p: u8, seq: u64, claims: Vec<PublishClaim>) -> (Hex<16>, u64, Vec<Hex<16>>) {
        match self.ok(Request::ClaimBatch {
            pub_id: Hex([p; 16]),
            batch_seq: seq,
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
        self.put_request(claim, bytes, header).send().unwrap()
    }
    fn put_request(
        &self,
        claim: &PublishClaim,
        bytes: &[u8],
        header: &ClaimHeader,
    ) -> reqwest::blocking::RequestBuilder {
        self.http()
            .put(format!(
                "{}/o/{}",
                self.harness.base_url(),
                hex(&claim.object_id)
            ))
            .bearer_auth(self.client.worker_token().unwrap())
            .header(CLAIM_HEADER, header.encode())
            .body(bytes.to_vec())
    }
    fn upload(&self, p: u8, seq: u64, objects: &[(PublishClaim, Vec<u8>)]) -> Vec<Upload> {
        let (batch_id, expires_at, receipts) =
            self.claim(p, seq, objects.iter().map(|o| o.0.clone()).collect());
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
                let response = self.put(claim, body, &header);
                let status = response.status();
                let text = response.text().unwrap();
                assert_eq!(status, 200, "{text}");
                let stored: Stored = serde_json::from_str(&text).unwrap();
                assert!(stored.stored);
                Upload {
                    claim: claim.clone(),
                    batch_id: batch_id.0,
                    receipt: stored.receipt.0,
                }
            })
            .collect()
    }
    fn staged(
        &self,
        p: u8,
        rank: u64,
        manifest: [u8; 16],
        expected: Option<[u8; 16]>,
        entries: Vec<Entry>,
        uploads: Vec<Upload>,
    ) -> (Begin, Vec<u8>) {
        let declaration = Declaration { entries, uploads };
        let counts = Counts {
            entries: declaration.entries.len() as u64,
            members: declaration
                .entries
                .iter()
                .map(|e| e.members.len() as u64)
                .sum(),
            uploads: declaration.uploads.len() as u64,
        };
        let page = Page {
            pub_id: [p; 16],
            page_index: 0,
            control_head: self.head,
            payload: declaration.encode().unwrap(),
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
        assert_ok(self.page(&page));
        (b, page)
    }
    fn page(&self, bytes: &[u8]) -> Response {
        self.http()
            .post(self.url("publish"))
            .bearer_auth(self.client.worker_token().unwrap())
            .header("content-type", "application/octet-stream")
            .header("x-engram-operation", "v3.commit_page")
            .body(bytes.to_vec())
            .send()
            .unwrap()
    }
    fn commit_request(b: &Begin) -> Request {
        Request::Commit {
            pub_id: b.pub_id,
            device: b.device,
            rank: b.rank,
            manifest_id: b.manifest_id,
            head_hash: b.head_hash,
        }
    }
    fn hook(&self, value: serde_json::Value) {
        let r = self
            .client
            .post_v2(self.id, "test-v3", &value, V2Credential::WorkerToken)
            .unwrap();
        assert_eq!(r.status, 200, "{}", r.text());
    }
}
fn assert_ok(response: Response) {
    let status = response.status();
    let body = response.text().unwrap();
    assert_eq!(status, 200, "{body}");
}
fn refusal(response: Response, code: &str) {
    let status = response.status();
    let body = response.text().unwrap();
    assert!(!status.is_success(), "expected {code}, got {body}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["code"], code, "{body}");
}
fn object(a: &Account, id: u8, kind: ObjectType) -> (PublishClaim, Vec<u8>) {
    let context = ObjectContext {
        account_id: a.id,
        keyset_id: [0x33; 16],
        key_epoch: 0,
        object_type: kind,
        object_id: [id; 16],
        encoding: Encoding::Raw,
    };
    let wire = envelope::seal(&[9; 32], &context, &[id; 24], &[id; 32]).unwrap();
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
fn entry(members: Vec<[u8; 16]>) -> Entry {
    Entry {
        pseudonym: [0x90; 16],
        disposition: 0,
        members,
    }
}

#[test]
fn reserve_requires_retained_sources_and_capacity_and_bounded_expiry() {
    let a = Account::new();
    refusal(
        a.post(a.reserve_request(
            1,
            100,
            vec![Source {
                device: Hex(a.device),
                rank: 4,
            }],
        )),
        "source_not_retained",
    );
    refusal(
        a.post(a.reserve_request(2, 1_000_001, vec![])),
        "publish_storage_ceiling_exceeded",
    );
    refusal(
        a.post(Request::Reserve {
            pub_id: Hex([3; 16]),
            bytes: 1,
            expires_at: now() + 48 * 60 * 60 * 1000 + 60_000,
            sources: vec![],
        }),
        "reservation_too_long",
    );
    let request = a.reserve_request(4, 1_000_000, vec![]);
    a.ok(request.clone());
    a.ok(request);
}

#[test]
fn claim_replay_is_exact_sorted_bounded_and_debits_allotment() {
    let a = Account::new();
    let (c, _) = object(&a, 5, ObjectType::Manifest);
    a.reserve(1, c.wire_len, vec![]);
    let request = Request::ClaimBatch {
        pub_id: Hex([1; 16]),
        batch_seq: 7,
        claims: vec![c.clone()],
    };
    let first = a.ok(request.clone());
    assert_eq!(a.ok(request), first);
    let mut changed = c.clone();
    changed.wire_b3[0] ^= 1;
    refusal(
        a.post(Request::ClaimBatch {
            pub_id: Hex([1; 16]),
            batch_seq: 7,
            claims: vec![changed],
        }),
        "claim_batch_conflict",
    );
    refusal(
        a.post(Request::ClaimBatch {
            pub_id: Hex([1; 16]),
            batch_seq: 8,
            claims: vec![c.clone()],
        }),
        "object_exists",
    );
    a.reserve(2, c.wire_len, vec![]);
    refusal(
        a.post(Request::ClaimBatch {
            pub_id: Hex([2; 16]),
            batch_seq: 1,
            claims: vec![c.clone()],
        }),
        "object_exists",
    );
    let (d, _) = object(&a, 6, ObjectType::Manifest);
    refusal(
        a.post(Request::ClaimBatch {
            pub_id: Hex([1; 16]),
            batch_seq: 9,
            claims: vec![d.clone()],
        }),
        "publish_storage_ceiling_exceeded",
    );
    for claims in [vec![], vec![d.clone(), c.clone()], vec![d; 4097]] {
        refusal(
            a.post(Request::ClaimBatch {
                pub_id: Hex([2; 16]),
                batch_seq: 2,
                claims,
            }),
            "invalid_input",
        );
    }
}

#[test]
fn edge_put_meters_an_uncommitted_upload_and_its_retry() {
    let mut a = Account::new();
    std::fs::write(a.harness.persist_dir().join("read-analytics-test"), "").unwrap();
    a.harness.restart().unwrap();
    let (claim, wire) = object(&a, 5, ObjectType::Manifest);
    a.reserve(1, claim.wire_len, vec![]);
    let (batch, expires_at, macs) = a.claim(1, 0, vec![claim.clone()]);
    let header = ClaimHeader {
        batch_id: batch.0,
        object_type: claim.object_type,
        wire_len: claim.wire_len,
        wire_b3: claim.wire_b3,
        expires_at,
        mac: macs[0].0,
    };
    let points = || -> serde_json::Value {
        let body = a
            .http()
            .get(format!(
                "{}/__read-analytics-test/points",
                a.harness.base_url()
            ))
            .send()
            .unwrap()
            .text()
            .unwrap();
        serde_json::from_str(&body).unwrap()
    };
    let mut bad = header.clone();
    bad.mac[0] ^= 1;
    refusal(a.put(&claim, &wire, &bad), "receipt_invalid");
    assert_eq!(points(), serde_json::json!([]));

    // Neither request is followed by a publication commit.
    assert_eq!(a.put(&claim, &wire, &header).status(), 200);
    let account = hex(&a.id);
    let first = serde_json::json!({"indexes":[account], "doubles":[1,0,1,0], "blobs":["put"]});
    assert_eq!(points(), serde_json::json!([first]));
    assert_eq!(a.put(&claim, &wire, &header).status(), 200);
    assert_eq!(
        points(),
        serde_json::json!([
            first,
            {"indexes":[account], "doubles":[1,0,0,0], "blobs":["put"]}
        ])
    );
}

#[test]
fn edge_put_checks_claim_mac_and_accepts_only_same_binding() {
    let a = Account::new();
    let (c, wire) = object(&a, 5, ObjectType::Manifest);
    a.reserve(1, c.wire_len, vec![]);
    let (batch, expires, macs) = a.claim(1, 0, vec![c.clone()]);
    let header = ClaimHeader {
        batch_id: batch.0,
        object_type: c.object_type,
        wire_len: c.wire_len,
        wire_b3: c.wire_b3,
        expires_at: expires,
        mac: macs[0].0,
    };
    let mut bad = header.clone();
    bad.mac[0] ^= 1;
    refusal(a.put(&c, &wire, &bad), "receipt_invalid");
    let first = a.put(&c, &wire, &header);
    assert_eq!(first.headers()["x-engram-test-r2-put"], "attempted");
    let receipt: Stored = serde_json::from_str(&first.text().unwrap()).unwrap();
    let retry = a.put(&c, &wire, &header);
    assert_eq!(retry.headers()["x-engram-test-r2-put"], "skipped");
    assert_eq!(
        serde_json::from_str::<Stored>(&retry.text().unwrap()).unwrap(),
        receipt
    );
    let upload = Upload {
        claim: c.clone(),
        batch_id: batch.0,
        receipt: receipt.receipt.0,
    };
    let (begin, _) = a.staged(1, 1, c.object_id, None, vec![], vec![upload]);
    a.ok(Account::commit_request(&begin));
    a.reserve(2, c.wire_len, vec![]);
    let (other, expires, macs) = a.claim(2, 0, vec![c.clone()]);
    let other_header = ClaimHeader {
        batch_id: other.0,
        expires_at: expires,
        mac: macs[0].0,
        ..header
    };
    refusal(a.put(&c, &wire, &other_header), "object_exists");
}

#[test]
fn publish_commit_replays_and_second_publish_reuses_without_put() {
    let a = Account::new();
    let objects = vec![
        object(&a, 5, ObjectType::Manifest),
        object(&a, 6, ObjectType::Chunk),
    ];
    a.reserve(1, 1_000_000, vec![]);
    let uploads = a.upload(1, 0, &objects);
    let (b, page) = a.staged(1, 1, [5; 16], None, vec![entry(vec![[6; 16]])], uploads);
    a.ok(Request::CommitBegin(b.clone()));
    assert_ok(a.page(&page));
    let committed = a.ok(Account::commit_request(&b));
    assert_eq!(a.ok(Account::commit_request(&b)), committed);
    // The second generation uploads only its new manifest. No upload helper is
    // called for the chunk: its membership must be proved by the retained source.
    let manifest = object(&a, 7, ObjectType::Manifest);
    a.reserve(
        2,
        manifest.0.wire_len,
        vec![Source {
            device: Hex(a.device),
            rank: 1,
        }],
    );
    let uploads = a.upload(2, 0, &[manifest]);
    let (b, _) = a.staged(
        2,
        2,
        [7; 16],
        Some([5; 16]),
        vec![entry(vec![[6; 16]])],
        uploads,
    );
    a.ok(Account::commit_request(&b));
    let response = a
        .http()
        .get(format!("{}/o/{}", a.harness.base_url(), hex(&[6; 16])))
        .bearer_auth(a.client.worker_token().unwrap())
        .send()
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().unwrap().as_ref(), objects[1].1);
}

#[test]
fn commit_refuses_unproven_reuse_and_invalid_upload_receipt() {
    let a = Account::new();
    let manifest = object(&a, 5, ObjectType::Manifest);
    a.reserve(1, manifest.0.wire_len, vec![]);
    let uploads = a.upload(1, 0, &[manifest]);
    let (b, _) = a.staged(1, 1, [5; 16], None, vec![entry(vec![[6; 16]])], uploads);
    let response = a.post(Account::commit_request(&b));
    let status = response.status();
    let body: serde_json::Value = serde_json::from_str(&response.text().unwrap()).unwrap();
    assert_eq!(status, 409);
    assert_eq!(body["code"], "reuse_not_in_source");
    assert_eq!(body["object_id"], hex(&[6; 16]));
    let manifest = object(&a, 7, ObjectType::Manifest);
    a.reserve(2, manifest.0.wire_len, vec![]);
    let mut uploads = a.upload(2, 0, &[manifest]);
    uploads[0].receipt[0] ^= 1;
    let (b, _) = a.staged(2, 2, [7; 16], None, vec![], uploads);
    refusal(a.post(Account::commit_request(&b)), "receipt_invalid");
}

#[test]
fn commit_rechecks_head_after_begin_and_recovers_after_mirror_crash() {
    let a = Account::new();
    let first = object(&a, 5, ObjectType::Manifest);
    a.reserve(1, first.0.wire_len, vec![]);
    let upload = a.upload(1, 0, &[first]);
    let (b1, _) = a.staged(1, 1, [5; 16], None, vec![], upload);
    let second = object(&a, 6, ObjectType::Manifest);
    a.reserve(2, second.0.wire_len, vec![]);
    let upload = a.upload(2, 0, &[second]);
    let (b2, _) = a.staged(2, 2, [6; 16], None, vec![], upload);
    a.hook(serde_json::json!({"operation":"crash_after","point":"MirrorPut"}));
    let crashed = a.post(Account::commit_request(&b1));
    assert!(crashed.status().is_server_error());
    // A mirror alone cannot advance the head: the other staged CAS still wins.
    a.ok(Account::commit_request(&b2));
    refusal(a.post(Account::commit_request(&b1)), "head_conflict");
    assert_eq!(
        a.ok(Account::commit_request(&b2)),
        Reply::HeadCasCommitted {
            manifest_id: Hex([6; 16]),
            rank: 2
        }
    );
}

#[test]
fn staged_publish_cannot_restage_after_backup_key_rotation() {
    use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};

    let mut a = Account::new();
    let manifest = object(&a, 5, ObjectType::Manifest);
    a.reserve(1, manifest.0.wire_len, vec![]);
    let uploads = a.upload(1, 0, &[manifest]);
    let (begin, _) = a.staged(1, 1, [5; 16], None, vec![], uploads);

    let signing_key = SigningKey::from_bytes(&[0x32; 32]);
    let mut copy = vec![0x38; 96];
    copy[..4].copy_from_slice(b"ENGW");
    let uploaded = a
        .client
        .put_device_wrapper(a.id, &signing_key, &[0x37; 32], &copy, 1)
        .unwrap();
    assert_eq!(uploaded.status, 200, "{}", uploaded.text());
    let rotation = sign_record(
        a.head,
        1,
        &signing_key,
        RecordBody::KeyRotate {
            new_key_epoch: 1,
            new_wrapper_locator: [0x37; 32],
            new_wrapper_ct_hash: *blake3::hash(&copy).as_bytes(),
            new_recovery_authority_pubkey: SigningKey::from_bytes(&[0x39; 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: [0x3a; 32],
            ts: 2,
        },
    );
    let new_head = record_hash(&rotation);
    let reply = a
        .client
        .post_v2(
            a.id,
            "roster",
            &serde_json::json!({
                "operation":"control_head_cas", "expected_head":a.head, "new_head":new_head,
                "seq":1, "record":record_to_bytes(&rotation), "devices":[a.device],
            }),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());

    refusal(a.post(Account::commit_request(&begin)), "head_conflict");
    a.head = new_head;
    let mut replacement = begin;
    replacement.commitment = Hex([0x3b; 32]);
    refusal(a.post(Request::CommitBegin(replacement)), "claim_expired");
}

#[test]
fn commit_refuses_reservation_expiring_during_mirror_put() {
    let a = Account::new();
    a.hook(serde_json::json!({"operation":"manual_alarms","paused":true}));
    let manifest = object(&a, 5, ObjectType::Manifest);
    a.reserve(1, manifest.0.wire_len, vec![]);
    let uploads = a.upload(1, 0, &[manifest]);
    let (begin, _) = a.staged(1, 1, [5; 16], None, vec![], uploads);
    // Advance only after the R2 PUT, leaving the reservation Open in SQL.
    // An expiry alarm must not be needed to refuse the late installation.
    a.hook(serde_json::json!({"operation":"mirror_put_advance","elapsed_ms":120_000}));
    refusal(a.post(Account::commit_request(&begin)), "claim_expired");
    a.hook(serde_json::json!({"operation":"clock_offset","offset_ms":0}));
    refusal(a.post(Account::commit_request(&begin)), "claim_expired");
}

#[test]
fn forged_internal_receipt_context_never_supplies_mac_generation() {
    let a = Account::new();
    let (c, wire) = object(&a, 5, ObjectType::Manifest);
    a.reserve(1, c.wire_len, vec![]);
    let request = Envelope {
        control_head: Hex(a.head),
        request: Request::ClaimBatch {
            pub_id: Hex([1; 16]),
            batch_seq: 0,
            claims: vec![c.clone()],
        },
    };
    let url = a.url("publish");
    let forged = format!("{}:99", hex(&a.id));
    let denied = a
        .http()
        .post(&url)
        .bearer_auth(a.client.account_jwt())
        .header("x-engram-v3-receipt-context", &forged)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&request).unwrap())
        .send()
        .unwrap();
    refusal(denied, "device_token_required");
    let response = a
        .http()
        .post(&url)
        .bearer_auth(a.client.worker_token().unwrap())
        .header("x-engram-v3-receipt-context", &forged)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&request).unwrap())
        .send()
        .unwrap();
    let status = response.status();
    let text = response.text().unwrap();
    assert_eq!(status, 200, "{text}");
    let Reply::Claimed {
        batch_id,
        expires_at,
        receipts,
    } = serde_json::from_str(&text).unwrap()
    else {
        panic!("{text}")
    };
    let header = ClaimHeader {
        batch_id: batch_id.0,
        object_type: c.object_type,
        wire_len: c.wire_len,
        wire_b3: c.wire_b3,
        expires_at,
        mac: receipts[0].0,
    };
    // PUT independently uses the token's generation zero. This receipt would
    // fail if the DO had trusted the client-supplied generation 99.
    assert_ok(a.put(&c, &wire, &header));
}

#[test]
fn declaration_budget_accepts_exact_cap_and_refuses_one_more_byte() {
    use engram_core::cloud::v3::publish_wire::*;
    let a = Account::new();
    a.reserve(1, 0, vec![]);
    let id = |n: u64| {
        let mut id = [0; 16];
        id[8..].copy_from_slice(&n.to_be_bytes());
        id
    };
    let entries = (0..MAX_ENTRIES)
        .map(|i| Entry {
            pseudonym: id(i + 1),
            disposition: 0,
            members: (0..256)
                .map(|n| id((i % (MAX_CLOSURE / 256)) * 256 + n))
                .collect(),
        })
        .collect();
    let uploads = (0..MAX_CLOSURE)
        .map(|n| Upload {
            claim: PublishClaim {
                object_id: id(n),
                object_type: ObjectType::Chunk as u8,
                wire_len: 1,
                wire_b3: [0; 32],
            },
            batch_id: [0; 16],
            receipt: [0; 16],
        })
        .collect();
    let declaration = Declaration { entries, uploads };
    let bytes = declaration.encode().unwrap();
    assert_eq!(bytes.len(), MAX_DECLARATION_BYTES);
    assert_eq!(Declaration::decode(&bytes).unwrap(), declaration);
    let b = Begin {
        size_bytes: None,
        pub_id: Hex([1; 16]),
        device: Hex(a.device),
        rank: 1,
        manifest_id: Hex(id(0)),
        expected_manifest_id: None,
        head_hash: Hex([0; 32]),
        entry_count: MAX_ENTRIES,
        member_count: MAX_MEMBERSHIPS,
        upload_count: MAX_CLOSURE,
        page_count: MAX_PAGES,
        commitment: Hex([0; 32]),
    };
    a.ok(Request::CommitBegin(b));
    let mut next = 0;
    for (index, payload) in bytes
        .chunks(publication::PAGE_MAX - publication::PAGE_HEADER)
        .enumerate()
    {
        let page = Page {
            pub_id: [1; 16],
            page_index: index as u64,
            control_head: a.head,
            payload: payload.to_vec(),
        }
        .encode()
        .unwrap();
        assert_ok(a.page(&page));
        next = index as u64 + 1;
    }
    let excess = Page {
        pub_id: [1; 16],
        page_index: next,
        control_head: a.head,
        payload: vec![0],
    }
    .encode()
    .unwrap();
    refusal(a.page(&excess), "invalid_input");
}

fn numbered(n: u64) -> [u8; 16] {
    u128::from(n).to_be_bytes()
}

/// `memberships` spread over 170 entries, naming objects 2 up to `objects` in
/// turn. Object 1 is the manifest, which belongs to no entry.
fn fleet_entries(objects: u64, memberships: usize) -> Vec<Entry> {
    let mut next = 0;
    (0..170usize)
        .map(|index| {
            let count = memberships / 170 + usize::from(index < memberships % 170);
            let mut members = (next..next + count)
                .map(|n| numbered(n as u64 % (objects - 1) + 2))
                .collect::<Vec<_>>();
            next += count;
            members.sort();
            Entry {
                pseudonym: numbered(index as u64 + 1),
                disposition: 0,
                members,
            }
        })
        .collect()
}

struct MeasuredCommit {
    status: u16,
    body: String,
    wasm_bytes: u64,
}

impl Account {
    /// Upload receipts for a stored claim batch, minted without the PUTs that
    /// normally earn them.
    fn minted_receipts(&self, p: u8, seq: u64) -> (Hex<16>, Vec<Hex<16>>) {
        let response = self.client.post_v2(self.id, "test-v3", &serde_json::json!({
            "operation":"sweep_fixture","data":{"action":"upload_receipts","pub_id":hex(&[p;16]),"batch_seq":seq},
        }), V2Credential::WorkerToken).unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        #[derive(serde::Deserialize)]
        struct Receipts {
            batch_id: Hex<16>,
            receipts: Vec<Hex<16>>,
        }
        let reply: Receipts = serde_json::from_value(response.json().unwrap()).unwrap();
        (reply.batch_id, reply.receipts)
    }

    /// Store a declaration of any size, page by page.
    fn stage_pages(
        &self,
        p: u8,
        rank: u64,
        manifest: [u8; 16],
        expected: Option<[u8; 16]>,
        declaration: &Declaration,
    ) -> Begin {
        let counts = Counts {
            entries: declaration.entries.len() as u64,
            members: declaration
                .entries
                .iter()
                .map(|e| e.members.len() as u64)
                .sum(),
            uploads: declaration.uploads.len() as u64,
        };
        let pages = declaration
            .encode()
            .unwrap()
            .chunks(publication::PAGE_MAX - publication::PAGE_HEADER)
            .enumerate()
            .map(|(index, bytes)| {
                Page {
                    pub_id: [p; 16],
                    page_index: index as u64,
                    control_head: self.head,
                    payload: bytes.to_vec(),
                }
                .encode()
                .unwrap()
            })
            .collect::<Vec<_>>();
        let begin = Begin {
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
            page_count: pages.len() as u64,
            commitment: Hex(publication::commitment(
                [p; 16],
                self.device,
                rank,
                counts,
                self.head,
                &pages,
            )
            .unwrap()),
        };
        self.ok(Request::CommitBegin(begin.clone()));
        for page in &pages {
            assert_ok(self.page(page));
        }
        begin
    }

    /// Start a cold isolate on the durable state. WASM memory never shrinks, so
    /// this keeps what a fixture allocated out of the next measurement.
    fn reopen(&mut self) {
        self.harness.restart().unwrap();
        self.client = self.harness.client_for_account(self.id).unwrap();
        self.client
            .mint_worker_token(self.id, &SigningKey::from_bytes(&[0x32; 32]), self.head, 0)
            .unwrap();
        self.hook(serde_json::json!({"operation":"manual_alarms","paused":true}));
    }

    fn measured_commit(&mut self, label: &str, begin: &Begin) -> MeasuredCommit {
        self.reopen();
        let started = std::time::Instant::now();
        // Only the measurement decides whether a commit is too slow.
        let response = self
            .request(Account::commit_request(begin))
            .timeout(std::time::Duration::from_secs(600))
            .send()
            .unwrap();
        let wall_ms = started.elapsed().as_millis();
        let wasm_bytes = response
            .headers()
            .get("x-engram-wasm-memory-bytes")
            .expect("WASM memory counter")
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        let status = response.status().as_u16();
        let body = response.text().unwrap();
        eprintln!(
            "PUBLISH_SCALE case={label} entries={} memberships={} uploads={} pages={} status={status} wasm_linear_peak_bytes={wasm_bytes} wall_ms={wall_ms} isolate_heap_bytes=unavailable cpu_ms=unavailable",
            begin.entry_count, begin.member_count, begin.upload_count, begin.page_count
        );
        MeasuredCommit {
            status,
            body,
            wasm_bytes,
        }
    }

    /// Commit, require success within the memory limit, and require the same
    /// answer to a repeated request.
    fn commit_within_memory(&mut self, label: &str, begin: &Begin) {
        let commit = self.measured_commit(label, begin);
        assert_eq!(commit.status, 200, "{}", commit.body);
        let reply = Reply::HeadCasCommitted {
            manifest_id: begin.manifest_id,
            rank: begin.rank,
        };
        assert_eq!(serde_json::from_str::<Reply>(&commit.body).unwrap(), reply);
        assert!(
            commit.wasm_bytes < 96 * 1024 * 1024,
            "commit used {} WASM bytes; leave headroom below the 128 MiB isolate limit",
            commit.wasm_bytes
        );
        assert_eq!(self.ok(Account::commit_request(begin)), reply);
    }
}

/// Publish a first generation of `objects` objects. The claim batches are
/// written by a fixture and the upload receipts are minted, not earned by PUTs.
fn measure_fleet_commit(objects: u64, memberships: usize) -> Account {
    use engram_core::cloud::v3::publish_wire::MAX_CLOSURE;
    let mut a = Account::with_quota(72 * 1024 * 1024 * 1024);
    a.hook(serde_json::json!({"operation":"manual_alarms","paused":true}));
    a.ok(Request::Reserve {
        pub_id: Hex([1; 16]),
        bytes: 71 * 1024 * 1024 * 1024,
        expires_at: now() + 3_600_000,
        sources: vec![],
    });
    let mut uploads = Vec::new();
    for seq in 0..objects / 4096 {
        a.hook(serde_json::json!({"operation":"publish_batch","data":{
            "pub_id":hex(&[1;16]),"device":hex(&a.device),"seq":seq,
        }}));
        let (batch_id, receipts) = a.minted_receipts(1, seq);
        assert_eq!(receipts.len(), 4096);
        for (offset, receipt) in receipts.into_iter().enumerate() {
            let n = seq * 4096 + offset as u64 + 1;
            uploads.push(Upload {
                claim: PublishClaim {
                    object_id: numbered(n),
                    object_type: if n == 1 {
                        ObjectType::Manifest
                    } else {
                        ObjectType::Chunk
                    } as u8,
                    wire_len: 71 * 1024 * 1024 * 1024 / MAX_CLOSURE,
                    wire_b3: [0x51; 32],
                },
                batch_id: batch_id.0,
                receipt: receipt.0,
            });
        }
    }
    let declaration = Declaration {
        entries: fleet_entries(objects, memberships),
        uploads,
    };
    let begin = a.stage_pages(1, 1, numbered(1), None, &declaration);
    a.commit_within_memory("new", &begin);
    a
}

#[test]
fn fleet_sized_commit_measures_wasm_memory_and_wall_time() {
    measure_fleet_commit(65_536, 65_535);
}

#[test]
fn membership_cap_commit_measures_wasm_memory_and_wall_time() {
    measure_fleet_commit(65_536, 1_048_576);
}

#[test]
fn unpinned_get_never_schedules_account_meter() {
    let a = Account::new();
    let (claim, body) = object(&a, 5, ObjectType::Manifest);
    a.reserve(1, claim.wire_len, vec![]);
    a.upload(1, 0, &[(claim.clone(), body)]);
    let get = || {
        a.http()
            .get(format!(
                "{}/o/{}",
                a.harness.base_url(),
                hex(&claim.object_id)
            ))
            .bearer_auth(a.client.worker_token().unwrap())
    };
    let response = get().send().unwrap();
    assert_eq!(response.status(), 200);
    assert!(response
        .headers()
        .get("x-engram-test-meter-scheduled")
        .is_none());
    let response = get()
        .header("x-engram-restore-pin", hex(&[8; 16]))
        .send()
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-engram-test-meter-scheduled"], "1");
}
