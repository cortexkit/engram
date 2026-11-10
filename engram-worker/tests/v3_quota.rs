//! Accounting survives each injectable R2 boundary, including an uncharged late PUT.
use ed25519_dalek::SigningKey;
use engram_core::{
    client_ops::PublishClaim,
    cloud::v3::{
        claim::{ClaimHeader, CLAIM_HEADER},
        decide::MAX_EDGE_UPLOAD_MS,
        publication::{self, Counts, Declaration, Page, Upload},
        publish_wire::{Begin, Envelope, Reply, Request, Stored},
        session::Hex,
    },
    control::{self, RecordBody},
    device_stream::*,
    envelope::{self, Encoding, ObjectContext, ObjectType},
};
use engram_worker_harness::{self as runtime, V2Credential, WorkerClient, WorkerHarness};
use reqwest::blocking::{RequestBuilder, Response};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

const DAY: u64 = 86_400_000;
fn hex(b: &[u8]) -> String {
    runtime::hex(b)
}
fn success(r: Response) -> Value {
    let status = r.status();
    let text = r.text().unwrap();
    assert_eq!(status, 200, "{text}");
    serde_json::from_str(&text).unwrap_or(Value::String(text))
}

#[test]
fn t_quota_recovers_each_named_await_and_late_put_after_absence_refund() {
    let mut a = Account::new();
    let (stream, wrapper) = a.families();
    let manifest = a.object(1);
    let bytes = manifest.0.wire_len;
    a.reserve(1);
    a.assert_quota(10_000, 0, stream, wrapper);
    let header = a.claim(1, &manifest.0);
    a.assert_quota(10_000 - bytes, bytes, stream, wrapper);
    let stored = a.put(&manifest, &header);
    a.assert_quota(10_000 - bytes, bytes, stream, wrapper);
    let begin = a.stage(&manifest.0, &header, stored);
    a.assert_quota(10_000 - bytes, bytes, stream, wrapper);
    a.crash("MirrorPut");
    assert_eq!(a.commit(&begin).status(), 500);
    a.assert_quota(10_000 - bytes, bytes, stream, wrapper);
    success(a.commit(&begin));
    a.assert_quota(0, bytes, stream, wrapper);
    success(a.commit(&begin));
    a.assert_quota(0, bytes, stream, wrapper);

    let own = a.object(2);
    let absent = a.object(3);
    let mut late = None;
    // One claim per batch makes every resolution HEAD independently crashable,
    // rather than only crashing the first HEAD of a multi-object batch.
    for (n, object, upload) in [(2, &own, true), (3, &absent, false), (4, &manifest, false)] {
        let admitted = a.at;
        let prior = bytes + if n > 2 { own.0.wire_len } else { 0 };
        a.reserve(n);
        a.assert_quota(10_000, prior, stream, wrapper);
        let h = a.claim(n, &object.0);
        a.assert_quota(
            10_000 - object.0.wire_len,
            prior + object.0.wire_len,
            stream,
            wrapper,
        );
        if upload {
            a.put(object, &h);
        }
        a.at = h.expires_at + MAX_EDGE_UPLOAD_MS;
        a.run("PublishExpiry");
        a.assert_quota(0, prior + object.0.wire_len, stream, wrapper);
        a.crash("ResolutionHead");
        assert_eq!(
            a.hook_response(json!({"operation":"run_alarm","task":"ResolveAbandoned"}))
                .status(),
            500
        );
        a.assert_quota(0, prior + object.0.wire_len, stream, wrapper);
        assert_eq!(a.run("ResolveAbandoned")["heads"], 1);
        let expected = prior + if upload { object.0.wire_len } else { 0 };
        a.assert_quota(0, expected, stream, wrapper);
        assert_eq!(a.run("ResolveAbandoned")["heads"], 0);
        a.assert_quota(0, expected, stream, wrapper);
        if n == 3 {
            late = Some((admitted, h));
        }
    }
    assert_eq!(a.query("SELECT COUNT(*) AS n FROM v3_uncharged")[0]["n"], 1);
    let (admitted, h) = late.unwrap();
    let recovered = a.at;
    // The edge clock represents a PUT admitted before expiry, whose R2 write
    // arrives after the resolver observed absence. It must not recharge quota.
    a.at = admitted;
    a.put(&absent, &h);
    a.at = recovered;
    a.assert_quota(0, bytes + own.0.wire_len, stream, wrapper);

    a.at += DAY;
    a.fixture(json!({"action":"candidate","id":absent.0.object_id,"bytes":absent.0.wire_len,"first_seen":a.at-7*DAY-1,"uncharged":true}));
    success(a.phase("Mark"));
    success(a.phase("Scan"));
    a.assert_quota(0, bytes + own.0.wire_len, stream, wrapper);
    a.crash("IntentPut");
    assert_eq!(a.phase("Delete").status(), 500);
    a.assert_quota(0, bytes + own.0.wire_len, stream, wrapper);
    assert_eq!(
        a.query("SELECT deleting_bytes FROM v2_registers")[0]["deleting_bytes"],
        own.0.wire_len
    );
    a.crash("R2Delete");
    assert_eq!(a.phase("Delete").status(), 500);
    a.assert_quota(0, bytes + own.0.wire_len, stream, wrapper);
    for object in [&own, &absent] {
        assert_eq!(
            a.fixture(
                json!({"action":"head","key":format!("{}/{}",hex(&a.id),hex(&object.0.object_id))})
            )["exists"],
            false
        );
    }
    success(a.phase("Delete"));
    a.assert_quota(0, bytes, stream, wrapper);
    assert_eq!(
        a.query("SELECT deleting_bytes FROM v2_registers")[0]["deleting_bytes"],
        0
    );
    success(a.phase("Delete"));
    a.assert_quota(0, bytes, stream, wrapper);
    success(a.phase("Verify"));
    a.at += DAY;
    success(a.phase("Mark"));
    success(a.phase("Scan"));
    success(a.phase("Delete"));
    success(a.phase("Verify"));
    a.assert_quota(0, bytes, stream, wrapper);
    assert_eq!(
        a.query("SELECT COUNT(*) AS n FROM v3_deletion_batches")[0]["n"],
        0
    );
}
struct Account {
    h: WorkerHarness,
    client: WorkerClient,
    id: [u8; 16],
    device: [u8; 16],
    head: [u8; 32],
    at: u64,
}
impl Account {
    fn new() -> Self {
        let h = WorkerHarness::start(
            runtime::runtime_or_skip().expect("quota test requires workerd"),
            &[],
        )
        .unwrap();
        let id = [150; 16];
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
        let r=client.post_v2(id,"lifecycle",&json!({"operation":"genesis_create","account_generation":0,"quota_bytes":1_000_000,"control_head":head,"control_record":control::record_to_bytes(&record),"device":device}),V2Credential::AccountJwt).unwrap();
        assert_eq!(r.status, 200, "{}", r.text());
        client.mint_worker_token(id, &key, head, 0).unwrap();
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 30 * DAY;
        let a = Self {
            h,
            client,
            id,
            device,
            head,
            at,
        };
        a.fixture(json!({"action":"init"}));
        a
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
    }
    fn send(&self, route: &str, body: Value) -> Response {
        self.http(route)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&body).unwrap())
            .send()
            .unwrap()
    }
    fn publish(&self, r: Request) -> Response {
        self.send(
            "publish",
            serde_json::to_value(Envelope {
                control_head: Hex(self.head),
                request: r,
            })
            .unwrap(),
        )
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
    fn query(&self, sql: &str) -> Value {
        self.fixture(json!({"action":"query","sql":sql}))
    }
    fn run(&self, task: &str) -> Value {
        self.hook(json!({"operation":"run_alarm","task":task}))
    }
    fn phase(&self, phase: &str) -> Response {
        self.hook_response(json!({"operation":"run_sweep_phase","phase":phase}))
    }
    fn crash(&self, point: &str) {
        self.hook(json!({"operation":"crash_after","point":point}));
    }
    fn assert_quota(&self, unspent: u64, claimed: u64, stream: u64, wrapper: u64) {
        let r=&self.query("SELECT used_bytes,unspent_allotment,claimed_bytes,stream_bytes,wrapper_bytes FROM v2_registers")[0];
        assert_eq!(r["unspent_allotment"], unspent, "{r}");
        assert_eq!(r["claimed_bytes"], claimed, "{r}");
        assert_eq!(r["stream_bytes"], stream, "{r}");
        assert_eq!(r["wrapper_bytes"], wrapper, "{r}");
        // The oracle is the test's admitted claims and family payload sizes,
        // not a sum of the very registers whose consistency is under test.
        assert_eq!(r["used_bytes"], unspent + claimed + stream + wrapper, "{r}");
        assert_eq!(
            self.query("SELECT COALESCE(SUM(unspent_allotment),0) AS n FROM v3_reservations")[0]
                ["n"],
            unspent
        );
    }
    fn object(&self, n: u8) -> (PublishClaim, Vec<u8>) {
        let wire = envelope::seal(
            &[9; 32],
            &ObjectContext {
                account_id: self.id,
                keyset_id: [43; 16],
                key_epoch: 0,
                object_type: ObjectType::Manifest,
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
                object_type: ObjectType::Manifest as u8,
                wire_len: wire.len() as u64,
                wire_b3: *blake3::hash(&wire).as_bytes(),
            },
            wire,
        )
    }
    fn reserve(&self, n: u8) {
        success(self.publish(Request::Reserve {
            pub_id: Hex([n; 16]),
            bytes: 10_000,
            expires_at: self.at + 60_000,
            sources: vec![],
        }));
    }
    fn claim(&self, n: u8, c: &PublishClaim) -> ClaimHeader {
        let r: Reply = serde_json::from_value(success(self.publish(Request::ClaimBatch {
            pub_id: Hex([n; 16]),
            batch_seq: 0,
            claims: vec![c.clone()],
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
        ClaimHeader {
            batch_id: batch_id.0,
            object_type: c.object_type,
            wire_len: c.wire_len,
            wire_b3: c.wire_b3,
            expires_at,
            mac: receipts[0].0,
        }
    }
    fn put(&self, o: &(PublishClaim, Vec<u8>), h: &ClaimHeader) -> Stored {
        let r = runtime::local_http_client()
            .build()
            .unwrap()
            .put(format!("{}/o/{}", self.h.base_url(), hex(&o.0.object_id)))
            .bearer_auth(self.client.worker_token().unwrap())
            .header("x-engram-test-now-ms", self.at)
            .header(CLAIM_HEADER, h.encode())
            .body(o.1.clone())
            .send()
            .unwrap();
        serde_json::from_value(success(r)).unwrap()
    }
    fn stage(&self, o: &PublishClaim, h: &ClaimHeader, stored: Stored) -> Begin {
        let d = Declaration {
            entries: vec![],
            uploads: vec![Upload {
                claim: o.clone(),
                batch_id: h.batch_id,
                receipt: stored.receipt.0,
            }],
        };
        let counts = Counts {
            entries: 0,
            members: 0,
            uploads: 1,
        };
        let page = Page {
            pub_id: [1; 16],
            page_index: 0,
            control_head: self.head,
            payload: d.encode().unwrap(),
        }
        .encode()
        .unwrap();
        let b = Begin {
            pub_id: Hex([1; 16]),
            device: Hex(self.device),
            rank: 1,
            manifest_id: Hex(o.object_id),
            expected_manifest_id: None,
            head_hash: Hex([1; 32]),
            entry_count: 0,
            member_count: 0,
            upload_count: 1,
            page_count: 1,
            commitment: Hex(publication::commitment(
                [1; 16],
                self.device,
                1,
                counts,
                self.head,
                std::slice::from_ref(&page),
            )
            .unwrap()),
        };
        success(self.publish(Request::CommitBegin(b.clone())));
        success(
            self.http("publish")
                .header("content-type", "application/octet-stream")
                .header("x-engram-operation", "v3.commit_page")
                .body(page)
                .send()
                .unwrap(),
        );
        b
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
    fn families(&self) -> (u64, u64) {
        let signer = SigningKey::from_bytes(&[42; 32]);
        let keys = StreamStableKeys::from_epoch_zero(Some(&[9; 32])).unwrap();
        let tag = keys.module_tag("magic-context");
        let plain = b"quota recovery";
        let wire = seal_stream(
            StreamHeader {
                common: CommonHeader {
                    envelope_version: STREAM_VERSION,
                    account_id: self.id,
                    signer: signer.verifying_key().to_bytes(),
                    control_head: self.head,
                    control_seq: 0,
                    key_id: KeyId { epoch: 0 },
                    nonce: [7; 24],
                },
                writer: self.device,
                module_tag: tag,
                seq: 1,
                entry_digest: keys.entry_digest(&self.device, &tag, 1, plain).unwrap(),
            },
            plain,
            &[9; 32],
            &signer,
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
        success(
            self.http("stream/append")
                .body(append.clone())
                .send()
                .unwrap(),
        );
        self.assert_quota(0, 0, wire.len() as u64, 0);
        success(self.http("stream/append").body(append).send().unwrap());
        let mut wrapper = vec![7; 96];
        wrapper[..4].copy_from_slice(b"ENGW");
        for _ in 0..2 {
            let r = self
                .client
                .put_wrapper(&[55; 32], &wrapper, V2Credential::AccountJwt)
                .unwrap();
            assert_eq!(r.status, 200, "{}", r.text());
            self.assert_quota(0, 0, wire.len() as u64, 96);
        }
        (wire.len() as u64, 96)
    }
}
