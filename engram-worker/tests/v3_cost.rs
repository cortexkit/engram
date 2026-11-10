//! Measures design 12.1's counters in local workerd. Caps are set from this
//! report; a later extra write must fail the gated test that replaces it.
#![cfg(not(target_arch = "wasm32"))]

use ed25519_dalek::SigningKey;
use engram_core::{
    client_ops::PublishClaim,
    cloud::v3::{
        claim::{ClaimHeader, CLAIM_HEADER},
        publication::{self, Counts, Declaration, Entry, Page, Upload},
        publish_wire::{Begin, Envelope, Reply, Request, Source},
        session::Hex,
    },
    control::{self, RecordBody},
    envelope::{self, Encoding, ObjectContext, ObjectType},
};
use engram_worker_harness::{
    local_http_client, runtime_or_skip, V2Credential, WorkerClient, WorkerHarness,
};
use reqwest::blocking::{Client, Response};
use serde_json::{json, Value};
use std::io::{self, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const WIRE: u64 = 64;

struct Acct {
    client: WorkerClient,
    http: Client,
    base: String,
    id: [u8; 16],
    device: [u8; 16],
    head: [u8; 32],
}

struct Cell {
    rows_read: u64,
    rows_written: u64,
    read_present: bool,
    write_present: bool,
    do_requests: i64,
    worker_requests: i64,
    class_a: i64,
    class_b: i64,
    trace: Value,
    body: String,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn id_at(n: u32) -> [u8; 16] {
    let mut id = [0; 16];
    id[12..].copy_from_slice(&n.to_be_bytes());
    id
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex<const N: usize>(text: &str) -> [u8; N] {
    let bytes = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>();
    bytes.try_into().expect("hex width")
}

fn say(line: impl AsRef<str>) {
    eprintln!("{}", line.as_ref());
    let _ = io::stderr().flush();
}

fn open(harness: &WorkerHarness, id: [u8; 16], secret: [u8; 32]) -> Acct {
    let key = SigningKey::from_bytes(&secret);
    let device = engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes());
    let record = control::sign_record(
        [0; 32],
        0,
        &key,
        RecordBody::Genesis {
            account_id: id,
            keyset_id: [0x21; 16],
            device_pseudonym: device,
            recovery_authority_pubkey: SigningKey::from_bytes(&[0x22; 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: [0x23; 32],
            wrapper_locator: [0x24; 32],
            ts: 1,
        },
    );
    let head = control::record_hash(&record);
    let mut client = harness.client_for_account(id).unwrap();
    let created = client
        .post_v2_with_timeout(
            id,
            "lifecycle",
            &json!({
                "operation": "genesis_create",
                "account_generation": 0,
                "quota_bytes": 1_000_000_000u64,
                "control_head": head,
                "control_record": control::record_to_bytes(&record),
                "device": device
            }),
            V2Credential::AccountJwt,
            Duration::from_secs(60),
        )
        .unwrap();
    assert_eq!(created.status, 200, "{}", created.text());
    client.mint_worker_token(id, &key, head, 0).unwrap();
    Acct {
        http: local_http_client()
            .timeout(Duration::from_secs(180))
            .build()
            .unwrap(),
        base: harness.base_url(),
        client,
        id,
        device,
        head,
    }
}

impl Acct {
    fn token(&self) -> &str {
        self.client.worker_token().unwrap()
    }
    fn url(&self, route: &str) -> String {
        format!("{}/a/{}/{}", self.base, hex_of(&self.id), route)
    }
    fn post_json(&self, route: &str, body: &Value) -> Response {
        self.http
            .post(self.url(route))
            .bearer_auth(self.token())
            .header("content-type", "application/json")
            .body(serde_json::to_vec(body).unwrap())
            .send()
            .unwrap_or_else(|error| panic!("{route}: {error}"))
    }
    fn publish(&self, request: Request) -> Response {
        self.post_json(
            "publish",
            &serde_json::to_value(Envelope {
                control_head: Hex(self.head),
                request,
            })
            .unwrap(),
        )
    }
    fn fixture(&self, data: Value) -> Value {
        let response = self.post_json(
            "test-v3",
            &json!({"operation": "sweep_fixture", "data": data}),
        );
        let status = response.status();
        let text = response.text().unwrap();
        assert_eq!(status, 200, "{text}");
        serde_json::from_str(&text).unwrap_or(Value::Null)
    }
    fn page(&self, bytes: Vec<u8>) -> Response {
        self.http
            .post(self.url("publish"))
            .bearer_auth(self.token())
            .header("content-type", "application/octet-stream")
            .header("x-engram-operation", "v3.commit_page")
            .body(bytes)
            .send()
            .unwrap()
    }
}

fn header_u64(response: &Response, name: &str) -> Option<u64> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
}

fn usage(acct: &Acct) -> (i64, i64, i64, i64) {
    let value = acct.fixture(json!({"action": "usage"}));
    (
        value["do_requests"].as_i64().unwrap_or(0),
        value["worker_requests"].as_i64().unwrap_or(0),
        value["r2_class_a_ops"].as_i64().unwrap_or(0),
        value["r2_class_b_ops"].as_i64().unwrap_or(0),
    )
}

fn measure(acct: &Acct, name: &str, call: impl FnOnce() -> Response) -> Cell {
    let before = usage(acct);
    acct.fixture(json!({"action": "trace_clear"}));
    let response = call();
    let status = response.status();
    let read_present = header_u64(&response, "x-engram-rows-read").is_some();
    let write_present = header_u64(&response, "x-engram-rows-written").is_some();
    let rows_read = header_u64(&response, "x-engram-rows-read").unwrap_or(0);
    let rows_written = header_u64(&response, "x-engram-rows-written").unwrap_or(0);
    let attempted = response
        .headers()
        .get("x-engram-test-r2-put")
        .and_then(|value| value.to_str().ok())
        == Some("attempted");
    let body = response.text().unwrap_or_default();
    if status != 200 {
        panic!("{name}: HTTP {status}: {body}");
    }
    let trace = acct.fixture(json!({"action": "trace"}));
    let after = usage(acct);
    let cell = Cell {
        rows_read,
        rows_written,
        read_present,
        write_present,
        // usage before, then trace-clear, the operation, trace-take, and usage
        // after. The three probes are not part of the operation.
        do_requests: after.0 - before.0 - 3,
        worker_requests: after.1 - before.1 - 3,
        class_a: after.2 - before.2 + i64::from(attempted),
        class_b: after.3 - before.3,
        trace,
        body,
    };
    say(format!(
        "COST_CELL {name} W={} R={} Dq={} Wq={} A={} B={} headers={}/{} trace={}",
        cell.rows_written,
        cell.rows_read,
        cell.do_requests,
        cell.worker_requests,
        cell.class_a,
        cell.class_b,
        cell.write_present,
        cell.read_present,
        cell.trace
    ));
    cell
}

fn claims(ids: &[u32], manifest: u32) -> Vec<PublishClaim> {
    ids.iter()
        .map(|n| PublishClaim {
            object_id: id_at(*n),
            object_type: if *n == manifest {
                ObjectType::Manifest as u8
            } else {
                ObjectType::Chunk as u8
            },
            wire_len: WIRE,
            wire_b3: [0; 32],
        })
        .collect()
}

fn measured_claim(
    acct: &Acct,
    name: &str,
    pub_id: u8,
    seq: u64,
    ids: &[u32],
    manifest: u32,
) -> Cell {
    let ids = ids.to_vec();
    measure(acct, name, || {
        acct.publish(Request::ClaimBatch {
            pub_id: Hex([pub_id; 16]),
            batch_seq: seq,
            claims: claims(&ids, manifest),
        })
    })
}

fn receipt_batch(acct: &Acct, pub_id: u8, seq: u64, ids: &[u32], manifest: u32) -> Vec<Upload> {
    let value = acct.fixture(json!({
        "action": "upload_receipts",
        "pub_id": hex_of(&[pub_id; 16]),
        "batch_seq": seq
    }));
    let batch_id = decode_hex::<16>(value["batch_id"].as_str().expect("batch id"));
    let receipts = value["receipts"].as_array().expect("receipts");
    assert_eq!(receipts.len(), ids.len(), "receipts for batch {seq}");
    ids.iter()
        .zip(receipts)
        .map(|(n, receipt)| Upload {
            claim: claims(&[*n], manifest).pop().unwrap(),
            batch_id,
            receipt: decode_hex(receipt.as_str().unwrap()),
        })
        .collect()
}

/// Reserve, claim, stage and commit one publication. `reused` ids already live
/// in `source_rank`; `new_ids` are claimed. Returns billed writes of the
/// publish steps and the committed manifest.
fn publish_shape(
    acct: &Acct,
    label: &str,
    pub_id: u8,
    rank: u64,
    start: u32,
    reused: u32,
    new_ids: u32,
    expected: Option<[u8; 16]>,
    source_rank: u64,
) -> (u64, [u8; 16]) {
    let manifest = start + reused;
    let total = reused + new_ids;
    say(format!(
        "COST_SHAPE {label} closure={total} new={new_ids} source_rank={source_rank}"
    ));
    acct.fixture(json!({
        "action": "seed_retained",
        "device": hex_of(&acct.device),
        "rank": source_rank,
        "start": start,
        "count": reused
    }));
    let bytes = u64::from(new_ids) * WIRE;
    let reserve = measure(acct, &format!("{label} reserve"), || {
        acct.publish(Request::Reserve {
            pub_id: Hex([pub_id; 16]),
            bytes,
            expires_at: now_ms() + 3_600_000,
            sources: vec![Source {
                device: Hex(acct.device),
                rank: source_rank,
            }],
        })
    });
    let ids = (start + reused..start + total).collect::<Vec<_>>();
    let mut claim_writes = 0u64;
    for (index, chunk) in ids.chunks(4096).enumerate() {
        claim_writes += measured_claim(
            acct,
            &format!("{label} claim {}", index + 1),
            pub_id,
            index as u64 + 1,
            chunk,
            manifest,
        )
        .rows_written;
    }
    let mut uploads = Vec::new();
    for (index, chunk) in ids.chunks(4096).enumerate() {
        uploads.extend(receipt_batch(
            acct,
            pub_id,
            index as u64 + 1,
            chunk,
            manifest,
        ));
    }
    uploads.sort_by_key(|upload| upload.claim.object_id);
    let members = (start..start + total).map(id_at).collect::<Vec<_>>();
    let declaration = Declaration {
        entries: vec![Entry {
            pseudonym: [0x01; 16],
            disposition: 0,
            members,
        }],
        uploads,
    };
    let counts = Counts {
        entries: 1,
        members: declaration.entries[0].members.len() as u64,
        uploads: declaration.uploads.len() as u64,
    };
    let payload = declaration.encode().expect("declaration");
    let pages = payload
        .chunks(publication::PAGE_MAX - publication::PAGE_HEADER)
        .enumerate()
        .map(|(index, chunk)| {
            Page {
                pub_id: [pub_id; 16],
                page_index: index as u64,
                control_head: acct.head,
                payload: chunk.to_vec(),
            }
            .encode()
            .unwrap()
        })
        .collect::<Vec<_>>();
    let begin = Begin {
        pub_id: Hex([pub_id; 16]),
        device: Hex(acct.device),
        rank,
        manifest_id: Hex(id_at(manifest)),
        expected_manifest_id: expected.map(Hex),
        head_hash: Hex([0x11; 32]),
        entry_count: counts.entries,
        member_count: counts.members,
        upload_count: counts.uploads,
        page_count: pages.len() as u64,
        commitment: Hex(publication::commitment(
            [pub_id; 16],
            acct.device,
            rank,
            counts,
            acct.head,
            &pages,
        )
        .unwrap()),
    };
    let begun = measure(acct, &format!("{label} begin"), || {
        acct.publish(Request::CommitBegin(begin.clone()))
    });
    let mut page_writes = 0u64;
    for (index, page) in pages.into_iter().enumerate() {
        page_writes +=
            measure(acct, &format!("{label} page {index}"), || acct.page(page)).rows_written;
    }
    let chunks_before = acct.fixture(json!({"action": "query", "sql": "SELECT COUNT(*) AS n FROM v3_set_chunks"}));
    let committed = measure(acct, &format!("{label} commit"), || {
        acct.publish(Request::Commit {
            pub_id: Hex([pub_id; 16]),
            device: Hex(acct.device),
            rank,
            manifest_id: Hex(id_at(manifest)),
            head_hash: Hex([0x11; 32]),
        })
    });
    let chunks_after = acct.fixture(json!({"action": "query", "sql": "SELECT COUNT(*) AS n FROM v3_set_chunks"}));
    say(format!(
        "COST_CHUNKS {label} before={chunks_before} after={chunks_after}"
    ));
    let total_writes = reserve.rows_written
        + claim_writes
        + begun.rows_written
        + page_writes
        + committed.rows_written;
    say(format!(
        "COST_PUBLISH {label} closure={total} new={new_ids} pages={} W={total_writes} commit_body={}",
        begin.page_count,
        committed.body
    ));
    let reply: Reply = serde_json::from_str(&committed.body)
        .unwrap_or_else(|error| panic!("{label} commit reply: {error}: {}", committed.body));
    let Reply::HeadCasCommitted { manifest_id, .. } = reply else {
        panic!("{label} unexpected commit reply {}", committed.body);
    };
    (total_writes, manifest_id.0)
}

fn one_put(acct: &Acct) {
    let id = [0xEE; 16];
    let context = ObjectContext {
        account_id: acct.id,
        keyset_id: [0x21; 16],
        key_epoch: 0,
        object_type: ObjectType::Manifest,
        object_id: id,
        encoding: Encoding::Raw,
    };
    let wire = envelope::seal(&[9; 32], &context, &[9; 24], &[9; 32]).unwrap();
    let claim = PublishClaim {
        object_id: id,
        object_type: ObjectType::Manifest as u8,
        wire_len: wire.len() as u64,
        wire_b3: *blake3::hash(&wire).as_bytes(),
    };
    acct.fixture(json!({"action": "trace_clear"}));
    let reserved = acct.publish(Request::Reserve {
        pub_id: Hex([9; 16]),
        bytes: claim.wire_len,
        expires_at: now_ms() + 3_600_000,
        sources: vec![],
    });
    assert_eq!(reserved.status(), 200, "{}", reserved.text().unwrap());
    let claimed = acct.publish(Request::ClaimBatch {
        pub_id: Hex([9; 16]),
        batch_seq: 1,
        claims: vec![claim.clone()],
    });
    let text = {
        let status = claimed.status();
        let text = claimed.text().unwrap();
        assert_eq!(status, 200, "{text}");
        text
    };
    let Reply::Claimed {
        batch_id,
        expires_at,
        receipts,
    } = serde_json::from_str(&text).unwrap()
    else {
        panic!("put claim: {text}");
    };
    let header = ClaimHeader {
        batch_id: batch_id.0,
        object_type: claim.object_type,
        wire_len: claim.wire_len,
        wire_b3: claim.wire_b3,
        expires_at,
        mac: receipts[0].0,
    };
    measure(acct, "object put", || {
        acct.http
            .put(format!("{}/o/{}", acct.base, hex_of(&id)))
            .bearer_auth(acct.token())
            .header(CLAIM_HEADER, header.encode())
            .body(wire.clone())
            .send()
            .unwrap()
    });
}

fn lease_renewal(acct: &Acct) {
    let instance = hex_of(&[0x44; 16]);
    let acquired = acct.post_json(
        "session",
        &json!({"operation": "v3.device_lease", "instance_id": instance}),
    );
    assert_eq!(acquired.status(), 200, "{}", acquired.text().unwrap());
    measure(acct, "device lease renewal", || {
        acct.post_json(
            "session",
            &json!({"operation": "v3.device_lease_renew", "term": 1, "instance_id": instance}),
        )
    });
}

fn retained_claim_bound(acct: &Acct) {
    acct.fixture(json!({"action": "trace_clear"}));
    let reserved = acct.publish(Request::Reserve {
        pub_id: Hex([8; 16]),
        bytes: WIRE * 2,
        expires_at: now_ms() + 3_600_000,
        sources: vec![],
    });
    assert_eq!(reserved.status(), 200, "{}", reserved.text().unwrap());
    let cold = measured_claim(
        acct,
        "claim without retained batches",
        8,
        1,
        &[900_000],
        900_000,
    );
    acct.fixture(json!({"action": "retained_batches", "count": 1000}));
    let warm = measured_claim(
        acct,
        "claim with 1000 retained batches",
        8,
        2,
        &[900_001],
        900_001,
    );
    say(format!(
        "COST_RETAINED cold_W={} warm_W={} cold_R={} warm_R={}",
        cold.rows_written, warm.rows_written, cold.rows_read, warm.rows_read
    ));
}

#[test]
fn measure_design_cells() {
    let Some(runtime) = runtime_or_skip() else {
        return;
    };
    let harness = WorkerHarness::start(runtime, &[]).unwrap();
    let probe = open(&harness, [0x70; 16], [0x30; 32]);
    probe.fixture(json!({"action": "init"}));
    retained_claim_bound(&probe);
    one_put(&probe);
    lease_renewal(&probe);
    let acct = open(&harness, [0x71; 16], [0x31; 32]);
    acct.fixture(json!({"action": "init"}));
    say("COST_READY");
    let (small_writes, small_manifest) =
        publish_shape(&acct, "growth8k", 1, 2, 0, 7_999, 1, None, 1);
    let (large_writes, large_manifest) = publish_shape(
        &acct,
        "growth57k",
        2,
        4,
        100_000,
        56_999,
        1,
        Some(small_manifest),
        3,
    );
    let (s1_writes, _) = publish_shape(
        &acct,
        "s1",
        3,
        6,
        1_000_000,
        49_000,
        8_000,
        Some(large_manifest),
        5,
    );
    say(format!(
        "COST_GROWTH small_W={small_writes} large_W={large_writes} s1_W={s1_writes}"
    ));
    let retention = measure(&acct, "retention alarm", || {
        acct.post_json(
            "test-v3",
            &json!({"operation": "run_alarm", "task": "Retention"}),
        )
    });
    say(format!(
        "COST_DONE s1_W={s1_writes} retention_W={}",
        retention.rows_written
    ));
}
