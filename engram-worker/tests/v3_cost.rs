//! Measures SQL rows, requests and R2 operations in local workerd. Write caps
//! name the rows observed in the baseline. Unspecified counters are report-only;
//! background read bounds additionally catch SQL repeated per stored object.
#![cfg(not(target_arch = "wasm32"))]

use ed25519_dalek::SigningKey;
use engram_core::{
    client_ops::PublishClaim,
    cloud::token::{AncestryHeader, TokenHeaderBody},
    cloud::v3::{
        claim::{ClaimHeader, CLAIM_HEADER},
        idset,
        publication::{self, Counts, Declaration, Entry, Page, Upload},
        publish_wire::{Begin, Envelope, Reply, Request, Source},
        session::Hex,
        session::{Header, SessionRequest, SetUpdate, Uploaded},
        session_wire,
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

#[path = "v3_cost/cloud_writes.rs"]
mod cloud_writes;
#[path = "v3_cost/cold_activation.rs"]
mod cold_activation;
#[path = "v3_cost/generation_sizes.rs"]
mod generation_sizes;
#[path = "v3_cost/nonces.rs"]
mod nonces;
#[path = "v3_cost/pin_renewal.rs"]
mod pin_renewal;
#[path = "v3_cost/pinned_read_meter.rs"]
mod pinned_read_meter;
#[path = "v3_cost/recovery_copies.rs"]
mod recovery_copies;
#[path = "v3_cost/recovery_renew.rs"]
mod recovery_renew;
#[path = "v3_cost/request_history.rs"]
mod request_history;
#[path = "v3_cost/roster_reads.rs"]
mod roster_reads;
#[path = "v3_cost/session_receipts.rs"]
mod session_receipts;

const WIRE: u64 = 64;
const FLOOR_INDEX_WRITES: u64 = 2;

struct Acct {
    client: WorkerClient,
    http: Client,
    base: String,
    id: [u8; 16],
    device: [u8; 16],
    head: [u8; 32],
    key: SigningKey,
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

impl Cell {
    fn gate(
        &self,
        name: &str,
        writes: u64,
        do_requests: Option<i64>,
        worker_requests: Option<i64>,
        class_a: Option<i64>,
        class_b: Option<i64>,
    ) {
        assert!(
            self.rows_written <= writes,
            "{name}: W={} > {writes}",
            self.rows_written
        );
        if let Some(cap) = do_requests {
            assert_eq!(self.do_requests, cap, "{name}: expected request counter");
        }
        if let Some(cap) = worker_requests {
            assert_eq!(
                self.worker_requests, cap,
                "{name}: expected edge request counter"
            );
        }
        if let Some(cap) = class_a {
            assert_eq!(
                self.class_a, cap,
                "{name}: expected actual R2 Class A calls"
            );
        }
        if let Some(cap) = class_b {
            assert_eq!(
                self.class_b, cap,
                "{name}: expected actual R2 Class B calls"
            );
        }
        assert!(
            self.do_requests >= 0
                && self.worker_requests >= 0
                && self.class_a >= 0
                && self.class_b >= 0,
            "{name}: counter subtraction must not hide an operation"
        );
    }

    fn gate_session_statements(&self, name: &str, reads: u64, writes: u64) {
        let statements = self.trace["reads_by_statement_calls_rows"]
            .as_object()
            .expect("SQL statement trace");
        let calls = |filter: fn(&str) -> bool| -> u64 {
            statements
                .iter()
                .filter(|(sql, _)| filter(sql))
                .map(|(_, counts)| counts[0].as_u64().unwrap())
                .sum()
        };
        assert_eq!(
            calls(|sql| sql.starts_with("CREATE TABLE IF NOT EXISTS v3_device_leases")),
            1,
            "{name}: session handler and lease fence must share one schema pass"
        );
        assert_eq!(
            calls(|sql| sql.contains("LEFT JOIN v2_account_incarnation")),
            1,
            "{name}: request finish must use one account snapshot"
        );
        assert_eq!(
            calls(|sql| sql == "SELECT incarnation FROM v2_account_incarnation WHERE id=1"),
            2,
            "{name}: only request entry and the post-await rearm may read incarnation again"
        );
        assert!(
            self.rows_read <= reads,
            "{name}: {} > {reads} reads",
            self.rows_read
        );
        self.gate(name, writes, Some(1), Some(1), None, None);
    }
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
    let acct = Acct {
        http: local_http_client()
            .timeout(Duration::from_secs(180))
            .build()
            .unwrap(),
        base: harness.base_url(),
        client,
        id,
        device,
        head,
        key,
    };
    let paused = acct.post_json(
        "test-v3",
        &json!({"operation":"manual_alarms", "paused":true}),
    );
    assert_eq!(paused.status(), 200, "{}", paused.text().unwrap());
    acct
}

impl Acct {
    fn hook(&self, command: Value) -> Response {
        self.post_json("test-v3", &command)
    }
    fn run(&self, task: &str) -> Response {
        self.hook(json!({"operation":"run_alarm", "task":task}))
    }
    fn phase(&self, phase: &str) -> Response {
        self.hook(json!({"operation":"run_sweep_phase", "phase":phase}))
    }
    fn offset(&self, ms: u64) {
        let response = self.hook(json!({"operation":"clock_offset", "offset_ms":ms}));
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    }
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
    fn audit_sequence(&self) -> u64 {
        self.fixture(json!({"action":"query","sql":"SELECT audit_mutation_seq AS seq FROM v2_registers WHERE id=1"}))[0]["seq"]
            .as_u64().unwrap()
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

fn wrapper_wire(len: usize) -> Vec<u8> {
    let mut wire = vec![0x7a; len];
    wire[..4].copy_from_slice(b"ENGW");
    wire
}

fn wrapper_request(
    acct: &Acct,
    method: reqwest::Method,
    locator: [u8; 32],
) -> reqwest::blocking::RequestBuilder {
    acct.http
        .request(
            method,
            format!("{}/wrapper/{}", acct.base, hex_of(&locator)),
        )
        .bearer_auth(acct.client.account_jwt())
}

/// Upload as the account's device does once genesis has committed: under its
/// worker token, signed for key epoch 1. These callers upload before any
/// rotation, while the committed key epoch is still 0.
fn wrapper_put(acct: &Acct, locator: [u8; 32], wire: &[u8]) -> Response {
    wrapper_put_at(acct, locator, wire, 1)
}

/// `wrapper_put` signed for `epoch`, the committed key epoch plus one.
fn wrapper_put_at(acct: &Acct, locator: [u8; 32], wire: &[u8], epoch: u64) -> Response {
    let mut request = acct
        .http
        .put(format!("{}/wrapper/{}", acct.base, hex_of(&locator)))
        .bearer_auth(acct.client.worker_token().unwrap())
        .body(wire.to_vec());
    for (name, value) in
        engram_worker_harness::signed_wrapper_headers(acct.id, &acct.key, &locator, wire, epoch)
    {
        request = request.header(name, value);
    }
    request.send().unwrap()
}

fn wrapper_get(acct: &Acct, locator: [u8; 32]) -> Response {
    wrapper_request(acct, reqwest::Method::GET, locator)
        .send()
        .unwrap()
}

fn wrapper_rotate(
    acct: &Acct,
    head: [u8; 32],
    seq: u64,
    epoch: u32,
    locator: [u8; 32],
    wire: &[u8],
) -> control::ControlRecord {
    control::sign_record(
        head,
        seq,
        &acct.key,
        RecordBody::KeyRotate {
            new_key_epoch: epoch,
            new_wrapper_locator: locator,
            new_wrapper_ct_hash: *blake3::hash(wire).as_bytes(),
            new_recovery_authority_pubkey: SigningKey::from_bytes(&[0x25; 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: [0x56; 32],
            ts: seq + 1,
        },
    )
}

fn append_wrapper_rotation(acct: &mut Acct, record: &control::ControlRecord) {
    let head = control::record_hash(record);
    let response = acct.post_json(
        "roster",
        &json!({
            "operation": "control_head_cas", "expected_head": record.parent,
            "new_head": head, "seq": record.seq,
            "record": control::record_to_bytes(record), "devices": [acct.device],
        }),
    );
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    acct.head = head;
    acct.client
        .mint_worker_token(acct.id, &acct.key, head, 0)
        .unwrap();
}

fn wrapper_alarm(acct: &Acct) {
    let response = acct.post_json("test-usage", &json!({"op":"wrapper_retirement_alarm"}));
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());
}

fn wrapper_sql(harness: &mut WorkerHarness, acct: &Acct) -> (i64, i64, i64, i64) {
    harness.with_worker_stopped(|persist| {
        let (db, _) = engram_worker_harness::open_account_do(persist, acct.id)?;
        db.query_row(
            "SELECT used_bytes,wrapper_bytes,(SELECT COUNT(*) FROM v2_wrappers),(SELECT COUNT(*) FROM v2_wrapper_deletes) FROM v2_registers WHERE id=1",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).map_err(|error| error.to_string())
    }).unwrap()
}

#[test]
fn wrapper_retirement_commits_refund_and_retries_r2_after_restart() {
    let Some(runtime) = runtime_or_skip() else {
        return;
    };
    let mut harness = WorkerHarness::start(runtime, &[]).unwrap();
    let mut acct = open(&harness, [0x81; 16], [0x51; 32]);
    let genesis = [0x24; 32];
    let first = [0x61; 32];
    let current = [0x62; 32];
    let unnamed = [0x63; 32];
    let first_wire = wrapper_wire(103);
    let current_wire = wrapper_wire(110);
    for (locator, wire) in [
        (genesis, wrapper_wire(81)),
        (first, first_wire.clone()),
        (unnamed, wrapper_wire(96)),
    ] {
        let response = wrapper_put(&acct, locator, &wire);
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    }
    let class_a = |acct: &Acct| {
        let response = acct.post_json("test-usage", &json!({"op":"counts"}));
        let status = response.status();
        let body = response.text().unwrap();
        assert_eq!(status, 200, "{body}");
        serde_json::from_str::<Value>(&body).unwrap()["r2_class_a_ops"]
            .as_u64()
            .unwrap()
    };
    let before = class_a(&acct);
    let rotate = wrapper_rotate(&acct, acct.head, 1, 1, first, &first_wire);
    append_wrapper_rotation(&mut acct, &rotate);
    for (locator, name) in [(genesis, "named by genesis"), (unnamed, "never named")] {
        assert_eq!(
            wrapper_get(&acct, locator).status(),
            404,
            "the completed rotation must delete the copy {name} from R2"
        );
    }
    assert_eq!(class_a(&acct), before, "recovery-copy deletion is free");
    assert_eq!(wrapper_get(&acct, first).status(), 200);
    assert_eq!(wrapper_sql(&mut harness, &acct), (103, 103, 1, 0));

    let uploaded = wrapper_put_at(&acct, current, &current_wire, 2);
    assert_eq!(uploaded.status(), 200, "{}", uploaded.text().unwrap());
    let armed = acct.post_json("test-usage", &json!({"op":"wrapper_delete_fail_once"}));
    assert_eq!(armed.status(), 200, "{}", armed.text().unwrap());
    let rotate = wrapper_rotate(&acct, acct.head, 2, 2, current, &current_wire);
    append_wrapper_rotation(&mut acct, &rotate);
    assert_eq!(
        wrapper_get(&acct, first).status(),
        200,
        "the injected R2 failure must leave the object until retry"
    );
    // Inspect the committed rows and restart the instance before the retry.
    assert_eq!(wrapper_sql(&mut harness, &acct), (110, 110, 1, 1));
    let before = class_a(&acct);
    wrapper_alarm(&acct);
    assert_eq!(wrapper_get(&acct, first).status(), 404);
    assert_eq!(class_a(&acct), before, "a retried deletion is free too");
    assert_eq!(
        wrapper_get(&acct, current).bytes().unwrap().as_ref(),
        current_wire
    );
    wrapper_alarm(&acct);
    assert_eq!(wrapper_sql(&mut harness, &acct), (110, 110, 1, 0));
}

#[test]
fn wrapper_retirement_clamps_underfunded_refund_and_logs_once() {
    let Some(runtime) = runtime_or_skip() else {
        return;
    };
    let mut harness = WorkerHarness::start(runtime, &[]).unwrap();
    let mut acct = open(&harness, [0x83; 16], [0x53; 32]);
    let genesis = [0x24; 32];
    let current = [0x64; 32];
    for (locator, len) in [(genesis, 81), (current, 110)] {
        let response = wrapper_put(&acct, locator, &wrapper_wire(len));
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    }

    harness
        .with_worker_stopped(|persist| {
            let (db, _) = engram_worker_harness::open_account_do(persist, acct.id)?;
            db.execute(
                "UPDATE v2_registers SET used_bytes=23,wrapper_bytes=13 WHERE id=1",
                [],
            )
            .map_err(|error| error.to_string())
        })
        .unwrap();

    let rotation = wrapper_rotate(&acct, acct.head, 1, 1, current, &wrapper_wire(110));
    append_wrapper_rotation(&mut acct, &rotation);
    assert_eq!(wrapper_get(&acct, genesis).status(), 404);
    assert_eq!(wrapper_get(&acct, current).status(), 200);
    wrapper_alarm(&acct);

    let logs = harness.logs();
    assert_eq!(logs.matches("engram_wrapper_refund_mismatch").count(), 1);
    assert!(logs.contains(
        r#"{"engram_wrapper_refund_mismatch":1,"retired_bytes":81,"used_bytes":23,"wrapper_bytes":13}"#
    ));
    assert_eq!(wrapper_sql(&mut harness, &acct), (0, 0, 1, 0));
}

#[test]
fn wrapper_retirement_backfills_fenced_pages_and_keeps_a_reused_current_locator() {
    let Some(runtime) = runtime_or_skip() else {
        return;
    };
    let mut harness = WorkerHarness::start(runtime, &[]).unwrap();
    let mut acct = open(&harness, [0x82; 16], [0x52; 32]);
    let current = [0x24; 32];
    let unnamed = [0x50; 32];
    let next = [0x51; 32];
    let wire = wrapper_wire(96);
    let old = (1..=62u8)
        .map(|epoch| [0x80 + epoch; 32])
        .collect::<Vec<_>>();
    for locator in old.iter().copied().chain([current, unnamed]) {
        let response = wrapper_put(&acct, locator, &wire);
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    }
    let full = wrapper_put(&acct, next, &wire);
    assert_eq!(full.status(), 409);
    assert_eq!(
        serde_json::from_str::<Value>(&full.text().unwrap()).unwrap()["code"],
        "wrapper_count_limit"
    );

    // Seed a pre-deploy chain with more than one page of records. The latest
    // epoch deliberately points back to the locator already named by genesis.
    let mut history = Vec::new();
    let mut head = acct.head;
    for (index, locator) in old.iter().copied().enumerate() {
        let epoch = index as u32 + 1;
        let record = wrapper_rotate(&acct, head, u64::from(epoch), epoch, locator, &wire);
        head = control::record_hash(&record);
        history.push(record);
    }
    for seq in 63..=68 {
        let record = control::sign_record(
            head,
            seq,
            &acct.key,
            RecordBody::GcPlan {
                plan_digest: [0x29; 32],
                sweep_epoch: seq,
                ts: seq + 1,
            },
        );
        head = control::record_hash(&record);
        history.push(record);
    }
    let latest = wrapper_rotate(&acct, head, 69, 63, current, &wire);
    let head = control::record_hash(&latest);
    history.push(latest);
    harness
        .with_worker_stopped(|persist| {
            let (mut db, _) = engram_worker_harness::open_account_do(persist, acct.id)?;
            let seed = || -> rusqlite::Result<()> {
                let tx = db.transaction()?;
                for record in history {
                    tx.execute(
                        "INSERT INTO v2_control_chain(seq,wire) VALUES(?,?)",
                        rusqlite::params![
                            i64::try_from(record.seq).unwrap(),
                            control::record_to_bytes(&record)
                        ],
                    )?;
                }
                tx.execute(
                    "UPDATE v2_control_meta SET control_head=? WHERE id=1",
                    [head],
                )?;
                tx.execute("DELETE FROM v2_wrapper_backfill", [])?;
                tx.commit()
            };
            seed().map_err(|error| error.to_string())
        })
        .unwrap();
    acct.head = head;
    acct.client
        .mint_worker_token(acct.id, &acct.key, head, 0)
        .unwrap();

    wrapper_alarm(&acct);
    assert_eq!(wrapper_get(&acct, old[61]).status(), 404);
    assert_eq!(
        wrapper_get(&acct, old[0]).status(),
        200,
        "the first alarm may read only one history page"
    );
    // The next invocation must resume the durable cursor after eviction.
    assert_eq!(wrapper_sql(&mut harness, &acct), (672, 672, 7, 0));
    wrapper_alarm(&acct);
    assert_eq!(wrapper_sql(&mut harness, &acct), (192, 192, 2, 0));
    assert_eq!(wrapper_get(&acct, old[0]).status(), 404);
    assert_eq!(wrapper_get(&acct, current).bytes().unwrap().as_ref(), wire);
    assert_eq!(wrapper_get(&acct, unnamed).bytes().unwrap().as_ref(), wire);

    // The seeded history committed key epoch 63, so the next upload is
    // signed for epoch 64.
    assert_eq!(
        wrapper_put_at(&acct, next, &wire, 64).status(),
        200,
        "the full account can now stage a wrapper"
    );
    // A later append can also name the same wrapper as the previous epoch.
    let repeated = wrapper_rotate(&acct, acct.head, 70, 64, current, &wire);
    append_wrapper_rotation(&mut acct, &repeated);
    assert_eq!(wrapper_get(&acct, current).bytes().unwrap().as_ref(), wire);
    assert_eq!(wrapper_sql(&mut harness, &acct), (96, 96, 1, 0));
}

fn total(name: &str, cells: &[Cell]) -> Cell {
    let cell = Cell {
        rows_read: cells.iter().map(|c| c.rows_read).sum(),
        rows_written: cells.iter().map(|c| c.rows_written).sum(),
        read_present: true,
        write_present: true,
        do_requests: cells.iter().map(|c| c.do_requests).sum(),
        worker_requests: cells.iter().map(|c| c.worker_requests).sum(),
        class_a: cells.iter().map(|c| c.class_a).sum(),
        class_b: cells.iter().map(|c| c.class_b).sum(),
        trace: Value::Null,
        body: String::new(),
    };
    say(format!(
        "COST_TOTAL {name} W={} R={} Dq={} Wq={} A={} B={}",
        cell.rows_written,
        cell.rows_read,
        cell.do_requests,
        cell.worker_requests,
        cell.class_a,
        cell.class_b
    ));
    cell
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
    let trace_id = header_u64(&response, "x-engram-v3-trace-id");
    let edge = header_u64(&response, "x-engram-test-edge-worker-requests").map(|requests| {
        (
            requests as i64,
            header_u64(&response, "x-engram-test-edge-r2-class-a").expect("physical edge PUT count")
                as i64,
            header_u64(&response, "x-engram-test-edge-r2-class-b")
                .expect("physical edge HEAD/GET count") as i64,
        )
    });
    let body = response.text().unwrap_or_default();
    if status != 200 {
        panic!("{name}: HTTP {status}: {body}");
    }
    let all = acct.fixture(json!({"action": "trace"}));
    let writes = all["writes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|hit| hit["request"].as_u64() == trace_id)
        .cloned()
        .collect::<Vec<_>>();
    let reads = trace_id
        .and_then(|id| {
            all["reads_by_statement_calls_rows"]
                .get(id.to_string())
                .cloned()
        })
        .unwrap_or_else(|| json!({}));
    let trace = json!({"writes": writes, "reads_by_statement_calls_rows": reads});
    assert_eq!(
        trace["writes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|hit| hit["written"].as_u64().unwrap())
            .sum::<u64>(),
        rows_written,
        "{name}: every route row write must be attributed to this request"
    );
    if name.ends_with("commit") {
        let reads = trace["reads_by_statement_calls_rows"]
            .as_object()
            .expect("SQL read trace");
        let scans: u64 = reads
            .iter()
            .filter(|(sql, _)| sql.starts_with("SELECT") && sql.contains("v3_deletion_batches"))
            .map(|(_, value)| value[0].as_u64().unwrap())
            .sum();
        assert!(scans <= 3, "{name}: {scans} deletion scans; at most one per core decision, independent of closure members");
    }
    let after = usage(acct);
    let cell = Cell {
        rows_read,
        rows_written,
        read_present,
        write_present,
        // usage before, then trace-clear, the operation, trace-take, and usage
        // after. The three probes are not part of the operation. Edge cells
        // count PUT and HEAD/GET at their call sites, before hourly collection.
        do_requests: after.0 - before.0 - 3,
        worker_requests: edge.map(|e| e.0).unwrap_or(after.1 - before.1 - 3),
        class_a: edge.map(|e| e.1).unwrap_or(after.2 - before.2),
        class_b: edge.map(|e| e.2).unwrap_or(after.3 - before.3),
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
    if [
        "mark ",
        "scan ",
        "delete ",
        "ResolveAbandoned",
        "idle-day",
        "retention ",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
    {
        say(format!("COST_BODY {name} {}", cell.body));
    }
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
    let before = acct.audit_sequence();
    let cell = measure(acct, name, || {
        acct.publish(Request::ClaimBatch {
            pub_id: Hex([pub_id; 16]),
            batch_seq: seq,
            claims: claims(&ids, manifest),
        })
    });
    // Batch and reservation upserts each maintain a state/expiry index for
    // bounded settlement. Directory, register and three task writes complete
    // the admission transaction. The audit sequence advances once for the
    // transaction, inside the register write, so it adds no row.
    cell.gate("claim batch", 9, Some(1), Some(1), None, None);
    assert_eq!(acct.audit_sequence() - before, 1);
    cell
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

fn floor_fixture(acct: &Acct, data: Value) -> Value {
    let response = acct.hook(json!({"operation":"retention_fixture", "data":data}));
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    serde_json::from_str(&response.text().unwrap()).unwrap()
}

const OLD_FLOOR_HEAD: [u8; 16] = [0x55; 16];

fn seed_floor_head(acct: &Acct, entries: &[[u8; 16]]) {
    floor_fixture(
        acct,
        json!({
            "action":"seed", "device":acct.device, "rank":1, "manifest":OLD_FLOOR_HEAD,
            "full":[OLD_FLOOR_HEAD], "generation_section":[OLD_FLOOR_HEAD],
            "sections":entries.iter().map(|entry| (*entry, Vec::<[u8;16]>::new())).collect::<Vec<_>>(),
            "state":0,"at":null,"published_at":0,"head":true,"captured":entries,
        }),
    );
}

fn stage_floor_commit(acct: &Acct, entry: [u8; 16], logical_size: Option<u64>) -> Request {
    let publication = [0x61; 16];
    let rank = 2;
    let manifest = 1u32;
    let head_hash = Hex([0x33; 32]);
    let reserve = acct.publish(Request::Reserve {
        pub_id: Hex(publication),
        bytes: WIRE,
        expires_at: now_ms() + 3_600_000,
        sources: vec![Source {
            device: Hex(acct.device),
            rank: 1,
        }],
    });
    assert_eq!(reserve.status(), 200, "{}", reserve.text().unwrap());
    measured_claim(
        acct,
        "floor seed claim",
        publication[0],
        1,
        &[manifest],
        manifest,
    );
    let declaration = Declaration {
        entries: vec![Entry {
            pseudonym: entry,
            disposition: 0,
            members: vec![id_at(manifest), OLD_FLOOR_HEAD],
        }],
        uploads: receipt_batch(acct, publication[0], 1, &[manifest], manifest),
    };
    let counts = Counts {
        entries: 1,
        members: 2,
        uploads: 1,
    };
    let page = Page {
        pub_id: publication,
        page_index: 0,
        control_head: acct.head,
        payload: declaration.encode().unwrap(),
    }
    .encode()
    .unwrap();
    let begin = Begin {
        size_bytes: None,
        pub_id: Hex(publication),
        device: Hex(acct.device),
        rank,
        manifest_id: Hex(id_at(manifest)),
        expected_manifest_id: Some(Hex(OLD_FLOOR_HEAD)),
        head_hash,
        entry_count: counts.entries,
        member_count: counts.members,
        upload_count: counts.uploads,
        page_count: 1,
        commitment: Hex(publication::commitment(
            publication,
            acct.device,
            rank,
            counts,
            acct.head,
            std::slice::from_ref(&page),
        )
        .unwrap()),
    };
    let staged = acct.publish(Request::CommitBegin(begin.clone()));
    assert_eq!(staged.status(), 200, "{}", staged.text().unwrap());
    let staged = acct.page(page);
    assert_eq!(staged.status(), 200, "{}", staged.text().unwrap());
    if let Some(size_bytes) = logical_size {
        for header in [
            Begin {
                size_bytes: Some(size_bytes),
                ..begin.clone()
            },
            begin,
        ] {
            let reply = acct.publish(Request::CommitBegin(header));
            assert_eq!(reply.status(), 200, "{}", reply.text().unwrap());
        }
    }
    Request::Commit {
        pub_id: Hex(publication),
        device: Hex(acct.device),
        rank,
        manifest_id: Hex(id_at(manifest)),
        head_hash,
    }
}

fn floor_get(acct: &Acct, params: &[(&str, &str)]) -> Response {
    acct.http
        .get(acct.url("generations?floors=1"))
        .query(params)
        .bearer_auth(acct.token())
        .send()
        .unwrap()
}

fn statement_reads(cell: &Cell, predicate: impl Fn(&str) -> bool) -> (u64, u64) {
    cell.trace["reads_by_statement_calls_rows"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(sql, _)| predicate(sql))
        .fold((0, 0), |(calls, rows), (_, v)| {
            (
                calls + v[0].as_u64().unwrap(),
                rows + v[1].as_u64().unwrap(),
            )
        })
}

#[test]
fn v3_cost_commit_and_retention_floor_reads_are_keyed() {
    let h =
        WorkerHarness::start(runtime_or_skip().expect("floor costs require workerd"), &[]).unwrap();
    let sample = |id, total: u32| {
        let acct = open(&h, [id; 16], [id; 32]);
        let entries = (1_000..1_000 + total).map(id_at).collect::<Vec<_>>();
        seed_floor_head(&acct, &entries);
        let target = entries[0];
        let kept = entries[1];
        let commit = stage_floor_commit(&acct, target, None);
        let cell = measure(&acct, "entry floor commit", || acct.publish(commit));
        let writes = cell.trace["writes"].as_array().unwrap();
        assert!(
            writes
                .iter()
                .filter(|hit| hit["table"] == "v3_floors")
                .all(|hit| hit["statement"].as_str().unwrap().contains("device,head")),
            "a commit must not rewrite the device's legacy floor BLOB"
        );
        assert_eq!(
            writes
                .iter()
                .filter(|hit| hit["table"] == "v3_entry_floors")
                .count(),
            1,
            "one entry-floor row update for one captured entry"
        );
        let cost = statement_reads(&cell, |sql| {
            sql.starts_with("SELECT") && sql.contains("v3_entry_floors")
        });
        assert_eq!(
            cost,
            (4, 4),
            "all floor reads in this commit are the same captured entry"
        );
        assert_eq!(
            statement_reads(&cell, |sql| sql.starts_with("SELECT")
                && sql.contains("v3_entry_floors")
                && !sql.contains("entry IN (?)")),
            (0, 0)
        );
        assert_eq!(acct.fixture(json!({"action":"query", "sql":"SELECT rank,COUNT(*) AS n FROM v3_entry_floors GROUP BY rank ORDER BY rank"})),
            json!([{"rank":1,"n":total - 1},{"rank":2,"n":1}]));

        let device = hex_of(&acct.device);
        let entry = hex_of(&kept);
        let get = measure(&acct, "targeted entry floor", || {
            floor_get(&acct, &[("device", &device), ("entry", &entry)])
        });
        assert_eq!(
            serde_json::from_str::<Value>(&get.body).unwrap()["rows"][0]["entry"],
            entry
        );
        let get_cost = statement_reads(&get, |sql| sql.contains("v3_entry_floors"));
        assert_eq!(get_cost, (1, 1), "the targeted read uses one entry key");

        acct.fixture(
            json!({"action":"sql", "sql":"UPDATE v3_generations SET state=2 WHERE rank=1"}),
        );
        let retire = measure(&acct, "retention active floor", || acct.run("Retention"));
        let retire_cost = statement_reads(&retire, |sql| sql.contains("v3_entry_floors"));
        assert_eq!(
            retire_cost,
            (1, 1),
            "the active-rank index answers the probe without reading the floor row"
        );
        assert_eq!(
            acct.fixture(
                json!({"action":"query", "sql":"SELECT state FROM v3_generations WHERE rank=1"})
            )[0]["state"],
            2
        );
        (cost, get_cost, retire_cost)
    };
    assert_eq!(
        sample(0x64, 2),
        sample(0x65, 300),
        "unrelated floors at the displaced rank must not increase rows read"
    );
}

fn floor_projection(acct: &Acct) -> Vec<(String, u64)> {
    let mut result = Vec::new();
    let mut after = None::<String>;
    loop {
        let response = match after.as_deref() {
            Some(cursor) => floor_get(acct, &[("after", cursor)]),
            None => floor_get(acct, &[]),
        };
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
        let page: Value = serde_json::from_str(&response.text().unwrap()).unwrap();
        result.extend(page["rows"].as_array().unwrap().iter().map(|row| {
            (
                row["entry"].as_str().unwrap().to_string(),
                row["rank"].as_u64().unwrap(),
            )
        }));
        let Some(next) = page["next"].as_str() else {
            return result;
        };
        assert!(
            after.as_deref().is_none_or(|after| after < next),
            "floor pagination did not advance"
        );
        after = Some(next.to_string());
    }
}

#[test]
fn v3_cost_floor_migration_resumes_across_commit_and_release() {
    const PAGE: usize = 64;
    let mut h = WorkerHarness::start(
        runtime_or_skip().expect("floor migration requires workerd"),
        &[],
    )
    .unwrap();
    let acct = open(&h, [0x66; 16], [0x66; 32]);
    seed_floor_head(&acct, &[]);
    let entries = (1_000..1_000 + 3 * PAGE as u32 + 5)
        .map(id_at)
        .collect::<Vec<_>>();
    let captured = entries[2 * PAGE + 3];
    let released = entries[2 * PAGE + 4];
    let prior_release = entries[PAGE + 1];
    let expected = |after_commit: bool| {
        entries
            .iter()
            .filter(|entry| {
                **entry != prior_release
                    && (!after_commit || (**entry != captured && **entry != released))
            })
            .map(|entry| (hex_of(entry), 1))
            .collect::<Vec<_>>()
    };

    let mut legacy = 1u32.to_le_bytes().to_vec();
    legacy.extend((entries.len() as u32).to_le_bytes());
    for entry in &entries {
        legacy.extend(entry);
        legacy.extend(1u64.to_le_bytes());
        legacy.extend(u64::from(*entry == prior_release).to_le_bytes());
    }
    h.with_worker_stopped(|persist| {
        let (db, _) = engram_worker_harness::open_account_do(persist, acct.id)?;
        db.execute_batch(
            "DROP TABLE IF EXISTS v3_entry_floors; DROP TABLE IF EXISTS v3_floor_migration;",
        )
        .and_then(|_| {
            db.execute(
                "UPDATE v3_floors SET floors=? WHERE device=?",
                rusqlite::params![legacy, acct.device],
            )
        })
        .map_err(|error| error.to_string())?;
        Ok(())
    })
    .unwrap();
    let pause = || {
        let response = acct.hook(json!({"operation":"manual_alarms", "paused":true}));
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    };
    pause();
    assert_eq!(floor_projection(&acct), expected(false));

    let migrate = || {
        let page = measure(&acct, "floor migration page", || acct.run("Retention"));
        assert_eq!(page.body, "floor migration page complete");
        // The row, two partial indexes, compacted BLOB, and persisted cursor.
        page.gate(
            "floor migration",
            3 * PAGE as u64 + 2,
            Some(1),
            None,
            Some(0),
            Some(0),
        );
    };
    migrate();
    h.with_worker_stopped(|persist| {
        let (db, _) = engram_worker_harness::open_account_do(persist, acct.id)?;
        let cursor: (Vec<u8>, Vec<u8>) = db
            .query_row(
                "SELECT device,entry FROM v3_floor_migration WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|error| error.to_string())?;
        assert_eq!(cursor, (acct.device.to_vec(), entries[PAGE - 1].to_vec()));
        Ok(())
    })
    .unwrap();
    pause();
    assert_eq!(floor_projection(&acct), expected(false));

    let commit = stage_floor_commit(&acct, captured, None);
    let response = acct.publish(commit);
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    floor_fixture(
        &acct,
        json!({"action":"release", "device":acct.device, "entry":released, "rank":1}),
    );
    assert_eq!(floor_projection(&acct), expected(true));
    for _ in 0..3 {
        migrate();
        assert_eq!(floor_projection(&acct), expected(true));
    }
    let response = acct.run("Retention");
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    assert_eq!(
        acct.fixture(json!({"action":"query", "sql":"SELECT length(floors) AS n FROM v3_floors"}))
            [0]["n"],
        0
    );
    assert_eq!(
        acct.fixture(
            json!({"action":"query", "sql":"SELECT device IS NULL AS done FROM v3_floor_migration"})
        )[0]["done"],
        1
    );
    assert_eq!(acct.fixture(json!({"action":"query", "sql":format!(
        "SELECT rank,released FROM v3_entry_floors WHERE entry IN (x'{}',x'{}') ORDER BY entry", hex_of(&captured), hex_of(&released))})),
        json!([{"rank":2,"released":1},{"rank":1,"released":1}]));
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
) -> (u64, [u8; 16], u64, u64) {
    let source_rank = rank - 1;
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
    let before = acct.audit_sequence();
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
    // The reservation upsert maintains its state/expiry index. The quota
    // register and four expiry/scheduler task writes make up the rest. The
    // register write also advances the quota-audit sequence.
    reserve.gate("reserve", 7, Some(1), Some(1), None, None);
    assert_eq!(acct.audit_sequence() - before, 1);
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
        size_bytes: None,
        pub_id: Hex([pub_id; 16]),
        device: Hex(acct.device),
        rank,
        manifest_id: Hex(id_at(manifest)),
        expected_manifest_id: None,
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
    // One staging header row.
    begun.gate("begin", 1, Some(1), Some(1), None, None);
    let mut page_writes = 0u64;
    for (index, page) in pages.into_iter().enumerate() {
        let cell = measure(acct, &format!("{label} page {index}"), || acct.page(page));
        // One staging page row; reads are intentionally not capped.
        cell.gate("page", 1, Some(1), Some(1), None, None);
        page_writes += cell.rows_written;
    }
    let chunks_before =
        acct.fixture(json!({"action": "query", "sql": "SELECT COUNT(*) AS n FROM v3_set_chunks"}));
    let before = acct.audit_sequence();
    let committed = measure(acct, &format!("{label} commit"), || {
        acct.publish(Request::Commit {
            pub_id: Hex([pub_id; 16]),
            device: Hex(acct.device),
            rank,
            manifest_id: Hex(id_at(manifest)),
            head_hash: Hex([0x11; 32]),
        })
    });
    let batches = u64::from(new_ids).div_ceil(4096);
    // One commit transaction advances the audit sequence once, however many
    // claim batches it names.
    assert_eq!(acct.audit_sequence() - before, 1);
    let batch_reads = committed.trace["reads_by_statement_calls_rows"].as_object().unwrap().iter()
        .filter(|(sql, _)| sql.starts_with("SELECT claims AS payload FROM v3_claim_batches WHERE domain=? AND owner=? AND seq_key=?"))
        .map(|(_, value)| value[0].as_u64().unwrap()).sum::<u64>();
    assert!(batch_reads <= 4 * batches + 4,
        "{label}: {batch_reads} keyed claim-batch reads for {batches} batches; must grow with batch count, not uploads");
    let sizes =
        acct.fixture(json!({"action":"set_pages", "device":hex_of(&acct.device), "rank":rank}));
    let chunk_bytes = sizes["chunk_bytes"].as_u64().unwrap();
    assert_eq!(
        sizes["owners"].as_array().unwrap().len(),
        2,
        "GenSet plus immutable generation record"
    );
    let set_pages: u64 = sizes["owners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|owner| {
            let pages = owner["bytes"].as_u64().unwrap().div_ceil(chunk_bytes);
            assert_eq!(owner["pages"].as_u64().unwrap(), pages);
            pages
        })
        .sum();
    // The reservation and generation upserts each maintain a state index for
    // bounded maintenance. The expiry task upsert now preserves pruning of
    // terminal reservations instead of deleting the task (two extra writes).
    // Each batch transition maintains its state/expiry index for settlement.
    // The entry-floor upsert now maintains two partial indexes in place of
    // rewriting the one unindexed legacy BLOB. This shape captures one entry.
    // The quota-audit sequence advances inside the register write, so it
    // adds no row however many batches the commit names.
    let commit_writes = 19 + FLOOR_INDEX_WRITES + 2 * batches + begin.page_count + set_pages;
    committed.gate(
        "commit+mirror",
        commit_writes,
        Some(1),
        Some(1),
        Some(1),
        None,
    );
    let mirror_sql = "UPDATE v3_generations SET commit_hash=";
    let mirror_writes = committed.trace["writes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|hit| {
            hit["statement"]
                .as_str()
                .is_some_and(|sql| sql.starts_with(mirror_sql))
        })
        .map(|hit| hit["written"].as_u64().unwrap())
        .sum::<u64>();
    let mirror_reads = committed.trace["reads_by_statement_calls_rows"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(sql, _)| sql.starts_with(mirror_sql))
        .map(|(_, v)| v[1].as_u64().unwrap())
        .sum::<u64>();
    // The mirror's metadata update and PUT share commit's request and totals.
    assert_eq!(mirror_writes, 1, "one mirror-state metadata write");
    say(format!("COST_MIRROR {label} W={mirror_writes} R={mirror_reads} A={} Dq=shared Wq=shared (included in commit)",committed.class_a));
    assert_eq!(committed.rows_written, commit_writes);
    let chunks_after =
        acct.fixture(json!({"action": "query", "sql": "SELECT COUNT(*) AS n FROM v3_set_chunks"}));
    say(format!(
        "COST_CHUNKS {label} before={chunks_before} after={chunks_after}"
    ));
    let total_writes = reserve.rows_written
        + claim_writes
        + begun.rows_written
        + page_writes
        + committed.rows_written;
    // Indexed reservation/batch/generation upserts and retention of the
    // terminal expiry task contribute the fixed and per-batch costs above.
    // Each declaration page is inserted and deleted; only byte-sized
    // SetStore pages vary with the closure size. The quota-audit sequence
    // rides on each transaction's register write and adds no row.
    assert_eq!(
        total_writes,
        27 + FLOOR_INDEX_WRITES + 11 * batches + 2 * begin.page_count + set_pages
    );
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
    (total_writes, manifest_id.0, committed.rows_read, set_pages)
}

fn one_put(acct: &Acct) -> Upload {
    reserve_and_put_manifest(acct, 0, vec![])
}

fn reserve_and_put_manifest(acct: &Acct, extra_bytes: u64, sources: Vec<Source>) -> Upload {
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
        bytes: claim.wire_len + extra_bytes,
        expires_at: now_ms() + 3_600_000,
        sources,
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
    let cell = measure(acct, "object put", || {
        acct.http
            .put(format!("{}/o/{}", acct.base, hex_of(&id)))
            .bearer_auth(acct.token())
            .header(CLAIM_HEADER, header.encode())
            .body(wire.clone())
            .send()
            .unwrap()
    });
    // Edge-only request: no DO row or request, one R2 PUT and one HEAD.
    cell.gate("object put", 0, Some(0), Some(1), Some(1), None);
    assert_eq!(
        cell.class_b, 1,
        "a fresh edge PUT must count its physical existence HEAD"
    );
    let body: Value = serde_json::from_str(&cell.body).unwrap();
    Upload {
        claim,
        batch_id: batch_id.0,
        receipt: decode_hex(body["receipt"].as_str().unwrap()),
    }
}

fn publish_before_idle(acct: &Acct) -> [u8; 16] {
    // A real claim, PUT and commit arm retention through the production path;
    // directly seeding a generation would omit the account's hourly obligation.
    let upload = one_put(acct);
    let manifest = upload.claim.object_id;
    commit_restore_fixture(
        acct,
        manifest,
        Declaration {
            entries: vec![Entry {
                pseudonym: [1; 16],
                disposition: 0,
                members: vec![manifest],
            }],
            uploads: vec![upload],
        },
    );
    manifest
}

fn commit_restore_fixture(acct: &Acct, manifest: [u8; 16], declaration: Declaration) {
    let counts = Counts {
        entries: declaration.entries.len() as u64,
        members: declaration
            .entries
            .iter()
            .map(|entry| entry.members.len() as u64)
            .sum(),
        uploads: declaration.uploads.len() as u64,
    };
    let payload = declaration.encode().unwrap();
    let pages: Vec<_> = payload
        .chunks(publication::PAGE_MAX - publication::PAGE_HEADER)
        .enumerate()
        .map(|(index, chunk)| {
            Page {
                pub_id: [9; 16],
                page_index: index as u64,
                control_head: acct.head,
                payload: chunk.to_vec(),
            }
            .encode()
            .unwrap()
        })
        .collect();
    let begin = Begin {
        size_bytes: None,
        pub_id: Hex([9; 16]),
        device: Hex(acct.device),
        rank: 2,
        manifest_id: Hex(manifest),
        expected_manifest_id: None,
        head_hash: Hex([0x11; 32]),
        entry_count: counts.entries,
        member_count: counts.members,
        upload_count: counts.uploads,
        page_count: pages.len() as u64,
        commitment: Hex(publication::commitment(
            [9; 16],
            acct.device,
            2,
            counts,
            acct.head,
            &pages,
        )
        .unwrap()),
    };
    let response = acct.publish(Request::CommitBegin(begin));
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    for page in pages {
        let response = acct.page(page);
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    }
    let response = acct.publish(Request::Commit {
        pub_id: Hex([9; 16]),
        device: Hex(acct.device),
        rank: 2,
        manifest_id: Hex(manifest),
        head_hash: Hex([0x11; 32]),
    });
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    assert_eq!(
        acct.fixture(
            json!({"action":"query","sql":"SELECT COUNT(*) AS n FROM v2_tasks WHERE kind=100"})
        )[0]["n"],
        1
    );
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
    assert_eq!(
        cold.rows_written, warm.rows_written,
        "retained Committed/Resolved batches do not add writes"
    );
    // The second request sees one additional Open batch (directory and keyed
    // reads), not the 1,000 terminal batches omitted from that directory.
    assert!(
        warm.rows_read <= cold.rows_read + 6,
        "retained batch history must not become a table scan"
    );
}

#[test]
fn v3_cost_cells_and_closure_read_bound() {
    let Some(runtime) = runtime_or_skip() else {
        return;
    };
    let harness = WorkerHarness::start(runtime, &[]).unwrap();
    let probe = open(&harness, [0x70; 16], [0x30; 32]);
    probe.fixture(json!({"action": "init"}));
    retained_claim_bound(&probe);
    one_put(&probe);
    let acct = open(&harness, [0x71; 16], [0x31; 32]);
    acct.fixture(json!({"action": "init"}));
    acct.fixture(json!({"action": "inflight_deletions", "start": 4_000_000_000u32, "batches": 2, "members": 1000}));
    say("COST_READY");
    let (small_writes, _, small_reads, small_pages) =
        publish_shape(&acct, "growth8k", 1, 2, 0, 7_999, 1);
    let large = open(&harness, [0x72; 16], [0x32; 32]);
    large.fixture(json!({"action": "init"}));
    large.fixture(json!({"action": "inflight_deletions", "start": 4_000_000_000u32, "batches": 2, "members": 1000}));
    let (large_writes, _, large_reads, large_pages) =
        publish_shape(&large, "growth57k", 2, 4, 100_000, 56_999, 1);
    assert_eq!(
        large_writes - small_writes,
        large_pages - small_pages,
        "only SetStore byte pages grow when the closure grows"
    );
    assert!(
        large_reads <= small_reads + 2 * (large_pages - small_pages),
        "commit reads may grow with set pages, never closure ids: {small_reads} -> {large_reads}"
    );
    let s1 = open(&harness, [0x73; 16], [0x33; 32]);
    s1.fixture(json!({"action": "init"}));
    s1.fixture(json!({"action": "inflight_deletions", "start": 4_000_000_000u32, "batches": 2, "members": 1000}));
    let (s1_writes, _, _, _) = publish_shape(&s1, "s1", 3, 6, 1_000_000, 49_000, 8_000);
    // The 8,000 new objects need two claim batches. Budget their indexed
    // upserts; reused IDs still add only set pages.
    assert!(
        s1_writes <= 68 + FLOOR_INDEX_WRITES,
        "S1 writes={s1_writes}, above the publish budget"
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
    // No generation writes. The retry, cursor, and next-deadline updates
    // bill 3 + 1 + 3 rows and keep interrupted passes scheduled.
    retention.gate("idle retention", 7, Some(1), None, None, None);
    say(format!(
        "COST_DONE s1_W={s1_writes} retention_W={}",
        retention.rows_written
    ));
}

#[test]
fn claim_uncharged_misses_reuse_the_predecessor_interval() {
    let h =
        WorkerHarness::start(runtime_or_skip().expect("claim costs require workerd"), &[]).unwrap();
    let acct = open(&h, [0xcb; 16], [0xcc; 32]);
    acct.fixture(json!({"action":"init"}));
    acct.fixture(
        json!({"action":"candidate","id":id_at(1),"bytes":7,"first_seen":0,"uncharged":true}),
    );
    assert_eq!(
        acct.publish(Request::Reserve {
            pub_id: Hex([1; 16]),
            bytes: 257 * WIRE,
            expires_at: now_ms() + 60_000,
            sources: vec![],
        })
        .status(),
        200
    );
    let rejected = acct.publish(Request::ClaimBatch {
        pub_id: Hex([1; 16]),
        batch_seq: 1,
        claims: claims(&[0, 1], 0),
    });
    assert_eq!(rejected.status(), 409, "{}", rejected.text().unwrap());
    let cell = measure(&acct, "after uncharged page", || {
        acct.publish(Request::ClaimBatch {
            pub_id: Hex([1; 16]),
            batch_seq: 1,
            claims: claims(&(10..266).collect::<Vec<_>>(), 10),
        })
    });
    let reads = cell.trace["reads_by_statement_calls_rows"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(sql, _)| sql.contains("FROM v3_uncharged WHERE first_id"))
        .map(|(_, v)| v[0].as_u64().unwrap())
        .sum::<u64>();
    assert!(
        reads <= 2,
        "the same predecessor interval took {reads} queries"
    );
}

#[test]
fn v3_cost_claim_batch_reads_follow_batch_count() {
    let h = WorkerHarness::start(
        runtime_or_skip().expect("claim scale requires workerd"),
        &[],
    )
    .unwrap();
    for (byte, label, uploads) in [(0x74, "batch8k", 8_000), (0x75, "batch57k", 57_000)] {
        let acct = open(&h, [byte; 16], [byte; 32]);
        acct.fixture(json!({"action":"init"}));
        publish_shape(&acct, label, 1, 2, 0, 1, uploads);
    }
}

fn cleanup_cells(acct: &Acct, live: u32) -> Vec<Cell> {
    acct.fixture(json!({"action":"init"}));
    acct.fixture(json!({"action":"seed_retained","device":hex_of(&acct.device),"rank":1,"start":1_000_000,"count":live}));
    let sizes = acct.fixture(json!({"action":"set_pages","device":hex_of(&acct.device),"rank":1}));
    let pages: u64 = sizes["owners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["pages"].as_u64().unwrap())
        .sum();
    acct.fixture(json!({"action":"objects","count":1000}));
    acct.fixture(json!({"action":"candidates","count":1000,"bytes":7}));
    acct.fixture(json!({"action":"sql","sql":"UPDATE v2_registers SET used_bytes=7000,claimed_bytes=7000,claimed_objects=1000,abandoned_kept_bytes=7000,abandoned_kept_objects=1000 WHERE id=1"}));
    assert!(
        acct.fixture(json!({"action":"inspect"}))["progress"].is_null(),
        "manual alarm control must preserve the work until measurement"
    );
    let mark = measure(acct, &format!("mark {live}"), || acct.phase("Mark"));
    let scan = measure(acct, &format!("scan 1000/{live}"), || acct.phase("Scan"));
    let range_lookups = scan.trace["reads_by_statement_calls_rows"]
        .get("SELECT * FROM (SELECT chunk,first_id,bytes,min_deadline FROM v3_uncharged WHERE first_id<=?1 ORDER BY first_id DESC LIMIT 1) UNION ALL SELECT chunk,first_id,bytes,min_deadline FROM v3_uncharged WHERE first_id>?1 AND first_id<=?2")
        .map(|count| count[0].as_u64().unwrap())
        .unwrap_or(0);
    assert_eq!(
        range_lookups, 1,
        "uncharged membership is read once per complete R2 page, not per listed key"
    );
    assert_eq!(
        acct.fixture(json!({"action":"inspect"}))["progress"]["phase"],
        "Delete"
    );
    acct.fixture(json!({"action":"step_limit","steps":1}));
    let parts = (0..3)
        .map(|step| {
            measure(acct, &format!("delete {live} step {step}"), || {
                acct.phase("Delete")
            })
        })
        .collect::<Vec<_>>();
    let deletion = total(&format!("delete1000/{live}"), &parts);
    let stats = acct.fixture(json!({"action":"stats"}));
    assert_eq!(stats["members"], 1000);
    assert_eq!(stats["batches"], 1);
    assert_eq!(
        acct.fixture(json!({"action":"query","sql":"SELECT state FROM v3_deletion_batches"}))[0]
            ["state"],
        2
    );
    // Mark: sweep row twice, three task writes, and one BLOB row per page.
    mark.gate("mark", 5 + pages, Some(1), None, None, None);
    // Complete scan: sweep 2, tasks 11, register/directory 1 each, abandoned
    // page replace 2, and mark pages. The budget includes room for schema setup.
    scan.gate("scan1000", 23 + pages, None, None, Some(1), None);
    // Claim/intent/confirm: registers 2, deletion batch 3, abandoned page
    // delete 1 and task writes 3. The intent PUT is the only Class A call;
    // R2 does not charge for the batch delete.
    deletion.gate("delete1000", 9, Some(3), None, Some(1), None);
    assert!(
        mark.rows_read <= 34 + 3 * pages,
        "mark reads grow only with BLOB pages"
    );
    // The indexed uncharged range has two seeks: the predecessor and the
    // first_id interval. The alarm rearm's indexed MIN(deadline) also reads the
    // row of the background task that drops the tables of the removed
    // agent-move record service; it stays scheduled until they are gone.
    assert!(
        scan.rows_read <= 85 + 6 * pages,
        "one 1000-key page plus bounded set-page reads"
    );
    // Each of the three delete requests runs the indexed MIN(deadline) rearm,
    // which also reads the scheduled row of the retired-table cleanup task.
    assert!(
        deletion.rows_read <= 105 + 2 * pages,
        "deletion reads grow only with BLOB pages"
    );
    vec![mark, scan, deletion]
}

fn retention_cell(acct: &Acct, live: u32) -> Cell {
    acct.fixture(json!({"action":"init"}));
    for rank in [1, 2] {
        acct.fixture(json!({"action":"seed_retained","device":hex_of(&acct.device),"rank":rank,"start":(rank as u32)*1_000_000,"count":live}));
    }
    let policy = acct.hook(
        json!({"operation":"retention_fixture","data":{"action":"policy","keep":1,"days":null}}),
    );
    assert_eq!(policy.status(), 200, "{}", policy.text().unwrap());
    let cell = measure(acct, &format!("retention transition {live}"), || {
        acct.run("Retention")
    });
    assert_eq!(
        acct.fixture(
            json!({"action":"query","sql":"SELECT COUNT(*) AS n FROM v3_generations WHERE state=1"})
        )[0]["n"],
        1
    );
    assert!(
        !cell.trace["writes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|hit| hit["table"] == "v3_set_chunks"),
        "state transitions leave immutable sets alone"
    );
    // The generation state update maintains the bounded-retention index (2
    // writes). The cursor update costs 1; retry and next-deadline updates cost
    // 3 each and keep a crash from stranding the task. No set writes.
    cell.gate("retention transition", 9, Some(1), None, None, None);
    assert!(
        cell.rows_read <= 36,
        "retention reads metadata, not closure members"
    );
    cell
}

fn resolution_cell(acct: &Acct, live: u32) -> Cell {
    acct.fixture(json!({"action":"init"}));
    acct.fixture(json!({"action":"seed_retained","device":hex_of(&acct.device),"rank":1,"start":1_000_000,"count":live}));
    let expiry = now_ms() + 60_000;
    let reserve = acct.publish(Request::Reserve {
        pub_id: Hex([1; 16]),
        bytes: 100 * WIRE,
        expires_at: expiry,
        sources: vec![],
    });
    assert_eq!(reserve.status(), 200, "{}", reserve.text().unwrap());
    measured_claim(
        acct,
        "resolution setup claim",
        1,
        1,
        &(0..100).collect::<Vec<_>>(),
        0,
    );
    acct.offset(60_000 + engram_core::cloud::v3::decide::MAX_EDGE_UPLOAD_MS + 1000);
    let before = acct.audit_sequence();
    let expired = acct.run("PublishExpiry");
    assert_eq!(expired.status(), 200, "{}", expired.text().unwrap());
    assert_eq!(acct.audit_sequence() - before, 1);
    let before = acct.audit_sequence();
    let cell = measure(acct, "ResolveAbandoned100", || acct.run("ResolveAbandoned"));
    assert_eq!(acct.audit_sequence() - before, 1);
    assert_eq!(
        serde_json::from_str::<Value>(&cell.body).unwrap()["heads"],
        100
    );
    assert_eq!(
        acct.fixture(json!({"action":"query","sql":"SELECT state FROM v3_claim_batches"}))[0]
            ["state"],
        3
    );
    // The retry deadline UPDATE adds 3 writes; the finish UPDATE replaces
    // the old rearm. The batch upsert's expiry index adds 1, the uncharged
    // insert's two indexes add 2, and updating uncharged_deadline adds 1.
    // The batch's transition advances the audit sequence inside the
    // register write.
    cell.gate("ResolveAbandoned100", 14, Some(1), None, None, Some(100));
    // Account fences add five reads: backup_wiping (1), register (2), and
    // incarnation (2). Indexed MIN(expires_at) and resolving-key lookup
    // add 4 + 1; uncharged_deadline adds 2 and predecessor/first/next-chunk
    // seeks add 3. MIN(deadline) rearm adds 1. These replace two directory
    // reads, three uncharged chunk scans and one reservation MIN read.
    assert!(
        cell.rows_read <= 39,
        "resolution does not scan stored generations"
    );
    cell
}

#[test]
fn v3_cost_background_cells() {
    let h = WorkerHarness::start(
        runtime_or_skip().expect("background costs require workerd"),
        &[],
    )
    .unwrap();
    let small = cleanup_cells(&open(&h, [0x76; 16], [0x36; 32]), 8_000);
    let large = cleanup_cells(&open(&h, [0x77; 16], [0x37; 32]), 57_000);
    let s1 = cleanup_cells(&open(&h, [0x78; 16], [0x38; 32]), 171_000);
    for (name, index) in [("mark", 0), ("scan", 1), ("delete", 2)] {
        say(format!("COST_BACKGROUND_GROWTH {name} small_W={} large_W={} s1_W={} small_R={} large_R={} s1_R={}",small[index].rows_written,large[index].rows_written,s1[index].rows_written,small[index].rows_read,large[index].rows_read,s1[index].rows_read));
    }
    let small_retention = retention_cell(&open(&h, [0x79; 16], [0x39; 32]), 8_000);
    let large_retention = retention_cell(&open(&h, [0x7A; 16], [0x3A; 32]), 57_000);
    assert_eq!(small_retention.rows_written, large_retention.rows_written);
    assert_eq!(small_retention.rows_read, large_retention.rows_read);
    let a = resolution_cell(&open(&h, [0x7B; 16], [0x3B; 32]), 8_000);
    let b = resolution_cell(&open(&h, [0x7E; 16], [0x3E; 32]), 57_000);
    assert_eq!(a.rows_written, b.rows_written);
    assert_eq!(a.rows_read, b.rows_read);
}

fn quiet_alarm_hook(acct: &Acct, command: Value) -> String {
    let response = acct.post_json("test-v3?quiet_wipe=1", &command);
    let status = response.status();
    let body = response.text().unwrap();
    assert_eq!(status, 200, "{body}");
    body
}

fn wake_account_alarm(acct: &Acct) -> String {
    quiet_alarm_hook(
        acct,
        json!({"operation":"wipe_fixture","data":{"action":"alarm"}}),
    )
}

fn freeze_alarm_clock(acct: &Acct, now: u64) {
    quiet_alarm_hook(acct, json!({"operation":"freeze_clock","now":now}));
}

#[test]
fn shared_session_expiry_retries_after_a_crash_without_per_claim_tasks() {
    let mut h =
        WorkerHarness::start(runtime_or_skip().expect("alarms require workerd"), &[]).unwrap();
    let acct = open(&h, [0xa9; 16], [0xa9; 32]);
    let _ = session_candidate(&acct, 1);
    let one = |sql: &str| acct.fixture(json!({"action":"query","sql":sql}))[0].clone();
    let at = one("SELECT expires_at AS at FROM v3_claim_batches WHERE domain=1")["at"]
        .as_u64()
        .unwrap();
    let expiry = || {
        one("SELECT MIN(deadline) AS at FROM v2_tasks WHERE kind=101 AND task_key='v3'")["at"]
            .clone()
    };
    let state = || one("SELECT state FROM v3_claim_batches WHERE domain=1")["state"].clone();
    assert_eq!(expiry(), at);
    assert_eq!(
        one("SELECT COUNT(*) AS n FROM v2_tasks WHERE kind=120")["n"],
        0
    );
    h.restart().unwrap();
    quiet_alarm_hook(&acct, json!({"operation":"manual_alarms","paused":true}));

    freeze_alarm_clock(&acct, at - 1);
    wake_account_alarm(&acct);
    assert_eq!(expiry(), at);
    assert_eq!(state(), 0);

    freeze_alarm_clock(&acct, at);
    quiet_alarm_hook(
        &acct,
        json!({"operation":"crash_after","point":"ExpiryPage"}),
    );
    let failed = acct.post_json(
        "test-v3?quiet_wipe=1",
        &json!({"operation":"wipe_fixture","data":{"action":"alarm"}}),
    );
    assert_eq!(failed.status(), 500);
    assert!(failed
        .text()
        .unwrap()
        .contains("injected v3 crash after ExpiryPage"));
    assert_eq!(state(), 2);
    assert_eq!(expiry(), at + 60_000);

    h.restart().unwrap();
    quiet_alarm_hook(&acct, json!({"operation":"manual_alarms","paused":true}));
    freeze_alarm_clock(&acct, at - 2);
    wake_account_alarm(&acct);
    assert_eq!(state(), 2);
    assert_eq!(expiry(), at + 60_000);
    freeze_alarm_clock(&acct, at + 60_000);
    wake_account_alarm(&acct);
    assert_eq!(expiry(), Value::Null);
    let resolve_at = at + engram_core::cloud::v3::decide::MAX_EDGE_UPLOAD_MS;
    assert_eq!(
        one("SELECT deadline AS at FROM v2_tasks WHERE kind=102")["at"],
        resolve_at
    );
    freeze_alarm_clock(&acct, resolve_at);
    wake_account_alarm(&acct);
    assert_eq!(state(), 3);
    assert_eq!(expiry(), Value::Null);
}

#[test]
fn session_save_leaves_shared_and_legacy_expiry_tasks_until_the_alarm() {
    let h = WorkerHarness::start(runtime_or_skip().expect("alarms require workerd"), &[]).unwrap();
    let acct = open(&h, [0xaa; 16], [0xaa; 32]);
    let (_, cas) = session_candidate(&acct, 1);
    let tasks = || {
        acct.fixture(json!({"action":"query","sql":
        "SELECT kind,deadline FROM v2_tasks WHERE kind IN (101,102,120) ORDER BY kind"}))
    };
    let at = tasks()[0]["deadline"].as_u64().unwrap();
    let legacy_key = format!("{}:{}", hex_of(&CANDIDATE_SESSION), hex_of(&[1; 16]));
    let legacy_cursor =
        json!({"session_ref":hex_of(&CANDIDATE_SESSION), "client_key":hex_of(&[1; 16])});
    // This row represents a claim admitted by a Worker that still wrote one timer per claim.
    acct.fixture(json!({"action":"sql","sql":format!(
        "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(120,'{legacy_key}','{legacy_cursor}',{at})"
    )}));
    let expected = json!([{"kind":101,"deadline":at},{"kind":120,"deadline":at}]);
    assert_eq!(tasks(), expected);
    let saved = acct.post_json("session", &cas);
    assert_eq!(saved.status(), 200, "{}", saved.text().unwrap());
    assert_eq!(tasks(), expected);
    freeze_alarm_clock(&acct, at);
    wake_account_alarm(&acct);
    assert_eq!(tasks(), json!([{"kind":101,"deadline":at}]));
    wake_account_alarm(&acct);
    assert_eq!(tasks(), json!([]));
}

fn query_alarm_usage(acct: &Acct) -> Value {
    let body = quiet_alarm_hook(
        acct,
        json!({"operation":"sweep_fixture","data":{
            "action":"query", "sql":"SELECT COUNT(*) AS open_hours,COALESCE(SUM(do_requests),0) AS requests,COALESCE(SUM(r2_class_a_ops),0) AS class_a FROM v2_usage_open"
        }}),
    );
    serde_json::from_str::<Vec<Value>>(&body).unwrap().remove(0)
}

#[test]
fn session_index_expiry_reads_are_keyed() {
    let h = WorkerHarness::start(runtime_or_skip().expect("alarms require workerd"), &[]).unwrap();
    let mut reads = Vec::new();
    for (account, extra) in [(0xc1, 0), (0xc2, 5_000), (0xc3, 13_431)] {
        let acct = open(&h, [account; 16], [account; 32]);
        acct.fixture(json!({"action":"init"}));
        acct.fixture(json!({"action":"session_index","live":true}));
        let now = acct.fixture(json!({"action":"inspect"}))["now"]
            .as_u64()
            .unwrap();
        if extra != 0 {
            acct.fixture(json!({"action":"sql","sql":format!(
                "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<{extra}) \
                 INSERT INTO v3_session_indexes SELECT CAST(printf('%016x',i) AS BLOB),session_ref,declared_at,payload \
                 FROM v3_session_indexes CROSS JOIN n"
            )}));
        }
        let index = hex_of(&[0xdd; 16]);
        acct.fixture(json!({"action":"sql","sql":format!(
            "INSERT INTO v3_session_indexes SELECT x'{index}',session_ref,{}, \
             CAST(json_set(CAST(payload AS TEXT),'$.finalized',json('false')) AS BLOB) \
             FROM v3_session_indexes LIMIT 1", now - 86_400_000
        )}));
        acct.fixture(json!({"action":"sql","sql":format!(
            "INSERT INTO v2_tasks VALUES (121,'{index}','null',{now})"
        )}));
        let response = acct.run("IndexExpiry");
        let read = header_u64(&response, "x-engram-rows-read").expect("read counter");
        let status = response.status();
        assert_eq!(status, 200, "{}", response.text().unwrap());
        let counts = acct.fixture(json!({"action":"query","sql":format!(
            "SELECT COUNT(*) AS remaining, SUM(index_id=x'{index}') AS expired FROM v3_session_indexes"
        )}));
        assert_eq!(counts[0]["remaining"], extra + 1);
        assert_eq!(counts[0]["expired"], 0);
        reads.push(read);
    }
    assert_eq!(
        reads,
        vec![reads[0]; 3],
        "history must not add expiry reads"
    );
}

#[test]
fn alarm_session_expiry_precedes_unfinished_sweep() {
    let h = WorkerHarness::start(runtime_or_skip().expect("alarms require workerd"), &[]).unwrap();
    for (id, batch, index, expiry_offset) in [
        (0xa1, true, false, -1),
        (0xa2, false, true, -1),
        (0xa3, true, false, 0),
        (0xa4, false, true, 0),
        (0xa5, true, true, 0),
        (0xa7, true, false, 1),
    ] {
        let acct = open(&h, [id; 16], [id; 32]);
        acct.fixture(json!({"action":"init"}));
        if batch {
            let _ = session_candidate(&acct, 1);
        }
        if index {
            acct.fixture(json!({"action":"session_index","live":false}));
        }
        let now = acct.fixture(json!({"action":"inspect"}))["now"]
            .as_u64()
            .unwrap()
            + 86_400_000;
        freeze_alarm_clock(&acct, now);
        acct.fixture(json!({"action":"sql","sql":format!(
            "UPDATE v2_tasks SET deadline={now} WHERE kind=110"
        )}));
        let response = acct.run("Sweep");
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().unwrap(), "sweep marked");
        let mark = acct.fixture(json!({"action":"inspect"}))["progress"].clone();
        assert_eq!(mark["finished"], false);
        let sweep = acct.fixture(
            json!({"action":"query","sql":"SELECT deadline FROM v2_tasks WHERE kind=110"}),
        )[0]["deadline"]
            .as_u64()
            .unwrap();
        assert_eq!(sweep, now, "unfinished sweep uses its last page time");

        let expiry = sweep.saturating_add_signed(expiry_offset);
        acct.fixture(json!({"action":"sql","sql":"DELETE FROM v2_tasks WHERE kind BETWEEN 100 AND 129 AND kind NOT IN (110,120)"}));
        if batch {
            let cursor =
                json!({"session_ref":hex_of(&CANDIDATE_SESSION),"client_key":hex_of(&[1; 16])});
            acct.fixture(json!({"action":"sql","sql":format!(
                "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES(120,'legacy','{cursor}',{expiry})"
            )}));
        }
        if index {
            let declared = expiry - 86_400_000;
            acct.fixture(json!({"action":"sql","sql":format!(
                "UPDATE v3_session_indexes SET declared_at={declared}, \
                 payload=CAST(json_set(CAST(payload AS TEXT),'$.finalized',json('false')) AS BLOB)"
            )}));
            acct.fixture(json!({"action":"sql","sql":format!(
                "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) \
                 SELECT 121,lower(hex(index_id)),'null',{expiry} FROM v3_session_indexes"
            )}));
        }

        if expiry_offset > 0 {
            freeze_alarm_clock(&acct, expiry);
            assert_eq!(wake_account_alarm(&acct), "sweep advanced");
            assert_eq!(acct.fixture(json!({"action":"query","sql":"SELECT state FROM v3_claim_batches WHERE domain=1"}))[0]["state"], 0,
                "the earlier sweep must go first even when session expiry is also due");
            continue;
        }
        let body = wake_account_alarm(&acct);
        if batch {
            assert_eq!(acct.fixture(json!({"action":"query","sql":"SELECT state FROM v3_claim_batches WHERE domain=1"}))[0]["state"], 2,
                "expired session batch must enter Resolving on the next alarm: {body}");
        }
        if index {
            assert_eq!(
                acct.fixture(
                    json!({"action":"query","sql":"SELECT COUNT(*) AS n FROM v3_session_indexes"})
                )[0]["n"],
                0,
                "expired session index must be removed on the next alarm: {body}"
            );
        }
        assert_eq!(acct.fixture(json!({"action":"inspect"}))["progress"], mark);
    }
}

#[test]
fn alarm_failed_session_expiry_yields_to_due_retention() {
    let h = WorkerHarness::start(runtime_or_skip().expect("alarms require workerd"), &[]).unwrap();
    let acct = open(&h, [0xa8; 16], [0xa8; 32]);
    acct.fixture(json!({"action":"init"}));
    let now = acct.fixture(json!({"action":"inspect"}))["now"]
        .as_u64()
        .unwrap();
    freeze_alarm_clock(&acct, now);
    acct.fixture(
        json!({"action":"sql","sql":"DELETE FROM v2_tasks WHERE kind BETWEEN 98 AND 129"}),
    );
    // The due index's corrupt payload rolls back processing of the due claim
    // task in the same alarm attempt.
    acct.fixture(json!({"action":"sql","sql":"INSERT INTO v3_session_indexes(index_id,session_ref,declared_at,payload) VALUES(zeroblob(16),zeroblob(16),0,x'00')"}));
    let cursor = json!({"session_ref":hex_of(&[1; 16]),"client_key":hex_of(&[2; 16])});
    let future = now + 120_000;
    let index = hex_of(&[0; 16]);
    acct.fixture(json!({"action":"sql","sql":format!(
        "INSERT INTO v2_tasks(kind,task_key,cursor,deadline) VALUES \
         (100,'',NULL,{now}),(120,'due','{cursor}',{now}), \
          (121,'{index}','null',{now}),(121,'future','null',{future})"
    )}));

    let failed = acct.post_json(
        "test-v3?quiet_wipe=1",
        &json!({"operation":"wipe_fixture","data":{"action":"alarm"}}),
    );
    let status = failed.status();
    let body = failed.text().unwrap();
    assert_eq!(status, 500, "{body}");
    let failure: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(failure["fixture_error"], "session expiry: set_corrupt");
    assert_eq!(wake_account_alarm(&acct), "retention complete");
    let deadlines = acct.fixture(json!({"action":"query","sql":"SELECT kind,task_key,deadline FROM v2_tasks WHERE kind IN (120,121) ORDER BY kind,task_key"}));
    assert_eq!(
        deadlines,
        json!([
            {"kind":120,"task_key":"due","deadline":now + 60_000},
            {"kind":121,"task_key":index,"deadline":now + 60_000},
            {"kind":121,"task_key":"future","deadline":future}
        ])
    );
}

#[test]
fn alarm_maintenance_records_usage_but_reporting_wake_does_not() {
    let h = WorkerHarness::start(runtime_or_skip().expect("alarms require workerd"), &[]).unwrap();
    let acct = open(&h, [0xa6; 16], [0xa6; 32]);
    acct.fixture(json!({"action":"init"}));
    let sweep = acct
        .fixture(json!({"action":"query","sql":"SELECT deadline FROM v2_tasks WHERE kind=110"}))[0]
        ["deadline"]
        .as_u64()
        .unwrap();
    acct.fixture(json!({"action":"sql","sql":"DELETE FROM v2_tasks WHERE kind BETWEEN 100 AND 129 AND kind<>110"}));
    freeze_alarm_clock(&acct, sweep);
    let before = query_alarm_usage(&acct);
    assert_eq!(wake_account_alarm(&acct), "sweep marked");
    let marked = query_alarm_usage(&acct);
    assert_eq!(
        marked["requests"],
        before["requests"].as_i64().unwrap() + 1,
        "mark page must meter its DO request"
    );
    wake_account_alarm(&acct);
    let scanned = query_alarm_usage(&acct);
    assert_eq!(
        scanned["requests"],
        marked["requests"].as_i64().unwrap() + 1,
        "scan page must meter its DO request"
    );
    assert_eq!(
        scanned["class_a"],
        marked["class_a"].as_i64().unwrap() + 1,
        "scan page must meter its R2 list"
    );

    acct.fixture(json!({"action":"sql","sql":"DELETE FROM v2_tasks WHERE kind<>20"}));
    // Close the usage hours opened during setup and the sweep, leaving only reporting due.
    freeze_alarm_clock(&acct, sweep + 2 * 3_600_000);
    let body = wake_account_alarm(&acct);
    assert!(body.starts_with("usage drain:"), "{body}");
    assert_eq!(
        query_alarm_usage(&acct)["open_hours"],
        0,
        "reporting-only alarm must not open another usage row"
    );
}

const CANDIDATE_INSTANCE: [u8; 16] = [0x44; 16];
const CANDIDATE_SESSION: [u8; 16] = [0x33; 16];

fn session_candidate(acct: &Acct, live: u32) -> (Vec<Cell>, Value) {
    session_candidate_observed(acct, live, |request| {
        measure(acct, &format!("session claim/{live}"), || {
            acct.post_json("session", request)
        })
    })
}

fn session_candidate_observed(
    acct: &Acct,
    live: u32,
    observe_claim: impl FnOnce(&Value) -> Cell,
) -> (Vec<Cell>, Value) {
    acct.fixture(json!({"action":"init"}));
    acct.fixture(json!({"action":"seed_retained","device":hex_of(&acct.device),"rank":1,"start":1_000_000,"count":live}));
    let instance = CANDIDATE_INSTANCE;
    let session = CANDIDATE_SESSION;
    for body in [
        json!({"operation":"v3.device_lease","instance_id":hex_of(&instance)}),
        json!({"operation":"v3.container_bind","session_ref":hex_of(&session),"term":1,"instance_id":hex_of(&instance),"expected_bind_gen":0,
            "expected_head":{"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}}),
    ] {
        let response = acct.post_json("session", &body);
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    }
    let objects = [(1, ObjectType::Slab), (2, ObjectType::Token)].map(|(n, kind)| {
        let context = ObjectContext {
            account_id: acct.id,
            keyset_id: [0x21; 16],
            key_epoch: 0,
            object_type: kind,
            object_id: [n; 16],
            encoding: Encoding::Raw,
        };
        let wire = envelope::seal(&[9; 32], &context, &[n; 24], &[n; 32]).unwrap();
        (
            PublishClaim {
                object_id: [n; 16],
                object_type: kind as u8,
                wire_len: wire.len() as u64,
                wire_b3: *blake3::hash(&wire).as_bytes(),
            },
            wire,
        )
    });
    let request = serde_json::to_value(session_wire::Envelope {
        session_ref: Hex(session),
        term: 1,
        instance_id: Hex(instance),
        request: session_wire::Request::ClaimBatch {
            client_key: Hex([1; 16]),
            claims: objects.iter().map(|(c, _)| c.clone()).collect(),
        },
    })
    .unwrap();
    let before = acct.audit_sequence();
    let claim = observe_claim(&request);
    assert_eq!(acct.audit_sequence() - before, 1);
    let session_wire::Reply::Claimed {
        batch_id,
        expires_at,
        receipts,
    } = serde_json::from_str(&claim.body).unwrap()
    else {
        panic!("session claim reply");
    };
    let mut cells = vec![claim];
    let mut uploads = Vec::new();
    for ((object, wire), receipt) in objects.iter().zip(receipts) {
        let header = ClaimHeader {
            batch_id: batch_id.0,
            object_type: object.object_type,
            wire_len: object.wire_len,
            wire_b3: object.wire_b3,
            expires_at,
            mac: receipt.0,
        };
        let cell = measure(acct, &format!("session PUT/{live}"), || {
            acct.http
                .put(format!("{}/o/{}", acct.base, hex_of(&object.object_id)))
                .bearer_auth(acct.token())
                .header(CLAIM_HEADER, header.encode())
                .body(wire.clone())
                .send()
                .unwrap()
        });
        let body: Value = serde_json::from_str(&cell.body).unwrap();
        uploads.push(Uploaded {
            object_id: Hex(object.object_id),
            batch_id,
            receipt: serde_json::from_value(body["receipt"].clone()).unwrap(),
        });
        cells.push(cell);
    }
    let header = AncestryHeader::sign(
        TokenHeaderBody {
            fmt: 1,
            account_id: acct.id,
            session_ref: session,
            term: 1,
            account_generation: 0,
            holder: acct.device,
            token_seq: 1,
            predecessor_token_hash: [0; 32],
            predecessor_header_hash: [0; 32],
            control_head: acct.head,
            lineage_id: [0; 16],
            last_seq: 0,
            fence_epoch: 0,
            folded_commit: None,
        },
        objects[1].0.wire_b3,
        None,
        &acct.key,
    )
    .unwrap();
    let request = SessionRequest::SessionCas {
        session_ref: Hex(session),
        term: 1,
        instance_id: Hex(instance),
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
    let mut request = serde_json::to_value(request).unwrap();
    request.as_object_mut().unwrap().remove("op");
    request["operation"] = "v3.session_cas".into();
    (cells, request)
}

fn session_cycle(acct: &Acct, live: u32) -> Cell {
    let (mut cells, request) = session_candidate(acct, live);
    cells[0].gate_session_statements("session claim", 25, 8);
    let (instance, session) = (CANDIDATE_INSTANCE, CANDIDATE_SESSION);
    let before = acct.audit_sequence();
    let cas = measure(acct, &format!("session CAS/{live}"), || {
        acct.post_json("session", &request)
    });
    cas.gate_session_statements("session CAS", 33, 9);
    cells.push(cas);
    assert_eq!(acct.audit_sequence() - before, 1);
    let cycle = total(&format!("session flush/{live}"), &cells);
    // Claim writes the state-indexed batch (2), directory, registers and its
    // expiry task with three index entries (4). CAS writes two set pages, the
    // container, registers, indexed batch (2), directory and ancestry header,
    // and deletes the expiry task of the batch it commits (1), which saves
    // the alarm wake that would otherwise delete it. The audit sequence rides
    // on each register write, so it adds no row.
    cycle.gate("session flush", 17, Some(2), Some(4), Some(2), None);
    // The indexed MIN(deadline) alarm rearm on claim and CAS each reads one
    // more row: the scheduled task that drops the removed agent-move record
    // service's tables.
    assert!(
        cycle.rows_read <= 60,
        "session reads are independent of unrelated generations"
    );
    let released = acct.post_json(
        "session",
        &json!({"operation":"v3.container_release","session_ref":hex_of(&session),"term":1,
        "instance_id":hex_of(&instance),"expected_seq":1,"expected_bind_gen":1}),
    );
    assert_eq!(released.status(), 200, "{}", released.text().unwrap());
    cycle
}

#[test]
fn session_cas_adds_no_upload_operation_counts() {
    let h = WorkerHarness::start(
        runtime_or_skip().expect("session costs require workerd"),
        &[],
    )
    .unwrap();
    let acct = open(&h, [0x55; 16], [0x65; 32]);
    let (_, _, a, b) = usage(&acct);
    let (_, request) = session_candidate(&acct, 100);
    let (do_before, worker_before, a_before, b_before) = usage(&acct);
    assert_eq!((a_before - a, b_before - b), (0, 0), "before CAS");

    let cas = acct.post_json("session", &request);
    assert_eq!(cas.status(), 200, "{}", cas.text().unwrap());
    let (do_after, worker_after, a_after, b_after) = usage(&acct);
    // Only the forwarded session commit and usage probe count here.
    assert_eq!(
        (
            a_after - a_before,
            b_after - b_before,
            worker_after - worker_before,
            do_after - do_before
        ),
        (0, 0, 2, 2),
        "session CAS"
    );

    let replay = acct.post_json("session", &request);
    assert_eq!(replay.status(), 409, "{}", replay.text().unwrap());
    let (do_replay, worker_replay, a_replay, b_replay) = usage(&acct);
    assert_eq!(
        (
            a_replay - a_after,
            b_replay - b_after,
            worker_replay - worker_after,
            do_replay - do_after
        ),
        (0, 0, 2, 2),
        "CAS replay charges only the forwarded requests"
    );
}

/// A CAS that settles a session batch must not leave the batch's expiry task
/// to wake the alarm later only to delete itself.
#[test]
fn v3_cost_committed_session_batch_needs_no_expiry_wake() {
    let h = WorkerHarness::start(
        runtime_or_skip().expect("session costs require workerd"),
        &[],
    )
    .unwrap();
    let acct = open(&h, [0x55; 16], [0x65; 32]);
    let (_, request) = session_candidate(&acct, 100);
    let cas = acct.post_json("session", &request);
    assert_eq!(cas.status(), 200, "{}", cas.text().unwrap());
    acct.offset(16 * 60 * 1000);
    let expiry = measure(&acct, "session expiry after CAS", || {
        acct.run("IndexExpiry")
    });
    expiry.gate("session expiry after CAS", 0, Some(1), None, None, None);
    let tasks = acct.fixture(json!({"action":"query",
        "sql":"SELECT COUNT(*) AS n FROM v2_tasks WHERE kind BETWEEN 120 AND 129"}));
    assert_eq!(tasks[0]["n"], 0, "no session expiry task outlives its CAS");
}

#[test]
fn v3_cost_stale_session_cas_does_not_read_proof_batches() {
    let h = WorkerHarness::start(
        runtime_or_skip().expect("session costs require workerd"),
        &[],
    )
    .unwrap();
    let acct = open(&h, [0x54; 16], [0x64; 32]);
    let (_, mut candidate) = session_candidate(&acct, 8_000);
    let record = control::sign_record(
        acct.head,
        1,
        &acct.key,
        RecordBody::Lifecycle(control::LifecycleAct::RetentionPolicySet {
            keep_generations: 7,
            keep_days: None,
        }),
    );
    let append = acct.post_json(
        "lifecycle",
        &json!({"operation":"signed_act", "record":control::record_to_bytes(&record)}),
    );
    assert_eq!(append.status(), 200, "{}", append.text().unwrap());

    let receipt = candidate["receipts"][0].clone();
    let refuse = |candidate: &Value| {
        let reply = acct.post_json("session", candidate);
        let rows = header_u64(&reply, "x-engram-rows-read").expect("DO row counters");
        let writes = header_u64(&reply, "x-engram-rows-written").expect("DO row counters");
        let status = reply.status();
        let text = reply.text().unwrap();
        assert_eq!(status, 409, "{text}");
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            json!({"code":"stale_control_head"})
        );
        assert_eq!(writes, 0, "a refused CAS must not write rows");
        rows
    };
    let small = refuse(&candidate);
    // Before the head check, each receipt made proof() read the owner's
    // batch rows again. A large receipt list must not change refusal cost.
    candidate["receipts"] = json!(vec![receipt; 512]);
    let large = refuse(&candidate);
    say(format!(
        "stale session CAS rows read: small={small} large={large}"
    ));
    assert_eq!(small, large);
    assert!(large <= 32, "stale session CAS read {large} rows");
}

fn idle_day(acct: &Acct) -> Cell {
    publish_before_idle(acct);
    let start = acct.fixture(json!({"action":"inspect"}))["now"]
        .as_u64()
        .unwrap();
    let end = start + 24 * 60 * 60 * 1000;
    let mut offset = 0;
    let mut alarms = Vec::new();
    let mut marks = 0;
    let mut fired = std::collections::BTreeMap::<u64, usize>::new();
    for _ in 0..32 {
        let tasks = acct.fixture(json!({"action":"query","sql":"SELECT kind,deadline FROM v2_tasks WHERE kind BETWEEN 100 AND 129 ORDER BY deadline,kind LIMIT 1"}));
        let Some(task) = tasks.as_array().unwrap().first() else {
            break;
        };
        let deadline = task["deadline"].as_u64().unwrap();
        if deadline > end {
            break;
        }
        let current = acct.fixture(json!({"action":"inspect"}))["now"]
            .as_u64()
            .unwrap();
        offset += deadline.saturating_sub(current) + 1;
        acct.offset(offset);
        let observed = acct.fixture(json!({"action":"inspect"}))["now"]
            .as_u64()
            .unwrap();
        assert!(
            observed >= deadline,
            "the server clock must reach the selected deadline"
        );
        assert!(
            observed <= deadline.max(current) + 5000,
            "clock advances must not skip hourly deadlines"
        );
        let kind = task["kind"].as_u64().unwrap();
        *fired.entry(kind).or_default() += 1;
        let name = match kind {
            100 => "Retention",
            101 => "PublishExpiry",
            102 => "ResolveAbandoned",
            110 => "Sweep",
            120 | 121 => "IndexExpiry",
            _ => panic!("unknown v3 alarm kind {kind}"),
        };
        let cell = measure(acct, &format!("idle-day alarm {name}"), || acct.run(name));
        if kind == 100 {
            // The retry deadline (3 billed rows) prevents an interrupted pass
            // from spinning. The cursor write (1) saves progress, and the next
            // deadline (3) schedules the next pass. Four extra billed rows per
            // hourly pass cost about 96 writes per idle day.
            cell.gate("idle retention pass", 7, Some(1), None, None, None);
            assert!(
                cell.rows_read <= 38,
                "two generations' metadata, never their closure members"
            );
        }
        assert!(
            !cell.trace["writes"].as_array().unwrap().iter().any(|hit| [
                "v3_containers",
                "v3_session_headers"
            ]
            .contains(&hit["table"].as_str().unwrap())
                && hit["written"].as_u64().unwrap() > 0),
            "a released container does not flush during maintenance"
        );
        marks += usize::from(cell.body == "sweep marked");
        alarms.push(cell);
    }
    let current = acct.fixture(json!({"action":"inspect"}))["now"]
        .as_u64()
        .unwrap();
    acct.offset(offset + end.saturating_sub(current) + 1);
    let reached = acct.fixture(json!({"action":"inspect"}))["now"]
        .as_u64()
        .unwrap();
    assert!(
        reached >= end && reached <= end + 5000,
        "the complete server-clock day must elapse"
    );
    let next = acct.fixture(json!({"action":"query","sql":"SELECT MIN(deadline) AS deadline FROM v2_tasks WHERE kind BETWEEN 100 AND 129"}));
    assert!(
        next[0]["deadline"].is_null() || next[0]["deadline"].as_u64().unwrap() > end,
        "idle account must not spin its alarm"
    );
    assert_eq!(
        marks, 1,
        "exactly one daily cleanup begins during the idle day"
    );
    let retention = fired.get(&100).copied().unwrap_or(0);
    assert!(
        [24, 25].contains(&retention),
        "hourly retention plus a possible immediate pass after cleanup: {fired:?}"
    );
    // The dispatcher runs one bounded sweep page per alarm: mark, listing,
    // scan completion, delete check, and the orphan-intent listing.
    assert_eq!(fired.get(&110), Some(&5), "five bounded sweep pages");
    assert_eq!(
        fired.get(&101),
        Some(&1),
        "one terminal reservation expiry pass"
    );
    // The session flush before this day committed its claim batch, and that
    // CAS deleted the batch's expiry task, so no session expiry wakes.
    assert_eq!(
        fired.get(&120).copied().unwrap_or(0) + fired.get(&121).copied().unwrap_or(0),
        0
    );
    assert_eq!(
        alarms.len(),
        retention + 6,
        "every idle-day alarm is explained by its cadence: {fired:?}"
    );
    say(format!(
        "COST_IDLE_DAY alarms={} tasks={fired:?} daily_marks={marks} container_requests=0 simulated_hours=24 start={start} end={end}",
        alarms.len()
    ));
    total("idle day", &alarms)
}

#[test]
fn v3_cost_session_flush_and_idle_day() {
    let h = WorkerHarness::start(
        runtime_or_skip().expect("session costs require workerd"),
        &[],
    )
    .unwrap();
    let small = open(&h, [0x7C; 16], [0x3C; 32]);
    let large = open(&h, [0x7D; 16], [0x3D; 32]);
    let a = session_cycle(&small, 8_000);
    let b = session_cycle(&large, 57_000);
    assert_eq!(
        a.rows_written, b.rows_written,
        "unrelated stored objects do not add session writes"
    );
    assert_eq!(
        a.rows_read, b.rows_read,
        "unrelated stored objects do not add session reads"
    );
    let idle = idle_day(&large);
    // Up to 25 retention passes update retry, cursor and next deadlines (175
    // writes). Five bounded sweep pages update retry/next deadlines, cursor
    // and mark state and remove temporary state (52). Terminal reservation
    // pruning stays scheduled through two expiry deadline updates (6).
    // Removing two named batches at scan completion advances the audit
    // sequence once. At $1 per million writes, 233 per idle day is about
    // $0.007 per month. No container flushes occur.
    idle.gate(
        "idle day including cleanup",
        233,
        None,
        None,
        Some(2),
        Some(0),
    );
    assert!(
        idle.do_requests <= 31,
        "at most one expiry, five sweep and 25 retention firings"
    );
    assert!(
        idle.rows_read <= 1185,
        "idle-day work is bounded by one cleanup and fixed task passes"
    );
}
