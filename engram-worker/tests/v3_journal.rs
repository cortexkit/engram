//! Journal admission and tail lifetime through the real account Worker.

#[path = "v3_sessions.rs"]
mod sessions;

use engram_core::{
    client_ops::PublishClaim,
    cloud::v3::{
        claim::{ClaimHeader, CLAIM_HEADER},
        decide::empty_head,
        journal_wire::{AppendEntry, JournalObject, JournalRequest, ReadWithTail, WithTail},
        session::{Head, Hex, SessionReply, Uploaded},
        session_wire::{Reply, Request, SessionNoteReply},
    },
    envelope::{self, Encoding, ObjectContext, ObjectType},
};
use engram_worker_harness::{runtime_or_skip, HttpResponse, V2Credential, WorkerHarness};
use serde_json::{json, Value};
use sessions::{hex, ok, refused, Fixture, ACCOUNT, SESSION};
use std::collections::BTreeMap;

const SECOND_CHAT: [u8; 16] = [0x34; 16];
const SECOND_INSTANCE: [u8; 16] = [0x55; 16];
const DAY: u64 = 86_400_000;

fn bind(f: &Fixture, session: [u8; 16], head: Head, gen: u64) -> Value {
    json!({"operation":"v3.container_bind","session_ref":hex(&session),
        "term":f.term,"instance_id":hex(&f.instance),"expected_head":head,"expected_bind_gen":gen,"with_tail":true})
}

fn read(f: &Fixture, session: [u8; 16]) -> Value {
    let response = ok(f.send(
        json!({"operation":"v3.container_read","session_ref":hex(&session),"with_tail":true}),
    ));
    let _: ReadWithTail = serde_json::from_value(response.clone()).unwrap();
    response["container"].clone()
}

fn initial(f: &Fixture, session: [u8; 16]) -> AppendEntry {
    let row = read(f, session);
    AppendEntry {
        session_ref: Hex(session),
        copy_id: serde_json::from_value(row["tail"]["copy_id"].clone()).unwrap(),
        bind_gen: row["bind_gen"].as_u64().unwrap(),
        head: serde_json::from_value(row["head"].clone()).unwrap(),
        previous: None,
        base_last_seq: 0,
        last_seq: 9,
        tail_read: None,
    }
}

fn claim(f: &Fixture, key: u8, claim: PublishClaim) -> Value {
    serde_json::to_value(JournalRequest::Claim {
        term: f.term,
        instance_id: Hex(f.instance),
        control_head: Hex(f.head),
        account_generation: 1,
        client_key: Hex([key; 16]),
        claim,
    })
    .unwrap()
}

fn object(id: u8) -> (JournalObject, Vec<u8>) {
    let ctx = ObjectContext {
        account_id: ACCOUNT,
        keyset_id: [0xe5; 16],
        key_epoch: 0,
        object_type: ObjectType::Slab,
        object_id: [id; 16],
        encoding: Encoding::Zstd,
    };
    // The Worker checks the envelope, not the encrypted journal contents.
    let bytes = envelope::seal(&[9; 32], &ctx, &[id; 24], &[id; 32]).unwrap();
    (
        JournalObject {
            object_id: Hex(ctx.object_id),
            wire_len: bytes.len() as u64,
            wire_b3: Hex(*blake3::hash(&bytes).as_bytes()),
            key_epoch: 0,
            encoding: Encoding::Zstd as u8,
        },
        bytes,
    )
}

fn upload(f: &Fixture, response: HttpResponse, object: JournalObject, bytes: Vec<u8>) -> Uploaded {
    let Reply::Claimed {
        batch_id,
        expires_at,
        receipts,
    } = serde_json::from_value(ok(response)).unwrap()
    else {
        panic!("expected claimed")
    };
    assert_eq!(receipts.len(), 1);
    let header = ClaimHeader {
        batch_id: batch_id.0,
        object_type: ObjectType::Slab as u8,
        wire_len: object.wire_len,
        wire_b3: object.wire_b3.0,
        expires_at,
        mac: receipts[0].0,
    };
    let r = engram_worker_harness::local_http_client()
        .build()
        .unwrap()
        .put(format!(
            "{}/o/{}",
            f.harness.base_url(),
            hex(&object.object_id.0)
        ))
        .bearer_auth(f.client.worker_token().unwrap())
        .header(CLAIM_HEADER, header.encode())
        .body(bytes)
        .send()
        .unwrap();
    let status = r.status();
    let body = r.text().unwrap();
    assert_eq!(status, 200, "{body}");
    let data: Value = serde_json::from_str(&body).unwrap();
    Uploaded {
        object_id: object.object_id,
        batch_id,
        receipt: serde_json::from_value(data["receipt"].clone()).unwrap(),
    }
}

fn append(f: &Fixture, id: u8, entries: Vec<AppendEntry>) -> Value {
    let (obj, bytes) = object(id);
    let receipt = upload(f, f.send(claim(f, id, obj.binding())), obj, bytes);
    serde_json::to_value(JournalRequest::Append {
        term: f.term,
        instance_id: Hex(f.instance),
        control_head: Hex(f.head),
        account_generation: 1,
        object: obj,
        receipt,
        entries,
    })
    .unwrap()
}

fn accepts(f: &Fixture, request: Value, sessions: &[[u8; 16]]) {
    assert_eq!(
        ok(f.send(request)),
        json!({"ok":"tail_appended", "accepted":sessions.iter().map(|id|hex(id)).collect::<Vec<_>>()})
    );
}

fn mutation(f: &Fixture, operation: &str, row: &Value, id: u8) -> Value {
    json!({"operation":operation,"session_ref":hex(&SESSION),"term":f.term,"instance_id":hex(&f.instance),
        "expected_bind_gen":row["bind_gen"],"expected_head":row["head"],"attempt_id":hex(&[id;16])})
}

fn take(row: &Value, term: u64, instance: [u8; 16]) -> Value {
    json!({"operation":"v3.container_take","session_ref":hex(&SESSION),"term":term,"instance_id":hex(&instance),
        "expected_bind_gen":row["bind_gen"],"expected_seq":row["head"]["seq"],"force":true})
}

fn second_lease(f: &Fixture) {
    ok(f.send_with(
        &f.second,
        f.now,
        json!({"operation":"v3.device_lease","instance_id":hex(&SECOND_INSTANCE)}),
    ));
}

fn control(f: &Fixture, body: Value, now: u64) -> HttpResponse {
    f.client
        .post_v2_with_header(
            ACCOUNT,
            "test-v3",
            &body,
            V2Credential::WorkerToken,
            "x-engram-test-now-ms",
            &now.to_string(),
        )
        .unwrap()
}

fn alarm(f: &Fixture, task: &str, now: u64) -> HttpResponse {
    control(f, json!({"operation":"run_alarm","task":task}), now)
}

fn phase(f: &Fixture, phase: &str, now: u64) -> HttpResponse {
    control(f, json!({"operation":"run_sweep_phase","phase":phase}), now)
}

fn text(response: HttpResponse) -> String {
    assert_eq!(response.status, 200, "{}", response.text());
    response.text()
}

fn sweep(f: &Fixture, day: u64) {
    f.hook(json!({"operation":"clock_offset","offset_ms":day*DAY}));
    let mark = || text(phase(f, "Mark", f.now));
    if mark() == "sweep abandoned" {
        assert_eq!(mark(), "sweep marked");
    }
    for action in ["Scan", "Delete", "Verify"] {
        text(phase(f, action, f.now));
    }
    assert_eq!(f.number("SELECT halted FROM v2_registers WHERE id=1"), 0);
    f.hook(json!({"operation":"clock_offset","offset_ms":0}));
}

#[test]
fn journal_append_preconditions_subset_and_current_row_replay() {
    let f = Fixture::new();
    setup(&f);
    ok(f.send(bind(&f, SECOND_CHAT, empty_head(), 0)));
    let a = initial(&f, SESSION);
    let b = initial(&f, SECOND_CHAT);
    let first = append(&f, 20, vec![b.clone(), a.clone()]);
    accepts(&f, first.clone(), &[SECOND_CHAT, SESSION]);
    accepts(&f, first.clone(), &[SECOND_CHAT, SESSION]);
    let mut next_a = a.clone();
    next_a.previous = Some(Hex([20; 16]));
    next_a.last_seq = 10;
    let mut next_b = b.clone();
    next_b.previous = next_a.previous;
    next_b.last_seq = 10;
    let delayed = append(&f, 21, vec![next_a.clone(), next_b.clone()]);
    let advance_b = append(&f, 22, vec![next_b]);
    accepts(&f, advance_b, &[SECOND_CHAT]);
    accepts(&f, first.clone(), &[SESSION]);

    let mut one = delayed.clone();
    one["entries"] = json!([next_a]);
    for (field, invalid) in [
        ("copy_id", Value::Null),
        ("previous", Value::Null),
        ("bind_gen", json!(2)),
        (
            "head",
            json!(Head {
                seq: 1,
                ..empty_head()
            }),
        ),
        ("last_seq", json!(9)),
        ("base_last_seq", json!(1)),
        ("session_ref", json!(hex(&[91; 16]))),
        ("tail_read", json!(hex(&[91; 16]))),
    ] {
        let mut bad = one.clone();
        bad["entries"][0][field] = invalid;
        accepts(&f, bad, &[]);
        assert_eq!(
            f.number("SELECT state FROM v3_claim_batches WHERE domain=2 AND state=0"),
            0
        );
    }
    for (field, invalid, code) in [
        ("control_head", json!(hex(&[71; 32])), "stale_control_head"),
        ("account_generation", json!(2), "stale_account_generation"),
        (
            "instance_id",
            json!(hex(&[71; 16])),
            "device_lease_not_active",
        ),
        ("entries", json!([]), "invalid_input"),
        ("entries", json!(vec![next_a.clone(); 65]), "invalid_input"),
        (
            "entries",
            json!([next_a.clone(), next_a.clone()]),
            "invalid_input",
        ),
    ] {
        let mut bad = one.clone();
        bad[field] = invalid;
        refused(f.send(bad), code);
    }
    for (group, field, invalid, code) in [
        ("object", "encoding", json!(0), "invalid_input"),
        ("object", "wire_len", json!(100), "receipt_invalid"),
        (
            "object",
            "wire_b3",
            json!(hex(&[91; 32])),
            "receipt_invalid",
        ),
        (
            "receipt",
            "object_id",
            json!(hex(&[91; 16])),
            "invalid_input",
        ),
        (
            "receipt",
            "receipt",
            json!(hex(&[91; 16])),
            "receipt_invalid",
        ),
    ] {
        let mut bad = one.clone();
        bad[group][field] = invalid;
        refused(f.send(bad), code);
    }
    sql(
        &f,
        "UPDATE v2_registers SET account_generation=2 WHERE id=1",
    );
    refused(f.send(one.clone()), "stale_account_generation");
    refused(
        f.send(claim(&f, 27, object(27).0.binding())),
        "stale_account_generation",
    );
    sql(
        &f,
        "UPDATE v2_registers SET account_generation=1 WHERE id=1",
    );
    second_lease(&f);
    let mut other = one.clone();
    other["instance_id"] = json!(hex(&SECOND_INSTANCE));
    refused(
        f.send_with(&f.second, f.now, other),
        "addition_without_claim",
    );
    let (obj, bytes) = object(27);
    let session_proof = upload(&f, f.send(f.claim(27, vec![obj.binding()])), obj, bytes);
    let mut wrong_domain = one.clone();
    wrong_domain["object"] = json!(obj);
    wrong_domain["receipt"] = json!(session_proof);
    refused(f.send(wrong_domain), "addition_without_claim");
    accepts(&f, delayed.clone(), &[SESSION]);
    accepts(&f, delayed, &[SESSION]);
    accepts(&f, first, &[]);
    assert_eq!(
        read(&f, SESSION)["tail"]["object"]["object_id"],
        hex(&[21; 16])
    );
    assert_eq!(
        read(&f, SECOND_CHAT)["tail"]["object"]["object_id"],
        hex(&[22; 16])
    );
    let before = f.number("SELECT event_seq FROM v2_registers WHERE id=1");
    assert_eq!(before, 3);
}

#[test]
fn journal_append_checks_release_holder_term_and_expiry_even_if_the_chat_preconditions_match() {
    let mut f = Fixture::new();
    setup(&f);
    second_lease(&f);
    ok(f.send(bind(&f, SECOND_CHAT, empty_head(), 0)));
    let a = read(&f, SESSION);
    ok(f.send_with(&f.second, f.now, take(&a, 1, SECOND_INSTANCE)));
    let held_by_other = initial(&f, SESSION);
    assert_eq!(held_by_other.head, empty_head());
    let pending = append(&f, 20, vec![held_by_other]);
    accepts(&f, pending, &[]);
    let b = read(&f, SECOND_CHAT);
    ok(f.send(json!({"operation":"v3.container_release","session_ref":hex(&SECOND_CHAT),"term":f.term,
        "instance_id":hex(&f.instance),"expected_seq":b["head"]["seq"],"expected_bind_gen":b["bind_gen"]})));
    accepts(&f, append(&f, 21, vec![initial(&f, SECOND_CHAT)]), &[]);
    let released = read(&f, SECOND_CHAT);
    ok(f.send(bind(
        &f,
        SECOND_CHAT,
        empty_head(),
        released["bind_gen"].as_u64().unwrap(),
    )));

    f.now += engram_core::cloud::session_lease::LEASE_TTL_MS + 1;
    f.instance = [81; 16];
    f.term = ok(f.send(json!({"operation":"v3.device_lease","instance_id":hex(&f.instance)})))
        ["term"]
        .as_u64()
        .unwrap();
    let offered = append(&f, 22, vec![initial(&f, SECOND_CHAT)]);
    accepts(&f, offered.clone(), &[]);
    f.now = f.number("SELECT MAX(expires_at) FROM v3_claim_batches WHERE domain=2 AND state=0");
    f.instance = [82; 16];
    f.term = ok(f.send(json!({"operation":"v3.device_lease","instance_id":hex(&f.instance)})))
        ["term"]
        .as_u64()
        .unwrap();
    let mut expired = offered;
    expired["instance_id"] = json!(hex(&f.instance));
    expired["term"] = json!(f.term);
    refused(f.send(expired), "claim_expired");
}

fn saved(f: &Fixture, id: u8, previous: Head, through: u64) -> Value {
    let token = f.object(id, ObjectType::Token);
    let upload = f.upload(id, std::slice::from_ref(&token));
    f.cas_after_through(
        &upload[0],
        token.0.wire_b3,
        vec![],
        vec![],
        previous,
        through,
    )
}

fn sql(f: &Fixture, statement: impl AsRef<str>) {
    f.fixture(json!({"action":"sql","sql":statement.as_ref()}));
}

fn report_tail_readers(f: &Fixture) {
    sql(
        f,
        "INSERT OR REPLACE INTO v2_control_readers SELECT pubkey,4 FROM v2_roster_keys",
    );
}

fn setup(f: &Fixture) {
    f.setup();
    report_tail_readers(f);
}

#[test]
fn journal_claim_waits_for_every_reader_but_an_admitted_claim_can_replay() {
    let f = Fixture::new();
    f.setup();
    let first = claim(&f, 20, object(20).0.binding());
    refused(f.send(first.clone()), "tail_readers_pending");
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_claim_batches"), 0);

    report_tail_readers(&f);
    let admitted = ok(f.send(first.clone()));
    let second_key = ed25519_dalek::SigningKey::from_bytes(&[0xe4; 32]).verifying_key();
    sql(
        &f,
        format!(
            "UPDATE v2_control_readers SET control_reader=3 WHERE pubkey=x'{}'",
            hex(second_key.as_bytes())
        ),
    );
    refused(
        f.send(claim(&f, 21, object(21).0.binding())),
        "tail_readers_pending",
    );
    assert_eq!(ok(f.send(first)), admitted);
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_claim_batches"), 1);
}

#[test]
fn journal_legacy_activation_null_copy_fences_recreation_and_switch_only_refuses_append() {
    let mut f = Fixture::new();
    setup(&f);
    f.hook(json!({"operation":"manual_alarms","paused":true}));
    sql(&f, "DROP TABLE v3_chat_tails");
    f.harness
        .restart_with_journal_refusal(Some("1".into()))
        .unwrap();
    assert_eq!(f.number("SELECT v3_ready FROM v2_registers WHERE id=1"), 1);
    assert!(read(&f, SESSION)["tail"].is_null());
    let a = initial(&f, SESSION);
    let first = append(&f, 20, vec![a.clone()]);
    let response = f.send(first.clone());
    assert_eq!(
        (response.status, response.text().as_str()),
        (404, "not found")
    );
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_chat_tails"), 0);
    let delayed = append(&f, 21, vec![AppendEntry { last_seq: 10, ..a }]);
    f.harness.restart_with_journal_refusal(None).unwrap();
    accepts(&f, first, &[SESSION]);
    let row = read(&f, SESSION);
    assert!(row["tail"].is_object() && row["tail"]["copy_id"].is_null());
    let mut request = mutation(&f, "v3.container_remove", &row, 9);
    request.as_object_mut().unwrap().remove("attempt_id");
    refused(f.send(request.clone()), "tail_changed");
    request["tail"] = json!(hex(&[20; 16]));
    ok(f.send(request));
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_chat_tails"), 0);
    let new = ok(f.send(bind(&f, SESSION, empty_head(), 0)));
    assert!(new["tail"]["copy_id"].is_string());
    accepts(&f, delayed, &[]);
    assert!(read(&f, SESSION)["tail"]["object"].is_null());
}

#[test]
fn journal_claim_single_slab_size_account_fences_and_shared_sixty_four() {
    let f = Fixture::new();
    setup(&f);
    let mut binding = object(20).0.binding();
    binding.object_type = ObjectType::Token as u8;
    refused(f.send(claim(&f, 20, binding)), "invalid_input");
    let mut binding = object(20).0.binding();
    binding.wire_len = 5 * 1024 * 1024 + 1;
    refused(f.send(claim(&f, 20, binding.clone())), "invalid_input");
    binding.wire_len -= 1;
    let allowed = claim(&f, 20, binding);
    let mut extra = allowed.clone();
    extra["claims"] = json!([object(20).0.binding(), object(21).0.binding()]);
    refused(f.send(extra), "invalid_input");
    for (field, invalid, code) in [
        ("control_head", json!(hex(&[71; 32])), "stale_control_head"),
        ("account_generation", json!(2), "stale_account_generation"),
        ("term", json!(0), "device_lease_not_active"),
    ] {
        let mut bad = allowed.clone();
        bad[field] = invalid;
        refused(f.send(bad), code);
    }
    // Keep the 5 MiB boundary separate from the fixture's quota of 1 MB.
    refused(f.send(allowed), "publish_storage_ceiling_exceeded");
    ok(f.send(f.claim(16, vec![f.object(16, ObjectType::Slab).0])));
    for id in 20..83 {
        ok(f.send(claim(&f, id, object(id).0.binding())));
    }
    assert_eq!(
        f.number("SELECT COUNT(*) FROM v3_claim_batches WHERE state=0"),
        64
    );
    refused(
        f.send(claim(&f, 83, object(83).0.binding())),
        "too_many_open_claims",
    );
    ok(f.send(claim(&f, 20, object(20).0.binding())));
}

#[test]
fn journal_credit_pauses_new_claims_but_not_existing_permissions() {
    let harness =
        WorkerHarness::start_with_credit(runtime_or_skip().expect("workerd required"), &[])
            .unwrap();
    let client = harness.client_for_account(ACCOUNT).unwrap();
    let credit =
        json!({"mode":"prepaid","state":"ok","version":1,"since_ms":null,"delete_after_ms":null});
    let r = client
        .post_v2(
            ACCOUNT,
            "test-usage",
            &json!({"op":"stub","path":"/__stub/rules",
        "body":{"account":engram_core::ulid::encode(ACCOUNT),"credit":credit}}),
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(r.status, 200, "{}", r.text());
    let f = Fixture::with_harness(harness);
    setup(&f);
    let (obj, bytes) = object(20);
    let first = claim(&f, 20, obj.binding());
    let old = ok(f.send(first.clone()));
    let credit = json!({"mode":"prepaid","state":"out_of_credit","version":2,"since_ms":f.now,"delete_after_ms":f.now+DAY});
    sql(&f, "CREATE TABLE IF NOT EXISTS v3_credit (id INTEGER PRIMARY KEY, body TEXT NOT NULL, last_read_ms INTEGER, deleted_since_ms INTEGER, deleted_at_ms INTEGER)");
    sql(
        &f,
        format!(
            "INSERT OR REPLACE INTO v3_credit(id,body,last_read_ms) VALUES(1,'{credit}',{})",
            f.now
        ),
    );
    refused(
        f.send(claim(&f, 21, object(21).0.binding())),
        "credit_exhausted",
    );
    let replay = f.send(first);
    let replay_json = replay.json().unwrap();
    assert_eq!(replay_json, old);
    let receipt = upload(&f, replay, obj, bytes);
    let body = serde_json::to_value(JournalRequest::Append {
        term: f.term,
        instance_id: Hex(f.instance),
        control_head: Hex(f.head),
        account_generation: 1,
        object: obj,
        receipt,
        entries: vec![initial(&f, SESSION)],
    })
    .unwrap();
    accepts(&f, body, &[SESSION]);
}

#[test]
fn journal_uploaded_without_append_is_abandoned_unuploaded_is_absent() {
    let f = Fixture::new();
    setup(&f);
    f.hook(json!({"operation":"manual_alarms","paused":true}));
    let before = f.used();
    let (a, bytes) = object(20);
    let b = object(21).0;
    upload(&f, f.send(claim(&f, 20, a.binding())), a, bytes);
    ok(f.send(claim(&f, 21, b.binding())));
    let expires = f.number("SELECT MAX(expires_at) FROM v3_claim_batches WHERE domain=2");
    assert_eq!(f.used(), before + a.wire_len + b.wire_len);
    text(alarm(&f, "PublishExpiry", expires));
    assert_eq!(
        f.number("SELECT COUNT(*) FROM v3_claim_batches WHERE domain=2 AND state=2"),
        2
    );
    let resolves = f.number("SELECT deadline FROM v2_tasks WHERE kind=102");
    text(alarm(&f, "ResolveAbandoned", resolves));
    assert_eq!(
        f.number("SELECT COUNT(*) FROM v3_claim_batches WHERE domain=2 AND state=3"),
        2
    );
    assert_eq!(
        f.used(),
        before + a.wire_len,
        "not uploaded was refunded immediately"
    );
    assert!(f.stored(20) && !f.stored(21));
    assert!(f.number("SELECT COUNT(*) FROM v3_abandoned") > 0);
    assert!(f.number("SELECT COUNT(*) FROM v3_uncharged") > 0);
    sweep(&f, 1);
    assert!(!f.stored(20));
    assert_eq!(
        f.used(),
        before,
        "the charged abandoned upload is refunded only after deletion"
    );
}

#[test]
fn journal_delete_claim_rechecks_tail_appended_after_mark_without_recent_event() {
    let f = Fixture::new();
    setup(&f);
    f.hook(json!({"operation":"manual_alarms","paused":true}));
    assert_eq!(text(phase(&f, "Mark", f.now)), "sweep marked");
    let pending = append(&f, 20, vec![initial(&f, SESSION)]);
    text(phase(&f, "Scan", f.now));
    f.fixture(
        json!({"action":"candidate","id":vec![20_u8;16],"bytes":object(20).0.wire_len,
        "first_seen":0,"uncharged":false,"abandoned":true}),
    );
    accepts(&f, pending, &[SESSION]);
    // Remove the event's temporary protection to test the tail row's own protection.
    sql(&f, "UPDATE v2_registers SET watermark=event_seq WHERE id=1");
    text(phase(&f, "Delete", f.now));
    let state = f.fixture(json!({"action":"inspect"}));
    assert_eq!(state["registers"][0]["halted"], 1, "{state}");
    assert_eq!(
        state["progress"]["health_reason"], "sweep_halted C8",
        "{state}"
    );
    assert!(f.stored(20));
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_deletion_batches"), 0);
}

#[test]
fn journal_set_aside_and_return_preserve_live_tail_and_copy_identity() {
    let f = Fixture::new();
    setup(&f);
    f.hook(json!({"operation":"manual_alarms","paused":true}));
    second_lease(&f);
    let a = initial(&f, SESSION);
    accepts(&f, append(&f, 20, vec![a.clone()]), &[SESSION]);
    let old = read(&f, SESSION);
    let mut replace = mutation(&f, "v3.container_replace", &old, 1);
    refused(f.send(replace.clone()), "tail_changed");
    replace["tail"] = json!(hex(&[20; 16]));
    replace["with_tail"] = json!(true);
    let new = ok(f.send(replace));
    assert_ne!(new["tail"]["copy_id"], old["tail"]["copy_id"]);
    assert!(new["tail"]["object"].is_null());
    assert_eq!(
        f.number("SELECT length(session_ref) FROM v3_chat_tails WHERE object_id IS NOT NULL"),
        17
    );
    accepts(&f, append(&f, 21, vec![initial(&f, SESSION)]), &[]);
    let mut discard = mutation(&f, "v3.container_discard", &new, 1);
    discard["tail"] = Value::Null;
    refused(f.send(discard), "tail_changed");
    sweep(&f, 1);
    assert!(f.stored(20));

    let visible = ok(f.send_with(
        &f.second,
        f.now,
        json!({"operation":"v3.container_read","session_ref":hex(&SESSION),"with_tail":true}),
    ));
    assert_eq!(visible["container"]["tail"], old["tail"]);
    let mut returning = take(&visible["container"], 1, SECOND_INSTANCE);
    // An older program doesn't know of the tail, so it may not take the copy.
    refused(
        f.send_with(&f.second, f.now, returning.clone()),
        "tail_changed",
    );
    returning["tail"] = json!(hex(&[20; 16]));
    returning["with_tail"] = json!(true);
    assert_eq!(
        ok(f.send_with(&f.second, f.now, returning))["tail"],
        old["tail"]
    );
    assert_eq!(
        f.number("SELECT length(session_ref) FROM v3_chat_tails WHERE object_id IS NOT NULL"),
        16
    );
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_chat_tails"), 1);
    for day in [2, 3, 7] {
        sweep(&f, day);
    }
    assert!(
        f.stored(20),
        "protection after the journal event has been pruned"
    );
    assert_eq!(
        f.number("SELECT COUNT(*) FROM v3_claim_batches WHERE domain=2 AND state=1"),
        0
    );
    assert_eq!(read(&f, SESSION)["tail"], old["tail"]);
}

#[test]
fn journal_confirmed_replacement_drops_old_tail_without_comparing_record_sequences() {
    let f = Fixture::new();
    setup(&f);
    accepts(&f, append(&f, 20, vec![initial(&f, SESSION)]), &[SESSION]);
    let old = read(&f, SESSION);
    let mut replace = mutation(&f, "v3.container_replace", &old, 1);
    replace["tail"] = json!(hex(&[20; 16]));
    replace["with_tail"] = json!(true);
    let new = ok(f.send(replace));
    let cover_only_new_copy = saved(&f, 40, empty_head(), 1);
    ok(f.send(cover_only_new_copy));
    let current = read(&f, SESSION);
    assert_eq!(current["tail"], new["tail"]);
    let finish = mutation(&f, "v3.container_replaced", &current, 1);
    assert_eq!(ok(f.send(finish)), json!({"ok":"container_replaced"}));
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_chat_tails"), 1);
    assert_eq!(
        f.number("SELECT COUNT(*) FROM v3_chat_tails WHERE object_id IS NOT NULL"),
        0
    );
    assert_eq!(read(&f, SESSION)["tail"], new["tail"]);
}

#[test]
fn journal_replacement_owner_can_name_set_aside_tail_without_local_intent() {
    let f = Fixture::new();
    setup(&f);
    accepts(&f, append(&f, 20, vec![initial(&f, SESSION)]), &[SESSION]);
    let old = read(&f, SESSION);
    let mut replace = mutation(&f, "v3.container_replace", &old, 1);
    replace["tail"] = json!(hex(&[20; 16]));
    ok(f.send(replace));
    assert!(read(&f, SESSION).get("set_aside_tail").is_none());

    let response = ok(f.send(json!({
        "operation":"v3.container_read", "session_ref":hex(&SESSION),
        "with_tail":true, "with_replacement":true,
    })));
    let ReadWithTail::ContainerRead {
        container: Some(view),
        ..
    } = serde_json::from_value(response.clone()).unwrap()
    else {
        panic!("expected unfinished replacement");
    };
    assert_eq!(view.set_aside_tail, Some(Some(Hex([20; 16]))));
    assert_eq!(view.container.tail.unwrap().object, None);
    let mut discard = mutation(&f, "v3.container_discard", &response["container"], 1);
    discard["tail"] = json!(hex(&[21; 16]));
    refused(f.send(discard.clone()), "tail_changed");
    discard["tail"] = response["container"]["set_aside_tail"].clone();
    assert_eq!(ok(f.send(discard)), json!({"ok":"container_discarded"}));
    assert!(read(&f, SESSION).is_null());
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_containers"), 0);
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_chat_tails"), 0);
}

fn measure(f: &Fixture, name: &str, call: impl FnOnce() -> HttpResponse) -> (HttpResponse, u64) {
    f.fixture(json!({"action":"trace_clear"}));
    let response = call();
    assert_eq!(response.status, 200, "{name}: {}", response.text());
    let seen = f.fixture(json!({"action":"trace"}));
    let id: u64 = response
        .header("x-engram-v3-trace-id")
        .unwrap()
        .parse()
        .unwrap();
    let mut by_table = BTreeMap::<&str, u64>::new();
    for hit in seen["writes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|hit| hit["request"] == id)
    {
        let count = hit["written"].as_u64().unwrap();
        if count != 0 {
            *by_table.entry(hit["table"].as_str().unwrap()).or_default() += count;
        }
    }
    let count = response.row_counters().unwrap().rows_written;
    assert_eq!(
        by_table.values().sum::<u64>(),
        count,
        "{name}: every write must have a table"
    );
    println!("JOURNAL_COST {name} rows={count} tables={by_table:?}");
    (response, count)
}

#[test]
fn journal_cost_eight_chats_claim_append_and_cleanup() {
    let f = Fixture::new();
    setup(&f);
    f.hook(json!({"operation":"manual_alarms","paused":true}));
    let mut entries = vec![initial(&f, SESSION)];
    for n in 70..77 {
        ok(f.send(bind(&f, [n; 16], empty_head(), 0)));
        entries.push(initial(&f, [n; 16]));
    }
    let (obj, bytes) = object(20);
    let (claimed, claim_rows) = measure(&f, "claim", || f.send(claim(&f, 20, obj.binding())));
    let claim_reads = claimed.row_counters().unwrap().rows_read;
    assert!(claim_reads <= 48, "journal claim read {claim_reads} rows");
    let expires = claimed.json().unwrap()["expires_at"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    let receipt = upload(&f, claimed, obj, bytes);
    let body = serde_json::to_value(JournalRequest::Append {
        term: f.term,
        instance_id: Hex(f.instance),
        control_head: Hex(f.head),
        account_generation: 1,
        object: obj,
        receipt,
        entries,
    })
    .unwrap();
    let (appended, append_rows) = measure(&f, "append", || f.send(body));
    assert_eq!(ok(appended)["accepted"].as_array().unwrap().len(), 8);
    assert!(
        claim_rows + append_rows <= 24,
        "claim {claim_rows}, append {append_rows}"
    );
    let (_, mut cleanup) = measure(&f, "expiry", || alarm(&f, "PublishExpiry", expires));
    f.hook(json!({"operation":"clock_offset","offset_ms":DAY}));
    for step in ["Mark", "Scan", "Delete", "Verify"] {
        let (_, rows) = measure(&f, step, || phase(&f, step, f.now));
        cleanup += rows;
    }
    assert!(cleanup <= 32, "cleanup {cleanup}");
    assert_eq!(
        f.number("SELECT COUNT(*) FROM v3_chat_tails WHERE object_id IS NOT NULL"),
        8
    );
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_claim_batches"), 0);
}

#[test]
fn journal_opt_in_bind_requires_read_bounded_save_keeps_tail_and_cover_clears() {
    let f = Fixture::new();
    setup(&f);
    ok(f.send(bind(&f, SECOND_CHAT, empty_head(), 0)));
    let a = initial(&f, SESSION);
    accepts(&f, append(&f, 20, vec![a.clone()]), &[SESSION]);
    let legacy: SessionNoteReply = serde_json::from_value(f.read()).unwrap();
    assert!(matches!(
        legacy,
        SessionNoteReply::ContainerRead {
            container: Some(_),
            ..
        }
    ));
    let mut bounded = saved(&f, 39, empty_head(), 4);
    let bound_response: WithTail<SessionReply> =
        serde_json::from_value(ok(f.send(bind(&f, SESSION, empty_head(), 0)))).unwrap();
    let bound_tail = bound_response.tail.unwrap();
    assert_eq!(bound_tail.copy_id, a.copy_id);
    assert_eq!(bound_tail.last_seq, 9);
    refused(f.send(bounded.clone()), "tail_unread");
    refused(
        f.send(f.claim(40, vec![f.object(40, ObjectType::Slab).0])),
        "tail_unread",
    );

    let extend = AppendEntry {
        previous: Some(Hex([20; 16])),
        last_seq: 10,
        ..a
    };
    accepts(
        &f,
        append(&f, 21, vec![extend, initial(&f, SECOND_CHAT)]),
        &[SECOND_CHAT],
    );
    bounded["tail_read"] = json!(hex(&[91; 16]));
    refused(f.send(bounded.clone()), "tail_changed");
    bounded["tail_read"] = json!(hex(&[20; 16]));
    let new = ok(f.send(bounded));
    assert_eq!(read(&f, SESSION)["tail"], json!(bound_tail));

    let head: Head = serde_json::from_value(new["head"].clone()).unwrap();
    ok(f.send(bind(&f, SESSION, head.clone(), 0)));
    let mut claim = f.claim(42, vec![f.object(42, ObjectType::Token).0]);
    refused(f.send(claim.clone()), "tail_unread");
    claim["tail_read"] = json!(hex(&[20; 16]));
    ok(f.send(claim));

    let cover = saved(&f, 41, head, 9);
    let reply: SessionReply = serde_json::from_value(ok(f.send(cover))).unwrap();
    assert!(matches!(reply, SessionReply::SessionCasCommitted { .. }));
    let covered = read(&f, SESSION);
    assert_eq!(
        covered["tail"],
        json!({"copy_id":bound_tail.copy_id,"object":null,"last_seq":0})
    );
    assert!(f.stored(20), "covering removes a reference, not the bytes");
}

#[test]
fn journal_only_tail_discard_and_legacy_cover_then_discard() {
    let f = Fixture::new();
    setup(&f);
    let a = initial(&f, SESSION);
    let delayed = append(&f, 22, vec![a.clone()]);
    accepts(&f, append(&f, 20, vec![a.clone()]), &[SESSION]);
    let row = read(&f, SESSION);
    let mut discard = mutation(&f, "v3.container_discard", &row, 1);
    refused(f.send(discard.clone()), "tail_changed");
    discard["tail"] = Value::Null;
    refused(f.send(discard.clone()), "tail_changed");
    discard["tail"] = json!(hex(&[20; 16]));
    assert_eq!(ok(f.send(discard)), json!({"ok":"container_discarded"}));
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_chat_tails"), 0);
    f.bind();
    let recreated = initial(&f, SESSION);
    assert_ne!(recreated.copy_id, a.copy_id);
    accepts(&f, delayed, &[]);
    accepts(&f, append(&f, 23, vec![recreated]), &[SESSION]);

    // Every request from here uses the legacy request format.
    let legacy_cover = saved(&f, 40, empty_head(), 9);
    let legacy_row = ok(f.send(legacy_cover));
    let discard = mutation(&f, "v3.container_discard", &legacy_row, 2);
    assert_eq!(ok(f.send(discard)), json!({"ok":"container_discarded"}));
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_chat_tails"), 0);
}

#[test]
fn journal_take_and_cut_compare_the_read_tail_and_given_up_drops_only_the_pointer() {
    let f = Fixture::new();
    setup(&f);
    second_lease(&f);
    let a = initial(&f, SESSION);
    accepts(&f, append(&f, 20, vec![a.clone()]), &[SESSION]);
    let row = read(&f, SESSION);
    let receiver = engram_core::cloud::sync::device_pseudonym(
        &ed25519_dalek::SigningKey::from_bytes(&[0xe4; 32])
            .verifying_key()
            .to_bytes(),
    );
    refused(
        f.send(f.request(Request::Handoff {
            receiver: Hex(receiver),
            cut_id: Hex([61; 16]),
            expected_seq: 0,
            expected_bind_gen: row["bind_gen"].as_u64().unwrap(),
        })),
        "head_conflict",
    );
    let mut req = take(&row, 1, SECOND_INSTANCE);
    let send = |req| f.send_with(&f.second, f.now, req);
    refused(send(req.clone()), "tail_changed");
    req["with_tail"] = json!(true);
    req["tail"] = Value::Null;
    refused(send(req.clone()), "tail_changed");
    req["tail"] = json!(hex(&[20; 16]));
    req["tail_given_up"] = json!(hex(&[21; 16]));
    refused(send(req.clone()), "tail_changed");
    req["tail_given_up"] = req["tail"].clone();
    let taken: WithTail<SessionReply> = serde_json::from_value(ok(send(req))).unwrap();
    assert_eq!(taken.tail.unwrap().copy_id, a.copy_id);
    assert!(taken.tail.unwrap().object.is_none());
    assert!(f.stored(20));
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_chat_tails WHERE object_id IS NULL AND unread_bind_gen IS NULL"),1);

    let row = read(&f, SESSION);
    ok(f.send(take(&row, f.term, f.instance)));
    let row = read(&f, SESSION);
    let expected_bind_gen = row["bind_gen"].as_u64().unwrap();
    let handoff = f.request(Request::Handoff {
        receiver: Hex(receiver),
        cut_id: Hex([61; 16]),
        expected_seq: 0,
        expected_bind_gen,
    });
    ok(f.send(handoff));
    let pending = append(&f, 24, vec![initial(&f, SESSION)]);
    accepts(&f, pending, &[]);
    let mut cut = f.request(Request::Takeover {
        cut_id: Hex([61; 16]),
        expected_seq: 0,
        expected_bind_gen,
    });
    cut["instance_id"] = json!(hex(&SECOND_INSTANCE));
    cut["with_tail"] = json!(true);
    refused(send(cut.clone()), "tail_changed");
    cut["tail"] = json!(hex(&[20; 16]));
    refused(send(cut.clone()), "tail_changed");
    cut["tail"] = Value::Null;
    assert_eq!(
        ok(send(cut))["tail"],
        json!({"copy_id":a.copy_id,"object":null,"last_seq":0})
    );
}
