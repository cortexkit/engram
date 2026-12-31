//! Replacement uses the same real Worker, claims and signed CAS as normal writes.
#[path = "v3_sessions.rs"]
mod sessions;

use engram_core::{
    cloud::v3::{session::Hex, session_wire::Request},
    envelope::ObjectType,
    ulid,
};
use engram_worker_harness::V2Credential;
use serde_json::{json, Value};
use sessions::{hex, ok, refused, Fixture, ACCOUNT, INSTANCE, SESSION};

const RECEIVER: [u8; 16] = [0x55; 16];
const DAY: u64 = 86_400_000;

fn operation(name: &str, head: &Value, attempt: u8) -> Value {
    json!({"operation":name,"session_ref":hex(&SESSION),"term":1,"instance_id":hex(&INSTANCE),
        "expected_head":head["head"],"expected_bind_gen":head["bind_gen"],"attempt_id":hex(&[attempt;16])})
}

fn other(f: &Fixture, body: Value) -> engram_worker_harness::HttpResponse {
    f.send_with(&f.second, f.now, body)
}

fn read_request(with_note: bool) -> Value {
    let mut body = json!({"operation":"v3.container_read","session_ref":hex(&SESSION)});
    if with_note {
        body["with_note"] = true.into();
    }
    body
}

fn reset_sweep_clock(f: &Fixture) {
    f.hook(json!({"operation":"clock_offset","offset_ms":0}));
}

fn mark_at(f: &Fixture, at: u64) {
    ok_text(
        f.client
            .post_v2_with_header(
                ACCOUNT,
                "test-v3",
                &json!({"operation":"run_sweep_phase","phase":"Mark"}),
                V2Credential::AccountJwt,
                "x-engram-test-now-ms",
                &at.to_string(),
            )
            .unwrap(),
    );
}

fn sweep(f: &Fixture, day: u64) {
    f.hook(json!({"operation":"clock_offset","offset_ms":day * DAY}));
    let phase = |phase| {
        let reply = f
            .client
            .post_v2(
                ACCOUNT,
                "test-v3",
                &json!({"operation":"run_sweep_phase","phase":phase}),
                V2Credential::AccountJwt,
            )
            .unwrap();
        assert_eq!(reply.status, 200, "{phase}: {}", reply.text());
        reply.text()
    };
    if phase("Mark") == "sweep abandoned" {
        // A stale unfinished scan is retired on one wake and restarted on the next.
        assert_eq!(phase("Mark"), "sweep marked");
    }
    for next in ["Scan", "Delete", "Verify"] {
        phase(next);
    }
    let state = f.fixture(json!({"action":"inspect"}));
    assert_eq!(state["registers"][0]["halted"], 0, "{state}");
    assert_eq!(state["progress"]["finished"], true, "{state}");
}

fn resolve_late_claim(f: &Fixture) {
    let alarm = |task, at: u64| {
        ok_text(
            f.client
                .post_v2_with_header(
                    ACCOUNT,
                    "test-v3",
                    &json!({"operation":"run_alarm","task":task}),
                    V2Credential::WorkerToken,
                    "x-engram-test-now-ms",
                    &at.to_string(),
                )
                .unwrap(),
        )
    };
    alarm("PublishExpiry", f.now + DAY / 2);
    let resolution_at = f.number("SELECT deadline FROM v2_tasks WHERE kind=102");
    alarm("ResolveAbandoned", resolution_at);
}

fn take(visible: &Value, force: bool) -> Value {
    json!({"operation":"v3.container_take","session_ref":hex(&SESSION),"term":1,"instance_id":hex(&RECEIVER),
        "expected_seq":visible["head"]["seq"],"expected_bind_gen":visible["bind_gen"],"force":force})
}

fn release(current: &Value) -> Value {
    json!({"operation":"v3.container_release","session_ref":hex(&SESSION),"term":1,"instance_id":hex(&INSTANCE),
        "expected_seq":current["head"]["seq"],"expected_bind_gen":current["bind_gen"],"moved":true})
}

fn start(f: &Fixture) -> (Value, Value) {
    f.hook(json!({"operation":"manual_alarms","paused":true}));
    f.setup();
    f.indexed_head();
    let old = f.read()["container"].clone();
    let start = operation("v3.container_replace", &old, 1);
    let reply = ok(f.send(start.clone()));
    assert_eq!(reply["ok"], "container_replacing");
    assert_eq!(reply["bind_gen"], 2);
    assert_eq!(reply["head"]["seq"], 0);
    assert_eq!(
        f.read()["container"]["set_version"],
        old["set_version"].as_u64().unwrap() + 1
    );
    assert_eq!(ok(other(f, read_request(false)))["container"], old);
    (old, start)
}

fn candidate(f: &Fixture, id: u8) -> Value {
    let objects = vec![
        f.object(id, ObjectType::Slab),
        f.object(id + 1, ObjectType::Token),
    ];
    let uploads = f.upload(id, &objects);
    f.cas_after(
        &uploads[1],
        objects[1].0.wire_b3,
        vec![[id; 16]],
        vec![uploads[0].clone()],
        serde_json::from_value(f.head()).unwrap(),
    )
}

fn assert_replay(f: &Fixture, request: Value, want: Value) {
    let replay = f.send(request);
    assert_eq!(replay.row_counters().unwrap().rows_written, 0);
    assert_eq!(ok(replay), want);
}

#[test]
fn replacement_replay_publish_and_discard_survive_cleanup() {
    let f = Fixture::new();
    let initial_bytes = f.used();
    let (old, start) = start(&f);
    let original_bytes = f.used();
    assert!(original_bytes > initial_bytes);
    let new = f.read()["container"].clone();
    let mut second_start = operation("v3.container_replace", &new, 2);
    refused(f.send(second_start.clone()), "claim_batch_conflict");
    second_start["attempt_id"] = start["attempt_id"].clone();
    refused(f.send(second_start), "claim_batch_conflict");
    refused(
        f.send(operation("v3.container_replaced", &new, 1)),
        "head_conflict",
    );
    ok(f.send(candidate(&f, 4)));
    let new = f.read()["container"].clone();
    let both_bytes = f.used();
    assert!(both_bytes > original_bytes);
    assert_replay(
        &f,
        start.clone(),
        json!({"ok":"container_replacing","head":engram_core::cloud::v3::decide::empty_head(),"bind_gen":2}),
    );
    assert_eq!(f.read()["container"], new);
    sweep(&f, 1);
    reset_sweep_clock(&f);
    assert_eq!(ok(other(&f, read_request(false)))["container"], old);
    assert!((1..=5).all(|id| f.stored(id)));
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_index_sets"), 1);

    let finish = operation("v3.container_replaced", &new, 1);
    let done = ok(f.send(finish.clone()));
    assert_eq!(done, json!({"ok":"container_replaced"}));
    assert_replay(&f, finish, done);
    assert_eq!(f.used(), both_bytes);
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_index_sets"), 0);
    assert_eq!(ok(other(&f, read_request(false)))["container"], new);
    for day in 2..=7 {
        sweep(&f, day);
    }
    reset_sweep_clock(&f);
    assert!((1..=3).all(|id| !f.stored(id)));
    assert!(f.stored(4) && f.stored(5));
    let surviving_bytes = f.used();
    assert!(surviving_bytes > initial_bytes && surviving_bytes < both_bytes);

    let start = operation("v3.container_replace", &new, 3);
    ok(f.send(start));
    ok(f.send(candidate(&f, 6)));
    let discard_charge = f.used();
    assert!(discard_charge > surviving_bytes);
    let unfinished = f.read()["container"].clone();
    let discard = operation("v3.container_discard", &unfinished, 4);
    let receipts_before =
        f.number("SELECT COUNT(*) FROM v3_session_headers WHERE length(session_ref)=33");
    let done = ok(f.send(discard.clone()));
    assert_eq!(done, json!({"ok":"container_discarded"}));
    assert_replay(&f, discard, done);
    assert!(ok(other(&f, read_request(false)))["container"].is_null());
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_containers"), 0);
    assert_eq!(
        f.number("SELECT COUNT(*) FROM v3_session_headers"),
        receipts_before
    );
    assert_eq!(f.used(), discard_charge);
    for day in 8..=13 {
        sweep(&f, day);
    }
    assert!((4..=7).all(|id| !f.stored(id)));
    assert_eq!(f.used(), initial_bytes);
    reset_sweep_clock(&f);
    let future_empty = json!({"head":engram_core::cloud::v3::decide::empty_head(),"bind_gen":1});
    let absent_discard = operation("v3.container_discard", &future_empty, 9);
    assert_replay(
        &f,
        absent_discard.clone(),
        json!({"ok":"container_discarded"}),
    );
    f.bind();
    refused(f.send(absent_discard), "head_conflict");
    assert_eq!(f.read()["container"]["bind_gen"], 1);
}

fn new_lease(f: &mut Fixture, instance: u8) {
    f.now += engram_core::cloud::session_lease::LEASE_TTL_MS + 1;
    f.instance = [instance; 16];
    let lease = ok(f.send(json!({"operation":"v3.device_lease","instance_id":hex(&f.instance)})));
    assert_eq!(lease["term"], f.term + 1);
    f.term += 1;
}

fn with_current_lease(f: &Fixture, mut request: Value) -> Value {
    request["term"] = f.term.into();
    request["instance_id"] = hex(&f.instance).into();
    request
}

fn rebind(f: &Fixture, seen: &Value) -> Value {
    ok(f.send(with_current_lease(
        f,
        json!({"operation":"v3.container_bind","session_ref":hex(&SESSION),
        "expected_head":seen["head"],"expected_bind_gen":seen["bind_gen"]}),
    )))
}

#[test]
fn replacement_restarts_discover_attempt_and_replay_lost_answers() {
    let mut f = Fixture::new();
    let (old, start) = start(&f);
    // The start committed; the writer lost the answer and acquired a new term.
    new_lease(&mut f, 0x66);
    let mut opt_in = read_request(false);
    opt_in["with_replacement"] = true.into();
    let saw = ok(f.send(opt_in.clone()))["container"].clone();
    assert_eq!(saw["replacement_attempt"], start["attempt_id"]);
    assert!(f.read()["container"].get("replacement_attempt").is_none());
    let mut opt_out = opt_in.clone();
    opt_out["with_replacement"] = false.into();
    assert_eq!(f.send(opt_out).text(), f.send(read_request(false)).text());
    assert_eq!(
        other(&f, opt_in.clone()).text(),
        other(&f, read_request(false)).text()
    );
    assert_eq!(
        ok(other(&f, opt_in.clone()))["container"]["head"],
        old["head"]
    );
    let rebound = rebind(&f, &saw);
    let mut replay = with_current_lease(&f, start.clone());
    replay["expected_bind_gen"] = rebound["bind_gen"].clone();
    refused(f.send(start.clone()), "device_lease_not_active");
    assert_replay(
        &f,
        replay,
        json!({"ok":"container_replacing","head":saw["head"],"bind_gen":saw["bind_gen"]}),
    );
    assert_eq!(f.read()["container"]["bind_gen"], rebound["bind_gen"]);
    ok(other(
        &f,
        json!({"operation":"v3.device_lease","instance_id":hex(&RECEIVER)}),
    ));
    let mut foreign_retry = start;
    foreign_retry["instance_id"] = hex(&RECEIVER).into();
    refused(other(&f, foreign_retry), "claim_batch_conflict");

    ok(f.send(candidate(&f, 4)));
    let ready = ok(f.send(opt_in.clone()))["container"].clone();
    let finish = with_current_lease(&f, operation("v3.container_replaced", &ready, 1));
    let done = ok(f.send(finish.clone()));
    new_lease(&mut f, 0x77);
    let saw = ok(f.send(opt_in.clone()))["container"].clone();
    assert!(saw.get("replacement_attempt").is_none());
    assert!(ok(other(&f, opt_in))["container"]
        .get("replacement_attempt")
        .is_none());
    assert_replay(&f, with_current_lease(&f, finish.clone()), done.clone());
    let rebound = rebind(&f, &saw);
    let mut replay = with_current_lease(&f, finish);
    replay["expected_bind_gen"] = rebound["bind_gen"].clone();
    assert_replay(&f, replay.clone(), done);
    replay["expected_head"] = old["head"].clone();
    refused(f.send(replay), "claim_batch_conflict");
    assert_eq!(f.head(), ready["head"]);
}

#[test]
fn replacement_can_start_again_without_losing_the_old_copy() {
    let f = Fixture::new();
    let (old, _) = start(&f);
    let again = |seen: &Value, attempt: u8, previous: u8| {
        let mut request = operation("v3.container_replace", seen, attempt);
        request["previous_attempt"] = hex(&[previous; 16]).into();
        request
    };
    ok(f.send(candidate(&f, 4)));
    let first = f.read()["container"].clone();
    refused(f.send(again(&first, 2, 9)), "taken_over");
    refused(f.send(again(&old, 2, 1)), "head_conflict");
    let late_finish = operation("v3.container_replaced", &first, 1);
    let restart = again(&first, 2, 1);
    let reply = ok(f.send(restart.clone()));
    assert_eq!(reply["head"]["seq"], 0);
    assert_eq!(
        reply["bind_gen"].as_u64().unwrap(),
        first["bind_gen"].as_u64().unwrap() + 1
    );
    assert_replay(&f, restart, reply);
    let mut read = read_request(false);
    read["with_replacement"] = true.into();
    let second = ok(f.send(read))["container"].clone();
    assert_eq!(second["replacement_attempt"], hex(&[2; 16]));
    assert!(second["set_version"].as_u64() > first["set_version"].as_u64());
    assert_eq!(ok(other(&f, read_request(false)))["container"], old);
    refused(f.send(late_finish), "head_conflict");

    ok(f.send(candidate(&f, 6)));
    let ready = f.read()["container"].clone();
    refused(
        f.send(operation("v3.container_replaced", &ready, 9)),
        "taken_over",
    );
    ok(f.send(operation("v3.container_replaced", &ready, 2)));
    assert_eq!(ok(other(&f, read_request(false)))["container"], ready);
    refused(f.send(again(&ready, 3, 2)), "taken_over");
    for day in 1..=7 {
        sweep(&f, day);
    }
    assert!((1..=5).all(|id| !f.stored(id)));
    assert!(f.stored(6) && f.stored(7));
}

#[test]
fn replacement_discard_has_no_receipt_and_fences_newer_bindings() {
    let mut f = Fixture::new();
    f.setup();
    let empty = f.read()["container"].clone();
    refused(
        f.send(operation("v3.container_discard", &empty, 1)),
        "head_conflict",
    );
    let (cas, _) = f.first();
    ok(f.send(cas));
    let committed = f.read()["container"].clone();
    let discard = operation("v3.container_discard", &committed, 1);
    let done = ok(f.send(discard.clone()));
    new_lease(&mut f, 0x66);
    let replay = with_current_lease(&f, discard);
    assert_replay(&f, replay.clone(), done);
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_session_headers"), 0);
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_containers"), 0);
    f.bind();
    refused(f.send(replay), "head_conflict");
    assert_eq!(f.head(), empty["head"]);

    ok(f.send(candidate(&f, 4)));
    let old = f.read()["container"].clone();
    ok(f.send(with_current_lease(
        &f,
        operation("v3.container_replace", &old, 4),
    )));
    let unfinished = f.read()["container"].clone();
    let wrong = with_current_lease(&f, operation("v3.container_discard", &unfinished, 1));
    refused(f.send(wrong), "taken_over");
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_containers"), 2);
    let discard = with_current_lease(&f, operation("v3.container_discard", &unfinished, 4));
    let done = ok(f.send(discard.clone()));
    assert_replay(&f, discard, done);
    assert_eq!(
        f.number("SELECT COUNT(*) FROM v3_session_headers"),
        1,
        "only the start receipt survives"
    );
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_containers"), 0);
}

#[test]
fn replacement_daily_sweep_prunes_old_receipts_only_after_close() {
    let f = Fixture::new();
    start(&f);
    ok(f.send(candidate(&f, 4)));
    let ready = f.read()["container"].clone();
    ok(f.send(operation("v3.container_replaced", &ready, 1)));
    let receipts =
        || f.number("SELECT COUNT(*) FROM v3_session_headers WHERE length(session_ref)=33");
    let cutoff = f.now + 30 * DAY;
    mark_at(&f, cutoff);
    assert_eq!(receipts(), 2);

    ok(f.send(operation("v3.container_replace", &ready, 2)));
    // Model an unfinished copy kept alive by later commits. The age of its
    // receipts does not depend on the time of those commits.
    f.fixture(json!({"action":"sql","sql":format!("UPDATE v3_containers SET replacement_deadline={} WHERE length(session_ref)=17", cutoff + 5 * DAY)}));
    mark_at(&f, cutoff + 1);
    assert_eq!(
        receipts(),
        3,
        "an open replacement protects even earlier attempts for its session"
    );
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_containers"), 2);
    let unfinished = f.read()["container"].clone();
    ok(f.send(operation("v3.container_discard", &unfinished, 2)));
    assert_eq!(receipts(), 3);
    mark_at(&f, cutoff + DAY + 1);
    assert_eq!(receipts(), 0);
}

#[test]
fn replacement_take_fences_delayed_writes_at_every_stage() {
    for (stage, force) in (0..=2).flat_map(|stage| [false, true].map(|force| (stage, force))) {
        let f = Fixture::new();
        let (old, _) = start(&f);
        let old_charge = f.used();
        ok(other(
            &f,
            json!({"operation":"v3.device_lease","instance_id":hex(&RECEIVER)}),
        ));
        if stage > 0 {
            ok(f.send(candidate(&f, 4)));
        }
        let current = f.read()["container"].clone();
        let visible = if stage == 2 {
            ok(f.send(operation("v3.container_replaced", &current, 1)));
            current.clone()
        } else {
            let handoff = f.request(Request::Handoff {
                receiver: Hex(engram_core::cloud::sync::device_pseudonym(
                    &ed25519_dalek::SigningKey::from_bytes(&[0xe4; 32])
                        .verifying_key()
                        .to_bytes(),
                )),
                cut_id: Hex([8; 16]),
                expected_seq: current["head"]["seq"].as_u64().unwrap(),
                expected_bind_gen: current["bind_gen"].as_u64().unwrap(),
            });
            refused(f.send(handoff), "head_conflict");
            refused(
                other(
                    &f,
                    json!({"operation":"v3.cut.takeover","session_ref":hex(&SESSION),
                "term":"1","instance_id":hex(&RECEIVER),"cut_id":hex(&[8;16]),
                "expected_seq":old["head"]["seq"].to_string(),"expected_bind_gen":old["bind_gen"].to_string()}),
                ),
                "taken_over",
            );
            old.clone()
        };
        refused(
            other(
                &f,
                json!({"operation":"v3.container_bind","session_ref":hex(&SESSION),
            "term":1,"instance_id":hex(&RECEIVER),"expected_head":visible["head"],
            "expected_bind_gen":visible["bind_gen"]}),
            ),
            "taken_over",
        );
        refused(other(&f, take(&visible, false)), "taken_over");
        let late_cas = candidate(&f, 6);
        let late_release = release(&current);
        let late_finish = operation(
            "v3.container_replaced",
            &current,
            if stage == 2 { 2 } else { 1 },
        );
        if !force {
            ok(f.send(late_release.clone()));
        }
        let charges = f.used();
        let for_take = if stage == 2 && !force {
            // After publication the released binding is visible, including
            // the new generation written by release.
            refused(other(&f, take(&visible, false)), "taken_over");
            ok(other(&f, read_request(false)))["container"].clone()
        } else {
            visible.clone()
        };
        for (field, code) in [
            ("expected_seq", "head_conflict"),
            ("expected_bind_gen", "taken_over"),
        ] {
            let mut stale = take(&for_take, force);
            stale[field] = (stale[field].as_u64().unwrap() + 1).into();
            refused(other(&f, stale), code);
        }
        let taken = ok(other(&f, take(&for_take, force)));
        assert_eq!(taken["ok"], "container_taken");
        assert_eq!(taken["head"], visible["head"]);
        assert!(taken["bind_gen"].as_u64().unwrap() > current["bind_gen"].as_u64().unwrap());
        assert_eq!(f.used(), charges);
        refused(f.send(late_cas), "taken_over");
        refused(f.send(late_release), "taken_over");
        refused(f.send(late_finish), "taken_over");
        let restored = ok(other(&f, read_request(false)))["container"].clone();
        assert_eq!(restored["header_interval"], visible["header_interval"]);
        assert_eq!(f.number("SELECT COUNT(*) FROM v3_containers"), 1);
        if stage == 1 && force {
            resolve_late_claim(&f);
            for day in 1..=7 {
                sweep(&f, day);
            }
            reset_sweep_clock(&f);
            assert!((1..=3).all(|id| f.stored(id)));
            assert!((4..=7).all(|id| !f.stored(id)));
            assert_eq!(f.number("SELECT COUNT(*) FROM v3_index_sets"), 1);
            assert_eq!(f.used(), old_charge);
            assert_eq!(ok(other(&f, read_request(false)))["container"], restored);
        }
    }
}

#[test]
fn replacement_note_visibility_and_clear_follow_the_exact_head() {
    let f = Fixture::new();
    f.setup();
    let (mut cas, _) = f.first();
    cas["note"] = "00".repeat(4097).into();
    refused(f.send(cas.clone()), "invalid_input");
    assert_eq!(f.head()["seq"], 0);
    let note = "fc00".repeat(2048);
    cas["note"] = note.clone().into();
    ok(f.send(cas));
    assert!(f.read()["container"].get("note").is_none());
    assert_eq!(ok(f.send(read_request(true)))["container"]["note"], note);
    let old = f.read()["container"].clone();
    ok(f.send(operation("v3.container_replace", &old, 1)));
    let mut cas = candidate(&f, 4);
    cas["note"] = "aafe".into();
    ok(f.send(cas));
    assert_eq!(ok(f.send(read_request(true)))["container"]["note"], "aafe");
    assert_eq!(ok(other(&f, read_request(true)))["container"]["note"], note);
    ok(f.send(candidate(&f, 6)));
    assert!(ok(f.send(read_request(true)))["container"]
        .get("note")
        .is_none());
    let current = f.read()["container"].clone();
    let restarted = f.now + engram_core::cloud::session_lease::LEASE_TTL_MS + 1;
    let instance = hex(&[0x66; 16]);
    let lease = ok(f.send_with(
        &f.client,
        restarted,
        json!({"operation":"v3.device_lease","instance_id":instance}),
    ));
    assert_eq!(lease["term"], 2);
    let rebound = ok(f.send_with(&f.client, restarted, json!({"operation":"v3.container_bind","session_ref":hex(&SESSION),
        "term":2,"instance_id":instance,"expected_head":current["head"],"expected_bind_gen":current["bind_gen"]})));
    assert_eq!(rebound["head"], current["head"]);
    assert_eq!(rebound["bind_gen"], 3);
    assert_eq!(
        ok(other(&f, read_request(true)))["container"]["head"],
        old["head"]
    );
    let mut finish = operation("v3.container_replaced", &rebound, 1);
    finish["term"] = 2.into();
    finish["instance_id"] = instance.into();
    ok(f.send_with(&f.client, restarted, finish));
    assert!(ok(other(&f, read_request(true)))["container"]
        .get("note")
        .is_none());
}

#[test]
fn replacement_remove_switch_matches_only_one_and_does_not_renew() {
    let mut f = Fixture::new();
    let (old, _) = start(&f);
    ok(f.send(candidate(&f, 4)));
    let current = f.read()["container"].clone();
    let charged = f.used();
    let remove = f.remove(
        current["head"].clone(),
        current["bind_gen"].as_u64().unwrap(),
    );
    f.harness
        .restart_with_remove_refusal(Some("1".into()))
        .unwrap();
    let reply = f.send_with(&f.client, f.now + 180_000, remove.clone());
    assert_eq!(reply.status, 404);
    assert_eq!(reply.text(), "not found");
    assert_eq!(reply.row_counters().unwrap().rows_written, 0);
    assert_eq!(f.read()["container"], current);
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_containers"), 2);
    f.harness
        .restart_with_remove_refusal(Some("01".into()))
        .unwrap();
    assert_eq!(ok(f.send(remove)), json!({"ok":"container_removed"}));
    let returned = f.read()["container"].clone();
    assert_eq!(returned["head"], old["head"]);
    assert_eq!(returned["bind_gen"], 3);
    assert_eq!(returned["released"], true);
    assert_eq!(f.used(), charged);
}

#[test]
fn replacement_quota_and_expiry_keep_the_old_indexed_copy() {
    let mut f = Fixture::new();
    let base_time = f.now;
    let (old, _) = start(&f);
    let old_charge = f.used();
    f.now += 1_000;
    ok(f.send(candidate(&f, 4)));
    let charged = f.used();
    f.fixture(json!({"action":"sql","sql":format!("UPDATE v2_registers SET quota_bytes={charged} WHERE id=1")}));
    refused(
        f.send(f.claim(8, vec![f.object(8, ObjectType::Slab).0])),
        "publish_storage_ceiling_exceeded",
    );
    assert_eq!(f.used(), charged);
    // At 14 days since the start but just under 14 days since the first commit,
    // the expiry page must leave the set-aside copy in place.
    mark_at(&f, base_time + 14 * DAY);
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_containers"), 2);
    mark_at(&f, f.now + 14 * DAY);
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_containers"), 1);
    let returned = f.read()["container"].clone();
    assert_eq!(returned["head"], old["head"]);
    assert_eq!(returned["released"], true);
    assert_eq!(returned["bind_gen"], 3);
    assert_eq!(f.used(), charged);
    for day in 15..=22 {
        sweep(&f, day);
    }
    assert!((1..=3).all(|id| f.stored(id)));
    assert!(!f.stored(4) && !f.stored(5));
    assert_eq!(f.used(), old_charge);
}

fn ok_text(reply: engram_worker_harness::HttpResponse) {
    assert_eq!(reply.status, 200, "{}", reply.text());
}

fn erase_fixture(f: &Fixture, op: &str, body: Value) -> Value {
    let response = engram_worker_harness::local_http_client()
        .build()
        .unwrap()
        .post(format!(
            "{}/__account-erase-test/{op}",
            f.harness.base_url()
        ))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .unwrap();
    let status = response.status();
    let body = response.text().unwrap();
    assert_eq!(status, 200, "{op}: {body}");
    serde_json::from_str(&body).unwrap()
}

fn lifecycle_fixture() -> Fixture {
    let mut harness = engram_worker_harness::WorkerHarness::start_with_bindings(
        engram_worker_harness::runtime_or_skip().expect("workerd required"),
        &[],
        engram_worker_harness::HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    )
    .unwrap();
    harness
        .with_worker_stopped(|dir| {
            for marker in ["account-erase-test", "account-erase-enabled"] {
                std::fs::write(dir.join(marker), "").map_err(|e| e.to_string())?;
            }
            Ok(())
        })
        .unwrap();
    let f = Fixture::with_harness(harness);
    f.hook(json!({"operation":"manual_alarms","paused":true}));
    start(&f);
    ok(f.send(candidate(&f, 4)));
    assert_eq!(f.number("SELECT COUNT(*) FROM v3_containers"), 2);
    assert!((1..=5).all(|id| f.stored(id)));
    f
}

fn assert_erasure(f: &mut Fixture) {
    let keys = erase_fixture(f, "bucket", json!({"prefix":format!("{}/", hex(&ACCOUNT))}));
    assert_eq!(keys["keys"], json!([]));
    for table in [
        "v3_containers",
        "v3_session_headers",
        "v3_session_indexes",
        "v3_index_sets",
        "v3_set_chunks",
    ] {
        let rows = f
            .harness
            .account_rows(ACCOUNT, &format!("SELECT count(*) FROM {table}"))
            .unwrap();
        assert_eq!(rows, vec![vec![Some("0".into())]], "{table}");
    }
}

fn lifecycle(f: &Fixture, act: engram_core::control::LifecycleAct) {
    use engram_core::control::{record_to_bytes, sign_record, RecordBody};
    let record = sign_record(f.head, 2, &f.key, RecordBody::Lifecycle(act));
    ok(f.client
        .post_v2(
            ACCOUNT,
            "lifecycle",
            &json!({"operation":"signed_act","record":record_to_bytes(&record)}),
            V2Credential::AccountJwt,
        )
        .unwrap());
}

#[test]
fn replacement_backup_wipe_removes_both_copies_and_receipts() {
    use engram_core::control::LifecycleAct;
    let mut f = lifecycle_fixture();
    let wipe =
        |f: &Fixture, action| f.hook(json!({"operation":"wipe_fixture","data":{"action":action}}));
    f.hook(json!({"operation":"wipe_fixture","data":{"action":"manual","on":true}}));
    lifecycle(&f, LifecycleAct::BackupWipe);
    assert!((0..150).any(|_| wipe(&f, "page")["complete"] == true));
    assert_erasure(&mut f);
    assert_eq!(
        f.number("SELECT used_bytes FROM v2_registers WHERE id=1"),
        0
    );
}

#[test]
fn replacement_purge_removes_both_copies_and_receipts() {
    use engram_core::control::LifecycleAct;
    let mut f = lifecycle_fixture();
    lifecycle(&f, LifecycleAct::PurgeRequest);
    assert!((0..32).any(|_| ok(f
        .client
        .delete_v2(ACCOUNT, "purge", V2Credential::WorkerToken)
        .unwrap())["complete"]
        == true));
    assert!((0..32).any(|_| ok(f
        .client
        .post_v2_with_header(
            ACCOUNT,
            "test-usage?quiet=1",
            &json!({"op":"followup"}),
            V2Credential::AccountJwt,
            "x-engram-test-now-ms",
            &(f.now + DAY).to_string()
        )
        .unwrap())["pending"]
        == false));
    assert_erasure(&mut f);
    assert!(f
        .harness
        .account_rows(ACCOUNT, "SELECT used_bytes FROM v2_registers")
        .unwrap()
        .is_empty());
}

#[test]
fn replacement_erase_removes_both_copies_and_receipts() {
    let mut f = lifecycle_fixture();
    let order = json!({"account_id":ulid::encode(ACCOUNT),"deletion_id":ulid::encode([8; 16]),"started_at_ms":0});
    erase_fixture(&f, "erase", order.clone());
    assert!((0..32).any(|_| {
        ok_text(
            f.client
                .post_v2_with_header(
                    ACCOUNT,
                    "test-usage?erase-alarm=1",
                    &json!({}),
                    V2Credential::AccountJwt,
                    "x-engram-test-now-ms",
                    &(f.now + DAY).to_string(),
                )
                .unwrap(),
        );
        erase_fixture(&f, "erase", order.clone())["state"] == "erased"
    }));
    assert_erasure(&mut f);
    assert!(f
        .harness
        .account_rows(ACCOUNT, "SELECT used_bytes FROM v2_registers")
        .unwrap()
        .is_empty());
}
