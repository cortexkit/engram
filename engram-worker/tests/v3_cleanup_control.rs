//! A halted daily cleanup is reported, shown and resumed on the real local
//! Worker. The `CleanupControl` calls arrive through a named service binding,
//! as they do in production; accounts are prepared through the test hooks.
#![cfg(not(target_arch = "wasm32"))]

use ed25519_dalek::SigningKey;
use engram_core::{
    cloud::v3::decide::SIGHTING_GRACE_MS,
    control::{self, RecordBody},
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
use std::time::{SystemTime, UNIX_EPOCH};

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;
/// The unreferenced object that the cleanup may delete.
const UNUSED: [u8; 16] = [9; 16];
const REPORT_HALTS: &str = "cleanup-halt-reported";

fn harness() -> MutexGuard<'static, WorkerHarness> {
    static H: OnceLock<Mutex<WorkerHarness>> = OnceLock::new();
    H.get_or_init(|| {
        let wrangler = runtime::runtime_or_skip().expect("cleanup tests require workerd");
        let mut harness = WorkerHarness::start(wrangler, &[]).unwrap();
        for marker in [
            "account-erase-test",
            "account-erase-enabled",
            "account-state-enabled",
            REPORT_HALTS,
        ] {
            std::fs::write(harness.persist_dir().join(marker), "").unwrap();
        }
        harness.restart().unwrap();
        Mutex::new(harness)
    })
    .lock()
    .unwrap_or_else(|p| p.into_inner())
}

/// Call the stand-in account service, which holds the service bindings.
fn service(harness: &WorkerHarness, operation: &str, body: Value, status: u16) -> Value {
    let response = runtime::local_http_client()
        .build()
        .unwrap()
        .post(format!(
            "{}/__account-erase-test/{operation}",
            harness.base_url()
        ))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .unwrap();
    let actual = response.status().as_u16();
    let text = response.text().unwrap();
    assert_eq!(actual, status, "{operation}: {text}");
    serde_json::from_str(&text).unwrap()
}

fn expect(response: &HttpResponse, status: u16) -> Value {
    assert_eq!(response.status, status, "{}", response.text());
    response.json().unwrap_or(Value::Null)
}

fn hex(id: &[u8]) -> String {
    runtime::hex(id)
}

struct Test {
    client: WorkerClient,
    account: [u8; 16],
}

fn enroll(harness: &WorkerHarness) -> Test {
    static NEXT: AtomicU8 = AtomicU8::new(140);
    let account = [NEXT.fetch_add(1, Ordering::Relaxed); 16];
    let key = SigningKey::from_bytes(&[42; 32]);
    let device = engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes());
    let record = control::sign_record(
        [0; 32],
        0,
        &key,
        RecordBody::Genesis {
            account_id: account,
            keyset_id: [2; 16],
            device_pseudonym: device,
            recovery_authority_pubkey: SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
            bmk_commitment: [3; 32],
            wrapper_locator: [4; 32],
            ts: 1,
        },
    );
    let genesis = json!({"operation":"genesis_create","account_generation":1,
        "quota_bytes":1_000_000,"control_head":control::record_hash(&record),
        "control_record":control::record_to_bytes(&record),"device":device});
    let client = harness.client_for_account(account).unwrap();
    let created = client
        .post_v2(account, "lifecycle", &genesis, V2Credential::AccountJwt)
        .unwrap();
    expect(&created, 200);
    let test = Test { client, account };
    test.hook(json!({"operation":"manual_alarms","paused":true}));
    test.fixture(json!({"action":"init"}));
    test
}

impl Test {
    fn hook(&self, body: Value) -> Value {
        expect(
            &self
                .client
                .post_v2(self.account, "test-v3", &body, V2Credential::AccountJwt)
                .unwrap(),
            200,
        )
    }
    fn fixture(&self, data: Value) -> Value {
        self.hook(json!({"operation":"sweep_fixture","data":data}))
    }
    fn sql(&self, sql: &str) {
        self.fixture(json!({"action":"sql","sql":sql}));
    }
    fn query(&self, sql: &str) -> Value {
        self.fixture(json!({"action":"query","sql":sql}))
    }
    fn inspect(&self) -> Value {
        self.fixture(json!({"action":"inspect"}))
    }
    fn progress(&self) -> Value {
        self.inspect()["progress"].clone()
    }
    fn reg(&self, name: &str) -> u64 {
        self.inspect()["registers"][0][name].as_u64().unwrap()
    }
    fn contributor(&self, kind: &str, id: [u8; 16]) {
        self.fixture(json!({"action":"contributor","kind":kind,"id":id}));
    }
    fn phase(&self, phase: &str) {
        self.hook(json!({"operation":"run_sweep_phase","phase":phase}));
    }
    fn key(&self, name: &str) -> String {
        format!("{}/{name}", hex(&self.account))
    }
    fn exists(&self, name: &str) -> bool {
        self.fixture(json!({"action":"head","key":self.key(name)}))["exists"] == true
    }
    fn unused_exists(&self) -> bool {
        self.exists(&hex(&UNUSED))
    }
    /// Upload an object that nothing references and that is old enough for
    /// the next cleanup to delete.
    fn upload_unused(&self) {
        self.fixture(json!({"action":"object","key":self.key(&hex(&UNUSED)),"bytes":vec![1; 7]}));
        self.sql("UPDATE v2_registers SET used_bytes=7 WHERE id=1");
        let first_seen = self.inspect()["now"].as_u64().unwrap() - SIGHTING_GRACE_MS - 1000;
        self.fixture(json!({"action":"candidate","id":UNUSED,"bytes":7,"first_seen":first_seen}));
    }
    /// Halt the cleanup because the object it is about to delete has become
    /// part of a retained backup and of a session.
    fn halt(&self) {
        self.upload_unused();
        self.phase("Mark");
        self.phase("Scan");
        self.contributor("C1", UNUSED);
        self.contributor("C5", UNUSED);
        self.phase("Delete");
        assert_eq!(self.reg("halted"), 1);
    }
    /// Everything the cleanup decides from.
    fn bookkeeping(&self) -> Value {
        json!([
            self.inspect()["registers"],
            self.query("SELECT cursor,deadline FROM v2_tasks WHERE kind=110"),
            self.query("SELECT hex(epoch) AS epoch,hex(payload) AS mark,scan_cursor FROM v3_sweep"),
            self.query("SELECT COUNT(*) AS n FROM v3_candidates"),
            self.query("SELECT COUNT(*) AS n,SUM(state) AS states FROM v3_deletion_batches"),
            self.query("SELECT COUNT(*) AS n FROM v3_set_chunks"),
        ])
    }
    fn due(&self) -> u64 {
        self.query("SELECT deadline FROM v2_tasks WHERE kind=110")[0]["deadline"]
            .as_u64()
            .unwrap()
    }
    fn at(&self, now: u64) {
        self.hook(json!({"operation":"freeze_clock","now":now}));
    }
    fn alarm(&self) {
        let reply = self.try_alarm();
        // An alarm that halts the cleanup over a stored fault answers 409.
        if reply.status == 409 {
            assert_eq!(expect(&reply, 409)["code"], "sweep_halted");
        } else {
            expect(&reply, 200);
        }
    }
    fn try_alarm(&self) -> HttpResponse {
        let body = json!({"operation":"wipe_fixture","data":{"action":"alarm"}});
        self.client
            .post_v2(self.account, "test-v3", &body, V2Credential::AccountJwt)
            .unwrap()
    }
    /// The real alarm handler, which reports when no other work is due. It
    /// returns whether the alarm succeeded.
    fn account_alarm(&self, now: u64) -> bool {
        let route = "test-usage?erase-alarm=1";
        self.client
            .post_v2_with_header(
                self.account,
                route,
                &json!({}),
                V2Credential::AccountJwt,
                "x-engram-test-now-ms",
                &now.to_string(),
            )
            .unwrap()
            .status
            == 200
    }
    /// All hourly records of this account so far.
    fn records(&self, harness: &WorkerHarness) -> Vec<Value> {
        let sent = service(
            harness,
            "received",
            json!({"account":ulid::encode(self.account)}),
            200,
        );
        let records = sent["accountStates"].as_array().unwrap();
        records
            .iter()
            .map(|r| serde_json::from_str(r.as_str().unwrap()).unwrap())
            .collect()
    }
    /// One alarm does one piece of work, and other tasks can come first.
    fn alarms_until(&self, what: &str, done: impl Fn(&Self) -> bool) {
        for _ in 0..40 {
            if done(self) {
                return;
            }
            self.alarm();
        }
        panic!("{what} never happened: {}", self.inspect());
    }
    /// Run the cleanup that is due next; it must halt again for `reason`.
    fn next_run_halts(&self, harness: &WorkerHarness, reason: &str) -> u64 {
        let due = self.due();
        self.at(due);
        self.alarms_until("the halt", |t| t.reg("halted") == 1);
        assert_eq!(
            self.show(harness)["cleanup_halted"],
            json!({"reason":reason,"since_ms":due})
        );
        due
    }
    /// Run the cleanup that is due next; it must complete.
    fn next_run_finishes(&self, harness: &WorkerHarness) {
        let due = self.due();
        self.at(due);
        self.alarms_until("the end of the cleanup", |t| {
            let p = t.progress();
            assert_eq!(t.reg("halted"), 0, "{p}");
            p["epoch"] == due && p["finished"] == true
        });
        let shown = self.show(harness);
        assert_eq!(shown["cleanup_halted"], Value::Null);
        assert_eq!(shown["last_completed_ms"], due);
        assert_eq!(shown["next_due_ms"], due + DAY);
    }
    fn show(&self, harness: &WorkerHarness) -> Value {
        service(
            harness,
            "cleanup-show",
            json!({"account_id":ulid::encode(self.account)}),
            200,
        )
    }
    fn resume(&self, harness: &WorkerHarness, reason: &str, since: impl Into<Value>) -> Value {
        service(
            harness,
            "cleanup-resume",
            json!({"account_id":ulid::encode(self.account),"expected_reason":reason,
                "expected_since_ms":since.into()}),
            200,
        )
    }
    /// The hourly record sent at `now`.
    fn report(&self, harness: &WorkerHarness, now: u64) -> Value {
        let drained = self
            .client
            .post_v2(
                self.account,
                "test-usage?quiet=1",
                &json!({"op":"drain","now":now}),
                V2Credential::AccountJwt,
            )
            .unwrap();
        expect(&drained, 200);
        let record = self.records(harness).pop().unwrap();
        assert_eq!(record["at_ms"], now, "no record was sent at this time");
        record
    }
}

#[test]
fn a_halted_cleanup_is_shown_and_reported_with_its_reason_and_time() {
    let mut h = harness();
    let t = enroll(&h);
    let start = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let healthy = t.show(&h);
    assert_eq!(healthy["ok"], true);
    assert_eq!(healthy["cleanup_halted"], Value::Null);
    assert_eq!(healthy["last_completed_ms"], Value::Null);
    let record = t.report(&h, start + HOUR);
    assert!(record.get("cleanup_halted").is_none(), "{record}");

    t.halt();
    let halted_at = t.progress()["halted_at"].as_u64().unwrap();
    let halt = json!({"reason":"candidate_in_generation","since_ms":halted_at});
    let before = t.bookkeeping();
    assert_eq!(
        t.show(&h),
        json!({
            "ok": true, "cleanup_halted": halt,
            "used_bytes": 7, "charged_bytes": 7, "quota_bytes": 1_000_000,
            "generations": 1, "containers": 1, "open_claims": t.reg("open_claim_count"),
            // The halted run has listed the objects but deleted nothing.
            "last_completed_ms": null, "next_due_ms": t.due(),
        })
    );
    assert_eq!(t.bookkeeping(), before, "show must only read");
    let record = t.report(&h, start + 2 * HOUR);
    assert_eq!(record["cleanup_halted"], halt);

    // A halt without a time gets the time of the first report that sees it.
    t.sql("UPDATE v2_tasks SET cursor=json_remove(cursor,'$.halted_at') WHERE kind=110");
    assert_eq!(t.show(&h)["cleanup_halted"]["since_ms"], Value::Null);
    let first = start + 3 * HOUR;
    for now in [first, first + HOUR] {
        let record = t.report(&h, now);
        assert_eq!(record["cleanup_halted"]["since_ms"], first);
    }
    assert_eq!(t.show(&h)["cleanup_halted"]["since_ms"], first);

    let switch = h.persist_dir().join(REPORT_HALTS);
    std::fs::remove_file(&switch).unwrap();
    h.restart().unwrap();
    let record = t.report(&h, first + 2 * HOUR);
    assert!(record.get("cleanup_halted").is_none(), "{record}");
    assert_eq!(t.show(&h)["cleanup_halted"]["since_ms"], first);
    std::fs::write(&switch, "").unwrap();
    h.restart().unwrap();
}

#[test]
fn a_resume_that_does_not_match_the_stored_halt_changes_nothing() {
    let h = harness();
    let t = enroll(&h);
    let mismatch =
        |stored: &Value| json!({"ok":false,"code":"halt_mismatch","cleanup_halted":stored});
    assert_eq!(t.resume(&h, "other", Value::Null), mismatch(&Value::Null));

    t.halt();
    let halt = t.show(&h)["cleanup_halted"].clone();
    let reason = halt["reason"].as_str().unwrap();
    let since = halt["since_ms"].as_u64().unwrap();
    let before = t.bookkeeping();
    for (reason, since) in [
        ("set_corrupt", json!(since)),
        (reason, json!(since + 1)),
        (reason, Value::Null),
        // The stored code, not the word that `show` answers with.
        ("C1", json!(since)),
    ] {
        assert_eq!(t.resume(&h, reason, since), mismatch(&halt));
    }
    let id = ulid::encode(t.account);
    for invalid in [
        json!({"account_id":id,"expected_reason":reason}),
        json!({"account_id":id,"expected_reason":reason,"expected_since_ms":since,"force":true}),
        json!({"account_id":hex(&t.account),"expected_reason":reason,"expected_since_ms":since}),
    ] {
        assert_eq!(
            service(&h, "cleanup-resume", invalid, 409)["code"],
            "invalid_cleanup_control_request"
        );
    }
    assert_eq!(t.bookkeeping(), before);
    assert!(t.unused_exists());

    let refused = |t: &Test, code: &str| {
        let refusal = json!({"ok":false,"code":code});
        assert_eq!(t.show(&h), refusal);
        assert_eq!(t.resume(&h, reason, since), refusal);
    };
    t.sql("UPDATE v2_registers SET backup_wiping=1 WHERE id=1");
    refused(&t, "backup_wipe_running");
    t.sql("UPDATE v2_registers SET backup_wiping=0,v3_ready=0 WHERE id=1");
    refused(&t, "backup_wipe_required");
    t.sql("UPDATE v2_registers SET v3_ready=1 WHERE id=1");
    assert_eq!(t.bookkeeping(), before);
    t.sql("UPDATE v2_registers SET purging=1 WHERE id=1");
    refused(&t, "account_purging");
    let erase = json!({"account_id":id,"deletion_id":ulid::encode([0x72; 16]),"started_at_ms":0});
    assert_eq!(service(&h, "erase", erase, 200)["state"], "erasing");
    refused(&t, "account_deleted");

    let unknown = [0x5e; 16];
    refused(
        &Test {
            client: h.client_for_account(unknown).unwrap(),
            account: unknown,
        },
        "unknown_account",
    );
}

#[test]
fn a_resumed_cleanup_halts_again_until_the_account_is_repaired() {
    let h = harness();
    let t = enroll(&h);
    t.upload_unused();
    // A session whose stored digest doesn't match its objects.
    t.contributor("closure_mismatch", [7; 16]);
    let reason = "closure_digest_mismatch";
    let first = t.next_run_halts(&h, reason);

    let resumed = t.resume(&h, reason, first);
    assert_eq!(resumed["ok"], true);
    assert_eq!(resumed["cleanup_halted"], Value::Null);
    assert_eq!(resumed["next_due_ms"], first + DAY);
    // The next run is tomorrow's: another alarm today starts nothing.
    for _ in 0..3 {
        t.alarm();
    }
    assert_eq!(t.progress()["epoch"], first);

    let second = t.next_run_halts(&h, reason);
    assert_eq!(second, first + DAY);
    assert!(t.unused_exists(), "a faulty account must not lose anything");
    assert_eq!(t.reg("used_bytes"), 7);
    let batches = "SELECT COUNT(*) AS n FROM v3_deletion_batches";
    assert_eq!(t.query(batches)[0]["n"], 0);
    assert_eq!(t.resume(&h, reason, first)["code"], "halt_mismatch");

    t.sql("DELETE FROM v3_containers");
    assert_eq!(t.resume(&h, reason, second)["ok"], true);
    t.next_run_finishes(&h);
    assert!(!t.unused_exists());
    assert_eq!(t.reg("used_bytes"), 0);
}

#[test]
fn a_resumed_cleanup_starts_over_instead_of_continuing_the_stopped_run() {
    let h = harness();
    let t = enroll(&h);
    t.upload_unused();
    // The cleanup halts after claiming its first batch, because the record it
    // wants to write before deleting is already there with other contents.
    let intent = format!("retired/v3/{}/1", t.due());
    t.fixture(json!({"action":"object","key":t.key(&intent),"bytes":[99]}));
    let first = t.next_run_halts(&h, "intent_mismatch");
    assert_eq!(t.progress()["phase"], "Delete");

    assert_eq!(t.resume(&h, "intent_mismatch", first)["ok"], true);
    t.at(t.due());
    t.alarms_until("the new run", |t| t.progress()["epoch"] != first);
    let p = t.progress();
    assert_eq!(
        (&p["epoch"], &p["phase"], &p["listed_end"]),
        (&json!(first + DAY), &json!("Scan"), &json!(false))
    );
    t.alarms_until("the second halt", |t| t.reg("halted") == 1);
    let halt = json!({"reason":"intent_mismatch","since_ms":first + DAY});
    assert_eq!(t.show(&h)["cleanup_halted"], halt);
    assert!(t.unused_exists());
    assert_eq!((t.reg("used_bytes"), t.reg("deleting_bytes")), (7, 7));

    t.fixture(json!({"action":"remove","key":t.key(&intent)}));
    assert_eq!(t.resume(&h, "intent_mismatch", first + DAY)["ok"], true);
    t.next_run_finishes(&h);
    assert!(!t.unused_exists());
    assert_eq!((t.reg("used_bytes"), t.reg("deleting_bytes")), (0, 0));
}

#[test]
fn figures_that_do_not_add_up_are_reported_until_they_do() {
    let mut h = harness();
    let t = enroll(&h);
    let start = t.due();
    let word = "figures_mismatch";
    // More bytes await deletion than the account uses.
    t.sql("UPDATE v2_registers SET used_bytes=5,deleting_bytes=6,deleting_objects=2,claimed_objects=1 WHERE id=1");
    assert_eq!(
        t.show(&h)["cleanup_halted"],
        json!({"reason":word,"since_ms":null})
    );
    for now in [start, start + HOUR] {
        let record = t.report(&h, now);
        assert_eq!(
            record["cleanup_halted"],
            json!({"reason":word,"since_ms":start})
        );
        assert_eq!(record["used_bytes"], 5);
        assert_eq!(
            record["objects"],
            json!({"live":0,"delete_pending":2,"claimed":0})
        );
    }
    let stored = json!({"reason":word,"since_ms":start});
    assert_eq!(t.show(&h)["cleanup_halted"], stored);
    let resumed = t.resume(&h, word, start);
    assert_eq!(
        resumed,
        json!({"ok":false,"code":"halt_mismatch","cleanup_halted":stored})
    );

    // A halt wins, and the figures are still sent.
    t.sql("UPDATE v2_registers SET halted=1 WHERE id=1");
    let record = t.report(&h, start + 2 * HOUR);
    assert_eq!(record["cleanup_halted"]["reason"], "other");
    assert_eq!(record["used_bytes"], 5);
    t.sql("UPDATE v2_registers SET halted=0 WHERE id=1");

    let switch = h.persist_dir().join(REPORT_HALTS);
    std::fs::remove_file(&switch).unwrap();
    h.restart().unwrap();
    let before = t.records(&h).len();
    let drain = json!({"op":"drain","now":start + 3 * HOUR});
    let route = "test-usage?quiet=1";
    let jwt = V2Credential::AccountJwt;
    expect(
        &t.client.post_v2(t.account, route, &drain, jwt).unwrap(),
        200,
    );
    assert_eq!(t.records(&h).len(), before, "the switch is off");
    std::fs::write(&switch, "").unwrap();
    h.restart().unwrap();

    // Gone once the figures add up, and a later mismatch has its own time.
    t.sql("UPDATE v2_registers SET deleting_bytes=0,deleting_objects=0 WHERE id=1");
    let record = t.report(&h, start + 4 * HOUR);
    assert!(record.get("cleanup_halted").is_none(), "{record}");
    t.sql("UPDATE v2_registers SET deleting_bytes=6 WHERE id=1");
    let record = t.report(&h, start + 5 * HOUR);
    assert_eq!(record["cleanup_halted"]["since_ms"], start + 5 * HOUR);
}

#[test]
fn unreadable_figures_are_reported_although_every_maintenance_alarm_fails() {
    let mut h = harness();
    let t = enroll(&h);
    let due = t.due();
    h.with_worker_stopped(|dir| {
        let (db, _) = runtime::open_account_do(dir, t.account)?;
        db.execute(
            "UPDATE v2_registers SET used_bytes=-3,claimed_objects=-1",
            [],
        )
        .unwrap();
        Ok(())
    })
    .unwrap();
    assert!(!t.account_alarm(due), "no alarm can read the figures");
    let record = t.records(&h).pop().expect("the failed alarm must report");
    assert_eq!(
        record["cleanup_halted"],
        json!({"reason":"figures_mismatch","since_ms":due})
    );
    assert_eq!(record["used_bytes"], 0);
    assert_eq!(record["objects"]["live"], 0);
    let shown = t.show(&h);
    assert_eq!(shown["cleanup_halted"], record["cleanup_halted"]);
    assert_eq!(shown["used_bytes"], -3);
}

#[test]
fn a_cleanup_that_stops_completing_is_reported_after_72_hours() {
    let h = harness();
    let t = enroll(&h);
    let word = "not_completed";
    let quiet = |now: u64| {
        let record = t.report(&h, now);
        assert!(record.get("cleanup_halted").is_none(), "{now}: {record}");
    };
    let raised = |now: u64, since: u64| {
        let record = t.report(&h, now);
        let expected = json!({"reason":word,"since_ms":since});
        assert_eq!(record["cleanup_halted"], expected);
        t.at(now);
        assert_eq!(t.show(&h)["cleanup_halted"], expected);
    };
    // A new account isn't late before its first cleanup was due for 72 hours.
    let first = t.due();
    quiet(first - HOUR);
    quiet(first + 3 * DAY - HOUR);
    raised(first + 3 * DAY, first);
    let refused = t.resume(&h, word, first);
    assert_eq!(refused["code"], "halt_mismatch");
    assert_eq!(refused["cleanup_halted"]["reason"], word);

    // This account has nothing to delete. Its empty runs complete every day.
    for _ in 0..5 {
        t.next_run_finishes(&h);
    }
    let last = t.progress()["epoch"].as_u64().unwrap();
    quiet(last + HOUR);

    // Runs that complete their scan but never the deletion phase don't count:
    // the time stays that of the last complete run.
    t.upload_unused();
    t.sql(
        "CREATE TRIGGER broken BEFORE UPDATE OF cursor ON v2_tasks
         WHEN NEW.kind=110 AND NEW.cursor LIKE '%\"phase\":\"Verify\"%'
         BEGIN SELECT RAISE(ABORT,'broken'); END",
    );
    for day in 1..=3 {
        t.at(last + day * DAY);
        for _ in 0..16 {
            t.try_alarm();
        }
    }
    let p = t.progress();
    assert_eq!(t.reg("halted"), 0, "{p}");
    assert_eq!(p["last_completed_at"], last + 3 * DAY, "{p}");
    assert_eq!(p["phase"], "Delete");
    raised(last + 3 * DAY + HOUR, last);

    // A halt wins, and lifting it gives the cleanup time to run.
    t.sql("UPDATE v2_registers SET halted=1 WHERE id=1");
    let halted = last + 3 * DAY + 2 * HOUR;
    let record = t.report(&h, halted);
    let halt = json!({"reason":"other","since_ms":halted});
    assert_eq!(record["cleanup_halted"], halt);
    let lifted = last + 10 * DAY;
    t.at(lifted);
    assert_eq!(t.resume(&h, "other", halted)["ok"], true);
    quiet(lifted + 3 * DAY - HOUR);
    raised(lifted + 3 * DAY, last);

    t.sql("DROP TRIGGER broken");
    t.alarms_until("a complete run", |t| {
        t.show(&h)["cleanup_halted"] == Value::Null
    });
    assert!(!t.unused_exists());
    quiet(lifted + 3 * DAY + HOUR);
}

#[test]
fn a_first_cleanup_that_never_gets_started_keeps_the_time_it_was_due() {
    let h = harness();
    let t = enroll(&h);
    let first = t.due();
    // Saving the progress of a started run fails, which isn't a halt.
    for (name, event) in [("one", "INSERT"), ("two", "UPDATE OF cursor")] {
        t.sql(&format!(
            "CREATE TRIGGER broken_{name} BEFORE {event} ON v2_tasks
             WHEN NEW.kind=110 AND NEW.cursor LIKE '%\"finished\":false%'
             BEGIN SELECT RAISE(ABORT,'broken'); END"
        ));
    }
    for day in 0..=3 {
        t.at(first + day * DAY);
        for _ in 0..4 {
            t.try_alarm();
        }
    }
    assert_eq!(t.reg("halted"), 0);
    assert_eq!(t.progress()["epoch"], 0, "no run was begun");
    assert!(t.due() > first, "the deadline is the next retry");
    let record = t.report(&h, first + 3 * DAY + HOUR);
    assert_eq!(
        record["cleanup_halted"],
        json!({"reason":"not_completed","since_ms":first})
    );

    // While its backup is wiped, the account reports no cleanup problem.
    t.sql("UPDATE v2_registers SET v3_ready=0,backup_wiping=1 WHERE id=1");
    t.account_alarm(first + 4 * DAY);
    let record = t.records(&h).pop().unwrap();
    assert_eq!(record["at_ms"], first + 4 * DAY);
    assert!(record.get("cleanup_halted").is_none(), "{record}");
}
