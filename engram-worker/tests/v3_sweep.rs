#![cfg(not(target_arch = "wasm32"))]

use ed25519_dalek::SigningKey;
use engram_core::{
    cloud::v3::decide::SIGHTING_GRACE_MS,
    control::{self, RecordBody},
};
use engram_worker_harness::{
    runtime_or_skip, HttpResponse, V2Credential, WorkerClient, WorkerHarness,
};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Mutex, MutexGuard, OnceLock,
};

const DAY: u64 = 86_400_000;
const CLOCK: u64 = 30 * DAY;
const ID: [u8; 16] = [7; 16];

fn harness() -> MutexGuard<'static, WorkerHarness> {
    static H: OnceLock<Mutex<WorkerHarness>> = OnceLock::new();
    H.get_or_init(|| {
        Mutex::new(
            WorkerHarness::start(runtime_or_skip().expect("sweep tests require workerd"), &[])
                .unwrap(),
        )
    })
    .lock()
    .unwrap_or_else(|p| p.into_inner())
}
struct Test {
    client: WorkerClient,
    account: [u8; 16],
}
fn setup() -> (MutexGuard<'static, WorkerHarness>, Test) {
    static NEXT: AtomicU8 = AtomicU8::new(60);
    let harness = harness();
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
    let head = control::record_hash(&record);
    let mut client = harness.client_for_account(account).unwrap();
    expect(&client.post_v2(account,"lifecycle",&json!({"operation":"genesis_create","account_generation":1,"quota_bytes":1000000,"control_head":head,"control_record":control::record_to_bytes(&record),"device":device}),V2Credential::AccountJwt).unwrap(),200);
    client.mint_worker_token(account, &key, head, 1).unwrap();
    let test = Test { client, account };
    test.hook(json!({"operation":"clock_offset","offset_ms":CLOCK}));
    test.fixture(json!({"action":"init"}));
    (harness, test)
}
fn expect(response: &HttpResponse, status: u16) -> Value {
    assert_eq!(response.status, status, "{}", response.text());
    response.json().unwrap_or(Value::Null)
}
impl Test {
    /// Some steps go over a million files at once, which takes more than the
    /// usual 15 seconds on GitHub's small machines.
    fn hook(&self, body: Value) -> HttpResponse {
        self.client
            .post_v2_with_timeout(
                self.account,
                "test-v3",
                &body,
                V2Credential::AccountJwt,
                std::time::Duration::from_secs(120),
            )
            .unwrap()
    }
    fn fixture(&self, data: Value) -> Value {
        expect(
            &self.hook(json!({"operation":"sweep_fixture","data":data})),
            200,
        )
    }
    fn inspect(&self) -> Value {
        self.fixture(json!({"action":"inspect"}))
    }
    fn now(&self) -> u64 {
        self.inspect()["now"].as_u64().unwrap()
    }
    fn sql(&self, sql: impl Into<String>) {
        self.fixture(json!({"action":"sql","sql":sql.into()}));
    }
    fn query(&self, sql: &str) -> Value {
        self.fixture(json!({"action":"query","sql":sql}))
    }
    fn phase(&self, phase: &str) -> HttpResponse {
        self.hook(json!({"operation":"run_sweep_phase","phase":phase}))
    }
    fn run(&self, phase: &str) {
        expect(&self.phase(phase), 200);
    }
    fn offset(&self, extra: u64) {
        expect(
            &self.hook(json!({"operation":"clock_offset","offset_ms":CLOCK+extra})),
            200,
        );
    }
    fn key(&self, id: [u8; 16]) -> String {
        format!("{}/{}", hex(&self.account), hex(&id))
    }
    fn object(&self, key: impl Into<String>, bytes: Vec<u8>) {
        self.fixture(json!({"action":"object","key":key.into(),"bytes":bytes}));
    }
    fn exists(&self, key: impl Into<String>) -> bool {
        self.fixture(json!({"action":"head","key":key.into()}))["exists"]
            .as_bool()
            .unwrap()
    }
    /// R2's own upload time for `key`, as a listing reports it.
    fn uploaded(&self, key: impl Into<String>) -> u64 {
        self.fixture(json!({"action":"head","key":key.into()}))["uploaded"]
            .as_u64()
            .unwrap()
    }
    fn deleted(&self, deleted_at: u64, uploaded_at: u64) {
        self.fixture(
            json!({"action":"deleted","id":ID,"deleted_at":deleted_at,"uploaded_at":uploaded_at}),
        );
    }
    fn sweep(&self) {
        self.sql("DELETE FROM v2_tasks WHERE kind=110");
        for phase in ["Mark", "Scan", "Delete", "Verify"] {
            self.run(phase);
        }
    }
    fn candidate(&self, id: [u8; 16], uncharged: bool, abandoned: bool) {
        self.fixture(json!({"action":"candidate","id":id,"bytes":7,"first_seen":self.now()-SIGHTING_GRACE_MS-1000,"uncharged":uncharged,"abandoned":abandoned}));
    }
    fn contributor(&self, kind: &str) {
        self.fixture(json!({"action":"contributor","kind":kind,"id":ID}));
    }
    fn count(&self, table: &str) -> u64 {
        self.query(&format!("SELECT COUNT(*) AS n FROM {table}"))[0]["n"]
            .as_u64()
            .unwrap()
    }
    fn reg(&self, name: &str) -> u64 {
        self.inspect()["registers"][0][name].as_u64().unwrap()
    }
    fn class_b(&self) -> u64 {
        self.query("SELECT COALESCE(SUM(r2_class_b_ops),0) AS n FROM v2_usage_open")[0]["n"]
            .as_u64()
            .unwrap()
    }
    fn prepare_delete(&self) {
        self.object(self.key(ID), vec![1; 7]);
        self.sql("UPDATE v2_registers SET used_bytes=7 WHERE id=1");
        self.candidate(ID, false, false);
        self.run("Mark");
        self.run("Scan");
        assert_eq!(self.inspect()["progress"]["phase"], "Delete");
    }
    fn prepare_verification(&self, count: u32) -> String {
        self.fixture(json!({"action":"verify_batch","count":count}));
        self.fixture(json!({"action":"step_limit","steps":1}));
        let half = u64::from_be_bytes([90; 8]);
        let intent = self.intent_key(half, half);
        self.object(&intent, vec![1]);
        self.run("Mark");
        self.run("Scan");
        assert_eq!(self.inspect()["progress"]["listed_end"], true);
        intent
    }
    fn with_verification_heads_paused(&self, only: Option<[u8; 16]>, while_waiting: impl FnOnce()) {
        let pause = |armed| {
            expect(
                &self
                    .hook(json!({"operation":"verification_head_pause","armed":armed,"only":only})),
                200,
            )
        };
        pause(Some(true));
        std::thread::scope(|scope| {
            let scan = scope.spawn(|| self.phase("Scan"));
            let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
            let waiting = loop {
                let waiting = pause(None)["received"].as_u64().unwrap();
                if waiting >= 6 || std::time::Instant::now() >= until {
                    break waiting;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            };
            if waiting == 6 {
                while_waiting();
            }
            let at_release = pause(Some(false));
            expect(&scan.join().unwrap(), 200);
            assert_eq!(at_release["started"], 6, "at most six concurrent HEADs");
            assert_eq!(at_release["received"], 6, "at least six concurrent HEADs");
        });
    }
    fn intent_key(&self, epoch: u64, seq: u64) -> String {
        format!("{}/retired/v3/{epoch}/{seq}", hex(&self.account))
    }
    fn pause_until_daily_sweep(&self) {
        expect(
            &self.hook(json!({"operation":"manual_alarms","paused":true})),
            200,
        );
        let deadline =
            self.query("SELECT deadline FROM v2_tasks WHERE kind=110")[0]["deadline"].clone();
        expect(
            &self.hook(json!({"operation":"freeze_clock","now":deadline})),
            200,
        );
        self.fixture(json!({"action":"list_limit","limit":1}));
    }
    fn alarm(&self) -> Value {
        expect(
            &self.hook(json!({"operation":"wipe_fixture","data":{"action":"alarm"}})),
            200,
        )
    }
    fn advance_until_first_orphan_deleted(&self, oldest: &str) {
        for _ in 0..12 {
            self.alarm();
            if !self.exists(oldest) {
                assert_eq!(self.inspect()["progress"]["finished"], false);
                return;
            }
        }
        panic!("the daily sweep alarm never deleted the first orphan intent");
    }
    fn finish_with_alarms(&self) {
        for _ in 0..12 {
            self.alarm();
            if self.inspect()["progress"]["finished"] == true {
                return;
            }
        }
        panic!("the daily sweep did not finish after exhausting its list pages");
    }
}
fn hex(id: &[u8]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn verification_id(n: u32) -> [u8; 16] {
    let mut id = [0; 16];
    id[12..].copy_from_slice(&n.to_be_bytes());
    id
}

#[test]
fn v3_sweep_deletes_once_and_verifies_next_scan() {
    let (_h, t) = setup();
    t.prepare_delete();
    let class_a = || {
        t.query("SELECT COALESCE(SUM(r2_class_a_ops),0) AS n FROM v2_usage_open")[0]["n"]
            .as_u64()
            .unwrap()
    };
    let before = class_a();
    t.run("Delete");
    assert!(!t.exists(t.key(ID)));
    assert_eq!(class_a() - before, 1, "only the intent PUT is Class A");
    assert_eq!(t.reg("used_bytes"), 0);
    assert_eq!(t.reg("deleting_bytes"), 0);
    assert_eq!(
        t.query("SELECT state,decremented FROM v3_deletion_batches")[0],
        json!({"state":2,"decremented":1})
    );
    t.run("Delete");
    assert_eq!(t.reg("used_bytes"), 0);
    t.run("Verify");
    t.offset(DAY + 1000);
    t.run("Mark");
    t.run("Scan");
    assert_eq!(t.count("v3_deletion_batches"), 0);
}

#[test]
fn v3_sweep_verification_drops_what_another_batch_had_observed() {
    let (_h, t) = setup();
    t.prepare_verification(260);
    let mut old = t.inspect()["progress"].clone();
    old["verified_members"] = json!((1000..1016)
        .map(|i| json!([verification_id(i), null]))
        .collect::<Vec<_>>());
    t.sql(format!("UPDATE v2_tasks SET cursor='{old}' WHERE kind=110"));
    t.run("Scan");
    let progress = t.inspect()["progress"].clone();
    assert_eq!(progress["verified_members"].as_array().unwrap().len(), 250);
    t.run("Scan");
    assert_eq!(t.count("v3_deletion_batches"), 0);
}

#[test]
fn v3_sweep_verification_keeps_the_history_when_a_wipe_starts_during_the_intent_delete() {
    let (_h, t) = setup();
    let intent = t.prepare_verification(35);
    let pause = |armed| {
        expect(
            &t.hook(
                json!({"operation":"verification_head_pause","armed":armed,"only":vec![90; 16]}),
            ),
            200,
        )
    };
    pause(Some(true));
    std::thread::scope(|scope| {
        let scan = scope.spawn(|| t.phase("Scan"));
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while pause(None)["entered"] != true {
            assert!(
                std::time::Instant::now() < until,
                "the intent wasn't deleted"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        t.sql("UPDATE v2_registers SET backup_wiping=1 WHERE id=1");
        pause(Some(false));
        expect(&scan.join().unwrap(), 200);
    });
    assert!(!t.exists(&intent));
    assert_eq!(t.count("v3_deletion_batches"), 1);
    t.sql("UPDATE v2_registers SET backup_wiping=0 WHERE id=1");
    t.run("Scan");
    assert_eq!(t.count("v3_deletion_batches"), 0);
}

#[test]
fn v3_sweep_verified_intent_delete_is_retried_before_row_removal() {
    let (_h, t) = setup();
    t.prepare_delete();
    let epoch = t.inspect()["progress"]["epoch"].as_u64().unwrap();
    let intent = t.intent_key(epoch, 1);
    t.run("Delete");
    t.run("Verify");
    assert!(t.exists(&intent));
    assert_eq!(t.count("v3_deletion_batches WHERE state=2"), 1);

    t.offset(DAY + 1000);
    t.run("Mark");
    expect(
        &t.hook(json!({"operation":"crash_after","point":"R2Delete"})),
        200,
    );
    expect(&t.phase("Scan"), 500);
    assert!(!t.exists(&intent), "the crash must follow the R2 delete");
    assert_eq!(t.count("v3_deletion_batches WHERE state=2"), 1);
    expect(
        &t.hook(json!({"operation":"crash_after","point":"R2Delete"})),
        200,
    );
    expect(&t.phase("Scan"), 500);
    assert_eq!(t.count("v3_deletion_batches WHERE state=2"), 1);
    t.run("Scan");
    assert_eq!(t.count("v3_deletion_batches"), 0);
    assert!(!t.exists(&intent));
}

#[test]
fn v3_sweep_alarm_cleans_orphan_only_account_across_pages() {
    let (_h, t) = setup();
    t.pause_until_daily_sweep();
    let keys: Vec<_> = (1..=3).map(|seq| t.intent_key(1, seq)).collect();
    for key in &keys {
        t.object(key, vec![1]);
    }
    assert_eq!(t.count("v3_deletion_batches"), 0);
    t.advance_until_first_orphan_deleted(&keys[0]);
    assert!(
        t.exists(&keys[1]) && t.exists(&keys[2]),
        "one page per alarm"
    );
    t.alarm();
    assert!(!t.exists(&keys[1]) && t.exists(&keys[2]));
    let epoch = t.inspect()["progress"]["epoch"].as_u64().unwrap();
    expect(
        &t.hook(json!({"operation":"freeze_clock","now":epoch + DAY})),
        200,
    );
    t.finish_with_alarms();
    assert!(!t.exists(&keys[2]));
    assert_eq!(t.count("v3_deletion_batches"), 0);
}

#[test]
fn v3_sweep_alarm_protects_a_batch_created_between_intent_pages() {
    let (_h, t) = setup();
    t.pause_until_daily_sweep();
    let orphan = t.intent_key(1, 1);
    let batch_part = u64::from_be_bytes([90; 8]);
    let retained = t.intent_key(batch_part, batch_part);
    let newer = t.intent_key(batch_part, batch_part + 1);
    // This key sorts after the retained intent but its numeric epoch is older.
    let later_page_orphan = t.intent_key(9, 1);
    for key in [&orphan, &later_page_orphan, &newer] {
        t.object(key, vec![1]);
    }
    assert_eq!(t.count("v3_deletion_batches"), 0);
    t.advance_until_first_orphan_deleted(&orphan);
    assert!(t.exists(&later_page_orphan));

    t.fixture(json!({"action":"verify_batch","count":1}));
    t.object(&retained, vec![1]);
    t.finish_with_alarms();
    assert!(t.exists(&retained), "a retained batch must keep its intent");
    assert!(t.exists(&newer), "newer intents are not yet eligible");
    assert!(!t.exists(&later_page_orphan));
    assert_eq!(t.count("v3_deletion_batches"), 1);
}

fn halt_case(kind: &str) {
    let (_h, t) = setup();
    t.prepare_delete();
    t.contributor(kind);
    t.run("Delete");
    assert_eq!(t.reg("halted"), 1);
    assert_eq!(
        t.inspect()["progress"]["health_reason"],
        format!("sweep_halted {kind}")
    );
    assert!(t.exists(t.key(ID)));
    assert_eq!(t.count("v3_deletion_batches"), 0);
    t.run("Delete");
    assert!(t.exists(t.key(ID)), "a halt must survive later alarms");
}
macro_rules! halt_tests {($($test:ident:$kind:literal),* $(,)?)=>{$(#[test] fn $test(){halt_case($kind);})*};}
halt_tests! {
    v3_sweep_e1_halts:"E1",
    v3_sweep_c1_halts:"C1",
    v3_sweep_c2_halts:"C2",
    v3_sweep_c5_halts:"C5",
    v3_sweep_c6_halts:"C6",
    v3_sweep_c7_halts:"C7",
}
fn drop_case(kind: &str, anomalies: u64) {
    let (_h, t) = setup();
    t.prepare_delete();
    t.contributor(kind);
    t.run("Delete");
    assert_eq!(t.reg("halted"), 0);
    assert!(t.exists(t.key(ID)));
    assert_eq!(t.count("v3_deletion_batches"), 0);
    assert_eq!(t.count("v3_candidates"), 0);
    assert_eq!(t.inspect()["progress"]["anomalies"], anomalies);
}
#[test]
fn v3_sweep_e2_drops() {
    drop_case("E2", 0);
}
#[test]
fn v3_sweep_c3_drops() {
    drop_case("C3", 0);
}
#[test]
fn v3_sweep_c4_is_anomaly() {
    drop_case("C4", 1);
}

#[test]
fn v3_sweep_closure_mismatch_halts_mark() {
    let (_h, t) = setup();
    t.contributor("closure_mismatch");
    t.run("Mark");
    assert_eq!(t.reg("halted"), 1);
    assert_eq!(
        t.inspect()["progress"]["health_reason"],
        "sweep_halted closure_digest_mismatch"
    );
    assert_eq!(t.count("v3_candidates"), 0);
}
fn corrupt_chunk(invalid: bool) {
    let (_h, t) = setup();
    t.contributor("C1");
    assert!(t.count("v3_set_chunks") > 0);
    if invalid {
        t.sql("UPDATE v3_set_chunks SET bytes=x'01'");
    } else {
        t.sql("DELETE FROM v3_set_chunks");
    }
    t.run("Mark");
    assert_eq!(t.reg("halted"), 1);
    assert_eq!(
        t.inspect()["progress"]["health_reason"],
        "sweep_halted set_corrupt"
    );
}
#[test]
fn v3_sweep_missing_chunk_halts() {
    corrupt_chunk(false);
}
#[test]
fn v3_sweep_invalid_chunk_halts() {
    corrupt_chunk(true);
}

#[test]
fn v3_sweep_audit_reads_are_independent_of_claim_history() {
    let scan_reads = |count| {
        let (_h, t) = setup();
        t.object(t.key(ID), vec![1; 7]);
        t.fixture(json!({"action":"step_limit","steps":1}));
        t.run("Mark");
        t.fixture(json!({"action":"retained_batches","count":count}));
        let response = t.phase("Scan");
        expect(&response, 200);
        response.headers["x-engram-rows-read"]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
    };
    assert_eq!(scan_reads(1_000), scan_reads(1));
}

#[test]
fn v3_sweep_audit_rejects_claim_opened_and_removed_between_pages() {
    let (_h, t) = setup();
    t.run("Mark");
    // Open and close a claim through the store's own write path, which is
    // what advances the audit sequence.
    t.contributor("C4");
    t.fixture(json!({"action":"close_claim"}));
    t.run("Scan");
    let p = &t.inspect()["progress"];
    assert_eq!(p["audit_ok"], false);
    assert_eq!(p["audit"], Value::Null);
}

#[test]
fn v3_sweep_quota_audit_reports_delta_and_excludes_uncharged() {
    let (_h, t) = setup();
    t.object(t.key(ID), vec![1; 7]);
    t.object(t.key([8; 16]), vec![2; 11]);
    t.candidate([8; 16], true, false);
    t.sql("UPDATE v2_registers SET used_bytes=25,wrapper_bytes=3 WHERE id=1");
    t.run("Mark");
    t.run("Scan");
    let p = &t.inspect()["progress"];
    assert_eq!(p["audit"], json!({"listed":7,"expected":22,"delta":-15}));
    assert_eq!(p["health_reason"], "quota_audit_mismatch");
    assert!(_h.logs().contains("engram_quota_audit"));
    assert!(_h.logs().contains("quota_audit_mismatch"));
    assert_eq!(t.reg("halted"), 0);
    assert_eq!(t.reg("used_bytes"), 25, "audit must not repair quota");
}

#[test]
fn v3_sweep_mark_protects_live_keys_and_records_watermark() {
    let (_h, t) = setup();
    t.object(t.key(ID), vec![1; 7]);
    t.candidate(ID, false, false);
    t.contributor("C1");
    t.sql("UPDATE v2_registers SET event_seq=42,watermark=4 WHERE id=1");
    t.run("Mark");
    let m = t.query("SELECT mark_time,mark_seq,length(mark_owner) AS owner FROM v3_sweep");
    assert_eq!(m[0]["mark_seq"], 42);
    assert_eq!(m[0]["owner"], 24);
    assert_eq!(t.reg("watermark"), 4);
    t.run("Scan");
    assert_eq!(t.reg("watermark"), 42);
    assert_eq!(t.count("v3_candidates"), 0);
    t.run("Delete");
    assert!(t.exists(t.key(ID)));
}

#[test]
fn v3_sweep_abandon_does_not_complete_scan() {
    let (_h, t) = setup();
    t.sql("UPDATE v2_registers SET event_seq=99,watermark=2 WHERE id=1");
    t.candidate(ID, false, false);
    t.run("Mark");
    t.offset(DAY + 1000);
    t.run("Scan");
    assert_eq!(t.reg("watermark"), 2);
    assert_eq!(t.count("v3_candidates"), 1);
    assert_eq!(t.inspect()["progress"]["finished"], true);
    assert_eq!(
        t.query("SELECT cursor FROM v2_tasks WHERE kind=100")
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn v3_sweep_daily_cadence_and_purge_gate() {
    let (_h, t) = setup();
    let deadline = t.query("SELECT deadline FROM v2_tasks WHERE kind=110")[0]["deadline"]
        .as_u64()
        .unwrap();
    assert_eq!(deadline % DAY, 11 * 3_600_000);
    t.run("Mark");
    let epoch = t.inspect()["progress"]["epoch"].clone();
    t.run("Scan");
    t.run("Delete");
    t.run("Verify");
    t.run("Mark");
    assert_eq!(t.inspect()["progress"]["epoch"], epoch);
    t.sql("UPDATE v2_registers SET purging=1 WHERE id=1");
    t.offset(DAY + 1000);
    t.run("Mark");
    assert_eq!(t.inspect()["progress"]["epoch"], epoch);
    t.sql("UPDATE v2_registers SET purging=0,v3_ready=0 WHERE id=1");
    t.run("Mark");
    assert_eq!(t.inspect()["progress"]["epoch"], epoch);
}

#[test]
fn v3_sweep_missing_candidate_refunds_once() {
    let (_h, t) = setup();
    t.candidate(ID, false, false);
    t.sql("UPDATE v2_registers SET used_bytes=7 WHERE id=1");
    t.run("Mark");
    t.run("Scan");
    assert_eq!(t.reg("used_bytes"), 0);
    assert_eq!(t.count("v3_candidates"), 0);
    t.run("Scan");
    assert_eq!(t.reg("used_bytes"), 0);
}

#[test]
fn v3_sweep_foreign_keys_are_not_candidates() {
    let (_h, t) = setup();
    for name in [
        "README",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "abc",
        "wrapper/nested",
    ] {
        t.object(format!("{}/{name}", hex(&t.account)), vec![1; 7]);
    }
    t.run("Mark");
    t.run("Scan");
    t.run("Delete");
    assert_eq!(t.count("v3_candidates"), 0);
    assert_eq!(t.count("v3_deletion_batches"), 0);
    assert!(t.exists(format!("{}/README", hex(&t.account))));
    assert!(t.exists(format!("{}/wrapper/nested", hex(&t.account))));
}

#[test]
fn v3_sweep_intent_and_delete_crashes_resume_once() {
    let (_h, t) = setup();
    t.prepare_delete();
    expect(
        &t.hook(json!({"operation":"crash_after","point":"IntentPut"})),
        200,
    );
    assert_eq!(t.phase("Delete").status, 500);
    assert_eq!(t.reg("deleting_bytes"), 7);
    assert_eq!(t.reg("used_bytes"), 7);
    assert_eq!(
        t.query("SELECT state FROM v3_deletion_batches")[0]["state"],
        0
    );
    expect(
        &t.hook(json!({"operation":"crash_after","point":"R2Delete"})),
        200,
    );
    assert_eq!(t.phase("Delete").status, 500);
    assert!(!t.exists(t.key(ID)));
    assert_eq!(t.reg("used_bytes"), 7);
    assert_eq!(
        t.query("SELECT state FROM v3_deletion_batches")[0]["state"],
        1
    );
    t.run("Delete");
    assert_eq!(t.reg("used_bytes"), 0);
    assert_eq!(t.reg("deleting_bytes"), 0);
}

#[test]
fn v3_sweep_scan_pages_by_truncated_and_yields_after_thirty_lists() {
    let (_h, t) = setup();
    t.fixture(json!({"action":"objects","count":35}));
    t.fixture(json!({"action":"list_limit","limit":1}));
    t.sql("UPDATE v2_registers SET used_bytes=245 WHERE id=1");
    t.run("Mark");
    t.run("Scan");
    let p = &t.inspect()["progress"];
    assert_eq!(p["phase"], "Scan");
    assert_eq!(p["list_steps"], 30);
    assert_eq!(p["listed_end"], false);
    assert_eq!(p["listed"], 210);
    t.run("Scan");
    assert_eq!(t.inspect()["progress"]["phase"], "Delete");
    assert_eq!(t.inspect()["progress"]["listed"], 245);
    assert_eq!(t.fixture(json!({"action":"stats"}))["candidates"], 35);
}

#[test]
fn v3_sweep_scan_new_candidates_keep_mark_time_and_skip_recent_uploads() {
    let (_h, t) = setup();
    t.object(t.key(ID), vec![1; 7]);
    t.run("Mark");
    let mark = t.inspect()["progress"]["epoch"].as_u64().unwrap();
    t.run("Scan");
    t.run("Delete");
    t.run("Verify");
    assert_eq!(
        t.fixture(json!({"action":"stats"}))["first_seen"],
        json!([mark])
    );
    // Real R2 timestamps use wall time; a negative test clock offset puts the
    // next mark before the upload-window boundary without forging R2 metadata.
    expect(
        &t.hook(json!({"operation":"clock_offset","offset_ms":-1000})),
        200,
    );
    t.sql("DELETE FROM v2_tasks WHERE kind=110");
    t.run("Mark");
    t.run("Scan");
    let q = t.query("SELECT mark_time FROM v3_sweep")[0]["mark_time"]
        .as_u64()
        .unwrap();
    assert!(q < mark);
    // The old candidate retains its first sighting even when recently listed.
    assert_eq!(
        t.fixture(json!({"action":"stats"}))["first_seen"],
        json!([mark])
    );
    t.object(t.key([9; 16]), vec![1; 7]);
    t.sql("DELETE FROM v2_tasks WHERE kind=110");
    t.run("Mark");
    t.run("Scan");
    assert_eq!(t.fixture(json!({"action":"stats"}))["candidates"], 1);
}

#[test]
fn v3_sweep_scan_deleted_reupload_becomes_new_candidate() {
    let (_h, t) = setup();
    t.object(t.key(ID), vec![1; 7]);
    t.fixture(json!({"action":"deleted","id":ID,"deleted_at":0}));
    t.sql("UPDATE v2_registers SET used_bytes=7 WHERE id=1");
    t.run("Mark");
    t.run("Scan");
    assert!(t.exists(t.key(ID)));
    assert_eq!(t.count("v3_deletion_batches"), 0);
    assert_eq!(t.fixture(json!({"action":"stats"}))["candidates"], 1);
    t.run("Delete");
    assert_eq!(t.reg("used_bytes"), 7);
}

#[test]
fn v3_sweep_scan_retries_the_recorded_upload_through_a_fenced_batch_without_refund() {
    let (_h, t) = setup();
    t.object(t.key(ID), vec![1; 7]);
    // An acknowledged delete of this very upload did not take.
    let uploaded = t.uploaded(t.key(ID));
    t.deleted(t.now(), uploaded);
    t.run("Mark");
    t.run("Scan");
    // The scan only fences the retry; nothing is deleted before the claim's
    // batch reaches the delete phase.
    assert!(t.exists(t.key(ID)));
    assert_eq!(
        t.query("SELECT state,decremented FROM v3_deletion_batches"),
        json!([{"state":0,"decremented":1}])
    );
    t.run("Delete");
    assert!(!t.exists(t.key(ID)));
    assert_eq!(t.reg("used_bytes"), 0);
    assert_eq!(
        t.query("SELECT state FROM v3_deletion_batches"),
        json!([{"state":2}])
    );
}

#[test]
fn v3_sweep_scan_keeps_a_reupload_with_the_same_or_an_earlier_r2_time() {
    for later in [0, 1000] {
        let (_h, t) = setup();
        t.object(t.key(ID), vec![1; 7]);
        let uploaded = t.uploaded(t.key(ID));
        // The history recorded an earlier upload, and its Durable Object
        // deletion time equals or follows this upload's R2 time.
        t.deleted(uploaded + later, uploaded - 1);
        t.run("Mark");
        t.run("Scan");
        t.run("Delete");
        t.run("Verify");
        assert!(t.exists(t.key(ID)), "deletion time {later} ms after upload");
        assert_eq!(t.count("v3_deletion_batches"), 0);
    }
}

#[test]
fn v3_sweep_scan_retry_keeps_an_object_pinned_after_the_mark() {
    let (_h, t) = setup();
    t.object(t.key(ID), vec![1; 7]);
    let uploaded = t.uploaded(t.key(ID));
    t.deleted(t.now(), uploaded);
    t.run("Mark");
    t.contributor("C3");
    t.run("Scan");
    t.run("Delete");
    t.run("Verify");
    assert!(t.exists(t.key(ID)));
    assert_eq!(
        t.query("SELECT state FROM v3_deletion_batches"),
        json!([{"state":2}])
    );
}

/// A candidate is missing from R2. After the sweep's HEAD sees it absent, the
/// id is uploaded again before the sweep's transaction runs; when `claim` is
/// set, an open publish claim for the id (a pending C4 upload claim) is
/// admitted first, as a real client must before its PUT. A later sweep, whose mark leaves the upload out and which
/// sees a pin admitted after that mark, must still keep it.
fn missing_head_race(claim: bool) {
    let (_h, t) = setup();
    t.sql("UPDATE v2_registers SET used_bytes=7 WHERE id=1");
    t.candidate(ID, false, false);
    t.run("Mark");
    t.fixture(json!({"action":"missing_race","claim":claim}));
    // Stop after the list step and the HEAD step: the scan's own
    // verification would otherwise see the upload and drop the record.
    t.fixture(json!({"action":"step_limit","steps":2}));
    t.run("Scan");
    assert!(t.exists(t.key(ID)));
    if claim {
        // The open claim shows the HEAD's absence is out of date: nothing is
        // recorded and the old upload's quota is not released.
        assert_eq!(t.count("v3_deletion_batches"), 0);
        assert_eq!(t.reg("used_bytes"), 7);
    } else {
        // The record has no deletion time, so it names no R2 upload time that
        // a later listing of the id could equal; it can never be retried.
        assert_eq!(
            t.query("SELECT state,deleted_at FROM v3_deletion_batches"),
            json!([{"state":2,"deleted_at":null}])
        );
        assert_eq!(t.reg("used_bytes"), 0);
    }
    t.fixture(json!({"action":"step_limit","steps":30}));
    t.run("Scan");
    t.run("Delete");
    t.run("Verify");
    assert!(t.exists(t.key(ID)));
    if claim {
        t.fixture(json!({"action":"close_claim"}));
    }
    t.sql("DELETE FROM v2_tasks WHERE kind=110");
    t.run("Mark");
    t.contributor("C3");
    t.run("Scan");
    t.run("Delete");
    t.run("Verify");
    assert!(t.exists(t.key(ID)));
    assert_eq!(t.count("v3_deletion_batches"), 0);
}

#[test]
fn v3_sweep_missing_head_race_with_a_claim_records_nothing() {
    missing_head_race(true);
}

#[test]
fn v3_sweep_missing_head_race_upload_never_matches_the_absence() {
    missing_head_race(false);
}

#[test]
fn v3_sweep_pin_on_quarantined_generation_protects_its_closure() {
    let (_h, t) = setup();
    t.object(t.key(ID), vec![1; 7]);
    let uploaded = t.uploaded(t.key(ID));
    t.deleted(t.now(), uploaded);
    let now = t.now();
    let device = [1u8; 16];
    let manifest = [10u8; 16];
    let pin_id = [50u8; 16];
    // ID is in `full` but not in `generation_section` or any floor section,
    // so before the fix nothing protected it once the generation was
    // quarantined.
    expect(&t.hook(json!({"operation":"retention_fixture","data":{"action":"seed","device":device,"rank":1,"manifest":manifest,"full":vec![ID,manifest],"generation_section":vec![manifest],"sections":[],"state":1,"at":now,"published_at":0,"head":false,"captured":[]}})),200);
    t.run("Mark");
    expect(
        &t.client
            .post_v2_with_header(
                t.account,
                "restore",
                &json!({"operation":"pin_set","pin_id":pin_id,"device":device,"rank":1,"expires_at":now + 3_600_000}),
                V2Credential::WorkerToken,
                "x-engram-protocol",
                "3",
            )
            .unwrap(),
        200,
    );
    t.run("Scan");
    t.run("Delete");
    t.run("Verify");
    assert!(t.exists(t.key(ID)));
    t.sweep();
    assert!(t.exists(t.key(ID)));
}

#[test]
fn v3_sweep_mark_deadline_is_checked_after_every_await() {
    let (_h, t) = setup();
    t.prepare_delete();
    // R2 acknowledges the delete a day after the mark.
    t.fixture(json!({"action":"delete_advance","ms":DAY}));
    t.run("Delete");
    assert!(!t.exists(t.key(ID)));
    let p = &t.inspect()["progress"];
    assert_eq!(p["finished"], true, "the stale sweep is abandoned");
    assert_eq!(p["phase"], "Delete");
    // The fenced batch is confirmed by the next sweep, not by the stale one.
    assert_eq!(
        t.query("SELECT state FROM v3_deletion_batches"),
        json!([{"state":1}])
    );
}

#[test]
fn v3_sweep_scan_open_batch_disables_audit() {
    let (_h, t) = setup();
    t.contributor("C4");
    t.run("Mark");
    t.run("Scan");
    assert_eq!(t.inspect()["progress"]["audit"], Value::Null);
}

#[test]
fn v3_sweep_scan_removing_generation_needs_completed_not_abandoned_scan() {
    let (_h, t) = setup();
    let device = [1u8; 16];
    let manifest = [10u8; 16];
    expect(&t.hook(json!({"operation":"retention_fixture","data":{"action":"seed","device":device,"rank":1,"manifest":manifest,"full":vec![manifest],"generation_section":vec![manifest],"sections":[],"state":3,"at":0,"published_at":0,"head":false,"captured":[]}})),200);
    expect(
        &t.hook(json!({"operation":"run_alarm","task":"GenerationRemoval"})),
        200,
    );
    assert_eq!(t.count("v3_generations"), 1);
    t.run("Mark");
    t.offset(DAY + 1000);
    t.run("Scan");
    expect(
        &t.hook(json!({"operation":"run_alarm","task":"GenerationRemoval"})),
        200,
    );
    assert_eq!(t.count("v3_generations"), 1);
    let before = t.query("SELECT cursor FROM v2_tasks WHERE kind=100")[0]["cursor"].clone();
    t.offset(2 * DAY + 2000);
    t.run("Mark");
    t.run("Scan");
    let after = t.query("SELECT cursor FROM v2_tasks WHERE kind=100")[0]["cursor"].clone();
    assert_ne!(before, after);
    expect(
        &t.hook(json!({"operation":"run_alarm","task":"GenerationRemoval"})),
        200,
    );
    assert_eq!(t.count("v3_generations"), 0);
}

#[test]
fn v3_sweep_scan_twenty_batches_of_one_thousand_are_disjoint() {
    let (_h, t) = setup();
    t.fixture(json!({"action":"candidates","count":20001}));
    t.sql("UPDATE v2_registers SET used_bytes=20001,abandoned_kept_bytes=20001 WHERE id=1");
    t.run("Mark");
    t.run("Scan");
    // Bound each request's work independently of the large fixture size; the
    // epoch's limits must still hold across many separate alarm invocations.
    t.fixture(json!({"action":"step_limit","steps":1}));
    for _ in 0..61 {
        t.run("Delete");
    }
    let stats = t.fixture(json!({"action":"stats"}));
    assert_eq!(stats["batches"], 20);
    assert_eq!(stats["members"], 20000);
    assert_eq!(stats["unique"], 20000);
    assert_eq!(stats["max_members"], 1000);
    assert_eq!(stats["candidates"], 1);
    assert_eq!(t.reg("used_bytes"), 1);
    assert_eq!(t.reg("abandoned_kept_bytes"), 1);
}

#[test]
fn v3_sweep_scan_intent_mismatch_halts() {
    let (_h, t) = setup();
    t.prepare_delete();
    expect(
        &t.hook(json!({"operation":"crash_after","point":"IntentPut"})),
        200,
    );
    assert_eq!(t.phase("Delete").status, 500);
    let epoch = t.inspect()["progress"]["epoch"].as_u64().unwrap();
    t.object(
        format!("{}/retired/v3/{epoch}/1", hex(&t.account)),
        vec![99],
    );
    expect(&t.phase("Delete"), 409);
    assert_eq!(
        t.inspect()["progress"]["health_reason"],
        "sweep_halted intent_mismatch"
    );
    assert!(t.exists(t.key(ID)));
    assert_eq!(t.reg("used_bytes"), 7);
}

#[test]
fn v3_sweep_scan_prunes_merged_events_and_owned_sets() {
    let (_h, t) = setup();
    t.contributor("E1");
    t.contributor("E2");
    assert!(t.count("v3_pin_events") > 0);
    assert!(t.count("v3_set_chunks") > 0);
    t.run("Mark");
    assert_eq!(t.count("v3_claim_batches"), 1);
    t.run("Scan");
    assert_eq!(t.reg("watermark"), 2);
    assert_eq!(t.count("v3_claim_batches"), 0);
    assert_eq!(t.count("v3_pin_events"), 0);
    assert_eq!(t.count("v3_set_chunks"), 0);
}

#[test]
fn v3_sweep_scan_pin_metadata_pages_preserve_last_pin() {
    let (_h, t) = setup();
    let device = [31u8; 16];
    let manifest = [10u8; 16];
    expect(&t.hook(json!({"operation":"retention_fixture","data":{"action":"seed","device":device,"rank":1,"manifest":manifest,"full":vec![manifest],"generation_section":vec![manifest],"sections":[],"state":2,"at":null,"published_at":0,"head":false,"captured":[]}})),200);
    t.contributor("C3");
    let pin = hex(&[33; 16]);
    for n in 0..256u32 {
        t.sql(format!("INSERT INTO v2_pins(pin_id,device,rank,created_at,expires_at,scope) SELECT x'{n:032x}',device,999,created_at,expires_at,scope FROM v2_pins WHERE pin_id=x'{pin}'"));
    }
    assert_eq!(t.count("v2_pins"), 257);
    expect(
        &t.hook(json!({"operation":"retention_fixture","data":{"action":"arm"}})),
        200,
    );
    expect(
        &t.hook(json!({"operation":"run_alarm","task":"Retention"})),
        200,
    );
    assert_eq!(t.query("SELECT state FROM v3_generations")[0]["state"], 2);
}

#[test]
fn v3_sweep_final_account_state_exposes_halt_until_operator_clear() {
    let (_h, t) = setup();
    let state = || {
        expect(
            &t.client
                .get_v2(t.account, "state", V2Credential::WorkerToken)
                .unwrap(),
            200,
        )
    };
    assert_eq!(state()["sweep_halted"], Value::Null);
    t.prepare_delete();
    t.contributor("C1");
    t.run("Delete");
    let status = state()["sweep_halted"].clone();
    assert_eq!(status["reason"], "C1");
    assert!(status["at_ms"].as_str().unwrap().parse::<u64>().unwrap() > 0);
    t.run("Delete");
    assert_eq!(state()["sweep_halted"], status);
    assert!(t.exists(t.key(ID)));
    t.sql("UPDATE v2_registers SET halted=0 WHERE id=1");
    assert_eq!(state()["sweep_halted"], Value::Null);
}

#[test]
fn v3_sweep_final_uncharged_delete_never_decrements() {
    let (_h, t) = setup();
    t.object(t.key(ID), vec![1; 7]);
    t.candidate(ID, true, false);
    t.run("Mark");
    t.run("Scan");
    expect(
        &t.hook(json!({"operation":"crash_after","point":"IntentPut"})),
        200,
    );
    assert_eq!(t.phase("Delete").status, 500);
    assert_eq!(t.reg("deleting_bytes"), 0);
    assert_eq!(t.reg("used_bytes"), 0);
    t.run("Delete");
    assert_eq!(t.reg("used_bytes"), 0);
    assert!(!t.exists(t.key(ID)));
    assert_eq!(t.count("v3_uncharged"), 0);
}

#[test]
fn v3_sweep_final_new_candidate_waits_a_full_grace() {
    let (_h, t) = setup();
    t.object(t.key(ID), vec![1; 7]);
    t.sql("UPDATE v2_registers SET used_bytes=7,claimed_bytes=7,claimed_objects=1 WHERE id=1");
    t.run("Mark");
    t.run("Scan");
    t.run("Delete");
    assert!(t.exists(t.key(ID)));
    assert_eq!(t.count("v3_deletion_batches"), 0);
    t.run("Verify");
    t.offset(SIGHTING_GRACE_MS + 1000);
    t.run("Mark");
    t.run("Scan");
    t.run("Delete");
    assert!(!t.exists(t.key(ID)));
    assert_eq!(t.reg("used_bytes"), 0);
}

#[test]
fn v3_sweep_owner_existing_batch_prevents_a_second_claim() {
    let (_h, t) = setup();
    t.prepare_delete();
    expect(
        &t.hook(json!({"operation":"crash_after","point":"IntentPut"})),
        200,
    );
    assert_eq!(t.phase("Delete").status, 500);
    t.candidate(ID, false, false);
    t.run("Delete");
    assert_eq!(t.count("v3_deletion_batches"), 1);
    assert_eq!(t.reg("used_bytes"), 0);
    assert_eq!(t.reg("halted"), 0);
    assert_eq!(t.fixture(json!({"action":"stats"}))["candidates"], 0);
}

#[test]
fn v3_sweep_owner_decremented_flag_guards_direct_replay() {
    let (_h, t) = setup();
    t.prepare_delete();
    t.run("Delete");
    assert_eq!(t.reg("used_bytes"), 0);
    t.fixture(json!({"action":"replay_delete"}));
    assert_eq!(t.reg("used_bytes"), 0);
}

#[test]
fn v3_sweep_owner_claimed_intent_and_abandoned_skip_scan() {
    let (_h, t) = setup();
    t.object(t.key(ID), vec![1; 7]);
    t.fixture(json!({"action":"deleted","id":ID,"deleted_at":0,"state":0}));
    t.run("Mark");
    t.run("Scan");
    assert_eq!(t.fixture(json!({"action":"stats"}))["candidates"], 0);
    t.sql("DELETE FROM v2_tasks WHERE kind=110");
    t.fixture(json!({"action":"deleted","id":ID,"deleted_at":0,"state":1}));
    t.run("Mark");
    t.run("Scan");
    assert_eq!(t.fixture(json!({"action":"stats"}))["candidates"], 0);
    t.sql("DELETE FROM v3_deletion_batches");
    t.sql("DELETE FROM v2_tasks WHERE kind=110");
    t.candidate(ID, false, true);
    t.run("Mark");
    t.run("Scan");
    assert_eq!(t.fixture(json!({"action":"stats"}))["abandoned"], 1);
}

#[test]
fn v3_sweep_owner_head_prevents_a_false_missing_refund() {
    let (_h, t) = setup();
    t.fixture(json!({"action":"objects","count":35}));
    let missing = [0u8; 16];
    t.fixture(json!({"action":"remove","key":t.key(missing)}));
    t.fixture(json!({"action":"list_limit","limit":1}));
    t.candidate(missing, false, false);
    t.sql("UPDATE v2_registers SET used_bytes=7 WHERE id=1");
    t.run("Mark");
    t.run("Scan");
    assert_eq!(t.inspect()["progress"]["listed_end"], false);
    t.object(t.key(missing), vec![1; 7]);
    t.run("Scan");
    assert_eq!(t.reg("used_bytes"), 7);
    assert!(t.exists(t.key(missing)));
    assert_eq!(t.count("v3_deletion_batches"), 0);
}

#[test]
fn v3_sweep_ack_timestamp_follows_r2_acknowledgement() {
    let (_h, t) = setup();
    t.prepare_delete();
    let before = t.now();
    t.fixture(json!({"action":"delete_advance","ms":60000}));
    t.run("Delete");
    let after = t.query("SELECT deleted_at FROM v3_deletion_batches")[0]["deleted_at"]
        .as_u64()
        .unwrap();
    assert!(
        after >= before + 60000,
        "deleted_at {after} precedes R2 acknowledgement {}",
        before + 60000
    );
}

#[test]
fn v3_sweep_orphan_descriptor_reads_are_linear() {
    let completion_reads = |rows| {
        let (_h, t) = setup();
        t.fixture(json!({"action":"step_limit","steps":1}));
        t.run("Mark");
        t.run("Scan");
        // The descriptors belong to completed reservations, which the scan
        // leaves for the separate reservation pruning task.
        t.sql(format!("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<{rows}) \
            INSERT INTO v3_reservations(pub_id,device,state,bytes,unspent_allotment,expires_at,sources,payload) \
            SELECT CAST(printf('%016x',i) AS BLOB),zeroblob(16),1,0,0,1,x'00',x'00' FROM n"));
        let response = t.phase("Scan");
        expect(&response, 200);
        assert_eq!(t.inspect()["progress"]["phase"], "Delete");
        response.headers["x-engram-rows-read"]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
    };
    let small = completion_reads(1_000);
    let large = completion_reads(5_000);
    assert!(
        large <= small + 2 * 4_000,
        "orphan scan reads: {small} -> {large}"
    );
}

#[test]
fn v3_sweep_release_orphaned_sets_only_after_completed_scan() {
    let (_h, t) = setup();
    t.fixture(json!({"action":"orphan_set"}));
    t.contributor("C1");
    t.contributor("C5");
    let baseline = t.count("v3_set_chunks");
    t.run("Mark");
    assert_eq!(t.count("v3_set_chunks"), baseline + 1);
    let response = t.phase("Scan");
    assert_eq!(response.status, 200, "{}\n{}", response.text(), _h.logs());
    assert_eq!(t.count("v3_set_chunks"), baseline - 1);
    assert_eq!(t.count("v3_generations"), 1);
}

#[test]
fn v3_sweep_release_unknown_owner_kind_is_never_collected() {
    let (_h, t) = setup();
    t.fixture(json!({"action":"unknown_set"}));
    t.fixture(json!({"action":"orphan_set"}));
    t.run("Mark");
    let response = t.phase("Scan");
    assert_eq!(response.status, 200, "{}\n{}", response.text(), _h.logs());
    assert_eq!(t.count("v3_set_chunks"), 2);
    for id in [[88; 16], [89; 16]] {
        assert_eq!(
            t.query(&format!(
                "SELECT COUNT(*) AS n FROM v3_set_chunks WHERE owner_key=x'FA000000{}00000000'",
                hex(&id)
            ))[0]["n"],
            1
        );
    }
    assert_eq!(
        _h.logs()
            .matches("engram_sweep_unknown_set_owner 250")
            .count(),
        1
    );
    assert_eq!(t.reg("halted"), 0);
}

#[test]
fn v3_sweep_verification_buffers_an_ordered_250_member_page_and_finishes_the_last_page() {
    let (_h, t) = setup();
    let intent = t.prepare_verification(500);
    let before = t.class_b();
    // Let the next five HEADs finish while the first result is still paused.
    t.with_verification_heads_paused(Some(verification_id(0)), || {});
    let p = &t.inspect()["progress"];
    let members: Vec<_> = (0..250)
        .map(|i| json!([verification_id(i), null]))
        .collect();
    assert_eq!(p["phase"], "Scan");
    assert_eq!(p["verified_members"], json!(members));
    assert_eq!(t.class_b() - before, 250);
    assert!(t.exists(&intent));
    assert_eq!(t.count("v3_deletion_batches"), 1);
    t.run("Scan");
    assert_eq!(t.class_b() - before, 500);
    assert_eq!(t.count("v3_deletion_batches"), 0);
    assert!(!t.exists(&intent));
    assert_eq!(t.inspect()["progress"]["verified_members"], json!([]));
    t.run("Scan");
    assert_eq!(t.inspect()["progress"]["phase"], "Delete");
}

#[test]
fn v3_sweep_verification_continues_old_progress_and_restarts_a_cursor_without_a_batch() {
    for (with_batch, expected_heads) in [(true, 19), (false, 35)] {
        let (_h, t) = setup();
        let intent = t.prepare_verification(35);
        let mut old = t.inspect()["progress"].clone();
        old["verified_members"] = json!((0..16)
            .map(|i| json!([verification_id(i), null]))
            .collect::<Vec<_>>());
        if with_batch {
            old["verified_batch"] = json!(vec![90; 16]);
        }
        t.sql(format!("UPDATE v2_tasks SET cursor='{old}' WHERE kind=110"));
        let before = t.class_b();
        t.run("Scan");
        assert_eq!(t.class_b() - before, expected_heads);
        assert_eq!(t.count("v3_deletion_batches"), 0);
        assert!(!t.exists(&intent));
    }
}

#[test]
fn v3_sweep_verification_retries_a_failed_head_without_advancing_progress() {
    let (_h, t) = setup();
    let intent = t.prepare_verification(260);
    t.run("Scan");
    let first_page = t.inspect()["progress"].clone();
    assert_eq!(
        first_page["verified_members"].as_array().unwrap().len(),
        250
    );
    t.fixture(json!({"action":"verification_head_failure","id":verification_id(254)}));
    expect(&t.phase("Scan"), 500);
    assert_eq!(t.inspect()["progress"], first_page);
    assert_eq!(t.count("v3_deletion_batches"), 1);
    assert!(t.exists(&intent));
    let before = t.class_b();
    t.run("Scan");
    assert_eq!(t.class_b() - before, 10);
    assert_eq!(t.count("v3_deletion_batches"), 0);
    assert!(!t.exists(&intent));
}

#[test]
fn v3_sweep_verification_resumes_after_each_await_boundary() {
    for (point, observations) in [
        ("VerificationHead", 0),
        ("VerificationHeadFence", 0),
        ("R2Delete", 35),
        ("VerificationIntentFence", 35),
    ] {
        let (_h, t) = setup();
        let intent = t.prepare_verification(35);
        expect(
            &t.hook(json!({"operation":"crash_after","point":point})),
            200,
        );
        expect(&t.phase("Scan"), 500);
        assert_eq!(t.exists(&intent), observations == 0, "{point}");
        assert_eq!(t.count("v3_deletion_batches"), 1, "{point}");
        let p = &t.inspect()["progress"];
        assert_eq!(p["verified_after"], Value::Null, "{point}");
        assert_eq!(
            p["verified_members"].as_array().unwrap().len(),
            observations as usize,
            "{point}"
        );

        let before = t.class_b();
        t.run("Scan");
        assert_eq!(t.class_b() - before, 35 - observations, "{point}");
        assert_eq!(t.count("v3_deletion_batches"), 0, "{point}");
        assert!(!t.exists(&intent), "{point}");
    }
}

#[test]
fn v3_sweep_verification_keeps_an_upload_between_head_and_apply() {
    let (_h, t) = setup();
    let intent = t.prepare_verification(35);
    let key = t.key(verification_id(0));
    t.with_verification_heads_paused(None, || {
        assert!(!t.exists(&key));
        t.object(&key, vec![1; 7]);
    });
    assert!(t.exists(&key));
    assert_eq!(t.count("v3_deletion_batches"), 0);
    assert!(!t.exists(&intent));
}

#[test]
fn v3_sweep_verification_write_is_fenced_by_a_wipe_starting_during_heads() {
    let (_h, t) = setup();
    let intent = t.prepare_verification(35);
    let before = t.inspect()["progress"].clone();
    t.with_verification_heads_paused(None, || {
        // Isolate the wipe gate from the independent progress and ready checks.
        t.sql("UPDATE v2_registers SET backup_wiping=1 WHERE id=1");
    });
    t.sql("UPDATE v2_registers SET backup_wiping=0 WHERE id=1");
    assert_eq!(t.inspect()["progress"], before);
    assert_eq!(t.count("v3_deletion_batches"), 1);
    assert!(t.exists(&intent));
    t.run("Scan");
    assert_eq!(t.count("v3_deletion_batches"), 0);
}

#[test]
fn v3_sweep_verification_write_is_fenced_by_progress_changing_during_heads() {
    let (_h, t) = setup();
    let intent = t.prepare_verification(35);
    t.with_verification_heads_paused(None, || {
        t.sql("UPDATE v2_tasks SET cursor=json_set(cursor,'$.anomalies',1) WHERE kind=110");
    });
    let p = &t.inspect()["progress"];
    assert_eq!(p["anomalies"], 1);
    assert_eq!(p["verified_members"], json!([]));
    assert_eq!(t.count("v3_deletion_batches"), 1);
    assert!(t.exists(&intent));
}

#[test]
fn v3_sweep_meters_present_and_absent_verification_heads() {
    let (_h, t) = setup();
    t.fixture(json!({"action":"verify_batch","count":3}));
    t.object(t.key([0; 16]), vec![1; 7]);
    t.fixture(json!({"action":"step_limit","steps":1}));
    t.run("Mark");
    t.run("Scan");
    let before = t.class_b();
    t.run("Scan");
    assert_eq!(t.class_b() - before, 3);
}

#[test]
fn v3_sweep_meters_missing_candidate_head() {
    let (_h, t) = setup();
    t.sql("UPDATE v2_registers SET used_bytes=7 WHERE id=1");
    t.candidate(ID, false, false);
    t.fixture(json!({"action":"step_limit","steps":1}));
    t.run("Mark");
    t.run("Scan");
    let before = t.class_b();
    t.run("Scan");
    assert_eq!(t.count("v3_deletion_batches WHERE state=2"), 1);
    assert_eq!(t.class_b() - before, 1);
}

#[test]
fn v3_sweep_meters_intent_replay_get() {
    let (_h, t) = setup();
    t.prepare_delete();
    t.fixture(json!({"action":"step_limit","steps":1}));
    t.run("Delete");
    expect(
        &t.hook(json!({"operation":"crash_after","point":"IntentPut"})),
        200,
    );
    expect(&t.phase("Delete"), 500);
    assert_eq!(t.count("v3_deletion_batches WHERE state=0"), 1);
    let before = t.class_b();
    t.run("Delete");
    assert_eq!(t.count("v3_deletion_batches WHERE state=1"), 1);
    assert_eq!(t.class_b() - before, 1);
}

#[test]
fn account_alarm_logs_the_sweep_task_and_executed_phase() {
    let (h, t) = setup();
    let now = t.now();
    expect(&t.hook(json!({"operation":"freeze_clock","now":now})), 200);
    t.sql("DELETE FROM v2_tasks WHERE kind BETWEEN 100 AND 129 AND kind<>110");
    t.sql(format!("UPDATE v2_tasks SET deadline={now} WHERE kind=110"));
    for _ in 0..6 {
        let response = t
            .client
            .post_v2(
                t.account,
                "test-usage",
                &json!({"op":"account_alarm"}),
                V2Credential::AccountJwt,
            )
            .unwrap();
        expect(&response, 200);
        if t.inspect()["progress"]["list_steps"].as_u64().unwrap_or(0) != 0 {
            break;
        }
    }
    assert_eq!(t.inspect()["progress"]["list_steps"], 1);
    let logs = h.logs().replace("\\\"", "\"");
    for route in ["sweep-mark", "sweep-scan"] {
        assert!(
            logs.contains(&format!("\"kind\":\"alarm\",\"route\":\"{route}\"")),
            "missing alarm row log for {route}"
        );
    }
}

#[test]
fn v3_sweep_d2_orphan_index_waits_for_completed_scan() {
    let (_h, t) = setup();
    t.fixture(json!({"action":"session_index","live":false}));
    assert_eq!(t.count("v3_index_sets"), 1);
    t.run("Mark");
    assert_eq!(t.count("v3_index_sets"), 1);
    assert_eq!(t.count("v3_session_indexes"), 1);
    t.run("Scan");
    assert_eq!(t.count("v3_index_sets"), 0);
    assert_eq!(t.count("v3_session_indexes"), 0);
    assert_eq!(t.count("v3_set_chunks"), 0);
}

#[test]
fn v3_sweep_d2_live_container_and_finalized_index_sets_survive_scan() {
    use engram_core::cloud::v3::idset::OwnerKey;
    let (_h, t) = setup();
    t.fixture(json!({"action":"session_index","live":true}));
    let owners = [OwnerKey::container([37; 16], 1), OwnerKey::index([36; 16])];
    for owner in owners {
        assert_eq!(
            t.query(&format!(
                "SELECT COUNT(*) AS n FROM v3_set_chunks WHERE owner_key=x'{}'",
                hex(&owner.encode())
            ))[0]["n"],
            1
        );
    }
    t.run("Mark");
    t.run("Scan");
    for owner in owners {
        assert_eq!(
            t.query(&format!(
                "SELECT COUNT(*) AS n FROM v3_set_chunks WHERE owner_key=x'{}'",
                hex(&owner.encode())
            ))[0]["n"],
            1
        );
    }
    assert_eq!(t.count("v3_index_sets"), 1);
    assert_eq!(t.count("v3_session_indexes"), 1);
    assert_eq!(t.reg("halted"), 0);
}

#[test]
fn v3_sweep_state_exact_ready_and_not_ready_shapes() {
    use std::collections::BTreeSet;
    let (_h, t) = setup();
    let state = || {
        expect(
            &t.client
                .get_v2(t.account, "state", V2Credential::WorkerToken)
                .unwrap(),
            200,
        )
    };
    t.sql("UPDATE v2_registers SET v3_ready=0 WHERE id=1");
    assert!(state().as_object().unwrap().contains_key("v3"));
    assert_eq!(state()["v3"], Value::Null);
    t.sql("UPDATE v2_registers SET v3_ready=1,used_bytes=90,wrapper_bytes=5,unspent_allotment=7,claimed_bytes=78,claimed_objects=20,pending_claim_bytes=11,pending_claim_objects=3,abandoned_kept_bytes=13,abandoned_kept_objects=4,deleting_bytes=17,deleting_objects=5,uploaded_bytes=123 WHERE id=1");
    let v3 = state()["v3"].clone();
    let keys = |v: &Value| {
        v.as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>()
    };
    let expected = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
    assert_eq!(keys(&v3), expected(&["registers", "sweep"]));
    assert_eq!(
        keys(&v3["registers"]),
        expected(&[
            "used_bytes",
            "unspent_allotment",
            "claimed_bytes",
            "claimed_objects",
            "pending_claim_bytes",
            "pending_claim_objects",
            "abandoned_kept_bytes",
            "abandoned_kept_objects",
            "deleting_bytes",
            "deleting_objects",
            "live_bytes",
            "live_objects",
            "wrapper_bytes",
            "uploaded_bytes"
        ])
    );
    let sweep_keys = expected(&[
        "phase",
        "epoch",
        "last_completed_at_ms",
        "orphan_set_warning",
    ]);
    assert_eq!(keys(&v3["sweep"]), sweep_keys);
    assert_eq!(v3["registers"]["live_bytes"], "37");
    assert_eq!(v3["registers"]["live_objects"], "8");
    assert_eq!(v3["registers"]["claimed_bytes"], "78");
    for value in v3["registers"].as_object().unwrap().values() {
        assert!(value.as_str().unwrap().bytes().all(|b| b.is_ascii_digit()));
    }
    assert_eq!(
        v3["sweep"],
        json!({
            "phase": "idle",
            "epoch": "0",
            "last_completed_at_ms": null,
            "orphan_set_warning": false,
        })
    );
    t.run("Mark");
    assert_eq!(state()["v3"]["sweep"]["phase"], "scan");
    t.run("Scan");
    let completed = state()["v3"]["sweep"].clone();
    assert_eq!(keys(&completed), sweep_keys);
    assert_eq!(completed["phase"], "delete");
    assert_eq!(completed["orphan_set_warning"], false);
    assert!(completed["epoch"].as_str().unwrap().parse::<u64>().unwrap() > 0);
    assert!(
        completed["last_completed_at_ms"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
}

#[test]
fn v3_sweep_state_corrupt_live_derivations_are_unavailable() {
    let (_h, t) = setup();
    let state = || {
        expect(
            &t.client
                .get_v2(t.account, "state", V2Credential::WorkerToken)
                .unwrap(),
            200,
        )
    };
    t.sql("UPDATE v2_registers SET deleting_bytes=1 WHERE id=1");
    assert_eq!(state()["v3"], Value::Null);
    t.sql("UPDATE v2_registers SET deleting_bytes=0,deleting_objects=1 WHERE id=1");
    assert_eq!(state()["v3"], Value::Null);
    assert!(_h.logs().contains("engram_sweep_corrupt_registers"));
}

#[test]
fn v3_sweep_release_generation_owner_pages_preserve_every_live_set() {
    let (_h, t) = setup();
    t.fixture(json!({"action":"generations","count":257}));
    assert_eq!(t.count("v3_set_chunks"), 258);
    t.run("Mark");
    t.run("Scan");
    assert_eq!(t.count("v3_set_chunks"), 258);
    assert_eq!(t.count("v3_generations"), 257);
    assert_eq!(t.reg("halted"), 0);
}

#[test]
fn v3_sweep_release_halt_stops_an_already_claimed_delete() {
    let (_h, t) = setup();
    t.prepare_delete();
    expect(
        &t.hook(json!({"operation":"crash_after","point":"IntentPut"})),
        200,
    );
    assert_eq!(t.phase("Delete").status, 500);
    t.sql("UPDATE v2_registers SET halted=1 WHERE id=1");
    let response = t.phase("Delete");
    assert!([200, 409].contains(&response.status), "{}", response.text());
    assert!(
        t.exists(t.key(ID)),
        "a halted account must not issue an R2 delete for its durable claim"
    );
    assert_eq!(t.reg("used_bytes"), 7);
    assert_eq!(t.reg("deleting_bytes"), 7);
}

#[test]
fn v3_sweep_state_helpers_are_read_only() {
    let (_h, t) = setup();
    for ready in [0, 1] {
        t.sql(format!(
            "UPDATE v2_registers SET v3_ready={ready} WHERE id=1"
        ));
        let measured = t.fixture(json!({"action":"state_read_cost"}));
        assert_eq!(measured["writes"], 0);
        assert_eq!(measured["v3"].is_null(), ready == 0);
        assert_eq!(measured["sweep_halted"], Value::Null);
    }
    t.prepare_delete();
    t.contributor("C1");
    t.run("Delete");
    let measured = t.fixture(json!({"action":"state_read_cost"}));
    assert_eq!(measured["writes"], 0);
    assert_eq!(measured["sweep_halted"]["reason"], "C1");
    assert_eq!(measured["v3"]["sweep"]["phase"], "delete");
}

#[test]
fn v3_sweep_candidate_ranges_resume_after_thirty_steps() {
    let (_h, t) = setup();
    let window = engram_core::cloud::v3::store::CLEANUP_WINDOW as u32;
    let count = 32 * window;
    t.fixture(json!({"action":"cleanup_seed","count":count,"first_seen":t.now()}));
    t.fixture(json!({"action":"cleanup_start_claim"}));
    t.run("Delete");
    let p = t.inspect()["progress"].clone();
    assert_eq!(p["phase"], "Delete");
    let cursor = u128::from(30 * window) - 1;
    assert_eq!(p["cursor"], format!("{cursor:032x}"));
    t.run("Delete");
    assert_eq!(t.inspect()["progress"]["phase"], "Verify");
    assert_eq!(t.count("v3_deletion_batches"), 0);
    assert_eq!(
        t.fixture(
            json!({"action":"query","sql":"SELECT COUNT(*) AS n FROM v3_candidates WHERE epoch=0"})
        )[0]["n"],
        count.div_ceil(8192)
    );
}

#[test]
fn v3_sweep_candidate_safety_check_covers_later_windows() {
    let (_h, t) = setup();
    let count = engram_core::cloud::v3::store::CLEANUP_WINDOW as u32 + 1;
    t.fixture(json!({"action":"cleanup_seed","count":count}));
    let id = (u128::from(count) - 1).to_be_bytes();
    t.fixture(json!({"action":"contributor","kind":"C1","id":id}));
    t.fixture(json!({"action":"cleanup_probe","operation":"claim"}));
    assert_eq!(t.count("v3_deletion_batches"), 0);
    assert_eq!(t.reg("halted"), 1);
}
