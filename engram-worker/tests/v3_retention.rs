#![cfg(not(target_arch = "wasm32"))]

use ed25519_dalek::SigningKey;
use engram_core::{
    cloud::v3::decide::QUARANTINE_GRACE_MS,
    control::{self, EntryFloor, LifecycleAct, RecordBody},
};
use engram_worker_harness::{
    hex, runtime_or_skip, HttpResponse, V2Credential, WorkerClient, WorkerHarness,
};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Mutex, MutexGuard, OnceLock,
};

#[path = "v3_retention/delete_generations.rs"]
mod delete_generations;

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;
const CLOCK_BASE: u64 = 10 * DAY;
const DEVICE: [u8; 16] = [1; 16];
const ENTRY: [u8; 16] = [20; 16];
fn id16(byte: u8) -> [u8; 16] {
    [byte; 16]
}

fn harness() -> MutexGuard<'static, WorkerHarness> {
    static HARNESS: OnceLock<Mutex<WorkerHarness>> = OnceLock::new();
    HARNESS
        .get_or_init(|| {
            Mutex::new(
                WorkerHarness::start(runtime_or_skip().expect("C1 requires local workerd"), &[])
                    .unwrap(),
            )
        })
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}
struct Test {
    client: WorkerClient,
    account: [u8; 16],
    key: SigningKey,
    head: [u8; 32],
    seq: u64,
}
fn setup() -> (MutexGuard<'static, WorkerHarness>, Test) {
    setup_with_alarm_control(false)
}

fn setup_with_alarm_control(manual_alarms: bool) -> (MutexGuard<'static, WorkerHarness>, Test) {
    static NEXT: AtomicU8 = AtomicU8::new(130);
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
    let mut test = Test {
        client: harness.client_for_account(account).unwrap(),
        account,
        key,
        head,
        seq: 0,
    };
    if manual_alarms {
        // Genesis can wake the scheduler before the fixture sets its clock,
        // leaving a sweep due on the wall-clock day instead of the test day.
        expect(
            &test
                .client
                .post_v2(
                    account,
                    "test-v3?quiet_wipe=1",
                    &json!({"operation":"manual_alarms","paused":true}),
                    V2Credential::AccountJwt,
                )
                .unwrap(),
            200,
        );
    }
    expect(&test.client.post_v2(account,"lifecycle",&json!({"operation":"genesis_create","account_generation":1,"quota_bytes":1000000,"control_head":head,"control_record":control::record_to_bytes(&record),"device":device}),V2Credential::AccountJwt).unwrap(),200);
    test.client
        .mint_worker_token(account, &test.key, head, 1)
        .unwrap();
    test.offset(0);
    (harness, test)
}
fn expect(response: &HttpResponse, status: u16) -> Value {
    assert_eq!(response.status, status, "{}", response.text());
    response.json().unwrap_or(Value::Null)
}
fn alarm_reads(response: &HttpResponse) -> u64 {
    response.headers["x-engram-test-maintenance-reads"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap()
}
impl Test {
    fn hook(&self, body: Value) -> HttpResponse {
        self.client
            .post_v2(self.account, "test-v3", &body, V2Credential::AccountJwt)
            .unwrap()
    }
    fn fixture(&self, data: Value) -> Value {
        expect(
            &self.hook(json!({"operation":"retention_fixture","data":data})),
            200,
        )
    }
    fn inspect(&self) -> Value {
        self.fixture(json!({"action":"inspect"}))
    }
    fn now(&self) -> u64 {
        self.inspect()["now"].as_u64().unwrap()
    }
    fn offset(&self, ms: u64) {
        expect(
            &self.hook(json!({"operation":"clock_offset","offset_ms":CLOCK_BASE+ms})),
            200,
        );
    }
    #[allow(clippy::too_many_arguments)]
    fn seed(
        &self,
        device: [u8; 16],
        rank: u64,
        state: u8,
        at: Option<u64>,
        published: u64,
        head: bool,
        captured: bool,
    ) {
        self.fixture(json!({"action":"seed","device":device,"rank":rank,"manifest":id16(rank as u8),"full":vec![id16(10),id16(11),id16(12),id16(13)],"generation_section":vec![id16(10)],"sections":vec![(ENTRY,vec![id16(11)]),(id16(21),vec![id16(12)])],"state":state,"at":at,"published_at":published,"head":head,"captured":if captured {vec![ENTRY]} else {vec![]}}));
    }
    /// Lists `device` on the roster with a key whose daemon reads deletions,
    /// so the Worker treats its backups as those of a current computer.
    fn enroll(&self, device: [u8; 16]) {
        let device = hex(&device);
        for sql in [
            format!("INSERT INTO v2_roster(device) VALUES(x'{device}')"),
            format!(
                "INSERT INTO v2_roster_keys(device,pubkey) VALUES(x'{device}',x'{device}{device}')"
            ),
            format!("INSERT INTO v2_control_readers VALUES(x'{device}{device}',1)"),
        ] {
            self.sql(sql);
        }
    }
    fn policy(&self, keep: u64, days: Option<u32>) {
        self.fixture(json!({"action":"policy","keep":keep,"days":days}));
    }
    fn arm(&self) {
        self.fixture(json!({"action":"arm"}));
    }
    fn run(&self, task: &str) -> HttpResponse {
        self.hook(json!({"operation":"run_alarm","task":task}))
    }
    fn retain(&self) {
        expect(&self.run("Retention"), 200);
    }
    fn state(&self, device: [u8; 16], rank: u64) -> Option<u64> {
        self.fixture(json!({"action":"state","device":device,"rank":rank}))
            .as_u64()
    }
    fn restore(&self, body: Value) -> HttpResponse {
        self.client
            .post_v2_with_header(
                self.account,
                "restore",
                &body,
                V2Credential::WorkerToken,
                "x-engram-protocol",
                "3",
            )
            .unwrap()
    }
    fn pin(&self, id: u8, rank: u64, expires: u64) -> HttpResponse {
        self.restore(json!({"operation":"pin_set","pin_id":id16(id),"device":DEVICE,"rank":rank,"expires_at":expires}))
    }
    fn release(&self, id: u8) {
        expect(
            &self.restore(json!({"operation":"pin_release","pin_id":id16(id)})),
            200,
        );
    }
    fn signed(&mut self, act: LifecycleAct) -> HttpResponse {
        let record = control::sign_record(
            self.head,
            self.seq + 1,
            &self.key,
            RecordBody::Lifecycle(act),
        );
        let response = self
            .client
            .post_v2(
                self.account,
                "lifecycle",
                &json!({"operation":"signed_act","record":control::record_to_bytes(&record)}),
                V2Credential::AccountJwt,
            )
            .unwrap();
        if response.status == 200 {
            self.head = control::record_hash(&record);
            self.seq += 1;
        }
        response
    }
    fn mirror(&self, rank: u64) -> bool {
        self.fixture(json!({"action":"mirror","key":format!("{}/gen/{}/{rank:016}/{}",hex(&self.account),hex(&DEVICE),hex(&[rank as u8;16]))}))["exists"].as_bool().unwrap()
    }
    fn sweep_fixture(&self, data: Value) -> Value {
        expect(
            &self.hook(json!({"operation":"sweep_fixture","data":data})),
            200,
        )
    }
    fn sql(&self, sql: impl Into<String>) {
        self.sweep_fixture(json!({"action":"sql","sql":sql.into()}));
    }
    fn query(&self, sql: &str) -> Value {
        self.sweep_fixture(json!({"action":"query","sql":sql}))
    }
    fn pause_at(&self, now: u64) {
        expect(
            &self.hook(json!({"operation":"manual_alarms","paused":true})),
            200,
        );
        self.freeze_at(now);
    }
    fn freeze_at(&self, now: u64) {
        expect(
            &self.hook(json!({"operation":"freeze_clock","now":now})),
            200,
        );
    }
    fn alarm(&self) -> HttpResponse {
        self.hook(json!({"operation":"wipe_fixture","data":{"action":"alarm"}}))
    }
    fn run_maintenance_through(&self, until: u64) {
        for _ in 0..100 {
            let tasks = self
                .query("SELECT MIN(deadline) AS next FROM v2_tasks WHERE kind BETWEEN 100 AND 129");
            let Some(next) = tasks[0]["next"].as_u64().filter(|next| *next <= until) else {
                self.freeze_at(until);
                return;
            };
            self.freeze_at(next);
            expect(&self.alarm(), 200);
        }
        panic!("maintenance did not advance beyond {until}");
    }
}

#[test]
fn dispatcher_retention_reads_only_one_page_of_retired_generations() {
    let (_h, t) = setup();
    let now = t.now();
    t.pause_at(now);
    t.sweep_fixture(json!({"action":"init"}));
    t.sql("WITH RECURSIVE n(r) AS (SELECT 1 UNION ALL SELECT r+1 FROM n WHERE r<769) INSERT INTO v3_generations(device,rank,manifest_id,state,object_count,payload) SELECT x'01010101010101010101010101010101',r,zeroblob(16),2,0,x'' FROM n");
    t.sql("DELETE FROM v2_tasks");
    t.sql(format!(
        "INSERT INTO v2_tasks(kind,task_key,deadline) VALUES(100,'',{now})"
    ));
    for total in [256, 512, 768, 769] {
        let response = t.alarm();
        expect(&response, 200);
        let reads = alarm_reads(&response);
        assert!(
            reads <= 256 * 8 + 128,
            "one generation page read {reads} rows"
        );
        assert_eq!(
            t.query("SELECT COUNT(*) AS n FROM v3_generations WHERE state=3")[0]["n"],
            total
        );
    }
}

#[test]
fn dispatcher_pin_sweep_visits_at_most_sixty_four_expired_pins() {
    let (_h, t) = setup();
    let now = t.now();
    t.pause_at(now);
    t.sweep_fixture(json!({"action":"init"}));
    t.sql(format!("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<193) INSERT INTO v2_pins(pin_id,device,rank,created_at,expires_at,scope) SELECT CAST(printf('%016d',i) AS BLOB),zeroblob(16),1,0,{now},x'01' FROM n"));
    t.sql("DELETE FROM v2_tasks");
    t.sql(format!(
        "INSERT INTO v2_tasks(kind,task_key,deadline) VALUES(103,'',{now})"
    ));
    for (index, remaining) in [129, 65, 1, 0].into_iter().enumerate() {
        if index > 0 {
            let retention = t.alarm();
            expect(&retention, 200);
            assert_eq!(retention.text(), "retention complete");
        }
        let pins = t.alarm();
        expect(&pins, 200);
        assert_eq!(pins.text(), "pin sweep complete");
        let reads = alarm_reads(&pins);
        assert!(reads <= 64 * 5 + 128, "one pin page read {reads} rows");
        assert_eq!(
            t.query("SELECT COUNT(*) AS n FROM v2_pins")[0]["n"],
            remaining
        );
    }
}

#[test]
fn dispatcher_retention_checks_sources_admitted_between_pages() {
    use engram_core::cloud::v3::{
        publish_wire::{Envelope, Request},
        session::Hex,
    };
    let (_h, t) = setup();
    let now = t.now();
    t.pause_at(now);
    t.sweep_fixture(json!({"action":"init"}));
    t.sql("WITH RECURSIVE n(r) AS (SELECT 1 UNION ALL SELECT r+1 FROM n WHERE r<256) INSERT INTO v3_generations(device,rank,manifest_id,state,object_count,payload) SELECT x'01010101010101010101010101010101',r,zeroblob(16),2,0,x'' FROM n");
    t.seed(DEVICE, 257, 0, None, 0, false, false);
    t.seed(DEVICE, 258, 0, None, 0, false, false);
    t.seed(DEVICE, 259, 0, None, 0, true, false);
    t.policy(1, None);
    t.sql("DELETE FROM v2_tasks");
    t.sql(format!(
        "INSERT INTO v2_tasks(kind,task_key,deadline) VALUES(100,'',{now})"
    ));
    expect(&t.alarm(), 200);
    assert_eq!(t.state(DEVICE, 257), Some(0));
    let reserve = t
        .client
        .post_v2_with_header(
            t.account,
            "publish",
            &serde_json::to_value(Envelope {
                control_head: Hex(t.head),
                request: Request::Reserve {
                    pub_id: Hex([71; 16]),
                    bytes: 0,
                    expires_at: now + HOUR,
                    sources: vec![engram_core::cloud::v3::publish_wire::Source {
                        device: Hex(DEVICE),
                        rank: 257,
                    }],
                },
            })
            .unwrap(),
            V2Credential::WorkerToken,
            "x-engram-test-now-ms",
            &now.to_string(),
        )
        .unwrap();
    expect(&reserve, 200);
    expect(&t.alarm(), 200);
    assert_eq!(t.state(DEVICE, 257), Some(0));
    assert_eq!(
        t.state(DEVICE, 258),
        Some(1),
        "the same page processed an unprotected candidate"
    );
}

#[test]
fn dispatcher_legacy_open_reservation_overflow_fails_safe_until_expiry() {
    let (_h, t) = setup_with_alarm_control(true);
    // Cross the daily 11:00 UTC sweep on every run, not just on morning builds.
    let now = t.now() / DAY * DAY + 10 * HOUR + HOUR / 2;
    t.pause_at(now);
    t.seed(DEVICE, 1, 0, None, 0, false, false);
    t.seed(DEVICE, 2, 0, None, 0, false, false);
    t.seed(DEVICE, 3, 0, None, 0, true, false);
    t.policy(1, None);
    t.sql("DELETE FROM v2_tasks");
    let expiry = now + 1_000;
    t.fixture(json!({"action":"legacy_sources","device":DEVICE,"rank":1,"expires_at":expiry}));
    t.sql(format!(
        "INSERT INTO v2_tasks(kind,task_key,deadline) VALUES(100,'',{now})"
    ));
    expect(&t.alarm(), 200);
    assert_eq!(
        t.state(DEVICE, 2),
        Some(0),
        "do not transition on a partial source view"
    );
    t.pause_at(expiry);
    expect(&t.alarm(), 200);
    assert_eq!(
        t.query("SELECT COUNT(*) AS n FROM v3_reservations WHERE state=0")[0]["n"],
        0
    );
    // Each alarm handles one due task. The sweep can precede retention.
    t.run_maintenance_through(now + HOUR);
    assert_eq!(t.state(DEVICE, 2), Some(1));
}

#[test]
fn c1_retention_count_days_per_device() {
    let (_h, t) = setup();
    let now = t.now();
    t.seed(DEVICE, 1, 0, None, now - 4 * DAY, false, false);
    t.seed(DEVICE, 2, 0, None, now, false, false);
    t.seed(DEVICE, 3, 0, None, now - 4 * DAY, false, false);
    t.seed(DEVICE, 4, 0, None, now, true, false);
    t.seed([2; 16], 1, 0, None, now - 4 * DAY, false, false);
    t.seed([2; 16], 2, 0, None, now, true, false);
    t.policy(2, Some(2));
    t.retain();
    assert_eq!(t.state(DEVICE, 1), Some(1));
    assert_eq!(
        t.state(DEVICE, 2),
        Some(0),
        "young generations survive below the count floor"
    );
    assert_eq!(
        t.state(DEVICE, 3),
        Some(0),
        "the count floor itself is kept"
    );
    assert_eq!(
        t.state([2; 16], 1),
        Some(0),
        "ranks are counted separately per device"
    );
}

#[test]
fn c1_retention_head_and_open_source() {
    let (_h, t) = setup();
    let now = t.now();
    t.seed(DEVICE, 1, 0, None, 0, true, false);
    t.seed(DEVICE, 2, 0, None, 0, false, false);
    t.seed(DEVICE, 3, 0, None, now, false, false);
    t.fixture(json!({"action":"source","device":DEVICE,"rank":2,"open":true}));
    t.policy(1, None);
    t.retain();
    assert_eq!(
        t.state(DEVICE, 1),
        Some(0),
        "the head survives even below the count floor"
    );
    assert_eq!(t.state(DEVICE, 2), Some(0), "an Open source survives");
    t.fixture(json!({"action":"source","device":DEVICE,"rank":2,"open":false}));
    t.arm();
    t.retain();
    assert_eq!(
        t.state(DEVICE, 2),
        Some(1),
        "a closed reservation no longer protects its source"
    );
}

#[test]
fn c1_no_policy_hourly_and_commit_cadence() {
    let (_h, t) = setup();
    t.seed(DEVICE, 1, 0, None, 0, false, false);
    t.seed(DEVICE, 2, 0, None, 0, true, false);
    t.arm();
    t.retain();
    assert_eq!(t.state(DEVICE, 1), Some(0), "no policy keeps everything");
    t.policy(1, None);
    t.retain();
    assert_eq!(t.state(DEVICE, 1), Some(1));
    t.seed(DEVICE, 3, 0, None, 0, true, false);
    t.retain();
    assert_eq!(
        t.state(DEVICE, 2),
        Some(0),
        "a second periodic run within the hour is skipped"
    );
    t.arm();
    t.retain();
    assert_eq!(
        t.state(DEVICE, 2),
        Some(1),
        "commit arming bypasses the hourly cadence"
    );
    t.seed(DEVICE, 4, 0, None, 0, true, false);
    t.offset(HOUR + 1);
    t.retain();
    assert_eq!(
        t.state(DEVICE, 3),
        Some(1),
        "the next hourly run is admitted"
    );
}

#[test]
fn daily_backups_reclaim_replaced_objects_after_both_graces() {
    let (_h, t) = setup_with_alarm_control(true);
    let midnight = t.now().div_ceil(DAY) * DAY;
    t.freeze_at(midnight);
    t.sweep_fixture(json!({"action":"init"}));
    t.policy(7, Some(7));

    let object_key = |id| {
        format!(
            "{}/{}",
            engram_worker_harness::hex(&t.account),
            engram_worker_harness::hex(&id16(id))
        )
    };
    let publish = |device, rank, published_at, object, manifest| {
        for id in [object, manifest] {
            t.sweep_fixture(json!({"action":"object","key":object_key(id),"bytes":[1]}));
        }
        t.sql("UPDATE v2_registers SET used_bytes=used_bytes+2,claimed_bytes=claimed_bytes+2,claimed_objects=claimed_objects+2 WHERE id=1");
        t.fixture(
            json!({"action":"seed","device":device,"rank":rank,"manifest":id16(manifest),
            "full":[id16(object),id16(manifest)],"generation_section":[id16(manifest)],
            "sections":[(ENTRY,[id16(object)])],"state":0,"published_at":published_at,
            "head":true,"captured":[ENTRY]}),
        );
        t.arm();
    };
    let in_r2 = |id| {
        t.sweep_fixture(json!({"action":"head","key":object_key(id)}))["exists"]
            .as_bool()
            .unwrap()
    };

    // Both day-0 objects are replaced on day 1. Their old generations enter
    // quarantine on day 7. After two days, the 02:00 backup makes the day-9
    // mark; the 20:00 backup misses it and is first sighted on day 10.
    // 48 h 8 min takes three daily sweeps from either first sighting.
    const MORNING_OBJECT: u8 = 30;
    const EVENING_OBJECT: u8 = 70;
    for day in 0..=13u8 {
        let start = midnight + u64::from(day) * DAY;
        let rank = u64::from(day) + 1;
        let morning = start + 2 * HOUR;
        t.run_maintenance_through(morning);
        publish(DEVICE, rank, morning, MORNING_OBJECT + day, 110 + day);

        let sweep = start + 11 * HOUR;
        t.run_maintenance_through(sweep - 1);
        assert_eq!(in_r2(MORNING_OBJECT), day <= 12, "before day {day} sweep");
        if day > 0 {
            assert!(in_r2(EVENING_OBJECT), "before day {day} sweep");
        }
        t.run_maintenance_through(sweep);
        let snapshot = t.sweep_fixture(json!({"action":"inspect"}));
        assert_eq!(snapshot["progress"]["epoch"], sweep, "day {day} mark");
        assert_eq!(snapshot["progress"]["finished"], true, "day {day} sweep");
        assert_eq!(snapshot["registers"][0]["halted"], 0);
        assert_eq!(in_r2(MORNING_OBJECT), day < 12, "after day {day} sweep");
        if day > 0 {
            assert_eq!(in_r2(EVENING_OBJECT), day < 13, "after day {day} sweep");
        }

        let evening = start + 20 * HOUR;
        t.run_maintenance_through(evening);
        publish(id16(2), rank, evening, EVENING_OBJECT + day, 150 + day);
    }
}

#[test]
fn new_restore_pin_is_refused_after_two_days_in_quarantine() {
    let (_h, t) = setup();
    let quarantined_at = t.now();
    t.pause_at(quarantined_at);
    t.seed(DEVICE, 1, 1, Some(quarantined_at), 0, false, false);
    t.seed(DEVICE, 2, 0, None, 0, true, false);
    t.seed(DEVICE, 3, 2, None, 0, false, false);
    t.seed(DEVICE, 4, 3, Some(1), 0, false, false);
    let response = t
        .client
        .get_v2_with_header(
            t.account,
            "generations",
            V2Credential::WorkerToken,
            "x-engram-protocol",
            "3",
        )
        .unwrap();
    let page = expect(&response, 200);
    let rows = page["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0]["state"], "quarantined");
    let boundary = rows[0]["restorable_until"]
        .as_u64()
        .expect("quarantined row must report restorable_until in milliseconds");
    assert_eq!(boundary, quarantined_at + 2 * DAY);
    for (row, state) in rows[1..].iter().zip(["retained", "retired", "removing"]) {
        assert_eq!(row["state"], state);
        assert!(row.get("restorable_until").is_none(), "{row}");
    }

    t.freeze_at(boundary - 1);
    expect(&t.pin(50, 1, boundary + HOUR), 200);

    t.freeze_at(boundary + 1);
    assert_eq!(
        t.state(DEVICE, 1),
        Some(1),
        "still quarantined; no retirement ran"
    );
    assert_eq!(
        expect(&t.pin(51, 1, boundary + HOUR), 409)["code"],
        "generation_not_restorable"
    );
}

#[test]
fn c1_quarantine_grace_and_live_pin() {
    let (_h, t) = setup();
    let now = t.now();
    t.seed(DEVICE, 1, 1, Some(now), 0, false, false);
    t.arm();
    t.retain();
    assert_eq!(t.state(DEVICE, 1), Some(1));
    t.offset(QUARANTINE_GRACE_MS - HOUR);
    expect(&t.pin(50, 1, t.now() + 2 * HOUR), 200);
    t.offset(QUARANTINE_GRACE_MS + 1);
    t.arm();
    t.retain();
    assert_eq!(
        t.state(DEVICE, 1),
        Some(1),
        "a live pin blocks retirement past grace"
    );
    t.release(50);
    t.retain();
    assert_eq!(
        t.state(DEVICE, 1),
        Some(2),
        "release arms retention immediately"
    );
}

#[test]
fn c1_delayed_pin_request_is_judged_at_its_transaction_time() {
    let (_h, t) = setup();
    let now = t.now();
    t.seed(DEVICE, 1, 1, Some(now), 0, false, false);
    // The request starts a minute before restore grace ends, but its
    // transaction runs two minutes later, after the deadline.
    t.offset(QUARANTINE_GRACE_MS - 60_000);
    expect(
        &t.hook(json!({"operation":"transaction_delay","delay_ms":120_000})),
        200,
    );
    assert_eq!(
        expect(&t.pin(50, 1, t.now() + HOUR), 409)["code"],
        "generation_not_restorable"
    );
    // Without the delay the same request is admitted.
    expect(&t.pin(50, 1, t.now() + HOUR), 200);
}

#[test]
fn c1_floor_rank_stale_and_recapture() {
    let (_h, mut t) = setup();
    t.seed(DEVICE, 1, 2, None, 0, false, true);
    let stale = t.signed(LifecycleAct::ReleaseEntryFloors {
        floors: vec![EntryFloor {
            device: DEVICE,
            rank: 2,
            entry: ENTRY,
        }],
    });
    assert_eq!(expect(&stale, 409)["code"], "floor_rank_stale");
    t.arm();
    t.retain();
    assert_eq!(t.state(DEVICE, 1), Some(2), "stale release changed nothing");
    expect(
        &t.signed(LifecycleAct::ReleaseEntryFloors {
            floors: vec![EntryFloor {
                device: DEVICE,
                rank: 1,
                entry: ENTRY,
            }],
        }),
        200,
    );
    t.retain();
    assert_eq!(
        t.state(DEVICE, 1),
        Some(3),
        "the exact release drops the last floor"
    );
    t.seed(DEVICE, 2, 2, None, 0, false, true);
    t.arm();
    t.retain();
    assert_eq!(
        t.state(DEVICE, 2),
        Some(2),
        "a new capture restores the floor after an old release"
    );
    t.seed(DEVICE, 3, 0, None, t.now(), true, false);
    t.fixture(json!({"action":"floors","device":DEVICE,"rank":3,"entries":vec![(ENTRY,1)]}));
    t.arm();
    t.retain();
    assert_eq!(
        t.state(DEVICE, 2),
        Some(2),
        "skipped entries never advance a floor"
    );
}

#[test]
fn c1_pin_full_scopes_and_quarantine_event_sequence() {
    let (_h, t) = setup();
    let now = t.now();
    t.seed(DEVICE, 1, 0, None, 0, false, false);
    t.seed(DEVICE, 2, 1, Some(now), 0, false, false);
    expect(&t.pin(50, 1, now + HOUR), 200);
    expect(&t.pin(51, 2, now + HOUR), 200);
    let snapshot = t.inspect();
    for pin in snapshot["pins"].as_array().unwrap() {
        assert_eq!(
            pin["scope"],
            json!(vec![id16(10), id16(11), id16(12), id16(13)])
        );
        assert_eq!(pin["scope_record"], "fe0000000000");
    }
    let events = snapshot["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["seq"], 1);
    assert_eq!(events[1]["seq"], 2);
    assert_eq!(
        events[1]["scope"],
        json!(vec![id16(10), id16(11), id16(12), id16(13)])
    );
    t.offset(QUARANTINE_GRACE_MS + 1);
    assert_eq!(
        expect(&t.pin(52, 2, t.now() + HOUR), 409)["code"],
        "generation_not_restorable"
    );
}

#[test]
fn c1_retired_pin_keeps_sections_after_floor_moves() {
    let (_h, t) = setup();
    let now = t.now();
    t.seed(DEVICE, 1, 2, None, 0, false, true);
    expect(&t.pin(50, 1, now + HOUR), 200);
    let before = t.inspect()["pins"][0].clone();
    assert_eq!(before["scope"], json!(vec![id16(10), id16(11)]));
    let record = before["scope_record"].as_str().unwrap();
    assert_eq!(
        record,
        format!("fe0101000000{}", "14".repeat(16)),
        "floor entry pseudonyms are recorded at admission"
    );
    t.seed(DEVICE, 2, 0, None, now, true, true);
    t.arm();
    t.retain();
    assert_eq!(
        t.inspect()["pins"][0],
        before,
        "moving floors cannot change a live scope"
    );
    assert_eq!(
        t.state(DEVICE, 1),
        Some(2),
        "a pin blocks Removing even without floors"
    );
    expect(&t.pin(50, 1, now + 2 * HOUR), 200);
    assert_eq!(
        t.inspect()["pins"][0]["scope"],
        before["scope"],
        "a repeated set cannot recalculate a live pin's floor scope"
    );
    t.release(50);
    t.retain();
    assert_eq!(t.state(DEVICE, 1), Some(3));
}

#[test]
fn c1_pin_renew_keeps_scope_past_grace() {
    let (_h, t) = setup();
    let now = t.now();
    t.seed(
        DEVICE,
        1,
        1,
        Some(now - QUARANTINE_GRACE_MS + HOUR),
        0,
        false,
        false,
    );
    expect(&t.pin(50, 1, now + 2 * HOUR), 200);
    let before = t.inspect();
    t.offset(HOUR + 1);
    expect(
        &t.restore(json!({"operation":"pin_renew","pin_id":id16(50),"expires_at":t.now()+3*HOUR})),
        200,
    );
    let after = t.inspect();
    assert_eq!(after["pins"][0]["scope"], before["pins"][0]["scope"]);
    assert_eq!(
        after["pins"][0]["scope_record"],
        before["pins"][0]["scope_record"]
    );
    assert_eq!(
        after["events"], before["events"],
        "renewal admits no new reference"
    );
    t.arm();
    t.retain();
    assert_eq!(t.state(DEVICE, 1), Some(1));
    t.offset(5 * HOUR);
    expect(&t.run("PinSweep"), 200);
    assert!(t.inspect()["pins"].as_array().unwrap().is_empty());
    assert_eq!(
        t.state(DEVICE, 1),
        Some(1),
        "pin expiry does not also run retention"
    );
    t.retain();
    assert_eq!(t.state(DEVICE, 1), Some(2));
    assert_eq!(
        expect(
            &t.restore(
                json!({"operation":"pin_renew","pin_id":id16(50),"expires_at":t.now()+HOUR})
            ),
            404
        )["code"],
        "pin"
    );
}

#[test]
fn c1_pin_refuses_active_deletion_batches() {
    let (_h, t) = setup();
    let now = t.now();
    t.seed(DEVICE, 1, 0, None, 0, true, false);
    for state in [0, 1] {
        t.fixture(json!({"action":"deletion","id":id16(11),"state":state}));
        assert_eq!(
            expect(&t.pin(50, 1, now + HOUR), 409)["code"],
            "generation_not_restorable"
        );
        assert!(t.inspect()["pins"].as_array().unwrap().is_empty());
    }
    t.fixture(json!({"action":"deletion","id":id16(11),"state":2}));
    expect(&t.pin(50, 1, now + HOUR), 200);
}

#[test]
fn c1_removal_waits_events_and_a_new_scan() {
    let (_h, t) = setup();
    let now = t.now();
    t.seed(DEVICE, 1, 2, None, 0, false, true);
    expect(&t.pin(50, 1, now + HOUR), 200);
    t.fixture(json!({"action":"scan","watermark":0}));
    t.fixture(json!({"action":"release","device":DEVICE,"rank":1,"entry":ENTRY}));
    t.release(50);
    t.retain();
    assert_eq!(t.state(DEVICE, 1), Some(3));
    let chunks = t.inspect()["chunks"].as_u64().unwrap();
    expect(&t.run("GenerationRemoval"), 200);
    assert_eq!(
        t.state(DEVICE, 1),
        Some(3),
        "a scan predating Removing is insufficient"
    );
    assert!(t.mirror(1));
    t.fixture(json!({"action":"scan","watermark":0}));
    expect(&t.run("GenerationRemoval"), 200);
    assert_eq!(
        t.state(DEVICE, 1),
        Some(3),
        "an unconsumed pin event blocks removal after a later scan"
    );
    assert_eq!(t.inspect()["chunks"], chunks);
    t.fixture(json!({"action":"scan","watermark":1}));
    expect(&t.run("GenerationRemoval"), 200);
    assert_eq!(t.state(DEVICE, 1), None);
    assert!(!t.mirror(1));
}

#[test]
fn c1_removal_mirror_first_retry_and_atomic_rows() {
    let (_h, t) = setup();
    t.seed(DEVICE, 1, 2, None, 0, false, false);
    t.arm();
    t.retain();
    assert_eq!(t.state(DEVICE, 1), Some(3));
    t.fixture(json!({"action":"scan","watermark":0}));
    let chunks = t.inspect()["chunks"].as_u64().unwrap();
    assert!(chunks > 0);
    expect(
        &t.hook(json!({"operation":"crash_after","point":"R2Delete"})),
        200,
    );
    expect(&t.run("GenerationRemoval"), 500);
    assert_eq!(t.state(DEVICE, 1), Some(3));
    assert_eq!(t.inspect()["chunks"], chunks);
    assert!(!t.mirror(1), "mirror delete finishes before chunks change");
    t.fixture(json!({"action":"row_failure","enabled":true}));
    expect(&t.run("GenerationRemoval"), 500);
    assert_eq!(t.state(DEVICE, 1), Some(3));
    assert_eq!(
        t.inspect()["chunks"],
        chunks,
        "row failure rolls the chunk deletion back"
    );
    t.fixture(json!({"action":"row_failure","enabled":false}));
    expect(&t.run("GenerationRemoval"), 200);
    assert_eq!(t.state(DEVICE, 1), None);
    assert_eq!(t.inspect()["chunks"], 0);
    assert_eq!(t.inspect()["used_bytes"], 0);
}

#[test]
fn c1_missing_mirror_key_refuses_removal() {
    let (_h, t) = setup();
    t.seed(DEVICE, 1, 2, None, 0, false, false);
    t.fixture(json!({"action":"forget_mirror","device":DEVICE,"rank":1}));
    t.arm();
    t.retain();
    t.fixture(json!({"action":"scan","watermark":0}));
    expect(&t.run("GenerationRemoval"), 200);
    assert_eq!(t.state(DEVICE, 1), Some(3));
    assert!(t.mirror(1), "a missing key is never guessed");
}

#[test]
fn c1_generations_fields_from_v3() {
    let (_h, t) = setup();
    let now = t.now();
    t.seed(DEVICE, 7, 1, Some(now), now, false, true);
    let response = t
        .client
        .get_v2_with_header(
            t.account,
            "generations",
            V2Credential::WorkerToken,
            "x-engram-protocol",
            "3",
        )
        .unwrap();
    let rows = expect(&response, 200);
    let row = &rows["rows"][0];
    assert_eq!(row["device"], "01".repeat(16));
    assert_eq!(row["rank"], 7);
    assert_eq!(row["manifest_id"], "07".repeat(16));
    assert_eq!(
        row["commit_hash"],
        "08".repeat(32),
        "generations must expose the signed-head digest, not the 07 replay digest"
    );
    assert_eq!(row["captured_at"], now);
    assert_eq!(row["state"], "quarantined");
    assert!(rows["next"].is_null());
}

#[test]
fn c1_generations_entry_dispositions_and_missing_metadata() {
    let (_h, t) = setup();
    t.seed(DEVICE, 7, 0, None, 0, true, false);
    t.fixture(json!({"action":"floors","device":DEVICE,"rank":7,"entries":vec![(ENTRY,0),(id16(21),1),(id16(22),2)]}));
    let path = format!("generations?device={}&rank=7", "01".repeat(16));
    let response = t
        .client
        .get_v2(t.account, &path, V2Credential::WorkerToken)
        .unwrap();
    let value = expect(&response, 200);
    assert_eq!(
        value["rows"],
        json!(vec![
            json!({"entry_pseudonym":"14".repeat(16),"disposition":0,"state":"retained"}),
            json!({"entry_pseudonym":"15".repeat(16),"disposition":1,"state":"retained"}),
            json!({"entry_pseudonym":"16".repeat(16),"disposition":2,"state":"retained"})
        ])
    );
    t.fixture(json!({"action":"forget_mirror","device":DEVICE,"rank":7}));
    let response = t
        .client
        .get_v2(t.account, &path, V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(expect(&response, 409)["code"], "generation_not_restorable");
}

#[test]
fn c1_transitions_write_one_generation_row_without_touching_sets() {
    let (_h, t) = setup();
    t.seed(DEVICE, 1, 0, None, 0, false, false);
    t.seed(DEVICE, 2, 0, None, 0, true, false);
    t.policy(1, None);
    t.fixture(json!({"action":"transition_guard"}));
    t.retain();
    assert_eq!(
        t.fixture(json!({"action":"transition_audit"})),
        json!([{"old":0,"new":1}])
    );
    t.offset(QUARANTINE_GRACE_MS + 1);
    t.arm();
    t.retain();
    assert_eq!(
        t.fixture(json!({"action":"transition_audit"})),
        json!([{"old":0,"new":1},{"old":1,"new":2}])
    );
    t.arm();
    t.retain();
    assert_eq!(
        t.fixture(json!({"action":"transition_audit"})),
        json!([{"old":0,"new":1},{"old":1,"new":2},{"old":2,"new":3}])
    );
    assert_eq!(
        t.inspect()["used_bytes"],
        42,
        "retention does not decrement quota"
    );
}

#[test]
fn c1_removal_requires_a_later_scan_without_events() {
    let (_h, t) = setup();
    t.seed(DEVICE, 1, 2, None, 0, false, false);
    t.fixture(json!({"action":"scan","watermark":0}));
    t.arm();
    t.retain();
    assert_eq!(t.state(DEVICE, 1), Some(3));
    expect(&t.run("GenerationRemoval"), 200);
    assert_eq!(
        t.state(DEVICE, 1),
        Some(3),
        "a completed scan before Removing cannot release its sets"
    );
    assert!(t.mirror(1));
    t.fixture(json!({"action":"scan","watermark":0}));
    expect(&t.run("GenerationRemoval"), 200);
    assert_eq!(t.state(DEVICE, 1), None);
}

#[test]
fn c1_retention_reads_all_metadata_pages() {
    let (_h, t) = setup();
    t.fixture(json!({"action":"metadata_pages","device":DEVICE}));
    t.policy(1, None);
    t.retain();
    assert_eq!(
        t.state(DEVICE, 1),
        Some(1),
        "the oldest generation is reached despite multiple metadata pages"
    );
    assert_eq!(
        t.state(DEVICE, 3),
        Some(0),
        "a protecting reservation counts even at the admission cap"
    );
    assert_eq!(t.state(DEVICE, 4), Some(1));
    assert_eq!(t.state(DEVICE, 257), Some(0));
}

#[test]
fn c1_generations_report_delete_blockers() {
    let (_h, t) = setup();
    t.enroll(DEVICE);
    let now = t.now();
    t.pause_at(now);
    t.seed(DEVICE, 1, 2, None, 0, false, true);
    t.seed(DEVICE, 2, 2, None, 0, false, false);
    t.seed(DEVICE, 3, 0, None, 0, false, false);
    t.seed(DEVICE, 4, 1, Some(now), 0, false, false);
    t.seed(DEVICE, 5, 0, None, 0, true, false);
    t.seed(DEVICE, 6, 3, Some(0), 0, false, false);
    t.fixture(json!({"action":"source","device":DEVICE,"rank":3,"open":true}));
    t.fixture(json!({"action":"floors","device":DEVICE,"rank":3,"entries":[[id16(22),0]]}));
    expect(&t.pin(50, 4, now + HOUR), 200);

    let list = || {
        let response = t
            .client
            .get_v2(t.account, "generations", V2Credential::WorkerToken)
            .unwrap();
        let value = expect(&response, 200);
        value["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| json!([row["rank"], row["state"], row.get("blocked").unwrap()]))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        list(),
        vec![
            json!([1, "retired", "holds_last_copy"]),
            json!([2, "retired", null]),
            json!([3, "retained", "in_use"]),
            json!([4, "quarantined", "in_use"]),
            json!([5, "retained", "newest"]),
            json!([6, "removing", "removing"]),
        ]
    );

    t.freeze_at(now + HOUR);
    assert_eq!(list()[3], json!([4, "quarantined", null]));

    t.fixture(json!({"action":"legacy_sources","device":DEVICE,"rank":3,"expires_at":now+DAY}));
    assert_eq!(
        list(),
        vec![
            json!([1, "retired", "in_use"]),
            json!([2, "retired", "in_use"]),
            json!([3, "retained", "in_use"]),
            json!([4, "quarantined", "in_use"]),
            json!([5, "retained", "newest"]),
            json!([6, "removing", "removing"]),
        ],
        "over-cap reservations block even ranks not named by any source"
    );

    t.sql("UPDATE v3_generations SET state=3,quarantined_at=0 WHERE rank=5");
    assert_eq!(list()[4], json!([5, "removing", "removing"]));
}

#[test]
fn c1_generations_floor_entries_remain_retained() {
    let (_h, t) = setup();
    for (rank, state, other) in [(1, 1, "quarantined"), (2, 2, "retired")] {
        t.seed(DEVICE, rank, state, Some(t.now()), 0, false, true);
        let path = format!("generations?device={}&rank={rank}", "01".repeat(16));
        let response = t
            .client
            .get_v2(t.account, &path, V2Credential::WorkerToken)
            .unwrap();
        let value = expect(&response, 200);
        assert_eq!(
            value["rows"][0]["state"], "retained",
            "a live floor entry stays restorable independently of generation state"
        );
        assert_eq!(value["rows"][1]["state"], other);
        t.fixture(json!({"action":"release","device":DEVICE,"rank":rank,"entry":ENTRY}));
        let response = t
            .client
            .get_v2(t.account, &path, V2Credential::WorkerToken)
            .unwrap();
        assert_eq!(
            expect(&response, 200)["rows"][0]["state"],
            other,
            "released entries follow generation state"
        );
    }
}

#[test]
fn c1_pin_wire_without_protocol_selector() {
    let (_h, t) = setup();
    let now = t.now();
    t.seed(DEVICE, 1, 0, None, 0, true, false);
    let send = |body: Value| {
        t.client
            .post_v2(t.account, "restore", &body, V2Credential::WorkerToken)
            .unwrap()
    };
    assert_eq!(
        expect(
            &send(
                json!({"operation":"pin_set","pin_id":id16(50),"device":DEVICE,"rank":1u64<<53,"expires_at":now+HOUR})
            ),
            400
        )["code"],
        "sql_integer_precision_overflow"
    );
    assert_eq!(
        expect(
            &send(
                json!({"operation":"pin_set","pin_id":id16(50),"device":DEVICE,"rank":1,"expires_at":now+DAY+HOUR})
            ),
            400
        )["code"],
        "pin_deadline_too_far"
    );
    expect(
        &send(
            json!({"operation":"pin_set","pin_id":id16(50),"device":DEVICE,"rank":1,"expires_at":now+HOUR}),
        ),
        200,
    );
    assert_eq!(
        t.inspect()["pins"][0]["scope"],
        json!(vec![id16(10), id16(11), id16(12), id16(13)])
    );
    expect(
        &send(json!({"operation":"pin_renew","pin_id":id16(50),"expires_at":now+2*HOUR})),
        200,
    );
    expect(
        &send(json!({"operation":"pin_release","pin_id":id16(50)})),
        200,
    );
    assert!(t.inspect()["pins"].as_array().unwrap().is_empty());
}

#[test]
fn c1_generations_query_rejects_imprecise_rank() {
    let (_h, t) = setup();
    t.seed(DEVICE, 1, 0, None, 0, true, false);
    let path = format!(
        "generations?device={}&rank=9007199254740992",
        "01".repeat(16)
    );
    let response = t
        .client
        .get_v2(t.account, &path, V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(
        expect(&response, 400)["code"],
        "sql_integer_precision_overflow"
    );
}

#[test]
fn c1_generation_metadata_is_bounded_and_survives_effects() {
    let (_h, t) = setup();
    let entries = (0u64..4096)
        .map(|n| {
            let mut id = [55; 16];
            id[8..].copy_from_slice(&n.to_be_bytes());
            (id, 1)
        })
        .collect::<Vec<_>>();
    for rank in [1, 2] {
        t.seed(DEVICE, rank, 0, None, 0, true, false);
        t.fixture(json!({"action":"floors","device":DEVICE,"rank":rank,"entries":entries}));
    }
    let before = t.fixture(json!({"action":"metadata_sizes","device":DEVICE}));
    assert!(
        before["floor_bytes"].as_u64().unwrap() <= 8,
        "device floors cannot accumulate per-generation metadata"
    );
    let generations = before["generations"].as_array().unwrap();
    assert_eq!(generations.len(), 2);
    for generation in generations {
        let bytes = generation["bytes"].as_u64().unwrap();
        assert!(
            bytes > 4096 * 17 && bytes < 80_000,
            "each generation has its own bounded metadata wrapper: {bytes}"
        );
    }
    for rank in [1, 2] {
        t.fixture(json!({"action":"rewrite_generation","device":DEVICE,"rank":rank}));
    }
    assert_eq!(
        t.fixture(json!({"action":"metadata_sizes","device":DEVICE})),
        before,
        "Generation effects must preserve commit metadata"
    );
    let path = format!("generations?device={}&rank=1", "01".repeat(16));
    let response = t
        .client
        .get_v2(t.account, &path, V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(expect(&response, 200)["rows"][0]["disposition"], 1);
}

#[test]
fn c1_commit_floor_handover_writes_no_old_chunks_or_rows() {
    let (_h, t) = setup();
    let counts = t.fixture(json!({"action":"commit_floor_counters","device":DEVICE,"old":4}));
    assert_eq!(
        counts["commit"]["chunk_writes"], 0,
        "floor handover cannot rewrite any old generation's set chunks"
    );
    assert_eq!(
        counts["commit"]["generation_writes"], 0,
        "floor handover leaves immutable generation rows alone"
    );
    assert_eq!(
        counts["commit"]["floor_writes"], 4,
        "one keyed write per handed-over entry"
    );
    assert_eq!(counts["commit"]["head_writes"], 1);
    assert_eq!(counts["commit"]["legacy_floor_writes"], 0);
    assert_eq!(
        counts["state_only"]["chunk_writes"], 0,
        "state-only Generation effects reuse existing chunks"
    );
    assert_eq!(counts["state_only"]["generation_writes"], 1);
    assert_eq!(counts["state_only"]["floor_writes"], 4);
    assert_eq!(counts["state_only"]["head_writes"], 1);
    assert_eq!(counts["state_only"]["legacy_floor_writes"], 0);
    assert_eq!(
        counts["identical"], counts["state_only"],
        "replaying an identical Generation effect writes nothing"
    );
}
