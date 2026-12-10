use super::{report, send, wire};
use crate::{expect, id16, setup_with_alarm_control, Test, CLOCK_BASE, DAY, DEVICE, ENTRY, HOUR};
use engram_core::cloud::v3::decide::SIGHTING_GRACE_MS;
use engram_worker_harness::{hex, V2Credential};
use serde_json::{json, Value};

const EXCLUSIVE: [u8; 4] = [1, 2, 10, 11];
const KEPT_MANIFEST: u8 = 3;
const SHARED: u8 = 12;

fn object_key(t: &Test, id: u8) -> String {
    format!("{}/{}", hex(&t.account), hex(&id16(id)))
}

fn seed_generations(t: &Test, now: u64) {
    let mut count = 0;
    for id in EXCLUSIVE.into_iter().chain([KEPT_MANIFEST, SHARED]) {
        t.sweep_fixture(json!({"action":"object","key":object_key(t, id),"bytes":[1]}));
        count += 1;
    }
    t.sql(format!(
        "UPDATE v2_registers SET used_bytes={count},claimed_bytes={count},claimed_objects={count}"
    ));

    for (rank, data) in [
        (1, vec![10, SHARED]),
        (2, vec![11, SHARED]),
        (3, vec![SHARED]),
    ] {
        let manifest = id16(rank);
        let data: Vec<_> = data.into_iter().map(id16).collect();
        let full: Vec<_> = std::iter::once(manifest)
            .chain(data.iter().copied())
            .collect();
        t.fixture(
            json!({"action":"seed","device":DEVICE,"rank":rank,"manifest":manifest,
            "full":full,"generation_section":[manifest],"sections":[(ENTRY,data)],
            "state":0,"published_at":now,"head":rank == KEPT_MANIFEST,"captured":[ENTRY]}),
        );
    }
}

fn assert_removing(t: &Test, scan: u64) {
    assert_eq!(
        t.query(
            "SELECT rank,state,quarantined_at FROM v3_generations WHERE rank < 3 ORDER BY rank"
        ),
        json!([
            {"rank":1,"state":3,"quarantined_at":scan},
            {"rank":2,"state":3,"quarantined_at":scan},
        ])
    );
}

fn assert_r2(t: &Test, exclusive_exists: bool) {
    for (id, exists) in EXCLUSIVE
        .map(|id| (id, exclusive_exists))
        .into_iter()
        .chain([(SHARED, true), (KEPT_MANIFEST, true)])
    {
        let observed = t.sweep_fixture(json!({"action":"head","key":object_key(t, id)}));
        assert_eq!(observed["exists"], exists, "R2 object {id}");
    }
}

fn sweep_state(t: &Test) -> Value {
    t.sweep_fixture(json!({"action":"inspect"}))
}

fn advance_sweep(t: &Test, mark: u64, reached: impl Fn(&Value) -> bool) {
    for _ in 0..16 {
        let snapshot = sweep_state(t);
        assert_eq!(snapshot["registers"][0]["halted"], 0);
        let progress = &snapshot["progress"];
        if progress["epoch"] == mark && reached(progress) {
            return;
        }
        expect(&t.alarm(), 200);
    }
    panic!("sweep at {mark} did not reach the expected phase");
}

enum ActTiming {
    BeforeMark,
    AfterMark,
}

#[test]
fn manual_alarm_setup_keeps_the_first_sweep_on_the_fixture_clock() {
    let (_h, t) = setup_with_alarm_control(true);
    let midnight = t.now().div_ceil(DAY) * DAY;
    t.freeze_at(midnight - CLOCK_BASE);
    // Deliver the genesis cleanup wake and its follow-up before advancing to
    // the fixture's day. These deliveries must honor the runtime alarm pause.
    for _ in 0..2 {
        expect(
            &t.client
                .post_v2(
                    t.account,
                    "test-usage",
                    &json!({"op":"account_alarm"}),
                    V2Credential::AccountJwt,
                )
                .unwrap(),
            200,
        );
    }
    t.pause_at(midnight);
    t.sweep_fixture(json!({"action":"init"}));
    assert_eq!(
        t.query("SELECT deadline FROM v2_tasks WHERE kind=110"),
        json!([{"deadline": midnight + 11 * HOUR}]),
        "genesis must not seed a sweep ten days before the fixture's first mark"
    );
}

#[test]
fn removing_rows_do_not_contribute_to_the_same_days_mark() {
    reclamation(ActTiming::BeforeMark);
}

#[test]
fn mark_taken_before_the_act_protects_objects_until_the_next_days_mark() {
    reclamation(ActTiming::AfterMark);
}

fn start_sweep(t: &Test, mark: u64) {
    t.freeze_at(mark);
    advance_sweep(t, mark, |p| p["phase"] == "Scan" && p["list_steps"] == 0);
}

fn finish_sweep(t: &Test, mark: u64, first_seen: Option<u64>) {
    advance_sweep(t, mark, |p| p["phase"] == "Scan" && p["listed_end"] == true);
    let sightings: Vec<_> = first_seen
        .into_iter()
        .flat_map(|at| EXCLUSIVE.map(|id| json!({"id":id16(id),"first_seen":at})))
        .collect();
    let stats = t.sweep_fixture(json!({"action":"stats"}));
    assert_eq!(stats["scan"], json!(sightings), "listing after mark {mark}");
    assert_eq!(stats["batches"], 0, "listing must precede the claim");

    let can_claim = first_seen.is_some_and(|at| mark - at >= SIGHTING_GRACE_MS);
    if can_claim {
        advance_sweep(t, mark, |p| p["phase"] == "Delete" && p["batches"] == 1);
        assert_eq!(
            t.query("SELECT state FROM v3_deletion_batches"),
            json!([{"state":0}]),
            "the claim must be durable before the R2 delete"
        );
        let stats = t.sweep_fixture(json!({"action":"stats"}));
        assert_eq!(stats["members"], EXCLUSIVE.len());
        assert_r2(t, true);
    }

    t.run_maintenance_through(mark);
    let sweep = sweep_state(t);
    assert_eq!(sweep["progress"]["finished"], true);
    assert_eq!(sweep["progress"]["batches"], u8::from(can_claim));
    assert_eq!(sweep["registers"][0]["halted"], 0);
    assert_r2(t, !can_claim);
}

fn reclamation(timing: ActTiming) {
    let (_h, t) = setup_with_alarm_control(true);
    let midnight = t.now().div_ceil(DAY) * DAY;
    let mark = midnight + 11 * HOUR;
    t.freeze_at(midnight);
    t.sweep_fixture(json!({"action":"init"}));
    report(&t, &t.key, 1);
    seed_generations(&t, midnight);
    assert_r2(&t, true);
    t.arm();
    t.run_maintenance_through(mark - 1);
    let stamp = t.inspect()["scan"].as_u64().unwrap();
    let act = || {
        expect(&send(&t, &wire(&t, &[(1, id16(1)), (2, id16(2))])), 200);
        assert_removing(&t, stamp);
    };

    let first_seen = match timing {
        ActTiming::BeforeMark => {
            act();
            t.run_maintenance_through(mark - 1);
            assert_removing(&t, stamp);
            start_sweep(&t, mark);
            // The rows are still present at the mark: their state, not their
            // absence after the purge, must exclude their exclusive objects.
            assert_removing(&t, stamp);
            mark
        }
        ActTiming::AfterMark => {
            start_sweep(&t, mark);
            act();
            // The snapshot still includes the old generations even though the
            // act landed before the listing. Only tomorrow's mark can omit them.
            mark + DAY
        }
    };

    finish_sweep(&t, mark, (mark == first_seen).then_some(first_seen));
    assert!(t.inspect()["scan"].as_u64().unwrap() > stamp);
    assert_eq!(
        t.query("SELECT rank,state FROM v3_generations ORDER BY rank"),
        json!([{"rank":KEPT_MANIFEST,"state":0}]),
        "retention must purge both Removing rows after the scan completes"
    );

    // The first eligible second sighting is on the first daily mark at or
    // after the grace boundary. Earlier sightings must not enqueue a deletion.
    let claim_mark = first_seen + SIGHTING_GRACE_MS.div_ceil(DAY) * DAY;
    let mut next = mark + DAY;
    while next <= claim_mark {
        t.run_maintenance_through(next - 1);
        start_sweep(&t, next);
        finish_sweep(&t, next, Some(first_seen));
        next += DAY;
    }
}
