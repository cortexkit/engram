//! A computer that was taken off the account never backs up again, so nothing
//! newer would ever release its last backup. `DEVICE` is on no roster here
//! unless a test enrolls it.

use super::{rank_refusal, refused, report, send, wire};
use crate::{expect, id16, setup, Test, CLOCK_BASE, DAY, DEVICE, ENTRY, HOUR};
use engram_core::cloud::v3::decide::QUARANTINE_GRACE_MS;
use engram_worker_harness::{hex, V2Credential};
use serde_json::{json, Value};

/// An entry whose floor is still in the one-row form older Workers wrote.
const OLD_FORM_ENTRY: [u8; 16] = [30; 16];

fn listed(t: &Test) -> Value {
    let page = t
        .client
        .get_v2(t.account, "generations", V2Credential::WorkerToken)
        .unwrap();
    expect(&page, 200)["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| json!([row["rank"], row["state"], row["blocked"]]))
        .collect()
}

fn holds(t: &Test) -> [Value; 2] {
    [
        t.query("SELECT hex(head) AS head,length(floors) AS floors FROM v3_floors"),
        t.query("SELECT hex(entry) AS entry,rank,released FROM v3_entry_floors ORDER BY entry"),
    ]
}

/// Rank 1 is an old backup that holds one entry's last copy. Rank 2 is the
/// newest backup and holds two, one of them recorded in the older form.
fn seed(t: &Test, now: u64) {
    report(t, &t.key, 1);
    t.seed(DEVICE, 1, 0, None, now, false, true);
    t.seed(DEVICE, 2, 0, None, now, true, false);
    t.fixture(json!({"action":"floors","device":DEVICE,"rank":2,"entries":[[id16(21),0]]}));
    let mut floors = 1u32.to_le_bytes().to_vec();
    floors.extend(1u32.to_le_bytes());
    floors.extend(OLD_FORM_ENTRY);
    floors.extend(2u64.to_le_bytes());
    floors.extend(0u64.to_le_bytes());
    t.sql(format!("UPDATE v3_floors SET floors=x'{}'", hex(&floors)));
}

#[test]
fn a_removed_computers_newest_backup_goes_with_its_head_and_last_copies() {
    let (_h, t) = setup();
    let now = t.now();
    t.pause_at(now);
    seed(&t, now);
    assert_eq!(
        listed(&t),
        json!([[1, "retained", null], [2, "retained", null]]),
        "neither the newest backup nor a last copy blocks"
    );

    let newest = wire(&t, &[(2, id16(2))]);
    expect(&t.pin(60, 2, now + HOUR), 200);
    assert_eq!(listed(&t)[1], json!([2, "retained", "in_use"]));
    refused(
        &t,
        &newest,
        "restore_point_in_use",
        json!({"ranks":[rank_refusal(2, "in_use")]}),
    );
    t.release(60);

    // The head and the floors go in the transaction that takes in the act.
    let before = holds(&t);
    t.sql(
        "CREATE TRIGGER refuse_control_append BEFORE INSERT ON v2_control_chain \
         WHEN NEW.seq=1 BEGIN SELECT RAISE(ABORT,'test append failure'); END",
    );
    expect(&send(&t, &newest), 500);
    assert_eq!(holds(&t), before);
    assert_eq!(t.state(DEVICE, 2), Some(0));
    t.sql("DROP TRIGGER refuse_control_append");

    expect(&send(&t, &newest), 200);
    assert_eq!(t.state(DEVICE, 2), Some(3));
    assert_eq!(
        holds(&t),
        [
            json!([{"head":"","floors":0}]),
            json!([
                {"entry":hex(&ENTRY).to_uppercase(),"rank":1,"released":0},
                {"entry":hex(&id16(21)).to_uppercase(),"rank":2,"released":2},
                {"entry":hex(&OLD_FORM_ENTRY).to_uppercase(),"rank":2,"released":2},
            ]),
        ],
        "only what the named backup held is let go"
    );

    t.fixture(json!({"action":"scan","watermark":1000}));
    expect(&t.run("GenerationRemoval"), 200);
    assert_eq!(t.state(DEVICE, 2), None, "nothing holds the row any more");
    t.retain();
    assert_eq!(
        listed(&t),
        json!([[1, "retained", null]]),
        "an older backup that was not named stays"
    );
}

#[test]
fn deleting_an_older_backup_leaves_what_the_newest_one_holds() {
    let (_h, t) = setup();
    let now = t.now();
    t.pause_at(now);
    seed(&t, now);
    let [newest, _] = holds(&t);
    expect(&send(&t, &wire(&t, &[(1, id16(1))])), 200);
    assert_eq!(
        holds(&t),
        [
            newest,
            json!([
                {"entry":hex(&ENTRY).to_uppercase(),"rank":1,"released":1},
                {"entry":hex(&id16(21)).to_uppercase(),"rank":2,"released":0},
            ]),
        ]
    );
    assert_eq!(t.state(DEVICE, 2), Some(0));
}

#[test]
fn a_computer_on_the_roster_when_the_act_lands_is_protected() {
    let (_h, t) = setup();
    let now = t.now();
    t.pause_at(now);
    seed(&t, now);
    // Signed while the computer was off the roster, as a daemon with an old
    // view of the account would do.
    let record = wire(&t, &[(1, id16(1)), (2, id16(2))]);
    t.enroll(DEVICE);
    let before = holds(&t);
    refused(
        &t,
        &record,
        "restore_point_is_newest",
        json!({"ranks":[rank_refusal(1, "holds_last_copy"), rank_refusal(2, "newest")]}),
    );
    assert_eq!(holds(&t), before);
    assert_eq!(
        listed(&t),
        json!([
            [1, "retained", "holds_last_copy"],
            [2, "retained", "newest"]
        ])
    );
}

#[test]
fn being_off_the_roster_alone_never_lets_the_last_backup_go() {
    let (_h, t) = setup();
    let now = t.now();
    report(&t, &t.key, 1);
    // The head has a newer sibling, so that the keep count alone would let it
    // go and only the head rule protects it. Rank 1 is held by its last copy.
    t.seed(DEVICE, 1, 2, None, now, false, true);
    t.seed(DEVICE, 2, 0, None, now, true, false);
    t.seed(DEVICE, 3, 0, None, now, false, false);
    t.policy(1, None);
    for days in [0, QUARANTINE_GRACE_MS / DAY + 1, 40, 80] {
        t.pause_at(CLOCK_BASE + now + days * DAY);
        t.arm();
        t.retain();
        t.fixture(json!({"action":"scan","watermark":1000}));
        expect(&t.run("GenerationRemoval"), 200);
    }
    assert_eq!(t.state(DEVICE, 1), Some(2));
    assert_eq!(t.state(DEVICE, 2), Some(0));
}
