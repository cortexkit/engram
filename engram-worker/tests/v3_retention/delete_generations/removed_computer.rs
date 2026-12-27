//! A computer that was taken off the account never backs up again, so nothing
//! newer would ever release its last backup. `DEVICE` is on no roster here
//! unless a test enrolls it.

use super::{append_roster, rank_refusal, refused, report, send, wire};
use crate::{expect, id16, setup, Test, CLOCK_BASE, DAY, DEVICE, ENTRY, HOUR};
use ed25519_dalek::SigningKey;
use engram_core::{
    cloud::{sync::device_pseudonym, v3::decide::QUARANTINE_GRACE_MS},
    control::{self, LifecycleAct, RecordBody},
};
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
        json!([
            [1, "retained", "holds_last_copy"],
            [2, "retained", "holds_last_copy"]
        ]),
        "the newest backup is held by its last copies, not for being the newest"
    );

    let all = wire(&t, &[(1, id16(1)), (2, id16(2))]);
    expect(&t.pin(60, 2, now + HOUR), 200);
    assert_eq!(listed(&t)[1], json!([2, "retained", "in_use"]));
    refused(
        &t,
        &all,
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
    expect(&send(&t, &all), 500);
    assert_eq!(holds(&t), before);
    assert_eq!(t.state(DEVICE, 2), Some(0));
    t.sql("DROP TRIGGER refuse_control_append");

    expect(&send(&t, &all), 200);
    assert_eq!(t.state(DEVICE, 1), Some(3));
    assert_eq!(t.state(DEVICE, 2), Some(3));
    assert_eq!(
        holds(&t),
        [
            json!([{"head":"","floors":0}]),
            json!([
                {"entry":hex(&ENTRY).to_uppercase(),"rank":1,"released":1},
                {"entry":hex(&id16(21)).to_uppercase(),"rank":2,"released":2},
                {"entry":hex(&OLD_FORM_ENTRY).to_uppercase(),"rank":2,"released":2},
            ]),
        ],
    );

    t.fixture(json!({"action":"scan","watermark":1000}));
    expect(&t.run("GenerationRemoval"), 200);
    assert_eq!(listed(&t), json!([]), "nothing holds the rows any more");
}

/// Somebody who deletes the old backups of a sold laptop keeps what only one of
/// them still has, whatever they delete first and however often retention runs
/// in between. What is left then goes with one deletion.
#[test]
fn a_last_copy_goes_only_with_every_backup_of_a_removed_computer() {
    let (_h, t) = setup();
    let now = t.now();
    t.pause_at(now);
    seed(&t, now);
    // A backup on each side of the oldest one with a last copy, with nothing
    // that isn't also in a newer one.
    t.seed(DEVICE, 3, 0, None, now, false, false);
    t.seed(DEVICE, 4, 2, None, now, false, false);
    let held = |rank| rank_refusal(rank, "holds_last_copy");
    let before = holds(&t);
    for (ranks, reasons) in [
        (vec![1], json!([held(1)])),
        (vec![2], json!([held(2)])),
        (vec![1, 2], json!([held(1), held(2)])),
        (vec![3, 1, 4], json!([held(1)])),
        (vec![1, 2, 3], json!([held(1), held(2)])),
    ] {
        let named: Vec<_> = ranks.iter().map(|&r| (r, id16(r as u8))).collect();
        refused(
            &t,
            &wire(&t, &named),
            "restore_point_holds_last_copy",
            json!({ "ranks": reasons }),
        );
    }
    assert_eq!(holds(&t), before);

    let mut t = t;
    let act = |t: &mut Test, named: &[(u64, [u8; 16])]| {
        let record = wire(t, named);
        expect(&send(t, &record), 200);
        t.head = control::record_hash(&control::record_from_bytes(&record).unwrap());
        t.seq += 1;
    };
    act(&mut t, &[(3, id16(3))]);
    // The unprotected backup that is left goes by retention.
    t.retain();
    let left = json!([
        [1, "retained", "holds_last_copy"],
        [2, "retained", "holds_last_copy"],
        [3, "removing", "removing"],
        [4, "removing", "removing"]
    ]);
    assert_eq!(listed(&t), left);
    refused(
        &t,
        &wire(&t, &[(1, id16(1))]),
        "restore_point_holds_last_copy",
        json!({"ranks":[held(1)]}),
    );
    act(&mut t, &[(1, id16(1)), (2, id16(2))]);
    t.fixture(json!({"action":"scan","watermark":1000}));
    expect(&t.run("GenerationRemoval"), 200);
    assert_eq!(listed(&t), json!([]));
}

#[test]
fn the_only_backup_of_a_removed_computer_is_listed_as_deletable() {
    let (_h, t) = setup();
    let now = t.now();
    t.pause_at(now);
    report(&t, &t.key, 1);
    t.seed(DEVICE, 1, 3, Some(0), now, false, false);
    t.seed(DEVICE, 2, 0, None, now, true, true);
    assert_eq!(
        listed(&t),
        json!([[1, "removing", "removing"], [2, "retained", null]]),
        "a backup that is being removed doesn't count"
    );
    expect(&send(&t, &wire(&t, &[(2, id16(2))])), 200);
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

/// Whose backup it is has to be readable for as long as a person can restore or
/// delete it.
#[test]
fn the_name_of_a_removed_computer_goes_with_its_last_backup() {
    let (_h, mut t) = setup();
    let now = t.now();
    t.pause_at(now);
    let own = device_pseudonym(t.key.verifying_key().as_bytes());
    let keys = [44, 45].map(|seed| {
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
    });
    let [laptop, spare] = keys.map(|key| device_pseudonym(&key));
    let mut listed = vec![own];
    for (key, id) in keys.into_iter().zip([laptop, spare]) {
        listed.push(id);
        append_roster(
            &mut t,
            RecordBody::RosterAdd {
                new_pubkey: key,
                device_pseudonym: id,
                ts: 2,
            },
            &listed,
        );
    }
    t.sweep_fixture(json!({"action":"init"}));
    t.sql("INSERT INTO v3_device_names SELECT device,0,device,1 FROM v2_roster");
    let names = |t: &Test| -> Vec<String> {
        let reply = t
            .client
            .get_v2(t.account, "roster", V2Credential::WorkerToken)
            .unwrap();
        let mut names: Vec<_> = expect(&reply, 200)["names"]
            .as_array()
            .unwrap()
            .iter()
            .map(|name| name["device"].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        names
    };
    let sorted = |ids: &[[u8; 16]]| {
        let mut ids: Vec<_> = ids.iter().map(|id| hex(id)).collect();
        ids.sort();
        ids
    };
    assert_eq!(names(&t), sorted(&[own, laptop, spare]));
    for (rank, head) in [(1, false), (2, true)] {
        t.seed(laptop, rank, 0, None, now, head, false);
    }

    for (key, left) in keys.into_iter().zip([vec![own, spare], vec![own]]) {
        append_roster(
            &mut t,
            RecordBody::RosterRevoke {
                revoked_pubkey: key,
                reason_class: 1,
                ts: 3,
            },
            &left,
        );
    }
    assert_eq!(names(&t), sorted(&[own, laptop]), "the spare had no backup");

    report(&t, &t.key, 1);
    for (rank, left) in [(1, vec![own, laptop]), (2, vec![own])] {
        let record = control::sign_record(
            t.head,
            t.seq + 1,
            &t.key,
            RecordBody::Lifecycle(LifecycleAct::DeleteGenerations {
                device: laptop,
                ranks: vec![(rank, id16(rank as u8))],
            }),
        );
        expect(&send(&t, &control::record_to_bytes(&record)), 200);
        t.head = control::record_hash(&record);
        t.seq += 1;
        assert_eq!(
            names(&t),
            sorted(&[own, laptop]),
            "backup {rank} is still being removed"
        );
        t.fixture(json!({"action":"scan","watermark":1000}));
        expect(&t.run("GenerationRemoval"), 200);
        assert_eq!(t.state(laptop, rank), None);
        assert_eq!(names(&t), sorted(&left), "after backup {rank}");
    }
}
