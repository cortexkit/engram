//! Which recovery copies an account keeps, and what an upload to a full
//! account may cost.

use super::*;

const NAMED: [u8; 32] = [0xf0; 32];

/// A recovery copy in the first format, sealed for `epoch`.
fn copy(epoch: u32) -> Vec<u8> {
    let mut wire = wrapper_wire(96);
    wire[4] = 1;
    wire[5..9].copy_from_slice(&epoch.to_le_bytes());
    wire
}

fn upload(acct: &Acct, locator: [u8; 32], wire: &[u8], epoch: u64) {
    let response = wrapper_put_at(acct, locator, wire, epoch);
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());
}

fn refused(response: Response, code: &str) {
    let status = response.status();
    let text = response.text().unwrap();
    assert_eq!(status, 409, "{text}");
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap()["code"],
        code,
        "{text}"
    );
}

fn append(acct: &Acct, record: &control::ControlRecord) -> Response {
    acct.post_json(
        "roster",
        &json!({
            "operation": "control_head_cas", "expected_head": record.parent,
            "new_head": control::record_hash(record), "seq": record.seq,
            "record": control::record_to_bytes(record), "devices": [acct.device],
        }),
    )
}

/// An account whose rotation to key epoch 1 names `NAMED`, with 63 more copies
/// signed for epoch 2. `sealed_for` says which epoch the frame of each gives.
fn full_account(harness: &WorkerHarness, id: u8, sealed_for: impl Fn(u8) -> Vec<u8>) -> Acct {
    let mut acct = open(harness, [id; 16], [0x5a; 32]);
    let named = copy(1);
    upload(&acct, NAMED, &named, 1);
    let rotate = wrapper_rotate(&acct, acct.head, 1, 1, NAMED, &named);
    append_wrapper_rotation(&mut acct, &rotate);
    for index in 1..=63 {
        upload(&acct, [index; 32], &sealed_for(index), 2);
    }
    acct
}

fn reads(acct: &Acct) -> u64 {
    let response = acct.post_json("test-usage", &json!({"op":"counts"}));
    serde_json::from_str::<Value>(&response.text().unwrap()).unwrap()["r2_class_b_ops"]
        .as_u64()
        .unwrap()
}

#[test]
fn a_rotation_lands_only_with_its_stored_copy() {
    let Some(runtime) = runtime_or_skip() else {
        return;
    };
    let mut harness = WorkerHarness::start(runtime, &[]).unwrap();
    let mut acct = open(&harness, [0xa1; 16], [0x5a; 32]);
    let wire = copy(1);
    let missing = wrapper_rotate(&acct, acct.head, 1, 1, NAMED, &wire);
    refused(append(&acct, &missing), "wrapper_missing");
    let other = [0xf1; 32];
    upload(&acct, other, &copy(7), 1);
    let different = wrapper_rotate(&acct, acct.head, 1, 1, other, &wire);
    refused(append(&acct, &different), "wrapper_hash_mismatch");
    assert_eq!(wrapper_get(&acct, other).status(), 200, "nothing changed");

    // The same record lands once its copy is there.
    upload(&acct, NAMED, &wire, 1);
    append_wrapper_rotation(&mut acct, &missing);
    assert_eq!(wrapper_get(&acct, NAMED).bytes().unwrap().as_ref(), wire);
    assert_eq!(wrapper_get(&acct, other).status(), 404);
    assert_eq!(wrapper_sql(&mut harness, &acct), (96, 96, 1, 0));
}

#[test]
fn a_full_account_makes_room_from_copies_of_past_epochs_with_few_reads() {
    let Some(runtime) = runtime_or_skip() else {
        return;
    };
    let mut harness = WorkerHarness::start(runtime, &[]).unwrap();
    let mut acct = full_account(&harness, 0xa2, |_| copy(0));
    let before = reads(&acct);
    let next = [0xf2; 32];
    let wire = copy(2);
    upload(&acct, next, &wire, 2);
    // Sixteen headers, and the check that the new copy isn't stored yet.
    assert_eq!(reads(&acct) - before, 17);
    assert_eq!(wrapper_get(&acct, NAMED).status(), 200);
    assert_eq!(
        wrapper_sql(&mut harness, &acct),
        (49 * 96, 49 * 96, 49, 0),
        "sixteen old copies made room for one"
    );
    let rotate = wrapper_rotate(&acct, acct.head, 2, 2, next, &wire);
    append_wrapper_rotation(&mut acct, &rotate);
    assert_eq!(wrapper_get(&acct, next).bytes().unwrap().as_ref(), wire);
    assert_eq!(wrapper_sql(&mut harness, &acct), (96, 96, 1, 0));
}

#[test]
fn a_full_account_gives_up_no_copy_for_the_next_epoch() {
    let Some(runtime) = runtime_or_skip() else {
        return;
    };
    let mut harness = WorkerHarness::start(runtime, &[]).unwrap();
    // One copy is for a renewal at the current epoch that never landed.
    let last = 63;
    let acct = full_account(&harness, 0xa3, |index| {
        copy(if index == last { 1 } else { 2 })
    });
    let wire = copy(2);
    let attempt = |locator| {
        let before = reads(&acct);
        let response = wrapper_put_at(&acct, locator, &wire, 2);
        let stored = response.status() == 200;
        if !stored {
            refused(response, "wrapper_count_limit");
        }
        (stored, reads(&acct) - before)
    };
    // The copy to give up is among 63, so four uploads always find it. The one
    // that does also checks that the new copy isn't stored yet.
    let mut headers = 0;
    let landed = (0..4).any(|_| {
        let (stored, spent) = attempt([0xf2; 32]);
        let read = spent - u64::from(stored);
        assert!(read <= 16, "{read} headers in one upload");
        headers += read;
        stored
    });
    assert!(landed, "after {headers} headers");
    // Nothing is left to give up. The new copy is one more header to read, and
    // none is read twice.
    for _ in 0..4 {
        let (stored, spent) = attempt([0xf3; 32]);
        assert!(!stored && spent <= 16, "{spent} headers in one upload");
        headers += spent;
    }
    assert_eq!(headers, 63 + 1);
    // Checked last, because downloads count as reads too.
    assert_eq!(wrapper_get(&acct, [last; 32]).status(), 404);
    for index in 1..last {
        assert_eq!(wrapper_get(&acct, [index; 32]).status(), 200, "{index}");
    }
    assert_eq!(wrapper_sql(&mut harness, &acct).2, 64);
}

#[test]
fn an_upload_in_flight_while_a_rotation_lands_does_not_come_back() {
    let Some(runtime) = runtime_or_skip() else {
        return;
    };
    let mut harness = WorkerHarness::start(runtime, &[]).unwrap();
    let mut acct = open(&harness, [0xa4; 16], [0x5a; 32]);
    let wire = copy(1);
    upload(&acct, NAMED, &wire, 1);
    let rotate = wrapper_rotate(&acct, acct.head, 1, 1, NAMED, &wire);
    let pause = |armed: Option<bool>| {
        let reply = acct.post_json(
            "test-usage",
            &json!({"op":"purge_pause", "stage":"wrapper_commit", "armed":armed}),
        );
        serde_json::from_str::<Value>(&reply.text().unwrap()).unwrap()["entered"] == true
    };
    pause(Some(true));
    let late = [0xf4; 32];
    std::thread::scope(|scope| {
        let uploading = scope.spawn(|| wrapper_put_at(&acct, late, &copy(1), 1).status());
        while !pause(None) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let rotating = scope.spawn(|| append(&acct, &rotate).status());
        std::thread::sleep(Duration::from_millis(300));
        assert!(!rotating.is_finished(), "the rotation waits its turn");
        pause(Some(false));
        assert_eq!(uploading.join().unwrap(), 200);
        assert_eq!(rotating.join().unwrap(), 200);
    });
    acct.head = control::record_hash(&rotate);
    acct.client
        .mint_worker_token(acct.id, &acct.key, acct.head, 0)
        .unwrap();
    assert_eq!(wrapper_get(&acct, late).status(), 404);
    refused(
        wrapper_put_at(&acct, late, &copy(1), 1),
        "wrapper_epoch_mismatch",
    );
    assert_eq!(wrapper_sql(&mut harness, &acct), (96, 96, 1, 0));
}
