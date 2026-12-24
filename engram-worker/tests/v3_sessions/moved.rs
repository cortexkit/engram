//! A container whose conversation moved to another computer: who may say so,
//! what ends it, and that nobody else notices.
use super::*;

const SECOND: [u8; 16] = [0x55; 16];

impl Fixture {
    fn container(&self) -> Value {
        ok(self.send(
            json!({"operation":"v3.container_read","session_ref":hex(&SESSION),
            "with_moved":true}),
        ))["container"]
            .clone()
    }
    fn moved(&self) -> Value {
        self.container()["moved"].clone()
    }
    fn give_away(&self, term: u64, seq: u64, gen: u64) -> Value {
        json!({"operation":"v3.container_release","session_ref":hex(&SESSION),"term":term,
            "instance_id":hex(&INSTANCE),"expected_seq":seq,"expected_bind_gen":gen,"moved":true})
    }
    fn release(&self, gen: u64) -> Value {
        let mut request = self.give_away(1, 0, gen);
        request.as_object_mut().unwrap().remove("moved");
        request
    }
    fn second_lease(&self) {
        ok(self.send_with(
            &self.second,
            self.now,
            json!({"operation":"v3.device_lease","instance_id":hex(&SECOND)}),
        ));
    }
    fn take(&self, now: u64, gen: u64) -> HttpResponse {
        self.send_with(
            &self.second,
            now,
            json!({"operation":"v3.container_take","session_ref":hex(&SESSION),"term":1,
                "instance_id":hex(&SECOND),"expected_seq":0,"expected_bind_gen":gen,"force":false}),
        )
    }
}

#[test]
fn a_moved_container_says_so_only_to_those_who_ask_until_somebody_holds_it() {
    let f = Fixture::new();
    f.setup();
    assert_eq!(f.moved(), false);
    let before = f.read();
    assert!(before["container"].get("moved").is_none());

    let released = f.send(f.give_away(1, 0, 1));
    assert_eq!(
        ok(released),
        json!({"ok":"container_released","bind_gen":2,
        "head":{"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}})
    );
    assert_eq!(f.moved(), true);
    // Daemons that never asked refuse a reply with a member they don't know.
    let after = f.read();
    assert_eq!(
        after["container"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        before["container"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>()
    );
    assert_eq!(after["container"]["released"], true);

    // A repeated request, with the generation from before the first one.
    let again = f.send(f.give_away(1, 0, 1));
    assert_eq!(again.row_counters().unwrap().rows_written, 0);
    assert_eq!(ok(again)["bind_gen"], 2);

    f.second_lease();
    ok(f.take(f.now, 2));
    assert_eq!(f.moved(), false, "a take ends it");
}

#[test]
fn the_last_holder_can_mark_a_container_that_it_no_longer_holds() {
    let f = Fixture::new();
    f.setup();
    // Released because it was idle, long before the move.
    ok(f.send(f.release(1)));
    assert_eq!(f.moved(), false);
    refused(f.send(f.release(2)), "taken_over");
    ok(f.send(f.give_away(1, 0, 2)));
    assert_eq!(f.moved(), true);

    // The conversation came back, and this computer binds it again.
    let empty = json!({"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null});
    ok(f.send(
        json!({"operation":"v3.container_bind","session_ref":hex(&SESSION),"term":1,
        "instance_id":hex(&INSTANCE),"expected_head":empty,"expected_bind_gen":3}),
    ));
    assert_eq!(f.moved(), false, "a bind ends it");

    // The lease ended while the container was bound, and the next one has
    // another term.
    let later = f.now + 900_000;
    let lease = ok(f.send_with(
        &f.client,
        later,
        json!({"operation":"v3.device_lease","instance_id":hex(&INSTANCE)}),
    ));
    let term = lease["term"].as_u64().unwrap();
    assert!(term > 1);
    let mut plain = f.give_away(term, 0, 4);
    plain.as_object_mut().unwrap().remove("moved");
    refused(f.send_with(&f.client, later, plain), "taken_over");
    ok(f.send_with(&f.client, later, f.give_away(term, 0, 4)));
    let container = f.container();
    assert_eq!(container["moved"], true);
    assert_eq!(container["released"], true);
    assert_eq!(container["bind_gen"], 5);
}

#[test]
fn only_the_last_holder_can_mark_a_container_as_moved() {
    let f = Fixture::new();
    refused(f.send(f.give_away(1, 0, 1)), "device_lease_not_active");
    f.setup();
    f.second_lease();
    let mut foreign = f.give_away(1, 0, 1);
    foreign["instance_id"] = hex(&SECOND).into();
    refused(f.send_with(&f.second, f.now, foreign), "taken_over");
    refused(f.send(f.give_away(1, 1, 1)), "head_conflict");
    refused(f.send(f.give_away(1, 0, 2)), "taken_over");
    refused(f.send(f.give_away(2, 0, 1)), "device_lease_not_active");
    refused(
        f.send_with(&f.client, f.now + 900_000, f.give_away(1, 0, 1)),
        "device_lease_not_active",
    );
    let mut absent = f.give_away(1, 0, 1);
    absent["session_ref"] = hex(&[0x99; 16]).into();
    refused(f.send(absent), "container_not_bound");
    let receiver = device_pseudonym(
        &SigningKey::from_bytes(&[0xe4; 32])
            .verifying_key()
            .to_bytes(),
    );
    ok(f.send(f.request(Request::Handoff {
        receiver: Hex(receiver),
        cut_id: Hex([7; 16]),
        expected_seq: 0,
        expected_bind_gen: 1,
    })));
    refused(f.send(f.give_away(1, 0, 1)), "container_handed_off");
    assert_eq!(f.moved(), false);
}

/// The old computer marks the container while the new one is about to take it.
#[test]
fn a_mark_and_a_take_at_the_same_moment_are_settled_by_the_first_one() {
    // The new computer read the row before the mark, and takes it after.
    let f = Fixture::new();
    f.setup();
    f.second_lease();
    ok(f.send(f.release(1)));
    let read = f.read()["container"]["bind_gen"].as_u64().unwrap();
    ok(f.send(f.give_away(1, 0, read)));
    refused(f.take(f.now, read), "taken_over");
    let fresh = f.read()["container"]["bind_gen"].as_u64().unwrap();
    ok(f.take(f.now, fresh));
    assert_eq!(f.moved(), false);

    // The take comes first.
    let f = Fixture::new();
    f.setup();
    f.second_lease();
    ok(f.send(f.release(1)));
    ok(f.take(f.now, 2));
    let taken = f.container();
    for gen in [2, 3] {
        refused(f.send(f.give_away(1, 0, gen)), "taken_over");
    }
    assert_eq!(f.container(), taken);
    assert_eq!(taken["moved"], false);
}

/// The account's rows are from before the mark existed.
#[test]
fn an_existing_account_gets_the_mark_without_a_scan() {
    let mut f = Fixture::new();
    f.setup();
    f.harness
        .with_worker_stopped(|persist| {
            let (db, _) = engram_worker_harness::open_account_do(persist, ACCOUNT)?;
            db.execute_batch(
                "ALTER TABLE v3_containers DROP COLUMN moved;
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<500)
                 INSERT INTO v3_containers(session_ref,holder_device,holder_term,released,
                     bind_gen,token_seq,set_version,closure_digest,payload)
                 SELECT CAST(printf('%016d',i) AS BLOB),holder_device,holder_term,released,
                     bind_gen,token_seq,set_version,closure_digest,payload
                 FROM n CROSS JOIN v3_containers WHERE v3_containers.session_ref=x'33333333333333333333333333333333';",
            )
            .map_err(|error| error.to_string())
        })
        .unwrap();
    let head = f.head;
    for (client, key) in [(&mut f.client, [0xe3; 32]), (&mut f.second, [0xe4; 32])] {
        *client = f.harness.client_for_account(ACCOUNT).unwrap();
        client
            .mint_worker_token(ACCOUNT, &SigningKey::from_bytes(&key), head, 1)
            .unwrap();
    }
    let first = f.send(json!({"operation":"v3.container_read","session_ref":hex(&SESSION)}));
    let counters = first.row_counters().unwrap();
    assert!(
        counters.rows_read < 200 && counters.rows_written < 50,
        "the first request after the update reads {} and writes {} rows",
        counters.rows_read,
        counters.rows_written
    );
    assert!(ok(first)["container"].get("moved").is_none());
    assert_eq!(f.moved(), false);
    ok(f.send(f.give_away(1, 0, 1)));
    assert_eq!(f.moved(), true);
}
