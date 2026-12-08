use ed25519_dalek::SigningKey;
use engram_core::{
    cloud::{sync::device_pseudonym, v3::lease_wire::DeviceLeaseReply},
    control::{record_hash, record_to_bytes, sign_record, RecordBody},
};
use engram_worker_harness::{
    runtime_or_skip, HttpResponse, V2Credential, WorkerClient, WorkerHarness,
};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

const ACCOUNT: [u8; 16] = [0xd1; 16];
const INSTANCE: &str = "11111111111111111111111111111111";
const OTHER: &str = "22222222222222222222222222222222";
const SESSION: &str = "33333333333333333333333333333333";

struct Fixture {
    _harness: WorkerHarness,
    first: WorkerClient,
    second: WorkerClient,
    device: SigningKey,
    second_device: SigningKey,
    head: [u8; 32],
    now: u64,
}

fn start() -> Option<Fixture> {
    let runtime = runtime_or_skip()?;
    let harness = WorkerHarness::start(runtime, &[]).unwrap();
    let device = SigningKey::from_bytes(&[0xd2; 32]);
    let second_device = SigningKey::from_bytes(&[0xd3; 32]);
    let first_id = device_pseudonym(&device.verifying_key().to_bytes());
    let second_id = device_pseudonym(&second_device.verifying_key().to_bytes());
    let record = sign_record(
        [0; 32],
        0,
        &device,
        RecordBody::Genesis {
            account_id: ACCOUNT,
            keyset_id: [1; 16],
            device_pseudonym: first_id,
            recovery_authority_pubkey: SigningKey::from_bytes(&[0xd4; 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: [2; 32],
            wrapper_locator: [3; 32],
            ts: 1,
        },
    );
    let head = record_hash(&record);
    let mut first = harness.client_for_account(ACCOUNT).unwrap();
    ok(first
        .post_v2(
            ACCOUNT,
            "lifecycle",
            &json!({
                "operation":"genesis_create", "account_generation":1,"quota_bytes":1_000_000,
                "control_head":head,"control_record":record_to_bytes(&record),"device":first_id
            }),
            V2Credential::AccountJwt,
        )
        .unwrap());
    first.mint_worker_token(ACCOUNT, &device, head, 1).unwrap();
    let add = sign_record(
        head,
        1,
        &device,
        RecordBody::RosterAdd {
            new_pubkey: second_device.verifying_key().to_bytes(),
            device_pseudonym: second_id,
            ts: 2,
        },
    );
    let new_head = record_hash(&add);
    ok(first
        .post_v2(
            ACCOUNT,
            "roster",
            &json!({
                "operation":"control_head_cas", "expected_head":head, "new_head":new_head,"seq":1,
                "record":record_to_bytes(&add),"devices":[first_id, second_id]
            }),
            V2Credential::WorkerToken,
        )
        .unwrap());
    first
        .mint_worker_token(ACCOUNT, &device, new_head, 1)
        .unwrap();
    let mut second = harness.client_for_account(ACCOUNT).unwrap();
    second
        .mint_worker_token(ACCOUNT, &second_device, new_head, 1)
        .unwrap();
    Some(Fixture {
        _harness: harness,
        first,
        second,
        device,
        second_device,
        head: new_head,
        now: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64,
    })
}

fn send(client: &WorkerClient, now: u64, body: Value) -> HttpResponse {
    client
        .post_v2_with_header(
            ACCOUNT,
            "session",
            &body,
            V2Credential::WorkerToken,
            "x-engram-test-now-ms",
            &now.to_string(),
        )
        .unwrap()
}

fn ok(response: HttpResponse) -> Value {
    assert_eq!(response.status, 200, "{}", response.text());
    response.json().unwrap()
}

fn refused(response: HttpResponse, code: &str) -> Value {
    assert_eq!(response.status, 409, "{}", response.text());
    let body = response.json().unwrap();
    assert_eq!(body["code"], code);
    body
}

fn acquire(client: &WorkerClient, now: u64, instance: &str) -> DeviceLeaseReply {
    serde_json::from_value(ok(send(
        client,
        now,
        json!({
            "operation":"v3.device_lease", "instance_id":instance
        }),
    )))
    .unwrap()
}

fn empty_head() -> Value {
    json!({"seq":0,"token_object_id":null,"token_digest":null,"header_hash":null})
}

fn bind(term: u64, instance: &str, gen: u64) -> Value {
    json!({"operation":"v3.container_bind","session_ref":SESSION,"term":term,
        "instance_id":instance,"expected_head":empty_head(),"expected_bind_gen":gen})
}

fn release(term: u64, instance: &str, gen: u64) -> Value {
    json!({"operation":"v3.container_release","session_ref":SESSION,"term":term,
        "instance_id":instance,"expected_seq":0,"expected_bind_gen":gen})
}

fn release_device(term: u64, instance: &str) -> Value {
    json!({"operation":"v3.device_lease_release","term":term,"instance_id":instance})
}

fn take(term: u64, instance: &str, gen: u64, force: bool) -> Value {
    json!({"operation":"v3.container_take","session_ref":SESSION,"term":term,
        "instance_id":instance,"expected_seq":0,"expected_bind_gen":gen,"force":force})
}

#[test]
fn v3_device_lease_other_instance_and_server_clock_terms() {
    let Some(f) = start() else {
        return;
    };
    let first = acquire(&f.first, f.now, INSTANCE);
    assert_eq!(first.term, 1);
    assert_eq!(first.expires_at, f.now + 300_000);
    assert_eq!(first.renewed_at, f.now);
    assert_eq!(first.previous_instance_id, None);
    let reply = refused(
        send(
            &f.first,
            f.now + 1,
            json!({
                "operation":"v3.device_lease","instance_id":OTHER
            }),
        ),
        "device_lease_other_instance",
    );
    assert_eq!(reply["instance_id"], INSTANCE);
    let same = acquire(&f.first, f.now + 10, INSTANCE);
    assert_eq!(same.term, 1);
    assert_eq!(same.expires_at, f.now + 300_010);
    let next = acquire(&f.first, f.now + 300_010, OTHER);
    assert_eq!(next.term, 2);
    assert_eq!(next.previous_instance_id.unwrap().0, [0x11; 16]);
    refused(
        send(&f.first, f.now + 300_011, bind(1, INSTANCE, 0)),
        "device_lease_not_active",
    );
}

#[test]
fn v3_device_lease_release_fences_old_instance_without_resetting_term() {
    let Some(f) = start() else {
        return;
    };
    let first = acquire(&f.first, f.now, INSTANCE);
    ok(send(
        &f.first,
        f.now + 1,
        release_device(first.term, INSTANCE),
    ));
    refused(
        send(
            &f.first,
            f.now,
            json!({"operation":"v3.device_lease_renew","term":first.term,"instance_id":INSTANCE}),
        ),
        "device_lease_not_active",
    );
    let restarted = acquire(&f.first, f.now + 1, OTHER);
    assert_eq!(restarted.term, first.term + 1);
    assert_eq!(restarted.previous_instance_id.unwrap().0, [0x11; 16]);
    for (term, instance) in [(first.term, OTHER), (restarted.term, INSTANCE)] {
        refused(
            send(&f.first, f.now + 2, release_device(term, instance)),
            "device_lease_not_active",
        );
    }
    ok(send(&f.first, f.now + 2, bind(restarted.term, OTHER, 0)));
}

#[test]
fn v3_device_lease_explicit_renew_and_fence_every_mutation() {
    let Some(f) = start() else {
        return;
    };
    acquire(&f.first, f.now, INSTANCE);
    let renew = json!({"operation":"v3.device_lease_renew","term":1,"instance_id":INSTANCE});
    let renewed: DeviceLeaseReply =
        serde_json::from_value(ok(send(&f.first, f.now + 1, renew.clone()))).unwrap();
    assert_eq!(renewed.renewed_at, f.now + 1);
    assert_eq!(renewed.expires_at, f.now + 300_001);
    for mut body in [
        renew.clone(),
        bind(1, INSTANCE, 0),
        release(1, INSTANCE, 0),
        take(1, INSTANCE, 0, true),
    ] {
        body["instance_id"] = OTHER.into();
        refused(
            send(&f.first, f.now + 2, body.clone()),
            "device_lease_not_active",
        );
        body["instance_id"] = INSTANCE.into();
        body["term"] = 0.into();
        refused(send(&f.first, f.now + 2, body), "device_lease_not_active");
    }
    for body in [
        renew,
        bind(1, INSTANCE, 0),
        release(1, INSTANCE, 0),
        take(1, INSTANCE, 0, true),
    ] {
        refused(
            send(&f.first, f.now + 300_001, body),
            "device_lease_not_active",
        );
    }
}

#[test]
fn v3_device_renewal_writes_one_row() {
    let Some(f) = start() else {
        return;
    };
    acquire(&f.first, f.now, INSTANCE);
    let renew = json!({"operation":"v3.device_lease_renew","term":1,"instance_id":INSTANCE});
    for offset in [1, 20_002] {
        let response = send(&f.first, f.now + offset, renew.clone());
        assert_eq!(response.row_counters().unwrap().rows_written, 1);
        ok(response);
    }
    ok(send(&f.first, f.now + 20_002, bind(1, INSTANCE, 0)));
    // Repeating the same bind leaves the container untouched, isolating the
    // opportunistic device renewal's one device-lease row write from binding writes.
    let response = send(&f.first, f.now + 140_003, bind(1, INSTANCE, 0));
    assert_eq!(response.row_counters().unwrap().rows_written, 1);
    ok(response);
}

#[test]
fn v3_container_bind_lost_reply_and_creation_preconditions() {
    let Some(f) = start() else {
        return;
    };
    acquire(&f.first, f.now, INSTANCE);
    refused(send(&f.first, f.now, bind(1, INSTANCE, 1)), "head_conflict");
    let mut wrong = bind(1, INSTANCE, 0);
    wrong["expected_head"]["seq"] = 1.into();
    refused(send(&f.first, f.now, wrong.clone()), "head_conflict");
    let first = ok(send(&f.first, f.now, bind(1, INSTANCE, 0)));
    assert_eq!(first["ok"], "container_bound");
    assert_eq!(first["head"], empty_head());
    assert_eq!(first["bind_gen"], 1);
    assert_eq!(ok(send(&f.first, f.now, bind(1, INSTANCE, 0))), first);
    refused(send(&f.first, f.now, bind(1, INSTANCE, 1)), "taken_over");
    refused(send(&f.first, f.now, wrong), "head_conflict");
    acquire(&f.second, f.now, OTHER);
    refused(send(&f.second, f.now, bind(1, OTHER, 0)), "taken_over");
}

#[test]
fn v3_container_two_competing_first_creators() {
    let Some(f) = start() else {
        return;
    };
    acquire(&f.first, f.now, INSTANCE);
    acquire(&f.second, f.now, OTHER);
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(|| send(&f.first, f.now, bind(1, INSTANCE, 0)));
        let b = scope.spawn(|| send(&f.second, f.now, bind(1, OTHER, 0)));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert!(
        matches!((a.status, b.status), (200, 409) | (409, 200)),
        "{} / {}",
        a.text(),
        b.text()
    );
    if a.status == 200 {
        refused(b, "taken_over");
    } else {
        refused(a, "taken_over");
    }
}

#[test]
fn v3_container_delayed_release_cannot_release_newer_bind() {
    let Some(f) = start() else {
        return;
    };
    acquire(&f.first, f.now, INSTANCE);
    ok(send(&f.first, f.now, bind(1, INSTANCE, 0)));
    let delayed = release(1, INSTANCE, 1);
    assert_eq!(ok(send(&f.first, f.now, delayed.clone()))["bind_gen"], 2);
    assert_eq!(
        ok(send(&f.first, f.now, bind(1, INSTANCE, 2)))["bind_gen"],
        3
    );
    refused(send(&f.first, f.now, delayed), "taken_over");
    acquire(&f.second, f.now, OTHER);
    refused(
        send(&f.second, f.now, take(1, OTHER, 3, false)),
        "taken_over",
    );
    let mut wrong_seq = release(1, INSTANCE, 3);
    wrong_seq["expected_seq"] = 1.into();
    refused(send(&f.first, f.now, wrong_seq), "head_conflict");
    assert_eq!(
        ok(send(&f.first, f.now, release(1, INSTANCE, 3)))["bind_gen"],
        4
    );
    assert_eq!(
        ok(send(&f.second, f.now, take(1, OTHER, 4, false)))["bind_gen"],
        5
    );
    // Binding ownership is checked before the stale expected sequence.
    let mut foreign = release(1, INSTANCE, 5);
    foreign["expected_seq"] = 9.into();
    refused(send(&f.first, f.now, foreign), "taken_over");
}

#[test]
fn v3_container_takeover_after_lease_expiry_and_rebind_after_lapse() {
    let Some(f) = start() else {
        return;
    };
    acquire(&f.first, f.now, INSTANCE);
    ok(send(&f.first, f.now, bind(1, INSTANCE, 0)));
    acquire(&f.second, f.now + 60_000, OTHER);
    for offset in [60_000, 299_999] {
        refused(
            send(&f.second, f.now + offset, take(1, OTHER, 1, false)),
            "taken_over",
        );
    }
    let mut wrong_gen = take(1, OTHER, 0, false);
    refused(
        send(&f.second, f.now + 300_000, wrong_gen.clone()),
        "taken_over",
    );
    wrong_gen["expected_bind_gen"] = 1.into();
    wrong_gen["expected_seq"] = 1.into();
    refused(send(&f.second, f.now + 300_000, wrong_gen), "head_conflict");
    assert_eq!(
        ok(send(&f.second, f.now + 300_000, take(1, OTHER, 1, false)))["bind_gen"],
        2
    );
    let next = acquire(&f.first, f.now + 300_001, INSTANCE);
    assert_eq!(next.term, 2);
    refused(
        send(&f.first, f.now + 300_001, bind(2, INSTANCE, 1)),
        "taken_over",
    );
    let second_next = acquire(&f.second, f.now + 600_000, OTHER);
    assert_eq!(second_next.term, 2);
    assert_eq!(
        ok(send(&f.second, f.now + 600_000, bind(2, OTHER, 2)))["bind_gen"],
        3
    );
}

#[test]
fn v3_session_request_renews_only_after_two_minutes_and_keeps_binding() {
    let Some(f) = start() else {
        return;
    };
    acquire(&f.first, f.now, INSTANCE);
    ok(send(&f.first, f.now + 120_000, bind(1, INSTANCE, 0)));
    acquire(&f.second, f.now + 300_000, OTHER);
    // At exactly two minutes the bind did not renew.
    ok(send(&f.second, f.now + 300_000, take(1, OTHER, 1, false)));
    acquire(&f.first, f.now + 300_000, INSTANCE);
    ok(send(&f.first, f.now + 300_000, take(2, INSTANCE, 2, true)));
    ok(send(&f.first, f.now + 420_001, bind(2, INSTANCE, 2)));
    acquire(&f.second, f.now + 600_000, OTHER);
    refused(
        send(&f.second, f.now + 600_000, take(2, OTHER, 3, false)),
        "taken_over",
    );
    ok(send(&f.second, f.now + 720_001, take(2, OTHER, 3, false)));
}

#[test]
fn v3_release_and_take_also_renew_current_device_lease() {
    let Some(f) = start() else {
        return;
    };
    acquire(&f.first, f.now, INSTANCE);
    ok(send(&f.first, f.now, bind(1, INSTANCE, 0)));
    ok(send(&f.first, f.now + 120_001, release(1, INSTANCE, 1)));
    assert_eq!(acquire(&f.first, f.now + 300_000, INSTANCE).term, 1);
    acquire(&f.second, f.now + 300_000, OTHER);
    ok(send(&f.second, f.now + 420_001, take(1, OTHER, 2, false)));
    assert_eq!(acquire(&f.second, f.now + 600_000, OTHER).term, 1);
}

#[test]
fn v3_forced_take_from_enrolled_device_preserves_head_and_fences_old_holder() {
    let Some(f) = start() else {
        return;
    };
    acquire(&f.first, f.now, INSTANCE);
    acquire(&f.second, f.now, OTHER);
    ok(send(&f.first, f.now, bind(1, INSTANCE, 0)));
    refused(
        send(&f.second, f.now, take(1, OTHER, 1, false)),
        "taken_over",
    );
    let taken = ok(send(&f.second, f.now, take(1, OTHER, 1, true)));
    assert_eq!(taken["head"], empty_head());
    assert_eq!(taken["bind_gen"], 2);
    refused(send(&f.first, f.now, release(1, INSTANCE, 1)), "taken_over");
    refused(send(&f.first, f.now, bind(1, INSTANCE, 0)), "taken_over");
}

#[test]
fn v3_revoked_device_cannot_force_take_or_use_any_lease_mutation() {
    let Some(f) = start() else {
        return;
    };
    acquire(&f.first, f.now, INSTANCE);
    acquire(&f.second, f.now, OTHER);
    ok(send(&f.second, f.now, bind(1, OTHER, 0)));
    let revoke = sign_record(
        f.head,
        2,
        &f.second_device,
        RecordBody::RosterRevoke {
            revoked_pubkey: f.device.verifying_key().to_bytes(),
            reason_class: 0,
            ts: 3,
        },
    );
    let second_id = device_pseudonym(&f.second_device.verifying_key().to_bytes());
    ok(f.second.post_v2(ACCOUNT, "roster", &json!({
        "operation":"control_head_cas", "expected_head":f.head,"new_head":record_hash(&revoke),
        "seq":2,"record":record_to_bytes(&revoke),"devices":[second_id]
    }), V2Credential::WorkerToken).unwrap());
    for body in [
        json!({"operation":"v3.device_lease","instance_id":INSTANCE}),
        json!({"operation":"v3.device_lease_renew","term":1,"instance_id":INSTANCE}),
        release_device(1, INSTANCE),
        bind(1, INSTANCE, 0),
        release(1, INSTANCE, 1),
        take(1, INSTANCE, 1, true),
    ] {
        let response = send(&f.first, f.now, body);
        assert_eq!(response.status, 403, "{}", response.text());
        assert_eq!(response.json().unwrap()["code"], "device_not_enrolled");
    }
}
