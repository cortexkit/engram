use super::*;
use engram_core::control::LifecycleAct;
use engram_worker_harness::HttpResponse;

const MAX: u64 = 100_000_000_000;
const JWT: V2Credential = V2Credential::AccountJwt;
const DEVICE: V2Credential = V2Credential::WorkerToken;

fn worker() -> WorkerHarness {
    WorkerHarness::start(
        runtime::runtime_or_skip().expect("quota test requires workerd"),
        &[],
    )
    .unwrap()
}

fn genesis(client: &WorkerClient, id: [u8; 16], quota: u64) -> HttpResponse {
    let key = SigningKey::from_bytes(&DEVICE_SEED);
    let device = engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes());
    let record = control::sign_record(
        [0; 32],
        0,
        &key,
        RecordBody::Genesis {
            account_id: id,
            keyset_id: [43; 16],
            device_pseudonym: device,
            recovery_authority_pubkey: SigningKey::from_bytes(&[44; 32]).verifying_key().to_bytes(),
            bmk_commitment: [45; 32],
            wrapper_locator: [46; 32],
            ts: 1,
        },
    );
    client.post_v2(id, "lifecycle", &json!({
        "operation":"genesis_create", "account_generation":0, "quota_bytes":quota,
        "control_head":control::record_hash(&record), "control_record":control::record_to_bytes(&record),
        "device":device,
    }), JWT).unwrap()
}

fn body(response: HttpResponse, status: u16) -> Value {
    assert_eq!(response.status, status, "{}", response.text());
    serde_json::from_slice(&response.body).unwrap()
}

fn refused(response: HttpResponse, limit: u64, requested: u64) {
    assert_eq!(
        body(response, 409),
        json!({
            "code":"quota_above_account_limit", "detail":{"maxQuotaBytes":limit,"quotaBytes":requested},
        })
    );
}

fn state(client: &WorkerClient, id: [u8; 16]) -> Value {
    body(client.get_v2(id, "state", JWT).unwrap(), 200)
}

fn chain(client: &WorkerClient, id: [u8; 16]) -> Vec<u8> {
    let response = client.get_v2(id, "chain?from=0", JWT).unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    response.body
}

fn unsigned_set(a: &Account, quota: u64) -> HttpResponse {
    a.client
        .post_v2(
            a.id,
            "lifecycle",
            &json!({"operation":"quota_set","quota_bytes":quota}),
            JWT,
        )
        .unwrap()
}

fn sign(a: &Account, seq: u64, act: LifecycleAct) -> (Vec<u8>, [u8; 32]) {
    let key = SigningKey::from_bytes(&DEVICE_SEED);
    let record = control::sign_record(a.head, seq, &key, RecordBody::Lifecycle(act));
    (
        control::record_to_bytes(&record),
        control::record_hash(&record),
    )
}

fn signed(a: &Account, wire: &[u8]) -> HttpResponse {
    a.client
        .post_v2(
            a.id,
            "lifecycle",
            &json!({"operation":"signed_act","record":wire}),
            DEVICE,
        )
        .unwrap()
}

fn remint(a: &mut Account) {
    a.client = a.h.client_for_account(a.id).unwrap();
    a.client
        .mint_worker_token(a.id, &SigningKey::from_bytes(&DEVICE_SEED), a.head, 0)
        .unwrap();
}

#[test]
fn genesis_refuses_before_creating_the_account() {
    let h = worker();
    let client = h.client_for_account(ACCOUNT_ID).unwrap();
    refused(genesis(&client, ACCOUNT_ID, MAX + 1), MAX, MAX + 1);
    let missing = client.get_v2(ACCOUNT_ID, "chain?from=0", JWT).unwrap();
    assert_eq!(missing.status, 404, "{}", missing.text());
    body(genesis(&client, ACCOUNT_ID, MAX), 200);
    assert!(!chain(&client, ACCOUNT_ID).is_empty());
    let state = state(&client, ACCOUNT_ID);
    assert_eq!(state["quota_bytes"], MAX);
    assert_eq!(state["max_quota_bytes"], MAX);
}

#[test]
fn released_state_readers_accept_the_additional_maximum() {
    let a = Account::new();
    let response = a.client.get_v2(a.id, "state", DEVICE).unwrap();
    assert_eq!(response.status, 200, "{}", response.text());

    // The released daemons decode /state as a Value and read these two
    // integers by name; they have no closed struct for the top-level object.
    let legacy_usage = |bytes: &[u8]| -> Option<(u64, u64)> {
        let state: Value = serde_json::from_slice(bytes).ok()?;
        Some((
            state["used_bytes"].as_u64()?,
            state["quota_bytes"].as_u64()?,
        ))
    };
    assert_eq!(legacy_usage(&response.body), Some((0, 1_000_000)));
    assert_eq!(body(response, 200)["max_quota_bytes"], MAX);
}

#[test]
fn unsigned_set_refuses_before_changing_quota() {
    let a = Account::new();
    let before = state(&a.client, a.id);
    let history = chain(&a.client, a.id);
    refused(unsigned_set(&a, MAX + 1), MAX, MAX + 1);
    let after = state(&a.client, a.id);
    assert_eq!(after["quota_bytes"], before["quota_bytes"]);
    assert_eq!(after["control_head"], before["control_head"]);
    assert_eq!(chain(&a.client, a.id), history);
    body(unsigned_set(&a, MAX), 200);
    assert_eq!(state(&a.client, a.id)["quota_bytes"], MAX);
}

#[test]
fn signed_raise_refuses_before_appending() {
    let a = Account::new();
    let before = state(&a.client, a.id);
    let history = chain(&a.client, a.id);
    let (too_high, _) = sign(
        &a,
        1,
        LifecycleAct::QuotaRaise {
            quota_bytes: MAX + 1,
        },
    );
    refused(signed(&a, &too_high), MAX, MAX + 1);
    let after = state(&a.client, a.id);
    assert_eq!(after["quota_bytes"], before["quota_bytes"]);
    assert_eq!(after["control_head"], before["control_head"]);
    assert_eq!(chain(&a.client, a.id), history);
    let (valid, _) = sign(&a, 1, LifecycleAct::QuotaRaise { quota_bytes: MAX });
    body(signed(&a, &valid), 200);
    assert_eq!(state(&a.client, a.id)["quota_bytes"], MAX);
}

#[test]
fn overrides_are_exact_per_account_and_only_valid_entries_count() {
    let mut h = worker();
    let listed = ACCOUNT_ID;
    let smaller = [151; 16];
    let malformed = [152; 16];
    let prefix = [153; 16];
    let listed_id = engram_core::ulid::encode(listed);
    let smaller_id = engram_core::ulid::encode(smaller);
    let malformed_id = engram_core::ulid::encode(malformed);
    let prefix_id = engram_core::ulid::encode(prefix);
    let list = format!(
        "bad {listed_id}:210000000000 {listed_id}:200000000000 {listed_id}:220000000000 \
         {smaller_id}:500000000 {malformed_id}:nonnumeric {malformed_id}:18446744073709551616 \
         {}:200000000000 {prefix_id}0:200000000000",
        &prefix_id[..25],
    );
    h.restart_with_account_limits(Some(list)).unwrap();

    let client = h.client_for_account(listed).unwrap();
    refused(
        genesis(&client, listed, 200_000_000_001),
        200_000_000_000,
        200_000_000_001,
    );
    body(genesis(&client, listed, 200_000_000_000), 200);
    assert_eq!(
        state(&client, listed)["max_quota_bytes"],
        200_000_000_000u64
    );

    let client = h.client_for_account(smaller).unwrap();
    refused(genesis(&client, smaller, 0), 500_000_000, 0);
    refused(
        genesis(&client, smaller, 500_000_001),
        500_000_000,
        500_000_001,
    );
    body(genesis(&client, smaller, 500_000_000), 200);
    assert_eq!(state(&client, smaller)["max_quota_bytes"], 500_000_000);

    for id in [malformed, prefix] {
        let client = h.client_for_account(id).unwrap();
        refused(genesis(&client, id, MAX + 1), MAX, MAX + 1);
        body(genesis(&client, id, MAX), 200);
        assert_eq!(state(&client, id)["max_quota_bytes"], MAX);
    }
}

#[test]
fn existing_quota_above_max_survives_repeat_lower_replay_and_upload() {
    const OLD: u64 = 140_000_000_000;
    const LOWER: u64 = 120_000_000_000;
    let mut h = worker();
    h.restart_with_account_limits(Some(format!(
        "{}:200000000000",
        engram_core::ulid::encode(ACCOUNT_ID)
    )))
    .unwrap();
    let mut a = Account::with_harness(h);
    let (old_raise, head) = sign(&a, 1, LifecycleAct::QuotaRaise { quota_bytes: OLD });
    body(signed(&a, &old_raise), 200);
    a.head = head;
    a.h.restart_with_account_limits(None).unwrap();
    remint(&mut a);
    let after_deploy = state(&a.client, a.id);
    assert_eq!(after_deploy["quota_bytes"], OLD);
    assert_eq!(after_deploy["max_quota_bytes"], MAX);

    body(unsigned_set(&a, OLD), 200);
    let (keep, head) = sign(&a, 2, LifecycleAct::QuotaRaise { quota_bytes: OLD });
    body(signed(&a, &keep), 200);
    a.head = head;
    let (lower, head) = sign(&a, 3, LifecycleAct::QuotaLower { quota_bytes: LOWER });
    body(signed(&a, &lower), 200);
    a.head = head;
    remint(&mut a);
    let history = chain(&a.client, a.id);
    // The old record is already committed, even though requesting its quota
    // as a new raise now would fail and its head is no longer current.
    let replay = body(signed(&a, &old_raise), 200);
    assert_eq!(replay["applied"], true);
    assert_eq!(chain(&a.client, a.id), history);
    assert_eq!(state(&a.client, a.id)["quota_bytes"], LOWER);
    refused(unsigned_set(&a, OLD), MAX, OLD);

    // Claim and upload within the stored quota, but reserve more than the
    // maximum for new quotas so using the maximum for admission fails here.
    success(a.publish(Request::Reserve {
        pub_id: Hex([1; 16]),
        bytes: MAX + 1,
        expires_at: a.at + 60_000,
        sources: vec![],
    }));
    let object = a.object(1);
    let header = a.claim(1, &object.0);
    let stored = a.put(&object, &header);
    let staged = a.stage(&object.0, &header, stored);
    success(a.commit(&staged));
}
