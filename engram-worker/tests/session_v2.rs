use engram_worker_harness as real_worker;

use ed25519_dalek::SigningKey;
use real_worker::{runtime_availability, RuntimeAvailability, V2Credential, WorkerHarness};

fn hex16(value: [u8; 16]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn start() -> Option<(WorkerHarness, [u8; 16], SigningKey, [u8; 32])> {
    let RuntimeAvailability::Available(wrangler) = runtime_availability() else {
        return None;
    };
    let harness = WorkerHarness::start(wrangler, &[]).unwrap();
    let account = [0x81; 16];
    let device = SigningKey::from_bytes(&[0x82; 32]);
    let control_record = b"v2-session-genesis".to_vec();
    let control_head = *blake3::hash(&control_record).as_bytes();
    let client = harness.client_for_account(account).unwrap();
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let created = client
        .post_v2(
            account,
            "lifecycle",
            &serde_json::json!({
                "operation": "genesis_create",
                "account_generation": 1,
                "quota_bytes": 10,
                "control_head": control_head,
                "control_record": control_record,
                "device": pseudonym,
            }),
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(created.status, 200, "{}", created.text());
    Some((harness, account, device, control_head))
}

#[test]
fn session_claim_write_is_observed_by_state_and_account_jwt_is_refused() {
    let Some((harness, account, device, control_head)) = start() else {
        return;
    };
    let object_id = [0x91u8; 16];
    let wire_b3 = [0x92u8; 32];
    let session_ref = [0x93u8; 16];
    let claim = serde_json::json!({
        "operation": "session_claim_batch",
        "claim": {
            "object_id": object_id,
            "object_type": engram_core::envelope::ObjectType::Token as u8,
            "state": "Claimed",
            "wire_len": 4,
            "wire_b3": wire_b3,
            "upload_seq": 0,
            "refcount": 0,
            "unreferenced_since": null,
            "session_provenance": {
                "session_ref": session_ref,
                "claim_seq": 1,
                "first_seq": 0,
                "last_seq": 0,
                "account_generation": 1,
                "key_epoch": 0
            },
            "claim_expiry": 2_000_000_000_000u64
        }
    });
    let account_client = harness.client_for_account(account).unwrap();
    let denied = account_client
        .post_v2(account, "session", &claim, V2Credential::AccountJwt)
        .unwrap();
    assert_eq!(denied.status, 403);

    let mut worker = harness.client_for_account(account).unwrap();
    worker
        .mint_worker_token(account, &device, control_head, 1)
        .unwrap();
    let admitted = worker
        .post_v2(account, "session", &claim, V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(admitted.status, 200, "{}", admitted.text());
    let state = account_client.state(account).unwrap().json().unwrap();
    assert_eq!(state["used_bytes"], 4);
}

#[test]
fn two_session_claims_compete_in_one_account_quota_transaction() {
    let Some((harness, account, device, control_head)) = start() else {
        return;
    };
    let mut client = harness.client_for_account(account).unwrap();
    client
        .mint_worker_token(account, &device, control_head, 1)
        .unwrap();
    let claim = |session: u8, object: u8| {
        let object_id = [object; 16];
        let wire_b3 = [object; 32];
        let session_ref = [session; 16];
        serde_json::json!({
            "operation": "session_claim_batch",
            "claim": {
                "object_id": object_id,
                "object_type": engram_core::envelope::ObjectType::Token as u8,
                "state": "Claimed",
                "wire_len": 6,
                "wire_b3": wire_b3,
                "upload_seq": 0,
                "refcount": 0,
                "unreferenced_since": null,
                "session_provenance": {
                    "session_ref": session_ref,
                    "claim_seq": 1,
                    "first_seq": 0,
                    "last_seq": 0,
                    "account_generation": 1,
                    "key_epoch": 0
                },
                "claim_expiry": 2_000_000_000_000u64
            }
        })
    };
    let first = client
        .post_v2(account, "session", &claim(1, 11), V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(first.status, 200, "{}", first.text());
    let second = client
        .post_v2(account, "session", &claim(2, 12), V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(second.status, 409, "{}", second.text());
    let state = client.state(account).unwrap().json().unwrap();
    assert_eq!(state["used_bytes"], 6);
}

#[test]
fn repeat_acquire_is_idempotent_and_lost_response_retry_converges() {
    let Some((harness, account, device, control_head)) = start() else {
        return;
    };
    let mut client = harness.client_for_account(account).unwrap();
    client
        .mint_worker_token(account, &device, control_head, 1)
        .unwrap();
    let request = serde_json::json!({
        "operation": "lease_acquire",
        "session_ref": vec![0xA1u8; 16],
        "acquire_id": vec![0xA2u8; 16],
        "holder": vec![0xA3u8; 16],
        "expires_at": 2_000_000_000_000u64,
        "force": false,
    });

    let first = client
        .post_v2(account, "session", &request, V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(first.status, 200, "{}", first.text());
    let first_status: serde_json::Value = first.json().unwrap();
    assert_eq!(first_status["term"], 1);
    // Discarding the first response models a transport cut after the session DO
    // committed. The retry presents the same acquire id and must observe one term.
    let retry = client
        .post_v2(account, "session", &request, V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(retry.status, 200, "{}", retry.text());
    let retry_status: serde_json::Value = retry.json().unwrap();
    assert_eq!(retry_status["term"], 1);
    assert_eq!(retry_status["currentAcquireId"], hex16([0xA2u8; 16]));
}

#[test]
fn force_acquire_retires_old_term_and_old_holder_renew_is_refused_by_name() {
    let Some((harness, account, device, control_head)) = start() else {
        return;
    };
    let mut client = harness.client_for_account(account).unwrap();
    client
        .mint_worker_token(account, &device, control_head, 1)
        .unwrap();
    let session_ref = [0xB1u8; 16];
    let first = serde_json::json!({
        "operation": "lease_acquire",
        "session_ref": session_ref,
        "acquire_id": vec![0xB2u8; 16],
        "holder": vec![0xB3u8; 16],
        "expires_at": 2_000_000_000_000u64,
        "force": false,
    });
    let acquired = client
        .post_v2(account, "session", &first, V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(acquired.status, 200, "{}", acquired.text());

    let takeover = serde_json::json!({
        "operation": "lease_acquire",
        "session_ref": session_ref,
        "acquire_id": vec![0xB4u8; 16],
        "holder": vec![0xB5u8; 16],
        "expires_at": 2_000_000_100_000u64,
        "force": true,
    });
    let taken = client
        .post_v2(account, "session", &takeover, V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(taken.status, 200, "{}", taken.text());
    let taken_status: serde_json::Value = taken.json().unwrap();
    assert_eq!(taken_status["term"], 2);
    assert_eq!(taken_status["holder"], hex16([0xB5u8; 16]));

    let old_renew = serde_json::json!({
        "operation": "lease_renew",
        "session_ref": session_ref,
        "holder": vec![0xB3u8; 16],
        "term": 1,
        "expires_at": 2_000_000_200_000u64,
    });
    let refused = client
        .post_v2(account, "session", &old_renew, V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(refused.status, 409);
    assert!(
        refused.text().contains("lease_mismatch"),
        "{}",
        refused.text()
    );
}
