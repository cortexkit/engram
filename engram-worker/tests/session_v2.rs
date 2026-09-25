use engram_worker_harness as real_worker;

use ed25519_dalek::SigningKey;
use real_worker::{runtime_availability, RuntimeAvailability, V2Credential, WorkerHarness};

fn hex16(value: [u8; 16]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn start_with_quota(quota_bytes: u64) -> Option<(WorkerHarness, [u8; 16], SigningKey, [u8; 32])> {
    let RuntimeAvailability::Available(wrangler) = runtime_availability() else {
        return None;
    };
    let harness = WorkerHarness::start(wrangler, &[]).unwrap();
    let account = [0x81; 16];
    let device = SigningKey::from_bytes(&[0x82; 32]);
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let control_record = engram_core::control::sign_record(
        [0; 32],
        0,
        &device,
        engram_core::control::RecordBody::Genesis {
            account_id: account,
            keyset_id: [0x83; 16],
            device_pseudonym: pseudonym,
            recovery_authority_pubkey: [0x84; 32],
            bmk_commitment: [0x85; 32],
            wrapper_locator: [0x86; 32],
            ts: 1,
        },
    );
    let control_head = engram_core::control::record_hash(&control_record);
    let control_record = engram_core::control::record_to_bytes(&control_record);
    let client = harness.client_for_account(account).unwrap();
    let created = client
        .post_v2(
            account,
            "lifecycle",
            &serde_json::json!({
                "operation": "genesis_create",
                "account_generation": 1,
                "quota_bytes": quota_bytes,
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

fn start() -> Option<(WorkerHarness, [u8; 16], SigningKey, [u8; 32])> {
    start_with_quota(10)
}

#[test]
fn session_claim_write_is_observed_by_state_and_account_jwt_is_refused() {
    let Some((mut harness, account, device, control_head)) = start_with_quota(1_000_000) else {
        return;
    };
    let object_id = [0x91u8; 16];
    let wire = engram_core::envelope::seal(
        &[0x90; 32],
        &engram_core::envelope::ObjectContext {
            account_id: account,
            keyset_id: [0x91; 16],
            key_epoch: 0,
            object_type: engram_core::envelope::ObjectType::Token,
            object_id,
            encoding: engram_core::envelope::Encoding::Raw,
        },
        &[0x92; 24],
        b"session-token",
    )
    .unwrap();
    let wire_b3 = *blake3::hash(&wire).as_bytes();
    let session_ref = [0x93u8; 16];
    let claim = serde_json::json!({
        "operation": "session_claim_batch",
        "claim": {
            "object_id": object_id,
            "object_type": engram_core::envelope::ObjectType::Token as u8,
            "state": "Claimed",
            "wire_len": wire.len(),
            "wire_b3": wire_b3,
            "upload_seq": 0,
            "refcount": 0,
            "unreferenced_since": 0,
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
    let admitted_json = admitted.json().unwrap();
    let receipt: engram_core::client_ops::ClaimReceipt =
        serde_json::from_value(admitted_json["claim_receipt"].clone()).unwrap();
    assert_eq!(
        receipt.domain,
        engram_core::client_ops::ReceiptDomain::Session
    );
    assert!(
        receipt.verify(&blake3::derive_key("engram/v2/receipt-key", &[0xD9; 32])),
        "session receipt MAC must verify"
    );
    let claims = vec![engram_core::client_ops::PublishClaim {
        object_id,
        object_type: engram_core::envelope::ObjectType::Token as u8,
        wire_len: wire.len() as u64,
        wire_b3,
    }];
    let put = worker
        .put_object_with_domain(
            &hex16(object_id),
            &wire,
            Some((&receipt, &claims)),
            Some("session"),
        )
        .unwrap();
    assert_eq!(put.status, 200, "{}", put.text());
    let cross_domain = worker
        .put_object_with_domain(
            &hex16(object_id),
            &wire,
            Some((&receipt, &claims)),
            Some("publish"),
        )
        .unwrap();
    assert_eq!(cross_domain.status, 403);
    assert_eq!(
        cross_domain.json().unwrap()["code"],
        "claim_receipt_domain_mismatch"
    );
    let device_pseudonym =
        engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let attested = worker
        .post_v2(
            account,
            "session",
            &serde_json::json!({
                "operation": "session_roots_attest",
                "session_ref": session_ref,
                "device": device_pseudonym,
                "roots": [object_id],
            }),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(attested.status, 200, "{}", attested.text());
    let protected = worker
        .post_v2(
            account,
            "reclamation",
            &serde_json::json!({
                "operation": "delete_claim",
                "object_id": object_id,
                "now_ms": 2_000_000_000_001u64,
            }),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(protected.status, 409, "{}", protected.text());
    assert_eq!(protected.json().unwrap()["code"], "session_root_protected");

    let replacement_id = [0x94u8; 16];
    let replacement_wire = engram_core::envelope::seal(
        &[0x90; 32],
        &engram_core::envelope::ObjectContext {
            account_id: account,
            keyset_id: [0x91; 16],
            key_epoch: 0,
            object_type: engram_core::envelope::ObjectType::Token,
            object_id: replacement_id,
            encoding: engram_core::envelope::Encoding::Raw,
        },
        &[0x95; 24],
        b"replacement-session-token",
    )
    .unwrap();
    let replacement_claim = serde_json::json!({
        "operation": "session_claim_batch",
        "claim": {
            "object_id": replacement_id,
            "object_type": engram_core::envelope::ObjectType::Token as u8,
            "state": "Claimed",
            "wire_len": replacement_wire.len(),
            "wire_b3": *blake3::hash(&replacement_wire).as_bytes(),
            "upload_seq": 0,
            "refcount": 0,
            "unreferenced_since": 0,
            "session_provenance": {
                "session_ref": session_ref,
                "claim_seq": 2,
                "first_seq": 1,
                "last_seq": 1,
                "account_generation": 1,
                "key_epoch": 0
            },
            "claim_expiry": 2_000_000_000_000u64
        }
    });
    let replacement = worker
        .post_v2(
            account,
            "session",
            &replacement_claim,
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(replacement.status, 200, "{}", replacement.text());
    let replacement_receipt: engram_core::client_ops::ClaimReceipt =
        serde_json::from_value(replacement.json().unwrap()["claim_receipt"].clone()).unwrap();
    let replacement_claims = vec![engram_core::client_ops::PublishClaim {
        object_id: replacement_id,
        object_type: engram_core::envelope::ObjectType::Token as u8,
        wire_len: replacement_wire.len() as u64,
        wire_b3: *blake3::hash(&replacement_wire).as_bytes(),
    }];
    let uploaded = worker
        .put_object_with_domain(
            &hex16(replacement_id),
            &replacement_wire,
            Some((&replacement_receipt, &replacement_claims)),
            Some("session"),
        )
        .unwrap();
    assert_eq!(uploaded.status, 200, "{}", uploaded.text());
    let replaced = worker
        .post_v2(
            account,
            "session",
            &serde_json::json!({
                "operation": "session_roots_attest",
                "session_ref": session_ref,
                "device": device_pseudonym,
                "roots": [replacement_id],
            }),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(replaced.status, 200, "{}", replaced.text());
    // The replaced object becomes claimable once its session claim expires.
    // The route decides on the Durable Object's clock (a caller-supplied
    // `now_ms` is ignored), so move the account's stored times past that
    // expiry instead: 2_000_000_000_000 is about seven years ahead.
    harness
        .age_account_clock(account, 8 * 365 * 24 * 60 * 60 * 1000)
        .unwrap();
    let released = worker
        .post_v2(
            account,
            "reclamation",
            &serde_json::json!({
                "operation": "delete_claim",
                "object_id": object_id,
                "now_ms": 2_000_000_000_001u64,
            }),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(released.status, 200, "{}", released.text());

    // The claim is executed by the account's alarm: once the replaced object
    // leaves R2, only the replacement's bytes stay charged.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    loop {
        let state = account_client.state(account).unwrap().json().unwrap();
        if state["used_bytes"] == replacement_wire.len() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "used_bytes never settled to the replacement alone: {state}"
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    assert_eq!(
        worker.get_object(&hex16(object_id)).unwrap().status,
        404,
        "the released session object left R2"
    );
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
    let Some((mut harness, account, device, control_head)) = start() else {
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
    if first.status != 200 {
        harness.stop_worker();
        panic!("{}\n{}", first.text(), harness.logs());
    }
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
    assert_eq!(
        acquired.status,
        200,
        "{}\n{}",
        acquired.text(),
        harness.logs()
    );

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

#[test]
fn an_attestation_over_the_root_cap_is_refused_before_any_root_is_looked_up() {
    let Some((harness, account, device, control_head)) = start() else {
        return;
    };
    let mut client = harness.client_for_account(account).unwrap();
    client
        .mint_worker_token(account, &device, control_head, 1)
        .unwrap();
    // None of these objects exist. Were the cap checked only after the roots
    // were looked up, the refusal would name the first missing object
    // instead of the cap.
    let roots: Vec<[u8; 16]> = (0..=engram_core::cloud::token::MAX_PROTECTED_UNION as u128)
        .map(|index| index.to_be_bytes())
        .collect();
    let session_ref = [0xC1u8; 16];
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let refused = client
        .post_v2(
            account,
            "session",
            &serde_json::json!({
                "operation": "session_roots_attest",
                "session_ref": session_ref,
                "device": pseudonym,
                "roots": roots,
            }),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(refused.status, 409, "{}", refused.text());
    assert_eq!(
        refused.json().unwrap()["code"],
        "session_attest_roots_cap_exceeded"
    );
}
