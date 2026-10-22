use engram_worker_harness as real_worker;

use ed25519_dalek::SigningKey;
use real_worker::{V2Credential, WorkerHarness};

fn hex16(value: [u8; 16]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn start_with_quota(quota_bytes: u64) -> Option<(WorkerHarness, [u8; 16], SigningKey, [u8; 32])> {
    start_with_fixtures(quota_bytes, &[])
}

/// Start a Worker whose local R2 already holds `fixtures`. A fixture is
/// written without the custom metadata the edge sets at PUT, so it stands for
/// bytes that did not arrive through a verified PUT.
fn start_with_fixtures(
    quota_bytes: u64,
    fixtures: &[real_worker::R2Fixture],
) -> Option<(WorkerHarness, [u8; 16], SigningKey, [u8; 32])> {
    let wrangler = real_worker::runtime_or_skip()?;
    let harness = WorkerHarness::start(wrangler, fixtures).unwrap();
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
            recovery_authority_pubkey: SigningKey::from_bytes(&[0x84; 32])
                .verifying_key()
                .to_bytes(),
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
    let claim = session_claim_request(
        serde_json::json!({ "operation": "session_claim_batch", "claim": {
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
        "claim_expiry": now_ms() + 60 * 60 * 1000
    } }),
    );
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
                "operation": "session_roots_attest", "token_seq":0,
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
    let replacement_claim = session_claim_request(
        serde_json::json!({ "operation": "session_claim_batch", "claim": {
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
        "claim_expiry": now_ms() + 60 * 60 * 1000
    } }),
    );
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
                "operation": "session_roots_attest", "token_seq":0,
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
    // expiry instead; the claim expires within an hour, so years is ample.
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
fn session_claim_batch_cap_refuses_before_writing_any_claim() {
    let Some((harness, account, device, control_head)) = start_with_quota(1_000_000) else {
        return;
    };
    let mut client = harness.client_for_account(account).unwrap();
    client
        .mint_worker_token(account, &device, control_head, 1)
        .unwrap();
    let expiry = now_ms() + 60_000;
    // The protocol ceiling covers a maximum fold plan and its input tails.
    // Keep the boundary fixture explicit so a wrong production cap cannot
    // compute its own expected answer.
    let claims: Vec<_> = (0u32..521)
        .map(|index| {
            let mut object_id = [0xB1; 16];
            object_id[..4].copy_from_slice(&index.to_be_bytes());
            session_claim_request(serde_json::json!({"claim": {
                "object_id": object_id,
                "object_type": engram_core::envelope::ObjectType::Slab as u8,
                "state": "Claimed", "wire_len": 6, "wire_b3": ([0xB2; 32]),
                "upload_seq": index, "refcount": 0, "unreferenced_since": null,
                "claim_expiry": expiry,
                "session_provenance": {"session_ref": ([0xB3; 16]), "claim_seq": index + 1,
                    "first_seq": index, "last_seq": index, "account_generation": 1, "key_epoch": 0}
            }}))["claims"][0]
                .clone()
        })
        .collect();
    let response = client
        .post_v2(
            account,
            "session",
            &serde_json::json!({"operation":"session_claim_batch", "claims":claims}),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(
        response.status,
        400,
        "over-cap session claims must be refused before any writes: {}",
        response.text()
    );
    assert_eq!(
        response.json().unwrap()["code"],
        "session_claim_batch_size_invalid"
    );
    let state = client.state(account).unwrap().json().unwrap();
    assert_eq!(state["used_bytes"], 0, "over-cap batch cannot charge quota");
    let response = client
        .post_v2(
            account,
            "session",
            &serde_json::json!({"operation":"session_claim_batch", "claims":&claims[..520]}),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(
        response.status,
        200,
        "the cap itself must be admitted: {}",
        response.text()
    );
    assert_eq!(
        client.state(account).unwrap().json().unwrap()["used_bytes"],
        520 * 6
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
        session_claim_request(
            serde_json::json!({ "operation": "session_claim_batch", "claim": {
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
            "claim_expiry": now_ms() + 60 * 60 * 1000
        } }),
        )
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
        "holder": engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes()),
        "expires_at": now_ms() + 60_000,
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
    let first_holder =
        engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let second = SigningKey::from_bytes(&[0xB5; 32]);
    let second_holder =
        engram_core::cloud::sync::device_pseudonym(&second.verifying_key().to_bytes());
    let add = engram_core::control::sign_record(
        control_head,
        1,
        &device,
        engram_core::control::RecordBody::RosterAdd {
            new_pubkey: second.verifying_key().to_bytes(),
            device_pseudonym: second_holder,
            ts: 2,
        },
    );
    let head = engram_core::control::record_hash(&add);
    let added = client.post_v2(account, "roster", &serde_json::json!({
        "operation":"control_head_cas", "expected_head":control_head, "new_head":head, "seq":1,
        "record":engram_core::control::record_to_bytes(&add), "devices":[first_holder, second_holder],
    }), V2Credential::WorkerToken).unwrap();
    assert_eq!(added.status, 200, "{}", added.text());
    client.mint_worker_token(account, &device, head, 1).unwrap();
    let session_ref = [0xB1u8; 16];
    let first = serde_json::json!({
        "operation": "lease_acquire",
        "session_ref": session_ref,
        "acquire_id": vec![0xB2u8; 16],
        "holder": first_holder,
        "expires_at": now_ms() + 60_000,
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
        "holder": second_holder,
        "expires_at": now_ms() + 60_000,
        "force": true,
    });
    let mut takeover_client = harness.client_for_account(account).unwrap();
    takeover_client
        .mint_worker_token(account, &second, head, 1)
        .unwrap();
    let taken = takeover_client
        .post_v2(account, "session", &takeover, V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(taken.status, 200, "{}", taken.text());
    let taken_status: serde_json::Value = taken.json().unwrap();
    assert_eq!(taken_status["term"], 2);
    assert_eq!(taken_status["holder"], hex16(second_holder));

    let old_renew = serde_json::json!({
        "operation": "lease_renew",
        "session_ref": session_ref,
        "holder": first_holder,
        "term": 1,
        "expires_at": now_ms() + 60_000,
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
                "operation": "session_roots_attest", "token_seq":0,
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

/// A sealed session tail as the writer uploads it.
fn tail_wire(account: [u8; 16], object_id: [u8; 16], fill: u8) -> Vec<u8> {
    engram_core::envelope::seal(
        &[0x90; 32],
        &engram_core::envelope::ObjectContext {
            account_id: account,
            keyset_id: [0x91; 16],
            key_epoch: 0,
            object_type: engram_core::envelope::ObjectType::Slab,
            object_id,
            encoding: engram_core::envelope::Encoding::Raw,
        },
        &[fill; 24],
        &[fill; 64],
    )
    .unwrap()
}

/// Claim one tail through `SessionClaimBatch` and, when `upload` is set, PUT
/// its bytes under the returned session receipt. Returns the wire length.
fn claim_tail(
    worker: &real_worker::WorkerClient,
    account: [u8; 16],
    session_ref: [u8; 16],
    object_id: [u8; 16],
    claim_seq: u64,
    upload: bool,
) -> u64 {
    let wire = tail_wire(account, object_id, object_id[0]);
    let wire_b3 = *blake3::hash(&wire).as_bytes();
    let object_type = engram_core::envelope::ObjectType::Slab as u8;
    let claimed = worker
        .post_v2(
            account,
            "session",
            &session_claim_request(
                serde_json::json!({ "operation": "session_claim_batch", "claim": {
                "object_id": object_id,
                "object_type": object_type,
                "state": "Claimed",
                "wire_len": wire.len(),
                "wire_b3": wire_b3,
                "upload_seq": claim_seq,
                "refcount": 0,
                "unreferenced_since": null,
                "session_provenance": {
                    "session_ref": session_ref,
                    "claim_seq": claim_seq,
                    "first_seq": claim_seq,
                    "last_seq": claim_seq,
                    "account_generation": 1,
                    "key_epoch": 0
                },
                // Ten minutes, as the module's writer claims.
                "claim_expiry": now_ms() + 10 * 60 * 1000,
            } }),
            ),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(claimed.status, 200, "{}", claimed.text());
    if upload {
        let receipt: engram_core::client_ops::ClaimReceipt =
            serde_json::from_value(claimed.json().unwrap()["claim_receipt"].clone()).unwrap();
        let claims = vec![engram_core::client_ops::PublishClaim {
            object_id,
            object_type,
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
    }
    wire.len() as u64
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// The outbox payload the writer stores with a token CAS: the encoded
/// `TokenCasRequest` and its acknowledgement trailer, protecting `union`.
fn token_cas_payload(
    account: [u8; 16],
    session_ref: [u8; 16],
    holder: [u8; 16],
    seq: u64,
    union: Vec<[u8; 16]>,
) -> (Vec<u8>, [u8; 16], [u8; 32], [u8; 32]) {
    use engram_core::cloud::session_gateway::TokenCasRequest;
    use engram_core::cloud::token::{AncestryHeader, TokenBlob, TokenBody, TokenHints, TOKEN_FMT};
    let key = SigningKey::from_bytes(&[0xA7; 32]);
    let body = TokenBody {
        fmt: TOKEN_FMT,
        account_id: account,
        session_ref,
        term: 1,
        account_generation: 1,
        holder,
        token_seq: seq,
        predecessor_token_hash: [0; 32],
        control_head: [4; 32],
        lineage_id: [5; 16],
        last_seq: 10,
        fence_epoch: 1,
        folded_commit: None,
        tails: Vec::new(),
        hints: TokenHints {
            segment_id: [6; 16],
            end_offset: 10,
            end_hash: [7; 32],
        },
    };
    let signed = body.sign(&key).unwrap();
    let mut object_id = [0x3C; 16];
    object_id[15] = seq as u8;
    let context = engram_core::envelope::ObjectContext {
        account_id: account,
        keyset_id: [0x91; 16],
        key_epoch: 0,
        object_type: engram_core::envelope::ObjectType::Token,
        object_id,
        encoding: engram_core::envelope::Encoding::Raw,
    };
    let blob = TokenBlob::seal(object_id, &[0x90; 32], &context, &[8; 24], &signed).unwrap();
    let blob_b3 = blob.wire_b3();
    let header = AncestryHeader::sign(
        body.header_body_with_predecessor_hash([0; 32]).unwrap(),
        blob_b3,
        None,
        &key,
    )
    .unwrap();
    let header_hash = header.hash().unwrap();
    let payload = TokenCasRequest {
        expected_term: 1,
        expected_blob_b3: [0; 32],
        new_blob: blob,
        ancestry_header: header,
        fold_marker: None,
        protected_union: union,
    }
    .encode()
    .unwrap();
    (payload, object_id, blob_b3, header_hash)
}

fn acquire_lease(
    worker: &real_worker::WorkerClient,
    account: [u8; 16],
    session_ref: [u8; 16],
    holder: [u8; 16],
) {
    let acquired = worker
        .post_v2(
            account,
            "session",
            &serde_json::json!({
                "operation": "lease_acquire",
                "session_ref": session_ref,
                "acquire_id": vec![0xACu8; 16],
                "holder": holder,
                "expires_at": now_ms() + 60_000,
                "force": false,
            }),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(acquired.status, 200, "{}", acquired.text());
}

/// CAS token `seq` protecting `union`, then wait until the session object's
/// alarm has delivered every outbox entry (acknowledged or refused). Returns
/// the final outbox status.
fn cas_and_await_delivery(
    worker: &real_worker::WorkerClient,
    account: [u8; 16],
    session_ref: [u8; 16],
    holder: [u8; 16],
    seq: u64,
    union: Vec<[u8; 16]>,
) -> serde_json::Value {
    let (payload, object_id, blob_b3, header_hash) =
        token_cas_payload(account, session_ref, holder, seq, union);
    let body = serde_json::json!({
        "operation":"token_head_cas","session_ref":session_ref,"object_id":object_id,
        "holder":holder,"term":1,"expected_seq":seq.checked_sub(1),"seq":seq,
        "blob_b3":blob_b3,"header_hash":header_hash,"outbox_payload":payload,
    });
    let mut cas = worker
        .post_v2(account, "session", &body, V2Credential::WorkerToken)
        .unwrap();
    if cas.status == 429 {
        let refusal: serde_json::Value = serde_json::from_str(&cas.text()).unwrap();
        assert_eq!(refusal["code"], "batch_floor");
        let delay = refusal["retryAfterDoMs"].as_u64().unwrap();
        assert!(delay > 0);
        // Settlement can finish sooner than the next update interval. Retain
        // the exact CAS while waiting for its explicitly reported duration.
        std::thread::sleep(std::time::Duration::from_millis(delay.min(30_000) + 1));
        cas = worker
            .post_v2(account, "session", &body, V2Credential::WorkerToken)
            .unwrap();
    }
    assert_eq!(cas.status, 200, "{}", cas.text());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let read = worker
            .post_v2(
                account,
                "session",
                &serde_json::json!({
                    "operation": "outbox_read",
                    "session_ref": session_ref,
                }),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(read.status, 200, "{}", read.text());
        let status = read.json().unwrap();
        if status["outboxPending"] == serde_json::json!([]) {
            return status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the session alarm never delivered its outbox: {status}"
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

fn object_totals(state: &serde_json::Value, name: &str) -> (u64, u64) {
    let totals = &state["object_states"][name];
    (
        totals["objects"].as_u64().unwrap_or(0),
        totals["bytes"].as_u64().unwrap_or(0),
    )
}

#[test]
fn session_settlement_makes_verified_tails_live_and_empties_the_outbox() {
    let Some((mut harness, account, device, control_head)) = start_with_quota(1_000_000) else {
        return;
    };
    let mut worker = harness.client_for_account(account).unwrap();
    worker
        .mint_worker_token(account, &device, control_head, 1)
        .unwrap();
    let holder = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let session_ref = [0xC5u8; 16];
    let (first, second, missing) = ([0xD1u8; 16], [0xD2u8; 16], [0xD3u8; 16]);
    let first_len = claim_tail(&worker, account, session_ref, first, 1, true);
    let second_len = claim_tail(&worker, account, session_ref, second, 2, true);
    // Claimed, but its bytes never reach R2.
    let missing_len = claim_tail(&worker, account, session_ref, missing, 3, false);
    let charged = first_len + second_len + missing_len;
    let state = worker.state(account).unwrap().json().unwrap();
    assert_eq!(state["used_bytes"], charged);
    assert_eq!(object_totals(&state, "Claimed").0, 3);

    // Outsiders cannot reach the settlement route: the edge has no such route.
    let outside = worker
        .post_v2(
            account,
            "session-settle",
            &serde_json::json!({}),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(outside.status, 404, "{}", outside.text());

    acquire_lease(&worker, account, session_ref, holder);
    let status = cas_and_await_delivery(
        &worker,
        account,
        session_ref,
        holder,
        0,
        vec![first, second],
    );
    assert_eq!(status["outboxRefused"], serde_json::json!([]), "{status}");
    let state = worker.state(account).unwrap().json().unwrap();
    assert_eq!(
        object_totals(&state, "Live"),
        (2, first_len + second_len),
        "{state}"
    );
    assert_eq!(object_totals(&state, "Claimed").0, 1, "{state}");
    assert_eq!(state["used_bytes"], charged, "settlement charges nothing");
    // The settled tails read back as written.
    for (object_id, len) in [(first, first_len), (second, second_len)] {
        let read = worker.get_object(&hex16(object_id)).unwrap();
        assert_eq!(read.status, 200);
        assert_eq!(read.body.len() as u64, len);
        assert_eq!(read.body, tail_wire(account, object_id, object_id[0]));
    }

    // The next token protects the same tails: the account answers the
    // delivery as already settled and changes nothing.
    let status = cas_and_await_delivery(
        &worker,
        account,
        session_ref,
        holder,
        1,
        vec![first, second],
    );
    assert_eq!(status["outboxRefused"], serde_json::json!([]), "{status}");
    let replayed = worker.state(account).unwrap().json().unwrap();
    assert_eq!(replayed["object_states"], state["object_states"]);
    assert_eq!(replayed["used_bytes"], charged);

    // A token naming the tail whose bytes are not in R2: that claim is
    // refused and stays Claimed, the entry is recorded and not retried.
    let status = cas_and_await_delivery(
        &worker,
        account,
        session_ref,
        holder,
        2,
        vec![first, second, missing],
    );
    assert_eq!(
        status["outboxRefused"],
        serde_json::json!([{
            "seq": 2,
            "refusals": [{"objectId": hex16(missing), "code": "upload_unverified"}],
        }]),
        "{status}"
    );
    let state = worker.state(account).unwrap().json().unwrap();
    assert_eq!(object_totals(&state, "Live").0, 2, "{state}");
    assert_eq!(
        object_totals(&state, "Claimed"),
        (1, missing_len),
        "{state}"
    );
    // The lease read surfaces the refusal too.
    let lease = worker
        .post_v2(
            account,
            "session",
            &serde_json::json!({"operation": "lease_read", "session_ref": session_ref}),
            V2Credential::WorkerToken,
        )
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(lease["outboxRefused"], status["outboxRefused"]);

    // Settled tails are roots of the holder's set, so the delete claim
    // refuses them.
    let roots = harness
        .account_rows(
            account,
            "SELECT object_id, device FROM v2_session_roots ORDER BY object_id",
        )
        .unwrap();
    assert_eq!(
        roots,
        vec![
            vec![Some(hex16(first)), Some(hex16(holder))],
            vec![Some(hex16(second)), Some(hex16(holder))],
        ]
    );
}

#[test]
fn an_expired_session_claim_is_refused_at_settlement_and_refunded_only_at_delete() {
    let Some((mut harness, account, device, control_head)) = start_with_quota(1_000_000) else {
        return;
    };
    let mut worker = harness.client_for_account(account).unwrap();
    worker
        .mint_worker_token(account, &device, control_head, 1)
        .unwrap();
    let holder = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let session_ref = [0xE5u8; 16];
    let tail = [0xE1u8; 16];
    let len = claim_tail(&worker, account, session_ref, tail, 1, true);
    // Past the ten-minute claim expiry but still inside the edge's 180 s
    // upload window behind it. The account alarm expires the claim and, since
    // an abandoned session claim waits for no grace, claims it for deletion
    // at once; the executor must still wait out the upload window, so the
    // row stays DeletePending (and charged) long enough to observe.
    harness.age_account_clock(account, 11 * 60 * 1000).unwrap();

    acquire_lease(&worker, account, session_ref, holder);
    let (payload, object_id, blob_b3, header_hash) =
        token_cas_payload(account, session_ref, holder, 0, vec![tail]);
    let refused = worker
        .post_v2(
            account,
            "session",
            &serde_json::json!({
                "operation":"token_head_cas", "session_ref":session_ref, "object_id":object_id,
                "holder":holder, "term":1, "expected_seq":null, "seq":0,
                "blob_b3":blob_b3, "header_hash":header_hash, "outbox_payload":payload,
            }),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(refused.status, 409, "{}", refused.text());
    // Refused either as DeletePending or, once the alarm has tokened it for
    // deletion, as delete-claimed: both mean the expired claim cannot become
    // a root.
    let code = refused.json().unwrap()["code"].clone();
    assert!(
        code == "session_root_delete_pending" || code == "session_root_delete_claimed",
        "{code}"
    );
    let status = worker
        .post_v2(
            account,
            "session",
            &serde_json::json!({
                "operation":"outbox_read", "session_ref":session_ref,
            }),
            V2Credential::WorkerToken,
        )
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(status["outboxRefused"], serde_json::json!([]), "{status}");
    assert_eq!(status["outboxPending"], serde_json::json!([]));
    assert!(
        status["currentObjectId"].is_null(),
        "a refused CAS must not install a head: {status}"
    );
    let state = worker.state(account).unwrap().json().unwrap();
    assert_eq!(state["used_bytes"], len, "no refund at the refusal");
    assert_eq!(object_totals(&state, "DeletePending"), (1, len), "{state}");
    assert_eq!(object_totals(&state, "Live").0, 0, "{state}");

    // The refused claim leaves through the delete executor once the upload
    // window has closed, with no client action, and its bytes are charged
    // off exactly once.
    harness.age_account_clock(account, 10 * 60 * 1000).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    loop {
        let state = worker.state(account).unwrap().json().unwrap();
        if object_totals(&state, "Deleted").0 == 1 {
            assert_eq!(state["used_bytes"], 0, "{state}");
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the refused claim was never deleted: {state}"
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    assert_eq!(worker.get_object(&hex16(tail)).unwrap().status, 404);
}

#[test]
fn an_unsettled_session_claim_is_swept_by_the_account_alarm_and_charged_off_once() {
    let Some((mut harness, account, device, control_head)) = start_with_quota(1_000_000) else {
        return;
    };
    let mut worker = harness.client_for_account(account).unwrap();
    worker
        .mint_worker_token(account, &device, control_head, 1)
        .unwrap();
    let session_ref = [0xF5u8; 16];
    let tail = [0xF1u8; 16];
    // Claimed and uploaded, but no token CAS ever names it, so no delivery
    // will settle it.
    let len = claim_tail(&worker, account, session_ref, tail, 1, true);
    let state = worker.state(account).unwrap().json().unwrap();
    assert_eq!(object_totals(&state, "Claimed"), (1, len), "{state}");
    assert_eq!(state["used_bytes"], len);

    // Past its ten-minute expiry but inside the edge's 180 s upload window
    // behind it. The claim armed the account's reservation sweep, whose
    // deadline ages with the rest of the stored times; the next request
    // re-arms the alarm, which retires the claim. An abandoned session claim
    // waits for no grace, so the alarm also tokens it for deletion at once,
    // but the executor waits out the upload window: the row stays
    // DeletePending, still charged, long enough to observe.
    harness.age_account_clock(account, 11 * 60 * 1000).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let state = worker.state(account).unwrap().json().unwrap();
        if object_totals(&state, "DeletePending").0 == 1 {
            assert_eq!(object_totals(&state, "Claimed").0, 0, "{state}");
            assert_eq!(state["used_bytes"], len, "no refund at the sweep");
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the account alarm never swept the expired claim: {state}"
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }

    // Once the upload window has closed, the executor deletes it with no
    // client action and charges its bytes off exactly once.
    harness.age_account_clock(account, 10 * 60 * 1000).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    loop {
        let state = worker.state(account).unwrap().json().unwrap();
        if object_totals(&state, "Deleted").0 == 1 {
            assert_eq!(state["used_bytes"], 0, "charged off exactly once: {state}");
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the swept claim was never deleted: {state}"
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

#[test]
fn a_root_whose_r2_bytes_lack_the_claimed_binding_is_refused_and_stays_claimed() {
    let account = [0x81u8; 16];
    let planted = [0xB7u8; 16];
    // The claimed bytes, placed in R2 without the `b3` metadata a verified
    // PUT writes: the object exists, but nothing proves it is the claim.
    let fixture = real_worker::R2Fixture {
        key: format!("{}/{}", hex16(account), hex16(planted)),
        bytes: tail_wire(account, planted, planted[0]),
    };
    let Some((mut harness, account, device, control_head)) =
        start_with_fixtures(1_000_000, &[fixture])
    else {
        return;
    };
    let mut worker = harness.client_for_account(account).unwrap();
    worker
        .mint_worker_token(account, &device, control_head, 1)
        .unwrap();
    let device_pseudonym =
        engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let session_ref = [0xB5u8; 16];
    claim_tail(&worker, account, session_ref, planted, 1, false);
    let verified = [0xB8u8; 16];
    let verified_len = claim_tail(&worker, account, session_ref, verified, 2, true);
    let attest = |roots: Vec<[u8; 16]>| {
        worker
            .post_v2(
                account,
                "session",
                &serde_json::json!({
                    "operation": "session_roots_attest", "token_seq":0,
                    "session_ref": session_ref,
                    "device": device_pseudonym,
                    "roots": roots,
                }),
                V2Credential::WorkerToken,
            )
            .unwrap()
    };

    let refused = attest(vec![planted, verified]);
    assert_eq!(refused.status, 409, "{}", refused.text());
    assert_eq!(
        refused.json().unwrap(),
        serde_json::json!({
            "code": "session_root_bytes_unverified",
            "object_id": hex16(planted),
        })
    );
    let state = worker.state(account).unwrap().json().unwrap();
    assert_eq!(object_totals(&state, "Claimed").0, 2, "{state}");
    assert_eq!(object_totals(&state, "Live").0, 0, "{state}");

    // The verified root alone is accepted and protected.
    let accepted = attest(vec![verified]);
    assert_eq!(accepted.status, 200, "{}", accepted.text());
    let state = worker.state(account).unwrap().json().unwrap();
    assert_eq!(object_totals(&state, "Live"), (1, verified_len), "{state}");
    assert_eq!(object_totals(&state, "Claimed").0, 1, "{state}");
    let roots = harness
        .account_rows(account, "SELECT object_id FROM v2_session_roots")
        .unwrap();
    assert_eq!(roots, vec![vec![Some(hex16(verified))]]);
}

fn session_claim_request(mut request: serde_json::Value) -> serde_json::Value {
    let row: engram_core::cloud::rows::ObjectRow =
        serde_json::from_value(request.as_object_mut().unwrap().remove("claim").unwrap()).unwrap();
    request["claims"] =
        serde_json::to_value(vec![engram_core::cloud::rows::SessionClaimWire::try_from(
            row,
        )
        .unwrap()])
        .unwrap();
    request
}
