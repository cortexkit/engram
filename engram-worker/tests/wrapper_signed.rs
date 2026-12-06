#[path = "support/wrapper_put_vector.rs"]
mod vector;

use ed25519_dalek::SigningKey;
use engram_core::control::{record_hash, record_to_bytes, sign_record, ControlRecord, RecordBody};
use engram_worker_harness::{hex, RuntimeAvailability, V2Credential, WorkerClient, WorkerHarness};
use serde_json::json;

fn runtime() -> Option<WorkerHarness> {
    match engram_worker_harness::runtime_availability() {
        RuntimeAvailability::Available(path) => Some(WorkerHarness::start(path, &[]).unwrap()),
        RuntimeAvailability::Missing(reason) => {
            assert!(
                !engram_worker_harness::worker_runtime_required(),
                "{reason}"
            );
            eprintln!("SKIP signed wrapper Worker: {reason}");
            None
        }
    }
}

fn device() -> SigningKey {
    SigningKey::from_bytes(&vector::DEVICE_SEED)
}

fn pseudonym(key: &SigningKey) -> [u8; 16] {
    engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes())
}

fn enroll(worker: &WorkerHarness, account: [u8; 16]) -> (WorkerClient, [u8; 32]) {
    let signer = device();
    let genesis = sign_record(
        [0; 32],
        0,
        &signer,
        RecordBody::Genesis {
            account_id: account,
            keyset_id: [1; 16],
            device_pseudonym: pseudonym(&signer),
            recovery_authority_pubkey: SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes(),
            bmk_commitment: [3; 32],
            wrapper_locator: [4; 32],
            ts: 1,
        },
    );
    let head = record_hash(&genesis);
    let mut client = worker.client_for_account(account).unwrap();
    let reply = client.post_v2(account, "lifecycle", &json!({
        "operation": "genesis_create", "account_generation": 1, "quota_bytes": 1_000_000,
        "device": pseudonym(&signer), "control_head": head, "control_record": record_to_bytes(&genesis),
    }), V2Credential::AccountJwt).unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
    client.mint_worker_token(account, &signer, head, 1).unwrap();
    assert_eq!(
        vector::token_identity(client.worker_token().unwrap()),
        (account, pseudonym(&signer))
    );
    (client, head)
}

fn append(client: &WorkerClient, record: &ControlRecord, devices: &[[u8; 16]]) -> [u8; 32] {
    let head = record_hash(record);
    let reply = client
        .post_v2(
            vector::ACCOUNT,
            "roster",
            &json!({
                "operation": "control_head_cas", "expected_head": record.parent, "new_head": head,
                "seq": record.seq, "record": record_to_bytes(record), "devices": devices,
            }),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
    head
}

fn put(
    worker: &WorkerHarness,
    token: &str,
    locator: &[u8; 32],
    body: &[u8],
    epoch: &str,
    signature: Option<&str>,
) -> (u16, String) {
    let client = engram_worker_harness::local_http_client().build().unwrap();
    let mut request = client
        .put(format!("{}/wrapper/{}", worker.base_url(), hex(locator)))
        .bearer_auth(token)
        .header("X-Engram-Wrapper-Epoch", epoch)
        .body(body.to_vec());
    if let Some(signature) = signature {
        request = request.header("X-Engram-Wrapper-Signature", signature);
    }
    let response = request.send().unwrap();
    let status = response.status().as_u16();
    let text = response.text().unwrap();
    let code = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v["code"].as_str().map(str::to_owned))
        .unwrap_or(text);
    (status, code)
}

#[test]
fn wrapper_signed_vectors_and_admission_order() {
    let Some(worker) = runtime() else { return };
    let (client, head) = enroll(&worker, vector::ACCOUNT);
    let signer = device();
    let inactive = SigningKey::from_bytes(&[0x94; 32]);
    let head = append(
        &client,
        &sign_record(
            head,
            1,
            &signer,
            RecordBody::RosterAdd {
                new_pubkey: inactive.verifying_key().to_bytes(),
                device_pseudonym: pseudonym(&inactive),
                ts: 2,
            },
        ),
        &[pseudonym(&signer), pseudonym(&inactive)],
    );
    let mut lost = worker.client_for_account(vector::ACCOUNT).unwrap();
    lost.mint_worker_token(vector::ACCOUNT, &inactive, head, 1)
        .unwrap();
    let head = append(
        &client,
        &sign_record(
            head,
            2,
            &signer,
            RecordBody::RosterRevoke {
                revoked_pubkey: inactive.verifying_key().to_bytes(),
                reason_class: 1,
                ts: 3,
            },
        ),
        &[pseudonym(&signer)],
    );

    let token = client.worker_token().unwrap();
    let body = vector::body(0x95);
    let locator = vector::LOCATOR;
    let signature = vector::signature(token, &locator, &body, 1);
    let check = |token, bytes: &[u8], epoch, signature, expected| {
        let (status, result) = put(&worker, token, &locator, bytes, epoch, signature);
        assert_eq!((status, result.as_str()), expected);
    };
    let check_at = |at: &[u8; 32], bytes: &[u8], epoch, signature: &str, expected| {
        let (status, result) = put(&worker, token, at, bytes, epoch, Some(signature));
        assert_eq!((status, result.as_str()), expected);
    };
    for malformed in ["+1", "18446744073709551616", "1, 2"] {
        check(
            token,
            &body,
            malformed,
            Some(&signature),
            (400, "wrapper_header_invalid"),
        );
    }
    check(token, &body, "1", None, (400, "wrapper_header_invalid"));
    check(
        token,
        &body,
        "1",
        Some("AA"),
        (400, "wrapper_header_invalid"),
    );
    check(
        lost.worker_token().unwrap(),
        &body,
        "1",
        Some(&signature),
        (403, "wrapper_signer_inactive"),
    );
    let different = vector::body(0x96);
    check(
        token,
        &different,
        "2",
        Some(&signature),
        (403, "wrapper_signature_invalid"),
    );
    let non_frame = vec![0x96; body.len()];
    let non_frame_signature = vector::signature(token, &locator, &non_frame, 1);
    check(
        token,
        &non_frame,
        "1",
        Some(&non_frame_signature),
        (400, "not a wrapper frame"),
    );
    let short_frame = &body[..77];
    let short_frame_signature = vector::signature(token, &locator, short_frame, 1);
    check(
        token,
        short_frame,
        "1",
        Some(&short_frame_signature),
        (400, "implausible wrapper size"),
    );
    let wrong_epoch = vector::signature(token, &locator, &body, 2);
    check(
        token,
        &body,
        "2",
        Some(&wrong_epoch),
        (409, "wrapper_epoch_mismatch"),
    );
    check(token, &body, "1", Some(&signature), (200, "stored"));
    let different_signature = vector::signature(token, &locator, &different, 1);
    check(
        token,
        &different,
        "1",
        Some(&different_signature),
        (409, "wrapper_locator_bound_differently"),
    );
    append(
        &client,
        &sign_record(
            head,
            3,
            &signer,
            RecordBody::KeyRotate {
                new_key_epoch: 1,
                new_wrapper_locator: locator,
                new_wrapper_ct_hash: *blake3::hash(&body).as_bytes(),
                new_recovery_authority_pubkey: SigningKey::from_bytes(&[5; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [6; 32],
                ts: 4,
            },
        ),
        &[pseudonym(&signer)],
    );
    // Fill the table with copies signed for the next epoch, as an
    // interrupted series of rotation uploads would leave it.
    for index in 0..63 {
        let locator = [index; 32];
        let signature = vector::signature(token, &locator, &body, 2);
        check_at(&locator, &body, "2", &signature, (200, "stored"));
    }
    check(token, &body, "1", Some(&signature), (200, "exists"));
    check(
        token,
        &different,
        "1",
        Some(&signature),
        (403, "wrapper_signature_invalid"),
    );
    let unbound = [0xff; 32];
    for (epoch, expected) in [(1, "wrapper_epoch_mismatch"), (2, "wrapper_count_limit")] {
        let signature = vector::signature(token, &unbound, &body, epoch);
        assert_eq!(
            put(
                &worker,
                token,
                &unbound,
                &body,
                &epoch.to_string(),
                Some(&signature)
            ),
            (409, expected.into())
        );
    }
}

#[test]
fn wrapper_signed_same_locator_has_separate_token_account_objects() {
    let Some(worker) = runtime() else { return };
    let (a, _) = enroll(&worker, vector::ACCOUNT);
    let (b, _) = enroll(&worker, [0x97; 16]);
    let locator = vector::LOCATOR;
    let bytes_a = vector::body(0x98);
    let bytes_b = vector::body(0x99);
    let a_token = a.worker_token().unwrap();
    let b_token = b.worker_token().unwrap();
    let sign_a = vector::signature(a_token, &locator, &bytes_a, 1);
    let sign_b = vector::signature(b_token, &locator, &bytes_b, 1);
    assert_eq!(
        put(&worker, b_token, &locator, &bytes_a, "1", Some(&sign_a)),
        (403, "wrapper_signature_invalid".into())
    );
    assert_eq!(
        put(&worker, a_token, &locator, &bytes_a, "1", Some(&sign_a)),
        (200, "stored".into())
    );
    assert_eq!(
        put(&worker, b_token, &locator, &bytes_b, "1", Some(&sign_b)),
        (200, "stored".into())
    );
    for (client, expected) in [(a, bytes_a), (b, bytes_b)] {
        let read = client
            .get_wrapper(&locator, V2Credential::WorkerToken)
            .unwrap();
        assert_eq!(read.status, 200, "{}", read.text());
        assert_eq!(read.body, expected);
    }
}
