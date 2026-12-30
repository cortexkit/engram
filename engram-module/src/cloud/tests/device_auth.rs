use super::{
    credentials_at_head, hex, json_step, keystore_at, scripted_server, typed_refusal_code,
    CloudError, SeenRequest, Step, FAR_FUTURE_WORKER_TOKEN,
};
use ed25519_dalek::SigningKey;
use engram_core::signed_req::{req_from_bytes, verify_req_signature, Operation, SignedReq};
use serde_json::json;

mod redirects;

const WORKER_READER_ID: [u8; 32] = *b"controlReader\x02\x00\x00\x00\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
const LEGACY_WORKER_REFUSAL: &str = "device_auth_operation_mismatch";

fn worker_reader_threshold() -> u32 {
    // The Worker is not a daemon dependency. Read its threshold in the test
    // so comparing the daemon's report cannot silently compare two mirrors.
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../engram-worker/src/control_reader.rs"
    ))
    .lines()
    .find_map(|line| {
        line.strip_prefix("pub const RECOVERY_RENEW_CONTROL_READER: u32 = ")?
            .strip_suffix(';')
    })
    .expect("Worker reader threshold declaration")
    .parse()
    .expect("numeric Worker reader threshold")
}

fn mint_accepted() -> Step {
    json_step(200, json!({"token": FAR_FUTURE_WORKER_TOKEN}))
}

fn legacy_worker_refusal() -> Step {
    json_step(409, json!({"code": LEGACY_WORKER_REFUSAL}))
}

fn verified_device_auth((method, path, wire): &SeenRequest) -> SignedReq {
    let creds = credentials_at_head([3; 32]);
    assert_eq!(method, "POST");
    assert_eq!(path, &format!("/a/{}/auth", hex(&creds.account_id)));
    let signed_end = 4 + u32::from_le_bytes(wire[..4].try_into().unwrap()) as usize;
    let signed = req_from_bytes(&wire[4..signed_end]).unwrap();
    let body = &wire[signed_end..];
    assert_eq!(body, b"\x0dengram-worker\x84\x03\x00\x00");
    verify_req_signature(&signed, body).unwrap();
    assert_eq!(signed.operation, Operation::DeviceAuth);
    assert_eq!(signed.account_id, creds.account_id);
    assert_eq!(signed.control_head, creds.control_head);
    assert_eq!(signed.account_generation, creds.account_generation);
    let signer = SigningKey::from_bytes(creds.device_seed.bytes());
    assert_eq!(signed.signer_pubkey, signer.verifying_key().to_bytes());
    signed
}

#[test]
fn signed_mint_reports_the_worker_threshold() {
    let (target, server) = scripted_server(vec![mint_accepted()]);
    assert_eq!(
        target.ensure_worker_token(&keystore_at([3; 32])).unwrap(),
        FAR_FUTURE_WORKER_TOKEN
    );

    let seen = server.join().unwrap();
    let [request] = seen.as_slice() else {
        panic!("expected one reporting mint, got {} requests", seen.len());
    };
    let signed = verified_device_auth(request);
    assert_eq!(
        u32::from_le_bytes(signed.resource_id[13..17].try_into().unwrap()),
        worker_reader_threshold()
    );
    assert_eq!(signed.resource_id, WORKER_READER_ID);
}

#[test]
fn a_legacy_worker_gets_one_fresh_zero_id_mint() {
    let (target, server) = scripted_server(vec![legacy_worker_refusal(), mint_accepted()]);
    *target.mint_creds.lock().unwrap() = Some(credentials_at_head([3; 32]));
    assert_eq!(target.bearer().unwrap(), FAR_FUTURE_WORKER_TOKEN);
    assert_eq!(target.bearer().unwrap(), FAR_FUTURE_WORKER_TOKEN);

    let seen = server.join().unwrap();
    let [report, legacy] = seen.as_slice() else {
        panic!(
            "expected a report then a legacy mint, got {} requests",
            seen.len()
        );
    };
    let report = verified_device_auth(report);
    let legacy = verified_device_auth(legacy);
    assert_eq!(report.resource_id, WORKER_READER_ID);
    assert_eq!(legacy.resource_id, [0; 32]);
    assert_ne!(report.nonce, legacy.nonce);
    assert_ne!(report.idempotency_key, legacy.idempotency_key);
}

#[test]
fn a_legacy_mint_refusal_is_not_retried() {
    let (target, server) = scripted_server(vec![
        legacy_worker_refusal(),
        legacy_worker_refusal(),
        mint_accepted(),
    ]);
    let error = target
        .ensure_worker_token(&keystore_at([3; 32]))
        .unwrap_err();
    assert!(matches!(error, CloudError::Rejected(409, ref body)
        if typed_refusal_code(body).as_deref() == Some(LEGACY_WORKER_REFUSAL)));
    assert_eq!(server.join().unwrap().len(), 2);
}
