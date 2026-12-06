//! Real-Worker checks of who may call which Worker route, and with which
//! credential.

use ed25519_dalek::SigningKey;
use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};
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
            eprintln!("SKIP edge credential Worker: {reason}");
            None
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn pseudonym(key: &SigningKey) -> [u8; 16] {
    engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes())
}

/// Create the account with `signer` as its only device and mint that
/// device's worker token.
fn enroll(
    worker: &WorkerHarness,
    account: [u8; 16],
    signer: &SigningKey,
) -> (WorkerClient, [u8; 32]) {
    let genesis = sign_record(
        [0; 32],
        0,
        signer,
        RecordBody::Genesis {
            account_id: account,
            keyset_id: [1; 16],
            device_pseudonym: pseudonym(signer),
            recovery_authority_pubkey: SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes(),
            bmk_commitment: [3; 32],
            wrapper_locator: [4; 32],
            ts: 1,
        },
    );
    let head = record_hash(&genesis);
    let mut client = worker.client_for_account(account).unwrap();
    let reply = client
        .post_v2(
            account,
            "lifecycle",
            &json!({
                "operation": "genesis_create", "account_generation": 1, "quota_bytes": 1_000_000,
                "device": pseudonym(signer), "control_head": head,
                "control_record": record_to_bytes(&genesis),
            }),
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
    client.mint_worker_token(account, signer, head, 1).unwrap();
    (client, head)
}

fn http() -> reqwest::blocking::Client {
    engram_worker_harness::local_http_client()
        .no_proxy()
        .build()
        .unwrap()
}

fn code(response: reqwest::blocking::Response) -> (u16, String) {
    let status = response.status().as_u16();
    let text = response.text().unwrap();
    let code = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|value| value["code"].as_str().map(str::to_owned))
        .unwrap_or(text);
    (status, code)
}

fn challenge(
    worker: &WorkerHarness,
    account: [u8; 16],
    device_key: &[u8; 32],
    source: &str,
) -> reqwest::blocking::Response {
    http()
        .get(format!(
            "{}/a/{}/sync-challenge",
            worker.base_url(),
            hex(&account)
        ))
        .header("cf-connecting-ip", source)
        .header("x-engram-device-key", hex(device_key))
        .send()
        .unwrap()
}

/// The device's whole sealed sync from `source`, as the daemon runs it:
/// challenge, signed request, and the opened state view's control head.
fn device_sync(
    worker: &WorkerHarness,
    account: [u8; 16],
    device: &SigningKey,
    source: &str,
) -> Result<[u8; 32], (u16, String)> {
    use engram_core::cloud::sync::{
        open_sync_response, sign_request, SealedSyncResponse, SyncChallenge,
    };
    let reply = challenge(worker, account, &device.verifying_key().to_bytes(), source);
    if reply.status() != 200 {
        return Err(code(reply));
    }
    let issued: SyncChallenge = serde_json::from_slice(&reply.bytes().unwrap()).unwrap();
    let secret = [0x71; 32];
    let ephemeral =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret)).to_bytes();
    let request = sign_request(device, issued, now_ms(), ephemeral);
    let reply = http()
        .post(format!("{}/a/{}/sync", worker.base_url(), hex(&account)))
        .header("cf-connecting-ip", source)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&request).unwrap())
        .send()
        .unwrap();
    if reply.status() != 200 {
        return Err(code(reply));
    }
    let sealed: SealedSyncResponse = serde_json::from_slice(&reply.bytes().unwrap()).unwrap();
    Ok(open_sync_response(&account, secret, &sealed)
        .unwrap()
        .current_head)
}

/// A public key is not a secret: anyone holding the account sign-in reads it
/// from the control chain, and a removed device already has it. Requests that
/// only name the key must not stop the device itself from syncing.
#[test]
fn public_key_challenge_flood_cannot_block_a_device_sync() {
    let Some(worker) = runtime() else { return };
    let account = [0xc1; 16];
    let device = SigningKey::from_bytes(&[0x41; 32]);
    let (_client, head) = enroll(&worker, account, &device);
    let public = device.verifying_key().to_bytes();
    let flood = "198.51.100.7";
    // Well past the old 30-a-minute account budget, all from one address.
    for index in 0..64 {
        let (status, body) = code(challenge(&worker, account, &public, flood));
        assert_eq!(
            status, 200,
            "challenge {index} from the flooding source: {body}"
        );
    }
    assert_eq!(
        device_sync(&worker, account, &device, "203.0.113.9"),
        Ok(head),
        "the device syncs from its own address during the flood"
    );
    // Answered challenges count against their source, so the flood stops at
    // the edge once that address has used its allowance.
    let mut limited = None;
    for index in 64..=256 {
        let (status, body) = code(challenge(&worker, account, &public, flood));
        if status != 200 {
            limited = Some((index, status, body));
            break;
        }
    }
    assert_eq!(
        limited,
        Some((256, 429, "sync_source_rate_limited".into())),
        "the flooding address is limited after 256 challenges"
    );
    assert_eq!(
        device_sync(&worker, account, &device, "203.0.113.9"),
        Ok(head),
        "a limited address does not limit another address"
    );
}

fn wrapper_body(marker: u8) -> Vec<u8> {
    let mut body = vec![marker; 96];
    body[..4].copy_from_slice(b"ENGW");
    body
}

fn put_wrapper_with_jwt(
    worker: &WorkerHarness,
    jwt: &str,
    locator: &[u8; 32],
    body: &[u8],
) -> (u16, String) {
    code(
        http()
            .put(format!("{}/wrapper/{}", worker.base_url(), hex(locator)))
            .bearer_auth(jwt)
            .body(body.to_vec())
            .send()
            .unwrap(),
    )
}

fn test_pause(
    worker: &WorkerHarness,
    account: [u8; 16],
    jwt: &str,
    stage: &str,
    armed: Option<bool>,
) -> bool {
    let mut body = json!({"op": "purge_pause", "stage": stage});
    if let Some(armed) = armed {
        body["armed"] = armed.into();
    }
    let reply = http()
        .post(format!(
            "{}/a/{}/test-usage",
            worker.base_url(),
            hex(&account)
        ))
        .bearer_auth(jwt)
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .unwrap();
    assert_eq!(reply.status(), 200);
    serde_json::from_slice::<serde_json::Value>(&reply.bytes().unwrap()).unwrap()["entered"]
        .as_bool()
        .unwrap()
}

/// Once the account has a control head, only a roster device's signed upload
/// may add a recovery wrapper. An unsigned account sign-in upload is the
/// bootstrap path and stops at genesis, including one that was admitted
/// before genesis and commits after it.
#[test]
fn unsigned_wrapper_upload_is_refused_once_the_account_has_a_control_head() {
    let Some(worker) = runtime() else { return };
    let device = SigningKey::from_bytes(&[0x51; 32]);

    let bootstrap = [0xc2; 16];
    let jwt = worker
        .client_for_account(bootstrap)
        .unwrap()
        .account_jwt()
        .to_owned();
    assert_eq!(
        put_wrapper_with_jwt(&worker, &jwt, &[4; 32], &wrapper_body(1)),
        (200, "stored".into()),
        "the bootstrap upload before genesis keeps working"
    );
    let (client, _) = enroll(&worker, bootstrap, &device);
    assert_eq!(
        put_wrapper_with_jwt(&worker, &jwt, &[5; 32], &wrapper_body(2)),
        (403, "wrapper_signature_required".into()),
        "an unsigned upload after genesis is refused"
    );
    assert_eq!(
        put_wrapper_with_jwt(&worker, &jwt, &[4; 32], &wrapper_body(1)),
        (403, "wrapper_signature_required".into()),
        "even a byte-identical repeat of the bootstrap upload is refused"
    );
    let reply = client
        .get_wrapper(&[5; 32], V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(reply.status, 404, "the refused upload stored no bytes");

    // Admitted before genesis, paused before its bytes reach storage, then
    // genesis lands: the commit must check the control head again.
    let racing = [0xc3; 16];
    let jwt = worker
        .client_for_account(racing)
        .unwrap()
        .account_jwt()
        .to_owned();
    test_pause(&worker, racing, &jwt, "wrapper_put", Some(true));
    std::thread::scope(|scope| {
        let upload =
            scope.spawn(|| put_wrapper_with_jwt(&worker, &jwt, &[6; 32], &wrapper_body(3)));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !test_pause(&worker, racing, &jwt, "wrapper_put", None) {
            assert!(
                std::time::Instant::now() < deadline,
                "upload never reached the pause"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let (client, _) = enroll(&worker, racing, &device);
        test_pause(&worker, racing, &jwt, "wrapper_put", Some(false));
        assert_eq!(
            upload.join().unwrap(),
            (403, "wrapper_signature_required".into()),
            "an upload admitted before genesis cannot commit after it"
        );
        let reply = client
            .get_wrapper(&[6; 32], V2Credential::WorkerToken)
            .unwrap();
        assert_eq!(reply.status, 404, "the refused upload's bytes were removed");
    });
}

/// Append a roster record with the client's worker token.
fn append(
    client: &WorkerClient,
    account: [u8; 16],
    record: &engram_core::control::ControlRecord,
    devices: &[[u8; 16]],
) -> [u8; 32] {
    let head = record_hash(record);
    let reply = client
        .post_v2(
            account,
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

/// A device the roster no longer lists keeps its worker token until it
/// expires. The account object refuses that token on reads as well as writes.
#[test]
fn removed_device_token_is_refused_on_account_reads() {
    let Some(worker) = runtime() else { return };
    let account = [0xc4; 16];
    let signer = SigningKey::from_bytes(&[0x61; 32]);
    let second = SigningKey::from_bytes(&[0x62; 32]);
    let (client, head) = enroll(&worker, account, &signer);
    let head = append(
        &client,
        account,
        &sign_record(
            head,
            1,
            &signer,
            RecordBody::RosterAdd {
                new_pubkey: second.verifying_key().to_bytes(),
                device_pseudonym: pseudonym(&second),
                ts: 2,
            },
        ),
        &[pseudonym(&signer), pseudonym(&second)],
    );
    let mut removed = worker.client_for_account(account).unwrap();
    removed
        .mint_worker_token(account, &second, head, 1)
        .unwrap();
    for route in ["generations", "state", "chain", "roster"] {
        let reply = removed
            .get_v2(account, route, V2Credential::WorkerToken)
            .unwrap();
        assert_eq!(
            reply.status,
            200,
            "{route} before removal: {}",
            reply.text()
        );
    }
    append(
        &client,
        account,
        &sign_record(
            head,
            2,
            &signer,
            RecordBody::RosterRevoke {
                revoked_pubkey: second.verifying_key().to_bytes(),
                reason_class: 1,
                ts: 3,
            },
        ),
        &[pseudonym(&signer)],
    );
    for route in ["generations", "state", "chain", "roster"] {
        let reply = removed
            .get_v2(account, route, V2Credential::WorkerToken)
            .unwrap();
        assert_eq!(
            (
                reply.status,
                reply.json().unwrap()["code"].as_str().map(str::to_owned)
            ),
            (403, Some("device_not_enrolled".into())),
            "{route} after removal"
        );
        let reply = client
            .get_v2(account, route, V2Credential::WorkerToken)
            .unwrap();
        assert_eq!(
            reply.status,
            200,
            "{route} for the remaining device: {}",
            reply.text()
        );
    }
    let reply = client
        .get_v2(account, "chain", V2Credential::AccountJwt)
        .unwrap();
    assert_eq!(
        reply.status, 200,
        "the account sign-in still reads the chain"
    );
}

/// Object reads need a device worker token, like every other backup read.
#[test]
fn object_read_needs_a_device_worker_token() {
    let Some(worker) = runtime() else { return };
    let account = [0xc5; 16];
    let device = SigningKey::from_bytes(&[0x71; 32]);
    let (client, _) = enroll(&worker, account, &device);
    let url = format!(
        "{}/o/{}",
        worker.base_url(),
        "0123456789abcdef0123456789abcdef"
    );
    assert_eq!(
        code(
            http()
                .get(&url)
                .bearer_auth(client.account_jwt())
                .send()
                .unwrap()
        ),
        (403, "device_token_required".into()),
        "the account sign-in cannot read objects"
    );
    let (status, _) = code(
        http()
            .get(&url)
            .bearer_auth(client.worker_token().unwrap())
            .send()
            .unwrap(),
    );
    assert_eq!(status, 404, "a device token reaches the object store");
}

/// Byte offset of the signer key in a device sign-in body: the four-byte
/// request length, then format, account, operation, resource, body digest,
/// idempotency key, nonce, expiry, control head and generation.
const SIGNER_OFFSET: usize = 4 + 1 + 16 + 1 + 32 + 32 + 16 + 24 + 8 + 32 + 4;

fn device_auth_body(key: &SigningKey, account: [u8; 16], head: [u8; 32], nonce: u8) -> Vec<u8> {
    engram_core::client_ops::device_auth(
        key,
        &engram_core::client_ops::OpContext {
            account_id: account,
            control_head: head,
            account_generation: 1,
            expiry_do_ms: now_ms() + 120_000,
        },
        "engram-worker",
        900,
        [nonce; 16],
        [nonce; 24],
    )
    .unwrap()
}

/// Naming a public key without its private key must not reveal whether the
/// key is enrolled: a forged sign-in gets the bad-signature refusal whichever
/// key it names. A correctly signed request from an unenrolled key still
/// gets `device_not_enrolled`, which the daemon treats as removal.
#[test]
fn forged_device_sign_in_does_not_reveal_key_enrollment() {
    let Some(worker) = runtime() else { return };
    let account = [0xc6; 16];
    let device = SigningKey::from_bytes(&[0x81; 32]);
    let stranger = SigningKey::from_bytes(&[0x82; 32]);
    let unenrolled = SigningKey::from_bytes(&[0x83; 32]);
    let (_client, head) = enroll(&worker, account, &device);
    let send = |body: Vec<u8>| {
        code(
            http()
                .post(format!("{}/a/{}/auth", worker.base_url(), hex(&account)))
                .body(body)
                .send()
                .unwrap(),
        )
    };
    let forged = |named: &SigningKey, nonce: u8| {
        let mut body = device_auth_body(&stranger, account, head, nonce);
        body[SIGNER_OFFSET..SIGNER_OFFSET + 32].copy_from_slice(&named.verifying_key().to_bytes());
        body
    };
    let enrolled_reply = send(forged(&device, 1));
    let unenrolled_reply = send(forged(&unenrolled, 2));
    assert_eq!(
        enrolled_reply,
        (409, "device_auth_refused:Req(BadSignature)".into()),
        "forged request naming the enrolled key"
    );
    assert_eq!(
        unenrolled_reply, enrolled_reply,
        "forged requests get one refusal whichever key they name"
    );
    assert_eq!(
        send(device_auth_body(&unenrolled, account, head, 3)),
        (403, "device_not_enrolled".into()),
        "a correctly signed request from an unenrolled key"
    );
}
