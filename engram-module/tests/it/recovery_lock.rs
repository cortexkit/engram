use super::{cloud_v2, support};
use ed25519_dalek::SigningKey;
use engram_core::control::{record_hash, record_to_bytes, sign_record, verify_chain, RecordBody};
use engram_core::signed_req::{req_to_bytes, sign_req, Operation};
use engram_worker_harness::{hex, V2Credential, WorkerHarness};
use serde_json::json;

const ENTRY: &[u8] =
    br#"{ "body_b64url":"YQ", "signature_b64url":"Yg", "previous_signature_b64url":null }"#;

/// Inject an entry through the real roster route without giving the module an append path.
fn append_lock(worker: &WorkerHarness, account: [u8; 16], owner: &SigningKey) -> [u8; 32] {
    let mut client = worker.client_for_account(account).unwrap();
    let (_, chain) = cloud_v2::worker_chain(&client, account);
    let roster = verify_chain(&chain).unwrap();
    assert_eq!(roster.head_seq, 0);
    let state = client
        .get_v2(account, "state", V2Credential::AccountJwt)
        .unwrap();
    assert_eq!(state.status, 200, "{}", state.text());
    let state = state.json().unwrap();
    let generation = u32::try_from(state["account_generation"].as_u64().unwrap()).unwrap();
    assert_eq!(
        state["recovery_lock_readers_pending"],
        json!([]),
        "the module already reported reader 3 at sign-in"
    );

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let nonce = client.next_nonce();
    let mut resource = [0; 32];
    resource[..17].copy_from_slice(b"controlReader\x03\0\0\0");
    let body = b"\x0dengram-worker\x84\x03\0\0";
    let signed = req_to_bytes(&sign_req(
        owner,
        account,
        Operation::DeviceAuth,
        resource,
        body,
        nonce[..16].try_into().unwrap(),
        nonce,
        now + 120_000,
        roster.head,
        generation,
    ));
    let mut wire = (signed.len() as u32).to_le_bytes().to_vec();
    wire.extend_from_slice(&signed);
    wire.extend_from_slice(body);
    let minted = client.post_device_auth(account, wire).unwrap();
    assert_eq!(minted.status, 200, "{}", minted.text());
    let response = minted.json().unwrap();
    let token = response["token"].as_str().unwrap();

    let record = sign_record(
        roster.head,
        1,
        owner,
        RecordBody::RecoveryLock {
            number: 1,
            entry: ENTRY.into(),
            ts: now * 1_000,
        },
    );
    let head = record_hash(&record);
    let appended = client
        .post_v2_with_header(
            account,
            "roster",
            &json!({
                "operation": "control_head_cas", "expected_head": roster.head,
                "new_head": head, "seq": record.seq, "record": record_to_bytes(&record),
                "devices": roster.devices.values().collect::<Vec<_>>(),
            }),
            V2Credential::None,
            "authorization",
            &format!("Bearer {token}"),
        )
        .unwrap();
    assert_eq!(appended.status, 200, "{}", appended.text());
    assert_eq!(cloud_v2::worker_chain(&client, account).1[1], record);
    head
}

#[test]
fn recovery_lock_history_syncs_joins_rotates_and_restores_on_the_real_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = cloud_v2::serial();
    let Some(wrangler) = cloud_v2::required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account = [0x9E; 16];
    let client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt();
    let url = worker.base_url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();

    runtime.block_on(async {
        use cloud_v2::{bytes, read_keystore, rpc};
        let (a, _module_a, mut ca, ra) = support::open_engram_route_with_storage().await;
        let (_, owner) = cloud_v2::enroll_and_publish_for_recovery(&mut ca, ra, &a.temp_dir, &url, jwt).await;
        let a_id = bytes::<16>(&owner, "device_pseudonym");
        let signer = SigningKey::from_bytes(&bytes::<32>(&owner, "device_seed"));
        let lock_head = tokio::task::block_in_place(|| append_lock(&worker, account, &signer));
        assert_ne!(bytes::<32>(&owner, "control_head"), lock_head);

        // Sync an already enrolled computer from its saved, pre-lock head.
        rpc(&mut ca, ra, 13, "backup.run", json!({
            "descriptorPath": a.temp_dir.join("recovery-catalog.json"),
            "sourceRoot": a.temp_dir.join("recovery-src"),
            "workerUrl": url, "accountJwt": jwt,
        })).await;
        assert_eq!(bytes::<32>(&read_keystore(&a.temp_dir), "control_head"), lock_head);

        let (b, _module_b, mut cb, rb) = support::open_engram_route_with_storage().await;
        let request = rpc(&mut cb, rb, 20, "engram.enroll_request", json!({"accountId": hex(&account)})).await;
        let challenge = rpc(&mut ca, ra, 21, "engram.enroll_challenge", json!({"requestBlob": request["result"]["requestBlob"]})).await;
        let approval = rpc(&mut ca, ra, 22, "engram.enroll_approve", json!({
            "challengeId": challenge["result"]["challengeId"], "confirm": true, "workerUrl": url, "accountJwt": jwt,
        })).await;
        let joined = rpc(&mut cb, rb, 23, "engram.enroll_complete", json!({
            "challengeBlob": challenge["result"]["challengeBlob"], "approveBlob": approval["result"]["approveBlob"],
            "workerUrl": url,
        })).await;
        assert_eq!(joined["result"]["enrolled"], true, "{joined}");
        let b_id = bytes::<16>(&read_keystore(&b.temp_dir), "device_pseudonym");
        assert_ne!(a_id, b_id);
        let (_, chain) = tokio::task::block_in_place(|| cloud_v2::worker_chain(&client, account));
        assert_eq!(chain[2].parent, lock_head);
        assert!(matches!(chain[2].body, RecordBody::RosterAdd { device_pseudonym, .. } if device_pseudonym == b_id));
        assert_eq!(bytes::<32>(&read_keystore(&b.temp_dir), "control_head"), record_hash(&chain[2]));

        b.vault.state().no_recovery_key = true;
        let revoked = rpc(&mut cb, rb, 24, "engram.revoke", json!({
            "devicePseudonym": hex(&a_id), "confirm": true, "workerUrl": url, "accountJwt": jwt,
        })).await;
        assert_eq!(revoked["result"]["rotation"], "landed", "{revoked}");
        let (_, chain) = tokio::task::block_in_place(|| cloud_v2::worker_chain(&client, account));
        let roster = verify_chain(&chain).unwrap();
        assert_eq!(roster.key_epoch, 1);
        assert_eq!(roster.devices.values().copied().collect::<Vec<_>>(), vec![b_id]);
        assert_eq!(engram_core::control::recovery_lock_entries(&chain).collect::<Vec<_>>(), vec![(1, ENTRY)]);
        assert_eq!(bytes::<32>(&read_keystore(&b.temp_dir), "control_head"), roster.head);

        cloud_v2::back_up_and_restore_after_rotation(&mut cb, rb, &b.temp_dir, &url, jwt, a_id, b_id, 30).await;
    });
}
