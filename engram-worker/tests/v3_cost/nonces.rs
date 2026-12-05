use super::*;
use engram_core::cloud::{
    gateway::MAX_ENVELOPE_WINDOW_MS,
    rows::PAGE_CAP,
    sync::{self, SyncChallenge},
};

#[test]
fn token_mint_and_sync_prune_bounded_nonce_pages_without_allowing_replay() {
    let harness =
        WorkerHarness::start(runtime_or_skip().expect("nonce SQL requires workerd"), &[]).unwrap();
    let acct = open(&harness, [0x79; 16], [0x7a; 32]);
    let old = now_ms() - MAX_ENVELOPE_WINDOW_MS - 60_000;
    let max = PAGE_CAP + 1;
    acct.fixture(json!({"action":"sql", "sql":format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{max}) \
         INSERT INTO v2_nonces(nonce,seen_at) SELECT CAST(printf('old-%020d',i) AS BLOB), {old} FROM n"
    )}));
    let old_count = || {
        acct.fixture(json!({"action":"query", "sql":format!(
            "SELECT COUNT(*) AS n FROM v2_nonces WHERE seen_at<={old}"
        )}))[0]["n"]
            .as_u64()
            .unwrap()
    };
    assert_eq!(old_count(), max as u64);
    let context = engram_core::client_ops::OpContext {
        account_id: acct.id,
        control_head: acct.head,
        account_generation: 0,
        expiry_do_ms: now_ms() + 120_000,
    };
    let body = engram_core::client_ops::device_auth(
        &acct.key,
        &context,
        "engram-worker",
        900,
        [1; 16],
        [2; 24],
    )
    .unwrap();
    let minted = acct.client.post_device_auth(acct.id, body.clone()).unwrap();
    assert_eq!(minted.status, 200, "{}", minted.text());
    assert_eq!(old_count(), 1, "one mint may delete only one nonce page");
    let replay = acct.client.post_device_auth(acct.id, body).unwrap();
    assert_eq!(replay.status, 409, "{}", replay.text());
    assert_eq!(
        replay.json().unwrap()["code"],
        "device_auth_fence:NonceReplayed"
    );

    let challenge = acct
        .client
        .get_v2_with_header(
            acct.id,
            "sync-challenge",
            V2Credential::None,
            "x-engram-device-key",
            &hex_of(&acct.key.verifying_key().to_bytes()),
        )
        .unwrap();
    assert_eq!(challenge.status, 200, "{}", challenge.text());
    let challenge: SyncChallenge = serde_json::from_slice(&challenge.body).unwrap();
    let request = sync::sign_request(&acct.key, challenge, now_ms(), [0x7b; 32]);
    let request = serde_json::to_value(request).unwrap();
    let sync = acct
        .client
        .post_v2(acct.id, "sync", &request, V2Credential::None)
        .unwrap();
    assert_eq!(sync.status, 200, "{}", sync.text());
    assert_eq!(old_count(), 0, "normal sync continues pruning");
    let replay = acct
        .client
        .post_v2(acct.id, "sync", &request, V2Credential::None)
        .unwrap();
    assert_eq!(replay.status, 409, "{}", replay.text());
    assert_eq!(replay.json().unwrap()["code"], "challenge_consumed");
}
