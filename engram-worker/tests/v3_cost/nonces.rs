use super::*;
use engram_core::cloud::{
    gateway::MAX_ENVELOPE_WINDOW_MS,
    rows::PAGE_CAP,
    sync::{self, SyncChallenge},
};

#[test]
fn state_reports_oldest_signin_code_with_one_index_row_read() {
    let harness =
        WorkerHarness::start(runtime_or_skip().expect("nonce SQL requires workerd"), &[]).unwrap();
    let acct = open(&harness, [0x7c; 16], [0x7d; 32]);
    acct.fixture(json!({"action": "sql", "sql": "DELETE FROM v2_nonces"}));
    let state = acct.client.state(acct.id).unwrap();
    assert_eq!(state.status, 200, "{}", state.text());
    assert_eq!(
        state.json().unwrap().get("signin_codes"),
        Some(&Value::Null)
    );

    let oldest = now_ms() - MAX_ENVELOPE_WINDOW_MS - 60_000;
    let recent = now_ms();
    let max = PAGE_CAP + 1;
    acct.fixture(json!({"action":"sql", "sql":format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{max}) \
         INSERT INTO v2_nonces(nonce,seen_at) \
         SELECT CAST(printf('code-%019d',i) AS BLOB), {recent} FROM n \
         UNION ALL SELECT zeroblob(24), {oldest}"
    )}));

    acct.fixture(json!({"action": "trace_clear"}));
    let earliest = now_ms() - MAX_ENVELOPE_WINDOW_MS;
    let state = acct.client.state(acct.id).unwrap();
    let latest = now_ms() - MAX_ENVELOPE_WINDOW_MS;
    assert_eq!(state.status, 200, "{}", state.text());
    let body = state.json().unwrap();
    assert_eq!(body["signin_codes"]["oldest_seen_at"], oldest);
    let cutoff = body["signin_codes"]["expiry_cutoff"].as_u64().unwrap();
    assert!((earliest..=latest).contains(&cutoff), "{body}");

    let trace_id = state.header("x-engram-v3-trace-id").unwrap();
    let trace = acct.fixture(json!({"action": "trace"}));
    let reads = trace["reads_by_statement_calls_rows"][trace_id]
        .as_object()
        .unwrap();
    let nonce_reads: Vec<_> = reads
        .iter()
        .filter(|(sql, _)| sql.contains("v2_nonces"))
        .collect();
    assert_eq!(nonce_reads.len(), 1, "{reads:?}");
    let (sql, calls_and_rows) = nonce_reads[0];
    assert!(sql.contains("INDEXED BY v2_nonces_expiry"), "{sql}");
    assert_eq!(*calls_and_rows, json!([1, 1]), "{sql}");

    acct.fixture(
        json!({"action": "sql", "sql": format!("DELETE FROM v2_nonces WHERE seen_at={oldest}")}),
    );
    let state = acct.client.state(acct.id).unwrap();
    assert_eq!(state.status, 200, "{}", state.text());
    let body = state.json().unwrap();
    assert_eq!(body["signin_codes"]["oldest_seen_at"], recent);
    assert!(body["signin_codes"]["expiry_cutoff"].as_u64().unwrap() <= recent);
}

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
