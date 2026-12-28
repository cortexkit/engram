use super::*;
use engram_core::backup_source::{HEADER_NAME, METADATA_KEY, SEALED_LEN};
use serde_json::{json, Value};

const STALE_HEAD: &str = "x-test-r2-stale-head";
const UNREADABLE_METADATA: &str = "x-test-r2-unreadable-metadata";

fn account_with_r2_fixture() -> Account {
    let mut account = Account::new();
    std::fs::write(
        account.harness.persist_dir().join("read-analytics-test"),
        "",
    )
    .unwrap();
    account.harness.restart().unwrap();
    account
}

fn claim_header(account: &Account, marker: u8, claim: &PublishClaim) -> ClaimHeader {
    account.reserve(marker, claim.wire_len, vec![]);
    let (batch, expires_at, macs) = account.claim(marker, 0, vec![claim.clone()]);
    ClaimHeader {
        batch_id: batch.0,
        object_type: claim.object_type,
        wire_len: claim.wire_len,
        wire_b3: claim.wire_b3,
        expires_at,
        mac: macs[0].0,
    }
}

fn fixture_url(account: &Account, path: &str) -> String {
    format!(
        "{}/__read-analytics-test/{path}",
        account.harness.base_url()
    )
}

fn key_query(account: &Account, id: &[u8; 16]) -> [(&'static str, String); 1] {
    [("key", format!("{}/{}", hex(&account.id), hex(id)))]
}

fn stored_metadata(account: &Account, id: &[u8; 16]) -> Value {
    let response = account
        .http()
        .get(fixture_url(account, "seed-object"))
        .query(&key_query(account, id))
        .send()
        .unwrap()
        .error_for_status()
        .unwrap();
    serde_json::from_slice(&response.bytes().unwrap()).unwrap()
}

fn seed_object(account: &Account, id: &[u8; 16], wire: &[u8], metadata: &Value) {
    account
        .http()
        .put(fixture_url(account, "seed-object"))
        .query(&key_query(account, id))
        .header("x-test-r2-custom-metadata", metadata.to_string())
        .body(wire.to_vec())
        .send()
        .unwrap()
        .error_for_status()
        .unwrap();
}

fn assert_get(response: Response, wire: &[u8], expected: Option<&str>, case: &str) {
    assert_eq!(response.status(), 200, "{case}");
    assert_eq!(
        response
            .headers()
            .get(HEADER_NAME)
            .and_then(|v| v.to_str().ok()),
        expected,
        "{case}"
    );
    assert_eq!(
        response.headers()["x-engram-test-edge-r2-class-b"],
        "1",
        "{case}"
    );
    assert_eq!(response.bytes().unwrap().as_ref(), wire, "{case}");
}

#[test]
fn backup_source_first_put_wins_and_retries_return_the_same_receipt() {
    let account = account_with_r2_fixture();
    let a = "a4".repeat(SEALED_LEN);
    let b = "b7".repeat(SEALED_LEN);
    let legacy = "ab".repeat(120);
    let uppercase = a.to_ascii_uppercase();
    let cases = [
        (
            "absent to present",
            ObjectType::Manifest,
            None,
            Some(a.as_str()),
            None,
        ),
        (
            "present to absent",
            ObjectType::Manifest,
            Some(a.as_str()),
            None,
            Some(a.as_str()),
        ),
        (
            "present to different",
            ObjectType::Manifest,
            Some(a.as_str()),
            Some(b.as_str()),
            Some(a.as_str()),
        ),
        (
            "present to malformed",
            ObjectType::Manifest,
            Some(a.as_str()),
            Some(legacy.as_str()),
            Some(a.as_str()),
        ),
        (
            "legacy length",
            ObjectType::Manifest,
            Some(legacy.as_str()),
            None,
            None,
        ),
        (
            "uppercase",
            ObjectType::Manifest,
            Some(uppercase.as_str()),
            None,
            None,
        ),
        ("chunk", ObjectType::Chunk, Some(a.as_str()), None, None),
    ];
    for (marker, (case, object_type, first, retry, expected)) in (1..).zip(cases) {
        let (claim, wire) = object(&account, marker, object_type);
        let header = claim_header(&account, marker, &claim);
        let put = |value: Option<&str>, write| {
            let mut request = account.put_request(&claim, &wire, &header);
            if let Some(value) = value {
                request = request.header(HEADER_NAME, value);
            }
            let response = request.send().unwrap();
            assert_eq!(response.status(), 200, "{case}");
            assert_eq!(response.headers()["x-engram-test-r2-put"], write, "{case}");
            let receipt: Stored = serde_json::from_slice(&response.bytes().unwrap()).unwrap();
            assert!(receipt.stored, "{case}");
            receipt
        };
        let check_stored = || {
            let metadata = stored_metadata(&account, &claim.object_id);
            assert_eq!(
                metadata.get(METADATA_KEY).map(|v| v.as_str().unwrap()),
                expected,
                "{case}"
            );
            let response = account.client.get_object(&hex(&claim.object_id)).unwrap();
            assert_eq!(response.status, 200, "{case}");
            assert_eq!(response.header(HEADER_NAME), expected, "{case}");
            assert_eq!(response.body, wire, "{case}");
        };
        let receipt = put(first, "attempted");
        check_stored();
        assert_eq!(put(retry, "skipped"), receipt, "{case}");
        check_stored();
    }
}

#[test]
fn backup_source_losing_conditional_put_checks_only_the_binding() {
    let account = account_with_r2_fixture();
    let (claim, wire) = object(&account, 1, ObjectType::Manifest);
    let header = claim_header(&account, 1, &claim);
    let winner = "a4".repeat(SEALED_LEN);
    let loser = "b7".repeat(SEALED_LEN);
    let put = |value: &str| {
        account
            .put_request(&claim, &wire, &header)
            .header(HEADER_NAME, value)
    };

    let first = put(&winner).send().unwrap().error_for_status().unwrap();
    let stored: Stored = serde_json::from_slice(&first.bytes().unwrap()).unwrap();
    // Hide the winner from the initial HEAD only. R2 still enforces the
    // conditional write, and the second HEAD sees the actual winner.
    let race = put(&loser).header(STALE_HEAD, "1").send().unwrap();
    assert_eq!(race.status(), 200);
    assert_eq!(race.headers()["x-engram-test-r2-put"], "attempted");
    assert_eq!(race.headers()["x-engram-test-edge-r2-class-b"], "2");
    assert_eq!(
        serde_json::from_slice::<Stored>(&race.bytes().unwrap()).unwrap(),
        stored
    );
    let mut metadata = stored_metadata(&account, &claim.object_id);
    assert_eq!(metadata[METADATA_KEY], winner);

    // Change only the stored batch binding. Both HEAD paths must reject it.
    let bind = metadata["bind"].as_str().unwrap();
    let different = if bind.starts_with('0') { "1" } else { "0" };
    metadata["bind"] = json!(format!("{different}{}", &bind[1..]));
    seed_object(&account, &claim.object_id, &wire, &metadata);
    let check_conflict = |response: Response, heads: &str| {
        assert_eq!(response.status(), 409);
        assert_eq!(response.headers()["x-engram-test-edge-r2-class-b"], heads);
        refusal(response, "object_exists");
    };
    check_conflict(put(&loser).send().unwrap(), "1");
    check_conflict(put(&loser).header(STALE_HEAD, "1").send().unwrap(), "2");
    assert_eq!(stored_metadata(&account, &claim.object_id), metadata);
}

#[test]
fn backup_source_get_ignores_bad_or_unreadable_metadata_and_meters_the_body() {
    let account = account_with_r2_fixture();
    let http = account.http();
    let id = [1; 16];
    let wire = b"unchanged object body";
    let valid = "a4".repeat(SEALED_LEN);
    let get = || {
        http.get(format!("{}/o/{}", account.harness.base_url(), hex(&id)))
            .bearer_auth(account.client.worker_token().unwrap())
    };
    seed_object(&account, &id, wire, &json!({}));
    assert_get(get().send().unwrap(), wire, None, "no metadata");

    seed_object(
        &account,
        &id,
        wire,
        &json!({(METADATA_KEY): "ab".repeat(120)}),
    );
    assert_get(get().send().unwrap(), wire, None, "invalid stored metadata");

    seed_object(&account, &id, wire, &json!({(METADATA_KEY): &valid}));
    assert_get(
        get().send().unwrap(),
        wire,
        Some(&valid),
        "valid stored metadata",
    );
    assert_get(
        get().header(UNREADABLE_METADATA, "1").send().unwrap(),
        wire,
        None,
        "unreadable metadata",
    );

    let response = http.get(fixture_url(&account, "points")).send().unwrap();
    assert_eq!(response.status(), 200);
    let points: Value = serde_json::from_slice(&response.bytes().unwrap()).unwrap();
    let point = json!({"indexes": [hex(&account.id)], "doubles": [1, wire.len()], "blobs": []});
    assert_eq!(points, json!([point, point, point, point]));
}
