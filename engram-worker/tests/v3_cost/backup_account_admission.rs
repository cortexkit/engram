use super::*;
use engram_core::{client_ops, signed_req, ulid};
use std::time::Instant;

const HEADER: &str = "x-engram-account-token";

struct Recorded {
    samples: Value,
    now: u64,
    account: [u8; 16],
    current: [u8; 16],
}

impl Recorded {
    fn new() -> Self {
        // The account service recorded these credentials with its public test key.
        let samples: Value =
            serde_json::from_str(include_str!("../fixtures/backup_account_tokens.json")).unwrap();
        let good = &samples["backup_tokens"]["good"];
        Self {
            now: samples["clock_ms"].as_u64().unwrap(),
            account: ulid::decode(good["account"].as_str().unwrap()).unwrap(),
            current: ulid::decode(good["device"].as_str().unwrap()).unwrap(),
            samples,
        }
    }

    fn start(&self) -> WorkerHarness {
        WorkerHarness::start_with_account_service_keys(
            runtime_or_skip().expect("backup account admission requires workerd"),
            self.samples["jwks"]["keys"].as_array().unwrap(),
        )
        .unwrap()
    }

    fn token(&self, label: &str) -> &str {
        self.samples["backup_tokens"][label]["jwt"]
            .as_str()
            .unwrap()
    }

    fn request(&self, acct: &Acct, nonce: u8) -> Vec<u8> {
        client_ops::device_auth(
            &acct.key,
            &client_ops::OpContext {
                account_id: acct.id,
                control_head: acct.head,
                account_generation: 0,
                expiry_do_ms: self.now + 120_000,
            },
            "engram-worker",
            900,
            [nonce; 16],
            [nonce; 24],
        )
        .unwrap()
    }

    fn send(&self, acct: &Acct, body: Vec<u8>, token: Option<&str>) -> Response {
        let mut request = acct
            .http
            .post(acct.url("auth"))
            .header("x-engram-test-now-ms", self.now)
            .body(body);
        if let Some(token) = token {
            request = request.header(HEADER, token);
        }
        let response = request.send().unwrap();
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
        response
    }

    fn mint(&self, acct: &Acct, nonce: u8, token: Option<&str>) -> Response {
        self.send(acct, self.request(acct, nonce), token)
    }
}

fn stub(acct: &Acct, op: &str, mut data: Value) -> Value {
    data["account"] = json!(ulid::encode(acct.id));
    let response = acct
        .client
        .post_v2(
            acct.id,
            "test-usage",
            &json!({"op":"stub","path":format!("/__stub/{op}"),"body":data}),
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    response.json().unwrap()
}

fn rule(acct: &Acct, key: [u8; 16], mut rule: Value) {
    rule["keyId"] = json!(ulid::encode(key));
    stub(acct, "rules", json!({"computerCounts":rule}));
}

fn seen(acct: &Acct) -> Value {
    stub(acct, "received", json!({}))["computerChecks"].clone()
}

fn saved(acct: &Acct) -> Option<String> {
    let rows = acct.fixture(json!({"action":"query", "sql":format!(
        "SELECT lower(hex(key_id)) AS key_id FROM v2_backup_account_keys WHERE device=x'{}'",
        hex_of(&acct.device)
    )}));
    rows[0]["key_id"].as_str().map(str::to_owned)
}

fn accepted(response: Response) -> (u64, u64) {
    let status = response.status();
    let reads = header_u64(&response, "x-engram-rows-read").unwrap();
    let writes = header_u64(&response, "x-engram-rows-written").unwrap();
    let body = response.text().unwrap();
    assert_eq!(status, 200, "{body}");
    assert!(serde_json::from_str::<Value>(&body).unwrap()["token"].is_string());
    (reads, writes)
}

fn refused(response: Response, status: u16, code: &str) {
    assert_eq!(response.status(), status);
    let body: Value = serde_json::from_str(&response.text().unwrap()).unwrap();
    assert_eq!(body, json!({"code":code}));
}

#[test]
fn backup_auth_without_a_valid_token_or_saved_key_does_not_ask() {
    let fixture = Recorded::new();
    let harness = fixture.start();
    let acct = open(&harness, fixture.account, [0x81; 32]);
    rule(
        &acct,
        fixture.current,
        json!({"reply":{"ok":true,"counts":false,"deletion_asked":false}}),
    );

    let good = fixture.token("good");
    let signature = good.rsplit_once('.').unwrap().1;
    let mut invalid_signature = good.as_bytes().to_vec();
    let position = good.len() - signature.len();
    invalid_signature[position] = if invalid_signature[position] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let invalid_signature = std::str::from_utf8(&invalid_signature).unwrap();
    for (nonce, token) in [
        (1, None),
        (2, Some(fixture.token("expired"))),
        (3, Some("unreadable")),
        (4, Some(invalid_signature)),
        (5, fixture.samples["restore_token"].as_str()),
    ] {
        accepted(fixture.mint(&acct, nonce, token));
    }
    refused(
        fixture.mint(&acct, 6, Some(fixture.token("of_another_account"))),
        403,
        "computer_left_account",
    );
    assert_eq!(seen(&acct), json!([]));
    assert_eq!(saved(&acct), None);
}

#[test]
fn backup_auth_checks_the_signature_and_consumes_the_nonce_before_asking() {
    let fixture = Recorded::new();
    let harness = fixture.start();
    let acct = open(&harness, fixture.account, [0x82; 32]);
    let good = fixture.token("good");
    rule(
        &acct,
        fixture.current,
        json!({"reply":{"ok":true,"counts":false,"deletion_asked":false}}),
    );

    let body = fixture.request(&acct, 1);
    let mut forged = body.clone();
    let end = 4 + u32::from_le_bytes(body[..4].try_into().unwrap()) as usize;
    let mut signed = signed_req::req_from_bytes(&body[4..end]).unwrap();
    signed.sig[0] ^= 1;
    forged[4..end].copy_from_slice(&signed_req::req_to_bytes(&signed));
    refused(
        fixture.send(&acct, forged, Some(good)),
        409,
        "device_auth_refused:Req(BadSignature)",
    );
    assert_eq!(seen(&acct), json!([]));
    refused(
        fixture.send(&acct, body.clone(), Some(good)),
        403,
        "computer_left_account",
    );
    refused(
        fixture.send(&acct, body, Some(good)),
        409,
        "device_auth_fence:NonceReplayed",
    );
    assert_eq!(seen(&acct), json!([ulid::encode(fixture.current)]));
    assert_eq!(saved(&acct), None);
}

#[test]
fn backup_auth_checks_the_saved_key_and_lets_a_rejoined_computer_replace_it() {
    let fixture = Recorded::new();
    let harness = fixture.start();
    let acct = open(&harness, fixture.account, [0x83; 32]);
    let old = [0x84; 16];
    acct.fixture(json!({"action":"sql", "sql":format!(
        "INSERT INTO v2_backup_account_keys(device,key_id) VALUES(x'{}',x'{}')",
        hex_of(&acct.device), hex_of(&old)
    )}));

    rule(
        &acct,
        old,
        json!({"reply":{"ok":true,"counts":false,"deletion_asked":false}}),
    );
    refused(fixture.mint(&acct, 1, None), 403, "computer_left_account");
    refused(
        fixture.mint(&acct, 2, Some(fixture.token("expired"))),
        403,
        "computer_left_account",
    );
    assert_eq!(saved(&acct), Some(hex_of(&old)));
    rule(
        &acct,
        fixture.current,
        json!({"reply":{"ok":true,"counts":true,"deletion_asked":false}}),
    );
    accepted(fixture.mint(&acct, 3, Some(fixture.token("good"))));
    assert_eq!(saved(&acct), Some(hex_of(&fixture.current)));
    accepted(fixture.mint(&acct, 4, None));
    assert_eq!(
        seen(&acct),
        json!([
            ulid::encode(old),
            ulid::encode(old),
            ulid::encode(fixture.current),
            ulid::encode(fixture.current)
        ])
    );
}

#[test]
fn backup_auth_lets_no_answer_through_without_saving_an_unconfirmed_key() {
    let fixture = Recorded::new();
    let harness = fixture.start();
    let acct = open(&harness, fixture.account, [0x85; 32]);
    for (nonce, answer) in [
        (1, json!({"reply":null})),
        (2, json!({"throw":true})),
        (
            3,
            json!({"delay":6500,"reply":{"ok":true,"counts":false,"deletion_asked":false}}),
        ),
    ] {
        rule(&acct, fixture.current, answer);
        let start = Instant::now();
        accepted(fixture.mint(&acct, nonce, Some(fixture.token("good"))));
        if nonce == 3 {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "a slow negative answer must not hold up the mint"
            );
        }
    }
    assert_eq!(saved(&acct), None);
    assert_eq!(seen(&acct), json!(vec![ulid::encode(fixture.current); 3]));
}

#[test]
fn backup_auth_does_not_write_an_unchanged_key_and_uses_counts_during_deletion() {
    let fixture = Recorded::new();
    let harness = fixture.start();
    let acct = open(&harness, fixture.account, [0x86; 32]);
    let good = fixture.token("good");
    accepted(fixture.mint(&acct, 1, None));
    let (baseline_reads, baseline_writes) = accepted(fixture.mint(&acct, 2, None));
    rule(
        &acct,
        fixture.current,
        json!({"reply":{"ok":true,"counts":true,"deletion_asked":false}}),
    );
    let (_, learned_writes) = accepted(fixture.mint(&acct, 3, Some(good)));
    // Workerd counts the inserted row and its primary-key index as separate writes.
    assert_eq!(learned_writes, baseline_writes + 2);
    assert_eq!(saved(&acct), Some(hex_of(&fixture.current)));

    rule(
        &acct,
        fixture.current,
        json!({"reply":{"ok":true,"counts":true,"deletion_asked":true}}),
    );
    let (reads, writes) = accepted(fixture.mint(&acct, 4, Some(good)));
    assert_eq!(
        writes, baseline_writes,
        "the already recorded key must not be written again"
    );
    assert!(
        reads <= baseline_reads + 1,
        "the warm mint may only add a keyed membership read"
    );
    rule(
        &acct,
        fixture.current,
        json!({"reply":{"ok":true,"counts":false,"deletion_asked":true}}),
    );
    refused(fixture.mint(&acct, 5, None), 403, "computer_left_account");
    assert_eq!(seen(&acct), json!(vec![ulid::encode(fixture.current); 3]));
}
