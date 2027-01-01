use super::*;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

fn credit(mode: &str, from: &str, markup: u64) -> Credit {
    serde_json::from_value(json!({
        "credit": {"mode":mode,"state":"ok","since_ms":null,"delete_after_ms":null,"version":2},
        "balance": {"granted_nano":"0","spent_nano":"9007199254740993","balance_nano":"-9007199254740993"},
        "grants": [],
        "prices": {"engram": {"r2_storage_byte_hours": [
            {"from":from,"nano_usd":"13","per":"300000000000","markup_percent":markup},
            {"from":"2099-01-01T00:00:00Z","nano_usd":"1","per":"1","markup_percent":0}
        ]}}
    })).unwrap()
}

#[test]
fn storage_price_floors_after_markup_and_keeps_decimal_credit_exact() {
    let offer = credit("prepaid", "1970-01-01T00:00:00Z", 25)
        .offer(1)
        .unwrap();
    assert_eq!(
        serde_json::to_value(offer).unwrap(),
        json!({
            "currency":"USD", "storagePerGbMonthNanos":"39", "creditNanos":"-9007199254740993"
        })
    );
    let no_balance = credit("postpaid", "1970-01-01T00:00:00Z", 25)
        .offer(1)
        .unwrap();
    assert_eq!(
        serde_json::to_value(no_balance).unwrap(),
        json!({
            "currency":"USD", "storagePerGbMonthNanos":"39"
        })
    );
    assert_eq!(credit("prepaid", "2098-01-01T00:00:00Z", 25).offer(1), None);
}

#[test]
fn first_computer_fingerprint_is_optional_and_ignores_invalid_values() {
    let fingerprint = "28dd3344abcdef000000000000000000";
    let original = json!({"name":"Study","sinceMs":42});
    let check = |value: Value, expected: Value| {
        let eligibility: Eligibility = serde_json::from_value(json!({
            "refusal":"backup_exists",
            "first_computer":{"name":"Study","at_ms":42,"fingerprint": value}
        }))
        .unwrap();
        assert!(matches!(
            eligibility.refusal,
            Some(EarlyRefusal::BackupExists)
        ));
        assert_eq!(
            serde_json::to_value(eligibility.first_computer).unwrap(),
            expected
        );
    };
    for invalid in [
        Value::Null,
        json!(123),
        json!({}),
        json!(""),
        json!("28dd3344"),
        json!(fingerprint.to_uppercase()),
        json!(format!("{fingerprint}0")),
        json!(fingerprint.replace('a', "g")),
    ] {
        check(invalid, original.clone());
    }
    check(
        json!(fingerprint),
        json!({"name":"Study","sinceMs":42,"fingerprint":fingerprint}),
    );
}

#[tokio::test]
async fn account_exchange_sends_exact_binding_and_keeps_refusal() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = Client::new(format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(async move {
        for expected in [
            "GET /v1/machine/backup-enable",
            "GET /v1/machine/credit",
            "POST /v1/machine/backup-enable",
            "POST /v1/machine/backup-enable",
        ] {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut headers = Vec::new();
            loop {
                let mut line = String::new();
                assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                headers.push(line.trim_end().to_owned());
            }
            assert_eq!(headers[0], format!("{expected} HTTP/1.1"));
            let len: usize = headers
                .iter()
                .find_map(|line| line.strip_prefix("content-length: "))
                .unwrap_or("0")
                .parse()
                .unwrap();
            let mut body = vec![0; len];
            reader.read_exact(&mut body).await.unwrap();
            let auth = headers
                .iter()
                .find_map(|line| line.strip_prefix("authorization: "));
            let (status, reply) = match (expected, auth) {
                ("GET /v1/machine/backup-enable", Some("Bearer fixture.read.token")) => {
                    assert!(body.is_empty());
                    (
                        "200 OK",
                        json!({"refusal":"backup_exists","first_computer":{"name":"Study","at_ms":42}}),
                    )
                }
                ("GET /v1/machine/credit", Some("Bearer fixture.read.token")) => {
                    assert!(body.is_empty());
                    ("403 Forbidden", json!({"error":"account_not_active"}))
                }
                ("POST /v1/machine/backup-enable", Some("Bearer fixture.enable.token")) => {
                    assert_eq!(
                        serde_json::from_slice::<Value>(&body).unwrap(),
                        json!({
                            "wrapper_locator":"a", "wrapper_ct_hash":"b", "genesis_hash":"c"
                        })
                    );
                    (
                        "200 OK",
                        json!({"attestation":"fixture.attestation.jwt","expires_at_ms":120,"notified":"none"}),
                    )
                }
                _ => ("401 Unauthorized", json!({"error":"auth_failed"})),
            };
            let reply = reply.to_string();
            socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{reply}", reply.len()).as_bytes()).await.unwrap();
        }
    });
    let mut token = super::super::vault::test_token();
    let eligibility = client.eligibility(&token).await.unwrap();
    assert!(matches!(
        eligibility.refusal,
        Some(EarlyRefusal::BackupExists)
    ));
    assert_eq!(
        serde_json::to_value(eligibility.first_computer).unwrap(),
        json!({"name":"Study","sinceMs":42})
    );
    assert!(
        matches!(client.credit(&token).await, Err(Error::Refused { status: 403, code, .. }) if code == "account_not_active")
    );
    let binding = FirstWrite {
        wrapper_locator: "a".into(),
        wrapper_ct_hash: "b".into(),
        genesis_hash: "c".into(),
    };
    assert!(
        matches!(client.enable(&token, &binding).await, Err(Error::Refused { status: 401, code, .. }) if code == "auth_failed")
    );
    token.jwt = Zeroizing::new("fixture.enable.token".into());
    let reply = client.enable(&token, &binding).await.unwrap();
    assert_eq!(reply.jwt.as_str(), "fixture.attestation.jwt");
    assert_eq!(reply.expires_at_ms, 120);
    server.await.unwrap();
}
