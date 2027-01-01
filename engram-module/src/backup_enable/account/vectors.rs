use super::*;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const VECTORS: &[u8] =
    include_bytes!("../../../tests/fixtures/account-backup-enable-v1/samples.json");

#[test]
fn tagged_tokens_and_exact_request_bindings_have_valid_fixture_signatures() {
    use ed25519_dalek::{Signature, VerifyingKey};
    use engram_core::jwt::{b64url_decode, b64url_encode, parse_jwks, verify_attestation};
    let vectors: Value = serde_json::from_slice(VECTORS).unwrap();
    let jwks = parse_jwks(&vectors["jwks"].to_string()).unwrap();
    let computer = VerifyingKey::from_bytes(
        &engram_core::wire_hex::decode::<32>(vectors["computer_public_key_hex"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    let test_key = VerifyingKey::from_bytes(
        &b64url_decode(vectors["jwks"]["keys"][0]["x"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    for (name, exchange) in vectors["exchanges"].as_object().unwrap() {
        let proof: Value =
            serde_json::from_str(exchange["token"]["request"]["body"].as_str().unwrap()).unwrap();
        let signature = Signature::from_bytes(
            &engram_core::wire_hex::decode::<64>(proof["sig_hex"].as_str().unwrap()).unwrap(),
        );
        computer
            .verify_strict(
                exchange["transcript"].as_str().unwrap().as_bytes(),
                &signature,
            )
            .unwrap();
        let reply: Value =
            serde_json::from_str(exchange["token"]["reply"]["body"].as_str().unwrap()).unwrap();
        let (signed, signature) = reply["jwt"].as_str().unwrap().rsplit_once('.').unwrap();
        let signature = Signature::from_slice(&b64url_decode(signature).unwrap()).unwrap();
        test_key
            .verify_strict(signed.as_bytes(), &signature)
            .unwrap();
        let claims: Value =
            serde_json::from_slice(&b64url_decode(signed.split_once('.').unwrap().1).unwrap())
                .unwrap();
        let audience = if name == "restore" {
            "cortexkit-engram:restore".into()
        } else {
            format!("cortexkit-account:backup-{name}")
        };
        assert_eq!(claims["aud"], audience);
    }
    for name in ["email", "none", "repeat"] {
        let case = &vectors["cases"][name];
        let reply: Value = serde_json::from_str(case["reply"]["body"].as_str().unwrap()).unwrap();
        let request: Value =
            serde_json::from_str(case["request"]["body"].as_str().unwrap()).unwrap();
        let permission = verify_attestation(
            reply["attestation"].as_str().unwrap(),
            &jwks,
            "https://account.example.test",
            reply["expires_at_ms"].as_u64().unwrap() / 1000 - 1,
            300,
        )
        .unwrap();
        assert_eq!(
            b64url_encode(&permission.wrapper_locator),
            request["wrapper_locator"]
        );
        assert_eq!(
            b64url_encode(&permission.wrapper_ct_hash),
            request["wrapper_ct_hash"]
        );
        assert_eq!(
            b64url_encode(&permission.genesis_hash),
            request["genesis_hash"]
        );
    }
}

async fn replay_case(listener: tokio::net::TcpListener, case: Value) {
    let request = &case["request"];
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut reader = BufReader::new(&mut socket);
    let mut first = String::new();
    reader.read_line(&mut first).await.unwrap();
    assert_eq!(
        first.trim_end(),
        format!(
            "{} {} HTTP/1.1",
            request["method"].as_str().unwrap(),
            request["path"].as_str().unwrap()
        )
    );
    let mut headers = std::collections::BTreeMap::new();
    loop {
        let mut header = String::new();
        assert_ne!(reader.read_line(&mut header).await.unwrap(), 0);
        if header == "\r\n" {
            break;
        }
        let (key, value) = header.trim_end().split_once(": ").unwrap();
        headers.insert(key.to_ascii_lowercase(), value.to_owned());
    }
    for (name, value) in request["headers"].as_object().unwrap() {
        assert_eq!(
            headers.get(&name.to_ascii_lowercase()).map(String::as_str),
            value.as_str()
        );
    }
    let len = headers
        .get("content-length")
        .map_or(0, |n| n.parse().unwrap());
    let mut actual = vec![0; len];
    reader.read_exact(&mut actual).await.unwrap();
    let body = request["body"].as_str().unwrap();
    if body.is_empty() {
        assert!(actual.is_empty());
    } else {
        assert_eq!(
            serde_json::from_slice::<Value>(&actual).unwrap(),
            serde_json::from_str::<Value>(body).unwrap()
        );
    }
    let reply = &case["reply"];
    let body = reply["body"].as_str().unwrap();
    let mut wire = format!(
        "HTTP/1.1 {} Fixture\r\nConnection: close\r\nContent-Length: {}\r\n",
        reply["status"],
        body.len()
    );
    for (name, value) in reply["headers"].as_object().unwrap() {
        wire.push_str(&format!("{name}: {}\r\n", value.as_str().unwrap()));
    }
    wire.push_str("\r\n");
    wire.push_str(body);
    socket.write_all(wire.as_bytes()).await.unwrap();
}

#[tokio::test]
async fn account_client_uses_the_tagged_requests_and_refusals() {
    let vectors: Value = serde_json::from_slice(VECTORS).unwrap();
    assert!(vectors["cases"]
        .get("get_backup_exists_fingerprint")
        .is_some());
    for (name, case) in vectors["cases"].as_object().unwrap() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = Client::new(format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(replay_case(listener, case.clone()));
        let data = &case["request"];
        let mut token = super::super::vault::test_token();
        let bearer = data["headers"]["Authorization"]
            .as_str()
            .map(|value| value.strip_prefix("Bearer ").unwrap());
        if let Some(bearer) = bearer {
            token.jwt = Zeroizing::new(bearer.into());
        }
        let expected = &case["reply"];
        let reply: Value = serde_json::from_str(expected["body"].as_str().unwrap()).unwrap();
        let observed = match (
            data["method"].as_str().unwrap(),
            data["path"].as_str().unwrap(),
        ) {
            ("GET", CREDIT_PATH) => client.credit(&token).await.map(|credit| {
                assert_eq!(
                    credit.offer(vectors["clock_ms"].as_u64().unwrap()),
                    Some(recorded_offer())
                );
            }),
            ("GET", ENABLE_PATH) => client.eligibility(&token).await.map(|value| {
                match value.refusal {
                    Some(EarlyRefusal::OutOfCredit) => {
                        assert_eq!(reply["refusal"], "out_of_credit")
                    }
                    Some(EarlyRefusal::BackupExists) => {
                        assert_eq!(reply["refusal"], "backup_exists")
                    }
                    Some(EarlyRefusal::NotInvited) => {
                        assert_eq!(reply["refusal"], "not_invited")
                    }
                    None => assert!(reply["refusal"].is_null()),
                }
                assert_eq!(
                    value
                        .first_computer
                        .as_ref()
                        .and_then(|v| v.name.as_deref()),
                    reply["first_computer"]["name"].as_str()
                );
                let expected_fingerprint = (name == "get_backup_exists_fingerprint")
                    .then_some("02d449a31fbb267c8f352e9968a79e3e");
                assert_eq!(
                    reply["first_computer"]["fingerprint"].as_str(),
                    expected_fingerprint,
                    "{name}"
                );
                assert_eq!(
                    value.first_computer.and_then(|v| v.fingerprint).as_deref(),
                    expected_fingerprint,
                    "{name}"
                );
            }),
            ("POST", ENABLE_PATH) => {
                let raw = data["body"].as_str().unwrap();
                let body: Value = serde_json::from_str(raw).unwrap();
                match (
                    body["wrapper_locator"].as_str(),
                    body["wrapper_ct_hash"].as_str(),
                    body["genesis_hash"].as_str(),
                ) {
                    (Some(locator), Some(copy), Some(genesis)) if bearer.is_some() => client
                        .enable(
                            &token,
                            &FirstWrite {
                                wrapper_locator: locator.into(),
                                wrapper_ct_hash: copy.into(),
                                genesis_hash: genesis.into(),
                            },
                        )
                        .await
                        .map(|permission| {
                            assert_eq!(
                                permission.jwt.as_str(),
                                reply["attestation"].as_str().unwrap()
                            );
                            assert_eq!(
                                permission.expires_at_ms,
                                reply["expires_at_ms"].as_u64().unwrap()
                            );
                        }),
                    // Replay invalid requests the typed client cannot send.
                    _ => {
                        let mut request = client
                            .http
                            .post(format!("{}{ENABLE_PATH}", client.base))
                            .header("content-type", "application/json")
                            .body(raw.to_owned());
                        if let Some(bearer) = bearer {
                            request = request.bearer_auth(bearer);
                        }
                        send(request).await.map(|_| ())
                    }
                }
            }
            ("POST", path @ "/v1/machine/token/challenge") => {
                // This restore case shares the recording but has no typed backup-enable call.
                let request = client
                    .http
                    .post(format!("{}{path}", client.base))
                    .header("Content-Type", "application/json")
                    .body(data["body"].as_str().unwrap().to_owned());
                send(request).await.map(|_| ())
            }
            other => panic!("unknown tagged request: {other:?}"),
        };
        let status = expected["status"].as_u64().unwrap() as u16;
        if status == 200 {
            assert_eq!(observed, Ok(()), "{name}");
        } else {
            assert_eq!(
                observed,
                Err(Error::Refused {
                    status,
                    code: reply["error"].as_str().unwrap().into(),
                    retry_after_s: reply["retry_after_s"].as_u64(),
                }),
                "{name}"
            );
        }
        server.await.unwrap();
    }
}
