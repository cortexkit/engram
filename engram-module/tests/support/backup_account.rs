//! Local account-service double for the daemon's first-computer setup test.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::{Signer, SigningKey};
use engram_core::jwt::b64url_encode;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

const ENABLE: &str = "/v1/machine/backup-enable";
const CREDIT: &str = "/v1/machine/credit";

pub(crate) struct AccountService {
    pub(crate) url: String,
    state: Arc<Mutex<Calls>>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct Calls {
    bound: BTreeMap<String, Value>,
    exchange_count: usize,
    backup_exists: bool,
}

impl AccountService {
    pub(crate) async fn start(account: String, read: String, enable: Vec<String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(Calls::default()));
        let calls = Arc::clone(&state);
        let vectors: Value = serde_json::from_slice(include_bytes!(
            "../fixtures/account-backup-enable-v1/samples.json"
        ))
        .unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut reader = BufReader::new(&mut socket);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap() == 0 {
                    continue;
                }
                let mut words = line.split_whitespace();
                let method = words.next().unwrap();
                let path = words.next().unwrap();
                let mut headers = BTreeMap::new();
                loop {
                    let mut line = String::new();
                    assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    let (key, value) = line.trim_end().split_once(": ").unwrap();
                    headers.insert(key.to_ascii_lowercase(), value.to_owned());
                }
                let bearer = headers
                    .get("authorization")
                    .and_then(|v| v.strip_prefix("Bearer "));
                let mut input = vec![
                    0;
                    headers
                        .get("content-length")
                        .map_or(0, |v| v.parse().unwrap())
                ];
                reader.read_exact(&mut input).await.unwrap();
                let (status, body) = match (method, path) {
                    ("GET", route @ (ENABLE | CREDIT))
                        if bearer == Some(&read) && input.is_empty() =>
                    {
                        let name = match route {
                            CREDIT => "machine_credit",
                            _ if calls.lock().unwrap().backup_exists => "get_backup_exists_known",
                            _ => "get_clear",
                        };
                        (
                            200,
                            vectors["cases"][name]["reply"]["body"]
                                .as_str()
                                .unwrap()
                                .to_owned(),
                        )
                    }
                    ("POST", ENABLE)
                        if bearer
                            .is_some_and(|token| enable.iter().any(|allowed| token == allowed)) =>
                    {
                        let bearer = bearer.unwrap();
                        let input = serde_json::from_slice(&input).unwrap_or(Value::Null);
                        let mut calls = calls.lock().unwrap();
                        if !valid_tuple(&input) {
                            (400, json!({"error":"invalid_request"}).to_string())
                        } else if calls.bound.get(bearer).is_some_and(|bound| bound != &input) {
                            (409, json!({"error":"token_bound"}).to_string())
                        } else {
                            calls
                                .bound
                                .entry(bearer.to_owned())
                                .or_insert_with(|| input.clone());
                            calls.exchange_count += 1;
                            let iat = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap()
                                .as_secs();
                            let jwt = sign_attestation(&account, &input, iat);
                            (200, json!({"attestation":jwt,"expires_at_ms":(iat + 300) * 1000,"notified":"none"}).to_string())
                        }
                    }
                    _ => (401, json!({"error":"auth_failed"}).to_string()),
                };
                let head = format!("HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len());
                socket.write_all(head.as_bytes()).await.unwrap();
                socket.write_all(body.as_bytes()).await.unwrap();
            }
        });
        Self { url, state, task }
    }

    /// From now on, the account has a backup that another computer started.
    pub(crate) fn has_a_backup(&self) {
        self.state.lock().unwrap().backup_exists = true;
    }

    pub(crate) fn exchanges(&self) -> usize {
        self.state.lock().unwrap().exchange_count
    }
}

impl Drop for AccountService {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn valid_tuple(input: &Value) -> bool {
    input.as_object().is_some_and(|object| {
        object.len() == 3
            && ["wrapper_locator", "wrapper_ct_hash", "genesis_hash"]
                .iter()
                .all(|field| {
                    input[field]
                        .as_str()
                        .and_then(engram_core::jwt::b64url_decode)
                        .is_some_and(|decoded| decoded.len() == 32)
                })
    })
}

fn sign_attestation(account: &str, input: &Value, iat: u64) -> String {
    // This seed and key id belong only to WorkerHarness's local JWKS server.
    let signer = SigningKey::from_bytes(&[0xA5; 32]);
    let header = json!({"alg":"EdDSA","kid":"engram-real-worker-e2e"});
    let payload = json!({
        "iss":"https://account.cortexkit.io", "aud":"cortexkit-account:engram-enable", "purpose":"engram-enable",
        "sub": account, "account_id": account, "iat":iat, "exp":iat + 300, "jti":"fixture-attestation",
        "wrapper_locator":input["wrapper_locator"],"wrapper_ct_hash":input["wrapper_ct_hash"],"genesis_hash":input["genesis_hash"],
    });
    let input = format!(
        "{}.{}",
        b64url_encode(header.to_string().as_bytes()),
        b64url_encode(payload.to_string().as_bytes())
    );
    format!(
        "{input}.{}",
        b64url_encode(&signer.sign(input.as_bytes()).to_bytes())
    )
}
