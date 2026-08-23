//! Probe the genesis refusal WITHOUT spending an engram-enable ceremony.
//!
//! `publish_generation` swallows a 409 from genesis on the theory that it means
//! "already created" and is therefore idempotent. But every `Precondition`
//! refusal in `genesis_create` is a 409 -- wrong account, wrong signer, missing
//! attestation, non-binding attestation -- so the one arm that was meant to
//! absorb a retry absorbs the entire diagnosis. Chain stays empty, the client
//! reports the pre-genesis mint failure, and the actual reason exists nowhere.
//!
//! This sends the same signed GENESIS_CREATE the daemon sends, deliberately
//! WITHOUT the attestation header, and prints the refusal verbatim. The refusal
//! text is the discriminator:
//!
//!   "genesis requires an engram-enable attestation"
//!        -> the path is clean and the attestation is the only remaining gate
//!   "account already created"
//!        -> the durable object kept a roster across the purge (the real defect)
//!   "genesis names a different account" / "envelope signer must be genesis device"
//!        -> the keystore and the account id disagree
//!
//! Read-only in the sense that matters: an unattested genesis cannot be
//! accepted while enforcement is on, so this cannot create the account by
//! accident.
use std::path::PathBuf;

use engram_core::client_ops::OpContext;
use engram_core::{client_ops, control};

/// `curl` via std::process, matching head_probe.rs and cloud_smoke.rs: this
/// crate carries no HTTP client and a probe should not add one.
fn curl_post(url: &str, jwt: &str, body: &[u8]) -> (u16, String) {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("curl")
        .args([
            "-s",
            "-o",
            "/tmp/genesis-probe-body.txt",
            "-w",
            "%{http_code}",
            "-X",
            "POST",
            "-H",
            &format!("Authorization: Bearer {jwt}"),
            "--data-binary",
            "@-",
            url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn curl");
    child
        .stdin
        .as_mut()
        .expect("curl stdin")
        .write_all(body)
        .expect("write body");
    let out = child.wait_with_output().expect("curl");
    let status = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .unwrap_or(0);
    let text = std::fs::read_to_string("/tmp/genesis-probe-body.txt").unwrap_or_default();
    (status, text)
}

fn main() {
    let home = PathBuf::from(std::env::var("HOME").unwrap());
    let ks: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(home.join(".local/share/cortexkit/engram/keystore.json"))
            .expect("keystore"),
    )
    .expect("keystore json");

    let field = |key: &str| -> Vec<u8> {
        ks[key]
            .as_array()
            .unwrap_or_else(|| panic!("{key} missing"))
            .iter()
            .map(|v| v.as_u64().unwrap() as u8)
            .collect()
    };

    let mut account_id = [0u8; 16];
    account_id.copy_from_slice(&field("account_id"));
    let mut device_seed = [0u8; 32];
    device_seed.copy_from_slice(&field("device_seed"));
    let genesis_wire = field("genesis_wire");

    let account_hex = account_id
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();

    // Confirm the record decodes and name its hash, so a refusal about binding
    // can be read against a value rather than a guess.
    match control::record_from_bytes(&genesis_wire) {
        Some(record) => {
            let hash = control::record_hash(&record);
            println!(
                "genesis record decodes; record_hash = {}",
                hash.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
        }
        None => {
            println!("GENESIS WIRE DID NOT DECODE -- stop here, the keystore is the problem");
            return;
        }
    }

    let jwt = std::fs::read_to_string(home.join(".local/state/cortexkit-engram/account.jwt"))
        .expect("account jwt")
        .trim()
        .to_string();

    let device_key = ed25519_dalek::SigningKey::from_bytes(&device_seed);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let ctx = OpContext {
        account_id,
        control_head: [0; 32],
        account_generation: 0,
        expiry_do_ms: now_ms + 120_000,
    };
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).expect("OS CSPRNG");
    let body = client_ops::genesis_create(&device_key, &ctx, genesis_wire, nonce);

    let base = std::env::var("ENGRAM_WORKER_URL")
        .unwrap_or_else(|_| "https://old-cloud.example".to_string());
    let url = format!("{base}/account/{account_hex}/op");
    println!("POST {url}  (no attestation header, deliberately)");

    let (status, text) = curl_post(&url, &jwt, &body);
    // Status 0 is a TRANSPORT failure, not a refusal -- a wrong hostname has
    // read as a refusal here before.
    if status == 0 {
        println!("TRANSPORT FAILED (not a refusal); check the hostname");
        return;
    }
    println!("HTTP {status}");
    println!("BODY {text}");
}
