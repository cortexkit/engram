//! READ-ONLY probe: what does the cloud say this device's head is?
//!
//! `reservation not admissible` has TWO causes and the error string
//! does not distinguish them. The reservation is either FINALIZED
//! (state 1 — the head CAS ALREADY LANDED and the module does not know)
//! or EXPIRED (state 3 — it lapsed and a fresh attempt is needed).
//!
//! THE TWO WANT OPPOSITE REMEDIES: the first is reconciled by marking
//! the generation published, the second by retrying under a new attempt
//! number. Retrying a landed publication and reconciling a lapsed one
//! are both wrong, so guessing is not an option.
//!
//! The head cell discriminates them: if it already names the staged
//! generation's manifest commit hash, the publication landed.
//!
//! Mints its own worker token from the keystore exactly as the daemon
//! does, so this reads what the daemon reads rather than a neighbouring
//! fact. Reads only: /account/<id>/device-auth (mint) and
//! /account/<id>/state.

use engram_core::{client_ops, client_ops::OpContext};

/// `curl` via std::process, matching cloud_smoke.rs: this crate carries
/// no HTTP client and a read-only probe should not add one.
fn curl(args: &[&str]) -> (u16, Vec<u8>) {
    let out = std::process::Command::new("curl")
        .arg("-s")
        .arg("-w")
        .arg("\n%{http_code}")
        .args(args)
        .output()
        .expect("curl runs");
    let body = out.stdout;
    let split = body.iter().rposition(|&b| b == b'\n').expect("status line");
    let code: u16 = std::str::from_utf8(&body[split + 1..])
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    (code, body[..split].to_vec())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let dir = std::env::args()
        .nth(1)
        .expect("usage: head_probe <module-data-dir> [expected-commit-hash-hex]");
    let expect_commit = std::env::args().nth(2);

    let raw = std::fs::read_to_string(format!("{dir}/keystore.json")).expect("keystore readable");
    let ks: serde_json::Value = serde_json::from_str(&raw).expect("keystore parses");
    let arr = |key: &str| -> Vec<u8> {
        ks[key]
            .as_array()
            .unwrap_or_else(|| panic!("keystore.{key}"))
            .iter()
            .map(|v| v.as_u64().unwrap() as u8)
            .collect()
    };
    let account_id: [u8; 16] = arr("account_id").try_into().expect("account_id 16");
    let pseudonym: [u8; 16] = arr("device_pseudonym").try_into().expect("pseudonym 16");
    let control_head: [u8; 32] = arr("control_head").try_into().expect("control_head 32");
    let seed: [u8; 32] = arr("device_seed").try_into().expect("device_seed 32");
    let generation = ks["account_generation"].as_u64().unwrap_or(0) as u32;

    let base = std::env::var("ENGRAM_WORKER_URL")
        .unwrap_or_else(|_| "https://engram-worker.ufukaltinok.workers.dev".to_string());

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let context = OpContext {
        account_id,
        control_head,
        account_generation: generation,
        expiry_do_ms: now_ms + 120_000,
    };
    let mut idem = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut idem).unwrap();
    getrandom::getrandom(&mut nonce).unwrap();
    let body = client_ops::device_auth(&key, &context, "engram-worker", 900, idem, nonce);

    let body_path = std::env::temp_dir().join("engram-head-probe-mint.bin");
    std::fs::write(&body_path, &body).expect("stage mint body");
    let (mint_status, mint_body) = curl(&[
        "-X",
        "POST",
        "--data-binary",
        &format!("@{}", body_path.display()),
        &format!("{base}/account/{}/device-auth", hex(&account_id)),
    ]);
    let _ = std::fs::remove_file(&body_path);
    let mint_text = String::from_utf8_lossy(&mint_body).to_string();
    if mint_status != 200 {
        println!("MINT REFUSED {mint_status}: {mint_text}");
        return;
    }
    let token = serde_json::from_str::<serde_json::Value>(&mint_text)
        .ok()
        .and_then(|v| v["token"].as_str().map(str::to_string))
        .expect("mint response carries a token");
    println!("minted worker token ok");

    let (status, state_body) = curl(&[
        "-H",
        &format!("authorization: Bearer {token}"),
        &format!("{base}/account/{}/state", hex(&account_id)),
    ]);
    let text = String::from_utf8_lossy(&state_body).to_string();
    if status != 200 {
        println!("STATE REFUSED {status}: {text}");
        return;
    }
    let state: serde_json::Value = serde_json::from_str(&text).expect("state json");

    println!("generation : {}", state["generation"]);
    println!("chainLen   : {}", state["chainLen"]);
    println!("control    : {}", state["control"]);
    println!("usedBytes  : {}", state["usedBytes"]);
    println!("quotaBytes : {}", state["quotaBytes"]);
    println!("our device : {}", hex(&pseudonym));
    println!("heads      :");
    let observed = state["heads"][hex(&pseudonym)]["commitHash"]
        .as_str()
        .map(str::to_string);
    if let Some(map) = state["heads"].as_object() {
        for (p, head) in map {
            let mine = if *p == hex(&pseudonym) {
                " <- ours"
            } else {
                ""
            };
            println!("  {p}{mine}\n     {head}");
        }
    }

    if let Some(want) = expect_commit {
        let want = want.to_lowercase();
        match observed.as_deref() {
            Some(seen) if seen.to_lowercase() == want => {
                println!("\nVERDICT: the head ALREADY NAMES the staged generation.");
                println!("  The head CAS landed; the reservation is FINALIZED (state 1).");
                println!("  Remedy is reconciliation, NOT a retry.");
            }
            Some(seen) => {
                println!("\nVERDICT: the head names {seen}, not {want}.");
                println!("  The CAS did NOT land; the reservation lapsed (state 3).");
                println!("  Remedy is a fresh attempt, NOT reconciliation.");
            }
            None => println!("\nVERDICT: no head cell for this device."),
        }
    }
}
