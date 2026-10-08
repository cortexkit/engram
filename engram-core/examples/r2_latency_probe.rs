//! Times a single authenticated object GET for a key that has never existed.
//!
//! This separates three explanations for the ~10.4s `PUT /o/` leg observed on
//! this account, which carries 2ms of worker CPU and is therefore idle waiting
//! rather than compute:
//!
//!   ~5.2s      one remote attempt costs a fixed ~5.2s unit universally, and the
//!              PUT is two attempts (an internal retry). The unit is the anomaly.
//!   ~0.1-0.5s  the unit is not universal. Reads are fine and writes
//!              specifically are slow, which points at conditional-write
//!              serialisation.
//!   ~10.4s     a miss costs what a write costs, so the lookup is walking
//!              something that scales with the bucket.
//!
//! A guaranteed miss is the discriminator because it cannot be transfer-bound,
//! size-bound, or bandwidth-bound: there is no object to transfer. The control
//! is a route with no remote subrequest at all, measured at 63-112ms, so a slow
//! miss cannot be blamed on reaching the edge.
//!
//! Reads only. Mints its own worker token from the local keystore exactly as the
//! daemon does, so it needs no account JWT and touches no publish state.

use engram_core::{client_ops, client_ops::OpContext};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn curl(args: &[&str]) -> (u16, Vec<u8>) {
    let out = std::process::Command::new("curl")
        .args(["-s", "-w", "\n%{http_code}"])
        .args(args)
        .output()
        .expect("curl runs");
    let mut body = out.stdout;
    let mut status = 0u16;
    if let Some(pos) = body.iter().rposition(|b| *b == b'\n') {
        status = String::from_utf8_lossy(&body[pos + 1..])
            .trim()
            .parse()
            .unwrap_or(0);
        body.truncate(pos);
    }
    (status, body)
}

/// Times one request and returns (status, elapsed_ms). Timing is taken around
/// the whole curl invocation, which includes process spawn — noise of a few ms
/// against a signal measured in seconds.
fn timed(args: &[&str]) -> (u16, u128) {
    let start = std::time::Instant::now();
    let (status, _) = curl(args);
    (status, start.elapsed().as_millis())
}

fn main() {
    let path = dirs_keystore();
    let text = std::fs::read_to_string(&path).expect("keystore readable");
    let ks: serde_json::Value = serde_json::from_str(&text).expect("keystore json");

    let arr = |field: &str| -> Vec<u8> {
        ks[field]
            .as_array()
            .unwrap_or_else(|| panic!("keystore field {field} is an array"))
            .iter()
            .map(|v| v.as_u64().unwrap() as u8)
            .collect()
    };
    let account_id: [u8; 16] = arr("account_id").try_into().expect("account_id 16");
    let control_head: [u8; 32] = arr("control_head").try_into().expect("control_head 32");
    let seed: [u8; 32] = arr("device_seed").try_into().expect("device_seed 32");
    let generation = ks["account_generation"].as_u64().unwrap_or(0) as u32;

    let base = std::env::var("ENGRAM_WORKER_URL")
        .unwrap_or_else(|_| "https://old-cloud.example".to_string());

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
    let body = client_ops::device_auth(&key, &context, "engram-worker", 900, idem, nonce)
        .expect("fixed ASCII audience");

    let body_path = std::env::temp_dir().join("engram-r2-probe-mint.bin");
    std::fs::write(&body_path, &body).expect("stage mint body");
    let (mint_status, mint_body) = curl(&[
        "-X",
        "POST",
        "--data-binary",
        &format!("@{}", body_path.display()),
        &format!("{base}/account/{}/device-auth", hex(&account_id)),
    ]);
    let _ = std::fs::remove_file(&body_path);
    if mint_status != 200 {
        println!(
            "MINT REFUSED {mint_status}: {}",
            String::from_utf8_lossy(&mint_body)
        );
        return;
    }
    let token = serde_json::from_str::<serde_json::Value>(&String::from_utf8_lossy(&mint_body))
        .ok()
        .and_then(|v| v["token"].as_str().map(str::to_string))
        .expect("mint response carries a token");
    let auth = format!("authorization: Bearer {token}");

    // Control: a route with no remote subrequest. If this is slow, the network
    // to the edge is the problem and every other number is uninterpretable.
    println!("control (no subrequest, expect 60-120ms):");
    for _ in 0..3 {
        let (status, ms) = timed(&[&format!("{base}/.well-known/jwks.json")]);
        println!("  http={status} {ms}ms");
    }

    // A key that has never existed. Random, so it cannot have been created by
    // any earlier run of this probe either.
    let mut absent = [0u8; 16];
    getrandom::getrandom(&mut absent).unwrap();
    println!("guaranteed-miss object GET (expect 404):");
    for _ in 0..4 {
        let (status, ms) = timed(&["-H", &auth, &format!("{base}/o/{}", hex(&absent))]);
        println!("  http={status} {ms}ms");
    }

    println!();
    println!("read: ~5.2s => the fixed unit is universal and the PUT is two attempts");
    println!("      ~0.1-0.5s => reads are fine; writes specifically are slow");
    println!("      ~10.4s => the miss costs a write, so the lookup walks the bucket");
}

fn dirs_keystore() -> std::path::PathBuf {
    let home = std::env::var("HOME").expect("HOME set");
    std::path::PathBuf::from(home).join(".local/share/cortexkit/engram/keystore.json")
}
