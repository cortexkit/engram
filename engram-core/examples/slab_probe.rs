//! READ-ONLY probe: is a referenced PageDb slab actually IN THE CLOUD?
//!
//! `PageDb slab is unavailable` has THREE causes and the message collapses
//! them: an unknown encoding byte, a missing key epoch, or a cloud read that
//! returned nothing. Only the third is a cloud fact, and `.ok().flatten()`
//! at the call site discards the status that would say which.
//!
//! THE TWO LIVE CANDIDATES WANT OPPOSITE REMEDIES. If the object is absent
//! (404), the slabs were never uploaded and no credential will ever resolve
//! them — the map must be rebuilt some other way. If the read is refused
//! (401/403), the object is there and the rebuild path simply lacks a
//! credential it never mints. Guessing between those is not an option:
//! one is a data problem and the other is an auth problem.
//!
//! Mints its own worker token from the keystore exactly as the daemon does,
//! so this reads what the daemon WOULD read on the rebuild path if that path
//! minted. Reads only: /account/<id>/device-auth (mint) and /o/<object-id>.
//!
//! Usage: slab_probe <module-data-dir> <object-id-hex> [<object-id-hex>...]

use engram_core::{client_ops, client_ops::OpContext};

/// `curl` via std::process, matching head_probe.rs: this crate carries no
/// HTTP client and a read-only probe should not add one.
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
    let mut args = std::env::args().skip(1);
    let dir = args
        .next()
        .expect("usage: slab_probe <module-data-dir> <object-id-hex>...");
    let targets: Vec<String> = args.collect();
    assert!(!targets.is_empty(), "at least one object id required");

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

    let body_path = std::env::temp_dir().join("engram-slab-probe-mint.bin");
    std::fs::write(&body_path, &body).expect("stage mint body");
    let (mint_status, mint_body) = curl(&[
        "-X",
        "POST",
        "--data-binary",
        &format!("@{}", body_path.display()),
        &format!("{base}/account/{}/device-auth", hex(&account_id)),
    ]);
    let mint_text = String::from_utf8_lossy(&mint_body).to_string();
    if mint_status != 200 {
        println!("MINT REFUSED {mint_status}: {mint_text}");
        println!("  (a refused mint means this probe cannot speak for the daemon; stop here)");
        return;
    }
    let minted: serde_json::Value = serde_json::from_str(&mint_text).expect("mint json");
    let token = minted["token"].as_str().expect("token in mint response");
    println!("mint: ok");

    // Each object is asked for INDIVIDUALLY and its status reported verbatim.
    // A summary line would reintroduce exactly the collapse this probe exists
    // to undo.
    let mut present = 0usize;
    let mut absent = 0usize;
    let mut refused = 0usize;
    for id in &targets {
        let (status, body) = curl(&[
            "-H",
            &format!("authorization: Bearer {token}"),
            &format!("{base}/o/{id}"),
        ]);
        let note = match status {
            200 => {
                present += 1;
                format!("PRESENT, {} bytes", body.len())
            }
            404 => {
                absent += 1;
                "ABSENT (404) -- never uploaded, or already deleted".to_string()
            }
            401 | 403 => {
                refused += 1;
                format!(
                    "REFUSED ({status}) -- object may exist; this is an auth fact: {}",
                    String::from_utf8_lossy(&body)
                )
            }
            other => format!(
                "UNEXPECTED {other}: {}",
                String::from_utf8_lossy(&body)
                    .chars()
                    .take(120)
                    .collect::<String>()
            ),
        };
        println!("  {id}  {note}");
    }
    println!(
        "present={present} absent={absent} refused={refused} of {}",
        targets.len()
    );
    // The discriminator, stated so the reader does not have to hold it:
    if absent > 0 && refused == 0 {
        println!("VERDICT: a DATA problem -- referenced slabs are not in the cloud.");
    } else if refused > 0 && absent == 0 {
        println!("VERDICT: an AUTH problem -- the rebuild path lacks a credential it never mints.");
    } else if present == targets.len() {
        println!("VERDICT: slabs ARE readable with a minted token; the rebuild path's own credential is the difference.");
    }
}
