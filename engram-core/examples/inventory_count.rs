//! Prints the server's own count of GC-admitted objects for this account.
//!
//! The count matters because the client's inventory walk pages through exactly
//! this set, so it is the correct denominator for "how long should one walk
//! take". An earlier estimate used a local ledger sum that was withdrawn — the
//! `uploaded_objects` column is populated on only some generation rows, and
//! SQLite `SUM()` skips NULLs silently, so that sum understated the total by an
//! unknown amount.
//!
//! `total_count` is authoritative for this purpose: the gateway computes it over
//! the admitted set while building a page, so it is the server's own answer
//! rather than anything reconstructed locally.
//!
//! Reads only. One request. Mints its own worker token from the local keystore
//! exactly as the daemon does, so it needs no account JWT.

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

fn main() {
    let home = std::env::var("HOME").expect("HOME set");
    let path = std::path::PathBuf::from(home).join(".local/share/cortexkit/engram/keystore.json");
    let ks: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("keystore readable"))
            .expect("keystore json");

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

    let body_path = std::env::temp_dir().join("engram-inventory-mint.bin");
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

    let started = std::time::Instant::now();
    let (status, page_body) = curl(&[
        "-H",
        &format!("authorization: Bearer {token}"),
        &format!(
            "{base}/account/{}/gc-preview?previousDigest={}&pageSize=256",
            hex(&account_id),
            hex(&[0u8; 32])
        ),
    ]);
    let elapsed = started.elapsed().as_millis();
    let text = String::from_utf8_lossy(&page_body).to_string();
    if status != 200 {
        println!(
            "GC-PREVIEW REFUSED {status}: {}",
            &text[..text.len().min(300)]
        );
        return;
    }
    let page: serde_json::Value = match serde_json::from_str(&text) {
        Ok(value) => value,
        Err(error) => {
            println!(
                "unparseable page ({error}): {}",
                &text[..text.len().min(300)]
            );
            return;
        }
    };

    let total = page["totalCount"].as_u64();
    let rows = page["rows"].as_array().map(|r| r.len());
    let terminal = page["terminal"].as_bool();
    println!("page 1 fetched in {elapsed}ms");
    println!("  totalCount : {total:?}   <- the walk's true denominator");
    println!("  rows       : {rows:?}");
    println!("  terminal   : {terminal:?}");
    if let Some(total) = total {
        let page_size = rows.unwrap_or(256).max(1) as u64;
        let pages = total.div_ceil(page_size);
        // 532ms per page is the spacing measured from a stall-window tail, which
        // is what governs loop duration -- not the ~150ms single-page latency.
        println!(
            "  => ~{pages} pages at 256/page; at 0.532s spacing that is ~{}s per full walk",
            pages * 532 / 1000
        );
        println!("     (a 300s scheduler tick owns this walk)");
    }
}
