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
//! fact. Reads only the Cloud Plane v2 routes: /a/<id>/auth (mint),
//! /a/<id>/state, and /a/<id>/generations.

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

/// Read only the manifest IDs needed to pair local published generations with
/// the server projection. Opening SQLite in read-only URI mode prevents this
/// diagnostic from creating a database or changing a live ledger.
fn published_manifest_ids(dir: &str) -> Result<Vec<(u64, String)>, rusqlite::Error> {
    let path = std::path::Path::new(dir).join("store.db");
    let url = format!("file:{}?mode=ro", path.display());
    let connection = rusqlite::Connection::open_with_flags(
        url,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )?;
    let mut statement = connection.prepare(
        "SELECT device_seq, manifest_object_id
         FROM generations
         WHERE published = 1
         ORDER BY device_seq ASC",
    )?;
    let generations = statement
        .query_map([], |row| {
            let manifest_id: Vec<u8> = row.get(1)?;
            Ok((row.get::<_, i64>(0)? as u64, hex(&manifest_id)))
        })?
        .collect();
    generations
}

fn print_specimen(
    label: &str,
    local: Option<&(u64, String)>,
    entries: &[serde_json::Value],
    head_manifest_id: Option<&str>,
) {
    println!("{label} specimen:");
    match local {
        Some((generation, manifest_id)) => {
            println!("  local generation       : {generation}");
            println!("  local manifestId bytes : {manifest_id}");
            let matching = entries.iter().find(|entry| {
                entry["manifestId"]
                    .as_str()
                    .is_some_and(|value| value == manifest_id)
            });
            match matching {
                Some(entry) => {
                    println!(
                        "  projection manifestId  : {}",
                        entry["manifestId"]
                            .as_str()
                            .expect("matched manifestId is a string")
                    );
                    println!(
                        "  projection entry       : {}",
                        serde_json::to_string(entry).expect("projection entry serializes")
                    );
                }
                None => println!("  projection entry       : MISSING for this local generation"),
            }
        }
        None => println!("  local ledger           : MISSING published generation"),
    }
    if let Some(manifest_id) = head_manifest_id {
        println!("  current head objectId  : {manifest_id}");
    }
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

    // Read the deployed worker URL from the module's own config rather than
    // carrying a constant. A hardcoded hostname that drifts from the deployment
    // does not fail loudly: the request dies at transport with status 0, which
    // reads as a mint refusal and sends the reader hunting a credential or
    // connectivity defect. That cost two separate investigations, months apart,
    // because the first repair went into the invocation and expired with the
    // shell that ran it. ENGRAM_WORKER_URL still overrides for dev targets;
    // absent both, refuse rather than guess a host.
    let base = std::env::var("ENGRAM_WORKER_URL").unwrap_or_else(|_| {
        let config = std::path::Path::new(&dir)
            .parent()
            .and_then(|p| p.parent())
            .map(|p| p.join("../../.config/cortexkit/engram.jsonc"))
            .and_then(|p| std::fs::canonicalize(p).ok())
            .unwrap_or_else(|| {
                let home = std::env::var("HOME").expect("HOME set");
                std::path::PathBuf::from(home).join(".config/cortexkit/engram.jsonc")
            });
        let raw = std::fs::read_to_string(&config).unwrap_or_else(|error| {
            panic!(
                "set ENGRAM_WORKER_URL, or make {} readable: {error}",
                config.display()
            )
        });
        // Strip only comments that start outside a string. Cutting at the first
        // `//` on a line also cuts inside "https://...", which produces a torn
        // string and a parse error blaming a control character.
        let stripped: String = raw
            .lines()
            .map(|line| {
                let bytes = line.as_bytes();
                let mut in_string = false;
                let mut escaped = false;
                let mut cut = line.len();
                for i in 0..bytes.len() {
                    match bytes[i] {
                        b'\\' if in_string => escaped = !escaped,
                        b'"' if !escaped => in_string = !in_string,
                        b'/' if !in_string && i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                            cut = i;
                            break;
                        }
                        _ => escaped = false,
                    }
                }
                &line[..cut]
            })
            .collect::<Vec<_>>()
            .join("\n");
        let parsed: serde_json::Value = serde_json::from_str(&stripped)
            .expect("engram.jsonc parses once comments are stripped");
        parsed["workerUrl"]
            .as_str()
            .expect("engram.jsonc carries a workerUrl")
            .to_string()
    });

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
        &format!("{base}/a/{}/auth", hex(&account_id)),
    ]);
    let _ = std::fs::remove_file(&body_path);
    let mint_text = String::from_utf8_lossy(&mint_body).to_string();
    if mint_status == 0 {
        // curl never got an HTTP response. That is a transport failure -- a
        // hostname that resolves nowhere, a dead network, a TLS refusal -- and
        // NOT the account being refused. Printing it as a mint refusal sent two
        // separate investigations hunting a credential defect that did not
        // exist, so name the host and the transport here.
        println!("TRANSPORT FAILED to {base} (no HTTP response; check the host resolves)");
        println!("  curl said: {}", mint_text.trim());
        return;
    }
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
        &format!("{base}/a/{}/state", hex(&account_id)),
    ]);
    let text = String::from_utf8_lossy(&state_body).to_string();
    if status == 0 {
        println!("STATE TRANSPORT FAILED 0: {text}");
        return;
    }
    if status != 200 {
        println!("STATE REFUSED {status}: {text}");
        return;
    }
    let state: serde_json::Value = serde_json::from_str(&text).expect("state json");

    // Print the state document verbatim rather than plucking field names: this
    // probe was blind for one session because it pulled v1 keys out of a v2
    // document and rendered every one of them as `null`, which reads as an
    // empty account rather than as a probe asking the wrong questions.
    println!(
        "state      : {}",
        serde_json::to_string_pretty(&state).expect("state serializes")
    );
    println!("our device : {}", hex(&pseudonym));
    println!("heads      :");
    let device_key = hex(&pseudonym);
    let observed = state["heads"][&device_key]["commitHash"]
        .as_str()
        .map(str::to_string);
    let head_manifest_id = state["heads"][&device_key]["objectId"]
        .as_str()
        .map(str::to_string);
    if let Some(map) = state["heads"].as_object() {
        for (p, head) in map {
            let mine = if *p == device_key { " <- ours" } else { "" };
            println!("  {p}{mine}\n     {head}");
        }
    }

    let local_generations = match published_manifest_ids(&dir) {
        Ok(generations) => Some(generations),
        Err(error) => {
            println!("LOCAL LEDGER UNAVAILABLE: {error}");
            None
        }
    };

    // Cloud Plane v2 has no retention registry: the durable record of what the
    // cloud holds for this device is /a/<id>/generations, walked by its opaque
    // cursor. The cursor must ADVANCE on every page -- a repeated cursor is a
    // server-side defect that would otherwise spin here forever.
    let mut cursor: Option<String> = None;
    let mut page_count = 0usize;
    let mut generation_rows = Vec::new();
    loop {
        // No device/rank: that form lists the account's generations. Supplying
        // BOTH device and rank asks a different question (one generation's
        // entries), and supplying only one is refused `device_and_rank_required`.
        let mut url = format!("{base}/a/{}/generations", hex(&account_id));
        if let Some(cursor) = cursor.as_deref() {
            url.push_str(&format!("?after={cursor}"));
        }
        let (page_status, page_body) = curl(&[
            "-H",
            &format!("authorization: Bearer {token}"),
            "-H",
            &format!("x-engram-device-pseudonym: {device_key}"),
            &url,
        ]);
        let page_text = String::from_utf8_lossy(&page_body).to_string();
        if page_status == 0 {
            println!("GENERATIONS TRANSPORT FAILED 0: {page_text}");
            return;
        }
        if page_status != 200 {
            println!("GENERATIONS REFUSED {page_status}: {page_text}");
            return;
        }
        let page: serde_json::Value = match serde_json::from_str(&page_text) {
            Ok(page) => page,
            Err(error) => {
                println!("GENERATIONS BAD JSON: {error}: {page_text}");
                return;
            }
        };
        let Some(rows) = page["rows"].as_array() else {
            println!("GENERATIONS BAD JSON: missing rows: {page_text}");
            return;
        };
        generation_rows.extend(rows.iter().cloned());
        page_count += 1;
        match page.get("next") {
            Some(serde_json::Value::String(next)) if cursor.as_deref() != Some(next.as_str()) => {
                cursor = Some(next.clone());
            }
            Some(serde_json::Value::String(_)) => {
                println!("GENERATIONS CURSOR DID NOT ADVANCE: {page_text}");
                return;
            }
            _ => break,
        }
    }

    println!(
        "cloud generations: {} row(s) across {page_count} page(s)",
        generation_rows.len()
    );
    for row in &generation_rows {
        println!(
            "  rank {} state {} commit {}",
            row["rank"], row["state"], row["commit_hash"]
        );
    }

    match (generation_rows.first(), generation_rows.last()) {
        (Some(first), Some(last)) => {
            println!("cloud rank range: {}..={}", first["rank"], last["rank"])
        }
        _ => println!("cloud rank range: no rows"),
    }
    match head_manifest_id.as_deref() {
        Some(manifest_id) => println!("current head manifest objectId: {manifest_id}"),
        None => println!("current head manifest objectId: MISSING for this device"),
    }

    // The pairing that matters: every generation the LOCAL ledger believes it
    // published must appear in the cloud's own list. A local row with no cloud
    // row is a publication the device thinks landed and the cloud does not,
    // which is the divergence this probe exists to catch.
    match local_generations.as_ref() {
        None => println!("local/cloud pairing: skipped, the local ledger is unreadable"),
        Some(local) => {
            // Pair on RANK rather than on a hash: the local ledger records a
            // manifest object id and the cloud row records a commit hash, which
            // are different values for the same generation. Rank is the one
            // identity both sides name, and a local rank the cloud does not
            // list is a publication this device believes landed and the cloud
            // has no record of.
            let cloud_ranks: std::collections::BTreeSet<u64> = generation_rows
                .iter()
                .filter_map(|row| row["rank"].as_u64())
                .collect();
            let missing: Vec<u64> = local
                .iter()
                .map(|(seq, _)| *seq)
                .filter(|seq| !cloud_ranks.contains(seq))
                .collect();
            println!(
                "local/cloud pairing: {} local published, {} cloud ranks, {} local rank(s) the cloud does not list",
                local.len(),
                cloud_ranks.len(),
                missing.len()
            );
            for seq in missing.iter().take(5) {
                println!("  LOCAL ONLY: rank {seq}");
            }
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
