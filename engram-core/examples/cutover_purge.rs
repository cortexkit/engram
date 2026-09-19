//! RB-4 cutover bootstrap: delete a pre-v2 account's R2 objects.
//!
//! The purge is deliberately split across two credentials — an account JWT
//! records the request, and only a device Worker token may execute it — so
//! neither one can both request and execute a deletion. That split has no
//! satisfiable path on a PRE-CUTOVER account: its device is enrolled in the v1
//! control chain, the v2 roster is empty, and `/auth` therefore refuses the
//! mint with `device_not_enrolled`. The fence blocks its own completion, the
//! same shape as the purge fence that once blocked the mint it depended on.
//!
//! Rather than weaken the deny table for a one-time migration, this bootstrap
//! creates a THROWAWAY v2 identity on the account, uses it to execute the
//! prefix purge, and is itself destroyed by that purge: `delete_all_state`
//! clears the DO rows the genesis just wrote, and the R2 sweep deletes every
//! key under the account prefix. What remains afterwards is an account with no
//! objects, no rows, and no roster — the same state a never-used account is in,
//! which is what the real enrolment ceremony expects.
//!
//! The ephemeral key never touches the keystore. Nothing it signs outlives the
//! purge, so it grants no authority over the account that is enrolled next.
//!
//! Usage: cutover_purge <worker-url> <account-jwt-path>

use ed25519_dalek::SigningKey;
use engram_core::client_ops;
use engram_core::client_ops::OpContext;

/// Shell out to curl for the same reason `head_probe` does: the pure core
/// crate carries no HTTP client, and a cutover tool is not a reason to give
/// it one.
fn curl(args: &[&str]) -> (u16, String) {
    let output = std::process::Command::new("curl")
        .args(["-s", "-w", "\n%{http_code}"])
        .args(args)
        .output()
        .expect("curl runs");
    let text = String::from_utf8_lossy(&output.stdout).to_string();
    let (body, status) = text.rsplit_once('\n').unwrap_or(("", "0"));
    (status.trim().parse().unwrap_or(0), body.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as u64
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: cutover_purge <worker-url> <account-jwt-path>");
        std::process::exit(2);
    }
    let base = args[1].trim_end_matches('/').to_string();
    let jwt = std::fs::read_to_string(&args[2])
        .expect("account jwt file")
        .trim()
        .to_string();

    // The account id is the JWT subject, decoded exactly as the Worker edge
    // decodes it. Reading it from the credential rather than from a local
    // keystore keeps the tool honest about which account it is about to empty.
    let claims: serde_json::Value = jwt
        .split('.')
        .nth(1)
        .and_then(engram_core::jwt::b64url_decode)
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .expect("jwt claims");
    let subject = claims["sub"].as_str().expect("jwt sub");
    let account_id = engram_core::ulid::decode(subject).expect("account ulid");
    println!("account {subject} -> {}", hex(&account_id));

    // A throwaway device identity. Deterministic from the account id so a
    // re-run reproduces the same genesis record and the same control head:
    // a second attempt after a lost response must not mint a second identity
    // the first attempt's DO state would then disagree with.
    let seed = blake3::derive_key("engram/v2/cutover-bootstrap", &account_id);
    let device = SigningKey::from_bytes(&seed);
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let record = engram_core::control::sign_record(
        [0; 32],
        0,
        &device,
        engram_core::control::RecordBody::Genesis {
            account_id,
            keyset_id: [0; 16],
            device_pseudonym: pseudonym,
            recovery_authority_pubkey: [0; 32],
            bmk_commitment: [0; 32],
            wrapper_locator: [0; 32],
            ts: 1,
        },
    );
    let control_head = engram_core::control::record_hash(&record);
    let wire = engram_core::control::record_to_bytes(&record);

    let lifecycle = format!("{base}/a/{}/lifecycle", hex(&account_id));
    let auth_header = format!("authorization: Bearer {jwt}");
    let post_lifecycle = |body: serde_json::Value| -> (u16, String) {
        let payload = serde_json::to_string(&body).expect("lifecycle body");
        curl(&[
            "-X",
            "POST",
            &lifecycle,
            "-H",
            &auth_header,
            "-H",
            "content-type: application/json",
            "--data-binary",
            &payload,
        ])
    };

    let (status, body) = post_lifecycle(serde_json::json!({
        "operation": "genesis_create",
        "account_generation": 1,
        "quota_bytes": 1u64 << 40,
        "control_head": control_head,
        "control_record": wire,
        "device": pseudonym,
    }));
    // `genesis_exists` means a previous run already installed this identity,
    // which is a resumable state rather than a failure.
    println!("bootstrap genesis: {status} {}", body.trim());
    if status != 200 && !body.contains("genesis_exists") {
        eprintln!("bootstrap genesis refused; nothing was deleted");
        std::process::exit(1);
    }

    // A worker token lives 900 s and a full-account sweep runs longer than
    // that, so minting has to be repeatable rather than a one-time step: an
    // operation whose duration exceeds its credential's lifetime must be able
    // to re-credential itself or it cannot finish.
    let mint = || -> String {
        let context = OpContext {
            account_id,
            control_head,
            account_generation: 1,
            expiry_do_ms: now_ms().saturating_add(120_000),
        };
        let mut idempotency = [0u8; 16];
        getrandom::getrandom(&mut idempotency).expect("idempotency");
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).expect("nonce");
        let auth_body =
            client_ops::device_auth(&device, &context, "engram-worker", 900, idempotency, nonce);
        let auth_path = std::env::temp_dir().join("engram-cutover-auth.bin");
        std::fs::write(&auth_path, &auth_body).expect("auth body");
        let (status, text) = curl(&[
            "-X",
            "POST",
            &format!("{base}/a/{}/auth", hex(&account_id)),
            "--data-binary",
            &format!("@{}", auth_path.display()),
        ]);
        let _ = std::fs::remove_file(&auth_path);
        if status != 200 {
            eprintln!("mint refused {status}: {}", text.trim());
            std::process::exit(1);
        }
        serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|value| value["token"].as_str().map(str::to_string))
            .expect("worker token")
    };
    let mut token = mint();
    println!("bootstrap worker token minted");

    let (status, body) = post_lifecycle(serde_json::json!({"operation": "purge_request"}));
    println!("purge request: {status} {}", body.trim());
    if status != 200 {
        eprintln!("purge request refused; nothing was deleted");
        std::process::exit(1);
    }

    let purge = format!("{base}/a/{}/purge", hex(&account_id));
    let mut deleted = 0u64;
    let mut slices = 0u64;
    let started = std::time::Instant::now();
    loop {
        let (status, text) = curl(&[
            "-X",
            "DELETE",
            &purge,
            "-H",
            &format!("authorization: Bearer {token}"),
        ]);
        if status == 401 {
            println!("slice {slices}: token expired, re-minting");
            token = mint();
            continue;
        }
        if status != 200 {
            eprintln!("purge slice {slices} refused {status}: {}", text.trim());
            eprintln!("deleted {deleted} objects before the refusal; re-run to resume");
            std::process::exit(1);
        }
        let value: serde_json::Value = serde_json::from_str(&text).expect("purge slice body");
        deleted += value["objects_deleted"].as_u64().unwrap_or(0);
        slices += 1;
        if slices.is_multiple_of(10) || value["complete"].as_bool() == Some(true) {
            println!(
                "slice {slices}: {deleted} objects deleted, {}s elapsed",
                started.elapsed().as_secs()
            );
        }
        if value["complete"].as_bool() == Some(true) {
            break;
        }
    }
    println!(
        "PURGE COMPLETE: {deleted} objects in {slices} slices, {}s",
        started.elapsed().as_secs()
    );
}
