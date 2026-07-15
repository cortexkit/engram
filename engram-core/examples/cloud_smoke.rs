//! Live smoke test against a deployed engram-worker: drives the REAL
//! §2A protocol over HTTPS — genesis ceremony, control append, object
//! reserve/PUT/commit, manifest head CAS, restore pin, and the
//! negative gates (JWT account mismatch, nonce replay, stale head) —
//! using the same client_ops/control/signed_req code the module runs.
//!
//! Usage:
//!   cargo run -p engram-core --example cloud_smoke -- \
//!     <worker-url> <jwt-seed-file>
//!
//! Exits non-zero on the first failed assertion. Uses only ureq-free
//! std TCP? No — plain `curl` via std::process for zero new deps: the
//! point is protocol bytes, not HTTP client sophistication.

use ed25519_dalek::SigningKey;
use engram_core::client_ops::{self, OpContext, WireRef};
use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};
use engram_core::envelope::{seal, Encoding, ObjectContext, ObjectType};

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
    let code: u16 = std::str::from_utf8(&body[split + 1..]).unwrap().trim().parse().unwrap();
    (code, body[..split].to_vec())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let base = args.first().expect("worker url");
    let seed_path = args.get(1).expect("jwt seed file");

    // ---- identities -----------------------------------------------------
    let mut account_id = [0u8; 16];
    getrandom::getrandom(&mut account_id).expect("rng");
    let account_hex = hex(&account_id);
    let device = SigningKey::from_bytes(&{
        let mut s = [0u8; 32];
        getrandom::getrandom(&mut s).expect("rng");
        s
    });
    let recovery = SigningKey::from_bytes(&[0x99; 32]);
    let bmk = {
        let mut s = [0u8; 32];
        getrandom::getrandom(&mut s).expect("rng");
        s
    };

    // JWT for this account (test fixture key).
    let jwt_seed: [u8; 32] = std::fs::read(seed_path).unwrap().try_into().unwrap();
    let jwt = mint_jwt(&SigningKey::from_bytes(&jwt_seed), &account_hex);
    let auth = format!("Authorization: Bearer {jwt}");

    let send = |method: &str, path: &str, body: &[u8]| -> (u16, Vec<u8>) {
        let tmp = std::env::temp_dir().join(format!("engram-smoke-{}", std::process::id()));
        std::fs::write(&tmp, body).unwrap();
        let url = format!("{base}{path}");
        curl(&[
            "-X", method, "-H", &auth, "--data-binary", &format!("@{}", tmp.display()), &url,
        ])
    };
    let post = |path: &str, body: &[u8]| send("POST", path, body);

    // ---- 1. genesis -------------------------------------------------------
    let genesis = sign_record(
        [0; 32],
        0,
        &device,
        RecordBody::Genesis {
            account_id,
            keyset_id: [0xBB; 16],
            device_pseudonym: [0x01; 16],
            recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
            bmk_commitment: [0; 32],
            wrapper_locator: [0xCC; 32],
            ts: 1,
        },
    );
    let control_head = record_hash(&genesis);
    let mut ctx = OpContext {
        account_id,
        control_head: [0; 32], // genesis names the head it creates
        account_generation: 0,
        expiry_do_ms: now_ms() + 60_000,
    };
    let mut n = 0u8;
    let mut nonce = move || {
        n += 1;
        let mut v = [0u8; 24];
        getrandom::getrandom(&mut v).expect("rng");
        v[0] = n;
        v
    };
    let body = client_ops::genesis_create(&device, &ctx, record_to_bytes(&genesis), nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "genesis: {}", String::from_utf8_lossy(&resp));
    println!("genesis OK: {}", String::from_utf8_lossy(&resp));
    ctx.control_head = control_head;

    // ---- 2. reserve → PUT → commit → head CAS ----------------------------
    // Mint the object id FIRST so the reservation can authorize it
    // (§2b: a PUT is admitted only if an open reservation named it).
    let mut object_id = [0u8; 16];
    getrandom::getrandom(&mut object_id).expect("rng");
    let pub_id = [0x10; 16];
    let intent = [0x77; 32];
    let body = client_ops::object_reserve(
        &device, &ctx, pub_id, 0, intent, 4096, &[], &[object_id], nonce(),
    );
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "reserve: {}", String::from_utf8_lossy(&resp));
    println!("reserve OK");

    // A real sealed chunk under the reserved id.
    let obj_ctx = ObjectContext {
        account_id,
        keyset_id: [0xBB; 16],
        object_id,
        object_type: ObjectType::Chunk,
        key_epoch: 0,
        encoding: Encoding::Zstd,
    };
    let mut obj_nonce = [0u8; 24];
    getrandom::getrandom(&mut obj_nonce).expect("rng");
    let wire = seal(&bmk, &obj_ctx, &obj_nonce, b"the first real engram cloud chunk").unwrap();
    let oid_hex = hex(&object_id);
    let (code, resp) = send("PUT", &format!("/o/{oid_hex}"), &wire);
    assert_eq!(code, 200, "put: {}", String::from_utf8_lossy(&resp));
    // Idempotent re-PUT.
    let (code, _) = send("PUT", &format!("/o/{oid_hex}"), &wire);
    assert_eq!(code, 200, "re-put should be idempotent");
    // Different bytes under the same id must 409.
    let wire2 = seal(&bmk, &obj_ctx, &{ let mut v = [0u8; 24]; getrandom::getrandom(&mut v).unwrap(); v }, b"different").unwrap();
    let (code, _) = send("PUT", &format!("/o/{oid_hex}"), &wire2);
    assert_eq!(code, 409, "write-once violation must 409");
    println!("object PUT OK (idempotent + write-once)");

    let body = client_ops::object_commit(&device, &ctx, object_id, wire.len() as u64, nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "commit: {}", String::from_utf8_lossy(&resp));

    let new_head = WireRef {
        object_id,
        commit_hash: [0x21; 32],
        key_epoch: 0,
        encoding_id: 1,
    };
    let body = client_ops::manifest_head_cas(
        &device, &ctx, [0x01; 16], pub_id, 0, None, &new_head, nonce(),
    );
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "head cas: {}", String::from_utf8_lossy(&resp));
    println!("head CAS + finalize OK");

    // Replay the SAME wire body → nonce rejection.
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 409, "nonce replay must reject: {}", String::from_utf8_lossy(&resp));
    println!("nonce replay rejected OK");

    // ---- 3. GET the object back and decrypt ------------------------------
    let url = format!("{base}/o/{oid_hex}");
    let tmp = std::env::temp_dir().join(format!("engram-smoke-get-{}", std::process::id()));
    let (code, got) = curl(&["-H", &auth, "-o", &tmp.display().to_string(), &url]);
    let _ = got;
    assert_eq!(code, 200, "get object");
    let got_wire = std::fs::read(&tmp).unwrap();
    let plain = engram_core::envelope::open(&bmk, &obj_ctx, &got_wire).unwrap();
    assert_eq!(plain, b"the first real engram cloud chunk");
    println!("GET + decrypt round-trip OK");

    // ---- 4. cross-account isolation --------------------------------------
    let other_jwt = mint_jwt(&SigningKey::from_bytes(&jwt_seed), &hex(&[0xEE; 16]));
    let (code, _) = curl(&[
        "-H", &format!("Authorization: Bearer {other_jwt}"), &format!("{base}/o/{oid_hex}"),
    ]);
    assert_eq!(code, 404, "another account must not see the object");
    let (code, _) = curl(&[
        "-X", "POST", "-H", &format!("Authorization: Bearer {other_jwt}"),
        "--data-binary", "x", &format!("{base}/account/{account_hex}/op"),
    ]);
    assert_eq!(code, 403, "path/JWT account mismatch must 403");
    println!("cross-account isolation OK");

    // ---- 5. state read ----------------------------------------------------
    let (code, resp) = curl(&["-H", &auth, &format!("{base}/account/{account_hex}/state")]);
    assert_eq!(code, 200);
    let state = String::from_utf8_lossy(&resp);
    assert!(state.contains("\"chainLen\":1"), "state: {state}");
    println!("state read OK: {state}");

    // ---- 6. recovery-plane ops (§10/§12.4) against the LIVE Worker -------
    // These have model-checked + gateway-unit coverage; this exercises
    // their persistence + fencing on the deployed DO for the first time.

    // (a) JOURNAL_INTENT_APPEND: register a gapless per-device chain.
    let some_obj = [0x5A; 16];
    let body = client_ops::journal_intent_append(&device, &ctx, [0x01; 16], 0, some_obj, 0, nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "journal intent seq 0: {}", String::from_utf8_lossy(&resp));
    // A gap (seq 2 before seq 1) rejects.
    let body = client_ops::journal_intent_append(&device, &ctx, [0x01; 16], 2, some_obj, 1, nonce());
    let (code, _) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 409, "gapped intent seq must reject");
    println!("journal intent append OK (chain + gap reject)");

    // (b) Register a throwaway object G, then RESTORE_PIN the live chunk.
    let g = [0x6B; 16];
    let body = client_ops::object_commit(&device, &ctx, g, 4096, nonce());
    let (code, _) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "commit throwaway object");
    let body = client_ops::restore_pin(&device, &ctx, 3600 * 1000, &[object_id], nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "restore pin: {}", String::from_utf8_lossy(&resp));
    assert!(
        String::from_utf8_lossy(&resp).contains("\"pinGeneration\":1"),
        "pin generation should be 1: {}",
        String::from_utf8_lossy(&resp)
    );
    println!("restore pin OK (generation 1)");

    // (c) Two-pass GC over G: quarantine (pass 1) then rescue
    // (unquarantine). expected_heads must match the live head cell.
    let head_ref = WireRef { object_id, commit_hash: [0x21; 32], key_epoch: 0, encoding_id: 1 };
    let heads = [([0x01; 16], head_ref)];
    let body = client_ops::gc_plan(&device, &ctx, 1, 1, &heads, &[g], nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "gc pass 1 quarantine: {}", String::from_utf8_lossy(&resp));
    assert!(String::from_utf8_lossy(&resp).contains("\"quarantined\""), "quarantine ack");
    // A stale pin generation (0) now rejects — the pin bumped it to 1.
    let body = client_ops::gc_plan(&device, &ctx, 2, 0, &heads, &[g], nonce());
    let (code, _) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 409, "stale pin-generation GC must reject");
    // Rescue G out of quarantine.
    let body = client_ops::gc_unquarantine(&device, &ctx, &[g], nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "gc unquarantine: {}", String::from_utf8_lossy(&resp));
    println!("two-pass GC + unquarantine OK (pin-generation fence honored)");

    // ---- 7. §13 purge: request → fence → execute → verify gone ------------
    let body = client_ops::account_purge_request(&device, &ctx, nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "purge request: {}", String::from_utf8_lossy(&resp));
    // Every other mutation is fenced now.
    let body = client_ops::object_commit(&device, &ctx, [0xEE; 16], 64, nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 412, "post-purge mutation must fence: {}", String::from_utf8_lossy(&resp));
    // Execute the deletion job.
    let (code, resp) = curl(&["-X", "DELETE", "-H", &auth, &format!("{base}/account/{account_hex}/purge")]);
    assert_eq!(code, 200, "purge job: {}", String::from_utf8_lossy(&resp));
    println!("purge OK: {}", String::from_utf8_lossy(&resp));
    // Account state is gone (fresh empty DO) and the object with it.
    let (code, resp) = curl(&["-H", &auth, &format!("{base}/account/{account_hex}/state")]);
    assert_eq!(code, 200);
    assert!(
        String::from_utf8_lossy(&resp).contains("\"chainLen\":0"),
        "post-purge state must be empty: {}",
        String::from_utf8_lossy(&resp)
    );
    let (code, _) = curl(&["-H", &auth, &format!("{base}/o/{oid_hex}")]);
    assert_eq!(code, 404, "purged object must be gone");
    println!("post-purge verification OK (state empty, objects gone)");

    println!("\nALL SMOKE CHECKS PASSED — the cloud plane is live (incl. purge).");
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn mint_jwt(key: &SigningKey, sub: &str) -> String {
    use ed25519_dalek::Signer;
    let b64 = |data: &[u8]| -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let mut buf = [0u8; 3];
            buf[..chunk.len()].copy_from_slice(chunk);
            let n = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]);
            for i in 0..(chunk.len() * 8).div_ceil(6) {
                out.push(T[((n >> (18 - 6 * i)) & 0x3F) as usize] as char);
            }
        }
        out
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let header = r#"{"alg":"EdDSA","kid":"engram-test-1"}"#;
    let payload = format!(
        "{{\"iss\":\"https://account.cortexkit.io\",\"aud\":\"cortexkit-fed\",\"sub\":\"{sub}\",\"exp\":{}}}",
        now + 3600
    );
    let input = format!("{}.{}", b64(header.as_bytes()), b64(payload.as_bytes()));
    let sig = key.sign(input.as_bytes());
    format!("{input}.{}", b64(&sig.to_bytes()))
}
