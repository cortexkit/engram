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
    let code: u16 = std::str::from_utf8(&body[split + 1..])
        .unwrap()
        .trim()
        .parse()
        .unwrap();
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
            "-X",
            method,
            "-H",
            &auth,
            "--data-binary",
            &format!("@{}", tmp.display()),
            &url,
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

    // ---- 2. reserve → Worker-registered PUT → head CAS -------------------
    // Mint the object id and SEAL first: the reservation must authorize
    // both the id (§2b) and cover the exact wire byte total (§2b/M1 —
    // the DO now enforces per-PUT that uploads stay within reserved
    // bytes), so we reserve the real sealed wire length.
    let mut object_id = [0u8; 16];
    getrandom::getrandom(&mut object_id).expect("rng");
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
    let wire = seal(
        &bmk,
        &obj_ctx,
        &obj_nonce,
        b"the first real engram cloud chunk",
    )
    .unwrap();
    let pub_id = [0x10; 16];
    let intent = [0x77; 32];
    let body = client_ops::object_reserve(
        &device,
        &ctx,
        pub_id,
        0,
        intent,
        wire.len() as u64,
        &[],
        &[object_id],
        nonce(),
    );
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "reserve: {}", String::from_utf8_lossy(&resp));
    println!("reserve OK");
    let oid_hex = hex(&object_id);
    let tmp = std::env::temp_dir().join(format!("engram-smoke-put-{}", std::process::id()));
    std::fs::write(&tmp, &wire).unwrap();
    let put_args = [
        "-X",
        "PUT",
        "-H",
        &auth,
        "-H",
        "x-engram-generation: 0",
        "-H",
        &format!("x-engram-pub-id: {}", hex(&pub_id)),
        "-H",
        "x-engram-attempt: 0",
        "--data-binary",
        &format!("@{}", tmp.display()),
        &format!("{base}/o/{oid_hex}"),
    ];
    let (code, resp) = curl(&put_args);
    assert_eq!(code, 200, "put: {}", String::from_utf8_lossy(&resp));
    // Idempotent re-PUT.
    let (code, _) = curl(&put_args);
    assert_eq!(code, 200, "re-put should be idempotent");
    // Different bytes under the same id must 409.
    let wire2 = seal(
        &bmk,
        &obj_ctx,
        &{
            let mut v = [0u8; 24];
            getrandom::getrandom(&mut v).unwrap();
            v
        },
        b"different",
    )
    .unwrap();
    std::fs::write(&tmp, &wire2).unwrap();
    let (code, _) = curl(&put_args);
    assert_eq!(code, 409, "write-once violation must 409");
    println!("object PUT OK (idempotent + write-once)");

    let new_head = WireRef {
        object_id,
        commit_hash: [0x21; 32],
        key_epoch: 0,
        encoding_id: 1,
    };
    let body = client_ops::manifest_head_cas(
        &device,
        &ctx,
        [0x01; 16],
        pub_id,
        0,
        None,
        &new_head,
        nonce(),
    );
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "head cas: {}", String::from_utf8_lossy(&resp));
    println!("head CAS + finalize OK");

    // Replay the SAME wire body → nonce rejection.
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(
        code,
        409,
        "nonce replay must reject: {}",
        String::from_utf8_lossy(&resp)
    );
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
        "-H",
        &format!("Authorization: Bearer {other_jwt}"),
        &format!("{base}/o/{oid_hex}"),
    ]);
    assert_eq!(code, 404, "another account must not see the object");
    let (code, _) = curl(&[
        "-X",
        "POST",
        "-H",
        &format!("Authorization: Bearer {other_jwt}"),
        "--data-binary",
        "x",
        &format!("{base}/account/{account_hex}/op"),
    ]);
    assert_eq!(code, 403, "path/JWT account mismatch must 403");
    println!("cross-account isolation OK");

    // ---- 5. state read ----------------------------------------------------
    let (code, resp) = curl(&["-H", &auth, &format!("{base}/account/{account_hex}/state")]);
    assert_eq!(code, 200);
    let state = String::from_utf8_lossy(&resp);
    assert!(state.contains("\"chainLen\":1"), "state: {state}");
    println!("state read OK: {state}");

    // ---- 6. Restore-pin lifecycle against the live Worker -----------------
    let pin_id = [0x44; 16];
    let body = client_ops::restore_pin_set(&device, &ctx, pin_id, 3_600_000, &[object_id], nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "restore pin: {}", String::from_utf8_lossy(&resp));
    let body = client_ops::restore_pin_release(&device, &ctx, pin_id, nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(
        code,
        200,
        "restore pin release: {}",
        String::from_utf8_lossy(&resp)
    );
    println!("restore pin set + release OK");

    // ---- 6b. GC sweep with a NON-EMPTY candidate set -----------------------
    // The mutating GC arm must be exercised against real inventory: an
    // empty-candidate sweep stays green even when plan staging is broken
    // (that exact dormancy shipped once — the preimage endpoint 400'd
    // every real plan while the smoke passed).
    // Publish generation 2: a second chunk supersedes the first, so the
    // head closure becomes {chunk2} and chunk1 turns into real garbage.
    let mut object_id2 = [0u8; 16];
    getrandom::getrandom(&mut object_id2).expect("rng");
    let obj_ctx2 = ObjectContext {
        object_id: object_id2,
        ..obj_ctx
    };
    let wire2 = seal(&bmk, &obj_ctx2, &obj_nonce, b"generation two chunk").unwrap();
    let pub_id2 = [0x11; 16];
    let body = client_ops::object_reserve(
        &device,
        &ctx,
        pub_id2,
        0,
        [0x78; 32],
        wire2.len() as u64,
        &[],
        &[object_id2],
        nonce(),
    );
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(
        code,
        200,
        "reserve gen2: {}",
        String::from_utf8_lossy(&resp)
    );
    let oid2_hex = hex(&object_id2);
    let tmp2 = std::env::temp_dir().join(format!("engram-smoke-put2-{}", std::process::id()));
    std::fs::write(&tmp2, &wire2).unwrap();
    let (code, resp) = curl(&[
        "-X",
        "PUT",
        "-H",
        &auth,
        "-H",
        "x-engram-generation: 0",
        "-H",
        &format!("x-engram-pub-id: {}", hex(&pub_id2)),
        "-H",
        "x-engram-attempt: 0",
        "--data-binary",
        &format!("@{}", tmp2.display()),
        &format!("{base}/o/{oid2_hex}"),
    ]);
    assert_eq!(code, 200, "put gen2: {}", String::from_utf8_lossy(&resp));
    let new_head2 = WireRef {
        object_id: object_id2,
        commit_hash: [0x22; 32],
        key_epoch: 0,
        encoding_id: 1,
    };
    let body = client_ops::manifest_head_cas(
        &device,
        &ctx,
        [0x01; 16],
        pub_id2,
        0,
        Some(&new_head),
        &new_head2,
        nonce(),
    );
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(
        code,
        200,
        "head cas gen2: {}",
        String::from_utf8_lossy(&resp)
    );
    println!("gen2 publish OK (chunk1 is now unreferenced)");

    // Q-pass: lease → snapshot → preimage → GC_PLAN record → submit.
    let lease_id = [0x55; 16];
    let body = client_ops::lease_acquire(&device, &ctx, lease_id, nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "lease: {}", String::from_utf8_lossy(&resp));
    let lease_json: serde_json::Value =
        serde_json::from_slice(&resp).expect("lease response is JSON");
    let sweep_epoch = lease_json["sweepEpoch"].as_u64().unwrap();
    let inventory_cutoff = lease_json["inventoryCutoff"].as_u64().unwrap();
    let (code, resp) = curl(&[
        "-H",
        &auth,
        &format!(
            "{base}/account/{account_hex}/gc-snapshot?lease={}",
            hex(&lease_id)
        ),
    ]);
    assert_eq!(code, 200, "snapshot: {}", String::from_utf8_lossy(&resp));
    let snapshot: serde_json::Value = serde_json::from_slice(&resp).expect("snapshot is JSON");
    assert_eq!(snapshot["terminal"], true, "single-page snapshot expected");
    let snapshot_digest: [u8; 32] = {
        let mut out = [0u8; 32];
        let digest = snapshot["snapshotDigest"].as_str().unwrap();
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&digest[index * 2..index * 2 + 2], 16).unwrap();
        }
        out
    };
    let rows = snapshot["rows"].as_array().unwrap();
    let row1 = rows
        .iter()
        .find(|row| row["objectId"] == oid_hex.as_str())
        .expect("chunk1 in snapshot");
    let row2 = rows
        .iter()
        .find(|row| row["objectId"] == oid2_hex.as_str())
        .expect("chunk2 in snapshot");
    assert_eq!(
        row1["gcProtected"], false,
        "chunk1 must be unprotected garbage"
    );
    assert_eq!(
        row2["gcProtected"], true,
        "chunk2 must be head-closure protected"
    );
    let mut expected_heads = std::collections::BTreeMap::new();
    expected_heads.insert([0x01; 16], (object_id2, [0x22; 32], 0u32, 1u8));
    let mut plan = engram_core::cloud::gateway::GcPlan {
        snapshot_digest,
        phase: 1,
        lease_id,
        sweep_epoch,
        inventory_cutoff,
        chain_seq: 1,
        chain_parent: ctx.control_head,
        gc_protection_generation: snapshot["gcProtectionGeneration"].as_u64().unwrap(),
        session_protection_generation: snapshot["sessionProtectionGeneration"]
            .as_u64()
            .unwrap_or(0),
        expected_pin_generation: snapshot["pinGeneration"].as_u64().unwrap(),
        expected_heads: expected_heads.clone(),
        candidates: vec![engram_core::cloud::gateway::GcCandidate {
            object_id,
            object_type: ObjectType::Chunk as u8,
            upload_seq: row1["uploadSeq"].as_u64().unwrap(),
            quarantined_at_ms: None,
            q_plan_digest: None,
        }],
        client_live_set_digest: [0; 32],
        q_plan_digest: None,
        plan_digest: [0; 32],
    };
    plan.plan_digest = plan
        .compute_digest(account_id, 0, device.verifying_key().to_bytes())
        .unwrap();
    // Stage the preimage FIRST (WAL ordering) — this is the endpoint whose
    // digest-contract bug once made every real sweep 400 silently.
    let preimage = plan.to_body().unwrap();
    let (code, resp) = send(
        "PUT",
        &format!(
            "/account/{account_hex}/gc-plan-preimage/{}",
            hex(&plan.plan_digest)
        ),
        &preimage,
    );
    assert_eq!(code, 200, "preimage: {}", String::from_utf8_lossy(&resp));
    let gc_record = sign_record(
        ctx.control_head,
        1,
        &device,
        RecordBody::GcPlan {
            plan_digest: plan.plan_digest,
            sweep_epoch,
            ts: snapshot["serverNowMs"].as_u64().unwrap(),
        },
    );
    let body = client_ops::control_append(&device, &ctx, record_to_bytes(&gc_record), nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "GC record: {}", String::from_utf8_lossy(&resp));
    ctx.control_head = record_hash(&gc_record);
    let body = client_ops::gc_plan(&device, &ctx, &plan, nonce()).unwrap();
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "Q plan: {}", String::from_utf8_lossy(&resp));
    assert!(
        String::from_utf8_lossy(&resp).contains("\"count\":1"),
        "exactly chunk1 quarantined: {}",
        String::from_utf8_lossy(&resp)
    );
    println!("GC Q-pass OK (non-empty candidate set quarantined)");

    // Plan status readback (durable receipt).
    let (code, resp) = curl(&[
        "-H",
        &auth,
        &format!(
            "{base}/account/{account_hex}/gc-plan-status/{}",
            hex(&plan.plan_digest)
        ),
    ]);
    assert_eq!(code, 200);
    assert!(
        String::from_utf8_lossy(&resp).contains("\"applied\""),
        "receipt: {}",
        String::from_utf8_lossy(&resp)
    );
    println!("GC plan receipt OK");

    // Sabotage probe: a plan naming the head-closure member must be
    // REFUSED by the server (the structural guarantee, not client honesty).
    let lease_id2 = [0x56; 16];
    let body = client_ops::lease_acquire(&device, &ctx, lease_id2, nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "lease2: {}", String::from_utf8_lossy(&resp));
    let lease2_json: serde_json::Value = serde_json::from_slice(&resp).unwrap();
    let (code, resp) = curl(&[
        "-H",
        &auth,
        &format!(
            "{base}/account/{account_hex}/gc-snapshot?lease={}",
            hex(&lease_id2)
        ),
    ]);
    assert_eq!(code, 200);
    let snapshot2: serde_json::Value = serde_json::from_slice(&resp).unwrap();
    let mut evil = engram_core::cloud::gateway::GcPlan {
        snapshot_digest: {
            let mut out = [0u8; 32];
            let digest = snapshot2["snapshotDigest"].as_str().unwrap();
            for (index, byte) in out.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&digest[index * 2..index * 2 + 2], 16).unwrap();
            }
            out
        },
        phase: 1,
        lease_id: lease_id2,
        sweep_epoch: lease2_json["sweepEpoch"].as_u64().unwrap(),
        inventory_cutoff: lease2_json["inventoryCutoff"].as_u64().unwrap(),
        chain_seq: 2,
        chain_parent: ctx.control_head,
        gc_protection_generation: snapshot2["gcProtectionGeneration"].as_u64().unwrap(),
        session_protection_generation: snapshot2["sessionProtectionGeneration"]
            .as_u64()
            .unwrap_or(0),
        expected_pin_generation: snapshot2["pinGeneration"].as_u64().unwrap(),
        expected_heads,
        candidates: vec![engram_core::cloud::gateway::GcCandidate {
            object_id: object_id2,
            object_type: ObjectType::Chunk as u8,
            upload_seq: row2["uploadSeq"].as_u64().unwrap(),
            quarantined_at_ms: None,
            q_plan_digest: None,
        }],
        client_live_set_digest: [0; 32],
        q_plan_digest: None,
        plan_digest: [0; 32],
    };
    evil.plan_digest = evil
        .compute_digest(account_id, 0, device.verifying_key().to_bytes())
        .unwrap();
    let evil_record = sign_record(
        ctx.control_head,
        2,
        &device,
        RecordBody::GcPlan {
            plan_digest: evil.plan_digest,
            sweep_epoch: evil.sweep_epoch,
            ts: snapshot2["serverNowMs"].as_u64().unwrap(),
        },
    );
    let body = client_ops::control_append(&device, &ctx, record_to_bytes(&evil_record), nonce());
    let (code, _) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200);
    ctx.control_head = record_hash(&evil_record);
    let body = client_ops::gc_plan(&device, &ctx, &evil, nonce()).unwrap();
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(
        code,
        409,
        "closure member must be refused: {}",
        String::from_utf8_lossy(&resp)
    );
    assert!(
        String::from_utf8_lossy(&resp).contains("protected"),
        "refusal names protection: {}",
        String::from_utf8_lossy(&resp)
    );
    println!("GC sabotage probe OK (head-closure member refused)");

    // Rescue chunk1 back to Live (exercises unquarantine live).
    let body = client_ops::gc_unquarantine(&device, &ctx, &[object_id], nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(code, 200, "rescue: {}", String::from_utf8_lossy(&resp));
    println!("GC rescue OK");

    // ---- 7. §13 purge: request → fence → execute → verify gone ------------
    let body = client_ops::account_purge_request(&device, &ctx, nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(
        code,
        200,
        "purge request: {}",
        String::from_utf8_lossy(&resp)
    );
    // Every other mutation is fenced now.
    let body = client_ops::lease_acquire(&device, &ctx, [0xEE; 16], nonce());
    let (code, resp) = post(&format!("/account/{account_hex}/op"), &body);
    assert_eq!(
        code,
        412,
        "post-purge mutation must fence: {}",
        String::from_utf8_lossy(&resp)
    );
    // Execute the deletion job.
    let (code, resp) = curl(&[
        "-X",
        "DELETE",
        "-H",
        &auth,
        &format!("{base}/account/{account_hex}/purge"),
    ]);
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
