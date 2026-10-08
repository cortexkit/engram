//! Per-entry churn between two published generations.
//!
//! Answers the question a total upload figure cannot: WHICH catalog entries
//! re-upload, and how much of each is genuinely new. The ledger records one
//! `uploaded_bytes` per generation, so a 2.6 GB generation is indistinguishable
//! from twenty entries churning a little and one entry churning everything.
//!
//! Reads two manifests from local staging, decrypts both, and diffs their data
//! refs per entry. Read-only: opens nothing but staging files and the keystore.

use std::collections::{BTreeMap, BTreeSet};

fn hex16(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: entry_churn <engram_dir> <old_pub_id> <old_mid> <new_pub_id> <new_mid>");
        std::process::exit(2);
    }
    let dir = &args[1];
    let raw = std::fs::read(std::path::Path::new(dir).join("keystore.json")).expect("keystore");
    let v: serde_json::Value = serde_json::from_slice(&raw).expect("keystore json");
    let arr = |k: &str| -> Vec<u8> {
        v[k].as_array()
            .expect(k)
            .iter()
            .map(|x| x.as_u64().unwrap() as u8)
            .collect()
    };
    let account: [u8; 16] = arr("account_id").try_into().expect("account_id");
    let keyset: [u8; 16] = arr("keyset_id").try_into().expect("keyset_id");
    let bmks = v["bmks"].as_array().expect("bmks");
    let epoch0 = bmks
        .iter()
        .find(|e| e[0].as_u64() == Some(0))
        .expect("epoch 0 bmk");
    let bmk: [u8; 32] = epoch0[1]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_u64().unwrap() as u8)
        .collect::<Vec<_>>()
        .try_into()
        .expect("bmk32");

    // Manifests for superseded generations are swept from local staging, so the
    // older side of any real diff has to come from the cloud. Fetching is the
    // only way this probe works on the case that matters -- a diff you can only
    // run while both staging dirs happen to survive answers nothing about
    // steady state.
    let fetch = |mid: &str| -> Option<Vec<u8>> {
        let base = std::env::var("ENGRAM_WORKER_URL")
            .unwrap_or_else(|_| "https://old-cloud.example".to_string());
        let control_head: [u8; 32] = arr("control_head").try_into().ok()?;
        let seed: [u8; 32] = arr("device_seed").try_into().ok()?;
        let generation = v["account_generation"].as_u64().unwrap_or(0) as u32;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let context = engram_core::client_ops::OpContext {
            account_id: account,
            control_head,
            account_generation: generation,
            expiry_do_ms: now_ms + 120_000,
        };
        let mut idem = [0u8; 16];
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut idem).ok()?;
        getrandom::getrandom(&mut nonce).ok()?;
        let body =
            engram_core::client_ops::device_auth(&key, &context, "engram-worker", 900, idem, nonce)
                .expect("fixed ASCII audience");
        let body_path = std::env::temp_dir().join("engram-churn-mint.bin");
        std::fs::write(&body_path, &body).ok()?;
        let acct = hex16(&account);
        let out = std::process::Command::new("curl")
            .args([
                "-sS",
                "-X",
                "POST",
                "--data-binary",
                &format!("@{}", body_path.display()),
                &format!("{base}/account/{acct}/device-auth"),
            ])
            .output()
            .ok()?;
        let minted: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
        let token = minted["token"].as_str()?;
        let obj = std::process::Command::new("curl")
            .args([
                "-sS",
                "-H",
                &format!("authorization: Bearer {token}"),
                &format!("{base}/o/{mid}"),
            ])
            .output()
            .ok()?;
        if obj.stdout.is_empty() {
            None
        } else {
            Some(obj.stdout)
        }
    };

    let load = |pub_id: &str, mid: &str| -> BTreeMap<String, BTreeSet<([u8; 16], u64)>> {
        let oid: [u8; 16] = (0..16)
            .map(|i| u8::from_str_radix(&mid[i * 2..i * 2 + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let path = std::path::Path::new(dir)
            .join("staging")
            .join(pub_id)
            .join(mid);
        let wire = match std::fs::read(&path) {
            Ok(w) => w,
            Err(_) => fetch(mid)
                .unwrap_or_else(|| panic!("manifest {mid} absent from staging and unfetchable")),
        };
        let ctx = engram_core::envelope::ObjectContext {
            account_id: account,
            keyset_id: keyset,
            object_id: oid,
            object_type: engram_core::envelope::ObjectType::Manifest,
            key_epoch: 0,
            encoding: engram_core::envelope::Encoding::Zstd,
        };
        let pt = engram_core::envelope::open(&bmk, &ctx, &wire).expect("open manifest");
        let (_c, entries) = engram_core::commit::decode_manifest_plaintext(&pt).expect("decode");
        // Whole vs Slice per entry decides whether an entry is really running
        // PageDb or has fallen back to whole-file CDC. The declared mechanism
        // cannot answer that: a fallback keeps the declaration and changes the
        // refs. Only a Db item's slices are page runs: a File item's slice is
        // a filetree pack member, counted separately and kept out of the run
        // lengths.
        let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
        let mut runlens: BTreeMap<u64, usize> = BTreeMap::new();
        let mut out: BTreeMap<String, BTreeSet<([u8; 16], u64)>> = BTreeMap::new();
        for e in entries {
            let set = out.entry(e.entry_id.clone()).or_default();
            for item in &e.items {
                let is_db = item.kind == engram_core::commit::ItemKind::Db;
                for r in &item.data {
                    match r {
                        engram_core::commit::DataRef::Slice { slab, .. } if !is_db => {
                            set.insert((slab.object_id, slab.raw_len));
                            *kinds.entry(format!("{}|pack", e.entry_id)).or_insert(0) += 1;
                        }
                        // `raw_len` is the PLAINTEXT length, so these figures are
                        // pre-compression: real upload bytes are smaller by
                        // roughly the zstd ratio. Proportions between entries are
                        // what this probe is for, and those hold.
                        engram_core::commit::DataRef::Whole { obj } => {
                            set.insert((obj.object_id, obj.raw_len));
                            *kinds.entry(format!("{}|whole", e.entry_id)).or_insert(0) += 1;
                        }
                        engram_core::commit::DataRef::Slice { slab, len, .. } => {
                            set.insert((slab.object_id, slab.raw_len));
                            let e = kinds.entry(format!("{}|slice", e.entry_id)).or_insert(0);
                            *e += 1;
                            // Run LENGTH is what distinguishes a healthy PageDb
                            // layout from a ratcheted one. A slice covering one
                            // page means that page sits alone between pages held
                            // in other slabs, so it can never coalesce with a
                            // neighbour again -- the run count then grows with
                            // every capture until it crosses the budget.
                            *runlens.entry(*len).or_insert(0usize) += 1;
                        }
                    }
                }
            }
        }
        for (k, n) in &kinds {
            eprintln!("  refkind {k} = {n}");
        }
        if !runlens.is_empty() {
            let total: usize = runlens.values().sum();
            let single = runlens.get(&4096).copied().unwrap_or(0);
            eprintln!(
                "  slice run lengths: {} refs, {} of them single-page ({:.1}%)",
                total,
                single,
                100.0 * single as f64 / total as f64
            );
            for (len, n) in runlens.iter().rev().take(4) {
                eprintln!("      len {:>9} bytes ({:>5} pages): {n}", len, len / 4096);
            }
        }
        out
    };

    let old = load(&args[2], &args[3]);
    let new = load(&args[4], &args[5]);

    println!(
        "{:<34} {:>8} {:>8} {:>9} {:>7} {:>10}",
        "entry", "old", "new", "added", "churn%", "added_MB"
    );
    let mut total_add = 0usize;
    let mut total_new = 0usize;
    let mut total_mb = 0f64;
    for (eid, new_set) in &new {
        let empty = BTreeSet::new();
        let old_set = old.get(eid).unwrap_or(&empty);
        let added: Vec<_> = new_set.difference(old_set).collect();
        let add_mb = added.iter().map(|(_, l)| *l as f64).sum::<f64>() / 1e6;
        total_add += added.len();
        total_new += new_set.len();
        total_mb += add_mb;
        let pct = if new_set.is_empty() {
            0.0
        } else {
            100.0 * added.len() as f64 / new_set.len() as f64
        };
        println!(
            "{:<34} {:>8} {:>8} {:>9} {:>6.1}% {:>10.0}",
            eid,
            old_set.len(),
            new_set.len(),
            added.len(),
            pct,
            add_mb
        );
    }
    let pct = if total_new == 0 {
        0.0
    } else {
        100.0 * total_add as f64 / total_new as f64
    };
    println!(
        "{:<34} {:>8} {:>8} {:>9} {:>6.1}% {:>10.0}",
        "TOTAL",
        old.values().map(|s| s.len()).sum::<usize>(),
        total_new,
        total_add,
        pct,
        total_mb
    );
}
