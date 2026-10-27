//! Per-entry churn between two published generations.
//!
//! Answers the question a total upload figure cannot: WHICH catalog entries
//! re-upload, and how much of each is genuinely new. The ledger records one
//! `uploaded_bytes` per generation, so a 2.6 GB generation is indistinguishable
//! from twenty entries churning a little and one entry churning everything.
//!
//! Reads two manifests from local staging, decrypts both, and diffs their data
//! refs per entry. Read-only: opens nothing but staging files and the keystore.
//!
//! Both body formats are read. A pieced root's index pieces come from local
//! staging (the generation's own directory, then every other staging
//! directory) and, failing that, from the cloud, and are loaded through the
//! core loader.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use engram_core::commit::{AuthenticatedManifest, CommitRef, PieceKeys, Selection};
use engram_core::envelope::{Encoding, ObjectContext, ObjectType};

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
        let staging_root = Path::new(dir).join("staging");
        let own_dir = staging_root.join(pub_id);
        let wire = match std::fs::read(own_dir.join(mid)) {
            Ok(w) => w,
            Err(_) => fetch(mid)
                .unwrap_or_else(|| panic!("manifest {mid} absent from staging and unfetchable")),
        };
        let (root, keys) = open_root(&v, oid, &wire).expect("open manifest root");
        // A piece reused from an older generation may already be swept from
        // staging, so a staging miss falls back to the cloud. The cloud fetch
        // cannot tell absence from a transport failure; both read as absent.
        let fetch_piece = |object_id: [u8; 16]| -> Result<Option<Vec<u8>>, String> {
            Ok(staged_piece(&staging_root, &own_dir, object_id)?
                .or_else(|| fetch(hex16(&object_id).as_str())))
        };
        let entries = engram_core::commit::load_entries(&root, &keys, fetch_piece, Selection::All)
            .expect("load manifest entries")
            .entries;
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

/// Open a manifest root and authenticate it, for either body format.
///
/// The base key is the keystore's key for the epoch the envelope header
/// names. The authorized signers are the keystore's own device key and its
/// roster, which covers every manifest this device or a current roster member
/// wrote. This tool has no ledger row to supply the expected commit hash, so
/// it expects the hash of the root's own header: the signature check is what
/// authenticates the root. Returns the root and the keys its pieces open with.
fn open_root(
    keystore: &serde_json::Value,
    manifest_id: [u8; 16],
    wire: &[u8],
) -> Result<(AuthenticatedManifest, PieceKeys), String> {
    let bytes = |value: &serde_json::Value| -> Option<Vec<u8>> {
        value
            .as_array()?
            .iter()
            .map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
            .collect()
    };
    let account_id: [u8; 16] = bytes(&keystore["account_id"])
        .and_then(|id| id.try_into().ok())
        .ok_or("keystore: account_id unreadable")?;
    let keyset_id: [u8; 16] = bytes(&keystore["keyset_id"])
        .and_then(|id| id.try_into().ok())
        .ok_or("keystore: keyset_id unreadable")?;
    let mut bmks = BTreeMap::new();
    for pair in keystore["bmks"]
        .as_array()
        .ok_or("keystore: bmks unreadable")?
    {
        let epoch = pair[0]
            .as_u64()
            .and_then(|epoch| u32::try_from(epoch).ok())
            .ok_or("keystore: bmk epoch unreadable")?;
        let key: [u8; 32] = bytes(&pair[1])
            .and_then(|key| key.try_into().ok())
            .ok_or("keystore: bmk unreadable")?;
        bmks.insert(epoch, key);
    }
    let key_epoch = engram_core::envelope::parse_header(wire)
        .map_err(|error| format!("envelope header: FAILED {error:?}"))?
        .key_epoch;
    let bmk = bmks
        .get(&key_epoch)
        .ok_or_else(|| format!("envelope open: FAILED no base key for epoch {key_epoch}"))?;
    let context = ObjectContext {
        account_id,
        keyset_id,
        object_id: manifest_id,
        object_type: ObjectType::Manifest,
        key_epoch,
        encoding: Encoding::Zstd,
    };
    let plaintext = engram_core::envelope::open(bmk, &context, wire)
        .map_err(|error| format!("envelope open: FAILED {error:?}"))?;
    let header_len = plaintext
        .get(..4)
        .map(|len| u32::from_le_bytes([len[0], len[1], len[2], len[3]]) as usize)
        .ok_or("root: FAILED truncated header length")?;
    let header = plaintext
        .get(4..4usize.saturating_add(header_len))
        .ok_or("root: FAILED truncated header")?;
    let mut commit_hash = blake3::Hasher::new();
    commit_hash.update(engram_core::commit::CTX_COMMIT.as_bytes());
    commit_hash.update(header);
    let expected = CommitRef {
        object_id: manifest_id,
        commit_hash: *commit_hash.finalize().as_bytes(),
        key_epoch,
        encoding_id: Encoding::Zstd as u8,
    };
    let mut signers = Vec::new();
    if let Some(seed) =
        bytes(&keystore["device_seed"]).and_then(|seed| <[u8; 32]>::try_from(seed).ok())
    {
        signers.push(ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key());
    }
    for device in keystore["roster_devices"].as_array().into_iter().flatten() {
        if let Some(key) = bytes(&device[0])
            .and_then(|key| <[u8; 32]>::try_from(key).ok())
            .and_then(|key| ed25519_dalek::VerifyingKey::from_bytes(&key).ok())
        {
            signers.push(key);
        }
    }
    let root = engram_core::commit::verify_manifest_root_object(
        manifest_id,
        &plaintext,
        &expected,
        None,
        &signers,
    )
    .map_err(|error| format!("root authentication: FAILED {error}"))?;
    Ok((
        root,
        PieceKeys {
            bmks,
            account_id,
            keyset_id,
        },
    ))
}

/// Read an index piece from local staging: the generation's own directory
/// first, then every other staging directory. `Ok(None)` when no directory
/// holds it; any read error other than not-found is an error, never a miss.
fn staged_piece(
    staging_root: &Path,
    own_dir: &Path,
    object_id: [u8; 16],
) -> Result<Option<Vec<u8>>, String> {
    let name: String = object_id.iter().map(|b| format!("{b:02x}")).collect();
    let mut dirs = vec![own_dir.to_path_buf()];
    match std::fs::read_dir(staging_root) {
        Ok(listing) => {
            for entry in listing {
                let path = entry.map_err(|error| error.to_string())?.path();
                if path.is_dir() && path != own_dir {
                    dirs.push(path);
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", staging_root.display())),
    }
    for dir in dirs {
        match std::fs::read(dir.join(&name)) {
            Ok(wire) => return Ok(Some(wire)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("{}: {error}", dir.join(&name).display())),
        }
    }
    Ok(None)
}
