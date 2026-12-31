//! Envelope golden vectors — the wire bytes, pinned across releases.
//!
//! Vectors live in tests/vectors/ as committed files. A missing file
//! fails its test; generation is a one-time explicit act (see
//! `committed_vector`). CI runs the check tests, which fail if any code
//! change alters derived keys, header bytes, bucket arithmetic, or
//! gear-table derivation. A legitimate format change adds new vector
//! files and a new format version; historic vectors are never deleted
//! or regenerated to match changed code.
//!
//! `seal()` takes the nonce explicitly (callers draw it from the OS
//! CSPRNG; tests fix it), so every vector here is fully deterministic:
//! the seal path is pinned end-to-end, byte-exact.

use std::fs;
use std::path::PathBuf;

use engram_core::chunker::Gear;
use engram_core::envelope::{
    bucket_ct_len, object_key, open, seal, Encoding, ObjectContext, ObjectType,
};

pub(crate) fn vec_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

fn fixed_bmk() -> [u8; 32] {
    // Fixed test BMK: NOT a secret — these vectors exist to pin bytes.
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(3);
    }
    k
}

fn fixed_ctx() -> ObjectContext {
    ObjectContext {
        account_id: [0xA1; 16],
        keyset_id: [0xB2; 16],
        object_id: [0xC3; 16],
        object_type: ObjectType::Chunk,
        key_epoch: 4,
        encoding: Encoding::Zstd,
    }
}

/// (a) HKDF role-key derivation for every object type at fixed inputs.
#[test]
fn vector_role_keys() {
    let bmk = fixed_bmk();
    let mut lines = String::new();
    for ot in [
        ObjectType::Chunk,
        ObjectType::Manifest,
        ObjectType::HeaderArchive,
        ObjectType::Token,
        ObjectType::JournalIntent,
    ] {
        let ctx = ObjectContext {
            object_type: ot,
            ..fixed_ctx()
        };
        let key = object_key(&bmk, &ctx);
        lines.push_str(&format!("{:?} {}\n", ot, hex(&*key)));
    }
    check_pinned("role_keys.txt", &lines);
}

/// The per-object key for every object type `role_keys.txt` leaves out, so a
/// change to any type's role or derivation fails a committed vector. Each key
/// is also derived here straight from the documented HKDF layout, which pins
/// the role each type uses, not only the output bytes.
#[test]
fn vector_role_keys_for_remaining_object_types() {
    let bmk = fixed_bmk();
    let mut lines = String::new();
    for (ot, role) in [
        (ObjectType::Slab, "chunk"),
        (ObjectType::TokenHeaderArchive, "manifest"),
        (ObjectType::StagingJournal, "index"),
        (ObjectType::DedupMap, "index"),
        (ObjectType::PageMap, "index"),
        (ObjectType::IndexPiece, "index"),
    ] {
        let ctx = ObjectContext {
            object_type: ot,
            ..fixed_ctx()
        };
        let key = object_key(&bmk, &ctx);
        // info = "engram/v1/" || role || "/" || fmt || account || epoch (LE)
        //        || object type || object id || encoding; salt = keyset id.
        let mut info = format!("engram/v1/{role}/").into_bytes();
        info.push(engram_core::fmt::ENGRAM_FMT);
        info.extend_from_slice(&ctx.account_id);
        info.extend_from_slice(&ctx.key_epoch.to_le_bytes());
        info.push(ot as u8);
        info.extend_from_slice(&ctx.object_id);
        info.push(ctx.encoding as u8);
        let mut independent = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(Some(&ctx.keyset_id), &bmk)
            .expand(&info, &mut independent)
            .unwrap();
        assert_eq!(*key, independent, "{ot:?} key derivation");
        lines.push_str(&format!("{:?} {}\n", ot, hex(&*key)));
    }
    check_pinned("role_keys_remaining_types.txt", &lines);
}

/// (b)+(c) sealed-object vector: a fixed sealed file must OPEN to fixed
/// plaintext; every header-byte flip must fail (tamper suite).
#[test]
fn vector_sealed_object_opens_and_rejects_tamper() {
    let bmk = fixed_bmk();
    let ctx = fixed_ctx();
    let plaintext: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();

    let nonce = [0x5C; 24];
    let sealed = seal(&bmk, &ctx, &nonce, &plaintext).unwrap();
    let wire = committed_vector("chunk_a.bin", &sealed);
    assert_eq!(
        wire, sealed,
        "seal path must reproduce the committed object byte-exact"
    );

    // Pinned open: committed bytes decrypt to the exact plaintext.
    let out = open(&bmk, &ctx, &wire).unwrap();
    assert_eq!(out, plaintext, "golden object must decrypt byte-exact");

    // Tamper suite: flipping any header byte fails (header is AAD).
    for i in 0..43 {
        let mut t = wire.clone();
        t[i] ^= 0x01;
        assert!(
            open(&bmk, &ctx, &t).is_err(),
            "header byte {i} flip must fail AEAD"
        );
    }
}

/// (d) bucket table, pinned as a full boundary map.
#[test]
fn vector_bucket_table() {
    let mut lines = String::new();
    for ct in [
        1u64, 4096, 4097, 65_536, 65_537, 262_144, 262_145, 1_048_576, 1_048_577, 4_194_304,
        4_194_305, 5_242_880, 5_242_881,
    ] {
        lines.push_str(&format!("{} {:?}\n", ct, bucket_ct_len(ct)));
    }
    check_pinned("bucket_table.txt", &lines);
}

/// Account-keyed gear: first 8 table entries + chunk lengths of
/// a fixed pseudo-random 8 MiB input, pinned.
#[test]
fn vector_keyed_gear() {
    let g = Gear::derive(&fixed_bmk());
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let data: Vec<u8> = (0..8 * 1024 * 1024)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    let lens = g.chunk_lengths(&data);
    let lines = format!("{:?}\n", lens);
    check_pinned("gear_chunks.txt", &lines);
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Setting this to `1` makes a run write any missing vector file from the
/// current implementation. That run still fails, so the new file must be
/// reviewed and committed before any run can pass.
const WRITE_MISSING_VECTORS_ENV: &str = "ENGRAM_WRITE_MISSING_GOLDEN_VECTORS";

/// Returns the committed bytes of vector `name`. A missing file fails the
/// test: comparing the code under test with output it has just written
/// would pin nothing. `current` is the implementation's output, written
/// only in the explicit generation mode described on
/// `WRITE_MISSING_VECTORS_ENV`. Deleting a vector file to make a mismatch
/// go away is refused by policy — a mismatch means the wire format changed
/// and requires a new format version and new vectors.
pub(crate) fn committed_vector(name: &str, current: &[u8]) -> Vec<u8> {
    let path = vec_dir().join(name);
    match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if std::env::var_os(WRITE_MISSING_VECTORS_ENV).is_some_and(|value| value == "1") {
                fs::create_dir_all(vec_dir()).unwrap();
                fs::write(&path, current).unwrap();
                panic!(
                    "wrote missing golden vector {}; review and commit it, then rerun without {WRITE_MISSING_VECTORS_ENV}",
                    path.display()
                );
            }
            panic!(
                "committed golden vector {} is missing; a vector generated by the code under test pins nothing (set {WRITE_MISSING_VECTORS_ENV}=1 only to add a new vector)",
                path.display()
            );
        }
        Err(error) => panic!("read golden vector {}: {error}", path.display()),
    }
}

/// Compares a text vector byte-exact with its committed file.
pub(crate) fn check_pinned(name: &str, content: &str) {
    let committed = String::from_utf8(committed_vector(name, content.as_bytes()))
        .unwrap_or_else(|_| panic!("golden vector {name} is not UTF-8"));
    assert_eq!(
        committed, content,
        "golden vector {name} diverged — wire format change requires a new fmt, not a vector edit"
    );
}

/// Stable per-account entry pseudonyms are pinned at the wire width so
/// clients cannot accidentally change the HKDF label or truncation rule.
#[test]
fn vector_entry_pseudonym() {
    let key = engram_core::account::derive_entry_pseudonym_key(&[0x42; 32]);
    let pseudonym = engram_core::account::entry_pseudonym(&key, "configs/tree");
    let lines = format!("key {}\npseudonym {}\n", hex(key.as_ref()), hex(&pseudonym));
    check_pinned("entry_pseudonym.txt", &lines);
}

/// Commit encoding pinned byte-exact so canonical re-encoding stays
/// byte-identical. Covers: header encoding with parents/anchors,
/// body encoding with every DataRef/ItemKind variant incl. tombstone +
/// slice, entries_hash, state_root, commit_hash, and the signature
/// (Ed25519 is deterministic — same key, same digest, same sig bytes).
#[test]
fn vector_commit_encoding() {
    use engram_core::commit::*;
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);

    let obj = |fill: u8, raw_len: u64| ObjRef {
        object_id: [fill; 16],
        digest: [fill.wrapping_add(1); 32],
        encoding_id: 1,
        key_epoch: 4,
        raw_len,
        wire_len: raw_len + 64,
        wire_b3: [fill.wrapping_add(2); 32],
    };
    let entries = vec![
        Entry {
            entry_id: "broca/projA".into(),
            adapter_version: 1,
            class: 0,
            capture_stamp: 1_752_300_000_000_000,
            cursor_authority: 1,
            items: vec![Item {
                path: "wal/000001.log".into(),
                kind: ItemKind::WalSegment,
                mode: 0o600,
                raw_len: 4096,
                digest: [0x11; 32],
                data: vec![DataRef::Whole {
                    obj: obj(0x20, 4096),
                }],
                symlink_target: String::new(),
            }],
        },
        Entry {
            entry_id: "configs/tree".into(),
            adapter_version: 2,
            class: 2,
            capture_stamp: 1_752_300_000_100_000,
            cursor_authority: 0,
            items: vec![
                Item {
                    path: "a.toml".into(),
                    kind: ItemKind::File,
                    mode: 0o644,
                    raw_len: 64,
                    digest: [0x22; 32],
                    data: vec![DataRef::Slice {
                        slab: obj(0x30, 1024),
                        offset: 128,
                        len: 64,
                    }],
                    symlink_target: String::new(),
                },
                Item {
                    path: "gone.toml".into(),
                    kind: ItemKind::Tombstone,
                    mode: 0,
                    raw_len: 0,
                    digest: [0; 32],
                    data: vec![],
                    symlink_target: String::new(),
                },
                Item {
                    path: "link".into(),
                    kind: ItemKind::Symlink,
                    mode: 0o777,
                    raw_len: 0,
                    digest: [0; 32],
                    data: vec![],
                    symlink_target: "a.toml".into(),
                },
            ],
        },
    ];
    let header = CommitHeader {
        fmt_features: 0,
        writer_device_id: [0xD1; 16],
        writer_device_seq: 42,
        control_head: [0xC0; 32],
        parents: vec![CommitRef {
            object_id: [0xE0; 16],
            commit_hash: [0xE1; 32],
            key_epoch: 4,
            encoding_id: 1,
        }],
        key_epoch: 4,
        entries_hash: [0; 32],
        state_root: [0; 32],
        checkpoint: false,
        checkpoint_anchors: vec![],
        header_archives: vec![],
    };
    let sc = SignedCommit::build(header, &entries, &key).unwrap();
    assert!(sc.verify(&key.verifying_key()));

    let mut text = String::new();
    text.push_str(&format!(
        "header {}\n",
        hex(&encode_header(&sc.header).unwrap())
    ));
    text.push_str(&format!("body {}\n", hex(&encode_body(&entries).unwrap())));
    text.push_str(&format!("entries_hash {}\n", hex(&sc.header.entries_hash)));
    text.push_str(&format!("state_root {}\n", hex(&sc.header.state_root)));
    text.push_str(&format!("commit_hash {}\n", hex(&sc.commit_hash())));
    text.push_str(&format!("sig {}\n", hex(&sc.sig)));
    text.push_str(&format!(
        "manifest_plaintext {}\n",
        hex(&sc.to_manifest_plaintext(&entries).unwrap())
    ));

    let pinned = String::from_utf8(committed_vector("commit.txt", text.as_bytes())).unwrap();
    assert_eq!(
        pinned, text,
        "§6 commit encoding drifted — this requires fmt=2 + NEW vectors, never an edit"
    );
}

/// Verify the signatures stored on disk, not newly generated substitutes.
#[test]
fn recorded_signatures_accept_strict_verification() {
    use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
    let unhex = |text: &str| -> Vec<u8> {
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    };
    let recorded = fs::read_to_string(vec_dir().join("control_chain.txt")).unwrap();
    let mut count = 0;
    for line in recorded.lines().filter(|line| line.starts_with("seq=")) {
        let fields: Vec<_> = line.split_whitespace().collect();
        let canonical = unhex(fields[1].strip_prefix("canonical=").unwrap());
        let signature =
            Signature::from_slice(&unhex(fields[2].strip_prefix("sig=").unwrap())).unwrap();
        let key = VerifyingKey::from_bytes(canonical[41..73].try_into().unwrap()).unwrap();
        let mut hash = blake3::Hasher::new();
        hash.update(engram_core::control::CTX_CONTROL.as_bytes());
        hash.update(&canonical);
        key.verify_strict(hash.finalize().as_bytes(), &signature)
            .unwrap();
        count += 1;
    }
    assert_eq!(count, 7);
    let recorded = fs::read_to_string(vec_dir().join("commit.txt")).unwrap();
    let field = |name: &str| {
        unhex(
            recorded
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .unwrap(),
        )
    };
    SigningKey::from_bytes(&[0x42; 32])
        .verifying_key()
        .verify_strict(
            &field("commit_hash "),
            &Signature::from_slice(&field("sig ")).unwrap(),
        )
        .unwrap();

    use engram_core::jwt::{b64url_decode, parse_jwks};
    let mut token_count = 0;
    for (raw, field, names) in [
        (
            include_str!("../fixtures/account-jwt-sample.json"),
            "account_jwt_samples",
            vec!["valid", "expired", "wrong_aud"],
        ),
        (
            include_str!("../fixtures/engram-attestation-sample.json"),
            "attestation_samples",
            vec!["valid", "expired", "resting_account_jwt"],
        ),
        (
            include_str!("../fixtures/two-key-overlap-samples.json"),
            "samples",
            vec!["old_key_valid", "new_key_valid"],
        ),
    ] {
        let fixture: serde_json::Value = serde_json::from_str(raw).unwrap();
        let keys = parse_jwks(&fixture["jwks"].to_string()).unwrap();
        for name in names {
            let token = fixture[field][name].as_str().unwrap();
            let parts: Vec<_> = token.split('.').collect();
            assert_eq!(parts.len(), 3);
            let header: serde_json::Value =
                serde_json::from_slice(&b64url_decode(parts[0]).unwrap()).unwrap();
            let key = &keys
                .iter()
                .find(|key| header["kid"].as_str() == Some(&key.kid))
                .unwrap()
                .key;
            let signature = Signature::from_slice(&b64url_decode(parts[2]).unwrap()).unwrap();
            key.verify_strict(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
                .unwrap();
            token_count += 1;
        }
    }
    // Signature compatibility is independent of audience or expiry policy.
    assert_eq!(token_count, 8);
}

/// Control-chain golden vector: a valid chain exercising all seven
/// record types, canonical bytes + record hashes pinned. The signature
/// bytes are deterministic (Ed25519, fixed keys), so the whole chain
/// pins byte-exact.
#[test]
fn vector_control_chain() {
    use engram_core::control::*;

    let d1 = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]);
    let d2 = ed25519_dalek::SigningKey::from_bytes(&[0x22; 32]);
    let d2_new = ed25519_dalek::SigningKey::from_bytes(&[0x33; 32]);
    let rec1 = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    let rec2 = ed25519_dalek::SigningKey::from_bytes(&[0xAA; 32]);
    let d3 = ed25519_dalek::SigningKey::from_bytes(&[0x44; 32]);
    let pk = |k: &ed25519_dalek::SigningKey| k.verifying_key().to_bytes();

    let mut chain = vec![sign_record(
        [0; 32],
        0,
        &d1,
        RecordBody::Genesis {
            account_id: [0xAA; 16],
            keyset_id: [0xBB; 16],
            device_pseudonym: [0x01; 16],
            recovery_authority_pubkey: pk(&rec1),
            bmk_commitment: bmk_commitment(&[0xBB; 16], 0, &[0x42; 32]),
            wrapper_locator: [0xCC; 32],
            ts: 1,
        },
    )];
    let extend = |chain: &mut Vec<ControlRecord>, key: &ed25519_dalek::SigningKey, body| {
        let parent = record_hash(chain.last().unwrap());
        let seq = chain.len() as u64;
        chain.push(sign_record(parent, seq, key, body));
    };
    extend(
        &mut chain,
        &d1,
        RecordBody::RosterAdd {
            new_pubkey: pk(&d2),
            device_pseudonym: [0x02; 16],
            ts: 2,
        },
    );
    extend(
        &mut chain,
        &d2,
        RecordBody::RosterRekey {
            old_pubkey: pk(&d2),
            new_pubkey: pk(&d2_new),
            device_pseudonym: [0x02; 16],
            ts: 3,
        },
    );
    extend(
        &mut chain,
        &d1,
        RecordBody::KeyRotate {
            new_key_epoch: 1,
            new_wrapper_locator: [0xDD; 32],
            new_wrapper_ct_hash: [0xEE; 32],
            new_recovery_authority_pubkey: pk(&rec2),
            bmk_commitment: bmk_commitment(&[0xBB; 16], 1, &[0x43; 32]),
            ts: 4,
        },
    );
    extend(
        &mut chain,
        &d1,
        RecordBody::GcPlan {
            plan_digest: [0xF0; 32],
            sweep_epoch: 1,
            ts: 5,
        },
    );
    extend(
        &mut chain,
        &d1,
        RecordBody::RosterRevoke {
            revoked_pubkey: pk(&d2_new),
            reason_class: 1,
            ts: 6,
        },
    );
    extend(
        &mut chain,
        &rec2,
        RecordBody::RecoveryReset {
            new_device_pubkey: pk(&d3),
            device_pseudonym: [0x03; 16],
            recovery_authority_pubkey: pk(&rec2),
            wrapper_epoch: 2,
            ts: 7,
        },
    );

    let state = verify_chain(&chain).unwrap();

    let mut text = String::new();
    for r in &chain {
        let canonical = encode_record(&r.parent, r.seq, &r.signer_pubkey, &r.body);
        text.push_str(&format!(
            "seq={} canonical={} sig={} hash={}\n",
            r.seq,
            hex(&canonical),
            hex(&r.sig),
            hex(&record_hash(r))
        ));
    }
    text.push_str(&format!(
        "head={} head_seq={} epoch={}\n",
        hex(&state.head),
        state.head_seq,
        state.key_epoch
    ));

    let pinned = String::from_utf8(committed_vector("control_chain.txt", text.as_bytes())).unwrap();
    assert_eq!(
        pinned, text,
        "§6.6 control-record encoding drifted — this requires fmt=2 + NEW vectors, never an edit"
    );
}

#[test]
fn vector_control_recovery_lock() {
    use engram_core::control::*;

    let signer = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]);
    let record = sign_record(
        [0x42; 32],
        9,
        &signer,
        RecordBody::RecoveryLock {
            number: 1,
            entry: br#"{ "body_b64url":"YQ", "signature_b64url":"Yg", "previous_signature_b64url":null }"#.to_vec(),
            ts: 0x0123_4567_89AB_CDEF,
        },
    );
    let wire = record_to_bytes(&record);
    let text = format!("wire={}\nhash={}\n", hex(&wire), hex(&record_hash(&record)));
    check_pinned("control_recovery_lock.txt", &text);
    assert_eq!(record_from_bytes(&wire), Some(record));
}
