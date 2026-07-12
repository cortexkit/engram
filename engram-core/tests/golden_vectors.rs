//! §4.7 golden vectors — the envelope's wire bytes, pinned forever.
//!
//! Vectors live in tests/vectors/ as committed files. GENERATION is a
//! one-time act (regen_vectors, ignored by default); CI runs the CHECK
//! tests, which fail if any code change alters derived keys, header
//! bytes, bucket arithmetic, or gear-table derivation. A legitimate
//! format change (fmt=2) adds NEW vector files — historic vectors are
//! never deleted or regenerated (§18 suite 2 rule).
//!
//! seal() takes the nonce explicitly (callers draw it from the OS
//! CSPRNG; tests fix it), so every vector here is fully deterministic:
//! the seal path is pinned end-to-end, byte-exact.

use std::fs;
use std::path::PathBuf;

use engram_core::chunker::Gear;
use engram_core::envelope::{
    bucket_ct_len, object_key, open, seal, Encoding, ObjectContext, ObjectType,
};

fn vec_dir() -> PathBuf {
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
        let ctx = ObjectContext { object_type: ot, ..fixed_ctx() };
        let key = object_key(&bmk, &ctx);
        lines.push_str(&format!("{:?} {}\n", ot, hex(&*key)));
    }
    check_or_write("role_keys.txt", &lines);
}

/// (b)+(c) sealed-object vector: a fixed sealed file must OPEN to fixed
/// plaintext; every header-byte flip must fail (tamper suite).
#[test]
fn vector_sealed_object_opens_and_rejects_tamper() {
    let bmk = fixed_bmk();
    let ctx = fixed_ctx();
    let path = vec_dir().join("chunk_a.bin");
    let plaintext: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();

    let nonce = [0x5C; 24];
    let sealed = seal(&bmk, &ctx, &nonce, &plaintext).unwrap();
    if !path.exists() {
        fs::write(&path, &sealed).unwrap();
    }
    let wire = fs::read(&path).unwrap();
    assert_eq!(wire, sealed, "seal path must reproduce the committed object byte-exact");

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
        1u64,
        4096,
        4097,
        65_536,
        65_537,
        262_144,
        262_145,
        1_048_576,
        1_048_577,
        4_194_304,
        4_194_305,
        5_242_880,
        5_242_881,
    ] {
        lines.push_str(&format!("{} {:?}\n", ct, bucket_ct_len(ct)));
    }
    check_or_write("bucket_table.txt", &lines);
}

/// (§5.1) account-keyed gear: first 8 table entries + chunk lengths of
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
    check_or_write("gear_chunks.txt", &lines);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// First run writes the vector; every later run compares byte-exact.
/// Deleting a vector file to "fix" a failure is the §18 anti-pattern —
/// a mismatch means the wire format changed and must become fmt=2.
fn check_or_write(name: &str, content: &str) {
    let dir = vec_dir();
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    if path.exists() {
        let committed = fs::read_to_string(&path).unwrap();
        assert_eq!(
            committed, content,
            "golden vector {name} diverged — wire format change requires a new fmt, not a vector edit"
        );
    } else {
        fs::write(&path, content).unwrap();
    }
}

/// Commit encoding (design §6), pinned byte-exact — the design makes
/// canonical byte-identical re-encode a golden-vector requirement. Covers: header encoding with parents/anchors,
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
                data: vec![DataRef::Whole { obj: obj(0x20, 4096) }],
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
                    data: vec![DataRef::Slice { slab: obj(0x30, 1024), offset: 128, len: 64 }],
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
    let sc = SignedCommit::build(header, &entries, &key);
    assert!(sc.verify(&key.verifying_key()));

    let mut text = String::new();
    text.push_str(&format!("header {}\n", hex(&encode_header(&sc.header))));
    text.push_str(&format!("body {}\n", hex(&encode_body(&entries))));
    text.push_str(&format!("entries_hash {}\n", hex(&sc.header.entries_hash)));
    text.push_str(&format!("state_root {}\n", hex(&sc.header.state_root)));
    text.push_str(&format!("commit_hash {}\n", hex(&sc.commit_hash())));
    text.push_str(&format!("sig {}\n", hex(&sc.sig)));
    text.push_str(&format!(
        "manifest_plaintext {}\n",
        hex(&sc.to_manifest_plaintext(&entries))
    ));

    let path = vec_dir().join("commit.txt");
    if !path.exists() {
        fs::write(&path, &text).unwrap();
    }
    let pinned = fs::read_to_string(&path).unwrap();
    assert_eq!(
        pinned, text,
        "§6 commit encoding drifted — this requires fmt=2 + NEW vectors, never an edit"
    );
}
