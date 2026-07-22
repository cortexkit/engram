//! §7 CAPTURING → STAGED pipeline tests: walker → keyed chunker →
//! envelope → staged ciphertext + encrypted journal, with the crash
//! and plaintext-hygiene invariants.

use std::fs;
use std::path::Path;

use engram_core::catalog::plan;
use engram_core::staging::{StageError, Staging};

fn staging<'a>(bmk: &'a [u8; 32], dir: &Path) -> Staging<'a> {
    Staging {
        bmk,
        account_id: [0xA1; 16],
        keyset_id: [0xB2; 16],
        key_epoch: 0,
        dir: dir.to_path_buf(),
    }
}

fn descriptor() -> &'static str {
    r#"{"schema_version":1,"module_id":"configs","entries":[
        {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"},
        {"entry_id":"configs/lease","class":"device-local","mechanism":"filetree","path":"lease"}
    ]}"#
}

fn seq_ids() -> impl FnMut() -> [u8; 16] {
    let mut n: u128 = 0;
    move || {
        n += 1;
        n.to_le_bytes()
    }
}

fn write_tree(root: &Path) {
    let tree = root.join("tree/sub");
    fs::create_dir_all(&tree).unwrap();
    fs::write(root.join("tree/a.toml"), b"alpha = 1\n").unwrap();
    // Large enough to need real chunking arithmetic (multi-chunk at
    // 256 KiB min): 3 MiB of pseudo-random.
    let mut x = 77u64;
    let big: Vec<u8> = (0..3 * 1024 * 1024)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    fs::write(tree.join("big.bin"), &big).unwrap();
    // DEVICE-LOCAL data that must never appear in staging.
    fs::create_dir_all(root.join("lease")).unwrap();
    fs::write(root.join("lease/secret.db"), b"LEASE-CHAIN-DEVICE-LOCAL").unwrap();
}

#[test]
fn capture_stage_resume_roundtrip() {
    let tmp = tempdir();
    let src = tmp.join("src");
    write_tree(&src);
    let bmk = [9u8; 32];
    let st = staging(&bmk, &tmp.join("stage"));
    let p = plan(descriptor()).unwrap();
    let mut ids = seq_ids();

    let journal = st.capture_filetrees(&p, &src, &mut ids).unwrap();
    assert!(journal.complete);
    let items = &journal.entries["configs/tree"];
    assert_eq!(items.len(), 2, "a.toml + sub/big.bin");
    assert!(items.iter().any(|i| i.path == "a.toml"));
    let big = items.iter().find(|i| i.path == "sub/big.bin").unwrap();
    assert!(big.chunks.len() >= 2, "3 MiB must multi-chunk");

    // Resume decrypts the SAME journal.
    let resumed = st.resume().unwrap();
    assert_eq!(resumed, journal);

    // Staged chunks re-open byte-exact and reassemble the source file.
    let mut reassembled = Vec::new();
    for c in &big.chunks {
        reassembled.extend_from_slice(&st.read_chunk(c).unwrap());
    }
    assert_eq!(reassembled, fs::read(src.join("tree/sub/big.bin")).unwrap());
    assert_eq!(*blake3::hash(&reassembled).as_bytes(), big.digest);
}

/// F43: staging holds ciphertext only — no plaintext byte sequence from
/// the source (including the DEVICE-LOCAL file, which must not appear
/// AT ALL) exists anywhere in the staging dir.
#[test]
fn staging_dir_holds_no_plaintext() {
    let tmp = tempdir();
    let src = tmp.join("src");
    write_tree(&src);
    let bmk = [7u8; 32];
    let stage_dir = tmp.join("stage");
    let st = staging(&bmk, &stage_dir);
    st.capture_filetrees(&plan(descriptor()).unwrap(), &src, &mut seq_ids())
        .unwrap();

    let needles: &[&[u8]] = &[b"alpha = 1", b"LEASE-CHAIN-DEVICE-LOCAL"];
    for f in fs::read_dir(&stage_dir).unwrap() {
        let bytes = fs::read(f.unwrap().path()).unwrap();
        for n in needles {
            assert!(
                !bytes.windows(n.len()).any(|w| &w == n),
                "plaintext leaked into staging"
            );
        }
    }
}

/// §7 crash table, CAPTURING row: a journal that never reached the
/// STAGED barrier (missing or incomplete) must resume as Incomplete —
/// the caller discards and restarts, never trusts partial staging.
#[test]
fn crash_before_journal_resumes_incomplete() {
    let tmp = tempdir();
    let bmk = [5u8; 32];
    let st = staging(&bmk, &tmp.join("stage"));
    fs::create_dir_all(&st.dir).unwrap();
    // Simulate a crash mid-CAPTURING: chunks staged, no journal.
    fs::write(st.dir.join("0aff"), b"some sealed chunk bytes").unwrap();
    assert!(matches!(st.resume(), Err(StageError::Incomplete)));
}

/// Journal tamper (bit flip) fails closed — it is a §4 object.
#[test]
fn tampered_journal_fails_closed() {
    let tmp = tempdir();
    let src = tmp.join("src");
    write_tree(&src);
    let bmk = [3u8; 32];
    let st = staging(&bmk, &tmp.join("stage"));
    st.capture_filetrees(&plan(descriptor()).unwrap(), &src, &mut seq_ids())
        .unwrap();

    let jf = st.dir.join("journal.bin");
    let mut bytes = fs::read(&jf).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    fs::write(&jf, &bytes).unwrap();
    assert!(matches!(st.resume(), Err(StageError::Envelope(_))));
}

fn tempdir() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "engram-staging-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&d).unwrap();
    d
}
