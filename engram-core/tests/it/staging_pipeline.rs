//! Staged-capture pipeline tests (capturing to staged): walker -> keyed chunker ->
//! envelope -> staged ciphertext + encrypted journal, with the crash
//! and plaintext-hygiene invariants.

use std::fs;
use std::path::Path;

use engram_core::catalog::plan;
use engram_core::staging::{CaptureRoots, StageError, Staging};

fn staging<'a>(bmk: &'a [u8; 32], dir: &Path) -> Staging<'a> {
    Staging {
        bmk,
        chunker_bmk_epoch0: bmk,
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

    let journal = st
        .capture_filetrees(&p, CaptureRoots::data(&src), &mut ids, None)
        .unwrap();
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

/// Staging holds ciphertext only — no plaintext byte sequence from
/// the source (including a device-local file, which must not appear
/// at all) exists anywhere in the staging dir.
#[test]
fn staging_dir_holds_no_plaintext() {
    let tmp = tempdir();
    let src = tmp.join("src");
    write_tree(&src);
    let bmk = [7u8; 32];
    let stage_dir = tmp.join("stage");
    let st = staging(&bmk, &stage_dir);
    st.capture_filetrees(
        &plan(descriptor()).unwrap(),
        CaptureRoots::data(&src),
        &mut seq_ids(),
        None,
    )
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

/// Capture crash before the staged barrier: a journal that never reached the
/// staged barrier (missing or incomplete) resumes as Incomplete —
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

/// Journal tamper (bit flip) fails closed — journals are sealed objects under the Index role.
#[test]
fn tampered_journal_fails_closed() {
    let tmp = tempdir();
    let src = tmp.join("src");
    write_tree(&src);
    let bmk = [3u8; 32];
    let st = staging(&bmk, &tmp.join("stage"));
    st.capture_filetrees(
        &plan(descriptor()).unwrap(),
        CaptureRoots::data(&src),
        &mut seq_ids(),
        None,
    )
    .unwrap();

    let jf = st.dir.join("journal.bin");
    let mut bytes = fs::read(&jf).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    fs::write(&jf, &bytes).unwrap();
    assert!(matches!(st.resume(), Err(StageError::Envelope(_))));
}

fn tempdir() -> std::path::PathBuf {
    // Atomic counter guarantees uniqueness within this test process; the
    // nanos keep distinct processes (parallel cargo test binaries) apart.
    // Nanos alone collided under parallel test threads, sharing a staging
    // dir between two tests and corrupting one another's journal.
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "engram-staging-test-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    fs::create_dir_all(&d).unwrap();
    d
}

/// The STAGED durability barrier fsyncs exactly the staged set. After
/// `capture_filetrees` returns: every chunk the journal references is
/// present on disk and decrypts byte-exact (the barrier reopened and
/// fsynced each one), the chunk files on disk are EXACTLY the referenced
/// set (nothing orphaned that the journal does not know, nothing
/// missing), and `resume` accepts the journal — proving the journal
/// commit point was written last, after the barrier.
///
/// Fsync ORDERING itself (staged objects durable before the journal commit)
/// is a reasoning-level guarantee of `Staging::write_journal`; an
/// in-process test reads through the page cache and cannot observe it,
/// so this asserts the observable consequences (presence + decodability
/// + journal-last) rather than faking a crash-durability check.
#[test]
fn staged_barrier_covers_exactly_the_sealed_chunk_set() {
    let tmp = tempdir();
    let src = tmp.join("src");
    write_tree(&src); // a.toml + 3 MiB sub/big.bin (multi-chunk) + device-local lease
    let bmk = [11u8; 32];
    let st = staging(&bmk, &tmp.join("stage"));
    let journal = st
        .capture_filetrees(
            &plan(descriptor()).unwrap(),
            CaptureRoots::data(&src),
            &mut seq_ids(),
            None,
        )
        .unwrap();
    assert!(journal.complete);

    let hex16 = |id: &[u8; 16]| id.iter().map(|b| format!("{b:02x}")).collect::<String>();

    // Every referenced chunk is present on disk and decrypts byte-exact.
    let mut referenced = std::collections::BTreeSet::new();
    for item in journal.entries.values().flatten() {
        for c in &item.chunks {
            let bytes = st.read_chunk(c).unwrap();
            assert_eq!(bytes.len() as u64, c.raw_len);
            referenced.insert(hex16(&c.object_id));
        }
    }
    assert!(referenced.len() >= 2, "multi-chunk capture expected");

    // The chunk files on disk are EXACTLY the referenced set: the
    // barrier's fsync set (derived from the journal) covers precisely
    // the staged files. journal.bin and journal.id are the commit
    // marker, not chunks.
    let mut on_disk = std::collections::BTreeSet::new();
    for e in fs::read_dir(&st.dir).unwrap() {
        let name = e.unwrap().file_name().to_string_lossy().into_owned();
        if name == "journal.bin" || name == "journal.id" {
            continue;
        }
        on_disk.insert(name);
    }
    assert_eq!(on_disk, referenced, "barrier fsync set == staged chunk set");

    // The journal commit point was written last and is the resume
    // authority.
    assert_eq!(st.resume().unwrap(), journal);
}

#[test]
fn oversized_local_journal_seals_writes_and_resumes_byte_identically() {
    use engram_core::envelope::{open, seal, Encoding, ObjectContext, ObjectType};
    use engram_core::staging::{ChunkRef, Journal, StagedItem};
    use std::collections::BTreeMap;

    let tmp = tempdir();
    let bmk = [9; 32];
    let st = staging(&bmk, &tmp.join("stage"));
    fs::create_dir_all(&st.dir).unwrap();
    let references = (0..65_000u64)
        .map(|index| {
            let digest = *blake3::hash(&index.to_le_bytes()).as_bytes();
            ChunkRef {
                object_type: ObjectType::Slab,
                object_id: digest[..16].try_into().unwrap(),
                digest,
                raw_len: 4096,
                encoding_id: 1,
                key_epoch: 0,
                slice: None,
                wire_len: Some(4139),
                wire_b3: Some(*blake3::hash(&digest).as_bytes()),
                staged_locally: false,
            }
        })
        .collect();
    let journal = Journal {
        module_id: "fleet".into(),
        entries: BTreeMap::from([(
            "db".into(),
            vec![StagedItem {
                path: "large.bin".into(),
                mode: 0o644,
                raw_len: 1_481_794 * 4096,
                digest: [3; 32],
                is_db: false,
                chunks: vec![],
                closure_only: references,
            }],
        )]),
        complete: true,
        ..Default::default()
    };
    let old_body = serde_json::to_vec(&journal).unwrap();
    let object_id = [97; 16];
    let ctx = ObjectContext {
        account_id: st.account_id,
        keyset_id: st.keyset_id,
        object_id,
        object_type: ObjectType::StagingJournal,
        key_epoch: st.key_epoch,
        encoding: Encoding::Zstd,
    };
    let old_wire = seal(&bmk, &ctx, &[98; 24], &old_body).unwrap();
    assert!(old_wire.len() > 5 * 1024 * 1024 + 43);
    let mut old_frame = b"EJ02".to_vec();
    old_frame.extend(object_id);
    old_frame.extend(old_wire);
    fs::write(st.dir.join("journal.bin"), old_frame).unwrap();
    assert_eq!(st.resume().unwrap(), journal);
    // Upgrades retain oversized JSON reads but replace them with compact
    // journals; the decoded generation, not its old encoding, is invariant.
    st.write_journal(&journal, &mut seq_ids(), &[]).unwrap();
    let framed = fs::read(st.dir.join("journal.bin")).unwrap();
    assert_eq!(&framed[..4], b"EJ03");
    let ctx = ObjectContext {
        object_id: framed[4..20].try_into().unwrap(),
        ..ctx
    };
    let compact_body = open(&bmk, &ctx, &framed[20..]).unwrap();
    assert!(compact_body.len() < old_body.len());
    assert_eq!(st.resume().unwrap(), journal);
}
