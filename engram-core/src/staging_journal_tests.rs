use super::*;
use crate::commit::{CommitHeader, CommitRef};
use crate::publish::{build_publication, publication_declaration};
use std::cell::Cell;

thread_local! {
    static NONCE_COUNTER: Cell<Option<u64>> = const { Cell::new(None) };
}

pub(super) fn fixture_nonce() -> Option<[u8; 24]> {
    NONCE_COUNTER.with(|counter| {
        let next = counter.get()?;
        counter.set(Some(next + 1));
        let mut nonce = [0; 24];
        nonce[..8].copy_from_slice(&next.to_le_bytes());
        Some(nonce)
    })
}

struct FixtureNonces;
impl FixtureNonces {
    fn new() -> Self {
        NONCE_COUNTER.with(|counter| counter.set(Some(0)));
        Self
    }
}
impl Drop for FixtureNonces {
    fn drop(&mut self) {
        NONCE_COUNTER.with(|counter| counter.set(None));
    }
}

fn staging(dir: PathBuf) -> Staging<'static> {
    Staging {
        bmk: &[31; 32],
        chunker_bmk_epoch0: &[31; 32],
        account_id: [1; 16],
        keyset_id: [2; 16],
        key_epoch: 0,
        dir,
    }
}

fn tempdir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("engram-journal-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_ej02(st: &Staging<'_>, journal: &Journal) {
    let body = serde_json::to_vec(journal).unwrap();
    let object_id = [99; 16];
    let wire = seal(
        st.bmk,
        &st.ctx(object_id, ObjectType::StagingJournal),
        &[42; 24],
        &body,
    )
    .unwrap();
    let mut frame = b"EJ02".to_vec();
    frame.extend(object_id);
    frame.extend(wire);
    fs::write(st.dir.join("journal.bin"), frame).unwrap();
}

fn head() -> CommitRef {
    CommitRef {
        object_id: [0; 16],
        commit_hash: [0; 32],
        key_epoch: 0,
        encoding_id: 1,
    }
}

fn publication(st: &Staging<'_>, journal: &Journal) -> (Vec<u8>, PublicationPlan) {
    let lengths: BTreeMap<_, _> = journal
        .entries
        .values()
        .flat_map(|items| entry_closure(items))
        .map(|r| (r.object_id, r.wire_len.unwrap()))
        .collect();
    let header = CommitHeader {
        fmt_features: 0,
        writer_device_id: [11; 16],
        writer_device_seq: 1,
        control_head: [12; 32],
        parents: vec![],
        key_epoch: 0,
        entries_hash: [0; 32],
        state_root: [0; 32],
        checkpoint: false,
        checkpoint_anchors: vec![],
        header_archives: vec![],
    };
    let (commit, split, _) = build_publication(
        journal,
        &DedupMap::default(),
        &lengths.into_iter().collect::<Vec<_>>(),
        [100; 16],
        header,
        &ed25519_dalek::SigningKey::from_bytes(&[7; 32]),
        0,
        123,
        head(),
    )
    .unwrap();
    let manifest = commit.to_manifest_plaintext(&split.entries).unwrap();
    let manifest_wire = seal(
        st.bmk,
        &st.ctx([100; 16], ObjectType::Manifest),
        &[77; 24],
        &manifest,
    )
    .unwrap();
    let plan = PublicationPlan {
        declaration: publication_declaration(&split, &[9; 32]).unwrap(),
        upload_ids: split.upload_ids,
        pin_ids: split.pin_ids,
        expected_head: Some(StagedCommitRef {
            object_id: head().object_id,
            commit_hash: head().commit_hash,
            key_epoch: 0,
            encoding_id: 1,
        }),
    };
    (manifest_wire, plan)
}

#[test]
fn ej02_old_encoder_resumes_and_publishes() {
    let dir = tempdir("ej02");
    let st = staging(dir.clone());
    let mut journal = Journal {
        module_id: "m".into(),
        complete: true,
        ..Default::default()
    };
    let mut reader = b"legacy generation payload".as_slice();
    let mut item = st
        .stage_stream(
            &mut reader,
            &mut || [1; 16],
            &Gear::derive(st.chunker_bmk_epoch0),
            None,
        )
        .unwrap();
    item.path = "legacy.txt".into();
    journal.entries.insert("m/tree".into(), vec![item]);
    let (_, plan) = publication(&st, &journal);
    journal.publication = Some(plan);
    write_ej02(&st, &journal);
    let resumed = st.resume().expect("EJ02 JSON journals must resume");
    assert_eq!(
        resumed, journal,
        "EJ02 JSON journal must preserve publication inputs"
    );
    assert_eq!(publication(&st, &resumed), publication(&st, &journal));
    st.write_journal(&resumed, &mut || [98; 16], &[]).unwrap();
    assert!(fs::read(dir.join("journal.bin"))
        .unwrap()
        .starts_with(b"EJ03"));
    assert_eq!(st.resume().unwrap(), journal);
    assert_eq!(
        st.read_item(&journal.entries["m/tree"][0]).unwrap(),
        b"legacy generation payload"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn old_and_new_journal_capture_have_identical_uploaded_bytes_and_declaration() {
    let root = tempdir("wire-identity");
    fs::create_dir_all(root.join("tree")).unwrap();
    for index in 0..100 {
        fs::write(
            root.join(format!("tree/member-{index:03}")),
            format!("member {index}\n").repeat(100),
        )
        .unwrap();
    }
    let large: Vec<_> = (0..700_000usize)
        .map(|i| *blake3::hash(&i.to_le_bytes()).as_bytes().first().unwrap())
        .collect();
    fs::write(root.join("tree/large"), large).unwrap();
    let plan = crate::catalog::plan(r#"{"schema_version":1,"module_id":"m","entries":[{"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
    let mut outputs = Vec::new();
    for legacy in [true, false] {
        // Independent captures need fixed test-only nonces to compare ciphertext;
        // production captures always draw their nonces from the OS CSPRNG.
        let _nonces = FixtureNonces::new();
        let st = staging(root.join(if legacy { "old" } else { "new" }));
        let mut id = 0u128;
        let mut mint = || {
            id += 1;
            id.to_le_bytes()
        };
        let mut journal = st
            .capture_filetrees_uncommitted(&plan, CaptureRoots::data(&root), &mut mint, None)
            .unwrap();
        journal.complete = true;
        let (manifest, publication_plan) = publication(&st, &journal);
        journal.publication = Some(publication_plan);
        if legacy {
            write_ej02(&st, &journal);
        } else {
            st.write_journal(&journal, &mut mint, &[]).unwrap();
        }
        let resumed = st.resume().unwrap();
        let (measured, sizes) = st.resume_with_sizes().unwrap();
        assert_eq!(measured, resumed);
        let body = if legacy {
            serde_json::to_vec(&journal).unwrap()
        } else {
            journal_codec::encode(&journal).unwrap()
        };
        assert_eq!(sizes.plaintext_bytes, body.len() as u64);
        assert_eq!(
            sizes.sealed_bytes + 20,
            fs::metadata(st.dir.join("journal.bin")).unwrap().len()
        );
        let (resumed_manifest, resumed_publication) = publication(&st, &resumed);
        assert_eq!(resumed_manifest, manifest);
        assert_eq!(resumed.publication.as_ref(), Some(&resumed_publication));
        let mut uploaded = BTreeMap::new();
        for id in &resumed_publication.upload_ids {
            uploaded.insert(*id, fs::read(st.dir.join(hex(id))).unwrap());
        }
        uploaded.insert([100; 16], manifest);
        let frame = fs::read(st.dir.join("journal.bin")).unwrap();
        outputs.push((
            uploaded,
            serde_json::to_vec(&resumed_publication.declaration).unwrap(),
            frame,
        ));
    }
    assert!(!outputs[0].0.is_empty());
    assert_eq!(
        outputs[0].0, outputs[1].0,
        "journal encoding must not alter uploaded payload or manifest bytes"
    );
    assert_eq!(
        outputs[0].1, outputs[1].1,
        "publication declaration bytes must not change"
    );
    assert_ne!(outputs[0].2, outputs[1].2);
    fs::remove_dir_all(root).unwrap();
}

/// Reset this process's peak resident set size and report whether that worked.
/// Only Linux exposes a resettable peak, so elsewhere the memory half of the
/// oversized-file test is skipped and only the refusals are checked.
fn reset_peak_rss() -> bool {
    cfg!(target_os = "linux") && fs::write("/proc/self/clear_refs", "5").is_ok()
}

/// The process's peak resident set size in KiB since the last reset.
fn peak_rss_kib() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .expect("Linux reports VmHWM");
    line.trim().trim_end_matches("kB").trim().parse().unwrap()
}

/// Run `resume` and return its result with how much the peak resident set grew
/// while it ran, when that can be measured.
fn resume_measured(st: &Staging<'_>) -> (Result<Journal, StageError>, Option<u64>) {
    let measured = reset_peak_rss();
    let before = measured.then(peak_rss_kib);
    let result = st.resume();
    let growth = before.map(|before| peak_rss_kib().saturating_sub(before));
    (result, growth)
}

/// A journal file far beyond the envelope cap must be refused after reading at
/// most the length its header declares. The files are extended with `set_len`,
/// so they are sparse and use no real disk space; reading one whole would
/// still fill a gigabyte of memory with zeros.
#[test]
fn oversized_journal_files_are_refused_without_reading_them() {
    const OVERSIZED: u64 = 1 << 30;
    // Far below OVERSIZED and far above anything these small journals need.
    const GROWTH_LIMIT_KIB: u64 = 64 * 1024;
    let extend = |path: &Path, len: u64| {
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(len)
            .unwrap();
    };
    let dir = tempdir("oversized");
    let st = staging(dir.clone());
    let journal = Journal {
        module_id: "m".into(),
        complete: true,
        ..Default::default()
    };
    let jf = dir.join("journal.bin");
    let idf = dir.join("journal.id");

    // A framed journal with a valid header, extended far past its declared length.
    st.write_journal(&journal, &mut || [5; 16], &[]).unwrap();
    assert_eq!(st.resume().unwrap(), journal);
    let original = fs::read(&jf).unwrap();
    let exact = original.len() as u64;
    extend(&jf, OVERSIZED);
    let (result, growth) = resume_measured(&st);
    assert!(
        matches!(result, Err(StageError::Envelope(EnvelopeError::Malformed))),
        "trailing data must be refused, got {result:?}"
    );
    if let Some(growth) = growth {
        assert!(
            growth < GROWTH_LIMIT_KIB,
            "resume read the oversized journal: peak memory grew {growth} KiB"
        );
    }
    // One byte short of the declared length is refused too.
    extend(&jf, exact - 1);
    assert!(matches!(
        st.resume(),
        Err(StageError::Envelope(EnvelopeError::Malformed))
    ));
    fs::write(&jf, &original).unwrap();
    assert_eq!(st.resume().unwrap(), journal);

    // A journal from before framing names its object id in an oversized sidecar.
    let object_id = [99; 16];
    let wire = seal(
        st.bmk,
        &st.ctx(object_id, ObjectType::StagingJournal),
        &[42; 24],
        &serde_json::to_vec(&journal).unwrap(),
    )
    .unwrap();
    fs::write(&jf, &wire).unwrap();
    fs::write(&idf, object_id).unwrap();
    assert_eq!(st.resume().unwrap(), journal);
    extend(&idf, OVERSIZED);
    let (result, growth) = resume_measured(&st);
    assert!(
        matches!(result, Err(StageError::Incomplete)),
        "an oversized id sidecar must be refused, got {result:?}"
    );
    if let Some(growth) = growth {
        assert!(
            growth < GROWTH_LIMIT_KIB,
            "resume read the oversized id sidecar: peak memory grew {growth} KiB"
        );
    }

    // A missing journal is incomplete; an unreadable one stays an I/O error.
    fs::remove_file(&jf).unwrap();
    assert!(matches!(st.resume(), Err(StageError::Incomplete)));
    fs::create_dir(&jf).unwrap();
    assert!(matches!(st.resume(), Err(StageError::Io(_))));
    fs::remove_dir_all(dir).unwrap();
}

/// An EJ03 body with bytes after its MessagePack value is refused, even when
/// the envelope around it is sealed correctly.
#[test]
fn ej03_body_with_trailing_bytes_is_refused() {
    let dir = tempdir("trailing");
    let st = staging(dir.clone());
    let journal = Journal {
        module_id: "m".into(),
        complete: true,
        ..Default::default()
    };
    let object_id = [6; 16];
    let write_ej03 = |body: &[u8]| {
        let wire = seal(
            st.bmk,
            &st.ctx(object_id, ObjectType::StagingJournal),
            &[43; 24],
            body,
        )
        .unwrap();
        let mut frame = b"EJ03".to_vec();
        frame.extend(object_id);
        frame.extend(wire);
        fs::write(dir.join("journal.bin"), frame).unwrap();
    };
    let body = journal_codec::encode(&journal).unwrap();
    write_ej03(&body);
    assert_eq!(st.resume().unwrap(), journal);
    for trailing in [&[0u8][..], &[0xc0], &body] {
        write_ej03(&[&body[..], trailing].concat());
        let result = st.resume();
        assert!(
            matches!(&result, Err(StageError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidData),
            "trailing {trailing:?} must be refused, got {result:?}"
        );
    }
    fs::remove_dir_all(dir).unwrap();
}
