use std::{fs, path::PathBuf};

use engram_core::{
    commit::{CommitHeader, Entry, SignedCommit},
    envelope::{seal, Encoding, ObjectContext, ObjectType},
};
use serde_json::{json, Value};

use super::*;
use crate::{
    cloud::tests::{json_step, scripted_server, with_cached_worker_token, Step},
    hex32,
    test_support::{backup_test_fixture, captured_log, kdf, upload_retry_fixture},
    EngramState,
};

const COMPUTER: &str = "private-computer-canary";
const FILE: &str = "private-item-name-canary";
const CONTENT: &str = "private-file-bytes-canary";

fn assert_redacted(diagnostic: &str) {
    for secret in [COMPUTER, FILE, CONTENT] {
        assert!(!diagnostic.contains(secret));
    }
}

struct Parent(tempfile::TempDir);

impl Parent {
    fn new() -> Self {
        let parent = tempfile::tempdir().unwrap();
        fs::write(parent.path().join("other-module"), b"already here").unwrap();
        Self(parent)
    }

    fn unchanged(&self) {
        let path = self.0.path();
        assert_eq!(fs::read_dir(path).unwrap().count(), 1);
        assert_eq!(
            fs::read(path.join("other-module")).unwrap(),
            b"already here"
        );
    }

    fn refused(&self, result: Result<AdmittedSource, AdmissionError>, expected: AdmissionError) {
        let Err(error) = result else {
            panic!("expected {expected:?}")
        };
        assert_eq!(error, expected);
        assert_redacted(&format!("{error} {error:?}"));
        self.unchanged();
    }
}

fn selection(ks: &Keystore, row: &engram_store::GenerationRow) -> TrustedSelection<'static> {
    TrustedSelection {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        device: ks.device_pseudonym,
        rank: row.device_seq,
        manifest_id: row.manifest_object_id,
        commit_hash: row.commit_hash,
        request: HandoffRequest {
            module: "configs",
            run: "opaque-run-id",
            computer_name: COMPUTER,
            machine_id: Some("checked-computer-id"),
            this_computer: false,
        },
        entry_ids: &["configs/tree"],
    }
}

struct Staged {
    state: EngramState,
    path: PathBuf,
    keystore: Arc<Keystore>,
    row: engram_store::GenerationRow,
}

impl Staged {
    fn capture() -> Self {
        let (path, state, source, descriptor) = backup_test_fixture();
        fs::write(source.join("tree").join(FILE), CONTENT).unwrap();
        let capture =
            json!({"captureOnly": true, "descriptorPath": descriptor, "sourceRoot": source});
        state.backup_run_management(&capture).unwrap();
        let row = state
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap();
        let keystore = Arc::new(state.enrollment().unwrap());
        assert!(path
            .join("staging")
            .join(hex16(&row.pub_id))
            .join(hex16(&row.manifest_object_id))
            .is_file());
        Self {
            state,
            path,
            keystore,
            row,
        }
    }

    fn admit(
        &self,
        selection: &TrustedSelection<'_>,
        pin: Option<&CloudRestorePin>,
        target: Option<&CloudTarget>,
    ) -> Result<AdmittedSource, AdmissionError> {
        admit_source(
            selection,
            pin,
            target,
            self.keystore.clone(),
            self.state.store.as_ref().unwrap(),
            &self.path.join("staging"),
        )
    }

    fn chain_reply(&self) -> Step {
        let genesis = &self.keystore.genesis_wire;
        let mut body = (genesis.len() as u32).to_le_bytes().to_vec();
        body.extend_from_slice(genesis);
        Step::Reply(200, body)
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn row_reply(selection: &TrustedSelection<'_>) -> Value {
    json!({"device": hex16(&selection.device), "rank": selection.rank,
        "manifest_id": hex16(&selection.manifest_id), "commit_hash": hex32(&selection.commit_hash),
        "state": "retained"})
}

fn pin_reply() -> Step {
    json_step(200, json!({}))
}

fn assert_pin_calls(seen: &[(String, String, Vec<u8>)], run_id: [u8; 16]) {
    let pins: Vec<Value> = seen
        .iter()
        .filter(|(method, path, _)| method == "POST" && path.ends_with("/restore"))
        .map(|(_, _, body)| serde_json::from_slice(body).unwrap())
        .collect();
    let run_id = json!(run_id);
    assert_eq!(pins.len(), 4, "{pins:?}");
    assert_eq!(pins[0]["operation"], "pin_set");
    assert_eq!(pins[0]["pin_id"], run_id);
    assert_eq!(pins[1]["operation"], "pin_set");
    let preparation_id = &pins[1]["pin_id"];
    assert_ne!(*preparation_id, run_id);
    assert!(pins[2..]
        .iter()
        .all(|body| body["operation"] == "pin_release"));
    assert!(pins[2..]
        .iter()
        .any(|body| body["pin_id"] == *preparation_id));
    assert!(pins[2..].iter().any(|body| body["pin_id"] == run_id));
}

#[test]
fn staged_manifest_does_not_replace_current_pin_evidence_or_exact_generation() {
    let _slot = kdf();
    let fixture = Staged::capture();
    let mut selected = selection(&fixture.keystore, &fixture.row);
    let parent = Parent::new();
    parent.refused(
        fixture.admit(&selected, None, None),
        AdmissionError::CloudRequired,
    );

    let row = row_reply(&selected);
    let mut replaced_manifest = row.clone();
    replaced_manifest["manifest_id"] = json!(hex16(&[42; 16]));
    let mut replaced_commit = row.clone();
    replaced_commit["commit_hash"] = json!(hex32(&[43; 32]));
    let mut replaced_with_newer = row.clone();
    replaced_with_newer["rank"] = json!(selected.rank + 1);
    let mut retired = row.clone();
    retired["state"] = json!("retired");
    let mut removing = row.clone();
    removing["state"] = json!("removing");

    let not_restorable = || json_step(409, json!({"code": "generation_not_restorable"}));
    let page = |rows: Vec<Value>| json_step(200, json!({"rows": rows}));
    for (steps, refusal) in [
        (
            // A failed pin acquisition can release its own pin ID in parallel
            // with the row read. A successful release ignores the reply body.
            vec![not_restorable(), page(vec![]), page(vec![]), pin_reply()],
            AdmissionError::GenerationGone,
        ),
        (
            vec![
                not_restorable(),
                page(vec![row.clone()]),
                page(vec![row]),
                pin_reply(),
            ],
            AdmissionError::GenerationNotRestorable,
        ),
        (
            vec![
                pin_reply(),
                page(vec![replaced_with_newer]),
                pin_reply(),
                pin_reply(),
            ],
            AdmissionError::GenerationGone,
        ),
        (
            vec![
                pin_reply(),
                page(vec![replaced_manifest]),
                pin_reply(),
                pin_reply(),
            ],
            AdmissionError::ManifestMismatch,
        ),
        (
            vec![
                pin_reply(),
                page(vec![replaced_commit]),
                pin_reply(),
                pin_reply(),
            ],
            AdmissionError::CommitMismatch,
        ),
        (
            vec![pin_reply(), page(vec![retired]), pin_reply(), pin_reply()],
            AdmissionError::GenerationNotRestorable,
        ),
        (
            vec![pin_reply(), page(vec![removing]), pin_reply(), pin_reply()],
            AdmissionError::GenerationNotRestorable,
        ),
        (
            vec![
                json_step(403, json!({"detail": [COMPUTER, FILE, CONTENT]})),
                pin_reply(),
                pin_reply(),
            ],
            AdmissionError::PreparationPinFailed,
        ),
    ] {
        let (target, server) = scripted_server(std::iter::once(pin_reply()).chain(steps).collect());
        with_cached_worker_token(&target);
        let run_pin = CloudRestorePin::acquire_generation(
            target.clone(),
            selected.account_id,
            selected.device,
            selected.rank,
        )
        .unwrap();
        parent.refused(
            fixture.admit(&selected, None, Some(&target)),
            AdmissionError::RunPinRequired,
        );
        selected.account_id[0] ^= 1;
        parent.refused(
            fixture.admit(&selected, Some(&run_pin), Some(&target)),
            AdmissionError::AccountMismatch,
        );
        selected.account_id[0] ^= 1;
        selected.keyset_id[0] ^= 1;
        parent.refused(
            fixture.admit(&selected, Some(&run_pin), Some(&target)),
            AdmissionError::KeysetMismatch,
        );
        selected.keyset_id[0] ^= 1;
        selected.device[0] ^= 1;
        parent.refused(
            fixture.admit(&selected, Some(&run_pin), Some(&target)),
            AdmissionError::RunPinMismatch,
        );
        selected.device[0] ^= 1;
        selected.rank += 1;
        parent.refused(
            fixture.admit(&selected, Some(&run_pin), Some(&target)),
            AdmissionError::RunPinMismatch,
        );
        selected.rank -= 1;
        let wrong_target = CloudTarget::new("http://127.0.0.1:1".into(), String::new(), None);
        parent.refused(
            fixture.admit(&selected, Some(&run_pin), Some(&wrong_target)),
            AdmissionError::RunPinMismatch,
        );
        let log = captured_log(|| {
            parent.refused(
                fixture.admit(&selected, Some(&run_pin), Some(&target)),
                refusal,
            );
        });
        for line in log {
            assert_redacted(&line);
        }
        let run_id = run_pin.id_for_test();
        drop(run_pin);
        assert_pin_calls(&server.join().unwrap(), run_id);
    }
}

#[test]
fn a_manifest_header_claim_cannot_substitute_for_the_verified_signer() {
    let _slot = kdf();
    let fixture = Staged::capture();
    let ks = &fixture.keystore;
    let (key_epoch, bmk) = ks.bmks[0];
    let parent = Parent::new();
    for (seed, claimed, refusal) in [
        (ks.device_seed, [0x69; 16], AdmissionError::SignerMismatch),
        (
            [0x69; 32],
            ks.device_pseudonym,
            AdmissionError::UnresolvedSigner,
        ),
    ] {
        let mut selected = selection(ks, &fixture.row);
        selected.device = claimed;
        let entries = [Entry {
            entry_id: "configs/tree".into(),
            capture_stamp: 1_234,
            adapter_version: 1,
            class: 0,
            cursor_authority: 0,
            items: vec![],
        }];
        let commit = SignedCommit::build(
            CommitHeader {
                fmt_features: 0,
                writer_device_id: claimed,
                writer_device_seq: selected.rank,
                control_head: ks.control_head,
                parents: vec![],
                key_epoch,
                entries_hash: [0; 32],
                state_root: [0; 32],
                checkpoint: false,
                checkpoint_anchors: vec![],
                header_archives: vec![],
            },
            &entries,
            &ed25519_dalek::SigningKey::from_bytes(&seed),
        )
        .unwrap();
        selected.manifest_id = [0x70; 16];
        selected.commit_hash = commit.commit_hash();
        let wire = seal(
            &bmk,
            &ObjectContext {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                object_id: selected.manifest_id,
                object_type: ObjectType::Manifest,
                key_epoch,
                encoding: Encoding::Zstd,
            },
            &[0x71; 24],
            &commit.to_manifest_plaintext(&entries).unwrap(),
        )
        .unwrap();
        let (target, server) = scripted_server(vec![
            pin_reply(),
            pin_reply(),
            json_step(200, json!({"rows": [row_reply(&selected)]})),
            fixture.chain_reply(),
            Step::Reply(200, wire),
            pin_reply(),
            pin_reply(),
        ]);
        with_cached_worker_token(&target);
        let run_pin = CloudRestorePin::acquire_generation(
            target.clone(),
            selected.account_id,
            selected.device,
            selected.rank,
        )
        .unwrap();
        parent.refused(
            fixture.admit(&selected, Some(&run_pin), Some(&target)),
            refusal,
        );
        let run_id = run_pin.id_for_test();
        drop(run_pin);
        assert_pin_calls(&server.join().unwrap(), run_id);
    }
}

#[test]
fn quarantined_backup_keeps_the_callers_same_computer_decision_after_reenrollment() {
    let _slot = kdf();
    let mut fixture = Staged::capture();
    let mut selected = selection(&fixture.keystore, &fixture.row);
    selected.request.this_computer = true;
    let old_device = selected.device;
    Arc::get_mut(&mut fixture.keystore)
        .unwrap()
        .device_pseudonym[0] ^= 1;

    let staging = fixture.path.join("staging");
    fs::rename(
        staging.join(hex16(&fixture.row.pub_id)),
        staging.join(format!("cloud-{}-{}", hex16(&old_device), selected.rank)),
    )
    .unwrap();
    let mut row = row_reply(&selected);
    row["state"] = json!("quarantined");
    let (target, server) = scripted_server(vec![
        pin_reply(),
        pin_reply(),
        json_step(200, json!({"rows": [row]})),
        fixture.chain_reply(),
        pin_reply(),
        pin_reply(),
    ]);
    with_cached_worker_token(&target);
    let run_pin = CloudRestorePin::acquire_generation(
        target.clone(),
        selected.account_id,
        old_device,
        selected.rank,
    )
    .unwrap();
    let admitted = fixture
        .admit(&selected, Some(&run_pin), Some(&target))
        .unwrap();
    assert_eq!(admitted.signer, old_device);
    assert_ne!(admitted.signer, fixture.keystore.device_pseudonym);
    assert!(admitted.metadata.this_computer);
    let run_id = run_pin.id_for_test();
    drop(admitted);
    drop(run_pin);
    assert_pin_calls(&server.join().unwrap(), run_id);
}

#[test]
fn pinned_older_backup_stays_selected_and_preparation_owns_a_separate_pin() {
    let _slot = kdf();
    let Some((mut worker, path, state, capture)) = upload_retry_fixture([0x96; 16]) else {
        return;
    };
    let parent = Parent::new();
    assert_eq!(
        state.backup_run_management(&capture).unwrap()["published"],
        true
    );
    let store = state.store.as_ref().unwrap();
    let older = store.generation(None).unwrap().unwrap();
    let keystore = Arc::new(state.enrollment().unwrap());
    let selected = selection(&keystore, &older);
    let target = CloudTarget::new(worker.base_url(), String::new(), None);
    crate::ensure_worker_token_resyncing(&target, &keystore, state.keystore.as_ref()).unwrap();
    let run_pin = CloudRestorePin::acquire_generation(
        target.clone(),
        selected.account_id,
        selected.device,
        selected.rank,
    )
    .unwrap();
    let run_id = Some(hex16(&run_pin.id_for_test()));
    let account_id = selected.account_id;
    let pin_rows = |worker: &mut engram_worker_harness::WorkerHarness| {
        worker
            .account_rows(
                account_id,
                "SELECT pin_id, device, rank, expires_at, scope FROM v2_pins ORDER BY pin_id",
            )
            .unwrap()
    };
    let before = pin_rows(&mut worker);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0][0], run_id);

    let source = Path::new(capture["sourceRoot"].as_str().unwrap());
    fs::write(source.join("tree/data.bin"), CONTENT).unwrap();
    assert_eq!(
        state.backup_run_management(&capture).unwrap()["published"],
        true
    );
    let newer = store.generation(None).unwrap().unwrap();
    assert!(newer.device_seq > selected.rank);
    assert_ne!(newer.manifest_object_id, selected.manifest_id);
    let admit = |selection: &TrustedSelection<'_>| {
        admit_source(
            selection,
            Some(&run_pin),
            Some(&target),
            keystore.clone(),
            store,
            &path.join("staging"),
        )
    };

    let admitted = admit(&selected).unwrap();
    assert_eq!(admitted.manifest.commit().commit_hash(), older.commit_hash);
    assert!(admitted.manifest_wire_len > 0);
    assert_eq!(admitted.signer, selected.device);
    assert_eq!(admitted.metadata.run, "opaque-run-id");
    assert_eq!(admitted.metadata.module, "configs");
    assert_eq!(admitted.metadata.computer.name, COMPUTER);
    assert_eq!(
        admitted.metadata.computer.machine_id.as_deref(),
        Some("checked-computer-id")
    );
    assert_eq!(admitted.metadata.entries[0].id, "configs/tree");
    assert!(!admitted.metadata.this_computer);
    assert_eq!(admitted.signer, keystore.device_pseudonym);
    let prep_id = Some(hex16(
        &admitted.reader.restore_pin.as_ref().unwrap().id_for_test(),
    ));
    assert_ne!(prep_id, run_id);
    let during = pin_rows(&mut worker);
    assert_eq!(during.len(), 2);
    assert!(during.contains(&before[0]));
    assert!(during
        .iter()
        .any(|row| row[0] == prep_id && row[1..3] == before[0][1..3]));
    drop(admitted);
    parent.unchanged();

    let mut invalid = selected;
    invalid.entry_ids = &["configs/tree/private-item-name-canary"];
    parent.refused(
        admit(&invalid),
        AdmissionError::Selection(HandoffError::ChildPathOnly),
    );
    invalid.entry_ids = &["configs/tree"];
    invalid.request.this_computer = true;
    invalid.request.machine_id = None;
    parent.refused(
        admit(&invalid),
        AdmissionError::Selection(HandoffError::ComputerIdentityMissing),
    );
    assert!(pin_rows(&mut worker).contains(&before[0]));
    drop(run_pin);
    drop(state);
    let _ = fs::remove_dir_all(path);
}
