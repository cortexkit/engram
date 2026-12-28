use crate::{
    backup_join::ports::computers_test_transport::Computers,
    cloud::{CloudRestorePin, CloudTarget},
    enrollment::ensure_worker_token_resyncing,
    hex16, keystore,
    restore_runtime::source::{fetch_manifest_verifier, generation_commit_ref, StagingSource},
    test_support::{close_state_and_remove_dir, kdf, staging_dir_of, upload_retry_fixture},
    EngramState, ObjectReadCaller,
};
use engram_core::{
    backup_source::BackupSource,
    commit::{AuthenticatedManifest, ManifestVerifier},
    envelope::{self, Encoding, ObjectContext, ObjectType},
};
use engram_store::GenerationRow;
use serde_json::{json, Value};
use std::{collections::BTreeSet, fs, path::Path, sync::Arc};
use subc_protocol::machine_id::MachineId;

mod legacy_worker;

const MACHINE: [u8; 16] = [0x12; 16];
const MOVED_MACHINE: [u8; 16] = [0x34; 16];
const FIRST_FINGERPRINT: [u8; 16] = [0x56; 16];
const NEXT_FINGERPRINT: [u8; 16] = [0x78; 16];

fn computers_reply(here: [u8; 16], peer: [u8; 16], fingerprint: [u8; 16]) -> Value {
    json!({
        "self": {"machine_id": hex16(&here), "fingerprint": hex16(&fingerprint)},
        "computers": [{"machine_id": hex16(&peer), "fingerprint": hex16(&NEXT_FINGERPRINT)}],
    })
}

fn registration(state: &mut EngramState, machine: Option<[u8; 16]>) {
    state.keystore.as_mut().unwrap().machine = machine.map(|id| {
        MachineId::parse(&hex16(&id)).expect("the test machine id is canonical lowercase hex")
    });
}

struct Captured {
    row: GenerationRow,
    wire: Vec<u8>,
}

fn capture(state: &EngramState, params: &Value, change: u8) -> Captured {
    let root = Path::new(params["sourceRoot"].as_str().unwrap());
    fs::write(root.join("tree/data.bin"), [change; 128]).unwrap();
    let mut params = params.clone();
    params["stageOnly"] = json!(true);
    let reply = state.backup_run_management(&params).expect("stage backup");
    assert_eq!(reply["published"], false, "{reply}");
    let row = state
        .store
        .as_ref()
        .unwrap()
        .generation(reply["generation"].as_u64())
        .unwrap()
        .unwrap();
    // Keep the original ciphertext for comparison after publication removes old staging.
    let wire = fs::read(staging_dir_of(state, &row).join(hex16(&row.manifest_object_id))).unwrap();
    Captured { row, wire }
}

fn publish(state: &EngramState, params: &Value, captured: &Captured) {
    let mut params = params.clone();
    params["generation"] = json!(captured.row.device_seq);
    let reply = state
        .backup_publish(&params)
        .expect("publish staged backup");
    assert_eq!(reply["published"], true, "{reply}");
    assert_eq!(reply["generation"], captured.row.device_seq, "{reply}");
}

struct Reader {
    target: CloudTarget,
    keys: Arc<keystore::Keystore>,
    verifier: ManifestVerifier,
    empty_staging: tempfile::TempDir,
}

impl Reader {
    fn new(state: &EngramState, worker_url: String, params: &Value) -> Self {
        let keys = Arc::new(state.enrollment().unwrap());
        let target = CloudTarget::new(
            worker_url,
            params["accountJwt"].as_str().unwrap().into(),
            None,
        );
        ensure_worker_token_resyncing(&target, &keys, state.keystore.as_ref()).unwrap();
        let verifier = fetch_manifest_verifier(Some(&target), &keys.account_id)
            .unwrap()
            .unwrap();
        Self {
            target,
            keys,
            verifier,
            empty_staging: tempfile::tempdir().unwrap(),
        }
    }

    fn read(&self, captured: &Captured) -> Option<BackupSource> {
        let expected = generation_commit_ref(&captured.row);
        let staging_dir = self.empty_staging.path().to_owned();
        let pin = CloudRestorePin::acquire_generation(
            self.target.clone(),
            self.keys.account_id,
            self.keys.device_pseudonym,
            captured.row.device_seq,
        )
        .expect("hold the published backup on the Worker");
        let source = StagingSource {
            staging_root: staging_dir.clone().into(),
            staging_dir,
            cloud: Some(self.target.clone()),
            cloud_holds_objects: true,
            restore_pin: Some(pin.clone()),
            keystore: self.keys.clone(),
            missing_cloud_objects: Default::default(),
            job_reads: None,
            repeated: None,
        };
        let (root, bytes, identity) = source
            .read_manifest_root(
                expected.object_id,
                expected.commit_hash,
                Some(expected.key_epoch),
                Some(&self.verifier),
            )
            .expect("authenticate the published manifest");
        assert_eq!(bytes, captured.wire.len() as u64);
        assert!(matches!(root, AuthenticatedManifest::Pieced(_)));

        // A byte-only client can still open and authenticate the same pieced root.
        let wire = self
            .target
            .get_object_with_restore_pin(&expected.object_id, Some(&pin), ObjectReadCaller::Restore)
            .unwrap()
            .unwrap();
        assert_eq!(wire, captured.wire);
        let plaintext = envelope::open(
            self.keys.bmk_ref_for_epoch(expected.key_epoch).unwrap(),
            &ObjectContext {
                account_id: self.keys.account_id,
                keyset_id: self.keys.keyset_id,
                object_id: expected.object_id,
                object_type: ObjectType::Manifest,
                key_epoch: expected.key_epoch,
                encoding: Encoding::Zstd,
            },
            &wire,
        )
        .unwrap();
        let byte_only = self
            .verifier
            .verify_root_object(expected.object_id, &plaintext, &expected, None)
            .expect("byte-only reader authenticates the pieced root");
        assert_eq!(root.commit(), byte_only.commit());
        identity
    }
}

#[test]
fn five_published_backups_keep_their_own_source() {
    let _kdf = kdf();
    let Some((worker, path, mut state, params)) = upload_retry_fixture([0x83; 16]) else {
        return;
    };
    let computers = Computers::install();
    let cases = [
        (
            Some(MACHINE),
            MACHINE,
            FIRST_FINGERPRINT,
            Some(FIRST_FINGERPRINT),
        ),
        (
            Some(MACHINE),
            MACHINE,
            NEXT_FINGERPRINT,
            Some(NEXT_FINGERPRINT),
        ),
        (Some(MACHINE), MOVED_MACHINE, NEXT_FINGERPRINT, None),
        (
            Some(MOVED_MACHINE),
            MOVED_MACHINE,
            NEXT_FINGERPRINT,
            Some(NEXT_FINGERPRINT),
        ),
        (None, MACHINE, NEXT_FINGERPRINT, None),
    ];
    let mut backups = Vec::new();
    let mut calls = 0;
    for (index, (machine, here, fingerprint, expected_fingerprint)) in cases.into_iter().enumerate()
    {
        // A matching peer cannot supply the fingerprint when Connected Devices
        // reports a different machine id for the current computer.
        let peer = if here == MACHINE {
            MOVED_MACHINE
        } else {
            MACHINE
        };
        computers.answer(computers_reply(here, peer, fingerprint));
        registration(&mut state, machine);
        let captured = capture(&state, &params, index as u8);
        calls += usize::from(machine.is_some());
        assert_eq!(computers.calls(), calls, "fresh capture {index}");
        publish(&state, &params, &captured);
        assert_eq!(computers.calls(), calls, "publication {index}");
        let expected = machine.map(|machine_id| BackupSource {
            machine_id,
            account_fingerprint: expected_fingerprint,
        });
        backups.push((captured, expected));
    }
    let ids: BTreeSet<_> = backups
        .iter()
        .map(|(b, _)| b.row.manifest_object_id)
        .collect();
    assert_eq!(ids.len(), 5);

    // Read every root only after all five uploads, with no staging files available.
    let reader = Reader::new(&state, worker.base_url(), &params);
    for (index, (captured, expected)) in backups.iter().enumerate() {
        assert!(
            reader.read(captured) == *expected,
            "backup {index} has the wrong source identity"
        );
    }
    assert_eq!(
        computers.calls(),
        4,
        "reads do not consult Connected Devices"
    );
    drop(reader);
    close_state_and_remove_dir(state, &path);
}

#[test]
fn an_older_worker_can_drop_the_source_without_refusing_publication() {
    let _kdf = kdf();
    let Some((worker, path, mut state, mut params)) = upload_retry_fixture([0x84; 16]) else {
        return;
    };
    let computers = Computers::install();
    computers.answer(computers_reply(MACHINE, MOVED_MACHINE, FIRST_FINGERPRINT));
    registration(&mut state, Some(MACHINE));
    let legacy = legacy_worker::LegacyWorker::start(worker.base_url());
    params["workerUrl"] = json!(legacy.url());
    let captured = capture(&state, &params, 0x84);
    publish(&state, &params, &captured);
    // The proxy saw the new header on the manifest PUT and forwarded the normal
    // receipt unchanged. Read directly from the Worker to rule out GET filtering.
    legacy.assert_receipt(&captured.row.manifest_object_id);
    let reader = Reader::new(&state, worker.base_url(), &params);
    assert!(reader.read(&captured).is_none());
    assert_eq!(computers.calls(), 1);
    drop(reader);
    close_state_and_remove_dir(state, &path);
}
