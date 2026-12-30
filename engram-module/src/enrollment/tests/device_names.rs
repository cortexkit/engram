use super::wrapper_signed::enrolled_worker;
use crate::test_support::{ceremony_test_state, kdf};
use crate::*;
use engram_core::device_name::DeviceNameRecord;
use engram_worker_harness::WorkerHarness;

const PRIMARY: &str = "Alder work computer";
const SECONDARY: &str = "Beech travel computer";

pub(super) fn with_name<T>(name: &'static str, f: impl FnOnce() -> T) -> T {
    struct Reset(Option<&'static str>);
    impl Drop for Reset {
        fn drop(&mut self) {
            device_name::TEST_NAME.set(self.0);
        }
    }
    let _reset = Reset(device_name::TEST_NAME.replace(Some(name)));
    f()
}

fn target(state: &EngramState, worker: &WorkerHarness) -> cloud::CloudTarget {
    let ks = state.enrollment().unwrap();
    let target = cloud::CloudTarget::new(worker.base_url(), String::new(), None);
    ensure_worker_token_resyncing(&target, &ks, state.keystore.as_ref()).unwrap();
    target
}

fn name_primary(state: &EngramState, worker: &WorkerHarness) {
    let target = target(state, worker);
    with_name(PRIMARY, || {
        device_name::publish(
            &target,
            state.keystore.as_ref().unwrap(),
            &state.enrollment().unwrap(),
        )
    });
}

pub(super) fn join(
    a: &EngramState,
    b: &EngramState,
    worker: &WorkerHarness,
    account: [u8; 16],
    name: &'static str,
) -> String {
    let request = b
        .enroll_request(&json!({"accountId": hex16(&account)}))
        .unwrap();
    let challenge = a
        .enroll_challenge(&json!({"requestBlob": request["requestBlob"]}))
        .unwrap();
    let approval = a.enroll_approve(&json!({
        "confirm": true, "challengeId": challenge["challengeId"], "workerUrl": worker.base_url(),
    })).unwrap();
    let complete = with_name(name, || b.enroll_complete(&json!({
        "challengeBlob": challenge["challengeBlob"], "approveBlob": approval["approveBlob"], "workerUrl": worker.base_url(),
    }))).unwrap();
    assert_eq!(complete["enrolled"], true);
    complete["devicePseudonym"].as_str().unwrap().to_owned()
}

fn computers(state: &EngramState, worker: &WorkerHarness) -> Vec<serde_json::Value> {
    state
        .backup_computers(&json!({"workerUrl": worker.base_url()}))
        .unwrap()["items"]
        .as_array()
        .unwrap()
        .clone()
}

fn name_on<'a>(rows: &'a [serde_json::Value], device: &str) -> Option<&'a str> {
    rows.iter()
        .find(|row| row["computer"] == device)
        .expect("computer row present")["name"]
        .as_str()
}

#[test]
fn two_devices_open_both_computer_names_and_only_ciphertext_is_stored() {
    let _slot = kdf();
    let account = [0xD6; 16];
    let Some((mut worker, path_a, a, _)) = enrolled_worker(account) else {
        return;
    };
    let (path_b, mut b) = ceremony_test_state();
    let machine = "0123456789abcdef0123456789abcdef";
    b.keystore.as_mut().unwrap().machine = Some(machine.parse().unwrap());
    name_primary(&a, &worker);
    let a_id = hex16(&a.enrollment().unwrap().device_pseudonym);
    let b_id = join(&a, &b, &worker, account, SECONDARY);
    for state in [&a, &b] {
        let rows = computers(state, &worker);
        assert_eq!(rows.len(), 2);
        assert_eq!(name_on(&rows, &a_id), Some(PRIMARY));
        assert_eq!(name_on(&rows, &b_id), Some(SECONDARY));
        let row = rows.iter().find(|row| row["computer"] == b_id).unwrap();
        assert_eq!(row["machine"], machine);
    }

    // Read the BLOB directly from SQLite, not a reconstruction of the roster response.
    let stored = worker
        .account_rows(
            account,
            "SELECT device,sealed FROM v3_device_names ORDER BY device",
        )
        .unwrap();
    assert_eq!(stored.len(), 2);
    for row in &stored {
        let blob = cloud::hex_decode_public(row[1].as_deref().unwrap()).unwrap();
        assert!(blob.len() > PRIMARY.len().max(SECONDARY.len()));
        for name in [PRIMARY, SECONDARY] {
            assert!(!blob
                .windows(name.len())
                .any(|bytes| bytes == name.as_bytes()));
        }
    }

    // The pre-name reader still consumes the original fields when the
    // response also includes name records.
    #[derive(serde::Deserialize)]
    struct OldRoster {
        devices: Vec<String>,
        head: String,
        generation: u64,
    }
    let roster = target(&a, &worker).get_roster(&account).unwrap();
    assert_eq!(roster["names"].as_array().unwrap().len(), 2);
    let old: OldRoster = serde_json::from_value(roster).unwrap();
    let mut ids = vec![a_id, b_id];
    ids.sort();
    assert_eq!(old.devices, ids);
    let ks = a.enrollment().unwrap();
    assert_eq!(old.head, hex32(&ks.control_head));
    assert_eq!(old.generation, u64::from(ks.account_generation));
    drop((a, b));
    std::fs::remove_dir_all(path_a).unwrap();
    std::fs::remove_dir_all(path_b).unwrap();
}

fn revoke(a: &EngramState, worker: &WorkerHarness, device: &str) -> serde_json::Value {
    let result = with_name(PRIMARY, || {
        a.revoke(&json!({
            "confirm": true, "devicePseudonym": device, "workerUrl": worker.base_url(),
        }))
    })
    .unwrap();
    assert_eq!(result["rotation"], "landed");
    assert_eq!(result["complete"], true);
    result
}

#[test]
fn waiting_backup_keeps_its_files_without_renewing_a_retired_key_reservation() {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    let _slot = kdf();
    let account = [0xD8; 16];
    let Some((worker, path_a, a, _)) = enrolled_worker(account) else {
        return;
    };
    let (path_b, b) = ceremony_test_state();
    let b_id = join(&a, &b, &worker, account, SECONDARY);
    let (source, descriptor) = crate::test_support::backup_test_source(&path_a);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let params = json!({
        "workerUrl": proxy.url(),
        "descriptorPath": descriptor, "sourceRoot": source,
    });
    let mut interrupt = params.clone();
    interrupt["testStopAfterFirstUpload"] = json!(true);
    a.backup_run_management(&interrupt).unwrap_err();
    let store = a.store.as_ref().unwrap();
    let row = store.unpublished_generation(None).unwrap().unwrap();
    let dir = crate::test_support::staging_dir_of(&a, &row);
    let waiting = store.waiting_publication_reservations().unwrap();
    assert_eq!(waiting.len(), 1);
    let old = &waiting[0].reservation;
    assert!(!store
        .publication_upload_receipts(old.pub_id)
        .unwrap()
        .is_empty());

    assert_eq!(revoke(&a, &worker, &b_id)["keyEpoch"], 1);
    let clock = Arc::new(AtomicU64::new(backup_app::now_ms() + 24 * 60 * 60 * 1_000));
    struct ResetClock;
    impl Drop for ResetClock {
        fn drop(&mut self) {
            cloud::TEST_RESERVATION_CLOCK.set(None);
        }
    }
    let _reset = ResetClock;
    cloud::TEST_RESERVATION_CLOCK.set(Some(Arc::clone(&clock)));
    proxy.take_requests();
    proxy.set_fault(Some(Box::new(move |request| {
        request
            .path
            .ends_with("/publish")
            .then(|| ProxyFault::ForwardAt(clock.load(Relaxed)))
    })));
    a.extend_waiting_reservations(&params);

    assert!(!proxy
        .take_requests()
        .iter()
        .any(|r| r.path.ends_with("/publish")));
    assert_eq!(
        store
            .publication_reservation(old.pub_id)
            .unwrap()
            .unwrap()
            .expires_at,
        old.expires_at
    );
    assert!(dir.join("journal.bin").is_file());
    assert!(store.generation(Some(row.device_seq)).unwrap().is_some());
    drop((a, b));
    std::fs::remove_dir_all(path_a).unwrap();
    std::fs::remove_dir_all(path_b).unwrap();
}

#[test]
fn name_writes_are_own_device_only_and_rotation_requires_the_new_key() {
    let _slot = kdf();
    let account = [0xD7; 16];
    let Some((mut worker, path_a, a, _)) = enrolled_worker(account) else {
        return;
    };
    let (path_b, b) = ceremony_test_state();
    let (path_c, c) = ceremony_test_state();
    name_primary(&a, &worker);
    let a_id = hex16(&a.enrollment().unwrap().device_pseudonym);
    let b_id = join(&a, &b, &worker, account, SECONDARY);
    let c_id = join(&a, &c, &worker, account, "Cedar spare computer");
    let b_target = target(&b, &worker);
    let c_target = target(&c, &worker);
    let c_record = DeviceNameRecord {
        device: hex_to_16(&c_id).unwrap(),
        epoch: 0,
        sealed: vec![5; 64],
    };
    let foreign = b_target.put_device_name(&account, &c_record).unwrap_err();
    assert!(
        matches!(foreign, cloud::CloudError::Rejected(403, _)),
        "{foreign:?}"
    );
    assert_eq!(
        name_on(&computers(&a, &worker), &c_id),
        Some("Cedar spare computer")
    );
    let oversized = DeviceNameRecord {
        device: hex_to_16(&b_id).unwrap(),
        epoch: 0,
        sealed: vec![5; engram_core::device_name::MAX_SEALED_LEN + 1],
    };
    assert!(matches!(
        b_target.put_device_name(&account, &oversized),
        Err(cloud::CloudError::Rejected(400, _))
    ));

    let epoch = revoke(&a, &worker, &c_id)["keyEpoch"].as_u64().unwrap();
    assert_eq!(epoch, 1);
    let revoked = c_target.put_device_name(&account, &c_record).unwrap_err();
    assert!(
        matches!(revoked, cloud::CloudError::Rejected(403, _)),
        "{revoked:?}"
    );
    let stored = worker
        .account_rows(
            account,
            "SELECT device,epoch FROM v3_device_names ORDER BY device",
        )
        .unwrap();
    assert_eq!(stored.len(), 2);
    let epoch_of = |id: &str| {
        stored
            .iter()
            .find(|row| row[0].as_deref() == Some(id))
            .unwrap()[1]
            .as_deref()
    };
    assert_eq!(epoch_of(&a_id), Some("1"));
    assert_eq!(epoch_of(&b_id), Some("0"));
    let rows = computers(&a, &worker);
    assert_eq!(name_on(&rows, &a_id), Some(PRIMARY));
    assert_eq!(name_on(&rows, &b_id), Some(SECONDARY));
    let stale = computers(&b, &worker);
    assert_eq!(
        name_on(&stale, &a_id),
        None,
        "no new BMK has been transferred yet"
    );
    assert_eq!(name_on(&stale, &b_id), Some(SECONDARY));

    // Re-enrollment uses the existing key transfer. First retire B's old
    // identity so the local unenroll is admitted; this commits another rotation.
    revoke(&a, &worker, &b_id);
    let reader = worker.client_for_account(account).unwrap();
    let params = json!({
        "confirmPhrase": "delete my local engram enrollment", "workerUrl": worker.base_url(), "accountJwt":reader.account_jwt(),
    });
    let prepared = crate::approval::prepare_call(&b, UNENROLL_OP, &params).unwrap();
    b.unenroll_prepared(&params, prepared.unenroll.as_ref())
        .unwrap();
    let new_b = join(&a, &b, &worker, account, SECONDARY);
    assert_ne!(new_b, b_id);
    let rows = computers(&b, &worker);
    assert_eq!(name_on(&rows, &a_id), Some(PRIMARY));
    assert_eq!(name_on(&rows, &new_b), Some(SECONDARY));
    drop((a, b, c));
    for path in [path_a, path_b, path_c] {
        std::fs::remove_dir_all(path).unwrap();
    }
}
