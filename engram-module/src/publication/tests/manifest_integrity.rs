use crate::test_support::*;
use crate::*;

#[test]
fn corrupted_manifest_never_advances_publish_head() {
    use engram_worker_harness::proxy::RecordingProxy;

    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, mut params)) = upload_retry_fixture([0xb7; 16]) else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    params["workerUrl"] = json!(proxy.url());
    state.backup_run_management(&params).unwrap();
    let store = state.store.as_ref().unwrap();
    let previous = store.newest_published_generation().unwrap().unwrap();
    let mut stage = params.clone();
    stage["captureOnly"] = json!(true);
    state.backup_run_management(&stage).unwrap();
    let generation = store.unpublished_generation(None).unwrap().unwrap();
    let dir = staging_dir_of(&state, &generation);
    let manifest = dir.join(hex16(&generation.manifest_object_id));
    let mut wire = std::fs::read(&manifest).unwrap();
    *wire.last_mut().unwrap() ^= 1;
    assert!(engram_core::envelope::parse_header(&wire).is_ok());
    std::fs::write(&manifest, wire).unwrap();
    proxy.take_requests();

    let error = state
        .backup_publish(&params)
        .expect_err("damaged ciphertext must not commit");
    assert_eq!(error.0, STAGED_GENERATION_RETIRED);
    assert!(error.1.contains("manifest"), "{error:?}");
    let requests = proxy.take_requests();
    assert!(!requests
        .iter()
        .any(|r| r.method == "PUT" || r.path.ends_with("/publish")));
    assert_eq!(
        store
            .newest_published_generation()
            .unwrap()
            .unwrap()
            .manifest_object_id,
        previous.manifest_object_id
    );
    let ks = state.enrollment().unwrap();
    let target = state
        .cloud_worker_target(&params, &ks, state.keystore.as_ref())
        .unwrap();
    assert_eq!(
        target
            .read_publish_head(&ks.account_id, &ks.device_pseudonym)
            .unwrap(),
        (
            Some(previous.manifest_object_id),
            Some(previous.commit_hash)
        )
    );
    assert!(store
        .generation(Some(generation.device_seq))
        .unwrap()
        .is_none());
    assert!(!dir.exists());
    // `target` holds store handles for usage reports and sync cleanup.
    drop(target);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
