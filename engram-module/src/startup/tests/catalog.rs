use crate::startup::catalog::*;
use crate::test_support::*;
use crate::*;

#[test]
fn startup_writes_catalog_accepted_by_parser_and_preflight() {
    let root = ceremony_test_dir();
    let fleet_root = root.join("cortexkit");
    let data_dir = fleet_root.join("engram");
    std::fs::create_dir_all(&data_dir).unwrap();

    assert_eq!(initialize_catalog(&data_dir), None);
    let catalog_path = data_dir.join(engram_core::catalog_placement::DESCRIPTOR_FILENAME);
    let contents = std::fs::read(&catalog_path).unwrap();
    assert_eq!(contents, ENGRAM_CATALOG_JSON);
    let parsed = engram_core::catalog::plan(std::str::from_utf8(&contents).unwrap()).unwrap();
    assert_eq!(parsed.module_id, "engram");

    let preflight = engram_core::catalog_placement::preflight_with_config_home(
        &fleet_root,
        engram_core::catalog_placement::ScanCoverage::WholeFleet,
        None,
    )
    .unwrap();
    let counts = preflight.counts();
    assert_eq!(counts.with_descriptor, 1);
    assert_eq!(counts.rejected, 0);
    assert_eq!(preflight.exit_code(), 0);

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn second_catalog_startup_preserves_the_file_mtime() {
    let data_dir = ceremony_test_dir();
    assert_eq!(initialize_catalog(&data_dir), None);
    let catalog_path = data_dir.join(engram_core::catalog_placement::DESCRIPTOR_FILENAME);
    let first = std::fs::metadata(&catalog_path).unwrap();
    let first_modified = first.modified().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(first.permissions().mode() & 0o777, 0o600);
    }
    std::thread::sleep(std::time::Duration::from_millis(20));

    assert_eq!(initialize_catalog(&data_dir), None);
    assert_eq!(
        std::fs::metadata(&catalog_path)
            .unwrap()
            .modified()
            .unwrap(),
        first_modified
    );

    std::fs::remove_dir_all(data_dir).unwrap();
}

#[test]
fn startup_replaces_a_different_catalog_file() {
    let data_dir = ceremony_test_dir();
    let catalog_path = data_dir.join(engram_core::catalog_placement::DESCRIPTOR_FILENAME);
    std::fs::write(&catalog_path, b"stale catalog").unwrap();

    assert_eq!(initialize_catalog(&data_dir), None);
    assert_eq!(
        std::fs::read(&catalog_path).unwrap(),
        ENGRAM_CATALOG_JSON,
        "catalog must replace stale bytes"
    );

    std::fs::remove_dir_all(data_dir).unwrap();
}

#[tokio::test]
async fn catalog_write_failure_degrades_health_without_aborting_startup() {
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

    let data_dir = ceremony_test_dir();
    std::fs::create_dir(data_dir.join(engram_core::catalog_placement::DESCRIPTOR_FILENAME))
        .unwrap();
    let descriptor = StorageDescriptor {
        module_id: "engram-catalog-write-test".into(),
        storage_namespace: "engram".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    };

    assert!(production_startup_result(&descriptor).await.is_ok());
    let reason = initialize_catalog(&data_dir).expect("the catalog directory blocks rename");
    assert!(reason.starts_with("catalog_write_failed:"));

    let state = EngramState {
        catalog_write_error: Some(reason.clone()),
        ..Default::default()
    };
    *state.capture_failure_gate.write().unwrap() = CaptureFailureGateEvaluation::evaluated(false);
    state.refresh_health_cache();
    let (status, detail, metrics) = state.health_report();
    assert_eq!(status, HealthStatus::Degraded);
    assert_eq!(detail, "The backup catalog could not be written.");
    assert_eq!(metrics["catalogWriteError"], reason);

    let healthy = EngramState::default();
    *healthy.capture_failure_gate.write().unwrap() = CaptureFailureGateEvaluation::evaluated(false);
    healthy.refresh_health_cache();
    assert_eq!(healthy.health_report().0, HealthStatus::Ok);

    std::fs::remove_dir_all(data_dir).unwrap();
}

#[test]
fn startup_removes_retired_claim_cache() {
    let mut nonce = [0; 16];
    getrandom::getrandom(&mut nonce).unwrap();
    let root = std::env::temp_dir().join(format!(
        "engram-retired-claims-{}-{}",
        std::process::id(),
        hex_bytes(&nonce)
    ));
    let cache = root.join("claims");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("old-private-row.json"), b"private").unwrap();

    assert_eq!(remove_retired_claim_cache(&root), None);
    assert!(!cache.exists(), "retired private rows must be removed");
    assert_eq!(remove_retired_claim_cache(&root), None);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn startup_removes_retired_records_and_accepts_an_absent_directory() {
    let (data_dir, state) = crate::test_support::ceremony_test_state();
    let records = data_dir.join("records");
    let sentinel = data_dir.join("keep");
    std::fs::write(&sentinel, b"unrelated").unwrap();
    boot_recovery(&state).unwrap();
    std::fs::create_dir_all(records.join("account")).unwrap();
    std::fs::write(records.join("account/confirmed"), b"private").unwrap();
    boot_recovery(&state).unwrap();
    assert!(!records.exists());
    boot_recovery(&state).unwrap();
    assert_eq!(std::fs::read(sentinel).unwrap(), b"unrelated");
    drop(state);
    std::fs::remove_dir_all(data_dir).unwrap();
}

#[test]
fn startup_keeps_regular_files_at_both_retired_cache_paths() {
    let (data_dir, state) = ceremony_test_state();
    for name in ["claims", "records"] {
        std::fs::write(data_dir.join(name), b"not a cache directory").unwrap();
    }

    assert!(boot_recovery_allows_work(&state, boot_recovery(&state)).unwrap());
    state.refresh_health_cache();
    let (status, detail, metrics) = state.health_report();
    assert_eq!(status, HealthStatus::Degraded);
    assert!(detail.contains("Move it aside"), "{detail}");
    let warnings = metrics["retiredCacheWarnings"].as_array().unwrap();
    for name in ["claims", "records"] {
        let path = data_dir.join(name);
        assert_eq!(std::fs::read(&path).unwrap(), b"not a cache directory");
        assert!(warnings.iter().any(|message| message
            .as_str()
            .is_some_and(|text| text.contains(path.to_str().unwrap()))));
    }

    drop(state);
    std::fs::remove_dir_all(data_dir).unwrap();
}

#[cfg(unix)]
#[test]
fn a_retired_cache_that_cannot_be_removed_does_not_stop_startup() {
    use std::os::unix::fs::PermissionsExt;
    let (data_dir, state) = ceremony_test_state();
    let mode = |path: &std::path::Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    for name in ["claims", "records"] {
        std::fs::create_dir(data_dir.join(name)).unwrap();
        std::fs::write(data_dir.join(name).join("row"), b"old").unwrap();
        mode(&data_dir.join(name), 0o500);
    }

    let allowed = boot_recovery_allows_work(&state, boot_recovery(&state));
    for name in ["claims", "records"] {
        mode(&data_dir.join(name), 0o700);
    }
    assert!(allowed.unwrap());
    state.refresh_health_cache();
    let (status, _, metrics) = state.health_report();
    assert_eq!(status, HealthStatus::Degraded);
    assert_eq!(metrics["retiredCacheWarnings"].as_array().unwrap().len(), 2);

    drop(state);
    std::fs::remove_dir_all(data_dir).unwrap();
}

#[cfg(unix)]
#[test]
fn retired_cache_cleanup_does_not_remove_or_follow_a_link() {
    let data_dir = ceremony_test_dir();
    let target = data_dir.join("other");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("keep"), b"unrelated").unwrap();
    let link = data_dir.join("claims");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    assert!(remove_retired_claim_cache(&data_dir).is_some());
    assert_eq!(std::fs::read_link(link).unwrap(), target);
    assert_eq!(std::fs::read(target.join("keep")).unwrap(), b"unrelated");

    std::fs::remove_dir_all(data_dir).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn startup_settles_an_adopted_wipe_before_the_history_is_read() {
    use engram_core::control::{record_hash, record_to_bytes, sign_record};
    use engram_core::control::{ControlRecord, LifecycleAct, RecordBody};

    let (path, state) = crate::test_support::ceremony_test_state();
    crate::test_support::enroll_local_only(&state);
    let ks = state.enrollment().unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let genesis = engram_core::control::record_from_bytes(&ks.genesis_wire).unwrap();
    let wipe = |parent: &ControlRecord| {
        let act = RecordBody::Lifecycle(LifecycleAct::BackupWipe);
        sign_record(record_hash(parent), parent.seq + 1, &signer, act)
    };
    let adopted = wipe(&genesis);
    let newer = wipe(&adopted);
    state
        .store
        .as_ref()
        .unwrap()
        .adopt_backup_wipe(
            ks.account_id,
            &record_to_bytes(&adopted),
            r#"{"wiped":true,"complete":true,"adopted":true}"#,
            true,
            &[],
        )
        .unwrap();
    drop(state);

    let descriptor = crate::test_support::ceremony_test_storage_descriptor(&path);
    crate::test_support::drive_production_startup(&descriptor).await;

    let (path, state) = crate::test_support::ceremony_test_state_at(path);
    let waiting = |chain: &[ControlRecord]| {
        let kf = state.keystore.as_ref().unwrap();
        kf.observe_cloud_wipe(ks.account_id, ks.device_pseudonym, chain)
            .unwrap()
    };
    assert!(!waiting(&[genesis.clone(), adopted.clone()]));
    assert!(waiting(&[genesis, adopted, newer]));
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
