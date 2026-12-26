//! Keys custody in the vault: the format 1 item, migration of a file written
//! before the keys moved, the refusals while a file is unmigrated, and each
//! ceremony's crash window.

use super::*;
use crate::keystore::memory_vault::MemoryVault;
use engram_core::account::{create_account, GenesisEntropy};
use engram_core::wrapper::ArgonParams;

fn tempdir() -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "engram-keystore-vault-test-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn genesis_with(device_seed: u8) -> GenesisOutput {
    create_account(
        [0xAA; 16],
        GenesisEntropy {
            bmk: [0x42; 32],
            device_seed: [device_seed; 32],
            recovery_seed: [0x99; 32],
            code: [0x07; 16],
            device_pseudonym: [0x01; 16],
            keyset_id: [0xBB; 16],
            wrapper_salt: [0x51; 16],
            wrapper_nonce: [0x52; 24],
            locator_salt: [0x53; 32],
        },
        ArgonParams::default(),
        1,
    )
    .unwrap()
}

fn enroll(kf: &KeystoreFile) {
    kf.store_genesis(
        &genesis_with(0x11),
        [0xAA; 16],
        [0xBB; 16],
        [0x01; 16],
        [0xC1; 32],
        None,
    )
    .unwrap();
}

fn file_bytes(kf: &KeystoreFile) -> Vec<u8> {
    fs::read(kf.data_dir().join("keystore.json")).unwrap()
}

fn file_json(kf: &KeystoreFile) -> serde_json::Map<String, serde_json::Value> {
    serde_json::from_slice::<serde_json::Value>(&file_bytes(kf))
        .unwrap()
        .as_object()
        .unwrap()
        .clone()
}

fn has_secret_field(kf: &KeystoreFile) -> bool {
    let body = file_json(kf);
    state_file::SECRET_FIELDS
        .iter()
        .any(|name| body.contains_key(*name))
}

/// A keystore file as engram wrote it before the keys moved to the vault: the
/// secrets beside the state, with a pending rekey seed, several BMK epochs
/// and a field from a newer build. Returns the keystore as that file holds it.
fn write_live_shaped_legacy_file(kf: &KeystoreFile) -> Keystore {
    let source = KeystoreFile::new(&tempdir());
    enroll(&source);
    let mut ks = source.load().unwrap().unwrap();
    ks.pending_device_seed = Some([0x5E; 32]);
    ks.bmks = vec![(0, [0x42; 32]), (1, [0x43; 32]), (4, [0x44; 32])];
    ks.control_seq = 7;
    ks.unknown.insert(
        "a_field_from_a_newer_build".into(),
        serde_json::json!({"epoch": 7}),
    );
    kf.replace_with(&ks.legacy_json().unwrap()).unwrap();
    assert!(has_secret_field(kf), "precondition: the file holds secrets");
    Keystore::from_legacy_json(&file_bytes(kf))
}

fn put_calls(vault: &MemoryVault) -> Vec<Option<u64>> {
    vault
        .state()
        .calls
        .iter()
        .filter(|(operation, _)| *operation == "put")
        .map(|(_, expected)| *expected)
        .collect()
}

fn unavailable() -> VaultError {
    VaultError::Unavailable("injected: the vault is not running".into())
}

#[test]
fn a_live_shaped_keystore_migrates_into_the_vault_unchanged_in_memory() {
    let _kdf_slot = crate::test_support::kdf();
    let kf = KeystoreFile::new(&tempdir());
    let before = write_live_shaped_legacy_file(&kf);

    let after = kf.load().unwrap().unwrap();

    assert_eq!(
        *after.legacy_json().unwrap(),
        *before.legacy_json().unwrap(),
        "the in-memory keystore is byte-identical to the one the file held"
    );
    assert!(!has_secret_field(&kf), "the file no longer holds a secret");
    let body = file_json(&kf);
    assert_eq!(
        body["a_field_from_a_newer_build"],
        serde_json::json!({"epoch": 7})
    );
    assert_eq!(body["control_seq"], serde_json::json!(7));
    for name in state_file::SECRET_FIELDS {
        assert!(
            !after.unknown.contains_key(name),
            "{name} landed in unknown"
        );
    }
    let (version, value) = kf.test_vault().item(KEYS_ITEM_NAME).unwrap();
    assert_eq!(version, 1);
    assert_eq!(value, *before.keys().encode());
    assert!(value.starts_with(b"{\"format\":1,\"account_id\":\"aaaa"));
    assert_eq!(
        put_calls(&kf.test_vault()),
        vec![None],
        "one put, as a create"
    );
}

#[test]
fn a_crash_after_the_migration_put_converges_on_the_next_load() {
    let _kdf_slot = crate::test_support::kdf();
    let kf = KeystoreFile::new(&tempdir());
    let before = write_live_shaped_legacy_file(&kf);
    let legacy = file_bytes(&kf);

    crash_at(CrashPoint::MigrationPut);
    assert!(matches!(kf.load(), Err(KeystoreError::Io(_))));
    assert_eq!(
        file_bytes(&kf),
        legacy,
        "nothing was stripped before the compare"
    );
    assert!(kf.test_vault().item(KEYS_ITEM_NAME).is_some());

    kf.forget_cached_keys();
    let after = kf.load().unwrap().unwrap();
    assert_eq!(
        *after.legacy_json().unwrap(),
        *before.legacy_json().unwrap()
    );
    assert!(!has_secret_field(&kf));
    assert_eq!(
        put_calls(&kf.test_vault()),
        vec![None],
        "the second start found identical keys and only stripped"
    );
}

#[test]
fn a_crash_after_the_strip_converges_on_the_next_load() {
    let _kdf_slot = crate::test_support::kdf();
    let kf = KeystoreFile::new(&tempdir());
    let before = write_live_shaped_legacy_file(&kf);

    crash_at(CrashPoint::MigrationStrip);
    assert!(matches!(kf.load(), Err(KeystoreError::Io(_))));
    assert!(!has_secret_field(&kf));

    kf.forget_cached_keys();
    let after = kf.load().unwrap().unwrap();
    assert_eq!(
        *after.legacy_json().unwrap(),
        *before.legacy_json().unwrap()
    );
}

#[test]
fn identical_pre_existing_keys_strip_and_differing_ones_refuse_keeping_both() {
    let _kdf_slot = crate::test_support::kdf();
    let identical = KeystoreFile::new(&tempdir());
    let before = write_live_shaped_legacy_file(&identical);
    identical
        .test_vault()
        .set_item(KEYS_ITEM_NAME, 3, before.keys().encode().to_vec());
    identical.load().unwrap().unwrap();
    assert!(!has_secret_field(&identical));
    assert!(put_calls(&identical.test_vault()).is_empty());
    assert_eq!(identical.test_vault().item(KEYS_ITEM_NAME).unwrap().0, 3);

    let differing = KeystoreFile::new(&tempdir());
    let before = write_live_shaped_legacy_file(&differing);
    let legacy = file_bytes(&differing);
    let mut other = before.keys();
    other.device_seed = [0x22; 32];
    let other = other.encode().to_vec();
    differing
        .test_vault()
        .set_item(KEYS_ITEM_NAME, 3, other.clone());
    let refused = differing.load().unwrap_err();
    assert!(
        matches!(refused, KeystoreError::VaultConflict(_)),
        "{refused:?}"
    );
    assert_eq!(file_bytes(&differing), legacy, "nothing was stripped");
    assert_eq!(
        differing.test_vault().item(KEYS_ITEM_NAME),
        Some((3, other)),
        "the vault's copy was kept"
    );
    assert!(put_calls(&differing.test_vault()).is_empty());
}

#[test]
fn an_unmigrated_file_without_a_vault_refuses_and_migrates_once_the_vault_answers() {
    let _kdf_slot = crate::test_support::kdf();
    let kf = KeystoreFile::new(&tempdir());
    let before = write_live_shaped_legacy_file(&kf);
    let legacy = file_bytes(&kf);
    let vault = kf.test_vault();

    vault.state().unreachable = Some(unavailable());
    let refused = kf.load().unwrap_err();
    assert!(
        matches!(refused, KeystoreError::KeysUnavailable(_)),
        "{refused:?}"
    );
    assert_eq!(file_bytes(&kf), legacy);

    vault.state().unreachable = None;
    assert!(matches!(kf.load(), Err(KeystoreError::KeysUnavailable(_))));
    assert_eq!(file_bytes(&kf), legacy);
    kf.custody.retry.expire_cooldown();
    assert!(kf.retry_keys());
    let after = kf.load().unwrap().unwrap();
    assert_eq!(
        *after.legacy_json().unwrap(),
        *before.legacy_json().unwrap()
    );
    assert!(!has_secret_field(&kf));
}

/// Every state rewrite of an unmigrated file refuses with the migration's
/// error and leaves the file byte for byte unchanged, both when the vault does
/// not answer and when it holds other keys.
#[test]
fn rewrites_of_an_unmigrated_file_refuse_and_leave_it_unchanged() {
    let _kdf_slot = crate::test_support::kdf();
    type Rewrite = fn(&KeystoreFile) -> Result<(), KeystoreError>;
    let rewrites: [(&str, Rewrite); 4] = [
        ("mark_cloud_account", |kf| kf.mark_cloud_account([0xAA; 16])),
        ("confirm_genesis_recovery", |kf| {
            kf.confirm_genesis_recovery([0xAA; 16])
        }),
        ("advance_synced_root", |kf| {
            kf.advance_synced_root([0xC9; 32], 9, 2, Vec::new())
        }),
        ("mark_cloud_purged", |kf| kf.mark_cloud_purged()),
    ];
    for (name, rewrite) in rewrites {
        let unavailable_kf = KeystoreFile::new(&tempdir());
        write_live_shaped_legacy_file(&unavailable_kf);
        let legacy = file_bytes(&unavailable_kf);
        unavailable_kf.test_vault().state().refuse_all = Some(unavailable());
        let refused = rewrite(&unavailable_kf).unwrap_err();
        assert!(
            matches!(refused, KeystoreError::KeysUnavailable(_)),
            "{name}: {refused:?}"
        );
        assert_eq!(file_bytes(&unavailable_kf), legacy, "{name}");

        let conflicting = KeystoreFile::new(&tempdir());
        let before = write_live_shaped_legacy_file(&conflicting);
        let legacy = file_bytes(&conflicting);
        let mut other = before.keys();
        other.bmks.push((9, [0x49; 32]));
        conflicting
            .test_vault()
            .set_item(KEYS_ITEM_NAME, 1, other.encode().to_vec());
        let refused = rewrite(&conflicting).unwrap_err();
        assert!(
            matches!(refused, KeystoreError::VaultConflict(_)),
            "{name}: {refused:?}"
        );
        assert_eq!(file_bytes(&conflicting), legacy, "{name}");
    }
}

#[test]
fn enrollment_checked_keeps_file_failures_and_passes_key_failures_through() {
    let _kdf_slot = crate::test_support::kdf();
    let state = |kf: KeystoreFile| crate::EngramState {
        keystore: Some(kf),
        ..Default::default()
    };

    let malformed = KeystoreFile::new(&tempdir());
    malformed.replace_with(b"{not json").unwrap();
    assert_eq!(
        state(malformed).enrollment_checked().unwrap_err().0,
        "keystore_unreadable"
    );

    let unavailable_kf = KeystoreFile::new(&tempdir());
    write_live_shaped_legacy_file(&unavailable_kf);
    unavailable_kf.test_vault().state().unreachable = Some(unavailable());
    assert_eq!(
        state(unavailable_kf).enrollment_checked().unwrap_err().0,
        "keys_unavailable"
    );

    let conflicting = KeystoreFile::new(&tempdir());
    enroll(&conflicting);
    let mut other = conflicting.load().unwrap().unwrap().keys();
    other.account_id = [0xEE; 16];
    conflicting
        .test_vault()
        .set_item(KEYS_ITEM_NAME, 1, other.encode().to_vec());
    conflicting.forget_cached_keys();
    let (code, detail) = state(conflicting).enrollment_checked().unwrap_err();
    assert_eq!(code, "keystore_vault_conflict");
    assert!(
        detail.contains(&"ee".repeat(16)) && detail.contains(&"aa".repeat(16)),
        "names both ids: {detail}"
    );

    let missing = KeystoreFile::new(&tempdir());
    enroll(&missing);
    missing.test_vault().remove_item(KEYS_ITEM_NAME);
    missing.forget_cached_keys();
    let (code, detail) = state(missing).enrollment_checked().unwrap_err();
    assert_eq!(code, "keys_missing", "never reported as not enrolled");
    assert!(detail.contains("engram.recover"), "{detail}");
}

/// Absence is read only from a successful `list`. A `not_found` on `list`
/// (engram not admitted) or on `get` is an unavailable vault, never missing
/// keys and never "not enrolled".
#[test]
fn not_found_is_never_read_as_absent_keys() {
    let _kdf_slot = crate::test_support::kdf();
    let kf = KeystoreFile::new(&tempdir());
    enroll(&kf);
    kf.forget_cached_keys();
    let not_found = VaultError::Unavailable("the vault answered not_found to list".into());
    kf.test_vault()
        .state()
        .fail_next
        .push_back(("list", not_found));
    assert!(matches!(kf.load(), Err(KeystoreError::KeysUnavailable(_))));

    let get_not_found = VaultError::Unavailable("the vault answered not_found to get".into());
    kf.test_vault()
        .state()
        .fail_next
        .push_back(("get", get_not_found));
    kf.custody.retry.expire_cooldown();
    assert!(
        matches!(kf.load(), Err(KeystoreError::KeysUnavailable(detail)) if detail.contains("to get"))
    );

    kf.custody.retry.expire_cooldown();
    assert!(
        kf.load().unwrap().is_some(),
        "the next answer serves the keys"
    );
}

#[test]
fn vault_failures_degrade_health_without_losing_readable_enrollment() {
    let _kdf_slot = crate::test_support::kdf();
    for (code, sentence) in [
        (
            "keys_unavailable",
            "The backup keys are unavailable from the vault.",
        ),
        (
            "keystore_vault_conflict",
            "The vault's backup keys do not match the keystore.",
        ),
        (
            "keys_missing",
            // A vault that says so for the first time may just be starting.
            "The backup keys are unavailable from the vault.",
        ),
    ] {
        let kf = KeystoreFile::new(&tempdir());
        enroll(&kf);
        let ks = kf.load().unwrap().unwrap();
        kf.advance_synced_root([0xCC; 32], 9, 2, ks.roster_devices.clone())
            .unwrap();
        kf.mark_cloud_purged().unwrap();
        let vault = kf.test_vault();
        kf.forget_cached_keys();
        match code {
            "keys_unavailable" => vault.state().unreachable = Some(unavailable()),
            "keystore_vault_conflict" => vault.set_item(KEYS_ITEM_NAME, 1, b"{}".to_vec()),
            "keys_missing" => vault.remove_item(KEYS_ITEM_NAME),
            _ => unreachable!(),
        }
        let before = file_bytes(&kf);
        let item = vault.item(KEYS_ITEM_NAME);
        vault.state().calls.clear();
        let state = crate::EngramState {
            keystore: Some(kf.clone()),
            ..Default::default()
        };
        state.refresh_health_cache();

        let (health, detail, metrics) = state.health_report();
        assert_eq!(health, subc_protocol::session::HealthStatus::Degraded);
        assert!(detail.contains(sentence), "{detail}");
        assert_eq!(metrics["enrolled"], true);
        assert!(metrics["keystoreError"].as_str().unwrap().starts_with(code));

        let status = state.status(&serde_json::json!({}));
        assert_eq!(status["enrolled"], true);
        assert_eq!(status["account"], crate::hex16(&ks.account_id));
        assert_eq!(
            status["devicePseudonym"],
            crate::hex16(&ks.device_pseudonym)
        );
        assert_eq!(status["roster"]["controlSeq"], 9);
        assert_eq!(status["cloudPurged"], true);
        assert_eq!(status["publishStaleness"], "never_published");
        assert_eq!(status["keystoreError"], metrics["keystoreError"]);
        assert!(status["readErrors"]
            .as_array()
            .unwrap()
            .contains(&status["keystoreError"]));

        assert_eq!(state.enrollment_checked().unwrap_err().0, code);
        for result in [
            kf.prepare_device_rekey(ks.device_seed, [0xD1; 32]),
            kf.complete_device_rekey([0xD2; 32], [0xD1; 32], [0xD3; 32], 10, vec![]),
            kf.update_after_rotation(1, [0xD4; 32], [0xD5; 32], vec![], [0xD6; 32], 10, vec![]),
        ] {
            assert_eq!(ceremony_failure(result.unwrap_err()).0, code);
        }
        assert!(put_calls(&vault).is_empty());
        assert!(vault
            .state()
            .calls
            .iter()
            .all(|(method, _)| *method != "delete"));
        assert_eq!(vault.item(KEYS_ITEM_NAME), item);
        assert_eq!(file_bytes(&kf), before);

        if code == "keys_unavailable" {
            vault.state().unreachable = None;
            kf.custody.retry.expire_cooldown();
            assert!(kf.retry_keys());
            assert!(state.health_report().2["keystoreError"].is_null());
        } else {
            assert!(!kf.custody.retry.due());
            assert!(
                !kf.retry_keys(),
                "a definitive failure is not a transient outage"
            );
        }
    }
}

#[test]
fn warm_keys_keep_serving_but_a_failed_ceremony_writes_nothing() {
    let _kdf_slot = crate::test_support::kdf();
    let kf = KeystoreFile::new(&tempdir());
    enroll(&kf);
    let ks = kf.load().unwrap().unwrap();
    let vault = kf.test_vault();
    let item = vault.item(KEYS_ITEM_NAME);
    let before = file_bytes(&kf);
    vault.state().calls.clear();
    vault.state().refuse_all = Some(unavailable());
    let state = crate::EngramState {
        keystore: Some(kf.clone()),
        ..Default::default()
    };
    assert!(state.health_report().2["keystoreError"].is_null());
    assert_eq!(kf.load().unwrap().unwrap().write_key(), ks.write_key());
    assert!(
        vault.state().calls.is_empty(),
        "warm reads need no vault calls"
    );

    let result =
        kf.update_after_rotation(1, [0xD4; 32], [0xD5; 32], vec![], [0xD6; 32], 10, vec![]);
    assert_eq!(ceremony_failure(result.unwrap_err()).0, "keys_unavailable");
    assert_eq!(vault.state().calls.as_slice(), &[("put", Some(1))]);
    assert_eq!(vault.item(KEYS_ITEM_NAME), item);
    assert_eq!(file_bytes(&kf), before);
    assert_eq!(kf.load().unwrap().unwrap().write_key(), ks.write_key());
    let (health, _, metrics) = state.health_report();
    assert_eq!(health, subc_protocol::session::HealthStatus::Degraded);
    assert_eq!(metrics["enrolled"], true);

    vault.state().refuse_all = None;
    kf.custody.retry.expire_cooldown();
    assert!(kf.retry_keys());
    assert_eq!(
        vault.state().calls.as_slice(),
        &[("put", Some(1)), ("list", None), ("get", None)]
    );
    assert_eq!(file_bytes(&kf), before, "the ceremony was not retried");
    assert!(state.health_report().2["keystoreError"].is_null());
}

#[test]
fn staged_generation_status_keeps_ledger_fields_but_not_journal_details_without_keys() {
    use serde_json::json;

    let _kdf_slot = crate::test_support::kdf();
    let (dir, state, source, descriptor) = crate::test_support::backup_test_fixture();
    state
        .backup_run_management(&json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }))
        .unwrap();
    let before = state.status(&json!({}));
    assert!(before["lastJournal"]["plaintextBytes"].is_number());
    let kf = state.keystore.as_ref().unwrap();
    kf.simulate_vault_outage();
    state.refresh_health_cache();

    let after = state.status(&json!({}));
    assert_eq!(
        after["lastGeneration"]["generation"],
        before["lastGeneration"]["generation"]
    );
    assert_eq!(
        after["lastGeneration"]["entryCount"],
        before["lastGeneration"]["entryCount"]
    );
    assert_eq!(
        after["lastJournal"]["generation"],
        before["lastJournal"]["generation"]
    );
    assert_eq!(after["lastJournal"]["error"], after["keystoreError"]);
    assert!(after["lastJournal"]["plaintextBytes"].is_null());
    assert!(after["pageDbFragmentation"].is_null());
    let (_, _, metrics) = state.health_report();
    assert_eq!(metrics["staged"], 1);
    assert_eq!(metrics["lastJournal"], after["lastJournal"]);

    kf.test_vault().state().unreachable = None;
    kf.custody.retry.expire_cooldown();
    assert!(kf.retry_keys());
    state.refresh_health_cache();
    assert_eq!(
        state.health_report().2["lastJournal"],
        before["lastJournal"]
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_state_writer_never_writes_a_secret_name() {
    let _kdf_slot = crate::test_support::kdf();
    let kf = KeystoreFile::new(&tempdir());
    enroll(&kf);
    let mut ks = kf.load().unwrap().unwrap();
    for name in state_file::SECRET_FIELDS {
        ks.unknown.insert(name.into(), serde_json::json!([1, 2, 3]));
    }
    kf.write_state(&ks.persisted()).unwrap();
    assert!(!has_secret_field(&kf));
}

#[test]
fn an_enroll_crash_leaves_an_orphan_the_next_enrollment_deletes() {
    let _kdf_slot = crate::test_support::kdf();
    let kf = KeystoreFile::new(&tempdir());
    crash_at(CrashPoint::InstallPut);
    assert!(matches!(
        kf.store_genesis(
            &genesis_with(0x11),
            [0xAA; 16],
            [0xBB; 16],
            [0x01; 16],
            [0xC1; 32],
            None
        ),
        Err(KeystoreError::Io(_))
    ));
    assert!(!kf.exists(), "the crash came before the file commit");
    assert_eq!(kf.test_vault().item(KEYS_ITEM_NAME).unwrap().0, 1);

    kf.forget_cached_keys();
    kf.store_genesis(
        &genesis_with(0x12),
        [0xAA; 16],
        [0xBB; 16],
        [0x01; 16],
        [0xC1; 32],
        None,
    )
    .unwrap();
    assert!(kf.test_vault().state().calls.contains(&("delete", Some(1))));
    assert_eq!(kf.load().unwrap().unwrap().device_seed, [0x12; 32]);
}

/// The vault outlives the data folder, because it belongs to another module.
/// Archive files that were protected by the old keys open with nothing else.
#[test]
fn a_new_setup_keeps_the_keys_of_one_whose_data_folder_was_lost() {
    let _kdf_slot = crate::test_support::kdf();
    let kf = KeystoreFile::new(&tempdir());
    enroll(&kf);
    fs::remove_file(kf.data_dir().join("keystore.json")).unwrap();
    kf.forget_cached_keys();

    kf.store_genesis(
        &genesis_with(0x12),
        [0xAC; 16],
        [0xBC; 16],
        [0x01; 16],
        [0xC2; 32],
        None,
    )
    .unwrap();
    assert_eq!(kf.load().unwrap().unwrap().account_id, [0xAC; 16]);
    let earlier = kf.earlier_keys().unwrap();
    assert_eq!(earlier.len(), 1);
    assert_eq!(earlier[0].account_id, [0xAA; 16]);
    assert_eq!(earlier[0].bmk(0), Some(&[0x42; 32]));
}

/// A newer version of this program can have written the keys in a format that
/// this version doesn't know.
#[test]
fn a_new_setup_never_deletes_keys_that_it_cannot_read() {
    let _kdf_slot = crate::test_support::kdf();
    let kf = KeystoreFile::new(&tempdir());
    let newer = br#"{"format":2}"#.to_vec();
    kf.test_vault().set_item(KEYS_ITEM_NAME, 7, newer.clone());
    let refused = kf.store_genesis(
        &genesis_with(0x12),
        [0xAC; 16],
        [0xBC; 16],
        [0x01; 16],
        [0xC2; 32],
        None,
    );
    assert!(
        matches!(refused, Err(KeystoreError::KeysUnreadable(_))),
        "{refused:?}"
    );
    assert!(!kf.exists());
    assert_eq!(kf.test_vault().item(KEYS_ITEM_NAME), Some((7, newer)));
}

/// `engram.recover` and `engram.enroll-complete` both install through
/// `store_recovered`; its orphan handling matches enrollment's.
#[test]
fn a_recovery_install_crash_leaves_an_orphan_the_next_install_deletes() {
    let _kdf_slot = crate::test_support::kdf();
    let source = KeystoreFile::new(&tempdir());
    enroll(&source);
    let recovered = source.load().unwrap().unwrap();
    let kf = KeystoreFile::new(&tempdir());
    crash_at(CrashPoint::InstallPut);
    assert!(kf.store_recovered(&recovered).is_err());
    assert!(!kf.exists());
    kf.forget_cached_keys();
    kf.store_recovered(&recovered).unwrap();
    assert!(kf
        .test_vault()
        .state()
        .calls
        .iter()
        .any(|(op, _)| *op == "delete"));
    assert_eq!(
        *kf.load().unwrap().unwrap().legacy_json().unwrap(),
        *recovered.legacy_json().unwrap()
    );
}

#[test]
fn concurrent_installs_end_with_one_enrollment_whose_keys_match_its_file() {
    let _kdf_slot = crate::test_support::kdf();
    let dir = tempdir();
    let left_out = genesis_with(0x31);
    let right_out = genesis_with(0x32);
    let barrier = std::sync::Barrier::new(2);
    let (left, right) = std::thread::scope(|scope| {
        let left = scope.spawn(|| {
            barrier.wait();
            KeystoreFile::new(&dir).store_genesis(
                &left_out, [0xAA; 16], [0xBB; 16], [0x01; 16], [0xC1; 32], None,
            )
        });
        let right = scope.spawn(|| {
            barrier.wait();
            KeystoreFile::new(&dir).store_genesis(
                &right_out, [0xAA; 16], [0xBB; 16], [0x01; 16], [0xD2; 32], None,
            )
        });
        (left.join().unwrap(), right.join().unwrap())
    });
    let (winner_seed, winner_head) = match (left, right) {
        (Ok(()), Err(KeystoreError::AlreadyEnrolled)) => ([0x31; 32], [0xC1; 32]),
        (Err(KeystoreError::AlreadyEnrolled), Ok(())) => ([0x32; 32], [0xD2; 32]),
        outcomes => panic!("expected one winner and one refusal, got {outcomes:?}"),
    };
    let kf = KeystoreFile::new(&dir);
    kf.forget_cached_keys();
    let loaded = kf.load().unwrap().unwrap();
    assert_eq!(
        (loaded.device_seed, loaded.control_head),
        (winner_seed, winner_head)
    );
    let (_, stored) = kf.test_vault().item(KEYS_ITEM_NAME).unwrap();
    assert_eq!(stored, *loaded.keys().encode());
}

#[test]
fn a_rotation_crash_after_the_vault_put_recovers_by_reapplying() {
    let _kdf_slot = crate::test_support::kdf();
    let kf = KeystoreFile::new(&tempdir());
    enroll(&kf);
    let held = kf.load().unwrap().unwrap();
    let rotate = || {
        kf.update_after_rotation(
            1,
            [0x43; 32],
            [0x77; 32],
            vec![0x78; 8],
            [0xC2; 32],
            1,
            held.roster_devices.clone(),
        )
    };
    crash_at(CrashPoint::CeremonyPut);
    assert!(rotate().is_err());
    kf.forget_cached_keys();
    let between = kf.load().unwrap().unwrap();
    assert_eq!(
        between.bmk_for_epoch(1),
        Some([0x43; 32]),
        "keys are a superset"
    );
    assert_eq!(between.control_seq, 0, "the file was not yet written");

    rotate().unwrap();
    let after = kf.load().unwrap().unwrap();
    assert_eq!((after.control_head, after.control_seq), ([0xC2; 32], 1));
    assert_eq!(after.bmks, vec![(0, [0x42; 32]), (1, [0x43; 32])]);
    assert_eq!(
        put_calls(&kf.test_vault()),
        vec![None, Some(1)],
        "the reapply found the epoch held and put nothing"
    );

    // A different BMK at a held epoch, as the vault holds it, is refused.
    assert!(matches!(
        kf.update_after_rotation(1, [0x44; 32], [0x77; 32], vec![], [0xC3; 32], 2, vec![]),
        Err(KeystoreError::Conflict(_))
    ));
}

#[test]
fn rekey_prepare_and_promote_crash_after_the_vault_put_and_recover() {
    let _kdf_slot = crate::test_support::kdf();
    let kf = KeystoreFile::new(&tempdir());
    enroll(&kf);
    let bootstrap = [0x11; 32];
    let operational = [0x66; 32];
    let state_before = file_bytes(&kf);

    crash_at(CrashPoint::CeremonyPut);
    assert!(kf.prepare_device_rekey(bootstrap, operational).is_err());
    kf.forget_cached_keys();
    assert_eq!(
        kf.load().unwrap().unwrap().pending_device_seed,
        Some(operational),
        "the pending seed is custodied before the witness is sent"
    );
    kf.prepare_device_rekey(bootstrap, operational).unwrap();
    assert_eq!(
        file_bytes(&kf),
        state_before,
        "prepare writes only the vault"
    );

    let old_pubkey = ed25519_dalek::SigningKey::from_bytes(&bootstrap)
        .verifying_key()
        .to_bytes();
    let promote = || kf.complete_device_rekey(old_pubkey, operational, [0xC2; 32], 1, vec![]);
    crash_at(CrashPoint::CeremonyPut);
    assert!(promote().is_err());
    kf.forget_cached_keys();
    let between = kf.load().unwrap().unwrap();
    assert_eq!(between.device_seed, operational);
    assert_eq!(between.control_seq, 0);
    promote().unwrap();
    let after = kf.load().unwrap().unwrap();
    assert_eq!(
        (after.device_seed, after.pending_device_seed),
        (operational, None)
    );
    assert_eq!((after.control_head, after.control_seq), ([0xC2; 32], 1));
}

#[test]
fn an_expected_version_conflict_refuses_the_step_and_writes_nothing() {
    let _kdf_slot = crate::test_support::kdf();
    let kf = KeystoreFile::new(&tempdir());
    enroll(&kf);
    let held = kf.load().unwrap().unwrap();
    let state_before = file_bytes(&kf);
    // Another writer moved the item past the version engram last saw.
    let (version, value) = kf.test_vault().item(KEYS_ITEM_NAME).unwrap();
    kf.test_vault()
        .set_item(KEYS_ITEM_NAME, version + 1, value.clone());

    let refused = kf
        .update_after_rotation(
            1,
            [0x43; 32],
            [0x77; 32],
            vec![],
            [0xC2; 32],
            1,
            held.roster_devices.clone(),
        )
        .unwrap_err();
    assert!(
        matches!(refused, KeystoreError::VersionConflict),
        "{refused:?}"
    );
    assert_eq!(
        ceremony_failure(refused).0,
        "module_secret_version_conflict"
    );
    assert_eq!(
        file_bytes(&kf),
        state_before,
        "the state file was not written"
    );
    assert_eq!(
        kf.test_vault().item(KEYS_ITEM_NAME),
        Some((version + 1, value)),
        "the vault was not overwritten"
    );
    assert_eq!(put_calls(&kf.test_vault()).last(), Some(&Some(version)));
}

/// A migrated keystore whose state is rewritten needs no key: with the vault
/// down, plain state still updates.
#[test]
fn a_migrated_keystore_rewrites_plain_state_without_the_vault() {
    let _kdf_slot = crate::test_support::kdf();
    let kf = KeystoreFile::new(&tempdir());
    enroll(&kf);
    kf.test_vault().state().unreachable = Some(unavailable());
    kf.advance_synced_root([0xC5; 32], 5, 2, Vec::new())
        .unwrap();
    kf.mark_cloud_account([0xAA; 16]).unwrap();
    kf.test_vault().state().unreachable = None;
    let ks = kf.load().unwrap().unwrap();
    assert_eq!((ks.control_seq, ks.account_generation), (5, 2));
    assert!(ks.cloud_account);
}
