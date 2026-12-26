//! Restoring an export from its directory and recovery credential alone, the
//! wrapper an export carries, and the secret scan: what it finds, and that it
//! finds no key in any file engram writes once the keystore has migrated to
//! the vault.

use super::transport_tests::fixture_with;
use super::*;
use crate::secret_scan::{
    assert_store_lease_present, file_count, scan_file, scan_live_tree, scan_tree, scan_tree_with,
    sqlite_store_lease,
};
use base64::Engine as _;
use engram_core::control::{ControlRecord, RecordBody};

/// A reader with no objects (staging holds the closure) that serves a
/// control chain and the wrappers it is given.
#[derive(Default)]
struct ChainAndWrappers {
    chain: Option<Vec<Vec<u8>>>,
    wrappers: BTreeMap<[u8; 32], Vec<u8>>,
}

impl CloudObjectReader for ChainAndWrappers {
    fn get_object(&self, _: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
        Ok(None)
    }

    fn control_chain(&self, _: &[u8; 16]) -> Result<Option<Vec<Vec<u8>>>, cloud::CloudError> {
        Ok(self.chain.clone())
    }

    fn get_wrapper(&self, locator: &[u8; 32]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
        Ok(self.wrappers.get(locator).cloned())
    }
}

/// The enrollment's control chain: its GENESIS record.
fn genesis_chain(state: &crate::EngramState) -> Vec<ControlRecord> {
    let ks = state.enrollment().unwrap();
    vec![engram_core::control::record_from_bytes(&ks.genesis_wire).unwrap()]
}

/// Rotate the enrollment's BMK to `epoch` as KEY_ROTATE does: a BMK, wrapper
/// and recovery code derived on the device, a KEY_ROTATE record extending
/// `chain` and signed by the device, then the keystore update. Returns the
/// new recovery code, which opens the new wrapper.
fn rotate(state: &crate::EngramState, chain: &mut Vec<ControlRecord>, epoch: u32) -> String {
    let ks = state.enrollment().unwrap();
    let derived = crate::enrollment::rotation::derive_rotation_payload(
        &ks,
        chain,
        &[0x70 + epoch as u8; 32],
        epoch,
    )
    .unwrap();
    let tip = chain.last().unwrap();
    let record = engram_core::control::sign_record(
        engram_core::control::record_hash(tip),
        tip.seq + 1,
        &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
        RecordBody::KeyRotate {
            new_key_epoch: epoch,
            new_wrapper_locator: derived.wrapper_locator,
            new_wrapper_ct_hash: *blake3::hash(&derived.wrapper_wire).as_bytes(),
            new_recovery_authority_pubkey: derived.recovery_authority,
            bmk_commitment: engram_core::control::bmk_commitment(
                &ks.keyset_id,
                epoch,
                &derived.bmk,
            ),
            ts: u64::from(epoch),
        },
    );
    chain.push(record);
    let roster = engram_core::control::verify_chain(chain).unwrap();
    state
        .keystore
        .as_ref()
        .unwrap()
        .update_after_rotation(
            epoch,
            derived.bmk,
            derived.wrapper_locator,
            derived.wrapper_wire.clone(),
            roster.head,
            roster.head_seq,
            roster
                .devices
                .iter()
                .map(|(key, pseudonym)| (*key, *pseudonym))
                .collect(),
        )
        .unwrap();
    derived.code.as_ref().unwrap().to_string()
}

/// The fixture's source files, read before the fresh context removes them.
fn source_files(path: &Path) -> (Vec<u8>, Vec<u8>) {
    (
        fs::read(path.join("source/tree/data")).unwrap(),
        fs::read(path.join("source/pages.db")).unwrap(),
    )
}

/// A scratch directory beside the fixture, outside everything the fresh
/// context removes.
fn export_dir(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap().to_os_string();
    name.push("-export");
    path.with_file_name(name)
}

/// Leave only the export: the vault stops answering, and the enrollment
/// state, the ledger, staging and the source tree are deleted. Restore has
/// no cloud reader to fall back to.
fn fresh_context(path: &Path, state: crate::EngramState) {
    state.keystore.as_ref().unwrap().simulate_vault_outage();
    drop(state);
    fs::remove_dir_all(path).unwrap();
}

/// Restore every entry of `opened` and check both source files came back.
fn assert_restores(opened: &OpenedExport, scratch: &Path, expected: &(Vec<u8>, Vec<u8>)) {
    let restored = scratch.join(format!("restored-{}", opened.generation_seq));
    engram_core::restore::materialize_selected(&opened.entries, None, opened, &restored)
        .expect("restore reads only the export directory");
    let tree = &opened
        .entries
        .iter()
        .find(|entry| entry.entry_id == "configs/tree")
        .unwrap()
        .items[0];
    assert_eq!(fs::read(restored.join(&tree.path)).unwrap(), expected.0);
    assert_eq!(
        fs::read(restored.join("configs/pages")).unwrap(),
        expected.1
    );
}

/// Rewrite one field of the exported state.
fn edit_exported_state(dir: &Path, field: &str, value: serde_json::Value) {
    let path = dir.join(KEYSTORE_EXPORT_NAME);
    let mut state: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    state[field] = value;
    fs::write(&path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
}

#[test]
fn exports_vault_key_copies_from_genesis_and_recovery_renew() {
    use crate::enrollment::recovery_seal::with_test_reply;
    use engram_core::control::{record_hash, record_to_bytes, sign_record};
    use engram_core::wrapper::seal_wrapper_v2;
    use serde_json::json;

    let _kdf = crate::test_support::kdf();
    for renew in [false, true] {
        let home = crate::test_support::ceremony_test_dir();
        let (_, state) = crate::test_support::ceremony_test_state_at(home.join("engram"));
        let vault = include_bytes!("../enrollment/tests/recovery-derived-key-v1/success.json");
        let key = with_test_reply(vault, || state.recovery_seal_key().unwrap());
        if renew {
            state.enroll(&json!({"localOnly":true})).unwrap();
        } else {
            with_test_reply(vault, || state.enroll(&json!({"localOnly":true}))).unwrap();
        }
        crate::test_support::write_fleet_module_entries(
            &home,
            "configs",
            &[("configs/tree", "tree", 0x11)],
        );
        state
            .backup_run_management(&json!({"captureOnly":true}))
            .unwrap();
        let store = state.store.as_ref().unwrap();
        let generation = store
            .unpublished_generation(None)
            .unwrap()
            .unwrap()
            .device_seq;
        let ks = state.enrollment().unwrap();
        let mut chain = genesis_chain(&state);
        let (locator, wire) = if renew {
            let locator = [0x93; 32];
            let recovery = ed25519_dalek::SigningKey::from_bytes(&[0x97; 32]);
            let payload = engram_core::account::build_wrapper_payload(
                &ks.keyset_id,
                &ks.bmks,
                &recovery,
                &record_hash(&chain[0]),
            );
            let wire = seal_wrapper_v2(
                &key.key,
                &ks.account_id,
                &ks.keyset_id,
                0,
                key.id,
                [0x91; 24],
                &payload,
            )
            .unwrap();
            chain.push(sign_record(
                record_hash(&chain[0]),
                1,
                &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
                RecordBody::RecoveryRenew {
                    new_recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
                    new_wrapper_locator: locator,
                    new_wrapper_ct_hash: *blake3::hash(&wire).as_bytes(),
                    wrapper_epoch: 0,
                    ts: 1,
                },
            ));
            (locator, wire)
        } else {
            (ks.wrapper_locator, ks.wrapper_wire.clone())
        };
        let mut cloud = ChainAndWrappers {
            chain: Some(chain.iter().map(record_to_bytes).collect()),
            wrappers: [(locator, wire.clone())].into(),
        };
        let output = export_dir(&home);
        let kf = state.keystore.as_ref().unwrap();
        let exported = export_generation(store, kf, &ks, &cloud, generation, &output);
        let result =
            exported.unwrap_or_else(|error| panic!("format-2 export (renewed={renew}): {error}"));
        assert!(result.missing.is_empty());
        assert_eq!(result.wrapper_source, WrapperSource::Cloud);
        let saved: keystore::PersistedState =
            serde_json::from_slice(&fs::read(output.join(KEYSTORE_EXPORT_NAME)).unwrap()).unwrap();
        assert_eq!(saved.wrapper_locator, locator);
        assert_eq!(saved.wrapper_wire, wire);
        if renew {
            *cloud
                .wrappers
                .get_mut(&locator)
                .unwrap()
                .last_mut()
                .unwrap() ^= 1;
            assert!(matches!(
                export_generation(store, kf, &ks, &cloud, generation, &home.join("wrong-hash")),
                Err(ExportError::WrapperUnavailable { detail, .. }) if detail.contains("digest disagrees")
            ));
        }
        drop(ks);
        fresh_context(&home, state);
        let opened = open_export(&output, RecoveryInput::DerivedKey(&key.key)).unwrap();
        let restored = output.join("restored");
        engram_core::restore::materialize_selected(&opened.entries, None, &opened, &restored)
            .expect("restore needs only the export and the derived key");
        assert_eq!(
            fs::read(restored.join(&opened.entries[0].items[0].path)).unwrap(),
            vec![0x11; 96_000]
        );
        let wrong = zeroize::Zeroizing::new([0x42; 32]);
        assert!(matches!(
            open_export(&output, RecoveryInput::DerivedKey(&wrong)),
            Err(OpenExportError::WrapperUnopened(_))
        ));
        fs::remove_dir_all(output).unwrap();
    }
}

/// A generation captured under BMK epoch 2, after two rotations, restores in
/// a fresh context from the export directory and the latest recovery code.
/// The manifest's signature is checked against the exported roster: with the
/// roster emptied, the same export no longer opens.
#[test]
fn a_generation_after_rotations_restores_from_the_export_and_recovery_code_alone() {
    let _kdf_slot = crate::test_support::kdf();
    let mut genesis_code = String::new();
    let (path, state, generation, code) = fixture_with(|state, code| {
        genesis_code = code.to_string();
        let mut chain = genesis_chain(state);
        rotate(state, &mut chain, 1);
        rotate(state, &mut chain, 2)
    });
    assert_eq!(generation.key_epoch, 2, "captured under the rotated BMK");
    let expected = source_files(&path);
    let output = export_dir(&path);
    let ks = state.enrollment().unwrap();
    let result = export_generation(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
        &ks,
        &ChainAndWrappers::default(),
        generation.device_seq,
        &output,
    )
    .unwrap();
    assert!(result.missing.is_empty(), "{result:?}");
    let reply = serde_json::to_value(result).unwrap();
    assert_eq!(reply["wrapperEpoch"], 2);
    assert_eq!(reply["wrapperSource"], "localFallback");
    drop(ks);
    fresh_context(&path, state);

    let opened = open_export(&output, RecoveryInput::Code(&code)).unwrap();
    assert_eq!(opened.key_epoch, 2);
    assert_eq!(
        opened.keys.bmks.keys().copied().collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
    assert_restores(&opened, &output, &expected);
    assert!(
        matches!(
            open_export(&output, RecoveryInput::Code(&genesis_code)),
            Err(OpenExportError::WrapperUnopened(_))
        ),
        "the exported wrapper is the rotated one, which the genesis code does not open"
    );
    edit_exported_state(&output, "roster_devices", serde_json::json!([]));
    assert!(
        matches!(
            open_export(&output, RecoveryInput::Code(&code)),
            Err(OpenExportError::ManifestInvalid(_))
        ),
        "a manifest whose signer is in no exported roster or chain is refused"
    );
    fs::remove_dir_all(output).unwrap();
}

#[test]
fn export_of_an_old_generation_opens_with_the_current_recovery_code() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, _) = fixture_with(|_, code| code.to_string());
    let ks = state.enrollment().unwrap();
    assert_eq!(generation.key_epoch, 0);
    let genesis_signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let other_device = ed25519_dalek::SigningKey::from_bytes(&[0x76; 32]);
    let mut chain = genesis_chain(&state);
    chain.push(engram_core::control::sign_record(
        engram_core::control::record_hash(&chain[0]),
        1,
        &genesis_signer,
        RecordBody::RosterAdd {
            new_pubkey: other_device.verifying_key().to_bytes(),
            device_pseudonym: [0x77; 16],
            ts: 1,
        },
    ));
    let mut rotator = state.enrollment().unwrap();
    rotator.device_seed = other_device.to_bytes();
    rotator.device_pseudonym = [0x77; 16];
    let rotated =
        crate::enrollment::rotation::derive_rotation_payload(&rotator, &chain, &[0x78; 32], 1)
            .unwrap();
    chain.push(engram_core::control::sign_record(
        engram_core::control::record_hash(&chain[1]),
        2,
        &other_device,
        RecordBody::KeyRotate {
            new_key_epoch: 1,
            new_wrapper_locator: rotated.wrapper_locator,
            new_wrapper_ct_hash: *blake3::hash(&rotated.wrapper_wire).as_bytes(),
            new_recovery_authority_pubkey: rotated.recovery_authority,
            bmk_commitment: engram_core::control::bmk_commitment(&ks.keyset_id, 1, &rotated.bmk),
            ts: 2,
        },
    ));
    let cloud = ChainAndWrappers {
        chain: Some(
            chain
                .iter()
                .map(engram_core::control::record_to_bytes)
                .collect(),
        ),
        wrappers: [(rotated.wrapper_locator, rotated.wrapper_wire.clone())].into(),
    };
    let refused = export_generation(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
        &ks,
        &ChainAndWrappers {
            chain: cloud.chain.clone(),
            ..Default::default()
        },
        generation.device_seq,
        &path.join("missing-current-wrapper"),
    );
    assert!(matches!(
        refused,
        Err(ExportError::WrapperUnavailable { .. })
    ));
    let output = export_dir(&path);
    let expected = source_files(&path);
    let result = export_generation(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
        &ks,
        &cloud,
        generation.device_seq,
        &output,
    )
    .unwrap();
    assert!(result.missing.is_empty(), "{result:?}");
    let reply = serde_json::to_value(result).unwrap();
    assert_eq!(reply["wrapperEpoch"], 1);
    assert_eq!(reply["wrapperSource"], "cloud");
    drop(ks);
    fresh_context(&path, state);
    let opened = open_export(&output, RecoveryInput::Code(rotated.code.as_ref().unwrap()))
        .expect("the current recovery code opens the export");
    assert_restores(&opened, &output, &expected);
    fs::remove_dir_all(output).unwrap();
}

/// A generation signed by a device the roster has since revoked restores in
/// a fresh context: the export carries the control chain that authorized the
/// signer, and without that chain the signature is refused.
#[test]
fn a_generation_signed_by_a_revoked_device_restores_through_the_exported_chain() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, code) = fixture_with(|_, code| code.to_string());
    let expected = source_files(&path);
    let (chain, successor) = crate::test_support::chain_with_signer_revoked(&state);
    let signer = ed25519_dalek::SigningKey::from_bytes(&state.enrollment().unwrap().device_seed)
        .verifying_key()
        .to_bytes();
    assert!(successor
        .roster_devices
        .iter()
        .all(|(key, _)| *key != signer));
    let output = export_dir(&path);
    export_generation(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
        &successor,
        &ChainAndWrappers {
            chain: Some(chain.clone()),
            wrappers: [(successor.wrapper_locator, successor.wrapper_wire.clone())].into(),
        },
        generation.device_seq,
        &output,
    )
    .unwrap();
    drop(successor);
    let exported: Vec<String> =
        serde_json::from_slice(&fs::read(output.join(CONTROL_CHAIN_EXPORT_NAME)).unwrap()).unwrap();
    assert_eq!(
        exported,
        chain.iter().map(|wire| hex(wire)).collect::<Vec<_>>()
    );
    fresh_context(&path, state);

    let opened = open_export(&output, RecoveryInput::Code(&code)).unwrap();
    assert_restores(&opened, &output, &expected);
    drop(opened);
    fs::remove_file(output.join(CONTROL_CHAIN_EXPORT_NAME)).unwrap();
    assert!(
        matches!(
            open_export(&output, RecoveryInput::Code(&code)),
            Err(OpenExportError::ManifestInvalid(_))
        ),
        "without the chain, the revoked signer is not authorized"
    );
    fs::remove_dir_all(output).unwrap();
}

/// A device whose wrapper is empty (it joined the account) or older than the
/// generation's epoch exports the wrapper the control chain names, which the
/// latest recovery code opens. Without that wrapper, or without the chain,
/// the export is refused and leaves nothing behind.
#[test]
fn an_export_without_a_wrapper_that_reaches_the_epoch_takes_the_chain_named_one() {
    let _kdf_slot = crate::test_support::kdf();
    let mut chain = Vec::new();
    let mut genesis_wrapper = Vec::new();
    let (path, state, generation, code) = fixture_with(|state, _| {
        genesis_wrapper = state.enrollment().unwrap().wrapper_wire.clone();
        chain = genesis_chain(state);
        rotate(state, &mut chain, 1)
    });
    assert_eq!(generation.key_epoch, 1);
    let rotated = state.enrollment().unwrap();
    let chain_wires = chain
        .iter()
        .map(engram_core::control::record_to_bytes)
        .collect::<Vec<_>>();
    let cloud = ChainAndWrappers {
        chain: Some(chain_wires.clone()),
        wrappers: [(rotated.wrapper_locator, rotated.wrapper_wire.clone())].into(),
    };
    for (case, local_wrapper) in [("empty", Vec::new()), ("older", genesis_wrapper)] {
        let mut ks = state.enrollment().unwrap();
        ks.wrapper_wire = local_wrapper;
        let output = path.join(format!("export-{case}"));
        export_generation(
            state.store.as_ref().unwrap(),
            state.keystore.as_ref().unwrap(),
            &ks,
            &cloud,
            generation.device_seq,
            &output,
        )
        .unwrap_or_else(|error| panic!("{case}: {error}"));
        let exported: keystore::PersistedState =
            serde_json::from_slice(&fs::read(output.join(KEYSTORE_EXPORT_NAME)).unwrap()).unwrap();
        assert_eq!(exported.wrapper_wire, rotated.wrapper_wire, "{case}");
        assert_eq!(exported.wrapper_locator, rotated.wrapper_locator, "{case}");
        let opened = open_export(&output, RecoveryInput::Code(&code)).unwrap();
        assert_eq!(opened.key_epoch, 1, "{case}");

        for (refusal, cloud) in [
            (
                "no wrapper stored",
                ChainAndWrappers {
                    chain: Some(chain_wires.clone()),
                    ..Default::default()
                },
            ),
            ("no chain", ChainAndWrappers::default()),
        ] {
            let refused = path.join(format!("refused-{case}"));
            let error = export_generation(
                state.store.as_ref().unwrap(),
                state.keystore.as_ref().unwrap(),
                &ks,
                &cloud,
                generation.device_seq,
                &refused,
            )
            .unwrap_err();
            assert!(
                matches!(error, ExportError::WrapperUnavailable { .. }),
                "{case}, {refusal}: {error:?}"
            );
            assert!(!refused.exists(), "{case}, {refusal}");
        }
    }
    drop(rotated);
    drop(state);
    fs::remove_dir_all(path).unwrap();
}

/// The keys a keystore holds, named for the scan's report.
fn secrets_of(ks: &keystore::Keystore) -> Vec<(String, Vec<u8>)> {
    let mut secrets = vec![("device_seed".to_string(), ks.device_seed.to_vec())];
    if let Some(pending) = ks.pending_device_seed {
        secrets.push(("pending_device_seed".to_string(), pending.to_vec()));
    }
    for (epoch, bmk) in &ks.bmks {
        secrets.push((format!("bmk epoch {epoch}"), bmk.to_vec()));
    }
    secrets
}

fn assert_flags_every_secret(
    findings: &[crate::secret_scan::Finding],
    secrets: &[(String, Vec<u8>)],
) {
    for (name, _) in secrets {
        assert!(
            findings.iter().any(|finding| finding.secret == *name),
            "{name} not found: {findings:?}"
        );
    }
}

/// After the keystore migrates to the vault, no file engram writes holds a
/// key: not the state file, the ledger, staging or an export, in any encoding
/// the scan knows. The keys include a pending rekey seed and three BMK epochs.
/// The same scan flags every key in the keystore file as it was before the
/// migration, and in an export whose keystore has the shape exports had then.
#[test]
fn no_file_engram_writes_after_migration_holds_a_key() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation, _) = fixture_with(|state, _| {
        let mut chain = genesis_chain(state);
        rotate(state, &mut chain, 1);
        rotate(state, &mut chain, 2)
    });
    let kf = state.keystore.as_ref().unwrap();
    let mut legacy = state.enrollment().unwrap();
    legacy.pending_device_seed = Some(*blake3::hash(b"a pending rekey seed").as_bytes());
    let secrets = secrets_of(&legacy);
    assert_eq!(secrets.len(), 5, "device seed, pending seed, three BMKs");
    kf.write_legacy_for_test(&legacy);
    let before = scan_file(&path.join("keystore.json"), &secrets);
    assert_flags_every_secret(&before, &secrets);

    // The next load migrates the keys into the vault and strips the file.
    let migrated = state.enrollment().unwrap();
    assert_eq!(migrated.pending_device_seed, legacy.pending_device_seed);
    assert_eq!(migrated.bmks, legacy.bmks);
    // A capture after the migration writes the ledger and staging again. One
    // small entry is enough for that.
    fs::write(path.join("source/tree/data"), b"payload after migration").unwrap();
    let tree_only = path.join("catalog-tree.json");
    fs::write(
        &tree_only,
        r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
    )
    .unwrap();
    state
        .backup_run_management(&serde_json::json!({
            "descriptorPath": tree_only,
            "sourceRoot": path.join("source"),
            "captureOnly": true,
        }))
        .unwrap();
    let output = path.join("export");
    export_generation(
        state.store.as_ref().unwrap(),
        kf,
        &migrated,
        &ChainAndWrappers::default(),
        generation.device_seq,
        &output,
    )
    .unwrap();
    for written in [
        path.join("keystore.json"),
        path.join("store.db"),
        output.join(KEYSTORE_EXPORT_NAME),
        output.join(GENERATION_EXPORT_NAME),
    ] {
        assert!(written.is_file(), "{}", written.display());
    }
    assert!(file_count(&path.join("staging")) > 0);
    assert!(file_count(&output) > 4);
    let lease = sqlite_store_lease(&path, "engram-export-test", "engram");
    let live = scan_live_tree(&path, &secrets, &lease);
    assert!(
        live.is_empty(),
        "keys in files before store close: {live:?}"
    );
    drop(state);
    assert_store_lease_present(&lease);
    let after = scan_tree(&path, &secrets);
    assert!(after.is_empty(), "keys in files engram wrote: {after:?}");

    // The same scan flags an export in the shape a build from before the
    // keys moved wrote: the same objects beside a keystore holding the keys.
    let legacy_export = export_dir(&path);
    fs::create_dir_all(&legacy_export).unwrap();
    for entry in fs::read_dir(&output).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), legacy_export.join(entry.file_name())).unwrap();
    }
    fs::write(
        legacy_export.join(KEYSTORE_EXPORT_NAME),
        &*migrated.legacy_json().unwrap(),
    )
    .unwrap();
    assert_flags_every_secret(&scan_tree(&legacy_export, &secrets), &secrets);

    drop((legacy, migrated));
    fs::remove_dir_all(path).unwrap();
    fs::remove_dir_all(legacy_export).unwrap();
}

/// Each encoding the scan claims to cover is found when a file holds it,
/// including base64 of the key at every offset inside a longer text.
#[test]
fn the_secret_scan_finds_every_encoding_of_a_key() {
    let key: Vec<u8> = (0u8..32).map(|byte| byte.wrapping_mul(37) ^ 0xA5).collect();
    let secrets = vec![("key".to_string(), key.clone())];
    let dir = std::env::temp_dir().join(format!(
        "engram-secret-scan-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut bodies: Vec<(&str, Vec<u8>)> = vec![
        ("raw bytes", [b"head".as_slice(), &key, b"tail"].concat()),
        (
            "serde_json integer array",
            serde_json::to_vec(&key).unwrap(),
        ),
        (
            "serde_json integer array",
            serde_json::to_vec_pretty(&serde_json::json!({ "k": key })).unwrap(),
        ),
        (
            "lowercase hex",
            key.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .concat()
                .into_bytes(),
        ),
        (
            "uppercase hex",
            key.iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .concat()
                .into_bytes(),
        ),
    ];
    for offset in 0..3 {
        let mut longer = vec![0xEEu8; offset];
        longer.extend_from_slice(&key);
        longer.extend_from_slice(b"after");
        bodies.push((
            "base64",
            base64::engine::general_purpose::STANDARD
                .encode(&longer)
                .into_bytes(),
        ));
        bodies.push((
            "url-safe base64",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(&longer)
                .into_bytes(),
        ));
    }
    for (index, (encoding, body)) in bodies.iter().enumerate() {
        let path = dir.join(format!("file-{index}"));
        std::fs::write(&path, body).unwrap();
        let found = scan_file(&path, &secrets);
        assert!(
            found.iter().any(|finding| finding.encoding == *encoding),
            "{encoding} (file {index}): {found:?}"
        );
    }
    std::fs::write(dir.join("clean"), b"nothing secret here, just text").unwrap();
    assert!(scan_file(&dir.join("clean"), &secrets).is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_live_secret_scan_defers_only_the_locked_store_lease() {
    let dir = tempfile::tempdir().unwrap();
    let lease = dir.path().join("store.lease");
    let other = dir.path().join("other.lease");
    let key = [0xA5; 32];
    let secrets = [("key".to_owned(), key)];
    fs::write(&lease, key).unwrap();
    fs::write(&other, b"other file").unwrap();
    assert_eq!(file_count(dir.path()), 2);

    // Simulate Windows read errors so this policy is tested on every platform.
    let scan = |unreadable: &Path, error_code| {
        scan_tree_with(dir.path(), &secrets, Some(&lease), |path| {
            if path == unreadable {
                Err(std::io::Error::from_raw_os_error(error_code))
            } else {
                fs::read(path)
            }
        })
    };
    assert!(scan(&lease, 33).is_empty());
    for (unreadable, error_code) in [(&other, 33), (&lease, 5)] {
        let failed = std::panic::catch_unwind(|| scan(unreadable, error_code));
        assert!(
            failed.is_err(),
            "read error for {} was hidden",
            unreadable.display()
        );
    }

    let live = scan_live_tree(dir.path(), &secrets, &lease);
    assert!(live.iter().any(|finding| finding.path == lease));
    let complete = scan_tree(dir.path(), &secrets);
    assert!(complete.iter().any(|finding| finding.path == lease));
}
