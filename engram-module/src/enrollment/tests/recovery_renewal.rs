use super::test_cloud::TestCloud;
use crate::enrollment::recovery_renewal::{check, health, RecoveryHealth};
use crate::enrollment::recovery_seal::{vault_genesis, with_test_reply, RecoverySealKey};
use crate::test_support::{ceremony_test_state, ceremony_test_state_at, kdf};
use crate::*;
use ed25519_dalek::SigningKey;
use engram_core::control::{self, ControlRecord, RecordBody};
use engram_core::wrapper::{open_wrapper_v2, parse_wrapper_frame, seal_wrapper_v2};
use std::path::PathBuf;
use zeroize::Zeroizing;

fn key(tag: u8) -> RecoverySealKey {
    RecoverySealKey {
        id: [tag; 16],
        key: Zeroizing::new([tag; 32]),
    }
}

struct Local {
    path: PathBuf,
    state: EngramState,
}

impl Local {
    fn new() -> Self {
        let (path, state) = ceremony_test_state();
        Self { path, state }
    }

    fn format_two() -> Self {
        let local = Self::new();
        let mut ks = vault_genesis([0x96; 16], Some(10_000_000), key(1)).unwrap();
        ks.cloud_account = true;
        local.kf().install(&ks).unwrap();
        local
    }

    fn kf(&self) -> &keystore::KeystoreFile {
        self.state.keystore.as_ref().unwrap()
    }

    fn load(&self) -> keystore::Keystore {
        self.kf().load().unwrap().unwrap()
    }

    fn restart(self) -> Self {
        let Self { path, state } = self;
        drop(state);
        crate::test_support::wait_for_store_closed(&path);
        let (path, state) = ceremony_test_state_at(path);
        Self { path, state }
    }

    fn check(
        &self,
        target: &cloud::CloudTarget,
        get_key: impl FnOnce() -> Result<RecoverySealKey, (String, String)>,
    ) -> Result<(), (String, String)> {
        let ks = self.load();
        ensure_worker_token_resyncing(target, &ks, Some(self.kf())).unwrap();
        check(
            target,
            self.kf(),
            self.state.store.as_ref().unwrap(),
            self.load(),
            get_key,
        )
    }

    fn health(&self) -> Option<RecoveryHealth> {
        self.state.refresh_health_cache();
        self.state.health_cache.read().unwrap().recovery_health
    }

    fn clear(self) {
        drop(self.state);
        crate::test_support::wait_for_store_closed(&self.path);
        std::fs::remove_dir_all(self.path).unwrap();
    }
}

fn fake_worker(ks: &keystore::Keystore) -> (TestCloud, cloud::CloudTarget) {
    let server = TestCloud::start(
        vec![control::record_from_bytes(&ks.genesis_wire).unwrap()],
        None,
    );
    server
        .state
        .lock()
        .unwrap()
        .wrappers
        .insert(hex32(&ks.wrapper_locator), ks.wrapper_wire.clone());
    let target = cloud::CloudTarget::new(server.url.clone(), String::new(), None);
    (server, target)
}

fn record_local_key(local: &Local, local_key_id: Option<[u8; 16]>) -> keystore::PersistedState {
    let ks = local.load();
    local
        .kf()
        .record_completed_recovery_check(
            ks.account_id,
            ks.device_pseudonym,
            ks.keyset_id,
            keystore::CompletedRecoveryCheck {
                at_ms: 1,
                local_key_id,
            },
        )
        .unwrap();
    local.load().persisted()
}

#[test]
fn no_recovery_key_health_requires_a_current_format_two_cloud_copy() {
    let local = Local::format_two();
    let absent = record_local_key(&local, None);
    assert_eq!(health(&absent), Some(RecoveryHealth::NoLocalKey));

    let mut purged = absent.clone();
    purged.cloud_purged = true;
    assert_eq!(health(&purged), None);

    let mut local_only = absent.clone();
    local_only.cloud_account = false;
    assert_eq!(health(&local_only), None);

    let mut stale_copy = absent;
    stale_copy.wrapper_locator = [0; 32];
    assert_eq!(health(&stale_copy), None);
    local.clear();

    let _kdf = kdf();
    let legacy = Local::new();
    legacy
        .state
        .enroll_legacy(&json!({"localOnly": true}))
        .unwrap();
    let mut old_cloud = record_local_key(&legacy, None);
    old_cloud.cloud_account = true;
    assert!(old_cloud
        .current_recovery_frame()
        .unwrap()
        .recovery_key_id
        .is_none());
    assert_eq!(health(&old_cloud), None);
    legacy.clear();
}

#[test]
fn no_recovery_key_health_yields_to_the_observed_different_key() {
    let local = Local::format_two();
    let ks = local.load();
    let different = keystore::RecoveryRenewalState {
        different_key: true,
        ..Default::default()
    };
    local
        .kf()
        .update_recovery_renewal(&ks, ks.wrapper_locator, ks.recovery_renewal(), different)
        .unwrap();
    assert_eq!(
        health(&record_local_key(&local, None)),
        Some(RecoveryHealth::NoLocalKey)
    );
    assert_eq!(
        health(&record_local_key(&local, Some([2; 16]))),
        Some(RecoveryHealth::DifferentKey)
    );
    local.clear();
}

#[test]
fn recovery_renewal_does_not_consult_the_vault_for_format_one() {
    let _kdf = kdf();
    let local = Local::new();
    local
        .state
        .enroll_legacy(&json!({"localOnly": true}))
        .unwrap();
    let ks = local.load();
    assert!(parse_wrapper_frame(&ks.wrapper_wire)
        .unwrap()
        .recovery_key_id
        .is_none());
    let (server, target) = fake_worker(&ks);
    local
        .check(&target, || {
            panic!("a format-1 copy must not consult the vault")
        })
        .unwrap();
    assert!(server.state.lock().unwrap().sent.is_empty());
    assert_eq!(local.health(), None);
    local.clear();
}

#[test]
fn recovery_renewal_restart_after_upload_reuses_identical_copy_and_transient_refusal_changes_nothing(
) {
    let local = Local::format_two();
    let original = local.load();
    assert_eq!(original.recovery_renewal().last_matched_id, Some([1; 16]));
    let (server, target) = fake_worker(&original);
    server.state.lock().unwrap().refuse_append = true;
    local.check(&target, || Ok(key(2))).unwrap_err();
    let journal = local.load().recovery_renewal().journal.unwrap();
    assert_eq!(journal.recovery_key_id, [2; 16]);
    let (path, bytes) = {
        let cloud = server.state.lock().unwrap();
        assert_eq!(cloud.chain.len(), 1);
        let (locator, bytes) = cloud
            .wrappers
            .iter()
            .find(|(locator, _)| **locator != hex32(&original.wrapper_locator))
            .unwrap();
        (format!("/wrapper/{locator}"), bytes.clone())
    };

    let local = local.restart();
    assert_eq!(local.health(), Some(RecoveryHealth::Due));
    assert_eq!(
        local.health().unwrap().detail(),
        "Backup recovery uses an old recovery key"
    );
    let state_before = std::fs::read(local.path.join("keystore.json")).unwrap();
    server.state.lock().unwrap().requests.clear();
    with_test_reply(
        include_bytes!("recovery-derived-key-v1/recovery_change_unfinished.json"),
        || {
            local
                .check(&target, || local.state.recovery_seal_key())
                .unwrap();
        },
    );
    assert_eq!(
        std::fs::read(local.path.join("keystore.json")).unwrap(),
        state_before
    );
    assert!(!server
        .state
        .lock()
        .unwrap()
        .requests
        .iter()
        .any(|(method, _)| method == "PUT"));
    assert_eq!(local.health(), Some(RecoveryHealth::Due));

    server.state.lock().unwrap().refuse_append = false;
    local.check(&target, || Ok(key(2))).unwrap();
    let ks = local.load();
    let cloud = server.state.lock().unwrap();
    assert_eq!(cloud.chain.len(), 2);
    assert!(cloud.requests.contains(&("PUT".into(), path)));
    assert_eq!(cloud.wrappers.len(), 2, "retry allocated a second locator");
    assert_eq!(ks.wrapper_wire, bytes);
    assert_eq!(ks.recovery_renewal().last_matched_id, Some([2; 16]));
    assert!(ks.recovery_renewal().journal.is_none());
    assert_eq!(
        open_wrapper_v2(&key(2).key, &ks.account_id, &ks.keyset_id, &ks.wrapper_wire)
            .unwrap()
            .0,
        0
    );
    drop(cloud);
    assert_eq!(local.health(), None);
    local.clear();
}

#[test]
fn recovery_renewal_changed_vault_id_replaces_the_journal_and_locator() {
    let local = Local::format_two();
    let (server, target) = fake_worker(&local.load());
    server.state.lock().unwrap().refuse_append = true;
    local.check(&target, || Ok(key(2))).unwrap_err();
    let old = local.load().recovery_renewal().journal.unwrap();

    let local = local.restart();
    local.check(&target, || Ok(key(3))).unwrap_err();
    let new = local.load().recovery_renewal().journal.unwrap();
    assert_eq!(new.recovery_key_id, [3; 16]);
    assert_ne!(new.derivation_seed, old.derivation_seed);
    {
        let cloud = server.state.lock().unwrap();
        let mut uploaded_ids = cloud
            .wrappers
            .values()
            .map(|wire| parse_wrapper_frame(wire).unwrap().recovery_key_id.unwrap())
            .collect::<Vec<_>>();
        uploaded_ids.sort_unstable();
        assert_eq!(uploaded_ids, [[1; 16], [2; 16], [3; 16]]);
    }
    server.state.lock().unwrap().refuse_append = false;
    local.check(&target, || Ok(key(3))).unwrap();
    assert_eq!(
        local.load().recovery_renewal().last_matched_id,
        Some([3; 16])
    );
    local.clear();
}

#[test]
fn recovery_renewal_lost_append_reply_is_reconciled_without_another_upload() {
    let local = Local::format_two();
    let original = local.load();
    let (server, target) = fake_worker(&original);
    server.state.lock().unwrap().drop_append_and_readback = true;
    local.check(&target, || Ok(key(2))).unwrap_err();
    assert!(local.load().recovery_renewal().journal.is_some());
    assert_eq!(local.load().wrapper_locator, original.wrapper_locator);
    {
        let mut worker = server.state.lock().unwrap();
        assert_eq!(worker.chain.len(), 2);
        worker.unreadable = false;
        worker.requests.clear();
    }

    let local = local.restart();
    local.check(&target, || Ok(key(2))).unwrap();
    let ks = local.load();
    let cloud = server.state.lock().unwrap();
    assert_eq!(cloud.sent.len(), 1);
    assert!(!cloud.requests.iter().any(|(method, _)| method == "PUT"));
    let roster = control::verify_chain(&cloud.chain).unwrap();
    assert_eq!(ks.wrapper_locator, roster.wrapper_locator);
    assert_eq!(
        ks.wrapper_wire,
        cloud.wrappers[&hex32(&roster.wrapper_locator)]
    );
    assert_eq!(ks.recovery_renewal().last_matched_id, Some([2; 16]));
    assert!(ks.recovery_renewal().journal.is_none());
    drop(cloud);
    local.clear();
}

fn competing_renewal(
    ks: &keystore::Keystore,
    head: &ControlRecord,
    signer: &SigningKey,
) -> (ControlRecord, Vec<u8>) {
    let locator = [0x93; 32];
    let recovery_signer = SigningKey::from_bytes(&[0x97; 32]);
    let genesis = control::record_from_bytes(&ks.genesis_wire).unwrap();
    let payload = engram_core::account::build_wrapper_payload(
        &ks.keyset_id,
        &ks.bmks,
        &recovery_signer,
        &control::record_hash(&genesis),
    );
    let wire = seal_wrapper_v2(
        &key(3).key,
        &ks.account_id,
        &ks.keyset_id,
        0,
        key(3).id,
        [0x91; 24],
        &payload,
    )
    .unwrap();
    let record = control::sign_record(
        control::record_hash(head),
        head.seq + 1,
        signer,
        RecordBody::RecoveryRenew {
            new_recovery_authority_pubkey: recovery_signer.verifying_key().to_bytes(),
            new_wrapper_locator: locator,
            new_wrapper_ct_hash: *blake3::hash(&wire).as_bytes(),
            wrapper_epoch: 0,
            ts: 0,
        },
    );
    (record, wire)
}

#[test]
fn recovery_renewal_cas_loser_refreshes_and_two_vault_keys_do_not_ping_pong() {
    let first = Local::format_two();
    let other = Local::new();
    let original = first.load();
    let (server, target) = fake_worker(&original);
    let member = SigningKey::from_bytes(&[0x95; 32]);
    let pubkey = member.verifying_key().to_bytes();
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&pubkey);
    let added = control::sign_record(
        original.control_head,
        1,
        &SigningKey::from_bytes(&original.device_seed),
        RecordBody::RosterAdd {
            new_pubkey: pubkey,
            device_pseudonym: pseudonym,
            ts: 0,
        },
    );
    {
        let (renew, wire) = competing_renewal(&original, &added, &member);
        let mut cloud = server.state.lock().unwrap();
        cloud.chain.push(added.clone());
        cloud.wrappers.insert(hex32(&[0x93; 32]), wire);
        cloud.before_append = Some(renew);
    }
    let mut peer = first.load();
    peer.device_seed = member.to_bytes();
    peer.device_pseudonym = pseudonym;
    peer.control_head = control::record_hash(&added);
    peer.control_seq = 1;
    peer.roster_devices.push((pubkey, pseudonym));
    other.kf().install(&peer).unwrap();
    let peer_target = cloud::CloudTarget::new(server.url.clone(), String::new(), None);

    first.check(&target, || Ok(key(2))).unwrap();
    assert_eq!(first.load().wrapper_locator, [0x93; 32]);
    assert_eq!(
        first.load().recovery_renewal().last_matched_id,
        Some([1; 16])
    );
    assert_eq!(first.health(), Some(RecoveryHealth::DifferentKey));
    assert_eq!(first.health().unwrap().detail(), "Your backups open with the recovery key of another computer, not with this one's, so keep that key or import it here.");
    assert!(first.load().recovery_renewal().journal.is_none());
    assert_eq!(
        server.state.lock().unwrap().sent.len(),
        1,
        "loser sends only one CAS"
    );

    for _ in 0..2 {
        other.check(&peer_target, || Ok(key(3))).unwrap();
        first.check(&target, || Ok(key(2))).unwrap();
    }
    assert_eq!(other.health(), None);
    assert_eq!(first.health(), Some(RecoveryHealth::DifferentKey));
    assert_eq!(server.state.lock().unwrap().sent.len(), 1);
    assert_eq!(other.load().wrapper_wire, first.load().wrapper_wire);
    first.clear();
    other.clear();
}

#[test]
fn recovery_renewal_sync_only_caches_the_verified_copy_named_by_rotate_or_renew() {
    for renew in [false, true] {
        let local = Local::format_two();
        let original = local.load();
        let signer = SigningKey::from_bytes(&original.device_seed);
        let (server, _) = fake_worker(&original);
        let authenticated = server.for_device(signer.verifying_key().to_bytes());
        let target = cloud::CloudTarget::new(authenticated.url.clone(), String::new(), None)
            .with_sync_cleanup(local.state.sync_cleanup());
        let store = local.state.store.as_ref().unwrap();
        store
            .with_backup_app_write(original.account_id, |tx| {
                tx.record_recovery_code_set_at(123)
            })
            .unwrap();
        assert_eq!(
            local.state.backup_overview(&json!({})).unwrap()["recoveryKey"],
            json!({"set": true, "id": "01".repeat(16)})
        );
        let (record, wire, locator) = {
            let cloud = server.state.lock().unwrap();
            if renew {
                let (record, wire) = competing_renewal(&original, &cloud.chain[0], &signer);
                (record, wire, [0x93; 32])
            } else {
                let payload = crate::enrollment::rotation::seal_rotation_payload(
                    &original,
                    &cloud.chain,
                    &[0x94; 32],
                    1,
                    Some(key(3)),
                )
                .unwrap();
                let record = control::sign_record(
                    original.control_head,
                    1,
                    &signer,
                    RecordBody::KeyRotate {
                        new_key_epoch: 1,
                        bmk_commitment: control::bmk_commitment(
                            &original.keyset_id,
                            1,
                            &payload.bmk,
                        ),
                        new_recovery_authority_pubkey: payload.recovery_authority,
                        new_wrapper_locator: payload.wrapper_locator,
                        new_wrapper_ct_hash: *blake3::hash(&payload.wrapper_wire).as_bytes(),
                        ts: 0,
                    },
                );
                (
                    record,
                    payload.wrapper_wire.clone(),
                    payload.wrapper_locator,
                )
            }
        };
        let head = control::record_hash(&record);
        let mut bad_wire = wire.clone();
        *bad_wire.last_mut().unwrap() ^= 1;
        {
            let mut cloud = server.state.lock().unwrap();
            cloud.chain.push(record);
            cloud.wrappers.insert(hex32(&locator), bad_wire);
        }
        assert_eq!(sync_chain(&target, &original, local.kf()).unwrap(), head);
        let unusable = local.load();
        assert_eq!(
            unusable.control_head, head,
            "the verified epoch must advance even if the copy failed to download"
        );
        assert_eq!(unusable.wrapper_locator, original.wrapper_locator);
        assert_eq!(unusable.wrapper_wire, original.wrapper_wire);
        assert!(local
            .state
            .backup_overview(&json!({}))
            .unwrap()
            .get("recoveryKey")
            .is_none());
        assert!(store
            .recovery_code_set_at(original.account_id)
            .unwrap()
            .is_some());
        server
            .state
            .lock()
            .unwrap()
            .wrappers
            .insert(hex32(&locator), wire.clone());
        assert_eq!(sync_chain(&target, &unusable, local.kf()).unwrap(), head);
        assert_eq!(local.load().wrapper_locator, locator);
        assert_eq!(local.load().wrapper_wire, wire);
        assert_eq!(
            local.state.backup_overview(&json!({})).unwrap()["recoveryKey"],
            json!({"set": true, "id": "03".repeat(16)})
        );
        assert!(store
            .recovery_code_set_at(original.account_id)
            .unwrap()
            .is_none());
        assert_eq!(
            local.load().recovery_renewal().last_matched_id,
            Some([1; 16]),
            "replay alone is not proof this vault matches the copy"
        );
        // `target` owns a `SyncCleanup` holding an `EngramStore` clone.
        drop(target);
        local.clear();
    }
}

#[test]
fn recovery_renewal_real_worker_accepts_current_epoch_and_retires_old_copy() {
    use engram_worker_harness::{RuntimeAvailability, WorkerHarness};
    let runtime = match engram_worker_harness::runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason) => {
            assert!(
                !engram_worker_harness::worker_runtime_required(),
                "{reason}"
            );
            eprintln!("SKIP recovery renewal: {reason}");
            return;
        }
    };
    let worker = WorkerHarness::start(runtime, &[]).unwrap();
    let local = Local::format_two();
    let ks = local.load();
    let reader = worker.client_for_account(ks.account_id).unwrap();
    let target = cloud::CloudTarget::new(worker.base_url(), reader.account_jwt().into(), None);
    target
        .put_wrapper(&ks.wrapper_locator, &ks.wrapper_wire)
        .unwrap();
    cloud::publish_genesis_blocking(
        &target,
        ks.account_id,
        ks.device_seed,
        ks.genesis_wire.clone(),
        10_000_000,
    )
    .unwrap();
    local.check(&target, || Ok(key(2))).unwrap();
    let updated = local.load();
    let wires = target.get_chain(&ks.account_id, 0).unwrap();
    let chain = decode_verified_chain(&wires).unwrap();
    assert_eq!(chain.len(), 2);
    assert!(matches!(
        chain[1].body,
        RecordBody::RecoveryRenew {
            wrapper_epoch: 0,
            ..
        }
    ));
    assert_eq!(updated.bmks, ks.bmks);
    assert_eq!(updated.roster_devices, ks.roster_devices);
    assert!(target.get_wrapper(&ks.wrapper_locator).unwrap().is_none());
    let wire = target
        .get_wrapper(&updated.wrapper_locator)
        .unwrap()
        .unwrap();
    assert_eq!(updated.wrapper_wire, wire);
    assert_eq!(
        open_wrapper_v2(&key(2).key, &ks.account_id, &ks.keyset_id, &wire)
            .unwrap()
            .0,
        0
    );
    local.clear();
}
