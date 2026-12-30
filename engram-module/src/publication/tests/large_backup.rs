use crate::test_support::*;
use crate::*;
use engram_core::client_ops::{
    PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationSupport,
    PublishClaim,
};
use engram_core::commit::{CommitHeader, DataRef, Entry, Item, ItemKind, ObjRef, SignedCommit};
use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};
use engram_core::staging::{
    ChunkRef, Journal, PublicationPlan, StagedCommitRef, StagedItem, Staging,
};
use engram_store::{ChunkPolicy, EngramStore, GenerationRow};
use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
use engram_worker_harness::{HarnessBindings, V2Credential, WorkerHarness};
use std::time::Duration;

const OLD_LIMIT: u64 = 65_536;
const SOURCE_RANK: u64 = 1_000;
const ENTRY: &str = "mod-a/tree";
// At 1,024 references per file, the largest fixture fills 11 index pieces.
const LARGEST_INDEX_PIECES: u64 = 11;

fn numbered(n: u64) -> [u8; 16] {
    u128::from(n).to_be_bytes()
}

fn plane_three_fixture(marker: u8) -> Option<UploadRetryFixture> {
    fleet_worker_fixture_with_bindings(
        [marker; 16],
        HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    )
}

fn interrupt_first_upload(state: &EngramState, params: &serde_json::Value) {
    let mut interrupt = params.clone();
    interrupt["testStopAfterFirstUpload"] = json!(true);
    let error = state.backup_publish(&interrupt).unwrap_err();
    assert!(
        error.1.contains("test stop after first confirmed upload"),
        "{error:?}"
    );
}

/// Stage a signed backup directly, independently of the capture admission gate.
/// The first objects are reused from a separately seeded cloud source; two
/// actual chunks and the actual manifest still have to cross the upload path.
fn stage(state: &EngramState, objects: u64, all_local: bool) -> GenerationRow {
    let ks = state.enrollment().unwrap();
    let bmk = ks.bmk_for_epoch(0).unwrap();
    let store = state.store.as_ref().unwrap();
    let rank = store.reserve_generation().unwrap();
    let sequence = rank.device_seq();
    let pub_id = numbered(u64::MAX - sequence);
    let manifest = [sequence as u8; 16];
    let dir = state
        .keystore
        .as_ref()
        .unwrap()
        .data_dir()
        .join("staging")
        .join(hex16(&pub_id));
    std::fs::create_dir_all(&dir).unwrap();
    let seal = |id, kind, encoding, plaintext: &[u8]| {
        let context = ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch: 0,
            object_type: kind,
            object_id: id,
            encoding,
        };
        let wire = envelope::seal(&bmk, &context, &[0x21; 24], plaintext).unwrap();
        std::fs::write(dir.join(hex16(&id)), &wire).unwrap();
        wire
    };
    let pseudonym = engram_core::account::entry_pseudonym(
        &engram_core::account::derive_entry_pseudonym_key(&bmk),
        ENTRY,
    );
    let mut declaration = PublicationDeclaration {
        entries: vec![PublicationEntry {
            entry_pseudonym: pseudonym,
            disposition: PublicationDisposition::Captured,
            object_count: objects - 1,
        }],
        closure: Vec::new(),
        support: Vec::new(),
    };
    let mut pin_ids = Vec::new();
    let mut upload_ids = Vec::new();
    let mut items = Vec::new();
    let mut staged = Vec::new();
    let payload_end = if all_local {
        objects - LARGEST_INDEX_PIECES
    } else {
        objects
    };
    for (part, ids) in (1..payload_end)
        .collect::<Vec<_>>()
        .chunks(1_024)
        .enumerate()
    {
        let mut data = Vec::new();
        let mut chunks = Vec::new();
        let mut digest = blake3::Hasher::new();
        for &n in ids {
            let id = numbered(n);
            let bytes = n.to_be_bytes();
            digest.update(&bytes);
            let fresh = n >= payload_end - 2;
            let (wire_len, wire_b3) = if fresh || all_local {
                let wire = seal(id, ObjectType::Chunk, Encoding::Raw, &bytes);
                (wire.len() as u64, *blake3::hash(&wire).as_bytes())
            } else {
                (1, [0; 32])
            };
            let obj = ObjRef {
                object_id: id,
                digest: *blake3::hash(&bytes).as_bytes(),
                encoding_id: Encoding::Raw as u8,
                key_epoch: 0,
                raw_len: bytes.len() as u64,
                wire_len,
                wire_b3,
            };
            chunks.push(ChunkRef {
                object_type: ObjectType::Chunk,
                object_id: id,
                digest: obj.digest,
                raw_len: obj.raw_len,
                encoding_id: obj.encoding_id,
                key_epoch: 0,
                slice: None,
                wire_len: Some(wire_len),
                wire_b3: Some(wire_b3),
                staged_locally: fresh || all_local,
            });
            data.push(DataRef::Whole { obj });
            declaration.closure.push(PublishClaim {
                object_id: id,
                object_type: ObjectType::Chunk as u8,
                wire_len,
                wire_b3,
            });
            declaration.support.push(PublicationSupport {
                entry_pseudonym: pseudonym,
                object_id: id,
            });
            if fresh || all_local {
                upload_ids.push(id);
            } else {
                pin_ids.push(id);
            }
        }
        let path = format!("part-{part:03}");
        let raw_len = ids.len() as u64 * 8;
        let digest = *digest.finalize().as_bytes();
        items.push(Item {
            path: path.clone(),
            kind: ItemKind::File,
            mode: 0o644,
            raw_len,
            digest,
            data,
            symlink_target: String::new(),
        });
        staged.push(StagedItem {
            path,
            mode: 0o644,
            raw_len,
            digest,
            is_db: false,
            chunks,
            closure_only: Vec::new(),
        });
    }
    let head = store.newest_publication_head().unwrap();
    let entries = [Entry {
        entry_id: ENTRY.into(),
        adapter_version: 1,
        class: 0,
        capture_stamp: 0,
        cursor_authority: 0,
        items,
    }];
    let header = CommitHeader {
        fmt_features: 0,
        writer_device_id: ks.device_pseudonym,
        writer_device_seq: sequence,
        control_head: ks.control_head,
        parents: vec![],
        key_epoch: 0,
        entries_hash: [0; 32],
        state_root: [0; 32],
        checkpoint: false,
        checkpoint_anchors: vec![],
        header_archives: vec![],
    };
    let device = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let mut additional = vec![manifest];
    let (commit, plaintext) = if all_local {
        use engram_core::commit::{pack_index, seal_index_piece};
        let packed = pack_index(&entries).unwrap();
        assert_eq!(packed.pieces.len() as u64, LARGEST_INDEX_PIECES);
        let rows = packed
            .pieces
            .iter()
            .enumerate()
            .map(|(i, piece)| {
                let id = numbered(payload_end + i as u64);
                let sealed =
                    seal_index_piece(&bmk, ks.account_id, ks.keyset_id, 0, id, &[0x51; 24], piece)
                        .unwrap();
                std::fs::write(dir.join(hex16(&id)), &sealed.wire).unwrap();
                declaration.closure.push(PublishClaim {
                    object_id: id,
                    object_type: ObjectType::IndexPiece as u8,
                    wire_len: sealed.row.wire_len,
                    wire_b3: sealed.row.wire_b3,
                });
                declaration.support.push(PublicationSupport {
                    entry_pseudonym: pseudonym,
                    object_id: id,
                });
                additional.push(id);
                upload_ids.push(id);
                sealed.row
            })
            .collect();
        let root = packed.into_root(rows).unwrap();
        let commit = SignedCommit::build_pieced(header, &entries, &root, &device).unwrap();
        let plaintext = commit.to_pieced_root_plaintext(&root).unwrap();
        (commit, plaintext)
    } else {
        let commit = SignedCommit::build(header, &entries, &device).unwrap();
        let plaintext = commit.to_manifest_plaintext(&entries).unwrap();
        (commit, plaintext)
    };
    let root = seal(manifest, ObjectType::Manifest, Encoding::Zstd, &plaintext);
    assert_eq!(declaration.closure.len() as u64 + 1, objects);
    let journal = Journal {
        module_id: "mod-a".into(),
        entries: [(ENTRY.to_string(), staged)].into(),
        publication: Some(PublicationPlan {
            declaration,
            upload_ids,
            pin_ids,
            expected_head: head.map(|h| StagedCommitRef {
                object_id: h.object_id,
                commit_hash: h.commit_hash,
                key_epoch: h.key_epoch,
                encoding_id: h.encoding_id,
            }),
        }),
        complete: true,
        ..Default::default()
    };
    Staging {
        bmk: &bmk,
        chunker_bmk_epoch0: &bmk,
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        key_epoch: 0,
        dir,
    }
    .write_journal(&journal, &mut || [0x22; 16], &additional)
    .unwrap();
    store
        .record_generation_full(
            rank,
            pub_id,
            commit.commit_hash(),
            manifest,
            0,
            ChunkPolicy::ContentDefined,
            1,
            root.len() as u64,
            &[],
            None,
        )
        .unwrap();
    store.generation(Some(sequence)).unwrap().unwrap()
}

fn seed_reuse_source(
    worker: &WorkerHarness,
    state: &EngramState,
    staged: &GenerationRow,
    objects: u64,
) {
    use engram_core::cloud::v3::{publish_wire::Source, session::Hex};
    let ks = state.enrollment().unwrap();
    let mut client = worker.client_for_account(ks.account_id).unwrap();
    client
        .mint_worker_token(
            ks.account_id,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            ks.control_head,
            ks.account_generation,
        )
        .unwrap();
    let response = client
        .post_v2_with_timeout(
            ks.account_id,
            "test-v3",
            &json!({"operation":"sweep_fixture", "data":{
                "action":"seed_retained", "device":hex16(&ks.device_pseudonym),
                "rank":SOURCE_RANK, "start":1, "count":objects - 3,
            }}),
            V2Credential::WorkerToken,
            Duration::from_secs(300),
        )
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    let sources = vec![Source {
        device: Hex(ks.device_pseudonym),
        rank: SOURCE_RANK,
    }];
    state
        .store
        .as_ref()
        .unwrap()
        .put_publication_sources(staged.pub_id, &serde_json::to_vec(&sources).unwrap())
        .unwrap();
}

fn progress(store: &EngramStore, row: &GenerationRow) -> impl Eq + std::fmt::Debug {
    let attempt = store.publication_attempt(row.device_seq).unwrap();
    let pub_id = attempt
        .as_ref()
        .map_or(row.pub_id, |attempt| attempt.pub_id);
    (
        attempt,
        store.publication_sources(pub_id).unwrap(),
        store.publication_reservation(pub_id).unwrap(),
        store.publication_claim_batches(pub_id).unwrap(),
        store.publication_upload_receipts(pub_id).unwrap(),
    )
}

fn op(request: &engram_worker_harness::proxy::ProxiedRequest) -> Option<&str> {
    request.json_body.as_ref()?["request"]["op"].as_str()
}

#[test]
fn same_waiting_order_and_restart_recovery_on_both_sides_of_the_old_limit() {
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
    struct ResetClock;
    impl Drop for ResetClock {
        fn drop(&mut self) {
            cloud::TEST_RESERVATION_CLOCK.set(None);
        }
    }
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (marker, objects) in [(0xc2, OLD_LIMIT + 1), (0xc1, OLD_LIMIT)] {
        let Some((worker, home, state, mut params)) = plane_three_fixture(marker) else {
            return;
        };
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        params["workerUrl"] = json!(proxy.url());
        write_fleet_module(&home, "mod-a", "mod-a/tree", 1);
        let ordinary = state
            .backup_run_management(&json!({"captureOnly":true}))
            .unwrap();
        let older = state
            .store
            .as_ref()
            .unwrap()
            .generation(ordinary["generation"].as_u64())
            .unwrap()
            .unwrap();
        let pending = stage(&state, objects, false);
        seed_reuse_source(&worker, &state, &pending, objects);
        let store = state.store.as_ref().unwrap();
        let order = EngramState::staged_upload_order(store).unwrap();
        assert_eq!(
            order.iter().map(|g| g.device_seq).collect::<Vec<_>>(),
            [pending.device_seq, older.device_seq]
        );

        interrupt_first_upload(&state, &params);
        let evidence = progress(store, &pending);
        assert_eq!(
            store
                .publication_upload_receipts(pending.pub_id)
                .unwrap()
                .len(),
            1
        );
        let expiry = store
            .publication_reservation(pending.pub_id)
            .unwrap()
            .unwrap()
            .expires_at;
        let first = proxy
            .take_requests()
            .into_iter()
            .find(|r| r.method == "PUT")
            .unwrap()
            .path;

        // A failed attempt to publish another backup establishes no new head.
        proxy.set_fault(Some(Box::new(|r| {
            (op(r) == Some("v3.commit")).then_some(ProxyFault::InternalError)
        })));
        let mut other = params.clone();
        other["generation"] = json!(older.device_seq);
        assert!(state.backup_publish(&other).is_err());
        assert!(proxy
            .take_requests()
            .iter()
            .any(|r| op(r) == Some("v3.commit") && r.fault == Some(ProxyFault::InternalError)));
        assert_eq!(progress(store, &pending), evidence);
        assert!(staging_dir_of(&state, &pending).is_dir());
        proxy.set_fault(None);

        let vault = state.keystore.as_ref().unwrap().test_vault();
        drop(state);
        let (data, mut state) = ceremony_test_state_at(home.join("engram"));
        state.keystore = Some(keystore::KeystoreFile::with_vault(&data, Arc::new(vault)));
        state.settings.test_cloud_url(&proxy.url());
        let store = state.store.as_ref().unwrap();
        let account = state.enrollment().unwrap().account_id;
        assert_eq!(progress(store, &pending), evidence);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let state = Arc::new(state);
        let store = state.store.as_ref().unwrap();
        store
            .with_backup_app_write(account, |write| {
                write.put_pause(engram_store::BackupPause {
                    started_at_ms: backup_app::now_ms(),
                    until_at_ms: None,
                })
            })
            .unwrap();
        assert!(!runtime.block_on(drain_staged_backlog(Arc::clone(&state), params.clone())));
        assert_eq!(progress(store, &pending), evidence);

        let clock = Arc::new(AtomicU64::new(expiry - 30 * 60 * 1_000));
        cloud::TEST_RESERVATION_CLOCK.set(Some(Arc::clone(&clock)));
        let _reset = ResetClock;
        let simulated_time = Arc::clone(&clock);
        proxy.set_fault(Some(Box::new(move |r| {
            (r.path.starts_with("/o/") || r.path.ends_with("/publish"))
                .then(|| ProxyFault::ForwardAt(simulated_time.load(SeqCst)))
        })));
        state.extend_waiting_reservations(&params);
        let after = store
            .publication_reservation(pending.pub_id)
            .unwrap()
            .unwrap();
        assert!(
            after.expires_at > expiry,
            "the waiting reservation must be extended"
        );
        clock.store(expiry + 60_000, SeqCst);
        store
            .with_backup_app_write(account, |write| write.clear_pause())
            .unwrap();
        proxy.take_requests();
        assert!(runtime.block_on(drain_staged_backlog(Arc::clone(&state), params)));
        assert!(proxy
            .take_requests()
            .iter()
            .all(|r| r.method != "PUT" || r.path != first));
        assert!(
            store
                .generation(Some(pending.device_seq))
                .unwrap()
                .unwrap()
                .published
        );
        assert!(store.generation(Some(older.device_seq)).unwrap().is_none());
        drop(state);
        std::fs::remove_dir_all(&home).unwrap();
    }
}

#[test]
fn a_partial_publication_keeps_waiting_records_until_a_new_full_backup_lands() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (marker, objects) in [(0xd2, OLD_LIMIT + 1), (0xd1, OLD_LIMIT)] {
        let Some((worker, home, state, mut params)) = plane_three_fixture(marker) else {
            return;
        };
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        let store = state.store.as_ref().unwrap();
        let pending = stage(&state, objects, false);
        seed_reuse_source(&worker, &state, &pending, objects);
        params["workerUrl"] = json!(proxy.url());
        interrupt_first_upload(&state, &params);
        assert_eq!(
            store
                .publication_upload_receipts(pending.pub_id)
                .unwrap()
                .len(),
            1
        );
        let evidence = progress(store, &pending);
        write_fleet_module(&home, "mod-a", ENTRY, 1);
        let source = home.join("mod-a");
        let catalog = source.join("engram-catalog.json");
        let partial = state
            .backup_run_management(&json!({
                "captureOnly":true, "descriptorPath":catalog, "sourceRoot":source,
            }))
            .unwrap();
        let partial_seq = partial["generation"].as_u64().unwrap();
        assert!(
            !store
                .generation(Some(partial_seq))
                .unwrap()
                .unwrap()
                .full_backup
        );

        // Explicit publication of a partial plan can overtake a full plan.
        // Its new head is real, but it does not replace the full backup.
        params["generation"] = json!(partial_seq);
        assert_eq!(state.backup_publish(&params).unwrap()["published"], true);
        assert_eq!(progress(store, &pending), evidence);
        assert!(staging_dir_of(&state, &pending).is_dir());

        let newer = state
            .backup_run_management(&json!({"captureOnly":true}))
            .unwrap();
        let newer_seq = newer["generation"].as_u64().unwrap();
        params["generation"] = json!(newer_seq);
        assert_eq!(state.backup_publish(&params).unwrap()["published"], true);
        assert!(store
            .generation(Some(pending.device_seq))
            .unwrap()
            .is_none());
        assert!(!staging_dir_of(&state, &pending).exists());
        assert!(store
            .publication_attempt(pending.device_seq)
            .unwrap()
            .is_none());
        assert!(store
            .publication_reservation(pending.pub_id)
            .unwrap()
            .is_none());
        assert!(store
            .publication_upload_receipts(pending.pub_id)
            .unwrap()
            .is_empty());
        drop(state);
        std::fs::remove_dir_all(&home).unwrap();
    }
}

#[test]
fn the_drain_passes_a_retired_large_plan_before_uploading_the_next_one() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, home, state, params)) = plane_three_fixture(0xd5) else {
        return;
    };
    write_fleet_module(&home, "mod-a", ENTRY, 1);
    let ordinary = state
        .backup_run_management(&json!({"captureOnly":true}))
        .unwrap()["generation"]
        .as_u64()
        .unwrap();
    let pending = stage(&state, OLD_LIMIT + 1, false);
    std::fs::remove_dir_all(staging_dir_of(&state, &pending)).unwrap();
    let state = Arc::new(state);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    assert!(runtime.block_on(drain_staged_backlog(Arc::clone(&state), params)));
    let store = state.store.as_ref().unwrap();
    assert!(store.generation(Some(ordinary)).unwrap().unwrap().published);
    assert!(store
        .generation(Some(pending.device_seq))
        .unwrap()
        .is_none());
    assert_eq!(
        state.health_report().2["lastStagedRetirement"]["generation"],
        pending.device_seq
    );
    drop(state);
    std::fs::remove_dir_all(&home).unwrap();
}

#[test]
#[ignore = "run cargo test --locked -p engram-module --bin ck-engram largest_backup_reads_verifies_restores_and_exports_locally -- --ignored --nocapture"]
fn largest_backup_reads_verifies_restores_and_exports_locally() {
    let _kdf = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let objects = engram_core::cloud::v3::publish_wire::MAX_CLOSURE;
    let pending = stage(&state, objects, true);
    let rank = pending.device_seq;
    let payload_end = objects - LARGEST_INDEX_PIECES;
    let verified = state.backup_verify(&json!({"generation":rank})).unwrap();
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(verified["chunksChecked"], payload_end - 1, "{verified}");

    let last = (payload_end - 2) / 1_024;
    let file = format!("part-{last:03}");
    let expected = ((last * 1_024 + 1)..payload_end)
        .flat_map(u64::to_be_bytes)
        .collect::<Vec<_>>();
    let folder = engram_core::restore::restore_entry_key(ENTRY).unwrap();
    for (name, selected) in [("selected", true), ("entire", false)] {
        let target = home.join(name);
        let mut params = json!({"generation":rank, "targetRoot":target});
        if selected {
            params["paths"] = json!([format!("{ENTRY}/{file}")]);
        }
        state.restore_run(&params).unwrap();
        let entry_dir = target.join(&folder);
        assert_eq!(std::fs::read(entry_dir.join(&file)).unwrap(), expected);
        assert_eq!(
            std::fs::read_dir(entry_dir).unwrap().count(),
            if selected { 1 } else { last as usize + 1 }
        );
    }

    let exported = export::export_generation(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
        &state.enrollment().unwrap(),
        &ExportObjectReader::default(),
        rank,
        &home.join("exported"),
    )
    .unwrap();
    assert!(exported.missing.is_empty(), "{:?}", exported.missing);
    assert_eq!(exported.objects, objects);
    drop(state);
    std::fs::remove_dir_all(&home).unwrap();
}

#[test]
fn a_backup_over_the_services_limit_waits_before_its_first_upload() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, home, state, mut params)) = plane_three_fixture(0xc5) else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    params["workerUrl"] = json!(proxy.url());
    // The manifest counts: with it, this backup has one object too many.
    let pending = stage(&state, OLD_LIMIT + 1, false);
    let store = state.store.as_ref().unwrap();
    let evidence = progress(store, &pending);
    for limit in [None, Some(OLD_LIMIT)] {
        proxy.set_fault(Some(Box::new(move |r| {
            r.path
                .ends_with("/health")
                .then_some(ProxyFault::ObjectLimit(limit))
        })));
        let error = state.backup_publish(&params).unwrap_err();
        assert_eq!(error.0, BACKUP_SERVICE_UPDATE_CODE, "{error:?}");
        assert!(error.1.contains("65536 objects"), "{error:?}");
        assert!(proxy
            .take_requests()
            .iter()
            .all(|r| !r.path.starts_with("/o/") && op(r) != Some("v3.reserve")));
        assert_eq!(progress(store, &pending), evidence);
        assert!(staging_dir_of(&state, &pending).is_dir());
    }

    seed_reuse_source(&worker, &state, &pending, OLD_LIMIT + 1);
    proxy.set_fault(Some(Box::new(|r| {
        r.path
            .ends_with("/health")
            .then_some(ProxyFault::ObjectLimit(Some(OLD_LIMIT + 1)))
    })));
    state.backup_publish(&params).unwrap();
    assert!(
        store
            .generation(Some(pending.device_seq))
            .unwrap()
            .unwrap()
            .published
    );
    drop(state);
    std::fs::remove_dir_all(&home).unwrap();
}

#[test]
#[ignore = "use a v0.1.3 Worker build cache; run cargo test --locked -p engram-module --bin ck-engram larger_backup_waits_on_the_released_worker -- --ignored --nocapture"]
fn larger_backup_waits_on_the_released_worker() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, home, state, mut params)) = plane_three_fixture(0xd4) else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    params["workerUrl"] = json!(proxy.url());
    let target = cloud::CloudTarget::new(
        worker.base_url(),
        params["accountJwt"].as_str().unwrap().into(),
        None,
    );
    assert_eq!(
        target.backup_object_limit().unwrap(),
        OLD_LIMIT,
        "requires the v0.1.3 Worker"
    );
    write_fleet_module(&home, "mod-a", ENTRY, 1);
    assert_eq!(
        state.backup_run_management(&params).unwrap()["published"],
        true
    );
    let older = state
        .backup_run_management(&json!({"captureOnly":true}))
        .unwrap()["generation"]
        .as_u64()
        .unwrap();
    let pending = stage(&state, OLD_LIMIT + 1, false);
    let store = state.store.as_ref().unwrap();
    let evidence = progress(store, &pending);
    proxy.take_requests();
    let error = state.backup_publish(&params).unwrap_err();
    assert_eq!(error.0, BACKUP_SERVICE_UPDATE_CODE);
    assert!(
        error.1.contains("backup service to be updated"),
        "{error:?}"
    );
    assert_eq!(progress(store, &pending), evidence);
    assert!(staging_dir_of(&state, &pending).is_dir());
    assert!(proxy
        .take_requests()
        .iter()
        .all(|r| r.method != "PUT" && op(r) != Some("v3.reserve")));

    let state = Arc::new(state);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    assert!(!runtime.block_on(drain_staged_backlog(Arc::clone(&state), params.clone())));
    let store = state.store.as_ref().unwrap();
    assert!(!store.generation(Some(older)).unwrap().unwrap().published);
    assert_eq!(progress(store, &pending), evidence);
    assert!(staging_dir_of(&state, &pending).is_dir());
    let (_, health, _, _) = state.health_report_with_summary();
    assert!(health.contains("backup service to be updated"), "{health}");
    let overview = state.backup_overview(&params).unwrap();
    assert!(
        overview["sentence"]
            .as_str()
            .unwrap()
            .contains("backup service to be updated"),
        "{overview}"
    );

    let newer = state
        .backup_run_management(&json!({"captureOnly":true}))
        .unwrap()["generation"]
        .as_u64()
        .unwrap();
    assert!(runtime.block_on(drain_staged_backlog(Arc::clone(&state), params)));
    assert!(store.generation(Some(newer)).unwrap().unwrap().published);
    assert!(store
        .generation(Some(pending.device_seq))
        .unwrap()
        .is_none());
    drop(state);
    std::fs::remove_dir_all(&home).unwrap();
}
