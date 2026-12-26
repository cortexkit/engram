use crate::test_support::*;
use crate::*;

#[path = "finalization_reference.rs"]
mod finalization_reference;

/// A restore's pin release runs on a detached thread that still holds a
/// `CloudTarget` clone, which keeps the store open. The store's writer lease
/// is released only after its SQLite connections close, so taking and dropping
/// that lease once proves `store.db` is closed; Windows refuses to delete an
/// open database. Panics rather than hiding a handle that never closes.
fn wait_for_store_closed(store_dir: &std::path::Path) {
    let descriptor = ceremony_test_storage_descriptor(store_dir);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
    loop {
        match cortexkit_store::acquire_store_lease(&descriptor) {
            Ok(lease) => {
                drop(lease);
                return;
            }
            Err(cortexkit_store::StoreError::Lease(cortexkit_store::LeaseError::Held {
                ..
            })) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "store lease at {} is still held after dropping state",
                    store_dir.display()
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(error) => panic!("store lease at {} failed: {error:?}", store_dir.display()),
        }
    }
}

fn assert_finalization_bytes_match_legacy(
    state: &EngramState,
    row: &engram_store::GenerationRow,
    journal: &engram_core::staging::Journal,
    entries: &[engram_core::commit::Entry],
    manifest_wire: &[u8],
    dir: &std::path::Path,
) {
    use engram_core::envelope::{open, Encoding, ObjectContext, ObjectType};
    let ks = state.enrollment().unwrap();
    let bmk = ks.bmk_for_epoch(row.key_epoch).unwrap();
    let open_object = |object_id, object_type, wire: &[u8]| {
        open(
            &bmk,
            &ObjectContext {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                key_epoch: row.key_epoch,
                object_id,
                object_type,
                encoding: Encoding::Zstd,
            },
            wire,
        )
        .unwrap()
    };
    // Replay the old path with the captured identities, not fresh randomness.
    let split_initial = finalization_reference::journal_to_entries(
        journal,
        &engram_core::dedup::DedupMap::default(),
        row.key_epoch,
        entries[0].capture_stamp,
    )
    .unwrap();
    let packed = engram_core::commit::pack_index(&split_initial.entries).unwrap();
    let piece_rows = pieced_root_rows(state, row);
    assert_eq!(packed.pieces.len(), piece_rows.len());
    for (plaintext, piece) in packed.pieces.iter().zip(&piece_rows) {
        let wire = std::fs::read(dir.join(hex16(&piece.object_id))).unwrap();
        assert_eq!(
            *plaintext,
            open_object(piece.object_id, ObjectType::IndexPiece, &wire),
            "index piece bytes differ from pre-change finalization"
        );
    }
    let pieced_root = packed.into_root(piece_rows.clone()).unwrap();
    let device_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let header = staged_manifest_commit(state, row).header;
    let commit = engram_core::commit::SignedCommit::build_pieced(
        header.clone(),
        &split_initial.entries,
        &pieced_root,
        &device_key,
    )
    .unwrap();
    assert_eq!(
        commit.to_pieced_root_plaintext(&pieced_root).unwrap(),
        open_object(row.manifest_object_id, ObjectType::Manifest, manifest_wire),
        "manifest root bytes differ from pre-change finalization"
    );
    let new_piece_ids: Vec<_> = piece_rows.iter().map(|piece| piece.object_id).collect();
    let split =
        finalization_reference::extend_closure(split_initial, &pieced_root, &new_piece_ids, &[])
            .unwrap();
    let declaration =
        engram_core::publish::publication_declaration(&split, &ks.bmk_for_epoch(0).unwrap())
            .unwrap();
    let plan = journal.publication.as_ref().unwrap();
    assert_eq!(plan.declaration, declaration);
    assert_eq!(plan.upload_ids, split.upload_ids);
    assert_eq!(plan.pin_ids, split.pin_ids);
    let mut expected_journal = journal.clone();
    expected_journal.publication = Some(engram_core::staging::PublicationPlan {
        declaration,
        upload_ids: split.upload_ids,
        pin_ids: split.pin_ids,
        expected_head: plan.expected_head.clone(),
    });
    let actual_frame = std::fs::read(dir.join("journal.bin")).unwrap();
    assert_eq!(&actual_frame[..4], b"EJ03");
    let actual_plaintext = open_object(
        actual_frame[4..20].try_into().unwrap(),
        ObjectType::StagingJournal,
        &actual_frame[20..],
    );
    // A separate staging directory prevents the reference writer from replacing
    // the production journal that the rest of the capture test inspects.
    let reference_dir = dir.join("reference");
    std::fs::create_dir(&reference_dir).unwrap();
    for object_id in &expected_journal.publication.as_ref().unwrap().upload_ids {
        let name = hex16(object_id);
        std::fs::hard_link(dir.join(&name), reference_dir.join(&name)).unwrap();
    }
    let staging = engram_core::staging::Staging {
        bmk: &bmk,
        chunker_bmk_epoch0: &ks.bmk_for_epoch(0).unwrap(),
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        key_epoch: row.key_epoch,
        dir: reference_dir,
    };
    staging
        .write_journal(&expected_journal, &mut || [0x97; 16], &new_piece_ids)
        .unwrap();
    let expected_frame = std::fs::read(staging.dir.join("journal.bin")).unwrap();
    assert_eq!(
        actual_plaintext,
        open_object(
            expected_frame[4..20].try_into().unwrap(),
            ObjectType::StagingJournal,
            &expected_frame[20..],
        ),
        "staging journal plaintext differs from pre-change finalization"
    );
}

#[test]
fn manifest_upload_limit_skip_cause_still_decodes_from_stored_history() {
    // The repo-dropping fallback is gone, but generations written by the
    // previous build still carry this skip cause in their ledger rows.
    let skip: engram_store::GenerationCaptureSkip = serde_json::from_str(
        r#"{"entry_id":"repo/checkout/docs","cause":"manifest_upload_limit","reason":"old"}"#,
    )
    .expect("old manifest_upload_limit skip must still decode");
    assert_eq!(
        skip.cause,
        engram_store::GenerationCaptureSkipCause::ManifestUploadLimit
    );
    assert_eq!(skip.cause.as_str(), "manifest_upload_limit");
}

#[test]
fn pieced_small_limit_keeps_all_entries_with_consistent_inventory() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, params)) = upload_retry_fixture([0xc1; 16]) else {
        return;
    };
    let repo_ids = add_manifest_pressure_repos(&path, &state);
    // Staged first and published below: the comparison with the reference
    // writer needs every staged object, and publishing deletes the data ones.
    let mut stage_only = params.clone();
    stage_only["stageOnly"] = json!(true);
    let run = state
        .backup_run_inner_with_manifest_limit(
            &stage_only,
            &mut None,
            SMALL_MANIFEST_LIMIT,
            engram_store::CaptureCaller::Management,
        )
        .expect("pieced root stays under a small limit with all entries kept");
    assert_eq!(run["entries"], 3);
    let journal = run_journal(&state, &run);
    let mut expected_ids = vec!["configs/tree".to_string()];
    expected_ids.extend(repo_ids.iter().cloned());
    expected_ids.sort();
    assert_eq!(
        journal.entries.keys().cloned().collect::<Vec<_>>(),
        expected_ids
    );
    assert!(journal.filetree.contains_key("configs/tree"));
    let store = state.store.as_ref().unwrap();
    let generation = run["generation"].as_u64();
    let row = store.generation(generation).unwrap().unwrap();
    let ks = state.enrollment().unwrap();
    let dir = state
        .keystore
        .as_ref()
        .unwrap()
        .data_dir()
        .join("staging")
        .join(hex16(&row.pub_id));
    let wire = std::fs::read(dir.join(hex16(&row.manifest_object_id))).unwrap();
    assert!(wire.len() as u64 <= SMALL_MANIFEST_LIMIT);
    let mut fetch_piece = {
        let dir = dir.clone();
        move |object_id: [u8; 16]| -> Result<Option<Vec<u8>>, String> {
            let name = hex16(&object_id);
            match read_staged_file_optional(&dir.join(&name)) {
                Ok(wire) => Ok(wire),
                Err(problem) => Err(problem),
            }
        }
    };
    let entries = decode_generation_manifest(&row, &ks, &wire, &mut fetch_piece).unwrap();
    let mut entry_ids: Vec<&str> = entries
        .iter()
        .map(|entry| entry.entry_id.as_str())
        .collect();
    entry_ids.sort();
    assert_eq!(entry_ids, expected_ids);
    assert_finalization_bytes_match_legacy(&state, &row, &journal, &entries, &wire, &dir);
    assert_eq!(state.backup_publish(&params).unwrap()["published"], true);
    let row = store.generation(generation).unwrap().unwrap();
    assert!(row.published);
    assert_eq!(row.entry_count, 3);
    let skips = row.capture_skips.as_ref().unwrap();
    assert!(
        skips
            .iter()
            .all(|skip| skip.cause.as_str() != "manifest_upload_limit"),
        "pieced capture drops nothing, so no manifest_upload_limit skip is recorded"
    );
    let status = state.status(&json!({}));
    assert_eq!(status["repoBackup"]["skips"].as_array().unwrap().len(), 0);
    let _commit = staged_manifest_commit(&state, &row);
    let split = engram_core::publish::journal_to_entries(
        &journal,
        &engram_core::dedup::DedupMap::default(),
        row.key_epoch,
        0,
    )
    .unwrap();
    let plan = journal.publication.as_ref().unwrap();
    // The pieced capture must declare index pieces as closure members with
    // support edges, and the journaled upload and pin sets must cover the
    // declared closure. This is a first generation, so nothing is pinned.
    let piece_claims: Vec<_> = plan
        .declaration
        .closure
        .iter()
        .filter(|claim| claim.object_type == engram_core::envelope::ObjectType::IndexPiece as u8)
        .collect();
    assert!(
        !piece_claims.is_empty(),
        "pieced capture must declare index pieces"
    );
    let declared: std::collections::BTreeSet<[u8; 16]> = plan
        .declaration
        .closure
        .iter()
        .map(|claim| claim.object_id)
        .collect();
    let inventoried: std::collections::BTreeSet<[u8; 16]> = plan
        .upload_ids
        .iter()
        .chain(plan.pin_ids.iter())
        .copied()
        .collect();
    assert_eq!(declared, inventoried);
    assert!(plan.pin_ids.is_empty());
    assert!(!plan.declaration.support.is_empty());
    assert_eq!(plan.declaration.entries.len(), 3);
    assert_eq!(
        row.generation_closure_objects,
        Some(declared.len() as u64 + 1)
    );
    // Three entries plus the one line that counts the shared pieces once.
    let closure_entries = row.generation_closure_entries.as_ref().unwrap();
    assert_eq!(closure_entries.len(), 4);
    assert_eq!(
        closure_entries.get("(index pieces)"),
        Some(&(piece_claims.len() as u64))
    );
    // Three payload entries plus the one line that counts new pieces once.
    // The generation total equals the payload objects plus the new pieces.
    let entry_new = row.entry_new.as_ref().unwrap();
    let mut expected_new_keys = expected_ids.clone();
    expected_new_keys.push("(index pieces)".to_string());
    expected_new_keys.sort();
    let mut actual_new_keys: Vec<String> = entry_new.keys().cloned().collect();
    actual_new_keys.sort();
    assert_eq!(actual_new_keys, expected_new_keys);
    let payload_new_objects: u64 = expected_ids
        .iter()
        .map(|id| entry_new.get(id).unwrap().new_objects)
        .sum();
    let piece_new_objects = entry_new.get("(index pieces)").unwrap().new_objects;
    assert_eq!(
        row.new_objects,
        Some(payload_new_objects + piece_new_objects)
    );
    assert_eq!(piece_new_objects, piece_claims.len() as u64);
    let payload_ids = split
        .closure
        .values()
        .flatten()
        .map(|reference| reference.object_id)
        .collect::<std::collections::BTreeSet<_>>();
    let map = load_dedup_map(store, &ks).unwrap();
    assert!(map
        .rows
        .values()
        .all(|value| payload_ids.contains(&value.object_id)));
    // Rebuild the reuse truth from the published head, including pack members,
    // rather than trusting only the persisted whole-object cache.
    let DedupRebuildOutcome::Resolved { map: rebuilt, .. } = state
        .rebuild_dedup_map_from_published(
            store,
            state.keystore.as_ref().unwrap(),
            &ks,
            &row,
            None,
            false,
        )
    else {
        panic!("published module head must rebuild");
    };
    assert!(rebuilt
        .members
        .keys()
        .all(|(entry, _)| expected_ids.contains(&entry.to_string())));
    assert!(rebuilt
        .rows
        .values()
        .all(|value| payload_ids.contains(&value.object_id)));
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
    drop(worker);
}

#[cfg(unix)]
#[test]
fn repo_discovery_timeout_bounds_capture_and_status_and_preserves_other_roots() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{mpsc, Arc};
    use std::time::{Duration, Instant};

    // Enough for the fake Git to write its line, also on a Mac, which checks a new
    // program before its first start. Nobody waits for its 30 seconds.
    const TIMEOUT: Duration = Duration::from_secs(1);
    const BOUND: Duration = Duration::from_secs(20);

    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let state = Arc::new(state);
    let stuck = repos::tests::unlinked_dir(&data_home).join("stuck-checkout");
    let healthy = repos::tests::unlinked_dir(&data_home).join("healthy-checkout");
    // Git is only asked about a checkout with a list.
    repos::tests::init_repo(&stuck, "docs/\n");
    repos::tests::init_repo(&healthy, "docs/\n");
    std::fs::create_dir_all(healthy.join("docs")).unwrap();
    std::fs::write(healthy.join("docs/note"), b"still captured").unwrap();

    let calls = data_home.join("fake-git-calls");
    let fake_git = data_home.join("fake-git");
    std::fs::write(
        &fake_git,
        format!("#!/bin/sh\necho $$ >> {}\nexec sleep 30\n", calls.display()),
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&fake_git).unwrap().permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(&fake_git, permissions).unwrap();
    let _fake = repos::tests::install_fake_git(&stuck, fake_git, TIMEOUT);
    register_test_roots(&state, vec![stuck.clone(), healthy.clone()]);

    let (reply_tx, reply_rx) = mpsc::channel();
    let capture_state = Arc::clone(&state);
    std::thread::spawn(move || {
        let started = Instant::now();
        let reply = capture_state.backup_run_management(&json!({"captureOnly": true}));
        let _ = reply_tx.send((started.elapsed(), reply));
    });
    let (capture_elapsed, run) = reply_rx
        .recv_timeout(BOUND)
        .expect("an unreadable bound root must not block capture");
    let run = run.expect("the healthy root must still be captured");
    assert!(
        capture_elapsed < BOUND,
        "capture exceeded the test's discovery bound"
    );
    let journal = run_journal(&state, &run);
    assert!(
        journal
            .entries
            .contains_key(&repos::entry_id(&healthy, "docs")),
        "the readable checkout was captured"
    );
    assert!(
        journal.entries.keys().all(|id| !id.starts_with(&format!(
            "repo/{}",
            crate::hex_bytes(stuck.to_string_lossy().as_bytes())
        ))),
        "the timed-out checkout was not captured"
    );
    let generation = state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(run["generation"].as_u64().unwrap()))
        .unwrap()
        .unwrap();
    let capture_skip = generation
        .capture_skips
        .as_deref()
        .unwrap()
        .iter()
        .find(|skip| skip.cause.as_str() == "repo_root_unreadable")
        .expect("capture records the timed-out root");
    assert_eq!(capture_skip.entry_id, repos::entry_id(&stuck, ""));
    assert!(capture_skip
        .reason
        .contains(&stuck.to_string_lossy().to_string()));
    assert!(capture_skip.reason.contains("git rev-parse"));

    let pid = std::fs::read_to_string(&calls)
        .expect("the fake Git child started")
        .lines()
        .next()
        .unwrap()
        .parse::<i32>()
        .unwrap();
    // The caller and the Git worker share a deadline. The caller can report
    // the timeout before the worker gets its turn to kill and reap the child.
    let reap_deadline = Instant::now() + Duration::from_secs(5);
    while std::process::Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap()
        .success()
    {
        assert!(
            Instant::now() < reap_deadline,
            "Git child {pid} still alive"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let started = Instant::now();
    let status = state.status(&json!({}));
    assert!(
        started.elapsed() < BOUND,
        "an unreadable bound root must not block backup.status"
    );
    let status_skip = status["repoBackup"]["skips"]
        .as_array()
        .unwrap()
        .iter()
        .find(|skip| skip["cause"] == "repo_root_unreadable")
        .expect("status uses the same bounded discovery");
    assert_eq!(status_skip["entryId"], json!(repos::entry_id(&stuck, "")));
    assert!(status_skip["reason"]
        .as_str()
        .unwrap()
        .contains("git rev-parse"));
    assert!(status["repoBackup"]["repos"]
        .as_array()
        .unwrap()
        .iter()
        .any(|repo| repo["checkout"] == json!(healthy.to_string_lossy())));

    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

#[test]
fn manifest_limit_without_repos_still_refuses_oversized_modules() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let params = json!({"descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true});
    add_manifest_pressure_repos(&path, &state);
    let error = state
        .backup_run_inner_with_manifest_limit(
            &params,
            &mut None,
            1,
            engram_store::CaptureCaller::Management,
        )
        .unwrap_err();
    assert_eq!(
        error.0, "manifest_exceeds_upload_limit",
        "oversized modules must still refuse"
    );
    assert!(error.1.contains("limit=1"));
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .generation(None)
        .unwrap()
        .is_none());
    assert!(
        std::fs::read_dir(state.keystore.as_ref().unwrap().data_dir().join("staging"))
            .unwrap()
            .next()
            .is_none()
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn manifest_limit_capture_without_repos_is_unchanged() {
    assert_eq!(
        capture_manifest::UPLOAD_LIMIT,
        engram_core::envelope::EDGE_OBJECT_WIRE_LIMIT,
        "production capture must use the edge upload limit"
    );
    assert_eq!(capture_manifest::UPLOAD_LIMIT, 5_242_923);
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    let mut params =
        json!({"descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true});
    params["testManifestUploadLimit"] = json!(1);
    let run = state
        .backup_run_management(&params)
        .expect("request parameters cannot lower the production manifest limit");
    let journal = run_journal(&state, &run);
    assert_eq!(
        journal
            .entries
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["configs/tree"]
    );
    assert!(run["skipped"].as_array().unwrap().is_empty());
    // One payload pack, one index piece and the root manifest.
    assert_eq!(run["uploadObjects"], 3);
    assert_eq!(run["pinnedObjects"], 0);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn pieced_small_limit_uploads_all_entries_and_pieces() {
    use engram_worker_harness::proxy::RecordingProxy;
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((mut worker, path, state, mut params)) = upload_retry_fixture([0xc2; 16]) else {
        return;
    };
    add_manifest_pressure_repos(&path, &state);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    params["workerUrl"] = json!(proxy.url());
    let run = state
        .backup_run_inner_with_manifest_limit(
            &params,
            &mut None,
            SMALL_MANIFEST_LIMIT,
            engram_store::CaptureCaller::Management,
        )
        .expect("pieced root stays under a small limit with all entries kept");
    assert_eq!(run["published"], true);
    let journal = run_journal(&state, &run);
    let row = state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(run["generation"].as_u64().unwrap()))
        .unwrap()
        .unwrap();
    // Every payload plus every new piece plus the root must be uploaded
    // and claimed: pieced capture drops nothing.
    let plan = journal.publication.as_ref().unwrap();
    let mut allowed: std::collections::BTreeSet<String> = plan
        .declaration
        .closure
        .iter()
        .map(|claim| hex16(&claim.object_id))
        .collect::<std::collections::BTreeSet<_>>();
    allowed.insert(hex16(&row.manifest_object_id));
    let requests = proxy.take_requests();
    let received = requests
        .iter()
        .filter(|request| request.method == "PUT" && request.path.starts_with("/o/"))
        .map(|request| request.path.trim_start_matches("/o/").to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(received, allowed, "every declared object must be uploaded");
    assert_eq!(
        run["cloud"]["reservedBytes"], run["stagedBytes"],
        "reservation must charge the published generation"
    );
    drop(proxy);
    // The new plan stores batches rather than per-object ledger rows.
    // Inspect all claim ids at the wire as well as durable batch bytes so
    // a claimed-but-never-uploaded object cannot hide behind the PUT set.
    let ks = state.enrollment().unwrap();
    let claimed = requests
        .iter()
        .filter_map(|request| request.json_body.as_ref())
        .filter(|body| body["request"]["op"] == "v3.claim_batch")
        .flat_map(|body| body["request"]["claims"].as_array().unwrap())
        .map(|claim| {
            hex16(
                &serde_json::from_value::<engram_core::client_ops::PublishClaim>(claim.clone())
                    .unwrap()
                    .object_id,
            )
        })
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(claimed, allowed, "every declared object must be claimed");
    let batch_bytes = worker
        .account_rows(
            ks.account_id,
            &format!(
                "SELECT SUM(bytes) FROM v3_claim_batches WHERE domain=0 AND owner=X'{}'",
                hex16(&row.pub_id)
            ),
        )
        .unwrap();
    assert_eq!(
        batch_bytes,
        vec![vec![Some(row.staged_bytes.to_string())]],
        "the Worker must durably record every claimed wire byte"
    );
    let reservations = worker
        .account_rows(
            ks.account_id,
            &format!(
                "SELECT state,unspent_allotment FROM v3_reservations WHERE pub_id = X'{}'",
                hex16(&row.pub_id)
            ),
        )
        .unwrap();
    assert_eq!(
        reservations,
        vec![vec![Some("1".into()), Some("0".into())]],
        "the exact reservation is committed with no unspent bytes"
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
    drop(worker);
}

#[test]
fn published_piece_cache_keeps_reused_index_available_offline() {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, mut params)) = upload_retry_fixture([0xd4; 16]) else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    params["workerUrl"] = json!(proxy.url());
    let store = state.store.as_ref().unwrap();
    assert_eq!(
        state.backup_run_management(&params).unwrap()["published"],
        true
    );
    let first = store.newest_published_generation().unwrap().unwrap();
    let first_rows = pieced_root_rows(&state, &first);
    assert!(!first_rows.is_empty());
    let second_run = state.backup_run_management(&params).unwrap();
    assert_eq!(second_run["published"], true);
    let second = store.newest_published_generation().unwrap().unwrap();
    let second_rows = pieced_root_rows(&state, &second);
    assert_eq!(second_rows, first_rows, "unchanged entries reuse piece IDs");
    assert!(!staging_dir_of(&state, &first).exists());

    proxy.take_requests();
    proxy.set_fault(Some(Box::new(|request| {
        (request.method == "GET" && request.path.starts_with("/o/"))
            .then_some(ProxyFault::InternalError)
    })));
    let mut offline = params.clone();
    offline["stageOnly"] = json!(true);
    let third_run = state.backup_run_management(&offline).unwrap();
    assert_eq!(third_run["published"], false);
    assert!(proxy
        .take_requests()
        .iter()
        .all(|request| { request.method != "GET" || !request.path.starts_with("/o/") }));

    let second_dir = staging_dir_of(&state, &second);
    let journal = run_journal(&state, &second_run);
    let (_, complete, payload_bytes) = capture_manifest::wire_inventory(&journal, &second_dir);
    assert!(complete);
    let manifest_bytes = std::fs::metadata(second_dir.join(hex16(&second.manifest_object_id)))
        .unwrap()
        .len();
    let piece_bytes: u64 = second_rows.iter().map(|piece| piece.wire_len).sum();
    assert_eq!(
        second.staged_bytes,
        payload_bytes + manifest_bytes + piece_bytes
    );

    state.backup_publish(&params).unwrap();
    let third = store.newest_published_generation().unwrap().unwrap();
    assert_eq!(pieced_root_rows(&state, &third), first_rows);
    assert!(!second_dir.exists());
    for row in first_rows {
        assert!(staging_dir_of(&state, &third)
            .join(hex16(&row.object_id))
            .is_file());
    }
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn published_piece_cache_read_outage_does_not_halt_capture() {
    use engram_store::CaptureCaller;
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, mut params)) = upload_retry_fixture([0xd5; 16]) else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    params["workerUrl"] = json!(proxy.url());
    assert_eq!(
        state.backup_run_management(&params).unwrap()["published"],
        true
    );
    let store = state.store.as_ref().unwrap();
    let head = store.newest_published_generation().unwrap().unwrap();
    let piece = pieced_root_rows(&state, &head)[0].object_id;
    std::fs::remove_file(staging_dir_of(&state, &head).join(hex16(&piece))).unwrap();
    let route = format!("/o/{}", hex16(&piece));
    proxy.take_requests();
    proxy.set_fault(Some(Box::new(move |request| {
        (request.method == "GET" && request.path == route).then_some(ProxyFault::InternalError)
    })));
    let environment = capture_environment_token(&state, &params);
    for _ in 0..2 {
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some("previous failure"),
                None,
                Some(environment),
                CaptureCaller::Scheduler,
            )
            .unwrap();
    }
    let error = state
        .backup_run(&params, CaptureCaller::Scheduler, environment)
        .unwrap_err();
    assert_eq!(error.0, "dedup_cloud_read_unavailable");
    assert!(proxy.take_requests().iter().any(|request| {
        request.method == "GET" && request.fault == Some(ProxyFault::InternalError)
    }));
    let mut offline = params.clone();
    offline["stageOnly"] = json!(true);
    let error = state
        .backup_run(&offline, CaptureCaller::Scheduler, environment)
        .unwrap_err();
    assert_eq!(error.0, "dedup_cloud_read_unavailable");
    assert_eq!(
        store
            .capture_attempt()
            .unwrap()
            .unwrap()
            .consecutive_failures,
        2
    );
    assert_eq!(capture_failure_gate_holds(&state, environment), Some(false));
    assert_eq!(store.unpublished_count().unwrap(), 0);

    proxy.set_fault(None);
    state
        .backup_run(&params, CaptureCaller::Scheduler, environment)
        .unwrap();
    assert_eq!(
        store
            .capture_attempt()
            .unwrap()
            .unwrap()
            .consecutive_failures,
        0
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn pieced_two_generation_reuse_restores_from_cloud_alone() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, params)) = upload_retry_fixture([0xd1; 16]) else {
        return;
    };
    let (_repo_ids, checkout) = add_small_repo_for_pieced_two_gen(&path, &state);
    let run_a = state.backup_run_management(&params).unwrap();
    assert_eq!(run_a["published"], true);
    let store = state.store.as_ref().unwrap();
    let seq_a = run_a["generation"].as_u64().unwrap();
    let row_a = store.generation(Some(seq_a)).unwrap().unwrap();
    let rows_a = pieced_root_rows(&state, &row_a);
    assert!(!rows_a.is_empty(), "generation A must seal index pieces");
    let original_docs0 = std::fs::read(checkout.join("docs/0")).unwrap();
    // Modify one file in one repo; only that checkout's group may re-seal.
    std::fs::write(checkout.join("docs/0"), vec![0xA5; 128]).unwrap();
    let modified_docs0 = std::fs::read(checkout.join("docs/0")).unwrap();
    assert_ne!(original_docs0, modified_docs0);
    // Restart the daemon in the only way that matters for reuse: drop all
    // local staging for A so B can only reuse from the published root.
    std::fs::remove_dir_all(
        state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .join(hex16(&row_a.pub_id)),
    )
    .unwrap();
    let run_b = state.backup_run_management(&params).unwrap();
    assert_eq!(run_b["published"], true);
    let seq_b = run_b["generation"].as_u64().unwrap();
    assert!(seq_b > seq_a);
    let row_b = store.generation(Some(seq_b)).unwrap().unwrap();
    let rows_b = pieced_root_rows(&state, &row_b);
    assert!(!rows_b.is_empty(), "generation B must seal index pieces");
    let ids_a: std::collections::BTreeSet<[u8; 16]> =
        rows_a.iter().map(|row| row.object_id).collect();
    let ids_b: std::collections::BTreeSet<[u8; 16]> =
        rows_b.iter().map(|row| row.object_id).collect();
    let reused: Vec<[u8; 16]> = ids_a.intersection(&ids_b).copied().collect();
    let fresh: Vec<[u8; 16]> = ids_b.difference(&ids_a).copied().collect();
    assert!(
        !reused.is_empty(),
        "unchanged groups must reuse pieces from A's published root"
    );
    assert!(
        !fresh.is_empty(),
        "the changed repo group must seal fresh pieces"
    );
    // The local cache must keep these bytes even when B reused pieces from
    // the cloud, not from a surviving local predecessor.
    let staging_b = state
        .keystore
        .as_ref()
        .unwrap()
        .data_dir()
        .join("staging")
        .join(hex16(&row_b.pub_id));
    for id in &reused {
        assert!(
            staging_b.join(hex16(id)).is_file(),
            "reused piece must be cached in B's staging after it lands"
        );
    }
    for id in &fresh {
        assert!(
            staging_b.join(hex16(id)).exists(),
            "fresh piece must be staged before the fsync barrier"
        );
    }
    // The journaled plan reuses the original root and piece ids.
    let journal_b = run_journal(&state, &run_b);
    let plan_b = journal_b.publication.as_ref().unwrap();
    for id in &reused {
        assert!(plan_b.pin_ids.contains(id), "reused piece must be a pin");
    }
    for id in &fresh {
        assert!(
            plan_b.upload_ids.contains(id),
            "fresh piece must be an upload"
        );
    }
    // Restore byte-identically from the cloud alone and verify on the cloud.
    std::fs::remove_dir_all(
        state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .join(hex16(&row_b.pub_id)),
    )
    .ok();
    for (seq, expected_docs0) in [(seq_a, &original_docs0), (seq_b, &modified_docs0)] {
        let mut verify_params = params.clone();
        verify_params["generation"] = serde_json::json!(seq);
        verify_params["source"] = serde_json::json!("cloud");
        let report = state.backup_verify(&verify_params).unwrap();
        assert_eq!(report["ok"], true, "cloud verify must pass: {report}");
        let target_root = path.join(format!("restore-{seq}"));
        let mut restore_params = params.clone();
        restore_params["generation"] = serde_json::json!(seq);
        restore_params["targetRoot"] = serde_json::json!(target_root);
        restore_params["overwrite"] = serde_json::json!(true);
        state.restore_run(&restore_params).unwrap();
        // The repo checkout restores under its entry key; find the file.
        let mut found = None;
        let mut stack = vec![target_root.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let file_type = entry.file_type().unwrap();
                if file_type.is_dir() {
                    stack.push(entry.path());
                } else if entry.file_name() == "0" {
                    found = Some(std::fs::read(entry.path()).unwrap());
                }
            }
        }
        assert_eq!(
            found.as_ref().unwrap(),
            expected_docs0,
            "generation {seq} must restore its own bytes from the cloud alone"
        );
    }
    drop(state);
    wait_for_store_closed(&path);
    std::fs::remove_dir_all(path).unwrap();
    drop(worker);
}

#[test]
fn pieced_retention_piece_survives_while_reused_and_unreferenced_after_last_ref() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, params)) = upload_retry_fixture([0xd2; 16]) else {
        return;
    };
    let (_repo_ids, checkout) = add_small_repo_for_pieced_two_gen(&path, &state);
    // Generation A seals the module piece P.
    let run_a = state.backup_run_management(&params).unwrap();
    assert_eq!(run_a["published"], true);
    let store = state.store.as_ref().unwrap();
    let seq_a = run_a["generation"].as_u64().unwrap();
    let row_a = store.generation(Some(seq_a)).unwrap().unwrap();
    let rows_a = pieced_root_rows(&state, &row_a);
    let journal_a_saved = run_journal(&state, &run_a);
    // Change only the repo file, so the module group reuses P in B.
    std::fs::write(checkout.join("docs/1"), vec![0xB0; 128]).unwrap();
    std::fs::remove_dir_all(
        state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .join(hex16(&row_a.pub_id)),
    )
    .unwrap();
    let run_b = state.backup_run_management(&params).unwrap();
    assert_eq!(run_b["published"], true);
    let seq_b = run_b["generation"].as_u64().unwrap();
    let row_b = store.generation(Some(seq_b)).unwrap().unwrap();
    let rows_b = pieced_root_rows(&state, &row_b);
    let ids_a: std::collections::BTreeSet<[u8; 16]> =
        rows_a.iter().map(|row| row.object_id).collect();
    let ids_b: std::collections::BTreeSet<[u8; 16]> =
        rows_b.iter().map(|row| row.object_id).collect();
    let shared: Vec<[u8; 16]> = ids_a.intersection(&ids_b).copied().collect();
    assert!(!shared.is_empty(), "B must reuse at least one piece from A");
    let shared_piece = shared[0];
    // Save B's journal before C's publish sweeps it.
    let journal_b_saved_early = run_journal(&state, &run_b);
    // The piece survives A's aging out at storage level because B still
    // references it: with A's staging gone, it still opens from the cloud.
    let ks = state.enrollment().unwrap();
    let target = state
        .cloud_worker_target(&params, &ks, state.keystore.as_ref())
        .or_else(|| state.cloud_target(&params))
        .expect("real-Worker target for retention check");
    let cloud_piece = target
        .get_object(&shared_piece, crate::ObjectReadCaller::Other)
        .expect("cloud read must not fail")
        .expect("shared piece must survive while B still reuses it");
    assert!(!cloud_piece.is_empty());
    // Publish C that changes every group, so C shares no piece with A/B.
    // Overwrite the module payload and every repo file.
    let source_tree = path.join("upload-source/tree/data.bin");
    std::fs::write(&source_tree, vec![0xC0; 96_000]).unwrap();
    for index in 0..5u32 {
        std::fs::write(
            checkout.join(format!("docs/{index}")),
            vec![0xC1 + index as u8; 128],
        )
        .unwrap();
    }
    std::fs::write(checkout.join("settings"), b"unrelated settings").unwrap();
    let run_c = state.backup_run_management(&params).unwrap();
    assert_eq!(run_c["published"], true);
    let seq_c = run_c["generation"].as_u64().unwrap();
    let row_c = store.generation(Some(seq_c)).unwrap().unwrap();
    let rows_c = pieced_root_rows(&state, &row_c);
    let ids_c: std::collections::BTreeSet<[u8; 16]> =
        rows_c.iter().map(|row| row.object_id).collect();
    assert!(
        !ids_c.contains(&shared_piece),
        "C must not reference the old shared piece"
    );
    // The old piece is still in the cloud immediately after C (the
    // scheduler reclaims asynchronously), but it is now referenced only
    // by the superseded generations A and B. With a retention window that
    // keeps only C, no retained generation references it, so it is
    // reclaimable: the module precondition for reclamation is that support
    // edges exist only from A and B, which the declarations prove.
    let journal_c_saved = run_journal(&state, &run_c);
    let journal_a = journal_a_saved;
    let journal_b = journal_b_saved_early;
    let journal_c = journal_c_saved;
    let in_closure = |journal: &engram_core::staging::Journal| {
        journal
            .publication
            .as_ref()
            .unwrap()
            .declaration
            .closure
            .iter()
            .any(|claim| claim.object_id == shared_piece)
    };
    assert!(in_closure(&journal_a) && in_closure(&journal_b));
    assert!(!in_closure(&journal_c));
    // Actual scheduler deletion timing for IndexPiece rides the same
    // closure/support tables as every other object type (proven for
    // claims in engram-worker/tests/it/index_piece.rs); this test proves
    // the module side: survival while reused and unreferenced afterwards.
    // `target` carries store handles for sync cleanup and usage reports.
    drop(target);
    drop(state);
    wait_for_store_closed(&path);
    std::fs::remove_dir_all(path).unwrap();
    drop(worker);
}

#[cfg(unix)]
#[test]
fn repo_child_restore_scopes_the_live_swap_and_preview() {
    let _kdf = crate::test_support::kdf();
    let (home, state) = fleet_backup_test_fixture();
    let root = repos::tests::unlinked_dir(&home).join("checkout");
    repos::tests::init_repo(&root, "docs/\n");
    for (path, contents) in [
        ("topic/one", "one"),
        ("topic/two", "two"),
        ("sibling", "sibling backup"),
        ("elsewhere/three", "elsewhere backup"),
    ] {
        let path = root.join("docs").join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
    register_test_roots(&state, vec![root.clone()]);
    let captured = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let docs = root.join("docs");
    std::fs::write(docs.join("topic/one"), "changed one").unwrap();
    std::fs::write(docs.join("topic/added"), "since capture").unwrap();
    std::fs::write(docs.join("sibling"), "keep this file").unwrap();
    std::fs::write(docs.join("elsewhere/three"), "keep this folder").unwrap();
    let id = repos::entry_id(&root, "docs");
    let request = |child, dry_run, overwrite| {
        json!({
            "generation": captured["generation"], "paths": [format!("{id}/{child}")],
            "dryRun": dry_run, "overwrite": overwrite,
        })
    };
    let preview = state.restore_run(&request("topic", true, false)).unwrap();
    assert!(preview["plan"].as_array().unwrap().iter().any(|change| {
        change["entry"] == id && change["path"] == "topic/added" && change["action"] == "delete"
    }));
    assert_eq!(
        std::fs::read(docs.join("topic/added")).unwrap(),
        b"since capture"
    );
    assert_eq!(
        state
            .restore_run(&request("topic", false, false))
            .unwrap_err()
            .0,
        "would_overwrite"
    );
    state
        .restore_run(&request("topic/one", false, true))
        .unwrap();
    assert_eq!(std::fs::read(docs.join("topic/one")).unwrap(), b"one");
    assert_eq!(
        std::fs::read(docs.join("topic/added")).unwrap(),
        b"since capture"
    );
    state.restore_run(&request("topic", false, true)).unwrap();
    assert!(!docs.join("topic/added").exists());
    assert_eq!(
        std::fs::read(docs.join("sibling")).unwrap(),
        b"keep this file"
    );
    assert_eq!(
        std::fs::read(docs.join("elsewhere/three")).unwrap(),
        b"keep this folder"
    );
    assert_eq!(
        state
            .restore_run(&request("missing", true, false))
            .unwrap_err()
            .0,
        "restore_paths_unmatched"
    );
    assert_eq!(
        state
            .restore_run(&request("topic/../sibling", true, false))
            .unwrap_err()
            .0,
        "invalid_request"
    );
    drop(state);
    std::fs::remove_dir_all(home).unwrap();
}

#[cfg(unix)]
#[test]
fn repo_capture_original_restore_retains_modified_data_and_requires_bound_root() {
    use std::os::unix::fs::PermissionsExt;
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let root = repos::tests::unlinked_dir(&data_home).join("checkout");
    repos::tests::init_repo(&root, "docs/\ntool.sh\n");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/runbook"), b"original bytes").unwrap();
    std::fs::write(root.join("tool.sh"), b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(root.join("tool.sh"), std::fs::Permissions::from_mode(0o751)).unwrap();
    register_test_roots(&state, vec![root.clone()]);
    let docs_id = repos::entry_id(&root, "docs");
    let tool_id = repos::file_entry_id(&root, "tool.sh");
    let first = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert_eq!(first["entries"], 2);
    let journal = run_journal(&state, &first);
    assert!(journal.entries.contains_key(&docs_id));
    assert!(journal.entries.contains_key(&tool_id));
    std::fs::remove_file(root.join("tool.sh")).unwrap();
    std::fs::remove_dir_all(root.join("docs")).unwrap();
    state
        .restore_run(&json!({"generation": first["generation"], "captureOnly": true}))
        .unwrap();
    assert_eq!(
        std::fs::read(root.join("docs/runbook")).unwrap(),
        b"original bytes"
    );
    assert_eq!(std::fs::read(root.join("tool.sh")).unwrap(), b"#!/bin/sh\n");
    assert_eq!(
        std::fs::metadata(root.join("tool.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o751
    );
    std::fs::write(root.join("docs/runbook"), b"modified original").unwrap();
    std::fs::write(root.join("docs/live-only"), b"new local data").unwrap();
    let refused = state
        .restore_run(&json!({"generation": first["generation"], "captureOnly": true}))
        .unwrap_err();
    assert_eq!(refused.0, "would_overwrite");
    let overwrite = state
        .restore_run(
            &json!({"generation": first["generation"], "captureOnly": true, "overwrite": true}),
        )
        .unwrap();
    assert_eq!(
        std::fs::read(root.join("docs/runbook")).unwrap(),
        b"original bytes"
    );
    let copy = PathBuf::from(overwrite["preRestoreBackups"][&docs_id].as_str().unwrap());
    let key = engram_core::restore::restore_entry_key(&docs_id).unwrap();
    assert_eq!(
        std::fs::read(copy.join(&key).join("runbook")).unwrap(),
        b"modified original",
        "modified original must remain recoverable"
    );
    assert_eq!(
        std::fs::read(copy.join(&key).join("live-only")).unwrap(),
        b"new local data"
    );
    let store = state.store.as_ref().unwrap();
    let rows = store
        .restore_run_summaries()
        .unwrap()
        .into_iter()
        .flat_map(|run| store.restore_rows(run.restore_id).unwrap())
        .collect::<Vec<_>>();
    let row = rows.iter().find(|row| row.entry_id == docs_id).unwrap();
    let detail: RestoreJournalDetail =
        serde_json::from_slice(row.detail_blob.as_ref().unwrap()).unwrap();
    assert_eq!(detail.target(&docs_id).unwrap(), root.join("docs"));
    register_test_roots(&state, vec![data_home.join("different/checkout")]);
    let unbound = state
        .restore_run(&json!({"generation": first["generation"], "captureOnly": true}))
        .unwrap_err();
    assert_eq!(
        unbound.0, "repo_root_not_bound",
        "unbound original checkout must refuse restore"
    );
    let alternate = data_home.join("alternate");
    state.restore_run(&json!({"generation": first["generation"], "targetRoot": alternate, "captureOnly": true})).unwrap();
    assert_eq!(
        std::fs::read(alternate.join(&key).join("runbook")).unwrap(),
        b"original bytes"
    );
    register_test_roots(&state, vec![root]);
    write_fleet_module(&data_home, "other", "other/tree", 0x12);
    let mixed = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert_eq!(
        state
            .restore_run(&json!({"generation": mixed["generation"], "captureOnly": true}))
            .unwrap_err()
            .0,
        "invalid_request"
    );
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

/// The readable repo listing shows decoded checkout paths with exact
/// file and byte counts from the newest generation manifest. Two bound
/// checkouts back the assertion: one recursive tree include and one
/// single-file include.
#[test]
fn repo_backup_status_lists_two_checkouts_with_exact_counts() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let first = repos::tests::unlinked_dir(&data_home).join("first-checkout");
    repos::tests::init_repo(&first, "docs/\n");
    std::fs::create_dir_all(first.join("docs/sub")).unwrap();
    std::fs::write(first.join("docs/a.txt"), b"hello tree").unwrap();
    std::fs::write(first.join("docs/sub/b.txt"), b"12345").unwrap();
    let second = repos::tests::unlinked_dir(&data_home).join("second-checkout");
    repos::tests::init_repo(&second, "tool.sh\n");
    std::fs::write(second.join("tool.sh"), b"#!/bin/sh\n").unwrap();
    register_test_roots(&state, vec![first.clone(), second.clone()]);
    let run = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("two bound repos must capture");
    assert_eq!(run["entries"], 2);
    let generation = run["generation"].as_u64().unwrap();
    let status = state.status(&json!({}));
    // Skips stay exactly as before: the new listing adds fields
    // beside them rather than replacing them.
    assert!(status["repoBackup"]["skips"].as_array().unwrap().is_empty());
    let repos = status["repoBackup"]["repos"]
        .as_array()
        .expect("repoBackup.repos must be an array")
        .clone();
    assert_eq!(repos.len(), 2, "one element per checkout: {repos:?}");
    let checkouts: Vec<&str> = repos
        .iter()
        .map(|repo| repo["checkout"].as_str().unwrap())
        .collect();
    let mut sorted = checkouts.clone();
    sorted.sort();
    assert_eq!(checkouts, sorted, "repos must be sorted by checkout path");
    let first_repo = repos
        .iter()
        .find(|repo| repo["checkout"].as_str() == Some(first.to_string_lossy().as_ref()))
        .expect("first checkout must be listed by absolute path");
    let first_entries = first_repo["entries"].as_array().unwrap();
    assert_eq!(first_entries.len(), 1);
    assert_eq!(first_entries[0]["path"], "docs");
    assert_eq!(first_entries[0]["kind"], "tree");
    assert_eq!(first_entries[0]["files"], 2);
    assert_eq!(first_entries[0]["bytes"], 10 + 5);
    assert_eq!(first_entries[0]["generation"], generation);
    assert!(first_entries[0]["capturedAt"].as_u64().unwrap() > 0);
    assert!(first_entries[0].get("carried").is_none());
    assert_eq!(first_repo["files"], 2);
    assert_eq!(first_repo["bytes"], 15);
    let second_repo = repos
        .iter()
        .find(|repo| repo["checkout"].as_str() == Some(second.to_string_lossy().as_ref()))
        .expect("second checkout must be listed by absolute path");
    let second_entries = second_repo["entries"].as_array().unwrap();
    assert_eq!(second_entries.len(), 1);
    assert_eq!(second_entries[0]["path"], "tool.sh");
    assert_eq!(second_entries[0]["kind"], "file");
    assert_eq!(second_entries[0]["files"], 1);
    assert_eq!(second_entries[0]["bytes"], 10);
    assert_eq!(second_entries[0]["generation"], generation);
    assert_eq!(second_repo["files"], 1);
    assert_eq!(second_repo["bytes"], 10);
    let summary = status["repoBackup"]["summary"].as_str().unwrap();
    assert!(
        summary.contains("2 repos") && summary.contains("2 paths"),
        "summary must name the repo and path totals: {summary}"
    );
    assert!(
        summary.contains(&generation.to_string()),
        "summary must name the newest generation: {summary}"
    );
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// An entry in the newest manifest but not in the current discovery plan
/// persists from an earlier capture while fresh discovery would not
/// recapture the path now. Status marks exactly those entries carried so
/// a reader can tell a held last-good copy from a freshly captured path.
#[test]
fn repo_backup_status_marks_unplanned_entry_carried() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let first = repos::tests::unlinked_dir(&data_home).join("first-checkout");
    repos::tests::init_repo(&first, "docs/\n");
    std::fs::create_dir_all(first.join("docs")).unwrap();
    std::fs::write(first.join("docs/note"), b"first").unwrap();
    let second = repos::tests::unlinked_dir(&data_home).join("second-checkout");
    repos::tests::init_repo(&second, "tool.sh\n");
    std::fs::write(second.join("tool.sh"), b"second").unwrap();
    register_test_roots(&state, vec![first.clone(), second.clone()]);
    state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("both repos must capture");
    // Unbind the second checkout without capturing again. The newest
    // generation still holds the second checkout backup, while current
    // discovery no longer plans the id.
    register_test_roots(&state, vec![first.clone()]);
    let status = state.status(&json!({}));
    let repos = status["repoBackup"]["repos"].as_array().unwrap().clone();
    assert_eq!(repos.len(), 2);
    let first_repo = repos
        .iter()
        .find(|repo| repo["checkout"].as_str() == Some(first.to_string_lossy().as_ref()))
        .unwrap();
    assert!(first_repo["entries"][0].get("carried").is_none());
    let second_repo = repos
        .iter()
        .find(|repo| repo["checkout"].as_str() == Some(second.to_string_lossy().as_ref()))
        .unwrap();
    assert_eq!(
        second_repo["entries"][0]["carried"],
        serde_json::Value::Bool(true),
        "the unplanned entry persists from the earlier capture"
    );
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// A repo entry whose index pieces are no longer staged reports null
/// counts. Null means the bytes could not be read; zero would claim the
/// checkout backs up nothing, which is the false all-clear this guards.
#[test]
fn repo_backup_status_reports_null_when_pieces_unavailable() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let root = repos::tests::unlinked_dir(&data_home).join("checkout");
    repos::tests::init_repo(&root, "docs/\n");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/note"), b"counted bytes").unwrap();
    register_test_roots(&state, vec![root.clone()]);
    let run = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("repo must capture");
    let store = state.store.as_ref().unwrap();
    let row = store
        .generation(Some(run["generation"].as_u64().unwrap()))
        .unwrap()
        .unwrap();
    let kf = state.keystore.as_ref().unwrap();
    let staging_dir = kf.data_dir().join("staging").join(hex16(&row.pub_id));
    let manifest_name = hex16(&row.manifest_object_id);
    for entry in std::fs::read_dir(&staging_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().and_then(|name| name.to_str()) != Some(&manifest_name) {
            std::fs::remove_file(&path).unwrap();
        }
    }
    let status = state.status(&json!({}));
    let repos = status["repoBackup"]["repos"].as_array().unwrap().clone();
    assert_eq!(repos.len(), 1);
    let entries = repos[0]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert!(
        entries[0]["files"].is_null(),
        "unreadable files must be null"
    );
    assert!(
        entries[0]["bytes"].is_null(),
        "unreadable bytes must be null"
    );
    assert!(repos[0]["files"].is_null());
    assert!(repos[0]["bytes"].is_null());
    let summary = status["repoBackup"]["summary"].as_str().unwrap();
    assert!(
        summary.contains("file counts unavailable"),
        "summary must not claim a total it could not read: {summary}"
    );
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// The repo listing is read once per newest generation. Two status calls
/// on one generation reuse the cached rows without reopening the manifest
/// or pieces; a new generation refreshes the listing.
#[test]
fn repo_backup_status_caches_listing_per_generation() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let root = repos::tests::unlinked_dir(&data_home).join("checkout");
    repos::tests::init_repo(&root, "docs/\n");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/a.txt"), b"hello").unwrap();
    std::fs::write(root.join("docs/b.txt"), b"world").unwrap();
    register_test_roots(&state, vec![root.clone()]);
    let first_run = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("repo must capture");
    let first_generation = first_run["generation"].as_u64().unwrap();
    assert_eq!(
        state
            .repo_piece_decode_count
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    let first_status = state.status(&json!({}));
    assert_eq!(
        state
            .repo_piece_decode_count
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the first status on a generation decodes the pieces"
    );
    let second_status = state.status(&json!({}));
    assert_eq!(
        state
            .repo_piece_decode_count
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the second status on the same generation must reuse the cache"
    );
    assert_eq!(
        second_status["repoBackup"]["repos"],
        first_status["repoBackup"]["repos"]
    );
    assert_eq!(
        second_status["repoBackup"]["summary"],
        first_status["repoBackup"]["summary"]
    );
    std::fs::write(root.join("docs/c.txt"), b"new!").unwrap();
    let second_run = state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("second capture must refresh the listing");
    let second_generation = second_run["generation"].as_u64().unwrap();
    assert!(second_generation > first_generation);
    let third_status = state.status(&json!({}));
    assert_eq!(
        state
            .repo_piece_decode_count
            .load(std::sync::atomic::Ordering::Relaxed),
        2,
        "a new generation must decode the pieces again"
    );
    let repos = third_status["repoBackup"]["repos"].as_array().unwrap();
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0]["entries"][0]["files"], 3);
    assert_eq!(repos[0]["entries"][0]["generation"], second_generation);
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn entorhinal_down_skips_repos_but_module_data_still_publishes() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, _, mut params)) = session_v3_worker([0xcc; 16]) else {
        return;
    };
    write_fleet_module(&path, "critical", "critical/state", 0x42);
    params["descriptorPath"] = json!(path.join("critical/engram-catalog.json"));
    params["sourceRoot"] = json!(path.join("critical"));
    // This fixture has no subc connection file, so the real management
    // client cannot reach Entorhinal. Module publication must still work.
    *state.repo_roots_override.lock().unwrap() = None;
    let response = state
        .backup_run_management(&params)
        .expect("Entorhinal outage must not block module publication");
    assert_eq!(response["published"], true);
    assert_eq!(
        run_journal(&state, &response)
            .entries
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["critical/state"]
    );
    let generation = state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(response["generation"].as_u64().unwrap()))
        .unwrap()
        .unwrap();
    assert!(generation.published);
    assert!(
        generation
            .capture_skips
            .unwrap()
            .iter()
            .any(|s| s.cause == engram_store::GenerationCaptureSkipCause::EntorhinalUnavailable),
        "Entorhinal outage must have its named skip"
    );
    let status = state.status(&json!({}));
    assert_eq!(
        status["repoBackup"]["skips"][0]["cause"],
        "entorhinal_unavailable"
    );
    let target = path.join("restored-critical-state");
    state.restore_run(&json!({"generation": response["generation"], "entry": "critical/state", "targetRoot": target, "workerUrl": worker.base_url(), "accountJwt": params["accountJwt"]})).unwrap();
    assert_eq!(
        std::fs::read(target.join("critical_state/data.bin")).unwrap(),
        vec![0x42; 96_000]
    );
    drop(state);
    wait_for_store_closed(&path);
    std::fs::remove_dir_all(path).unwrap();
}

/// Four 1-object repo folders and room for two. Repo folders are charged
/// nothing before they are captured (their floor is zero: an estimate is
/// not proof), so the overflow is found by each folder's own capture, from
/// exact counts: one restart per folder proven not to fit, never an
/// omission on a guess. Two folders are omitted, as when estimates were
/// charged up front, and each is reported.
#[test]
fn repo_over_backup_limit_many_repos_replan_per_proven_overflow_and_log() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, _, mut params)) = session_fix_worker([0xd3; 16]) else {
        return;
    };
    write_fleet_module(&path, "critical", "critical/state", 0x42);
    params["descriptorPath"] = json!(path.join("critical/engram-catalog.json"));
    params["sourceRoot"] = json!(path.join("critical"));
    // The limit includes the root manifest.
    params["testGenerationClosureLimit"] = json!(6);
    let root = repos::tests::unlinked_dir(&path).join("repo");
    repos::tests::init_repo(&root, "a\nb\nc\nd\n");
    for name in ["a", "b", "c", "d"] {
        std::fs::create_dir_all(root.join(name)).unwrap();
        std::fs::write(root.join(name).join("note"), name.as_bytes()).unwrap();
    }
    register_test_roots(&state, vec![root.clone()]);
    let mut attempts = 0;
    let mut log = Vec::new();
    let response = repo_budget::run(&mut log, |budget| {
        attempts += 1;
        state.backup_run_attempt(
            &params,
            &mut None,
            capture_manifest::UPLOAD_LIMIT,
            budget,
            engram_store::CaptureCaller::Management,
        )
    })
    .unwrap();
    assert_eq!(response["published"], true);
    assert_eq!(
        attempts, 3,
        "two proven refusals, one per folder that does not fit, then one publishing attempt"
    );
    let journal = run_journal(&state, &response);
    assert!(journal.entries.contains_key("critical/state"));
    // Which two go depends on the order the folders are captured in, since
    // only a captured folder has an exact count to omit for; that two go,
    // and that each is reported, does not.
    let ids = ["a", "b", "c", "d"].map(|name| repos::entry_id(&root, name));
    let omitted: std::collections::BTreeSet<String> = ids
        .iter()
        .filter(|id| !journal.entries.contains_key(*id))
        .cloned()
        .collect();
    assert_eq!(omitted.len(), 2, "{omitted:?}");
    let generation = state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(response["generation"].as_u64().unwrap()))
        .unwrap()
        .unwrap();
    let reported: std::collections::BTreeSet<String> = generation
        .capture_skips
        .unwrap_or_default()
        .into_iter()
        .filter(|skip| skip.cause == engram_store::GenerationCaptureSkipCause::RepoOverBackupLimit)
        .map(|skip| skip.entry_id)
        .collect();
    assert_eq!(reported, omitted);
    let log = String::from_utf8(log).unwrap();
    let lines = log.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 2, "{log}");
    for (line, attempt) in lines.iter().zip(["attempt=1", "attempt=2"]) {
        for expected in [
            "restarting capture",
            attempt,
            "limit=6",
            "dropped_entries=1 dropped_objects=1",
            "gate=entry_capture evidence=proof",
            "critical/state:captured=",
        ] {
            assert!(line.contains(expected), "missing {expected}: {log}");
        }
    }
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
    drop(worker);
}

#[test]
fn repo_over_backup_limit_does_not_block_module_publication() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, mut params)) = fleet_worker_fixture([0xce; 16]) else {
        return;
    };
    write_fleet_module(&path, "critical", "critical/state", 0x42);
    // Both limits include the root manifest.
    params["testGenerationClosureLimit"] = json!(4);
    let root = repos::tests::unlinked_dir(&path).join("repo");
    repos::tests::init_repo(&root, "docs\n");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/note"), b"optional repo bytes").unwrap();
    register_test_roots(&state, vec![root.clone()]);
    let mut impossible = params.clone();
    impossible["testGenerationClosureLimit"] = json!(2);
    assert_eq!(
        state.backup_run_management(&impossible).unwrap_err().0,
        "generation_closure_over_cap"
    );
    let response = state
        .backup_run_management(&params)
        .expect("repo object pressure must not block module publication");
    assert_eq!(response["published"], true);
    let journal = run_journal(&state, &response);
    assert!(journal.entries.contains_key("critical/state"));
    assert!(!journal
        .entries
        .contains_key(&repos::entry_id(&root, "docs")));
    let status = state.status(&json!({}));
    let skip = status["repoBackup"]["skips"]
        .as_array()
        .unwrap()
        .iter()
        .find(|skip| skip["cause"] == "repo_over_backup_limit")
        .expect("the omitted repo must have a typed skip");
    assert_eq!(skip["entryId"], repos::entry_id(&root, "docs"));
    assert!(skip["projectedObjects"].as_u64().unwrap() > 0);
    assert_eq!(skip["limit"], 4);
    assert_eq!(skip["carried"], false);
    assert_eq!(skip["checkoutPath"], root.to_string_lossy().as_ref());
    assert_eq!(skip["includedPath"], "docs");
    assert!(
        state
            .store
            .as_ref()
            .unwrap()
            .generation(None)
            .unwrap()
            .unwrap()
            .published
    );
    assert_eq!(status["captureAttempt"]["consecutiveFailures"], 0);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
    drop(worker);
}

#[test]
fn repo_over_backup_limit_carries_published_copy_and_restores_it() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, mut params)) = fleet_worker_fixture([0xcf; 16]) else {
        return;
    };
    write_fleet_module(&path, "critical", "critical/state", 0x42);
    let root = repos::tests::unlinked_dir(&path).join("repo");
    repos::tests::init_repo(&root, "docs\n");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/note"), b"generation A").unwrap();
    register_test_roots(&state, vec![root.clone()]);
    let first = state.backup_run_management(&params).unwrap();
    assert_eq!(first["published"], true);
    let id = repos::entry_id(&root, "docs");
    for i in 0..40 {
        std::fs::write(root.join(format!("docs/grown-{i}")), vec![i as u8; 500_000]).unwrap();
    }
    std::fs::write(root.join("docs/note"), b"generation B").unwrap();
    // Both limits include the root manifest.
    params["testGenerationClosureLimit"] = json!(5);
    let second = state.backup_run_management(&params).unwrap();
    assert_eq!(second["published"], true);
    let journal = run_journal(&state, &second);
    assert!(journal.entries.contains_key("critical/state"));
    assert!(journal.entries.contains_key(&id));
    let status = state.status(&json!({}));
    let skip = status["repoBackup"]["skips"]
        .as_array()
        .unwrap()
        .iter()
        .find(|skip| skip["cause"] == "repo_over_backup_limit")
        .unwrap();
    assert!(skip["projectedObjects"].as_u64().unwrap() > 4);
    assert_eq!(skip["carried"], true);
    assert_eq!(
        status["repoBackup"]["repos"][0]["entries"][0]["carried"],
        true
    );
    let target = path.join("restored-repo");
    state
        .restore_run(&json!({
            "generation": second["generation"], "entry": id, "targetRoot": target,
            "workerUrl": worker.base_url(), "accountJwt": params["accountJwt"],
        }))
        .unwrap();
    let key = engram_core::restore::restore_entry_key(&id).unwrap();
    assert_eq!(
        std::fs::read(target.join(&key).join("note")).unwrap(),
        b"generation A"
    );
    assert!(!target.join(&key).join("grown-0").exists());
    params["testGenerationClosureLimit"] = json!(4);
    let third = state.backup_run_management(&params).unwrap();
    assert_eq!(third["published"], true);
    assert!(!run_journal(&state, &third).entries.contains_key(&id));
    let status = state.status(&json!({}));
    assert_eq!(status["repoBackup"]["skips"][0]["carried"], false);
    drop(state);
    // This fixture keeps its store in `engram/` under the data home.
    wait_for_store_closed(&path.join("engram"));
    std::fs::remove_dir_all(path).unwrap();
    drop(worker);
}

#[test]
fn repo_over_backup_limit_never_omits_module_entries() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = fleet_backup_test_fixture();
    write_fleet_module(&path, "critical", "critical/state", 0x42);
    // The limit includes the root manifest.
    let error = state
        .backup_run_management(&json!({
            "captureOnly": true, "testGenerationClosureLimit": 2,
        }))
        .unwrap_err();
    assert_eq!(error.0, "generation_closure_over_cap");
    assert!(error.1.contains("critical/state"));
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .generation(None)
        .unwrap()
        .is_none());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn repo_over_backup_limit_large_file_chunks_are_skipped_after_preflight() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = fleet_backup_test_fixture();
    write_fleet_module(&path, "critical", "critical/state", 0x42);
    let root = repos::tests::unlinked_dir(&path).join("repo");
    repos::tests::init_repo(&root, "docs\n");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/large"), noise(29, 8 * 1024 * 1024)).unwrap();
    register_test_roots(&state, vec![root.clone()]);
    // The limit includes the root manifest.
    let run = state
        .backup_run_management(&json!({
            "captureOnly": true, "testGenerationClosureLimit": 5,
        }))
        .unwrap();
    let journal = run_journal(&state, &run);
    assert!(journal.entries.contains_key("critical/state"));
    assert!(!journal
        .entries
        .contains_key(&repos::entry_id(&root, "docs")));
    let status = state.status(&json!({}));
    let skip = status["repoBackup"]["skips"]
        .as_array()
        .unwrap()
        .iter()
        .find(|skip| skip["cause"] == "repo_over_backup_limit")
        .unwrap();
    assert!(skip["projectedObjects"].as_u64().unwrap() > 4, "{skip}");
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn generation_cap_counts_manifest_and_omits_repo_at_capture() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = fleet_backup_test_fixture();
    write_fleet_module(&path, "critical", "critical/state", 0x42);
    let root = repos::tests::unlinked_dir(&path).join("repo");
    repos::tests::init_repo(&root, "docs\n");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/note"), b"new data").unwrap();
    register_test_roots(&state, vec![root.clone()]);
    let repo_id = repos::entry_id(&root, "docs");
    let at = state
        .backup_run_management(&json!({"captureOnly": true, "testGenerationClosureLimit": 5}))
        .unwrap();
    assert!(run_journal(&state, &at).entries.contains_key(&repo_id));
    let below = state
        .backup_run_management(&json!({"captureOnly": true, "testGenerationClosureLimit": 4}))
        .unwrap();
    let journal = run_journal(&state, &below);
    assert!(journal.entries.contains_key("critical/state"));
    assert!(
        !journal.entries.contains_key(&repo_id),
        "two packs, two pieces and the manifest cannot fit a four-object cap"
    );
    assert_eq!(
        state.status(&json!({}))["repoBackup"]["skips"][0]["cause"],
        json!("repo_over_backup_limit")
    );
    let row = state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(at["generation"].as_u64().unwrap()))
        .unwrap()
        .unwrap();
    assert_eq!(row.generation_closure_objects, Some(5));
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn empty_filetree_groups_need_only_the_root_manifest() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = fleet_backup_test_fixture();
    for module in ["alpha", "beta"] {
        write_fleet_module(&path, module, &format!("{module}/state"), 0x42);
        std::fs::remove_file(path.join(module).join("tree/data.bin")).unwrap();
    }
    let run = state
        .backup_run_management(&json!({"captureOnly": true, "testGenerationClosureLimit": 1}))
        .unwrap();
    let journal = run_journal(&state, &run);
    assert!(journal.entries["alpha/state"].is_empty());
    assert!(journal.entries["beta/state"].is_empty());
    let row = state
        .store
        .as_ref()
        .unwrap()
        .generation(None)
        .unwrap()
        .unwrap();
    assert_eq!(row.generation_closure_objects, Some(1));
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn generation_cap_counts_shared_cdc_chunks_only_once() {
    use engram_core::chunker::{Gear, MAX_CHUNK};

    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = fleet_backup_test_fixture();
    write_fleet_module(&path, "alpha", "alpha/state", 0x42);
    let gear = Gear::derive(&state.enrollment().unwrap().bmk_for_epoch(0).unwrap());
    let mut bytes = vec![0; MAX_CHUNK + 17];
    for byte in 0u8..=u8::MAX {
        bytes.fill(byte);
        if gear.chunk_lengths(&bytes) == [MAX_CHUNK, 17] {
            break;
        }
    }
    assert_eq!(gear.chunk_lengths(&bytes), [MAX_CHUNK, 17]);
    std::fs::write(path.join("alpha/tree/data.bin"), &bytes).unwrap();
    let first = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let first_journal = run_journal(&state, &first);
    let objects = |items: &[engram_core::staging::StagedItem]| {
        engram_core::staging::entry_closure(items)
            .map(|r| r.object_id)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let ids = objects(&first_journal.entries["alpha/state"]);
    assert_eq!(ids.len(), 2);
    let store = state.store.as_ref().unwrap();
    store
        .complete_publication(first["generation"].as_u64().unwrap(), 0, 0, 1, [0; 16])
        .unwrap();
    write_fleet_module(&path, "beta", "beta/state", 0x42);
    std::fs::write(path.join("beta/tree/data.bin"), &bytes).unwrap();
    // Both entries reference the same two chunks; two pieces and the root take the other slots.
    let run = state
        .backup_run_management(&json!({"captureOnly": true, "testGenerationClosureLimit": 5}))
        .unwrap();
    let journal = run_journal(&state, &run);
    assert_eq!(objects(&journal.entries["alpha/state"]), ids);
    assert_eq!(objects(&journal.entries["beta/state"]), ids);
    assert_eq!(
        store
            .generation(None)
            .unwrap()
            .unwrap()
            .generation_closure_objects,
        Some(5)
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn repo_over_backup_limit_counts_index_pieces_for_empty_files() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = fleet_backup_test_fixture();
    write_fleet_module(&path, "critical", "critical/state", 0x42);
    let root = repos::tests::unlinked_dir(&path).join("repo");
    repos::tests::init_repo(&root, "docs\n");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    for i in 0..7_000 {
        std::fs::write(root.join(format!("docs/{i:04}-{}", "x".repeat(210))), b"").unwrap();
    }
    register_test_roots(&state, vec![root.clone()]);
    // The limit includes the root manifest.
    let run = state
        .backup_run_management(&json!({
            "captureOnly": true, "testGenerationClosureLimit": 4,
        }))
        .unwrap();
    let journal = run_journal(&state, &run);
    assert!(journal.entries.contains_key("critical/state"));
    assert!(!journal
        .entries
        .contains_key(&repos::entry_id(&root, "docs")));
    let status = state.status(&json!({}));
    let skip = status["repoBackup"]["skips"]
        .as_array()
        .unwrap()
        .iter()
        .find(|skip| skip["cause"] == "repo_over_backup_limit")
        .unwrap();
    assert!(skip["projectedObjects"].as_u64().unwrap() >= 2, "{skip}");
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// A database that is mostly zeroed pages consolidates far below one slot
/// per page. Reserving one slot per page for it evicted repo folders that
/// fit; with reserves at their provable floor and estimates learned from
/// the previous capture's zeroed pages, every repo folder is kept, with no
/// restart, and the generation stays within the limit.
#[test]
fn repo_budget_content_estimates_keep_repos_that_geometric_reserves_evicted() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    // Enough pages for the geometric reserve to span many 1,024-page slabs.
    let sparse_db = write_fleet_sparse_page_db_module(&data_home, "sparse", 12_000, 100);
    let root = repos::tests::unlinked_dir(&data_home).join("repo");
    repos::tests::init_repo(&root, "a\nb\n");
    for name in ["a", "b"] {
        std::fs::create_dir_all(root.join(name)).unwrap();
        std::fs::write(root.join(name).join("note"), name.as_bytes()).unwrap();
    }
    register_test_roots(&state, vec![root.clone()]);

    // The generation the next capture builds on records how many pages it
    // backed up as zeros, which is what the next estimate learns from.
    let first = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let status = run_journal(&state, &first).page_db["sparse/store"];
    let pages = u64::from(status.page_count);
    assert!(status.zeroed_pages > 10_000, "{status:?}");
    let geometric = engram_core::capture_db::page_db_geometric_closure(pages, 4096);
    assert!(
        status.closure_objects + 4 < geometric,
        "the fixture must consolidate well below one slot per page: {} vs {geometric}",
        status.closure_objects
    );
    // Two index pieces: one for the module, one for the repo checkout. A
    // reserve of one slot per page projected that, the geometric closure
    // and one pack per repo folder: two over this limit, so both folders
    // were omitted and the capture restarted. What the generation really
    // takes fits with room to spare.
    let limit = geometric + 2 + 1; // Two index pieces and the root manifest.

    let params = json!({"captureOnly": true, "testGenerationClosureLimit": limit});
    let mut attempts = 0;
    let mut log = Vec::new();
    let run = repo_budget::run(&mut log, |budget| {
        attempts += 1;
        state.backup_run_attempt(
            &params,
            &mut None,
            capture_manifest::UPLOAD_LIMIT,
            budget,
            engram_store::CaptureCaller::Management,
        )
    })
    .unwrap();
    let log = String::from_utf8(log).unwrap();
    assert_eq!(attempts, 1, "{log}");
    assert!(log.is_empty(), "no restart and no omission: {log}");
    let journal = run_journal(&state, &run);
    for name in ["a", "b"] {
        assert!(
            journal.entries.contains_key(&repos::entry_id(&root, name)),
            "repo folder {name} must be kept"
        );
    }
    let status = state.status(&json!({}));
    let skips = status["repoBackup"]["skips"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        skips
            .iter()
            .all(|skip| skip["cause"] != "repo_over_backup_limit"),
        "{skips:?}"
    );
    let used = status["generationClosure"]["used"].as_u64().unwrap();
    assert!(
        used <= limit,
        "published closure {used} over the limit {limit}"
    );
    drop(sparse_db);
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

/// When module data alone is over the limit, no repo entry can make room:
/// the capture fails typed at once, omits no repo and does not restart.
#[test]
fn repo_over_backup_limit_module_only_overflow_fails_typed_without_a_restart() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = fleet_backup_test_fixture();
    write_fleet_module(&path, "critical", "critical/state", 0x42);
    let root = repos::tests::unlinked_dir(&path).join("repo");
    repos::tests::init_repo(&root, "docs\n");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/note"), b"optional repo bytes").unwrap();
    register_test_roots(&state, vec![root.clone()]);
    // The limit includes the root manifest.
    let params = json!({"captureOnly": true, "testGenerationClosureLimit": 2});
    let mut attempts = 0;
    let mut skipped = Vec::new();
    let mut log = Vec::new();
    let error = repo_budget::run(&mut log, |budget| {
        attempts += 1;
        let result = state.backup_run_attempt(
            &params,
            &mut None,
            capture_manifest::UPLOAD_LIMIT,
            budget,
            engram_store::CaptureCaller::Management,
        );
        skipped = budget.skipped.keys().cloned().collect::<Vec<_>>();
        result
    })
    .unwrap_err();
    assert_eq!(error.0, "generation_closure_over_cap", "{error:?}");
    assert!(error.1.contains("critical/state"), "{error:?}");
    let log = String::from_utf8(log).unwrap();
    assert_eq!(attempts, 1, "{log}");
    assert!(log.is_empty(), "{log}");
    assert!(skipped.is_empty(), "no repo is eligible: {skipped:?}");
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .generation(None)
        .unwrap()
        .is_none());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// An object-cap overflow only the final gate can see (a refused table
/// exclusion carries a page-db entry's last good copy in after the capture
/// passes, unbudgeted) omits the repo entry in place, with no restart. The
/// omitted capture's objects are neither uploaded nor in the generation's
/// closure, and the omission is reported as `repo_over_backup_limit`
/// exactly as a restart's is. The folder's last good copy takes its place
/// when it fits, and is left out too when it does not.
#[test]
fn repo_over_backup_limit_at_the_final_gate_omits_in_place_without_a_restart() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
    let beta = write_fleet_excluding_page_db_module(&data_home, "beta");
    // Enough distinct kept rows for the page-db entry to span many slabs,
    // so its carried copy leaves the repo folder room to grow.
    beta.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 32000)
               INSERT INTO state(v) SELECT randomblob(2000) FROM n;",
    )
    .unwrap();
    let root = repos::tests::unlinked_dir(&data_home).join("repo");
    repos::tests::init_repo(&root, "docs\n");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/note"), b"generation one").unwrap();
    register_test_roots(&state, vec![root.clone()]);
    let id = repos::entry_id(&root, "docs");
    let objects = |items: &[engram_core::staging::StagedItem]| {
        engram_core::staging::entry_closure(items)
            .map(|reference| reference.object_id)
            .collect::<std::collections::BTreeSet<_>>()
    };

    let first = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let base = run_journal(&state, &first);
    let alpha = objects(&base.entries["alpha/state"]).len() as u64;
    let carried_beta = objects(&base.entries["beta/store"]).len() as u64;
    let last_good = objects(&base.entries[&id]);
    assert!(
        carried_beta >= 14,
        "beta must span many slabs: {carried_beta}"
    );

    // From here on beta's exclusion is refused, so its last good copy is
    // carried in after the capture passes; and the repo folder grows by a
    // large file, which takes chunks of its own beside the folder's pack.
    beta.execute_batch(
        "CREATE TABLE pinned(id INTEGER PRIMARY KEY, log_id INTEGER REFERENCES log(id));",
    )
    .unwrap();
    std::fs::write(root.join("docs/large"), vec![0u8; 2 * 1024 * 1024]).unwrap();
    // The repo entry as each capture took it, before the final gate.
    let fresh = std::rc::Rc::new(std::cell::RefCell::new(None));
    let fresh_for_hook = fresh.clone();
    let hook_id = id.clone();
    capture_pass_test_hook::set(move |pass, completed, journal| {
        if completed && pass == engram_core::staging::CapturePass::FiletreeOnly {
            if let Some(items) = journal.entries.get(&hook_id) {
                *fresh_for_hook.borrow_mut() = Some(items.clone());
            }
        }
    });
    let run_at = |limit: u64| {
        let params = json!({"captureOnly": true, "testGenerationClosureLimit": limit});
        let mut attempts = 0;
        let mut log = Vec::new();
        let run = repo_budget::run(&mut log, |budget| {
            attempts += 1;
            state.backup_run_attempt(
                &params,
                &mut None,
                capture_manifest::UPLOAD_LIMIT,
                budget,
                engram_store::CaptureCaller::Management,
            )
        })
        .unwrap();
        let fresh = fresh
            .borrow_mut()
            .take()
            .expect("the repo folder was captured");
        (run, fresh, attempts, String::from_utf8(log).unwrap())
    };
    let assert_in_place = |attempts: u32, log: &str| {
        assert_eq!(attempts, 1, "{log}");
        assert!(!log.contains("restarting capture"), "{log}");
        assert_eq!(log.lines().count(), 1, "{log}");
        for expected in [
            "without restarting",
            "dropped_entries=1",
            "gate=final_payload evidence=proof",
            "fragmentation_slack=",
        ] {
            assert!(log.contains(expected), "missing {expected}: {log}");
        }
    };
    // The fresh capture's own objects are neither uploaded nor anywhere in
    // the generation's closure.
    let assert_left_out = |run: &serde_json::Value, fresh: &[engram_core::staging::StagedItem]| {
        let journal = run_journal(&state, run);
        let row = state
            .store
            .as_ref()
            .unwrap()
            .generation(run["generation"].as_u64())
            .unwrap()
            .unwrap();
        let staging = staging_dir_of(&state, &row);
        let staged: Vec<[u8; 16]> = engram_core::staging::entry_closure(fresh)
            .filter(|reference| reference.staged_locally)
            .map(|reference| reference.object_id)
            .collect();
        assert!(!staged.is_empty(), "the fresh capture staged objects");
        let uploads = &journal
            .publication
            .as_ref()
            .expect("the generation has a publication plan")
            .upload_ids;
        let closure: std::collections::BTreeSet<[u8; 16]> = journal
            .entries
            .values()
            .flat_map(|items| objects(items))
            .collect();
        for object_id in staged {
            assert!(!uploads.contains(&object_id), "{}", hex16(&object_id));
            assert!(!closure.contains(&object_id), "{}", hex16(&object_id));
            assert!(
                !staging.join(hex16(&object_id)).exists(),
                "orphan {}",
                hex16(&object_id)
            );
        }
        journal
    };
    let repo_skip = |limit: u64, carried: bool, projected: u64| {
        let status = state.status(&json!({}));
        let skip = status["repoBackup"]["skips"]
            .as_array()
            .unwrap()
            .iter()
            .find(|skip| skip["cause"] == "repo_over_backup_limit")
            .cloned()
            .expect("the omitted repo has a typed skip");
        assert_eq!(skip["entryId"], json!(id));
        assert_eq!(skip["limit"], json!(limit));
        assert_eq!(skip["carried"], json!(carried));
        assert_eq!(skip["projectedObjects"], json!(projected));
        assert!(status["generationClosure"]["used"].as_u64().unwrap() <= limit);
        state.refresh_health_cache();
        let (_, _, metrics) = state.health_report();
        assert_eq!(metrics["repoBackupSkips"][0]["entryId"], json!(id));
        assert_eq!(
            metrics["repoBackupSkips"][0]["cause"],
            "repo_over_backup_limit"
        );
        assert_eq!(metrics["repoBackupSkips"][0]["carried"], json!(carried));
    };

    // Exactly room for the last good copy: the module, beta's carried copy,
    // the repo folder's last good copy, and one index piece for each of
    // the three packing groups, plus the root manifest.
    let limit = alpha + carried_beta + last_good.len() as u64 + 3 + 1;
    let (run, fresh, attempts, log) = run_at(limit);
    // The grown folder passes its own capture, whose limit holds back only
    // beta's floor of two, but not the final gate once beta's whole copy
    // is carried in.
    let grown = objects(&fresh).len() as u64;
    assert!(
        grown > last_good.len() as u64 && grown + 3 <= last_good.len() as u64 + carried_beta,
        "the fixture must overflow only at the final gate: grown {grown}, last good {}, \
             beta {carried_beta}",
        last_good.len()
    );
    assert_in_place(attempts, &log);
    let journal = assert_left_out(&run, &fresh);
    assert_eq!(
        objects(&journal.entries[&id]),
        last_good,
        "the last good copy is carried in place of the omitted capture"
    );
    repo_skip(limit, true, grown);

    // One object less: the last good copy no longer fits either, so the
    // folder is left out of the generation altogether.
    let (run, fresh, attempts, log) = run_at(limit - 1);
    assert_in_place(attempts, &log);
    let journal = assert_left_out(&run, &fresh);
    assert!(!journal.entries.contains_key(&id));
    let row = state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(run["generation"].as_u64().unwrap()))
        .unwrap()
        .unwrap();
    let manifest = pieced_root_for_row(&state, &row);
    assert!(
        manifest.entries.iter().all(|entry| entry.entry_id != id),
        "the generation's manifest omits the folder"
    );
    assert!(manifest
        .entries
        .iter()
        .any(|entry| entry.entry_id == "alpha/state"));
    repo_skip(limit - 1, false, objects(&fresh).len() as u64);

    capture_pass_test_hook::clear();
    drop(beta);
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[cfg(unix)]
#[test]
fn repo_unreadable_sources_do_not_block_module_publication() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, _, mut params)) = session_v3_worker([0xcd; 16]) else {
        return;
    };
    write_fleet_module(&path, "critical", "critical/state", 0x42);
    params["descriptorPath"] = json!(path.join("critical/engram-catalog.json"));
    params["sourceRoot"] = json!(path.join("critical"));
    let root = repos::tests::unlinked_dir(&path).join("repo");
    repos::tests::init_repo(&root, "docs\n");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/note"), b"optional repo bytes").unwrap();
    register_test_roots(&state, vec![root.clone()]);
    let unreadable = UnreadablePathGuard::new(&root.join("docs/note"));
    let response = state
        .backup_run_management(&params)
        .expect("repo I/O must not block module publication");
    assert_eq!(response["published"], true);
    assert_eq!(
        run_journal(&state, &response)
            .entries
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["critical/state"]
    );
    assert!(response["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["entry"] == repos::entry_id(&root, "docs")));
    drop(unreadable);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
    drop(worker);
}
