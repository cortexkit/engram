use crate::test_support::*;
use crate::*;

/// A closed connection returns its own result while blocking work is still
/// parked. Release that work only after observing runtime completion; a
/// deadline bounds a hang, rather than asserting teardown speed.
#[test]
fn the_module_exits_promptly_while_blocking_work_is_still_running() {
    let _kdf_slot = crate::test_support::kdf();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let (result_tx, result_rx) = std::sync::mpsc::channel();
    let runner = std::thread::spawn(move || {
        let result = run_to_completion(async {
            tokio::task::spawn_blocking(move || {
                started_tx.send(()).unwrap();
                let _ = release_rx.recv_timeout(std::time::Duration::from_secs(30));
            });
            started_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            Err(ModuleError::Message("connection closed".into()))
        });
        result_tx.send(result).unwrap();
    });
    let result = result_rx.recv_timeout(std::time::Duration::from_secs(10));
    // Unpark even on failure, so the test leaves no blocking task behind.
    let _ = release_tx.send(());
    let result = result.expect("runtime must return before blocking work is released");
    engram_worker_harness::join_test_thread(runner).unwrap();
    assert!(
        matches!(&result, Err(ModuleError::Message(m)) if m == "connection closed"),
        "the module's own result must be returned: {result:?}"
    );
}

#[test]
fn manifest_declares_project_free_binds() {
    let capabilities = manifest("engram")
        .capabilities
        .expect("engram must declare its bind capabilities");
    assert!(
        capabilities
            .provides
            .iter()
            .any(|capability| capability == BIND_NO_PROJECT_CAPABILITY),
        "engram must declare {BIND_NO_PROJECT_CAPABILITY}"
    );
}

#[test]
fn manifest_declares_exact_capabilities() {
    let manifest = serde_json::to_value(manifest("engram")).unwrap();
    assert_eq!(
        manifest["capabilities"]["provides"],
        json!([
            "backup/v1",
            "engram-backup-enable/v1",
            "engram-backup-join/v1",
            "doctor/v1",
            BIND_NO_PROJECT_CAPABILITY,
            "engram-hub-cuts/v1",
            "engram-cut-owner/v1",
            "session-fragments/v1",
            "operator-app/v1",
            subc_protocol::scope::SCOPE_FEDERATED_CAPABILITY,
        ])
    );
}

#[test]
fn manifest_declares_module_and_display_names() {
    let wire = serde_json::to_value(manifest("engram")).unwrap();
    assert_eq!(wire["module_name"], json!("Engram"));
    assert_eq!(wire["display_name"], json!("Backup and Restore"));
    assert_eq!(wire["icon"], json!("database-backup"));
}

#[test]
fn manifest_limits_paired_apps_to_projects_computers_and_backup_setup() {
    let wire = serde_json::to_value(manifest("engram")).unwrap();
    assert_eq!(wire["hosts_third_party_code"], false);
    let callosum = &wire["provider_declarations"]["callosum"];
    assert_eq!(callosum["version"], 1);
    let operations = callosum["phone_operations"].as_array().unwrap();
    assert_eq!(
        operations
            .iter()
            .map(|operation| operation["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "backup.project_run",
            "project_files.preview",
            "project_files.bring",
            "project_files.sources",
            "backup.computers",
            "backup.overview",
            "backup.overview_watch",
            "engram.backup_enable",
            "engram.backup_enable_cancel",
            "engram.backup_join",
        ]
    );
    for operation in operations {
        assert_eq!(operation["surface"], "management", "{operation}");
        assert_eq!(operation["audience"], json!(["app"]), "{operation}");
        // A person reads both on the page of a paired device, which refuses
        // longer texts.
        for (text, most) in [("title", 60), ("description", 120)] {
            let length = operation[text].as_str().unwrap().chars().count();
            assert!((1..=most).contains(&length), "{text}: {operation}");
        }
    }
    assert_eq!(
        wire["provider_declarations"]["claustrum"],
        json!({"v":1,"grants":[
            {"audience":"cortexkit-account:backup-read", "operation":"account_token"},
            {"audience":"cortexkit-account:backup-enable", "operation":"account_token"},
            {"audience":"cortexkit-engram:backup", "operation":"account_token"},
            {"audience":"cortexkit-engram:restore", "operation":"account_token"}
        ]})
    );
}

/// The manifest's provenance must carry only facts this binary can vouch
/// for. The expected schema version comes from a real store migrated to
/// head, not from the migration list the implementation reads, so a
/// constructor that reported some other number would be caught.
#[test]
fn manifest_provenance_declares_wire_version_schema_head_and_the_built_commit() {
    let _kdf_slot = crate::test_support::kdf();
    let wire = serde_json::to_value(manifest("engram")).unwrap();
    let provenance = &wire["provenance"];
    assert!(
        provenance.is_object(),
        "provenance must be declared: {wire}"
    );
    assert_eq!(
        provenance["wire_crate_version"],
        json!(subc_protocol::SUBC_PROTOCOL_CRATE_VERSION),
        "{provenance}"
    );
    let (path, state) = ceremony_test_state();
    let live_head = state.store.as_ref().unwrap().schema_head().unwrap();
    assert_eq!(
        provenance["store_schema_version"],
        json!(live_head.to_string()),
        "the declared schema must equal a freshly migrated store's head"
    );
    // The lock digest is never captured. The commit is the one build.rs
    // stamped, and only a clean tree may attest it.
    assert!(
        provenance.get("build_lock_digest").is_none(),
        "{provenance}"
    );
    match (
        option_env!("ENGRAM_BUILD_REV"),
        option_env!("ENGRAM_BUILD_TREE"),
    ) {
        (Some(revision), Some("clean")) => {
            assert_eq!(provenance["build_git_sha"], json!(revision), "{provenance}");
            assert!(provenance.get("build_git_sha_absence_reason").is_none());
        }
        (Some(_), _) => assert_eq!(
            provenance["build_git_sha_absence_reason"],
            json!("declined_dirty"),
            "{provenance}"
        ),
        (None, _) => assert_eq!(
            provenance["build_git_sha_absence_reason"],
            json!("no_git_dir"),
            "{provenance}"
        ),
    }
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// Each build.rs outcome maps to its own provenance answer, and only an
/// exact `clean` stamp attests the commit.
#[test]
fn build_stamps_map_to_attested_declined_or_absent_commit() {
    let _kdf_slot = crate::test_support::kdf();
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let declared = |revision, tree| {
        serde_json::to_value(
            build_provenance_from_source(build_git_sha_source(revision, tree), None, None).unwrap(),
        )
        .unwrap()
    };
    let clean = declared(Some(sha), Some("clean"));
    assert_eq!(clean["build_git_sha"], json!(sha), "{clean}");
    for tree in [Some("dirty"), Some("Clean"), None] {
        let refused = declared(Some(sha), tree);
        assert!(refused.get("build_git_sha").is_none(), "{refused}");
        assert_eq!(
            refused["build_git_sha_absence_reason"],
            json!("declined_dirty")
        );
    }
    let absent = declared(None, None);
    assert!(absent.get("build_git_sha").is_none(), "{absent}");
    assert_eq!(absent["build_git_sha_absence_reason"], json!("no_git_dir"));
}

/// Registration-channel admission replaces the launch nonce, so HELLO must
/// declare channel support and must not imply it read a nonce.
#[test]
fn hello_declares_registration_channel_without_a_nonce() {
    let _kdf_slot = crate::test_support::kdf();
    let config = ModuleConfig {
        connection_file_path: PathBuf::from("unused"),
        module_id: DEFAULT_MODULE_ID.into(),
    };
    let body = hello_body(&config);
    assert_eq!(body.launch_nonce, None);
    assert_eq!(body.manifest.registration_channel, Some(true));
    let wire = serde_json::to_value(&body.manifest).unwrap();
    assert!(wire["provenance"].is_object(), "{wire}");
    assert!(
        wire["provenance"].get("launch_nonce_source").is_none(),
        "{wire}"
    );
}

/// An explicit single-descriptor run asked for exactly that module, so a
/// missing source still refuses it before any staging exists.
#[test]
fn missing_source_in_an_explicit_descriptor_run_still_refuses_before_staging() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    std::fs::remove_dir_all(source.join("tree")).unwrap();

    let error = state
        .backup_run_management(&json!({
            "descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true,
        }))
        .unwrap_err();
    assert_eq!(error.0, "capture_failed");
    assert!(
        error.1.contains("preflight refused before staging") && error.1.contains("configs/tree"),
        "{}",
        error.1
    );
    let staging_root = state.keystore.as_ref().unwrap().data_dir().join("staging");
    assert_eq!(
        std::fs::read_dir(&staging_root)
            .map(|entries| entries.count())
            .unwrap_or(0),
        0
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn manifest_barrier_precedes_generation_record_callback() {
    let _kdf_slot = crate::test_support::kdf();
    let path = ceremony_test_dir();
    let staging = engram_core::staging::Staging {
        bmk: &[0x31; 32],
        chunker_bmk_epoch0: &[0x31; 32],
        account_id: [0x32; 16],
        keyset_id: [0x33; 16],
        key_epoch: 0,
        dir: path.clone(),
    };
    let journal = engram_core::staging::Journal {
        module_id: "ordering".into(),
        complete: true,
        ..Default::default()
    };
    let manifest_id = [0x34; 16];
    let mut next_id = 0u128;
    let mut mint = || {
        next_id += 1;
        next_id.to_le_bytes()
    };
    let record_called = std::cell::Cell::new(false);

    let error = commit_generation_after_staging_barrier(
        &staging,
        &journal,
        &mut mint,
        &[manifest_id],
        false,
        || {
            record_called.set(true);
            Ok(1)
        },
    )
    .unwrap_err();
    assert_eq!(error.0, "capture_failed");
    assert!(
        !record_called.get(),
        "the ledger callback must not run before the manifest joins the barrier"
    );

    std::fs::write(path.join(hex16(&manifest_id)), b"manifest").unwrap();
    let error = commit_generation_after_staging_barrier(
        &staging,
        &journal,
        &mut mint,
        &[manifest_id],
        true,
        || panic!("the ledger callback must not run when the expected source is missing"),
    )
    .unwrap_err();
    assert_eq!(error.0, "capture_failed");
    assert!(!path.join("journal.bin").exists());

    std::fs::write(
        path.join(engram_core::staging::BACKUP_SOURCE_FILE),
        [0; engram_core::backup_source::SEALED_LEN],
    )
    .unwrap();
    let (sequence, journal_bytes) = commit_generation_after_staging_barrier(
        &staging,
        &journal,
        &mut mint,
        &[manifest_id],
        true,
        || {
            record_called.set(true);
            Ok(41)
        },
    )
    .unwrap();
    assert_eq!(sequence, 41);
    assert!(
        journal_bytes > 16,
        "the encrypted journal bytes are counted"
    );
    assert!(record_called.get());
    assert_eq!(staging.resume().unwrap(), journal);

    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn engram_core_spread_sample_is_evenly_spaced_and_distinct() {
    let _kdf_slot = crate::test_support::kdf();
    assert_eq!(engram_core::restore::spread_sample(10, 1), vec![5]);
    assert_eq!(engram_core::restore::spread_sample(10, 2), vec![2, 7]);
    assert_eq!(engram_core::restore::spread_sample(3, 8), vec![0, 1, 2]);
    assert!(engram_core::restore::spread_sample(5, 0).is_empty());
    let many = engram_core::restore::spread_sample(14_883, 8);
    assert_eq!(many.len(), 8);
    assert!(many.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(*many.last().unwrap() < 14_883);
}

#[test]
fn ceremony_test_dirs_are_unique_under_parallel_allocation() {
    let _kdf_slot = crate::test_support::kdf();
    use std::collections::BTreeSet;
    use std::sync::{Arc, Barrier};

    const THREADS: usize = 16;
    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                ceremony_test_dir()
            })
        })
        .collect();
    let parallel: Vec<_> = handles
        .into_iter()
        .map(|handle| {
            engram_worker_harness::join_test_thread(handle)
                .expect("fixture allocation thread panicked")
        })
        .collect();
    assert!(parallel.iter().all(|path| path.is_dir()));
    assert_eq!(parallel.iter().collect::<BTreeSet<_>>().len(), THREADS);

    let first_same_tick = ceremony_test_dir_path(0);
    let second_same_tick = ceremony_test_dir_path(0);
    assert_ne!(first_same_tick, second_same_tick);
    let sequential: Vec<_> = (0..10_000).map(|_| ceremony_test_dir_path(0)).collect();
    assert_eq!(
        sequential.iter().collect::<BTreeSet<_>>().len(),
        sequential.len(),
        "fixture directory allocator must not reuse a same-tick path"
    );

    for path in parallel {
        let _ = std::fs::remove_dir_all(path);
    }
}

#[test]
fn production_fold_limits_are_the_fixed_protocol_constants() {
    let _kdf_slot = crate::test_support::kdf();
    assert_eq!(
        session::state::FoldLimits::production(),
        session::state::FoldLimits {
            tail_byte_budget: 3 * 1024 * 1024,
            fanout: 448,
            slots: 128,
        }
    );
}

#[test]
fn export_generation_complete_closure_has_private_keys_and_openable_objects() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation) = staged_local_publication();
    let output = path.join("complete-export");
    let result = export::export_generation(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
        &state.enrollment().unwrap(),
        &ExportObjectReader::default(),
        generation.device_seq,
        &output,
    )
    .unwrap();
    assert!(result.missing.is_empty());
    assert!(output.join("keystore.json").is_file());
    assert!(output.join("manifest.sha256").is_file());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn export_generation_refuses_a_non_file_staged_manifest() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation) = staged_local_publication();
    let manifest_path = path
        .join("staging")
        .join(hex16(&generation.pub_id))
        .join(hex16(&generation.manifest_object_id));
    std::fs::remove_file(&manifest_path).unwrap();
    std::fs::create_dir(&manifest_path).unwrap();
    let error = export::export_generation(
        state.store.as_ref().unwrap(),
        state.keystore.as_ref().unwrap(),
        &state.enrollment().unwrap(),
        &ExportObjectReader::default(),
        generation.device_seq,
        &path.join("bad-manifest-export"),
    )
    .unwrap_err();
    assert!(matches!(error, export::ExportError::Io { .. }));
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// The service can go away before the module, for example when the computer
/// shuts down. That must not end in a log line that reads like a fault.
#[tokio::test]
async fn a_connection_that_closed_before_the_last_answers_is_an_ordinary_end() {
    let _kdf_slot = crate::test_support::kdf();
    let (module_side, subc_side) = tokio::io::duplex(1024);
    drop(subc_side);
    let (tx, rx) = mpsc::channel::<Frame>(EGRESS_BUFFER);
    let writer = tokio::spawn(drain_writer(module_side, rx));
    tx.send(management_bind_frame(json!({"kind":"direct"}), json!(null)))
        .await
        .unwrap();
    drop(tx);
    finish_egress(writer, std::time::Duration::from_secs(5))
        .await
        .expect("nobody is left to read the answer");
    let panicked = tokio::spawn(async { panic!("a defect of the writer") });
    assert!(
        finish_egress(panicked, std::time::Duration::from_secs(5))
            .await
            .is_err(),
        "a defect stays an error"
    );
}

#[tokio::test]
async fn shutdown_stops_waiting_for_replies_of_requests_still_in_flight() {
    let _kdf_slot = crate::test_support::kdf();
    let (module_side, _subc_side) = tokio::io::duplex(1024);
    let (tx, rx) = mpsc::channel::<Frame>(EGRESS_BUFFER);
    let writer = tokio::spawn(drain_writer(module_side, rx));
    // A management task still running holds its own sender, so the writer
    // cannot see the end of the channel until that task finishes.
    let in_flight = tx.clone();
    drop(tx);
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        finish_egress(writer, std::time::Duration::from_millis(200)),
    )
    .await
    .expect("the egress drain is bounded by its cap, not by in-flight work")
    .unwrap();
    assert!(
        !in_flight.is_closed(),
        "shutdown must stop waiting while the writer still awaits in-flight work"
    );
    drop(in_flight);
}
