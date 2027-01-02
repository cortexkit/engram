use super::*;
use crate::test_support::*;

const MODULE_NAME: &str = "cingulate";
const HEALTH: &str =
    "A restore of Approvals isn't finished, so its last backup is kept until it is.";

fn idle_service() -> Arc<Mutex<Core>> {
    Arc::new(Mutex::new(Core {
        active: false,
        ..Core::new(plan())
    }))
}

fn response(half_placed: Value) -> (FrameType, Value) {
    (
        FrameType::Response,
        json!({"op":"restore.active", "half_placed":half_placed}),
    )
}

fn report(core: &Mutex<Core>, half_placed: Value) {
    core.lock().unwrap().activity_reply = Some(response(half_placed));
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn manual(state: &EngramState) -> Result<Value, (String, String)> {
    manual_with(state, json!({"captureOnly":true}))
}

fn manual_with(state: &EngramState, params: Value) -> Result<Value, (String, String)> {
    // The test config home is thread-local. Read the fixture's settings on the
    // same thread that wrote them, while the fake service answers on the runtime.
    tokio::task::block_in_place(|| state.backup_run_management(&params))
}

fn newest(state: &EngramState) -> engram_store::GenerationRow {
    state
        .store
        .as_ref()
        .unwrap()
        .generation(None)
        .unwrap()
        .unwrap()
}

fn skip(state: &EngramState) -> engram_store::GenerationCaptureSkip {
    newest(state)
        .capture_skips
        .unwrap()
        .into_iter()
        .find(|skip| skip.entry_id == MODULE_NAME)
        .expect("the backup reports why Approvals was left unread")
}

fn restored_file(target: &Path, entry: &str, path: &str) -> PathBuf {
    target
        .join(engram_core::restore::restore_entry_key(entry).unwrap())
        .join(path)
}

#[test]
fn manual_backups_keep_the_complete_half_placed_module_twice_then_read_it_on_release() {
    let _slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let _cleanup = crate::ProvisionalDirectory::new(home.clone());
    crate::startup::catalog::write_catalog(&home.join("engram")).unwrap();
    write_fleet_module(&home, MODULE_NAME, "cingulate/tree", 0x11);
    let module = home.join(MODULE_NAME);
    let db = rusqlite::Connection::open(module.join("store.db")).unwrap();
    db.execute_batch(
        "CREATE TABLE original (value TEXT); INSERT INTO original VALUES ('last good copy');",
    )
    .unwrap();
    drop(db);
    let catalog_file = module.join("engram-catalog.json");
    let mut catalog: Value = serde_json::from_slice(&fs::read(&catalog_file).unwrap()).unwrap();
    catalog["entries"].as_array_mut().unwrap().push(json!({"entry_id":"cingulate/db","class":"portable","mechanism":"whole-db","writer_interaction":"backup-api-live","path":"store.db"}));
    fs::write(&catalog_file, serde_json::to_vec(&catalog).unwrap()).unwrap();
    write_fleet_module(&home, "plans", "plans/tree", 0x22);
    let settings = crate::config::config_home().unwrap().join("cortexkit");
    fs::create_dir_all(settings.join(MODULE_NAME)).unwrap();
    fs::write(settings.join("cingulate/old.txt"), b"old folder settings").unwrap();
    fs::write(settings.join("cingulate.jsonc"), b"old file settings").unwrap();
    fs::write(settings.join("cingulate-two.jsonc"), b"old other settings").unwrap();
    let core = idle_service();
    runtime().block_on(async {
        let state = connect_with_restore_calls(state, Arc::clone(&core), false);
        assert!(!state.confirmed_restore.handles(PREPARE));
        // An older service omits half_placed entirely.
        let first = manual(&state).unwrap();
        let generation = first["generation"].as_u64().unwrap();
        let original_times = read_times(&state, Some(generation));
        fs::remove_file(&catalog_file).unwrap();
        fs::remove_file(module.join("store.db")).unwrap();
        fs::remove_file(module.join("tree/data.bin")).unwrap();
        fs::write(module.join("tree/half.txt"), b"half placed").unwrap();
        write_fleet_directory_copy(
            &home,
            "copied-approvals",
            MODULE_NAME,
            &[("cingulate/tree", "tree", 0x99)],
        );
        write_fleet_module(&home, "plans", "plans/tree", 0x33);
        fs::remove_dir_all(settings.join(MODULE_NAME)).unwrap();
        fs::write(settings.join("cingulate.jsonc"), b"half placed settings").unwrap();
        fs::write(
            settings.join("cingulate-two.jsonc"),
            b"current other settings",
        )
        .unwrap();
        report(&core, json!([MODULE_NAME]));

        for _ in 0..2 {
            let backup = manual(&state).unwrap();
            assert_eq!(skip(&state).cause.as_str(), "restore_unfinished");
            let staged = run_journal(&state, &backup);
            assert_eq!(
                staged.skip_reports[MODULE_NAME][0].0,
                engram_core::staging::CaptureSkipCause::FileUnreadable,
                "a 0.1.0 journal reader only knows the fallback word"
            );
            let times = read_times(&state, backup["generation"].as_u64());
            assert_eq!(times["cingulate/db"], original_times["cingulate/db"]);
            assert_eq!(times["cingulate/tree"], original_times["cingulate/tree"]);
            assert!(times["plans/tree"] > original_times["plans/tree"]);
            let (health, detail, _) = state.health_report();
            assert_eq!(health, crate::HealthStatus::Degraded, "{detail}");
            assert!(detail.contains(HEALTH), "{detail}");
            let restored = tempfile::tempdir().unwrap();
            state
                .restore_run(
                    &json!({"generation":backup["generation"], "targetRoot":restored.path()}),
                )
                .unwrap();
            let file = |entry, path| {
                fs::read(restored_file(restored.path(), entry, path))
                    .unwrap_or_else(|error| panic!("reading restored {entry}, {path}: {error}"))
            };
            assert_eq!(file("cingulate/tree", "data.bin"), vec![0x11; 96_000]);
            assert!(!restored_file(restored.path(), "cingulate/tree", "half.txt").exists());
            let restored_db = rusqlite::Connection::open_with_flags(
                restored_file(
                    restored.path(),
                    "cingulate/db",
                    &staged.entries["cingulate/db"][0].path,
                ),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            assert_eq!(
                restored_db
                    .query_row("SELECT value FROM original", [], |row| row
                        .get::<_, String>(0))
                    .unwrap(),
                "last good copy"
            );
            assert_eq!(file("plans/tree", "data.bin"), vec![0x33; 96_000]);
            assert_eq!(
                file("engram/settings", "cingulate/old.txt"),
                b"old folder settings"
            );
            assert_eq!(
                file("engram/settings", "cingulate.jsonc"),
                b"old file settings"
            );
            assert_eq!(
                file("engram/settings", "cingulate-two.jsonc"),
                b"current other settings"
            );
        }

        assert_eq!(
            state
                .backup_verify(&json!({"generation":generation, "source":"local"}))
                .unwrap()["ok"],
            true
        );
        fs::remove_dir_all(home.join("copied-approvals")).unwrap();
        write_fleet_module(&home, MODULE_NAME, "cingulate/tree", 0x77);
        report(&core, json!([]));
        let released = manual(&state).unwrap();
        let times = read_times(&state, released["generation"].as_u64());
        assert_eq!(times["cingulate/tree"], times["plans/tree"]);
        let restored = tempfile::tempdir().unwrap();
        state
            .restore_run(
                &json!({"generation":released["generation"], "targetRoot":restored.path()}),
            )
            .unwrap();
        assert_eq!(
            fs::read(restored_file(restored.path(), "cingulate/tree", "data.bin")).unwrap(),
            vec![0x77; 96_000]
        );
        assert!(!state.health_report().1.contains(HEALTH));
        assert_eq!(
            core.lock().unwrap().requests.len(),
            4,
            "verify and restore don't ask about backup admission"
        );
    });
}

fn with(params: &Value, extra: Value) -> Value {
    let mut params = params.clone();
    params
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    params
}

fn stage_one_module(state: &EngramState, home: &Path, params: &Value) -> u64 {
    let module = home.join(MODULE_NAME);
    let captured = state
        .backup_run_management(&with(
            params,
            json!({
                "captureOnly":true,
                "descriptorPath":module.join("engram-catalog.json"),
                "sourceRoot":module,
            }),
        ))
        .unwrap();
    captured["generation"].as_u64().unwrap()
}

#[test]
fn stale_waiting_upload_admits_its_recapture_and_project_capture_never_measures_the_fleet() {
    let _slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, home, state, params)) = fleet_worker_fixture([0x63; 16]) else {
        return;
    };
    let _cleanup = crate::ProvisionalDirectory::new(home.clone());
    write_fleet_module(&home, MODULE_NAME, "cingulate/tree", 0x11);
    let project = crate::repos::tests::unlinked_dir(&home).join("project");
    fs::create_dir_all(&project).unwrap();
    fs::write(project.join("note"), b"project").unwrap();
    register_test_roots(&state, vec![project]);
    let first = state.backup_run_management(&params).unwrap();
    assert_eq!(first["published"], true);
    let waiting = state
        .backup_run_management(&with(&params, json!({"captureOnly":true})))
        .unwrap()["generation"]
        .as_u64()
        .unwrap();
    let overtaking = stage_one_module(&state, &home, &params);
    assert_eq!(
        state
            .backup_publish(&with(&params, json!({"generation":overtaking})))
            .unwrap()["published"],
        true
    );
    let core = idle_service();
    core.lock().unwrap().active = true;
    runtime().block_on(async {
        let state = connect_with_restore_calls(state, Arc::clone(&core), false);
        let attempt = state
            .store
            .as_ref()
            .unwrap()
            .capture_attempt()
            .unwrap()
            .unwrap();
        let retry = || {
            let state = Arc::clone(&state);
            let params = with(&params, json!({"generation":waiting}));
            tokio::task::spawn_blocking(move || {
                state.backup_publish_for_caller(&params, engram_store::CaptureCaller::Scheduler)
            })
        };
        assert_eq!(retry().await.unwrap().unwrap_err().0, "restore_in_progress");
        let store = state.store.as_ref().unwrap();
        assert!(store
            .unpublished_generation(Some(waiting))
            .unwrap()
            .is_some());
        let after = store.capture_attempt().unwrap().unwrap();
        assert_eq!(after.attempt_environment, attempt.attempt_environment);
        assert_eq!(after.consecutive_failures, 0);

        core.lock().unwrap().active = false;
        report(&core, json!([MODULE_NAME]));
        write_fleet_module(&home, MODULE_NAME, "cingulate/tree", 0x99);
        assert_eq!(retry().await.unwrap().unwrap()["published"], true);
        assert_eq!(skip(&state).cause.as_str(), "restore_unfinished");
        assert!(store
            .unpublished_generation(Some(waiting))
            .unwrap()
            .is_none());

        // Export reads a published backup, so exercise it with the Worker while
        // the fake service still reports the half-placed module.
        let export = tempfile::tempdir().unwrap();
        let dir = export.path().join("export");
        let export_params = with(
            &params,
            json!({"generationSeq":first["generation"], "dir": dir}),
        );
        tokio::task::block_in_place(|| state.export_generation(&export_params)).unwrap();
        assert!(dir.is_dir());

        let walked = state
            .capture_environment_derivations
            .load(Ordering::Relaxed);
        crate::capture::project::handle(
            &state,
            json!({"projectId":"project","requestKey":"half-placed-project"}),
        )
        .await
        .unwrap();
        assert_eq!(
            state
                .capture_environment_derivations
                .load(Ordering::Relaxed),
            walked,
            "project backup must not walk catalogs to measure the environment"
        );
        let row = newest(&state);
        assert!(!row.full_backup);
        assert!(!row
            .capture_skips
            .unwrap_or_default()
            .iter()
            .any(|skip| skip.cause.as_str() == "restore_unfinished"));
        assert_eq!(
            core.lock().unwrap().requests.len(),
            3,
            "export doesn't ask about backup admission"
        );
    });
}

#[test]
fn an_in_run_retry_on_a_new_head_keeps_the_first_admission_even_after_release() {
    use crate::capture::run::capture_pass_test_hook;

    let _slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, home, state, params)) = fleet_worker_fixture([0x64; 16]) else {
        return;
    };
    let _cleanup = crate::ProvisionalDirectory::new(home.clone());
    write_fleet_module(&home, MODULE_NAME, "cingulate/tree", 0x11);
    write_fleet_module(&home, "plans", "plans/tree", 0x22);
    assert_eq!(
        state.backup_run_management(&params).unwrap()["published"],
        true
    );
    let partial = stage_one_module(&state, &home, &params);
    write_fleet_module(&home, MODULE_NAME, "cingulate/tree", 0x99);
    let core = idle_service();
    report(&core, json!([MODULE_NAME]));
    runtime().block_on(async {
        let state = connect_with_restore_calls(state, Arc::clone(&core), false);
        let reading = Arc::clone(&state);
        let service = Arc::clone(&core);
        let run = tokio::task::spawn_blocking(move || {
            let publisher = Arc::clone(&reading);
            let partial = publisher
                .store
                .as_ref()
                .unwrap()
                .generation(Some(partial))
                .unwrap()
                .unwrap();
            let published = params.clone();
            let mut competing_head = Some(partial);
            capture_pass_test_hook::set(move |_, _, _| {
                if let Some(partial) = competing_head.take() {
                    // This upload lands after the run chose its base but before
                    // it seals the generation that will be refused as stale.
                    publisher
                        .publish_generation(&published, &partial)
                        .unwrap()
                        .unwrap();
                    report(&service, json!([]));
                }
            });
            let result = reading.backup_run_management(&params);
            capture_pass_test_hook::clear();
            result.unwrap()
        })
        .await
        .unwrap();
        assert_eq!(run["published"], true);
        assert_eq!(
            run["generation"],
            partial + 2,
            "the first capture was replaced after the head moved"
        );
        assert_eq!(skip(&state).cause.as_str(), "restore_unfinished");
        assert_eq!(
            core.lock().unwrap().requests.len(),
            1,
            "the retry is part of the same admission"
        );
    });
}

#[test]
fn scheduled_capture_uses_the_second_admission_and_reports_a_module_never_backed_up() {
    let _slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let _cleanup = crate::ProvisionalDirectory::new(home.clone());
    write_fleet_module(&home, MODULE_NAME, "cingulate/tree", 0x11);
    write_fleet_module(&home, "plans", "plans/tree", 0x22);
    let core = idle_service();
    core.lock()
        .unwrap()
        .activity_replies
        .extend([response(json!([])), response(json!([MODULE_NAME]))]);
    runtime().block_on(async {
        let state = connect_with_restore_calls(state, Arc::clone(&core), false);
        let mut not_due = due_capture_inputs();
        not_due.last_full_capture_ms = not_due.now_ms;
        crate::capture_scheduler_tick(Arc::clone(&state), &not_due, |_| {
            unreachable!("backup isn't due")
        })
        .await;
        assert!(core.lock().unwrap().requests.is_empty());
        fleet_scheduler_tick(&state).await;
        let row = newest(&state);
        assert!(row.full_backup);
        let journal = run_journal(&state, &json!({"generation":row.device_seq}));
        assert!(
            !journal.entries.contains_key("cingulate/tree"),
            "not even an empty entry may replace this module"
        );
        assert!(journal.entries.contains_key("plans/tree"));
        assert!(skip(&state).reason.contains("no earlier module entries"));
        assert!(state.health_report().1.contains(HEALTH));
        let attempt = state
            .store
            .as_ref()
            .unwrap()
            .capture_attempt()
            .unwrap()
            .unwrap();
        assert_eq!(attempt.outcome_code, None);
        assert_eq!(attempt.consecutive_failures, 0);
        assert_eq!(core.lock().unwrap().requests.len(), 2);
        assert_eq!(
            state
                .capture_environment_derivations
                .load(Ordering::Relaxed),
            2,
            "the failure streak belongs to what the second answer lets the backup read"
        );
    });
}

#[test]
fn settings_that_are_only_earlier_copies_keep_their_time_and_one_module_alone_is_refused() {
    let _slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let _cleanup = crate::ProvisionalDirectory::new(home.clone());
    crate::startup::catalog::write_catalog(&home.join("engram")).unwrap();
    write_fleet_module(&home, MODULE_NAME, "cingulate/tree", 0x11);
    let settings = crate::config::config_home().unwrap().join("cortexkit");
    fs::create_dir_all(&settings).unwrap();
    fs::write(settings.join("cingulate.jsonc"), b"last good settings").unwrap();
    let core = idle_service();
    runtime().block_on(async {
        let state = connect_with_restore_calls(state, Arc::clone(&core), false);
        let first = manual(&state).unwrap()["generation"].as_u64();
        fs::write(settings.join("cingulate.jsonc"), b"half placed settings").unwrap();
        report(&core, json!([MODULE_NAME]));

        let module = home.join(MODULE_NAME);
        let refused = manual_with(
            &state,
            json!({
                "captureOnly":true,
                "descriptorPath":module.join("engram-catalog.json"),
                "sourceRoot":module,
            }),
        );
        assert_eq!(refused.unwrap_err().0, "restore_unfinished");
        assert_eq!(Some(newest(&state).device_seq), first);

        let kept = manual(&state).unwrap()["generation"].as_u64();
        assert_eq!(
            read_times(&state, kept)["engram/settings"],
            read_times(&state, first)["engram/settings"]
        );
    });
}

#[test]
fn malformed_activity_and_blocking_refusals_do_not_capture_or_add_a_failure() {
    let _slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let _cleanup = crate::ProvisionalDirectory::new(home.clone());
    write_fleet_module(&home, "plans", "plans/tree", 0x22);
    let core = idle_service();
    runtime().block_on(async {
        let state = connect_with_restore_calls(state, Arc::clone(&core), false);
        let store = state.store.as_ref().unwrap();
        let refusal = |blocks| {
            (
                FrameType::Error,
                json!({"code":"restore_unavailable", "detail":{"blocks_update":blocks}}),
            )
        };
        for reply in [
            response(json!(null)),
            response(json!("cingulate")),
            response(json!(["../../cingulate"])),
            response(json!([3])),
            response((0..1025).map(|n| format!("module-{n}")).collect()),
            refusal(true),
            (FrameType::Error, json!({"code":"restore_unavailable"})),
        ] {
            core.lock().unwrap().activity_reply = Some(reply);
            let (code, message) = manual(&state).unwrap_err();
            assert_eq!(code, "restore_unavailable");
            assert_eq!(message, RESTORE_UNAVAILABLE);
            fleet_scheduler_tick(&state).await;
            assert!(store.generation(None).unwrap().is_none());
            assert!(store.capture_attempt().unwrap().is_none());
        }
        assert!(!state.health_report().1.contains(RESTORE_UNAVAILABLE));
        *state
            .confirmed_restore
            .restore_unavailable_since
            .lock()
            .unwrap() = Some(std::time::Instant::now() - Duration::from_secs(60 * 60));
        let (health, detail, _) = state.health_report();
        assert_eq!(health, crate::HealthStatus::Degraded, "{detail}");
        assert!(detail.contains(RESTORE_UNAVAILABLE), "{detail}");

        core.lock().unwrap().activity_reply = Some(refusal(false));
        manual(&state).unwrap();
        assert!(!state.health_report().1.contains(RESTORE_UNAVAILABLE));
    });
}

#[test]
fn half_placed_keeps_the_failure_ceiling_but_release_rearms_it_and_manual_runs_bypass_it() {
    use crate::capture::{
        capture_failure_gate_holds, measure_capture_environment, CAPTURE_FAILURE_CEILING,
    };
    use engram_store::CaptureCaller;

    let _slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let _cleanup = crate::ProvisionalDirectory::new(home.clone());
    write_fleet_module(&home, MODULE_NAME, "cingulate/tree", 0x11);
    write_fleet_module(&home, "plans", "plans/tree", 0x22);
    let core = idle_service();
    report(&core, json!([MODULE_NAME]));
    runtime().block_on(async {
        let state = connect_with_restore_calls(state, Arc::clone(&core), false);
        let store = state.store.as_ref().unwrap();
        let full = measure_capture_environment(&state, &json!({}), &BackupAdmission::default());
        let half_placed = measure_capture_environment(
            &state,
            &json!({}),
            &BackupAdmission {
                half_placed: BTreeSet::from([MODULE_NAME.into()]),
            },
        );
        let failures = |token| {
            for _ in 0..CAPTURE_FAILURE_CEILING {
                store
                    .record_capture_attempt_with_cost(
                        Some("capture_failed"),
                        Some("fixture"),
                        None,
                        Some(token),
                        CaptureCaller::Scheduler,
                    )
                    .unwrap();
            }
        };
        failures(full.token());
        assert_eq!(
            capture_failure_gate_holds(&state, &half_placed),
            Some(true),
            "the removed catalog is not proof of repair"
        );
        fleet_scheduler_tick(&state).await;
        assert!(store.generation(None).unwrap().is_none());
        assert_eq!(
            core.lock().unwrap().requests.len(),
            1,
            "no second admission when the ceiling holds"
        );
        manual(&state).unwrap();
        assert_eq!(skip(&state).cause.as_str(), "restore_unfinished");
        assert!(
            manual_with(
                &state,
                json!({"captureOnly":true,"testGenerationClosureLimit":1})
            )
            .is_err(),
            "one object doesn't fit this backup's root and file"
        );
        assert_eq!(
            store
                .capture_attempt()
                .unwrap()
                .unwrap()
                .attempt_environment,
            Some(half_placed.token())
        );

        failures(half_placed.token());
        report(&core, json!([]));
        assert_eq!(
            capture_failure_gate_holds(&state, &full),
            Some(false),
            "a failure with half-placed modules cannot latch a complete environment"
        );
        fleet_scheduler_tick(&state).await;
        let row = newest(&state);
        assert!(run_journal(&state, &json!({"generation":row.device_seq}))
            .entries
            .contains_key("cingulate/tree"));
    });
}

#[test]
fn the_poll_alone_starts_and_ends_the_health_sentence() {
    let _slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let _cleanup = crate::ProvisionalDirectory::new(home);
    let core = idle_service();
    runtime().block_on(async {
        let state = connect_with_restore_calls(state, Arc::clone(&core), false);
        report(&core, json!([MODULE_NAME]));
        query_activity(&state).await.unwrap();
        assert!(state.health_report().1.contains(HEALTH));

        report(&core, json!([]));
        query_activity(&state).await.unwrap();
        assert!(!state.health_report().1.contains(HEALTH));
    });
}

/// A new computer whose restore stopped halfway holds data of two computers.
#[test]
fn a_module_that_still_waits_for_its_restore_is_left_unread_as_well() {
    let _slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let _cleanup = crate::ProvisionalDirectory::new(home.clone());
    crate::startup::catalog::write_catalog(&home.join("engram")).unwrap();
    for (module, entry, byte) in [
        (MODULE_NAME, "cingulate/tree", 0x11),
        ("occipital", "occipital/tree", 0x22),
        ("plans", "plans/tree", 0x33),
    ] {
        write_fleet_module(&home, module, entry, byte);
    }
    let settings = crate::config::config_home()
        .unwrap()
        .join("cortexkit/cingulate.jsonc");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    let core = idle_service();
    let answer = |half_placed: Value, waiting: Value| {
        core.lock().unwrap().activity_reply = Some((
            FrameType::Response,
            json!({"op":"restore.active", "half_placed":half_placed, "waiting":waiting}),
        ));
    };
    runtime().block_on(async {
        let state = connect_with_restore_calls(state, Arc::clone(&core), false);
        answer(json!([MODULE_NAME]), json!(["occipital"]));
        let staged = run_journal(&state, &manual(&state).unwrap());
        assert!(staged.entries.contains_key("plans/tree"));
        assert!(!staged.entries.contains_key("cingulate/tree"));
        assert!(!staged.entries.contains_key("occipital/tree"));
        let skips: Vec<_> = newest(&state)
            .capture_skips
            .unwrap()
            .into_iter()
            .filter(|skip| skip.cause.as_str() == "restore_unfinished")
            .map(|skip| skip.entry_id)
            .collect();
        assert_eq!(skips, [MODULE_NAME, "occipital"]);
        let (_, detail, _) = state.health_report();
        assert!(
            detail.contains(
                "A restore of Approvals and Chat Views isn't finished, so their last backups are \
                 kept until it is."
            ),
            "{detail}"
        );

        for malformed in [json!("occipital"), json!([7]), json!(["../occipital"])] {
            answer(json!([]), malformed.clone());
            assert!(manual(&state).is_err(), "{malformed}");
        }
        fs::write(&settings, b"the lost computer's").unwrap();
        answer(json!([]), json!(["settings"]));
        let staged = run_journal(&state, &manual(&state).unwrap());
        assert!(staged
            .entries
            .get("engram/settings")
            .is_none_or(|items| items.is_empty()));
        assert!(staged.entries.contains_key("occipital/tree"));
        let (_, detail, _) = state.health_report();
        assert!(
            detail.contains("A restore of the CortexKit settings isn't finished"),
            "{detail}"
        );

        answer(json!([]), json!([]));
        let whole = manual(&state).unwrap();
        fs::write(&settings, b"half restored").unwrap();
        answer(json!([]), json!(["settings"]));
        let kept = manual(&state).unwrap();
        let contents = |backup| -> Vec<_> {
            run_journal(&state, backup).entries["engram/settings"]
                .iter()
                .map(|item| (item.path.clone(), item.digest))
                .collect()
        };
        assert_eq!(contents(&kept), contents(&whole));
    });
}
