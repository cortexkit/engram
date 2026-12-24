use crate::test_support::*;
use crate::*;
use std::fs;

#[test]
fn capture_includes_settings_bytes_and_restore_requires_an_explicit_target() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    startup::catalog::write_catalog(&data_home.join("engram")).unwrap();
    let live = config::config_home().unwrap().join("cortexkit");
    fs::create_dir(&live).unwrap();
    let live_file = live.join("example.jsonc");
    let captured_bytes = b"{\"theme\":\"dark\"}\n";
    fs::write(&live_file, captured_bytes).unwrap();

    let capture = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert_eq!(
        capture["entries"], 1,
        "the startup descriptor must capture the settings as its only portable entry"
    );
    assert_eq!(capture["filetree"][0]["entry"], "engram/settings");

    let live_bytes = b"{\"theme\":\"light\"}\n";
    fs::write(&live_file, live_bytes).unwrap();
    let mut restore = json!({
        "generation": capture["generation"],
        "entry": "engram/settings",
        "overwrite": true,
    });
    let (code, detail) = state.restore_run(&restore).unwrap_err();
    assert_eq!(code, "invalid_request");
    assert_eq!(detail, "targetRoot required for entries: engram/settings");
    assert_eq!(fs::read(&live_file).unwrap(), live_bytes);

    let target = data_home.join("restore");
    restore["targetRoot"] = json!(target);
    state.restore_run(&restore).unwrap();
    let key = engram_core::restore::restore_entry_key("engram/settings").unwrap();
    assert_eq!(
        fs::read(target.join(key).join("example.jsonc")).unwrap(),
        captured_bytes
    );
    assert_eq!(fs::read(&live_file).unwrap(), live_bytes);

    fs::remove_dir_all(live).unwrap();
    drop(state);
    fs::remove_dir_all(data_home).unwrap();
}

#[test]
fn absent_settings_leave_capture_and_health_healthy() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    startup::catalog::write_catalog(&data_home.join("engram")).unwrap();
    write_fleet_module(&data_home, "notes", "notes/tree", 0x12);
    assert!(!config::config_home().unwrap().join("cortexkit").exists());

    let capture = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert_eq!(capture["entries"], 1, "the notes entry must still capture");
    assert_eq!(capture["filetree"][0]["entry"], "notes/tree");
    assert_eq!(capture["skipped"][0]["entry"], "engram/settings");
    assert_eq!(capture["skipped"][0]["cause"], "settings_source_absent");

    let status = state.status(&json!({}));
    assert_eq!(
        status["lastGeneration"]["skips"][0]["entryId"],
        "engram/settings"
    );
    assert_eq!(
        status["lastGeneration"]["skips"][0]["cause"],
        "settings_source_absent"
    );
    *state.capture_failure_gate.write().unwrap() = CaptureFailureGateEvaluation::evaluated(false);
    state.refresh_health_cache();
    let (health, detail, _) = state.health_report();
    assert_eq!(health, HealthStatus::Ok, "{detail}");

    drop(state);
    fs::remove_dir_all(data_home).unwrap();
}

#[test]
fn absent_settings_fit_the_exact_written_closure_budget() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    startup::catalog::write_catalog(&data_home.join("engram")).unwrap();
    write_fleet_module(&data_home, "notes", "notes/tree", 0x12);
    assert!(!config::config_home().unwrap().join("cortexkit").exists());

    // The notes file takes one pack and its index takes one piece, plus the root manifest.
    let limit = 3;
    let capture = state
        .backup_run_management(&json!({"captureOnly": true, "testGenerationClosureLimit": limit}))
        .unwrap();
    assert_eq!(capture["skipped"][0]["entry"], "engram/settings");
    assert_eq!(capture["skipped"][0]["cause"], "settings_source_absent");
    let journal = run_journal(&state, &capture);
    assert_eq!(journal.entries.keys().collect::<Vec<_>>(), ["notes/tree"]);
    assert_eq!(
        journal.publication.unwrap().declaration.closure.len() + 1,
        limit
    );

    drop(state);
    fs::remove_dir_all(data_home).unwrap();
}

#[cfg(unix)]
#[test]
fn settings_links_are_reported_but_never_captured() {
    use std::os::unix::fs::symlink;

    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    startup::catalog::write_catalog(&data_home.join("engram")).unwrap();
    let live = config::config_home().unwrap().join("cortexkit");
    let outside = data_home.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("unrelated"), b"outside the settings tree").unwrap();
    fs::create_dir(&live).unwrap();
    fs::write(live.join("example.jsonc"), b"{}\n").unwrap();
    symlink(&outside, live.join("directory-link")).unwrap();
    symlink(outside.join("unrelated"), live.join("file-link")).unwrap();

    let params = json!({"captureOnly": true});
    let capture = state.backup_run_management(&params).unwrap();
    let skip = &capture["skipped"][0];
    assert_eq!(skip["entry"], "engram/settings");
    let reason = skip["reason"].as_str().unwrap();
    assert!(
        reason.contains("directory-link") && reason.contains("file-link"),
        "{reason}"
    );
    let target = data_home.join("restore");
    state
        .restore_run(&json!({"generation": capture["generation"], "targetRoot": target}))
        .unwrap();
    let key = engram_core::restore::restore_entry_key("engram/settings").unwrap();
    let files = fs::read_dir(target.join(key))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    assert_eq!(files, [std::ffi::OsString::from("example.jsonc")]);

    fs::remove_dir_all(&live).unwrap();
    symlink(&outside, &live).unwrap();
    // A linked settings folder is left out by itself: nothing behind the link
    // may enter the backup, and the copy from before the link stands in.
    let linked = state.backup_run_management(&params).unwrap();
    let skip = &linked["skipped"][0];
    assert_eq!(skip["entry"], "engram/settings");
    assert_eq!(skip["cause"], "portable_source_unreadable");
    let reason = skip["reason"].as_str().unwrap();
    assert!(reason.contains("is a link"), "{reason}");
    let kept = run_journal(&state, &linked);
    assert_eq!(
        kept.entries["engram/settings"]
            .iter()
            .map(|item| (item.path.as_str(), item.digest))
            .collect::<Vec<_>>(),
        [("example.jsonc", *blake3::hash(b"{}\n").as_bytes())]
    );

    fs::remove_file(live).unwrap();
    drop(state);
    fs::remove_dir_all(data_home).unwrap();
}
