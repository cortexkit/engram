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

/// A module with data of its own that keeps `cortexkit/example/local` in the settings
/// folder out of backups.
fn declare_local_settings(data_home: &Path) {
    let module = data_home.join("example");
    fs::create_dir_all(module.join("tree")).unwrap();
    fs::write(module.join("tree/data"), b"module data").unwrap();
    fs::write(
        module.join("engram-catalog.json"),
        r#"{"schema_version":1,"module_id":"example","entries":[
            {"entry_id":"example/tree","class":"portable","mechanism":"filetree","path":"tree"},
            {"entry_id":"example/local","class":"excluded","root":"config-home","path":"cortexkit/example/local","reason":"belongs to this computer"}
        ]}"#,
    )
    .unwrap();
}

fn settings_with_a_local_part() -> PathBuf {
    let live = config::config_home().unwrap().join("cortexkit");
    fs::create_dir_all(live.join("example/local")).unwrap();
    fs::write(live.join("example.jsonc"), b"{}\n").unwrap();
    fs::write(live.join("example/window.json"), b"{\"width\":3}\n").unwrap();
    fs::write(live.join("example/local/token"), b"only for this computer").unwrap();
    live
}

fn backed_up_settings(state: &EngramState, capture: &serde_json::Value) -> Vec<String> {
    let mut paths: Vec<_> = run_journal(state, capture).entries["engram/settings"]
        .iter()
        .map(|item| item.path.clone())
        .collect();
    paths.sort();
    paths
}

#[test]
fn the_settings_backup_leaves_out_what_a_module_keeps_on_this_computer() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    startup::catalog::write_catalog(&data_home.join("engram")).unwrap();
    let live = settings_with_a_local_part();
    declare_local_settings(&data_home);

    let capture = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert_eq!(
        backed_up_settings(&state, &capture),
        ["example.jsonc", "example/window.json"]
    );
    let omission = capture["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .find(|skip| skip["entry"] == "engram/settings")
        .expect("the omission is reported");
    assert_eq!(omission["cause"], "non_portable_path_pruned");

    fs::remove_dir_all(live).unwrap();
    drop(state);
    fs::remove_dir_all(data_home).unwrap();
}

/// What health says about settings folders that no backup has.
fn settings_without_a_copy(state: &EngramState) -> Option<String> {
    let store = state.store.as_ref().unwrap();
    let newest = store.generation(None).unwrap().unwrap();
    let left_out = crate::health::LeftOut::of(newest.capture_skips.as_deref().unwrap());
    assert!(!left_out.degrades_health(), "it says so without a warning");
    left_out
        .details()
        .into_iter()
        .find(|detail| detail.starts_with("The settings folder"))
}

/// Health names a module that keeps all of its settings here. Nobody would notice
/// before this computer is lost.
#[test]
fn health_names_a_settings_folder_that_its_module_keeps_out_as_a_whole() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    startup::catalog::write_catalog(&data_home.join("engram")).unwrap();
    let live = settings_with_a_local_part();
    declare_local_settings(&data_home);
    let params = json!({"captureOnly": true});
    state.backup_run_management(&params).unwrap();
    assert_eq!(
        settings_without_a_copy(&state),
        None,
        "only a part is left out"
    );

    let catalog = data_home.join("example/engram-catalog.json");
    let whole = fs::read_to_string(&catalog)
        .unwrap()
        .replace("cortexkit/example/local", "cortexkit/example");
    fs::write(&catalog, whole).unwrap();
    let capture = state.backup_run_management(&params).unwrap();
    // The copy from the backup before goes, too.
    assert_eq!(backed_up_settings(&state, &capture), ["example.jsonc"]);
    assert_eq!(
        settings_without_a_copy(&state).as_deref(),
        Some("The settings folder of example isn't in any backup: the module keeps it on this computer")
    );

    fs::remove_dir_all(live).unwrap();
    drop(state);
    fs::remove_dir_all(data_home).unwrap();
}

/// The last backup is from before the module kept the file to this computer. Its copy
/// stands in for what can't be read now, and must not bring that file back.
#[cfg(unix)]
#[test]
fn an_earlier_copy_of_the_settings_does_not_bring_back_what_a_module_keeps_here() {
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    let _kdf_slot = kdf();
    for whole_folder in [false, true] {
        let (data_home, state) = fleet_backup_test_fixture();
        startup::catalog::write_catalog(&data_home.join("engram")).unwrap();
        let live = settings_with_a_local_part();
        let params = json!({"captureOnly": true});
        let before = state.backup_run_management(&params).unwrap();
        assert_eq!(
            backed_up_settings(&state, &before),
            [
                "example.jsonc",
                "example/local/token",
                "example/window.json"
            ]
        );

        declare_local_settings(&data_home);
        let folder = live.join("example");
        let readable = fs::Permissions::from_mode(0o755);
        if whole_folder {
            fs::remove_dir_all(&live).unwrap();
            symlink(&data_home, &live).unwrap();
        } else {
            // The administrator can read it nevertheless, and then the file is left
            // out like in any other backup.
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o000)).unwrap();
        }
        let after = state.backup_run_management(&params);
        if whole_folder {
            fs::remove_file(&live).unwrap();
        } else {
            fs::set_permissions(&folder, readable).unwrap();
            fs::remove_dir_all(&live).unwrap();
        }
        assert_eq!(
            backed_up_settings(&state, &after.unwrap()),
            ["example.jsonc", "example/window.json"],
            "whole folder: {whole_folder}"
        );
        drop(state);
        fs::remove_dir_all(data_home).unwrap();
    }
}

/// While the list is rejected, nobody knows that the token has to stay here. The
/// module's folder is therefore left alone, and its copy from the last backup stays.
#[test]
fn a_rejected_list_does_not_bring_local_settings_into_the_backup() {
    let _kdf_slot = kdf();
    for has_earlier_copy in [true, false] {
        let (data_home, state) = fleet_backup_test_fixture();
        startup::catalog::write_catalog(&data_home.join("engram")).unwrap();
        let live = settings_with_a_local_part();
        declare_local_settings(&data_home);
        let params = json!({"captureOnly": true});
        let mut expected = vec![("example.jsonc".to_owned(), b"new".to_vec())];
        if has_earlier_copy {
            state.backup_run_management(&params).unwrap();
            expected.push((
                "example/window.json".to_owned(),
                b"{\"width\":3}\n".to_vec(),
            ));
        }

        fs::write(data_home.join("example/engram-catalog.json"), b"{").unwrap();
        fs::write(live.join("example.jsonc"), b"new").unwrap();
        fs::write(live.join("example/window.json"), b"new").unwrap();
        let capture = state.backup_run_management(&params).unwrap();
        let backed_up: Vec<_> = run_journal(&state, &capture).entries["engram/settings"]
            .iter()
            .map(|item| (item.path.clone(), item.digest))
            .collect();
        let expected: Vec<_> = expected
            .into_iter()
            .map(|(path, bytes)| (path, *blake3::hash(&bytes).as_bytes()))
            .collect();
        assert_eq!(backed_up, expected, "earlier copy: {has_earlier_copy}");
        let omission = capture["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .find(|skip| skip["entry"] == "engram/settings")
            .expect("the omission is reported");
        assert_eq!(omission["cause"], "non_portable_path_pruned");
        let reason = omission["reason"].as_str().unwrap();
        assert!(reason.contains("its module was rejected"), "{reason}");
        let named = settings_without_a_copy(&state);
        if has_earlier_copy {
            assert_eq!(named, None);
        } else {
            assert_eq!(
                named.as_deref(),
                Some(
                    "The settings folder of example isn't in any backup: the module's backup list \
                     was rejected"
                )
            );
        }

        fs::remove_dir_all(live).unwrap();
        drop(state);
        fs::remove_dir_all(data_home).unwrap();
    }
}

/// The only earlier copy is of the folder that isn't read. The file that can't be
/// read is new, so the report must not count a copy for it.
#[cfg(unix)]
#[test]
fn the_report_of_an_unreadable_file_counts_no_copies_of_a_rejected_modules_folder() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    startup::catalog::write_catalog(&data_home.join("engram")).unwrap();
    let live = settings_with_a_local_part();
    declare_local_settings(&data_home);
    let params = json!({"captureOnly": true});
    state.backup_run_management(&params).unwrap();

    fs::write(data_home.join("example/engram-catalog.json"), b"{").unwrap();
    fs::write(live.join("new.jsonc"), b"{}\n").unwrap();
    let locked = UnreadablePathGuard::new(&live.join("new.jsonc"));
    let capture = state.backup_run_management(&params).unwrap();
    drop(locked);
    assert_eq!(
        backed_up_settings(&state, &capture),
        ["example.jsonc", "example/window.json"]
    );
    let skip = capture["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .find(|skip| skip["cause"] == "file_unreadable")
        .expect("the reply names the file");
    let reason = skip["reason"].as_str().unwrap();
    assert!(reason.contains("'new.jsonc'"), "{reason}");
    assert!(!reason.contains(|ch: char| ch.is_ascii_digit()), "{reason}");

    fs::remove_dir_all(live).unwrap();
    drop(state);
    fs::remove_dir_all(data_home).unwrap();
}

/// The earlier backup has the data under the name in the list, which isn't the name of
/// the folder any more. A second copy of the list changes nothing.
#[test]
fn a_backup_keeps_the_data_of_a_module_whose_folder_was_renamed() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/state", 0x11);
    declare_local_settings(&data_home);
    let params = json!({"captureOnly": true});
    let before = state.backup_run_management(&params).unwrap();
    let data = |capture: &serde_json::Value| {
        run_journal(&state, capture)
            .entries
            .get("example/tree")
            .map(|items| {
                let item =
                    |item: &engram_core::staging::StagedItem| (item.path.clone(), item.digest);
                items.iter().map(item).collect::<Vec<_>>()
            })
    };
    let expected = data(&before);
    assert!(expected.is_some(), "{before}");

    let renamed = data_home.join("example-old");
    fs::rename(data_home.join("example"), &renamed).unwrap();
    fs::create_dir(data_home.join("example-older")).unwrap();
    fs::copy(
        renamed.join("engram-catalog.json"),
        data_home.join("example-older/engram-catalog.json"),
    )
    .unwrap();
    // The second backup takes the data over from the first of these two.
    for _ in 0..2 {
        let after = state.backup_run_management(&params).unwrap();
        assert_eq!(data(&after), expected, "{after}");
        for folder in ["example-old", "example-older"] {
            let row = after["fleet"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["module"] == folder)
                .unwrap();
            assert_eq!(row["status"], "invalid");
            assert_eq!(row["carriedEntries"], json!(["example/tree"]), "{row}");
        }
    }

    // Once the module is back in its own folder, the others are only copies.
    declare_local_settings(&data_home);
    fs::write(data_home.join("example/tree/data"), b"newer data").unwrap();
    let back = state.backup_run_management(&params).unwrap();
    let newer = *blake3::hash(b"newer data").as_bytes();
    assert_eq!(data(&back), Some(vec![("data".to_owned(), newer)]));

    drop(state);
    fs::remove_dir_all(data_home).unwrap();
}

/// The list is fine, but it lies in the folder of another module, so it can't be
/// used. The settings folder belongs to the module that the list names.
#[test]
fn a_list_in_a_renamed_folder_does_not_bring_local_settings_into_the_backup() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    startup::catalog::write_catalog(&data_home.join("engram")).unwrap();
    let live = settings_with_a_local_part();
    declare_local_settings(&data_home);
    fs::rename(data_home.join("example"), data_home.join("example-old")).unwrap();

    let capture = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert_eq!(backed_up_settings(&state, &capture), ["example.jsonc"]);

    fs::remove_dir_all(live).unwrap();
    drop(state);
    fs::remove_dir_all(data_home).unwrap();
}

/// Engram's own list is the one that names the settings. Without it the earlier copy
/// is carried, which is from before the module kept the file to this computer.
#[test]
fn carried_settings_leave_out_what_a_module_keeps_here() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    startup::catalog::write_catalog(&data_home.join("engram")).unwrap();
    let live = settings_with_a_local_part();
    let params = json!({"captureOnly": true});
    let before = state.backup_run_management(&params).unwrap();
    assert!(backed_up_settings(&state, &before).contains(&"example/local/token".to_owned()));

    declare_local_settings(&data_home);
    fs::write(data_home.join("engram/engram-catalog.json"), b"{").unwrap();
    let after = state.backup_run_management(&params).unwrap();
    assert_eq!(
        backed_up_settings(&state, &after),
        ["example.jsonc", "example/window.json"]
    );

    fs::remove_dir_all(live).unwrap();
    drop(state);
    fs::remove_dir_all(data_home).unwrap();
}
