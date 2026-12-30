use crate::test_support::*;
use crate::*;
use std::collections::BTreeMap;
use std::fs;

fn files_in_backup(state: &EngramState, generation: u64) -> BTreeMap<String, Vec<String>> {
    let row = state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(generation))
        .unwrap()
        .unwrap();
    let keystore = state.keystore.as_ref().unwrap();
    local_generation_manifest_entries(&row, keystore, &keystore.load().unwrap().unwrap())
        .unwrap()
        .into_iter()
        .filter(|entry| entry.entry_id.starts_with("notes/"))
        .map(|entry| {
            let paths = entry.items.into_iter().map(|item| item.path).collect();
            (entry.entry_id, paths)
        })
        .collect()
}

fn capture(state: &EngramState) -> u64 {
    state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap()["generation"]
        .as_u64()
        .unwrap()
}

#[test]
fn only_the_data_root_restore_marker_is_omitted_from_fresh_and_carried_backups() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    write_fleet_module(&home, "alpha", "alpha/tree", 0x11);
    write_fleet_descriptor(
        &home,
        "notes",
        r#"{"schema_version":1,"module_id":"notes","entries":[
            {"entry_id":"notes/stamp","class":"portable","mechanism":"filetree","path":"restored.json"},
            {"entry_id":"notes/tree","class":"portable","mechanism":"filetree","path":"tree"},
            {"entry_id":"notes/subfolder","class":"portable","mechanism":"filetree","path":"subfolder"},
            {"entry_id":"notes/config","class":"portable","mechanism":"filetree","path":"restored.json","root":"config-home"}
        ]}"#,
    );
    let data = home.join("notes");
    let config_file = config::config_home().unwrap().join("restored.json");
    fs::create_dir_all(data.join("tree/nested")).unwrap();
    fs::create_dir(data.join("subfolder")).unwrap();
    fs::write(data.join("restored.json"), b"module restore marker").unwrap();
    let files: [(&str, &str, &[u8]); 4] = [
        ("notes/tree", "file.txt", b"ordinary data"),
        ("notes/tree", "nested/restored.json", b"nested data"),
        ("notes/subfolder", "restored.json", b"subfolder data"),
        ("notes/config", "restored.json", b"config data"),
    ];
    for (entry, path, bytes) in files {
        let source = if entry == "notes/config" {
            config_file.clone()
        } else {
            data.join(entry.split_once('/').unwrap().1).join(path)
        };
        fs::write(source, bytes).unwrap();
    }
    let expected = BTreeMap::from([
        ("notes/config".into(), vec!["restored.json".into()]),
        ("notes/subfolder".into(), vec!["restored.json".into()]),
        (
            "notes/tree".into(),
            vec!["file.txt".into(), "nested/restored.json".into()],
        ),
    ]);
    let assert_backup = |generation| {
        assert_eq!(files_in_backup(&state, generation), expected);
        let target = home.join(format!("restored-{generation}"));
        state
            .restore_run(&json!({"generation": generation, "targetRoot": target}))
            .unwrap();
        assert!(!target.join("notes_stamp").exists());
        for (entry, path, bytes) in files {
            let key = engram_core::restore::restore_entry_key(entry).unwrap();
            assert_eq!(fs::read(target.join(key).join(path)).unwrap(), bytes);
        }
    };
    let first = capture(&state);
    assert_backup(first);

    write_fleet_descriptor(&home, "notes", "{");
    fs::remove_dir_all(data.join("tree")).unwrap();
    fs::remove_dir_all(data.join("subfolder")).unwrap();
    fs::remove_file(config_file).unwrap();
    let carried = capture(&state);
    let times = read_times(&state, Some(carried));
    let earlier = read_times(&state, Some(first));
    for entry in expected.keys() {
        assert_eq!(times[entry], earlier[entry]);
    }
    assert_backup(carried);

    drop(state);
    fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_missing_restore_marker_source_does_not_trigger_carry() {
    let _kdf_slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    write_fleet_module(&home, "alpha", "alpha/tree", 0x11);
    let declare = |path| {
        write_fleet_descriptor(
            &home,
            "notes",
            &format!(
                r#"{{"schema_version":1,"module_id":"notes","entries":[
                    {{"entry_id":"notes/stamp","class":"portable","mechanism":"filetree","path":"{path}"}}
                ]}}"#
            ),
        );
    };
    declare("subfolder/restored.json");
    fs::create_dir(home.join("notes/subfolder")).unwrap();
    fs::write(home.join("notes/subfolder/restored.json"), b"ordinary data").unwrap();
    let first = capture(&state);
    assert_eq!(
        files_in_backup(&state, first)["notes/stamp"],
        ["restored.json"]
    );

    // The catalog now declares a different source for the same entry ID.
    // Its absence isn't a source failure and must not ask for a prior copy.
    declare("RESTORED.JSON");
    assert!(files_in_backup(&state, capture(&state)).is_empty());

    drop(state);
    fs::remove_dir_all(home).unwrap();
}
