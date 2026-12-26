use super::*;

#[test]
fn unresolved_config_home_skips_engram_settings_without_falling_back() {
    let root =
        std::env::temp_dir().join(format!("engram-unresolved-config-{}", std::process::id()));
    let data = root.join("data");
    fs::create_dir_all(data.join("cortexkit")).unwrap();
    fs::write(data.join("cortexkit/decoy"), b"not in config-home").unwrap();
    let plan = crate::catalog::plan(
        r#"{"schema_version":1,"module_id":"engram","entries":[
            {"entry_id":"engram/settings","class":"portable","mechanism":"filetree","root":"config-home","path":"cortexkit"}
        ]}"#,
    )
    .unwrap();
    let roots = CaptureRoots::new(&data, None);
    assert!(roots.absent_portable_sources(&plan).unwrap().is_empty());
    let reserves = roots.filetree_pack_reserves(&plan).unwrap();
    assert_eq!(reserves["engram/settings"].estimate, 0);

    let bmk = [0x42; 32];
    let staging = Staging {
        bmk: &bmk,
        chunker_bmk_epoch0: &bmk,
        account_id: [1; 16],
        keyset_id: [2; 16],
        key_epoch: 0,
        dir: root.join("stage"),
    };
    let journal = staging
        .capture_filetrees_uncommitted(
            &plan,
            roots,
            &mut || panic!("settings must not be sealed"),
            None,
        )
        .unwrap();
    assert!(journal.entries.is_empty());
    assert_eq!(
        journal.skip_reports["engram/settings"],
        [(
            CaptureSkipCause::SettingsSourceAbsent,
            "the CortexKit config home could not be resolved".into(),
        )]
    );

    fs::remove_dir_all(root).unwrap();
}

/// The backup of the settings folder is Engram's, but what is in it belongs to all
/// modules.
#[test]
fn each_module_keeps_its_own_part_of_the_settings_out_of_the_backup() {
    let root =
        std::env::temp_dir().join(format!("engram-settings-exclusions-{}", std::process::id()));
    let config = root.join("config");
    for (file, bytes) in [
        ("example.jsonc", 10),
        ("example/window.json", 200),
        ("example/local/token", 3_000),
        ("example/State/id", 40_000),
        ("notes/keep.json", 500_000),
    ] {
        let path = config.join("cortexkit").join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![7; bytes]).unwrap();
    }
    let mut engram = crate::catalog::plan(
        r#"{"schema_version":1,"module_id":"engram","entries":[
            {"entry_id":"engram/settings","class":"portable","mechanism":"filetree","root":"config-home","path":"cortexkit"}
        ]}"#,
    )
    .unwrap();
    // The spelling of a folder can differ from the declared one.
    let mut example = crate::catalog::plan(
        r#"{"schema_version":1,"module_id":"example","entries":[
            {"entry_id":"example/local","class":"excluded","root":"config-home","path":"cortexkit/example/local","reason":"belongs to this computer"},
            {"entry_id":"example/state","class":"device-local","root":"config-home","path":"cortexkit/Example/state"},
            {"entry_id":"example/not-ours","class":"excluded","root":"config-home","path":"cortexkit/notes","reason":"of another module"},
            {"entry_id":"example/all","class":"excluded","root":"config-home","path":"cortexkit","reason":"of all modules"},
            {"entry_id":"example/data","class":"rebuild","path":"cortexkit/example/window.json"}
        ]}"#,
    )
    .unwrap();
    let data = root.join("data");
    let size = |plan: &CapturePlan| CaptureRoots::new(&data, Some(&config)).source_bytes(plan);
    assert_eq!(size(&engram), 543_210, "without the other list");
    let all = share_settings_exclusions([&mut engram, &mut example], []);
    assert_eq!(
        all.paths(),
        [
            Path::new("cortexkit/example/local"),
            Path::new("cortexkit/Example/state"),
        ]
    );
    assert_eq!(engram.settings_exclusions, all);
    assert_eq!(size(&engram), 500_210);
    assert_eq!(
        foreign_settings_paths(&example)
            .into_iter()
            .map(|(entry, _)| entry)
            .collect::<Vec<_>>(),
        ["example/not-ours", "example/all"]
    );
    fs::remove_dir_all(root).unwrap();
}

/// Which files the module keeps on this computer isn't known then. No list can keep
/// out the file beside its folder.
#[test]
fn the_settings_folder_of_a_module_with_a_rejected_list_is_not_read() {
    let root = std::env::temp_dir().join(format!("engram-settings-unread-{}", std::process::id()));
    let config = root.join("config");
    for (file, bytes) in [
        ("example.jsonc", 10),
        ("Example/window.json", 200),
        ("example-two/window.json", 3_000),
    ] {
        let path = config.join("cortexkit").join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![7; bytes]).unwrap();
    }
    let mut engram = crate::catalog::plan(
        r#"{"schema_version":1,"module_id":"engram","entries":[
            {"entry_id":"engram/settings","class":"portable","mechanism":"filetree","root":"config-home","path":"cortexkit"}
        ]}"#,
    )
    .unwrap();
    // The other ids lead to the whole settings folder or out of it.
    let rejected = ["", ".", "..", "../cortexkit", "/", "example"];
    let all = share_settings_exclusions([&mut engram], rejected);
    assert_eq!(all.unread(), [Path::new("cortexkit/example")]);
    let data = root.join("data");
    let size = CaptureRoots::new(&data, Some(&config)).source_bytes(&engram);
    assert_eq!(size, 3_010);
    fs::remove_dir_all(root).unwrap();
}
