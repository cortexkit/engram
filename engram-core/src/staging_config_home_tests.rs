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
