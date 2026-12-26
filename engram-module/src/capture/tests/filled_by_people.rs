//! Folders that people fill, in a backup of the whole computer.

use crate::test_support::*;
use crate::*;

const MIB: usize = 1024 * 1024;
/// What such a folder leaves free for index pieces.
const RESERVE: u64 = 64;

/// Bytes without repetitions, so that no piece of a file occurs twice.
fn noise(seed: u8, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    blake3::Hasher::new_keyed(&[seed; 32])
        .finalize_xof()
        .fill(&mut bytes);
    bytes
}

struct Computer {
    data_home: std::path::PathBuf,
    state: EngramState,
    files: std::path::PathBuf,
    project: String,
}

impl Computer {
    /// One ordinary module, one project, and a module whose folder is filled by
    /// people. The folder's module is the first one in every order.
    fn new() -> Self {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "notes", "notes/tree", 0x11);
        let root = repos::tests::unlinked_dir(&data_home).join("project");
        repos::tests::init_repo(&root, "docs\n");
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::write(root.join("docs/plan.md"), b"plan").unwrap();
        register_test_roots(&state, vec![root.clone()]);
        let files = data_home.join("agents/files");
        std::fs::create_dir_all(&files).unwrap();
        std::fs::write(
            data_home.join("agents/engram-catalog.json"),
            r#"{"schema_version":1,"module_id":"agents","entries":[
                {"entry_id":"agents/files","class":"portable","mechanism":"filetree","path":"files","filled_by_people":true}
            ]}"#,
        )
        .unwrap();
        Self {
            data_home,
            state,
            files,
            project: repos::entry_id(&root, "docs"),
        }
    }

    fn write(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.files.join(name), bytes).unwrap();
    }

    fn back_up(&self, limit: Option<u64>) -> serde_json::Value {
        let mut params = json!({"captureOnly": true});
        if let Some(limit) = limit {
            params["testGenerationClosureLimit"] = json!(limit);
        }
        let run = self.state.backup_run_management(&params).unwrap();
        self.state.refresh_health_cache();
        run
    }

    /// The objects of a backup, and how many of them are the folder's.
    fn objects(&self, run: &serde_json::Value) -> (u64, u64) {
        let store = self.state.store.as_ref().unwrap();
        let row = store
            .generation(run["generation"].as_u64())
            .unwrap()
            .unwrap();
        let journal = run_journal(&self.state, run);
        (
            row.generation_closure_objects.unwrap(),
            objects(&journal.entries["agents/files"]),
        )
    }

    fn paths(&self, run: &serde_json::Value) -> Vec<String> {
        run_journal(&self.state, run).entries["agents/files"]
            .iter()
            .map(|item| item.path.clone())
            .collect()
    }

    /// The other two entries are backed up, whatever happens to the folder.
    fn assert_others(&self, run: &serde_json::Value) {
        let journal = run_journal(&self.state, run);
        assert!(journal.entries.contains_key("notes/tree"));
        assert!(journal.entries.contains_key(&self.project));
        assert!(run["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .all(|skip| skip["entry"] == "agents/files"));
    }
}

fn objects(items: &[engram_core::staging::StagedItem]) -> u64 {
    engram_core::staging::entry_closure(items)
        .map(|reference| reference.object_id)
        .collect::<std::collections::BTreeSet<_>>()
        .len() as u64
}

fn reason<'r>(run: &'r serde_json::Value, cause: &str) -> &'r str {
    run["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .find(|skip| skip["entry"] == "agents/files" && skip["cause"] == cause)
        .unwrap_or_else(|| panic!("no {cause}: {}", run["skipped"]))["reason"]
        .as_str()
        .unwrap()
}

#[test]
fn a_video_that_does_not_fit_costs_nothing_else_its_backup() {
    let _kdf_slot = kdf();
    let computer = Computer::new();
    computer.write("note.md", b"a note");
    computer.write("a-long.mov", &noise(1, 9 * MIB));
    computer.write("short.mov", &noise(2, 2 * MIB));
    let full = computer.back_up(None);
    assert_eq!(full["skipped"], json!([]));
    let (all, folder) = computer.objects(&full);
    let long = run_journal(&computer.state, &full).entries["agents/files"]
        .iter()
        .find(|item| item.path == "a-long.mov")
        .map(|item| objects(std::slice::from_ref(item)))
        .unwrap();
    assert!(long > 1);

    // One object too few for the long video.
    let run = computer.back_up(Some(all + RESERVE - 1));
    computer.assert_others(&run);
    assert_eq!(computer.paths(&run), ["note.md", "short.mov"]);
    assert_eq!(computer.objects(&run), (all - long, folder - long));
    let said = "did not fit into the backup: 'a-long.mov'";
    assert_eq!(reason(&run, "files_over_backup_limit"), said);
    let status = computer.state.status(&json!({}));
    assert_eq!(status["lastGeneration"]["skips"][0]["reason"], said);
    let (health, detail, metrics) = computer.state.health_report();
    assert_eq!(health, HealthStatus::Ok, "{detail}");
    assert!(
        detail.contains(&format!("Files in the data of agents {said}")),
        "{detail}"
    );
    assert_eq!(metrics["filesOverBackupLimit"][0]["reason"], said);

    // The backup can be restored as it is.
    let target = computer.data_home.join("restored");
    computer
        .state
        .restore_run(&json!({
            "generation": run["generation"], "paths": ["agents/files"], "targetRoot": target,
        }))
        .unwrap();
    let restored = target.join("agents_files");
    for name in ["note.md", "short.mov"] {
        assert_eq!(
            std::fs::read(restored.join(name)).unwrap(),
            std::fs::read(computer.files.join(name)).unwrap()
        );
    }
    assert!(!restored.join("a-long.mov").exists());

    // With room again, the video is back.
    let run = computer.back_up(Some(all + RESERVE));
    assert_eq!(run["skipped"], json!([]));
    assert_eq!(computer.paths(&run), ["a-long.mov", "note.md", "short.mov"]);
    drop(computer.state);
    std::fs::remove_dir_all(computer.data_home).unwrap();
}

#[test]
fn a_folder_without_room_keeps_its_last_copy_and_degrades_health() {
    let _kdf_slot = kdf();
    let computer = Computer::new();
    computer.write("note.md", b"a note");
    let first = computer.back_up(None);
    let (all, folder) = computer.objects(&first);
    assert_eq!(folder, 1);

    // Two packs where one has room.
    for index in 0..4 {
        computer.write(&index.to_string(), &noise(index, 700 * 1024));
    }
    let run = computer.back_up(Some(all + RESERVE));
    computer.assert_others(&run);
    assert_eq!(computer.paths(&run), ["note.md"]);
    let said = reason(&run, "folder_over_backup_limit");
    assert!(said.ends_with("; its last copy is kept"), "{said}");
    let (health, detail, _) = computer.state.health_report();
    assert_eq!(health, HealthStatus::Degraded, "{detail}");
    assert!(
        detail.contains(
            "The backup has no room for a folder in the data of agents; its last copy is kept"
        ),
        "{detail}"
    );

    // No room for the copy either: everything else is still backed up.
    let run = computer.back_up(Some(all + RESERVE - 1));
    computer.assert_others(&run);
    assert!(!run_journal(&computer.state, &run)
        .entries
        .contains_key("agents/files"));
    let said = reason(&run, "folder_over_backup_limit");
    assert!(said.ends_with("stays only there"), "{said}");
    drop(computer.state);
    std::fs::remove_dir_all(computer.data_home).unwrap();
}

#[test]
fn the_copy_of_a_missing_folder_waits_for_everything_else() {
    let _kdf_slot = kdf();
    let computer = Computer::new();
    computer.write("note.md", b"a note");
    let (all, _) = computer.objects(&computer.back_up(None));
    std::fs::remove_dir_all(&computer.files).unwrap();

    let run = computer.back_up(Some(all + RESERVE));
    computer.assert_others(&run);
    assert_eq!(computer.paths(&run), ["note.md"]);
    assert!(reason(&run, "portable_source_absent").contains("carried unchanged from generation"));

    let run = computer.back_up(Some(all + RESERVE - 1));
    computer.assert_others(&run);
    assert!(!run_journal(&computer.state, &run)
        .entries
        .contains_key("agents/files"));
    assert!(reason(&run, "portable_source_absent").contains("does not fit into this backup"));
    drop(computer.state);
    std::fs::remove_dir_all(computer.data_home).unwrap();
}

/// One file of another account in one agent's folder must not hold back the
/// folders of all agents.
#[cfg(unix)]
#[test]
fn an_unreadable_file_is_left_out_alone() {
    let _kdf_slot = kdf();
    let computer = Computer::new();
    computer.write("locked", b"readable at first");
    computer.write("note.md", b"a note");
    computer.back_up(None);
    let guard = UnreadablePathGuard::new(&computer.files.join("locked"));
    computer.write("new.md", b"new");
    let run = computer.back_up(None);
    drop(guard);
    assert_eq!(
        computer.paths(&run),
        ["locked", "new.md", "note.md"],
        "the earlier copy of the locked file stays"
    );
    assert!(reason(&run, "file_unreadable").contains("'locked'"));
    let (health, detail, _) = computer.state.health_report();
    assert_eq!(health, HealthStatus::Ok, "{detail}");
    drop(computer.state);
    std::fs::remove_dir_all(computer.data_home).unwrap();
}
