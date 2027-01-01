//! A project that was listed for backup never drops out of it without a word.

use crate::test_support::*;
use crate::*;
use engram_store::GenerationCaptureSkipCause as Cause;
use std::path::Path;

struct Fixture {
    data_home: PathBuf,
    state: EngramState,
}

impl Fixture {
    fn new() -> Self {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
        Self { data_home, state }
    }

    /// A checkout that lists `docs/`, which holds `note`.
    fn checkout(&self, name: &str) -> PathBuf {
        let root = repos::tests::unlinked_dir(&self.data_home).join(name);
        repos::tests::init_repo(&root, "docs/\n");
        std::fs::create_dir_all(root.join("docs")).unwrap();
        std::fs::write(root.join("docs/note"), b"first").unwrap();
        root
    }

    /// Counts as uploaded, because waiting backups have a health sentence of
    /// their own, and health shows only the first two.
    fn back_up(&self) -> engram_core::staging::Journal {
        let (run, _) = capture_and_mark_published(&self.state, &json!({"captureOnly": true}));
        run_journal(&self.state, &run)
    }

    fn health(&self) -> (HealthStatus, String) {
        self.state.refresh_health_cache();
        let (health, detail, _) = self.state.health_report();
        (health, detail)
    }

    fn status_skip(&self, entry_id: &str) -> serde_json::Value {
        let status = self.state.status(&json!({}));
        let skips = status["repoBackup"]["skips"].as_array().unwrap();
        let mut found = skips.iter().filter(|skip| skip["entryId"] == entry_id);
        let skip = found.next().cloned().unwrap_or_default();
        assert!(found.next().is_none(), "reported twice: {skips:?}");
        skip
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.data_home);
    }
}

fn contents(journal: &engram_core::staging::Journal, id: &str) -> Vec<(String, [u8; 32])> {
    journal.entries[id]
        .iter()
        .map(|item| (item.path.clone(), item.digest))
        .collect()
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

#[test]
fn a_folder_rule_cannot_back_up_the_kept_damaged_database() {
    let _kdf = kdf();
    let f = Fixture::new();
    let data = f.state.keystore.as_ref().unwrap().data_dir();
    let kept = data.join("damaged-store/20270101T120000Z");
    std::fs::create_dir_all(&kept).unwrap();
    std::fs::write(kept.join("store.db"), b"chat that was deleted").unwrap();
    std::fs::write(data.join("note"), b"a file that should be in the backup").unwrap();
    // On macOS, the program knows its own folder by a path through a link.
    let root = repos::tests::unlinked_dir(&f.data_home);
    std::fs::write(root.join(".engram"), "engram/\n").unwrap();
    register_test_roots(&f.state, vec![root.clone()]);

    let journal = f.back_up();
    let dir = repos::entry_id(&root, "engram");
    let files = contents(&journal, &dir);
    assert!(files.iter().any(|(path, _)| path == "note"), "{files:?}");
    assert!(
        !files
            .iter()
            .any(|(path, _)| path.starts_with("damaged-store/")),
        "{files:?}"
    );
    let path = "engram/damaged-store/20270101T120000Z/store.db";
    std::fs::write(root.join(".engram"), format!("engram/note\n{path}\n")).unwrap();
    let journal = f.back_up();
    assert!(journal
        .entries
        .contains_key(&repos::file_entry_id(&root, "engram/note")));
    assert!(!journal
        .entries
        .contains_key(&repos::file_entry_id(&root, path)));
}

fn git(root: &Path, args: &[&str]) {
    assert!(std::process::Command::new("git")
        .env_clear()
        .arg("-C")
        .arg(root)
        .args(args)
        .status()
        .unwrap()
        .success());
}

/// Containers leave files of another user in project folders. The rest of the
/// folder is backed up, and the earlier copy of such a file stays with it. On
/// Windows, a file that another program holds open is the common case.
#[test]
fn one_unreadable_file_costs_a_project_nothing_but_its_newest_version() {
    let _kdf_slot = kdf();
    let f = Fixture::new();
    let root = f.checkout("shop");
    std::fs::write(root.join("docs/data"), b"readable once").unwrap();
    register_test_roots(&f.state, vec![root.clone()]);
    f.back_up();
    std::fs::write(root.join("docs/note"), b"second").unwrap();
    std::fs::write(root.join("docs/data"), b"newer").unwrap();
    #[cfg(unix)]
    let guard = UnreadablePathGuard::new(&root.join("docs/data"));
    #[cfg(windows)]
    let guard = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(root.join("docs/data"))
            .unwrap()
    };

    let id = repos::entry_id(&root, "docs");
    for _ in 0..2 {
        assert_eq!(
            contents(&f.back_up(), &id),
            [
                ("data".to_string(), digest(b"readable once")),
                ("note".to_string(), digest(b"second")),
            ]
        );
        let times = read_times(&f.state, None);
        assert_eq!(times[&id], times["alpha/tree"], "the folder was read");
    }
    let (_, detail) = f.health();
    assert!(
        detail.contains("Files in the project shop/docs could not be read: 'data'"),
        "{detail}"
    );
    assert_eq!(f.status_skip(&id)["cause"], "file_unreadable");
    drop(guard);
    assert_eq!(contents(&f.back_up(), &id)[0].1, digest(b"newer"));
    assert!(!f.health().1.contains("shop"));
}

#[test]
fn one_project_capture_decodes_the_previous_journal_once() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, data_home, state, params)) = fleet_worker_fixture([0xde; 16]) else {
        return;
    };
    let f = Fixture { data_home, state };
    let selected = f.checkout("shop");
    let other = f.checkout("other");
    register_test_roots(&f.state, vec![selected.clone(), other.clone()]);
    let base = f.state.backup_run_management(&params).unwrap();
    assert_eq!(base["published"], true);
    let base = base["generation"].as_u64().unwrap();
    std::fs::write(selected.join("docs/note"), b"new").unwrap();
    register_test_roots(&f.state, vec![selected.clone()]);

    let account = f.state.enrollment().unwrap().account_id;
    // The health refresh can read the newly published journal, not just the base.
    let previous_filter = TEST_JOURNAL_RESUME_ONLY.with(|seq| seq.replace(Some(base)));
    let before = TEST_JOURNAL_RESUME_COUNT.with(std::cell::Cell::get);
    let run = f
        .state
        .backup_run_selected(
            &params,
            &mut capture::run::RunContext::new(engram_store::CaptureCaller::Management),
            None,
            Some(capture::project::ProjectCapture {
                id: "shop",
                account,
            }),
        )
        .map_err(|error| error.legacy);
    TEST_JOURNAL_RESUME_ONLY.with(|seq| seq.set(previous_filter));
    let decodes = TEST_JOURNAL_RESUME_COUNT.with(std::cell::Cell::get) - before;
    let journal = run_journal(&f.state, &run.unwrap());
    assert_eq!(
        contents(&journal, &repos::entry_id(&selected, "docs"))[0].1,
        digest(b"new")
    );
    assert_eq!(
        contents(&journal, &repos::entry_id(&other, "docs"))[0].1,
        digest(b"first")
    );
    assert_eq!(decodes, 1, "base journal decodes per project capture");
    drop(worker);
}

#[test]
fn one_project_backup_reports_only_files_it_read_in_a_partly_unreadable_folder() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, data_home, state, _)) = fleet_worker_fixture([0xdf; 16]) else {
        return;
    };
    let root = repos::tests::unlinked_dir(&data_home).join("shop");
    repos::tests::init_repo(&root, "docs/\n");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    register_test_roots(&state, vec![root.clone()]);
    let data = root.join("docs/data");
    std::fs::write(&data, b"readable once").unwrap();
    std::fs::write(root.join("docs/note"), b"first").unwrap();
    let state = Arc::new(state);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let project_run = |key| {
        runtime
            .block_on(capture::project::handle(
                &state,
                json!({"projectId": "shop", "requestKey": key}),
            ))
            .unwrap()
    };
    project_run("first");
    std::fs::write(root.join("docs/note"), b"second").unwrap();
    std::fs::write(&data, b"newer").unwrap();
    #[cfg(unix)]
    let guard = UnreadablePathGuard::new(&data);
    #[cfg(windows)]
    let guard = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&data)
            .unwrap()
    };

    let result = project_run("second");
    let folder = &result["folders"][0];
    assert_eq!(folder["files"], 1, "{result}");
    assert_eq!(folder["bytes"], 6, "{result}");
    assert!(folder["skipped"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("earlier copies that exist are kept"));
    assert_eq!(
        contents(
            &run_journal(&state, &result),
            &repos::entry_id(&root, "docs")
        ),
        [
            ("data".into(), digest(b"readable once")),
            ("note".into(), digest(b"second")),
        ]
    );
    drop(guard);
    drop(state);
    drop(worker);
    std::fs::remove_dir_all(data_home).unwrap();
}

#[test]
fn the_publication_entry_limit_trims_the_longer_project_list_not_the_small_project() {
    let _kdf = kdf();
    let f = Fixture::new();
    let small = f.checkout("small");
    let large = repos::tests::unlinked_dir(&f.data_home).join("large");
    let limit = engram_core::client_ops::PUBLICATION_ENTRY_CAP;
    // The sorted-first file is listed last: the declaration order, not the
    // spelling of the entry ID, tells us which two files can be left out.
    let names = (0..limit)
        .rev()
        .map(|n| format!("file-{n:04}"))
        .collect::<Vec<_>>();
    repos::tests::init_repo(&large, &names.join("\n"));
    for name in &names {
        std::fs::write(large.join(name), []).unwrap();
    }
    register_test_roots(&f.state, vec![small.clone(), large.clone()]);

    let run = f
        .state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("a long project list must not block the rest of the backup");
    let journal = run_journal(&f.state, &run);
    assert_eq!(journal.entries.len(), limit);
    assert!(journal.entries.contains_key("alpha/tree"));
    assert!(journal
        .entries
        .contains_key(&repos::entry_id(&small, "docs")));
    for (i, name) in names.iter().enumerate() {
        let id = repos::file_entry_id(&large, name);
        assert_eq!(journal.entries.contains_key(&id), i < limit - 2, "{name}");
    }
    let skips = run["skipped"].as_array().unwrap();
    assert_eq!(skips.len(), 2, "{skips:?}");
    for name in &names[limit - 2..] {
        let id = repos::file_entry_id(&large, name);
        assert!(skips
            .iter()
            .any(|skip| skip["entry"] == id && skip["cause"] == "repo_over_backup_limit"));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_listed_path_with_an_overlong_entry_id_does_not_cost_its_project_or_the_modules() {
    let _kdf = kdf();
    let f = Fixture::new();
    let root = repos::tests::unlinked_dir(&f.data_home).join("long");
    let mut relative = std::path::PathBuf::new();
    let id = loop {
        relative.push("x".repeat(130));
        let id = repos::file_entry_id(&root, relative.to_str().unwrap());
        if id.len() > engram_core::commit::MANIFEST_STRING_BYTES {
            break id;
        }
    };
    let listed = format!("note\n{}\n", relative.to_str().unwrap());
    repos::tests::init_repo(&root, &listed);
    std::fs::create_dir_all(root.join(relative.parent().unwrap())).unwrap();
    std::fs::write(root.join(&relative), b"too deep").unwrap();
    std::fs::write(root.join("note"), b"still read").unwrap();
    register_test_roots(&f.state, vec![root.clone()]);
    let run = f
        .state
        .backup_run_management(&json!({"captureOnly": true}))
        .expect("an unrepresentable project path must not block the rest of the backup");
    let journal = run_journal(&f.state, &run);
    assert!(journal.entries.contains_key("alpha/tree"));
    assert!(journal
        .entries
        .contains_key(&repos::file_entry_id(&root, "note")));
    assert!(!journal.entries.contains_key(&id));
    assert!(run["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .any(|skip| { skip["entry"] == id && skip["cause"] == "repo_over_backup_limit" }));
}

#[test]
fn projects_stay_in_the_backup_while_nobody_can_list_them() {
    let _kdf_slot = kdf();
    let f = Fixture::new();
    let root = f.checkout("shop");
    let id = repos::entry_id(&root, "docs");
    register_test_roots(&f.state, vec![root]);
    let good = f.back_up();
    let read = read_times(&f.state, None);
    *f.state.repo_roots_override.lock().unwrap() = Some(Err((
        Cause::EntorhinalUnavailable,
        "enumerate timed out".into(),
    )));
    // The second one carries what the first one carried.
    for _ in 0..2 {
        assert_eq!(contents(&f.back_up(), &id), contents(&good, &id));
        let times = read_times(&f.state, None);
        assert_eq!(times[&id], read[&id]);
        assert!(times["alpha/tree"] > read["alpha/tree"]);
    }
    let (health, detail) = f.health();
    assert_eq!(health, HealthStatus::Degraded);
    assert!(
        detail.contains(
            "Projects weren't backed up: Fonsos and Projects didn't answer, and their last copies \
             are kept"
        ),
        "{detail}"
    );
}

/// Backup and Restore also runs on a computer without Agents and Projects.
#[test]
fn a_computer_without_projects_has_nothing_to_report() {
    let _kdf_slot = kdf();
    let f = Fixture::new();
    *f.state.repo_roots_override.lock().unwrap() =
        Some(Err((Cause::EntorhinalUnavailable, "no such module".into())));
    f.back_up();
    f.back_up();
    let (_, detail) = f.health();
    assert!(!detail.contains("Projects"), "{detail}");
}

#[test]
fn a_dropped_project_is_named_with_its_reason() {
    let _kdf_slot = kdf();
    let f = Fixture::new();
    let shop = f.checkout("shop");
    let blog = f.checkout("blog");
    let notes = f.checkout("notes");
    register_test_roots(&f.state, vec![shop.clone(), blog.clone(), notes.clone()]);
    f.back_up();
    assert!(!f.health().1.contains("project"), "{:?}", f.health());

    git(&shop, &["rm", "--quiet", "--cached", ".engram"]);
    f.back_up();
    let (health, detail) = f.health();
    assert_eq!(health, HealthStatus::Degraded);
    assert!(
        detail.contains("The project shop wasn't backed up: its .engram file isn't added to Git"),
        "{detail}"
    );
    assert_eq!(
        f.status_skip(&repos::entry_id(&shop, ""))["cause"],
        "repo_untracked_include"
    );

    // Three at once are the count and the first one.
    std::fs::write(blog.join(".engram"), "docs/\n../secret\n").unwrap();
    std::fs::write(notes.join(".engram"), "../secret\n").unwrap();
    f.back_up();
    let (_, detail) = f.health();
    assert!(
        detail.contains("3 project folders weren't backed up. The project "),
        "{detail}"
    );
    assert_eq!(detail.matches("wasn't backed up:").count(), 1, "{detail}");

    // A listed path that doesn't exist (yet) and a folder without a list are
    // what the person set up.
    git(&shop, &["add", "--", ".engram"]);
    std::fs::remove_dir_all(shop.join("docs")).unwrap();
    std::fs::remove_file(blog.join(".engram")).unwrap();
    std::fs::remove_dir_all(&notes).unwrap();
    f.back_up();
    let (_, detail) = f.health();
    assert!(
        !detail.contains("wasn't") && !detail.contains("weren't"),
        "{detail}"
    );
}

/// Names that differ only in case can't both be restored on every computer.
#[cfg(target_os = "linux")]
#[test]
fn a_folder_with_clashing_names_is_named() {
    let _kdf_slot = kdf();
    let f = Fixture::new();
    let root = f.checkout("shop");
    std::fs::write(root.join("docs/Note"), b"other").unwrap();
    register_test_roots(&f.state, vec![root.clone()]);
    f.back_up();
    let (_, detail) = f.health();
    assert!(
        detail.contains(
            "In the project shop, docs wasn't backed up: it has file names that other computers can't tell \
             apart or can't use"
        ),
        "{detail}"
    );
    let id = repos::entry_id(&root, "docs");
    assert_eq!(f.status_skip(&id)["cause"], "workspace_invalid_name");
}
