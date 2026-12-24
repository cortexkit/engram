use crate::test_support::*;
use crate::*;
use std::path::Path;

const OVERSIZED: u64 = 2_147_483_649;

fn sparse_oversized_file(path: &Path) {
    std::fs::File::create(path)
        .unwrap()
        .set_len(OVERSIZED)
        .unwrap();
}

fn assert_skip(status: &serde_json::Value, entry_id: &str, path: &str) {
    let skips = status["lastGeneration"]["skips"].as_array().unwrap();
    let skip = skips
        .iter()
        .find(|skip| skip["entryId"] == entry_id && skip["cause"] == "plain_file_over_limit")
        .expect("the published generation must report the oversized plain file");
    let reason = skip["reason"].as_str().unwrap();
    assert!(reason.starts_with(path), "{reason}");
    assert!(reason.contains(&format!("{OVERSIZED} bytes")), "{reason}");
}

#[test]
fn filetree_publishes_small_file_and_reports_oversized_file() {
    let _kdf_slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, path, state, params)) = upload_retry_fixture([0x4c; 16]) else {
        return;
    };
    let tree = Path::new(params["sourceRoot"].as_str().unwrap()).join("tree");
    std::fs::create_dir(tree.join("nested")).unwrap();
    sparse_oversized_file(&tree.join("nested/large.bin"));

    let run = state.backup_run_management(&params).unwrap();
    assert_eq!(run["published"], true);
    let journal = run_journal(&state, &run);
    let items = &journal.entries["configs/tree"];
    assert_eq!(
        items.len(),
        1,
        "oversized file must not be in the generation"
    );
    assert_eq!(items[0].path, "data.bin");
    let status = state.status(&json!({}));
    assert_skip(&status, "configs/tree", "nested/large.bin");

    count_generations_as_full(&state);
    let (health, detail, _) = state.health_report();
    assert_eq!(health, HealthStatus::Ok, "{detail}");
    assert!(
        detail.contains("1 file over 2 GB was not backed up: nested/large.bin (")
            && detail.contains(" bytes), in the data of configs"),
        "{detail}"
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn repo_publishes_small_file_and_reports_oversized_files() {
    let _kdf_slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, path, state, params)) = upload_retry_fixture([0x4d; 16]) else {
        return;
    };
    let root = repos::tests::unlinked_dir(&path).join("project");
    repos::tests::init_repo(&root, "docs\nstandalone.bin\n");
    std::fs::create_dir(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/note"), b"included repo bytes").unwrap();
    sparse_oversized_file(&root.join("docs/large.bin"));
    std::fs::hard_link(root.join("docs/large.bin"), root.join("standalone.bin")).unwrap();
    register_test_roots(&state, vec![root.clone()]);

    let run = state.backup_run_management(&params).unwrap();
    assert_eq!(run["published"], true);
    let journal = run_journal(&state, &run);
    let dir_id = repos::entry_id(&root, "docs");
    let file_id = repos::file_entry_id(&root, "standalone.bin");
    let items = &journal.entries[&dir_id];
    assert_eq!(
        items.len(),
        1,
        "oversized file must not be in the generation"
    );
    assert_eq!(items[0].path, "note");
    assert!(journal.entries.get(&file_id).is_none_or(Vec::is_empty));
    let status = state.status(&json!({}));
    assert_skip(&status, &dir_id, "large.bin");
    assert_skip(&status, &file_id, "standalone.bin");

    count_generations_as_full(&state);
    let (health, detail, metrics) = state.health_report();
    assert_eq!(health, HealthStatus::Ok, "{detail}");
    assert!(
        detail.contains("2 files over 2 GB were not backed up: ")
            && detail.contains(" bytes), in the project project"),
        "{detail}"
    );
    let skips = metrics["plainFileSkips"].as_array().unwrap();
    assert_eq!(skips.len(), 2);
    assert!(skips.iter().any(|skip| skip["entryId"] == dir_id));
    assert!(skips.iter().any(|skip| skip["entryId"] == file_id));
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
