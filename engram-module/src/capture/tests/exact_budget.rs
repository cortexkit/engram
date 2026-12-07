use crate::test_support::*;
use crate::*;

fn exact_piece_budget_fixture(with_independent_repo: bool) {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = fleet_backup_test_fixture();
    write_fleet_module(&path, "critical", "critical/state", 0x42);
    // The module's index requires two pieces, so the exact count exceeds the
    // initial one-piece-per-group lower bound.
    let suffix = "x".repeat(210);
    for i in 0..7_000 {
        std::fs::write(path.join(format!("critical/tree/{i:04}-{suffix}")), []).unwrap();
    }
    let checkouts = repos::tests::unlinked_dir(&path);
    let shared = checkouts.join("a-shared");
    repos::tests::init_repo(&shared, "a\nb\n");
    for entry in ["a", "b"] {
        std::fs::create_dir_all(shared.join(entry)).unwrap();
        std::fs::write(shared.join(entry).join("empty"), []).unwrap();
    }
    let independent = checkouts.join("z-independent");
    let mut roots = vec![shared.clone()];
    if with_independent_repo {
        repos::tests::init_repo(&independent, "c\n");
        std::fs::create_dir_all(independent.join("c")).unwrap();
        std::fs::write(independent.join("c/empty"), []).unwrap();
        roots.push(independent.clone());
    }
    register_test_roots(&state, roots);
    let store = state.store.as_ref().unwrap();
    let full = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let complete = store
        .generation(full["generation"].as_u64())
        .unwrap()
        .unwrap();
    let limit = complete.generation_closure_objects.unwrap() - 1;

    let params = json!({
        "captureOnly": true,
        "testGenerationClosureLimit": limit,
    });
    let mut attempts = 0;
    let mut log = Vec::new();
    let capped = repo_budget::run(&mut log, |budget| {
        attempts += 1;
        state.backup_run_attempt(
            &params,
            &mut None,
            capture_manifest::UPLOAD_LIMIT,
            budget,
            engram_store::CaptureCaller::Management,
        )
    });
    let capped = capped.unwrap();
    let journal = run_journal(&state, &capped);
    let a = repos::entry_id(&shared, "a");
    let b = repos::entry_id(&shared, "b");
    let c = repos::entry_id(&independent, "c");
    assert!(journal.entries.contains_key("critical/state"));
    assert_eq!(journal.entries.contains_key(&a), with_independent_repo);
    assert_eq!(journal.entries.contains_key(&b), with_independent_repo);
    assert!(!journal.entries.contains_key(&c));
    let row = store
        .generation(capped["generation"].as_u64())
        .unwrap()
        .unwrap();
    assert_eq!(row.generation_closure_objects, Some(limit));
    let omitted: Vec<_> = row
        .capture_skips
        .unwrap()
        .into_iter()
        .filter(|skip| skip.cause == engram_store::GenerationCaptureSkipCause::RepoOverBackupLimit)
        .map(|skip| skip.entry_id)
        .collect();
    assert_eq!(
        omitted,
        if with_independent_repo {
            vec![c]
        } else {
            vec![a, b]
        }
    );
    assert_eq!(attempts, 1, "{}", String::from_utf8_lossy(&log));
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn exact_repo_piece_budget_keeps_shared_group_when_other_piece_can_go() {
    exact_piece_budget_fixture(true);
}

#[test]
fn exact_repo_piece_budget_omits_group_when_no_entry_alone_saves_a_piece() {
    exact_piece_budget_fixture(false);
}
