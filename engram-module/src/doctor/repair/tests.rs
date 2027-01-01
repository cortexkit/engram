use super::*;
use cortexkit_store::repair::kit::{
    limit_free_space, with_somebody_at, Damager, PageUse, BEFORE_LOCK,
};
use engram_store::EngramStore;

fn damaged() -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().canonicalize().unwrap();
    let descriptor = store::descriptor(&data).unwrap();
    let store = EngramStore::open(&descriptor).unwrap();
    store.record_capture_phase("staging").unwrap();
    drop(store);
    let mut pages = Damager::new(&data.join("store.db"), 1).unwrap();
    let page = pages
        .any_page_of("session_generation_record_index_stream", PageUse::Leaf)
        .unwrap();
    pages.zeros(page).unwrap();
    (tmp, data)
}

#[test]
fn repair_blocks_another_repair_and_a_writing_open() {
    let (_tmp, data) = damaged();
    let descriptor = store::descriptor(&data).unwrap();
    let other = descriptor.clone();
    let path = data.join("store.db");
    let original = fs::read(&path).unwrap();
    let called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let called_in = called.clone();
    let during_exchange = move || {
        called_in.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(matches!(
            EngramStore::open(&other),
            Err(engram_store::EngramStoreError::Store(StoreError::Lease(
                cortexkit_lease::LeaseError::Held { .. }
            )))
        ));
        assert!(matches!(
            repair_store(&other, Circumstances::default(), &mut |_| {}),
            Ok(StoreRepair::Ended(end)) if end.code == refusal::FILES_IN_USE
        ));
        assert_eq!(fs::read(path).unwrap(), original);
    };
    let result = with_somebody_at(BEFORE_LOCK, during_exchange, || {
        repair_store(&descriptor, Circumstances::default(), &mut |_| {})
    });
    assert!(
        matches!(result, Ok(StoreRepair::Repaired { .. })),
        "{result:?}"
    );
    assert!(called.load(std::sync::atomic::Ordering::Relaxed));
}

#[test]
fn a_repair_reports_no_space_with_both_sizes_and_leaves_the_store_untouched() {
    let (_tmp, data) = damaged();
    let path = data.join("store.db");
    let original = fs::read(&path).unwrap();
    limit_free_space(&data, 0);
    let result = apply(&data);
    let Some(End::NoSpace {
        needed_bytes,
        free_bytes,
    }) = note(&data).and_then(|note| note.last_end)
    else {
        panic!("the doctor did not save its no-space result: {result:?}");
    };
    assert!(needed_bytes > 0);
    assert_eq!(free_bytes, 0);
    let end = End::NoSpace {
        needed_bytes,
        free_bytes,
    };
    assert_eq!(
        result,
        FixOutcome::failed("repair_no_space", end.evidence())
            .and_then(|outcome| outcome.with_sentence(end.sentence()))
            .unwrap()
    );
    assert_eq!(fs::read(path).unwrap(), original);
}

#[test]
fn repair_words_follow_only_the_counts_the_repair_reported() {
    let saved = |counts, is_anything_missing| SavedRepair {
        counts,
        is_anything_missing,
    };
    assert_eq!(
        repair_sentence(saved(Counts::default(), false)),
        "Repaired. Nothing was lost."
    );
    assert_eq!(
        repair_sentence(saved(
            Counts {
                retired_backups: 1,
                ..Counts::default()
            },
            true
        )),
        "Repaired. No chat was lost."
    );
    assert_eq!(repair_sentence(saved(Counts { only_in_cloud: 1, compared_with_cloud: 2, sent_again: 1, missing_earlier_part: 3, ..Counts::default() }, true)),
        "Repaired. 1 chat is fetched again from the cloud backup. 2 chats are compared with their copy in the cloud backup before they go on. 1 chat is sent again from where the damage begins, by the part that keeps it. 3 chats are missing an earlier part here.");
    assert_eq!(repair_sentence(saved(Counts { only_in_cloud: 2, compared_with_cloud: 1, sent_again: 7, missing_earlier_part: 1, ..Counts::default() }, true)),
        "Repaired. 2 chats are fetched again from the cloud backup. 1 chat is compared with its copy in the cloud backup before it goes on. 7 chats are sent again from where the damage begins, by the part that keeps them. 1 chat is missing an earlier part here.");
    assert_eq!(End::NotPossible.sentence(), "This can't be repaired without a loss that nobody can judge. Nothing was changed. Write to help@cortexkit.io.");
    assert_eq!(End::Newer { schema_head: 1 }.sentence(), "This database is from a newer version of Backup and Restore. Update CortexKit and try again. Nothing was changed.");
    assert_eq!(End::NoSpace { needed_bytes: 3_000_000_000, free_bytes: 1_500_000_000 }.sentence(),
        "There isn't enough free space: the repair needs 3.000 GB, and 1.500 GB are free. Nothing was changed.");
}

#[test]
fn the_doctor_offers_each_kept_copy_by_itself_until_it_expires() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().canonicalize().unwrap();
    let kept = data.join(notices::DAMAGED_COPIES);
    let day = |ago: i64| {
        let made = chrono::Utc::now() - chrono::Duration::days(ago);
        made.format("%Y%m%dT%H%M%SZ").to_string()
    };
    let [expired, older, newer] = [31, 3, 2].map(|ago| {
        let copy = kept.join(day(ago));
        engram_core::private_fs::create_dir_all(&copy).unwrap();
        fs::write(copy.join("store.db"), b"damaged").unwrap();
        copy
    });
    for (chosen, offered) in [(&newer, 2), (&older, 1)] {
        let mut findings = Vec::new();
        copies::check(&data, &mut findings).unwrap();
        assert_eq!(findings.len(), offered, "{findings:?}");
        let name = chosen.file_name().unwrap().to_str().unwrap();
        let finding = findings
            .iter()
            .find(|finding| finding.id().as_str().ends_with(&name.to_ascii_lowercase()))
            .unwrap();
        assert_eq!(
            copies::delete(&data, finding),
            FixOutcome::fixed(Vec::new()).unwrap()
        );
        assert!(!chosen.exists());
        assert!(expired.exists(), "deleting it is the daemon's own work");
    }
    assert!(!older.exists());
}

#[test]
fn expiry_leaves_a_fresh_copy_and_deletes_its_summary_with_it_after_thirty_days() {
    use cortexkit_store::repair::kept_damaged_copies;
    use std::time::Duration;

    let (_tmp, data) = damaged();
    let descriptor = store::descriptor(&data).unwrap();
    let repaired = FixOutcome::fixed(Vec::new()).unwrap();
    assert_eq!(
        apply(&data),
        repaired
            .with_sentence("Repaired. Nothing was lost.")
            .unwrap()
    );
    let copies = kept_damaged_copies(&descriptor).unwrap();
    assert_eq!(copies.len(), 1);
    let copy = &copies[0];
    let dir = data.join(notices::DAMAGED_COPIES).join(&copy.name);
    assert!(notices::saved_repair(&data, &copy.name).is_some());
    let day = Duration::from_secs(24 * 60 * 60);
    assert_eq!(
        expire(&descriptor, &data, copy.made_at + day * 29).unwrap(),
        0
    );
    assert!(dir.join("store.db").is_file());
    assert_eq!(
        expire(&descriptor, &data, copy.made_at + day * 31).unwrap(),
        1
    );
    assert!(!dir.exists());
    assert!(data.join("store.db").is_file());
}
