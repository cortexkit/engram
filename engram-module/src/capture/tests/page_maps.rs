use crate::test_support::*;
use crate::*;

#[test]
fn page_db_capture_log_names_the_entry_pages_copied_ranges_zeroed_and_read_hold() {
    let status = engram_core::staging::PageDbStatus {
        page_count: 2_418_432,
        seq: 7,
        is_base: false,
        slabs_written: 3,
        slabs_reused: 9_000,
        repacked_slabs: 1,
        age_repacked_slabs: 2,
        oldest_dead_page_version_age_days: None,
        head_map_source: None,
        closure_objects: 9_010,
        cap_escalation: None,
        selected_pages: 517,
        selected_ranges: 42,
        zeroed_pages: 14_523,
        read_transaction_hold: std::time::Duration::from_micros(18_250),
        read_began: Some(std::time::UNIX_EPOCH + std::time::Duration::from_millis(123)),
        read_ended: Some(std::time::UNIX_EPOCH + std::time::Duration::from_millis(18_373)),
    };
    let log = |status: &engram_core::staging::PageDbStatus, exclusion| {
        captured_log(|| log_page_db_capture("astrocyte/store", status, exclusion))
    };
    let plain = "INFO read a database for the backup entry_id=astrocyte/store n_pages=2418432 \
             n_copied_pages=517 n_ranges=42 n_zeroed_pages=14523 read_began_at_ms=123 \
             read_ended_at_ms=18373 read_hold_ms=18.25 n_old_parts_rewritten=2 is_base=false \
             n_parts_rewritten_for_limit=0 n_pages_moved_for_limit=0";
    assert_eq!(log(&status, None), [plain]);
    let escalated = engram_core::staging::PageDbStatus {
        is_base: true,
        cap_escalation: Some(engram_core::staging::CapEscalationStatus {
            target: 9_000,
            limit: 9_100,
            unescalated_closure: 9_400,
            projected_closure: 8_990,
            fired: true,
            slabs_repacked: 12,
            pages_moved: 3_456,
        }),
        ..status
    };
    let lines = log(&escalated, None);
    assert!(
        lines[0].ends_with(
            " n_old_parts_rewritten=2 is_base=true n_parts_rewritten_for_limit=12 \
             n_pages_moved_for_limit=3456"
        ),
        "{lines:?}"
    );
    let exclusion = engram_core::staging::PageDbExclusionStatus {
        tables: vec!["room_events".into(), "bus_outbox".into()],
        trees: vec![
            "room_events".into(),
            "room_events_at".into(),
            "bus_outbox".into(),
        ],
        tree_pages: 60_311,
        free_pages: 60_340,
        trunks: 59,
        warnings: vec!["trigger t on rooms writes room_events: why".into()],
    };
    assert_eq!(
        log(&status, Some(&exclusion)),
        [
            plain,
            "INFO left tables out of a database's backup, as its module asked \
             entry_id=astrocyte/store tables=room_events,bus_outbox n_trees=3 n_tree_pages=60311 \
             n_free_pages=60340 n_warnings=1 \
             detail=\"trigger t on rooms writes room_events: why\""
        ]
    );
}

#[test]
fn removal_journal_captures_after_the_database_snapshot_it_describes() {
    use std::io::Write as _;
    use std::time::SystemTime;

    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let source = data_home.join("removal-source");
    std::fs::create_dir_all(&source).unwrap();

    let store_path = source.join("store.db");
    let store_connection = rusqlite::Connection::open(&store_path).unwrap();
    store_connection
        .execute_batch(
            "PRAGMA journal_mode=WAL;
                 CREATE TABLE records (id INTEGER PRIMARY KEY);
                 INSERT INTO records VALUES (1), (2);",
        )
        .unwrap();

    let whole_db = source.join("whole.db");
    rusqlite::Connection::open(&whole_db)
        .unwrap()
        .execute_batch(
            "CREATE TABLE archive (id INTEGER PRIMARY KEY); INSERT INTO archive VALUES (1);",
        )
        .unwrap();

    std::fs::create_dir_all(source.join("ordinary")).unwrap();
    std::fs::write(source.join("ordinary/info.txt"), b"ordinary filetree\n").unwrap();
    std::fs::create_dir_all(source.join("removals")).unwrap();
    let journal_path = source.join("removals/journal");
    let initial_journal = b"initial\n";
    std::fs::write(&journal_path, initial_journal).unwrap();

    let descriptor = data_home.join("removal-catalog.json");
    std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"removal-test","entries":[
                {"entry_id":"removal-test/store","class":"portable","mechanism":"page-db","path":"store.db","writer_interaction":"read-transaction-live"},
                {"entry_id":"removal-test/whole","class":"portable","mechanism":"whole-db","path":"whole.db"},
                {"entry_id":"removal-test/ordinary","class":"portable","mechanism":"filetree","path":"ordinary"},
                {"entry_id":"removal-test/removals","class":"portable","mechanism":"filetree","path":"removals/journal","capture":"after_databases"}
            ]}"#,
        )
        .unwrap();
    let params = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });

    let passes = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let captured_entries = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let removal_committed_at = std::rc::Rc::new(std::cell::RefCell::new(None));
    let page_db_read_ended = std::rc::Rc::new(std::cell::RefCell::new(None));
    let late_pass_started_at = std::rc::Rc::new(std::cell::RefCell::new(None));
    let passes_for_hook = passes.clone();
    let entries_for_hook = captured_entries.clone();
    let mutation_time_for_hook = removal_committed_at.clone();
    let read_end_for_hook = page_db_read_ended.clone();
    let late_start_for_hook = late_pass_started_at.clone();
    let journal_for_hook = journal_path.clone();
    capture_pass_test_hook::set(move |pass, completed, journal| {
        if completed {
            entries_for_hook
                .borrow_mut()
                .extend(journal.entries.keys().cloned());
            return;
        }
        passes_for_hook.borrow_mut().push(pass);
        if pass == engram_core::staging::CapturePass::PageDbOnly {
            let transaction = store_connection.unchecked_transaction().unwrap();
            let mut removal_journal = std::fs::OpenOptions::new()
                .append(true)
                .open(&journal_for_hook)
                .unwrap();
            removal_journal.write_all(b"removed=1\n").unwrap();
            removal_journal.sync_all().unwrap();
            transaction
                .execute("DELETE FROM records WHERE id = 1", [])
                .unwrap();
            transaction.commit().unwrap();
            *mutation_time_for_hook.borrow_mut() = Some(SystemTime::now());
        }
        if pass == engram_core::staging::CapturePass::AfterDatabasesFiletreeOnly {
            *read_end_for_hook.borrow_mut() = journal
                .page_db
                .get("removal-test/store")
                .and_then(|status| status.read_ended);
            *late_start_for_hook.borrow_mut() = Some(SystemTime::now());
        }
    });
    let hook_guard = ClearCapturePassHook;
    let mut capture_cost = None;
    let run_result = state.backup_run_inner(
        &params,
        &mut capture_cost,
        engram_store::CaptureCaller::Management,
    );
    drop(hook_guard);
    let run = run_result.unwrap();

    assert_eq!(
        *passes.borrow(),
        [
            engram_core::staging::CapturePass::Unbudgeted,
            engram_core::staging::CapturePass::FiletreeOnly,
            engram_core::staging::CapturePass::PageDbOnly,
            engram_core::staging::CapturePass::AfterDatabasesFiletreeOnly,
            engram_core::staging::CapturePass::FilledByPeopleOnly,
        ],
        "after_databases must follow every database pass"
    );
    assert_eq!(
        *captured_entries.borrow(),
        [
            "removal-test/whole",
            "removal-test/ordinary",
            "removal-test/store",
            "removal-test/removals",
        ]
    );
    let mutation_time = removal_committed_at
        .borrow()
        .expect("the database and its removal journal changed between passes");
    let read_ended = page_db_read_ended
        .borrow()
        .expect("the PageDb pass completed before the late filetree began");
    let late_started_at = late_pass_started_at
        .borrow()
        .expect("the late filetree pass ran");
    assert!(mutation_time <= read_ended);
    assert!(read_ended <= late_started_at);

    let captured = run_journal(&state, &run);
    let generation = state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(run["generation"].as_u64().unwrap()))
        .unwrap()
        .unwrap();
    let ks = state.enrollment().unwrap();
    let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
    let staging = engram_core::staging::Staging {
        bmk: &bmk,
        chunker_bmk_epoch0: &ks.bmk_for_epoch(0).unwrap(),
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        key_epoch: generation.key_epoch,
        dir: state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .join(hex16(&generation.pub_id)),
    };

    let journal_item = &captured.entries["removal-test/removals"][0];
    let journal_ref = &journal_item.chunks[0];
    let journal_pack = staging.read_chunk(journal_ref).unwrap();
    let journal_slice = journal_ref
        .slice
        .expect("filetree entries name pack ranges");
    let journal_start = journal_slice.offset as usize;
    let journal_end = journal_start + journal_slice.len as usize;
    let captured_journal = &journal_pack[journal_start..journal_end];
    assert_eq!(
        captured_journal, b"initial\nremoved=1\n",
        "the late filetree includes the fsynced removal evidence"
    );
    assert_eq!(
        journal_item.digest,
        *blake3::hash(captured_journal).as_bytes()
    );

    let page_items = &captured.entries["removal-test/store"];
    let mut objects = std::collections::HashMap::new();
    for reference in engram_core::staging::entry_closure(page_items) {
        objects.insert(reference.object_id, staging.read_chunk(reference).unwrap());
    }
    let object_ref = |reference: &engram_core::staging::ChunkRef| engram_core::commit::ObjRef {
        object_id: reference.object_id,
        digest: reference.digest,
        encoding_id: reference.encoding_id,
        key_epoch: reference.key_epoch,
        raw_len: reference.raw_len,
        wire_len: reference.wire_len.expect("new capture records wire length"),
        wire_b3: reference.wire_b3.expect("new capture records wire digest"),
    };
    let page_map_tip = object_ref(&page_items[0].chunks[0]);
    let restored_store = data_home.join("restored-store.db");
    engram_core::restore::restore_page_db(
        &CapturedPageObjects(objects),
        &page_map_tip,
        &restored_store,
    )
    .unwrap();
    let restored = rusqlite::Connection::open(restored_store).unwrap();
    let remaining_rows: i64 = restored
        .query_row("SELECT COUNT(*) FROM records", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        remaining_rows, 1,
        "the captured PageDb reflects the removal"
    );
    let removed_row: i64 = restored
        .query_row("SELECT COUNT(*) FROM records WHERE id = 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(removed_row, 0);

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// A local-only device has no published head: its member rows come from
/// its newest local generation, so an unchanged tree is pinned in full.
#[test]
fn a_local_only_second_capture_reuses_every_unchanged_member() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let params = pack_fixture(&data_home);
    let mut capture_cost = None;
    let first = state
        .backup_run_inner(
            &params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    let pack = run_journal(&state, &first).entries["pack-test/tree"][0].chunks[0].object_id;
    let second = state
        .backup_run_inner(
            &params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    let journal = run_journal(&state, &second);
    assert_eq!(journal.filetree["pack-test/tree"].members_reused, 6);
    assert!(journal.entries["pack-test/tree"]
        .iter()
        .all(|item| item.chunks[0].object_id == pack && !item.chunks[0].staged_locally));
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// On a local-only device the pack file in local staging is the liveness
/// check: a pack missing from it is not reused, and its files are packed
/// afresh.
#[test]
fn a_local_only_device_does_not_reuse_a_pack_missing_from_local_staging() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let params = pack_fixture(&data_home);
    let mut capture_cost = None;
    let first = state
        .backup_run_inner(
            &params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    let pack = run_journal(&state, &first).entries["pack-test/tree"][0].chunks[0].object_id;
    let generation = state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(first["generation"].as_u64().unwrap()))
        .unwrap()
        .unwrap();
    std::fs::remove_file(staging_dir_of(&state, &generation).join(hex16(&pack))).unwrap();
    let second = state
        .backup_run_inner(
            &params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    let journal = run_journal(&state, &second);
    assert_eq!(journal.filetree["pack-test/tree"].members_reused, 0);
    assert!(journal.entries["pack-test/tree"]
        .iter()
        .all(|item| item.chunks[0].object_id != pack && item.chunks[0].staged_locally));
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// A cloud-enrolled device reuses members only from its published head.
/// With none, its local generations are unpublished, so nothing they name
/// is known to exist in the cloud and nothing is reused from them.
#[test]
fn a_cloud_device_without_a_published_head_does_not_warm_members_from_local_staging() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let params = pack_fixture(&data_home);
    // Recording the quota is what a cloud enrollment durably does; see
    // the dedup-reset test above for why the keystore file is edited.
    let keystore_path = data_home.join("engram").join("keystore.json");
    let mut custodian: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&keystore_path).unwrap()).unwrap();
    custodian["cloud_quota_bytes"] = json!(96u64 * 1024 * 1024 * 1024);
    std::fs::write(&keystore_path, serde_json::to_vec(&custodian).unwrap()).unwrap();
    assert!(state.enrollment().unwrap().cloud_quota_bytes.is_some());
    let mut capture_cost = None;
    state
        .backup_run_inner(
            &params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    let second = state
        .backup_run_inner(
            &params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    let journal = run_journal(&state, &second);
    assert_eq!(journal.filetree["pack-test/tree"].members_reused, 0);
    assert!(journal.entries["pack-test/tree"]
        .iter()
        .all(|item| item.chunks[0].staged_locally));
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// A refused pack is purged from the member rows the capture rebuilds from
/// the published head, so the re-plan re-reads its files and seals them
/// into a new pack instead of pinning the refused one again.
#[test]
fn a_refused_pack_is_purged_from_the_member_rows_and_its_files_packed_afresh() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let params = pack_fixture(&data_home);
    let (first, _head) = capture_and_mark_published(&state, &params);
    let head_items = &run_journal(&state, &first).entries["pack-test/tree"];
    let pack = head_items[0].chunks[0].object_id;
    assert!(head_items
        .iter()
        .all(|item| item.chunks[0].object_id == pack && item.chunks[0].slice.is_some()));

    // Unchanged files are pinned as their ranges of the head pack.
    let mut capture_cost = None;
    let reused = state
        .backup_run_inner(
            &params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    let reused_journal = run_journal(&state, &reused);
    assert!(reused_journal.entries["pack-test/tree"]
        .iter()
        .all(|item| item.chunks[0].object_id == pack && !item.chunks[0].staged_locally));
    assert_eq!(reused_journal.filetree["pack-test/tree"].members_reused, 6);

    // The Worker refused reuse of the pack; the self-heal recorded its id.
    let store = state.store.as_ref().unwrap();
    store.put_publication_replan_exclusions(&[pack]).unwrap();
    let replan = state
        .backup_run_inner(
            &params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    let replan_journal = run_journal(&state, &replan);
    for item in &replan_journal.entries["pack-test/tree"] {
        assert_ne!(
            item.chunks[0].object_id, pack,
            "{}: the re-plan must not pin the refused pack again",
            item.path
        );
        assert!(item.chunks[0].staged_locally, "{}", item.path);
    }
    assert_eq!(replan_journal.filetree["pack-test/tree"].members_packed, 6);

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn capture_and_publish_each_load_the_authenticated_head_index_once() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, path, state, _, cloud_params)) = session_v3_worker([0xad; 16]) else {
        return;
    };
    let (connection, mut stage) = page_db_fixture(&path);
    let source = std::path::Path::new(stage["sourceRoot"].as_str().unwrap());
    std::fs::create_dir(source.join("files")).unwrap();
    std::fs::write(source.join("files/small"), b"pack member").unwrap();
    std::fs::write(source.join("files/large"), vec![3; 2 * 1024 * 1024]).unwrap();
    let descriptor = std::path::Path::new(stage["descriptorPath"].as_str().unwrap());
    let mut catalog: serde_json::Value =
        serde_json::from_slice(&std::fs::read(descriptor).unwrap()).unwrap();
    catalog["entries"].as_array_mut().unwrap().push(json!({
        "entry_id": "page-test/files", "class": "portable", "mechanism": "filetree", "path": "files"
    }));
    std::fs::write(descriptor, serde_json::to_vec(&catalog).unwrap()).unwrap();
    stage["workerUrl"] = cloud_params["workerUrl"].clone();
    stage["accountJwt"] = cloud_params["accountJwt"].clone();
    let first = state.backup_run_management(&stage).unwrap();
    let journal = run_journal(&state, &first);
    let mut expected = engram_core::dedup::DedupMap::default();
    let entries = engram_core::publish::journal_to_entries(&journal, &expected, 0, 0)
        .unwrap()
        .entries;
    expected.warm_from_entries(&entries);
    assert!(!expected.rows.is_empty());

    FULL_HEAD_INDEX_LOADS.with(|loads| loads.set(0));
    let published = state.backup_publish(&cloud_params).unwrap();
    assert_eq!(published["published"], json!(true));
    let publish_loads = FULL_HEAD_INDEX_LOADS.with(|loads| loads.replace(0));
    let store = state.store.as_ref().unwrap();
    let ks = state.enrollment().unwrap();
    let rebuilt = load_dedup_map(store, &ks).unwrap();
    assert_eq!(
        serde_json::to_value(rebuilt).unwrap(),
        serde_json::to_value(expected).unwrap()
    );

    touch_a_few_pages(&connection, 0xad);
    let second = state.backup_run_management(&stage).unwrap();
    assert_eq!(second["pageDb"][0]["headMapSource"], json!("cache"));
    assert_eq!(second["filetree"][0]["packsReused"], json!(1));
    let capture_loads = FULL_HEAD_INDEX_LOADS.with(|loads| loads.replace(0));
    assert_eq!((publish_loads, capture_loads), (1, 1));

    drop(connection);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_pagedb_capture_patches_the_published_head_and_caches_only_its_map() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let (connection, params) = page_db_fixture(&data_home);
    let (first, head) = capture_and_mark_published(&state, &params);
    assert_eq!(first["pageDb"][0]["capture"], json!("base"));
    assert_eq!(first["pageDb"][0]["headMapSource"], json!(null));
    let head_tip = staged_page_map_tip(&state, &head, "page-test/db");

    // No cache yet: the head map is rebuilt from the head's staged map
    // objects, and the capture patches it instead of re-sealing every page.
    touch_a_few_pages(&connection, 0xA1);
    let mut capture_cost = None;
    let second = state
        .backup_run_inner(
            &params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    let page = &second["pageDb"][0];
    assert_eq!(page["capture"], json!("patch"), "{second}");
    assert_eq!(page["isBase"], json!(false));
    assert_eq!(page["mapSeq"], json!(1));
    assert_eq!(page["headMapSource"], json!("staging"));
    let written = page["slabsWritten"].as_u64().unwrap();
    assert!(page["slabsReused"].as_u64().unwrap() > 0, "{page}");
    assert!(
        written <= 1,
        "three changed rows fit one fresh slab, got {written}: {page}"
    );

    // The cache holds the PUBLISHED head's map, keyed by its manifest and
    // tip; this unpublished capture's own map must not have replaced it.
    let key = cached_head_key(&state, "page-test/db").expect("rebuild caches the head map");
    assert_eq!(key.head_manifest_id, head.manifest_object_id);
    assert_eq!(key.tip_digest, head_tip.digest);

    // The head has not moved (the second capture was never published), so
    // the next capture patches the same head, now straight from the cache.
    touch_a_few_pages(&connection, 0xB2);
    let third = state
        .backup_run_inner(
            &params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    assert_eq!(third["pageDb"][0]["capture"], json!("patch"), "{third}");
    assert_eq!(third["pageDb"][0]["mapSeq"], json!(1));
    assert_eq!(third["pageDb"][0]["headMapSource"], json!("cache"));
    assert_eq!(cached_head_key(&state, "page-test/db"), Some(key));

    let status = state.status(&json!({}));
    let observed = &status["pageDbFragmentation"]["entries"][0];
    assert_eq!(observed["capture"], json!("patch"), "{status}");
    assert_eq!(observed["headMapSource"], json!("cache"));
    assert_eq!(observed["slabsReused"], third["pageDb"][0]["slabsReused"]);

    drop(connection);
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// A larger object allowance doesn't invalidate an unchanged database's map.
/// These cached maps can be large, so neither capture nor landing should rewrite it.
#[test]
fn a_larger_object_allowance_keeps_the_unchanged_databases_cached_map() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let (connection, params) = page_db_fixture(&data_home);
    let mut smaller = params.clone();
    smaller["testGenerationClosureLimit"] = json!(128);
    let (first, first_head) = capture_and_mark_published(&state, &smaller);
    let tip = staged_page_map_tip(&state, &first_head, "page-test/db");
    // This capture caches the first head's map, and nothing changed since.
    let (second, second_head) = capture_and_mark_published(&state, &params);
    let old = &first["pageDb"][0]["capEscalation"];
    let new = &second["pageDb"][0];
    // The single database takes all remaining room, apart from the index and manifest.
    assert_eq!(old["target"], json!(126), "{old}");
    assert_eq!(new["capEscalation"]["target"], json!(131_070), "{new}");
    assert_eq!(new["capEscalation"]["fired"], json!(false), "{new}");
    assert_eq!(new["slabsWritten"], json!(0), "{new}");
    let kept = staged_page_map_tip(&state, &second_head, "page-test/db");
    assert_eq!(kept.object_id, tip.object_id);
    assert_ne!(
        second_head.manifest_object_id,
        first_head.manifest_object_id
    );
    let kf = state.keystore.as_ref().unwrap();
    let [cache_file, _] = cache_files("page-test/db");
    let cache_file = kf.data_dir().join(PAGE_MAP_CACHE_DIR).join(cache_file);
    let cached = std::fs::read(&cache_file).expect("the second capture caches the map");

    let ks = state.enrollment().unwrap();
    let tip = engram_core::commit::ObjRef {
        object_id: tip.object_id,
        digest: tip.digest,
        raw_len: tip.raw_len,
        encoding_id: tip.encoding_id,
        key_epoch: tip.key_epoch,
        wire_len: tip.wire_len.unwrap(),
        wire_b3: tip.wire_b3.unwrap(),
    };
    refresh_page_map_cache_after_landing(
        kf,
        &ks,
        &second_head,
        &cloud::CloudTarget::new("http://unused".into(), "unused".into(), None),
        HeadMapTips::from([("page-test/db".to_string(), tip)]),
    );
    assert!(
        std::fs::read(&cache_file).unwrap() == cached,
        "an upload without a change must not write the cache again"
    );

    touch_a_few_pages(&connection, 0xA7);
    let mut capture_cost = None;
    let third = state
        .backup_run_inner(
            &params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    assert_eq!(third["pageDb"][0]["capture"], json!("patch"), "{third}");
    assert_eq!(third["pageDb"][0]["headMapSource"], json!("cache"));
    assert!(
        std::fs::read(&cache_file).unwrap() == cached,
        "a capture that uses the cached map must not write it again"
    );

    drop(connection);
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn pagedb_age_repack_expires_dead_versions_and_restores_exactly() {
    use engram_core::envelope::ObjectType;
    let fourteen_days_ms = 1_209_600_000;
    let _kdf_slot = crate::test_support::kdf();
    struct ResetClock;
    impl Drop for ResetClock {
        fn drop(&mut self) {
            PAGE_DB_CAPTURE_TIME_MS.with(|clock| clock.set(None));
        }
    }
    let _clock = ResetClock;
    let (data_home, state) = fleet_backup_test_fixture();
    let (connection, params) = page_db_fixture(&data_home);
    let (a, a_row) = capture_and_mark_published(&state, &params);
    let a_journal = run_journal(&state, &a);
    let a_slab = a_journal.entries["page-test/db"][0]
        .closure_only
        .iter()
        .find(|reference| reference.object_type == ObjectType::Slab)
        .unwrap()
        .object_id;
    let store = state.store.as_ref().unwrap();
    assert!(store
        .page_db_death_times("page-test/db")
        .unwrap()
        .is_empty());
    assert_eq!(a["pageDb"][0]["oldestDeadPageVersionAgeDays"], json!(null));

    touch_a_few_pages(&connection, 0xD5);
    let expected = std::fs::read(data_home.join("page-source/state.db")).unwrap();
    let death = 10_000_000_000;
    PAGE_DB_CAPTURE_TIME_MS.with(|clock| clock.set(Some(death)));
    // The changed image first observes the dead slots; time before that
    // observation cannot count against the conservative age window.
    capture_and_mark_published(&state, &params);
    assert_eq!(
        store
            .page_db_death_times("page-test/db")
            .unwrap()
            .get(&a_slab),
        Some(&death)
    );

    PAGE_DB_CAPTURE_TIME_MS.with(|clock| clock.set(Some(death + fourteen_days_ms - 1)));
    let (young, _) = capture_and_mark_published(&state, &params);
    assert_eq!(young["pageDb"][0]["ageRepackedSlabs"], json!(0));
    assert!(engram_core::staging::entry_closure(
        &run_journal(&state, &young).entries["page-test/db"]
    )
    .any(|reference| reference.object_id == a_slab));
    assert_eq!(
        state.status(&json!({}))["pageDbVersionAges"]["entries"][0]["oldestDeadPageVersionAgeDays"],
        json!(13)
    );

    PAGE_DB_CAPTURE_TIME_MS.with(|clock| clock.set(Some(death + fourteen_days_ms + 1)));
    let (b, b_row) = capture_and_mark_published(&state, &params);
    assert_eq!(b["pageDb"][0]["ageRepackedSlabs"], json!(1), "{b}");
    let b_journal = run_journal(&state, &b);
    assert!(
        !engram_core::staging::entry_closure(&b_journal.entries["page-test/db"])
            .any(|reference| reference.object_id == a_slab),
        "expired slab remains in B's closure"
    );
    assert!(!store
        .page_db_death_times("page-test/db")
        .unwrap()
        .contains_key(&a_slab));
    assert_eq!(
        state.status(&json!({}))["pageDbVersionAges"]["entries"][0]["oldestDeadPageVersionAgeDays"],
        json!(null)
    );

    // A restore of B must not fetch the retired slab, even through a
    // predecessor map that still describes A's old slots.
    std::fs::remove_file(staging_dir_of(&state, &a_row).join(hex16(&a_slab))).unwrap();
    let source = StagingSource {
        job_reads: None,
        repeated: None,
        staging_dir: staging_dir_of(&state, &b_row),
        staging_root: state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .into(),
        cloud: None,
        cloud_holds_objects: false,
        restore_pin: None,
        keystore: Arc::new(state.enrollment().unwrap()),
        missing_cloud_objects: Default::default(),
    };
    let tip = staged_page_map_tip(&state, &b_row, "page-test/db");
    let tip = engram_core::commit::ObjRef {
        object_id: tip.object_id,
        digest: tip.digest,
        raw_len: tip.raw_len,
        encoding_id: tip.encoding_id,
        key_epoch: tip.key_epoch,
        wire_len: tip.wire_len.unwrap(),
        wire_b3: tip.wire_b3.unwrap(),
    };
    let restored = data_home.join("restored.db");
    engram_core::restore::restore_page_db(&source, &tip, &restored).unwrap();
    assert_eq!(std::fs::read(&restored).unwrap(), expected);
    let restored = rusqlite::Connection::open(restored).unwrap();
    assert_eq!(
        restored
            .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "ok"
    );
    drop(restored);
    drop(connection);
    drop(source);
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// Cap escalation through the real `backup.run` path: the preflight
/// minimums, the two capture passes and the budgeted PageDb pass in
/// `backup_run_inner`, and the `capEscalation` block `backup.status` renders.
#[test]
fn backup_run_escalates_a_fragmented_page_db_to_fit_a_lowered_closure_limit() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let source = data_home.join("squeeze-source");
    std::fs::create_dir_all(&source).unwrap();
    let connection = rusqlite::Connection::open(source.join("state.db")).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL;
                 CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
        )
        .unwrap();
    let transaction = connection.unchecked_transaction().unwrap();
    for id in 1..=8_000i64 {
        transaction
            .execute(
                "INSERT INTO t (id, v) VALUES (?1, ?2)",
                (id, squeeze_row(id, 0)),
            )
            .unwrap();
    }
    transaction.commit().unwrap();
    let descriptor = data_home.join("squeeze-catalog.json");
    std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"squeeze","entries":[
                {"entry_id":"squeeze/db","class":"portable","mechanism":"page-db","path":"state.db","writer_interaction":"read-transaction-live"}
            ]}"#,
        )
        .unwrap();
    let params = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });

    // Fragment the database: each round rewrites a scattered residue class
    // of rows and is published, so the next capture patches it and the
    // earlier slabs keep only part of their pages.
    for round in 1..=6i64 {
        capture_and_mark_published(&state, &params);
        let residue = (round * 7) % 53;
        let transaction = connection.unchecked_transaction().unwrap();
        for id in (1..=8_000i64).filter(|id| id % 53 == residue) {
            transaction
                .execute(
                    "UPDATE t SET v = ?1 WHERE id = ?2",
                    (squeeze_row(id, round), id),
                )
                .unwrap();
        }
        transaction.commit().unwrap();
    }

    // Under the real limit nothing escalates; this measures the closure the
    // ordinary repack rule produces (the capture is not published, so the
    // head stays where it was).
    let mut capture_cost = None;
    let natural = state
        .backup_run_inner(
            &params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    let page = &natural["pageDb"][0];
    assert_eq!(page["capEscalation"]["fired"], json!(false), "{page}");
    let natural_closure = page["closureObjects"].as_u64().unwrap();
    let minimum = engram_core::capture_db::page_db_geometric_closure(
        page["pageCount"].as_u64().unwrap(),
        4096,
    );
    assert!(
        natural_closure > minimum + 4,
        "the fixture must leave room to escalate: {natural_closure} vs minimum {minimum}"
    );
    // The closure of a Base that names the same slabs: what is left once
    // escalation has dropped every predecessor map and moved no page.
    assert_eq!(page["isBase"], json!(false), "{page}");
    let base_alone =
        page["slabsWritten"].as_u64().unwrap() + page["slabsReused"].as_u64().unwrap() + 1;
    assert!(
        minimum < base_alone && base_alone < natural_closure,
        "a Base alone takes {base_alone}, between {minimum} and {natural_closure}"
    );

    // One object less for the database than a Base alone takes, plus one
    // index piece and the root manifest: escalation must also move pages.
    let limit = base_alone - 1 + 2;
    let mut pressured = params.clone();
    pressured["testGenerationClosureLimit"] = json!(limit);
    let run = state
        .backup_run_inner(
            &pressured,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap_or_else(|error| panic!("escalated capture refused: {error:?}"));
    let closure = run["pageDb"][0]["closureObjects"].as_u64().unwrap();
    assert!(closure <= limit, "closure {closure} over limit {limit}");

    let status = state.status(&json!({}));
    let observed = &status["pageDbFragmentation"]["entries"][0];
    assert_eq!(observed["entryId"], json!("squeeze/db"));
    assert_eq!(observed["closureObjects"], json!(closure));
    let escalation = &observed["capEscalation"];
    assert_eq!(escalation["fired"], json!(true), "{observed}");
    assert!(
        escalation["slabsRepacked"].as_u64().unwrap() > 0,
        "{escalation}"
    );
    assert!(
        escalation["pagesMoved"].as_u64().unwrap() > 0,
        "{escalation}"
    );
    // The escalation budget is the payload half: the pre-capture
    // projection reserves one shared piece for the squeeze group and the root manifest.
    assert_eq!(escalation["limit"], json!(limit - 2));
    assert_eq!(escalation["projectedClosure"], json!(closure));
    assert_eq!(escalation["unescalatedClosure"], json!(natural_closure));
    // The PageDb count covers this fixture's only entry. The generation gate
    // also counts its index pieces and root manifest, which status must report.
    let pressured_row = state
        .store
        .as_ref()
        .unwrap()
        .generation(None)
        .unwrap()
        .unwrap();
    let pressured_pieces = pieced_root_rows(&state, &pressured_row);
    assert!(!pressured_pieces.is_empty());
    let piece_count = pressured_pieces.len() as u64;
    let expected = closure + piece_count + 1;
    assert_eq!(pressured_row.generation_closure_objects, Some(expected));
    assert_eq!(
        status["generationClosure"]["used"],
        json!(expected),
        "{status}"
    );

    drop(connection);
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn backup_status_reports_the_last_page_map_cache_write_per_entry() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let (connection, params) = page_db_fixture(&data_home);
    capture_and_mark_published(&state, &params);
    let cache_status = |state: &EngramState| {
        let status = state.status(&json!({}));
        status["pageDbFragmentation"]["entries"][0]["pageMapCache"].clone()
    };

    // The head map is rebuilt and cached by the next capture.
    touch_a_few_pages(&connection, 0xD4);
    let mut capture_cost = None;
    state
        .backup_run_inner(
            &params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    let written = cache_status(&state);
    assert_eq!(written["lastWrite"], json!("written"), "{written}");
    assert_eq!(written["consecutiveFailures"], json!(0));
    assert_eq!(written["error"], json!(null));

    // Put a directory where the cache file goes: the cached map no longer
    // loads, the capture rebuilds it again, and this time the write fails.
    let cache_dir = state
        .keystore
        .as_ref()
        .unwrap()
        .data_dir()
        .join(PAGE_MAP_CACHE_DIR);
    let cache_file = std::fs::read_dir(&cache_dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.extension().is_some_and(|ext| ext == "pagemap"))
        .expect("the successful write left a cache file");
    std::fs::remove_file(&cache_file).unwrap();
    std::fs::create_dir_all(cache_file.join("blocker")).unwrap();
    for (attempt, marker) in [(1, 0xE5), (2, 0xF6)] {
        touch_a_few_pages(&connection, marker);
        let run = state
            .backup_run_inner(
                &params,
                &mut capture_cost,
                engram_store::CaptureCaller::Management,
            )
            .unwrap();
        assert_eq!(run["pageDb"][0]["headMapSource"], json!("staging"), "{run}");
        let failed = cache_status(&state);
        assert_eq!(failed["lastWrite"], json!("failed"), "{failed}");
        assert_eq!(failed["consecutiveFailures"], json!(attempt), "{failed}");
        assert!(
            failed["error"]
                .as_str()
                .is_some_and(|error| error.contains("write cache file")),
            "{failed}"
        );
    }

    drop(connection);
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn a_pagedb_capture_refuses_when_the_head_map_cannot_be_materialised() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let (connection, params) = page_db_fixture(&data_home);
    let (_, head) = capture_and_mark_published(&state, &params);
    // Lose the head's map tip: not in staging, no cache, no cloud.
    let tip = staged_page_map_tip(&state, &head, "page-test/db");
    let kf = state.keystore.as_ref().unwrap();
    std::fs::remove_file(
        kf.data_dir()
            .join("staging")
            .join(hex16(&head.pub_id))
            .join(hex16(&tip.object_id)),
    )
    .unwrap();
    assert_eq!(cached_head_key(&state, "page-test/db"), None);

    touch_a_few_pages(&connection, 0xC3);
    let mut capture_cost = None;
    let (code, message) = state
        .backup_run_inner(
            &params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .expect_err("a lost head map must refuse the capture, not take a silent Base");
    assert_eq!(code, "head_page_map_unavailable", "{message}");
    assert!(message.contains("page_map_chain_broken"), "{message}");
    assert!(message.contains("page-test/db"), "{message}");
    let store = state.store.as_ref().unwrap();
    assert_eq!(
        store.generation(None).unwrap().unwrap().device_seq,
        head.device_seq,
        "a refused capture records no generation"
    );

    drop(connection);
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// The names of the two cache files of one entry.
fn cache_files(entry_id: &str) -> [String; 2] {
    let stem = hex16(
        &blake3::hash(entry_id.as_bytes()).as_bytes()[..16]
            .try_into()
            .unwrap(),
    );
    [format!("{stem}.pagemap"), format!("{stem}.outcome.json")]
}

fn file_names(dir: &std::path::Path) -> std::collections::BTreeSet<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[test]
fn page_map_cache_drops_only_databases_no_backup_and_no_catalog_names() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let full_backup = |entries: &[&str]| {
        for module in ["alpha", "gone", "later"] {
            let _ = std::fs::remove_dir_all(data_home.join(module));
        }
        for entry in entries {
            write_fleet_module(&data_home, entry.split('/').next().unwrap(), entry, 1);
        }
        let run = state
            .backup_run_management(&json!({"captureOnly": true}))
            .unwrap();
        let seq = run["generation"].as_u64().unwrap();
        let store = state.store.as_ref().unwrap();
        store.complete_publication(seq, 0, 0, 1, [1; 16]).unwrap();
        assert!(store.generation(Some(seq)).unwrap().unwrap().full_backup);
    };
    let cache = data_home.join("engram").join(PAGE_MAP_CACHE_DIR);
    std::fs::create_dir_all(&cache).unwrap();
    let foreign = ["notes.pagemap", "0123.outcome.json", "README"].map(String::from);
    let mut expected = std::collections::BTreeSet::from(foreign);
    for entry in ["alpha/db", "gone/db", "later/db"] {
        expected.extend(cache_files(entry));
    }
    for name in &expected {
        std::fs::write(cache.join(name), b"cached").unwrap();
    }
    let pruned = || {
        state.delete_unused_page_maps();
        file_names(&cache)
    };

    full_backup(&["alpha/db", "gone/db"]);
    assert_eq!(pruned(), expected, "one full backup decides nothing");
    full_backup(&["alpha/db"]);
    write_fleet_module(&data_home, "later", "later/db", 1);
    assert_eq!(
        pruned(),
        expected,
        "one of the last two backups has gone/db"
    );
    std::fs::remove_dir_all(data_home.join("later")).unwrap();
    full_backup(&["alpha/db"]);

    // No backup has later/db yet, but its catalog is there.
    write_fleet_module(&data_home, "later", "later/db", 1);
    // An unreadable catalog could name any database.
    write_fleet_descriptor(&data_home, "gone", "{");
    assert_eq!(pruned(), expected, "discovery was incomplete");
    std::fs::remove_dir_all(data_home.join("gone")).unwrap();

    for file in cache_files("gone/db") {
        expected.remove(&file);
    }
    assert_eq!(pruned(), expected);
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}
