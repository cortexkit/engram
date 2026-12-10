use crate::test_support::*;
use crate::*;

/// Pins the backup.status fields an operator or dashboard reads to judge
/// whether backups are healthy, including the descriptor rejection record
/// that replaced the old whole-capture refusal alarm.
#[tokio::test]
async fn backup_status_wire_pins_health_fields_and_descriptor_rejection() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let module_dir = data_home.join("prefrontal-core");
    std::fs::create_dir_all(&module_dir).unwrap();
    let database = module_dir.join("store.db");
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
            .execute_batch(
                "CREATE TABLE activation_state (id INTEGER PRIMARY KEY, ready INTEGER NOT NULL);\n                 INSERT INTO activation_state (ready) VALUES (1);",
            )
            .unwrap();
    drop(connection);
    write_fleet_descriptor(
        &data_home,
        "prefrontal-core",
        r#"{"schema_version":1,"module_id":"prefrontal-core","entries":[
                {"entry_id":"prefrontal-core/store","class":"portable","mechanism":"page-db","path":"store.db","writer_interaction":"read-transaction-live"}
            ]}"#,
    );

    let store = state.store.as_ref().expect("fixture store");
    let generation = store
        .record_generation_full(
            store.reserve_generation().unwrap(),
            [0x11; 16],
            [0x22; 32],
            [0x33; 16],
            0,
            engram_store::ChunkPolicy::ContentDefined,
            1,
            0,
            &[],
            None,
        )
        .unwrap();
    store
        .complete_publication(generation, 0, 0, 1, [0x44; 16])
        .unwrap();
    store
        .record_capture_attempt_with_cost(
            None,
            None,
            None,
            None,
            engram_store::CaptureCaller::Scheduler,
        )
        .expect("record a successful capture attempt");

    let state = Arc::new(state);
    let healthy = backup_status_wire_reply(&state, 1).await;
    let object_reads = &healthy["result"]["objectReads"];
    for caller in [
        "writer_head",
        "writer_publish_recheck",
        "scheduled_verify",
        "session_admin",
    ] {
        for counter in ["getAttempts", "cacheHits", "bytes"] {
            assert!(
                object_reads[caller][counter].is_u64(),
                "{caller}.{counter} is missing: {object_reads}"
            );
        }
    }
    let mut errors = Vec::new();
    if !healthy
        .pointer("/result/lastGeneration")
        .is_some_and(serde_json::Value::is_object)
    {
        wire_contract_failure(
            &mut errors,
            "lastGeneration",
            "cannot find the published generation it gates on",
        );
    }
    let captured_unix = healthy
        .pointer("/result/lastGeneration/capturedUnix")
        .and_then(serde_json::Value::as_u64);
    if captured_unix.is_none() {
        wire_contract_failure(
            &mut errors,
            "lastGeneration.capturedUnix",
            "cannot read the integer capture timestamp it multiplies by 1000",
        );
    }
    if let Some(captured_unix) = captured_unix {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        if captured_unix > now_unix.saturating_add(5) || now_unix.saturating_sub(captured_unix) > 60
        {
            wire_contract_failure(
                    &mut errors,
                    "lastGeneration.capturedUnix (seconds)",
                    "would multiply a millisecond value by 1000 and reject a recent backup as outside its max age",
                );
        }
    }
    if healthy
        .pointer("/result/lastGeneration/published")
        .and_then(serde_json::Value::as_bool)
        != Some(true)
    {
        wire_contract_failure(
            &mut errors,
            "lastGeneration.published",
            "cannot prove the generation reached durable publication",
        );
    }
    if !healthy
        .pointer("/result/captureAttempt")
        .is_some_and(serde_json::Value::is_object)
    {
        wire_contract_failure(
            &mut errors,
            "captureAttempt",
            "cannot inspect the latest capture outcome",
        );
    }
    if healthy
        .pointer("/result/captureAttempt/class")
        .and_then(serde_json::Value::as_str)
        != Some("ok")
    {
        wire_contract_failure(
            &mut errors,
            "captureAttempt.class",
            "cannot recognize a successful capture attempt",
        );
    }
    if healthy
        .pointer("/result/captureAttempt/consecutiveFailures")
        .and_then(serde_json::Value::as_u64)
        != Some(0)
    {
        wire_contract_failure(
            &mut errors,
            "captureAttempt.consecutiveFailures",
            "cannot distinguish a clean attempt from a failure streak",
        );
    }
    if healthy.pointer("/result/descriptorRejection") != Some(&serde_json::Value::Null) {
        wire_contract_failure(
            &mut errors,
            "descriptorRejection (null when no descriptor was ever rejected)",
            "would report a module as uncaptured on a fleet whose descriptors all parse",
        );
    }
    if healthy.pointer("/result/captureRefusal").is_some() {
        wire_contract_failure(
            &mut errors,
            "captureRefusal (removed)",
            "would read a field no capture path writes any more",
        );
    }
    if healthy
        .pointer("/result/staleness")
        .and_then(serde_json::Value::as_str)
        != Some("fresh")
    {
        wire_contract_failure(
            &mut errors,
            "staleness",
            "cannot recognize that the published generation is fresh",
        );
    }
    if !healthy
        .pointer("/result/fleet")
        .is_some_and(serde_json::Value::is_array)
    {
        wire_contract_failure(
            &mut errors,
            "fleet",
            "cannot find the enrolled module inventory",
        );
    }
    if fleet_module(&healthy, "prefrontal-core")
        .and_then(|module| module.get("entries"))
        .and_then(serde_json::Value::as_u64)
        != Some(1)
    {
        wire_contract_failure(
            &mut errors,
            "fleet[].entries (integer count)",
            "cannot read the module's declared-entry count",
        );
    }
    if fleet_module(&healthy, "prefrontal-core")
        .and_then(|module| module.get("capturable"))
        .and_then(serde_json::Value::as_u64)
        != Some(1)
    {
        wire_contract_failure(
            &mut errors,
            "fleet[].capturable (integer count)",
            "cannot read how many declared entries are capturable",
        );
    }
    if !fleet_module(&healthy, "prefrontal-core")
        .and_then(|module| module.get("plannedEntries"))
        .is_some_and(serde_json::Value::is_array)
    {
        wire_contract_failure(
            &mut errors,
            "fleet[].plannedEntries",
            "cannot find the entry-level capture plan",
        );
    }
    if planned_entry(&healthy, "prefrontal-core", "prefrontal-core/store")
        .and_then(|entry| entry.get("capturable"))
        .and_then(serde_json::Value::as_bool)
        != Some(true)
    {
        wire_contract_failure(
            &mut errors,
            "fleet[].plannedEntries[].capturable (boolean)",
            "would confuse the entry-level gate with the module's numeric capturable count",
        );
    }
    if planned_entry(&healthy, "prefrontal-core", "prefrontal-core/store")
        .and_then(|entry| entry.get("empty"))
        .and_then(serde_json::Value::as_bool)
        != Some(false)
    {
        wire_contract_failure(
            &mut errors,
            "fleet[].plannedEntries[].empty (boolean)",
            "cannot prove the capturable store contains data",
        );
    }

    // The record a capture writes when it meets a rejected descriptor.
    // The capture path itself is exercised end to end by the real-daemon
    // carry-forward test; this pins the status shape it produces.
    let store = state.store.as_ref().expect("fixture store");
    store
        .record_descriptor_rejection(&[(
            "rejected-module".into(),
            "descriptor rejected: Malformed(\"EOF\")".into(),
        )])
        .unwrap();
    store
        .mark_descriptor_rejection_generation(generation)
        .unwrap();
    let rejected = backup_status_wire_reply(&state, 2).await;
    let rejection = rejected.pointer("/result/descriptorRejection");
    if rejection.and_then(|value| value.get("state")) != Some(&json!("active")) {
        wire_contract_failure(
            &mut errors,
            "descriptorRejection.state (\"active\" while carried)",
            "would read a module that is not being captured as healthy",
        );
    }
    if rejection.and_then(|value| value.pointer("/modules/0/module"))
        != Some(&json!("rejected-module"))
        || rejection
            .and_then(|value| value.pointer("/modules/0/reason"))
            .and_then(serde_json::Value::as_str)
            .is_none_or(|reason| !reason.contains("Malformed"))
    {
        wire_contract_failure(
            &mut errors,
            "descriptorRejection.modules[].{module,reason}",
            "cannot name the rejected module or why it was rejected",
        );
    }
    if rejection.and_then(|value| value.get("lastRejectedGeneration")) != Some(&json!(generation)) {
        wire_contract_failure(
            &mut errors,
            "descriptorRejection.lastRejectedGeneration",
            "cannot tell which generation carried the rejected module",
        );
    }

    assert!(
        errors.is_empty(),
        "backup.status contract violations:\n{}",
        errors.join("\n")
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn backup_status_rolls_up_broca_log_stream_as_uncapturable_and_keeps_plan_detail() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_descriptor(
        &data_home,
        "broca",
        r#"{"schema_version":1,"module_id":"broca","entries":[
                {"entry_id":"broca/wal","class":"portable","mechanism":"log-stream",
                 "path":"wal","cursor_authority":"seq"}
            ]}"#,
    );

    let status = state.status(&json!({}));
    assert_eq!(status["uncapturableEntries"], json!(1));
    assert_eq!(status["invalidDescriptors"], json!(0));
    let broca = status["fleet"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["module"] == "broca")
        .unwrap();
    assert_eq!(broca["entries"], json!(1));
    assert_eq!(broca["capturable"], json!(0));
    assert_eq!(
        broca["plannedEntries"],
        json!([{
            "entryId": "broca/wal",
            "mechanism": "LogStream",
            "capturable": false,
            // A LogStream names no single file, so emptiness is unmeasurable
            // rather than false. This asserts the WHOLE entry object, which
            // is what made a new field show up here as a failure instead of
            // passing unnoticed.
            "empty": serde_json::Value::Null,
        }])
    );

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn backup_status_surfaces_page_map_status_and_generation_closure() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let source = data_home.join("page-source");
    std::fs::create_dir_all(&source).unwrap();
    let database = source.join("state.db");
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL;
                 CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
        )
        .unwrap();
    let transaction = connection.unchecked_transaction().unwrap();
    for id in 0..1_000u32 {
        transaction
            .execute("INSERT INTO t (v) VALUES (?1)", [vec![id as u8; 512]])
            .unwrap();
    }
    transaction.commit().unwrap();
    connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();

    let descriptor = data_home.join("page-catalog.json");
    std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"page-test","entries":[
                {"entry_id":"page-test/db","class":"portable","mechanism":"page-db","path":"state.db","writer_interaction":"read-transaction-live"}
            ]}"#,
        )
        .unwrap();
    let mut capture_cost = None;
    let run = state
        .backup_run_inner(
            &json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }),
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    assert_eq!(run["pageDb"][0]["entry"], json!("page-test/db"));
    assert!(run["pageDb"][0]["pageCount"].as_u64().unwrap() > 0);
    // A first capture with no published head is a Base at map seq 0 and
    // writes every page into fresh slabs; nothing can be reused yet.
    assert_eq!(run["pageDb"][0]["mapSeq"], json!(0));
    assert_eq!(run["pageDb"][0]["isBase"], json!(true));
    assert!(run["pageDb"][0]["slabsWritten"].as_u64().unwrap() > 0);
    assert_eq!(run["pageDb"][0]["slabsReused"], json!(0));

    let status = state.status(&json!({}));
    assert_eq!(status["pageDbFragmentation"]["state"], json!("observed"));
    let observed = &status["pageDbFragmentation"]["entries"][0];
    assert_eq!(observed["entryId"], json!("page-test/db"));
    assert_eq!(observed["pageCount"], run["pageDb"][0]["pageCount"]);
    assert_eq!(observed["mapSeq"], run["pageDb"][0]["mapSeq"]);
    assert_eq!(observed["isBase"], run["pageDb"][0]["isBase"]);
    assert_eq!(observed["slabsWritten"], run["pageDb"][0]["slabsWritten"]);

    // The generation closure surface renders one measured generation's
    // object count against the admission limit and an unknown horizon (a
    // rate needs two samples).
    let closure = &status["generationClosure"];
    assert_eq!(
        closure["limit"],
        json!(engram_core::staging::GENERATION_CLOSURE_LIMIT)
    );
    assert!(closure["used"].as_u64().unwrap() > 0);
    assert_eq!(closure["horizon"], json!("unknown"));
    assert_eq!(closure["topConsumers"][0]["entryId"], json!("page-test/db"));

    drop(connection);
    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
fn backup_status_rolls_up_rejected_descriptor_module_id_mismatches() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_descriptor(
        &data_home,
        "llm-runner-state",
        r#"{"schema_version":1,"module_id":"broca","entries":[]}"#,
    );

    let status = state.status(&json!({}));
    assert_eq!(status["uncapturableEntries"], json!(0));
    assert_eq!(status["invalidDescriptors"], json!(1));
    let invalid = status["fleet"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["module"] == "llm-runner-state")
        .unwrap();
    assert_eq!(invalid["status"], json!("invalid"));
    assert!(invalid["error"]
        .as_str()
        .unwrap()
        .contains("descriptor module_id 'broca' does not match directory 'llm-runner-state'"));

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

/// A skipped copy is not a clean fleet, and a reader must be able to tell
/// the two apart. Both arms run against the same fixture: the status read
/// BEFORE the copy exists is the control, and without it a surface that
/// always listed something would pass the second half.
#[test]
fn backup_status_names_the_skipped_descriptor_copy_and_why_it_was_safe() {
    let _kdf_slot = crate::test_support::kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "claustrum", "claustrum/state", 0x11);

    let clean = state.status(&json!({}));
    assert_eq!(clean["invalidDescriptors"], json!(0));
    assert_eq!(
        clean["skippedDescriptorCopies"],
        json!([]),
        "nothing was wrong, so nothing is listed"
    );

    write_fleet_descriptor(
        &data_home,
        "claustrum-premigration-20260919-185240",
        r#"{"schema_version":1,"module_id":"claustrum","entries":[]}"#,
    );

    let status = state.status(&json!({}));
    assert_eq!(
        status["invalidDescriptors"],
        json!(0),
        "a skipped copy refuses nothing, so it must not read as a blocked capture"
    );
    let copies = status["skippedDescriptorCopies"].as_array().unwrap();
    assert_eq!(copies.len(), 1, "{status}");
    assert_eq!(
        copies[0]["directory"],
        json!("claustrum-premigration-20260919-185240")
    );
    assert_eq!(copies[0]["claimedModule"], json!("claustrum"));
    let reason = copies[0]["reason"].as_str().unwrap();
    assert!(
        reason.contains("does not match directory") && reason.contains("separately enrolled"),
        "the reason must carry both what was wrong and why skipping was safe: {reason}"
    );
    let row = status["fleet"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["module"] == json!("claustrum-premigration-20260919-185240"))
        .unwrap_or_else(|| panic!("the copy keeps a fleet row: {status}"));
    assert_eq!(row["status"], json!("skipped_copy"));
    assert_eq!(row["claimedModule"], json!("claustrum"));

    drop(state);
    let _ = std::fs::remove_dir_all(data_home);
}

#[test]
#[cfg(unix)]
fn capture_preserves_all_skip_causes_for_same_entry() {
    let (path, state, source, descriptor) = backup_test_fixture();
    assert!(std::process::Command::new("mkfifo")
        .arg(source.join("tree/pipe"))
        .status()
        .unwrap()
        .success());
    std::fs::write(source.join("tree/bad\\name"), b"data").unwrap();
    state
        .backup_run_management(
            &json!({ "descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true }),
        )
        .unwrap();
    let generation = state
        .store
        .as_ref()
        .unwrap()
        .generation(None)
        .unwrap()
        .unwrap();
    let skips = generation.capture_skips.unwrap();
    assert_eq!(skips.len(), 2);
    assert!(skips.iter().all(|skip| skip.entry_id == "configs/tree"));
    assert!(skips
        .iter()
        .any(|skip| skip.cause
            == engram_store::GenerationCaptureSkipCause::NonRegularFilesystemEntry));
    assert!(skips.iter().any(
        |skip| skip.cause == engram_store::GenerationCaptureSkipCause::UnrepresentableItemPath
    ));
    let status = state.status(&json!({}));
    assert_eq!(status["lastGeneration"]["skippedEntries"], json!(1));
    assert_eq!(
        status["lastGeneration"]["skips"].as_array().unwrap().len(),
        2
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn clean_capture_reports_measured_zero_skips() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    state
        .backup_run_management(&json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }))
        .expect("clean capture");

    let generation = state
        .store
        .as_ref()
        .unwrap()
        .generation(None)
        .unwrap()
        .unwrap();
    assert_eq!(generation.capture_skips, Some(vec![]));
    let status = state.status(&json!({}));
    assert_eq!(status["lastGeneration"]["skippedEntries"], json!(0));
    assert_eq!(status["lastGeneration"]["skips"], json!([]));

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn capture_status_and_health_report_authenticated_journal_sizes() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, source, descriptor) = backup_test_fixture();
    state
        .backup_run_management(&json!({
            "descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true,
        }))
        .expect("capture for journal measurement");
    let row = state
        .store
        .as_ref()
        .unwrap()
        .generation(None)
        .unwrap()
        .unwrap();
    let ks = state.enrollment_checked().unwrap().unwrap();
    let (_, sizes) = state.resume_generation_journal(&row, &ks).unwrap();
    assert!(sizes.plaintext_bytes > 0 && sizes.sealed_bytes > 0);
    let status = state.status(&json!({}));
    assert_eq!(
        status["lastJournal"]["plaintextBytes"],
        json!(sizes.plaintext_bytes)
    );
    assert_eq!(
        status["lastJournal"]["sealedBytes"],
        json!(sizes.sealed_bytes)
    );
    assert_eq!(status["lastJournal"]["state"], json!("observed"));
    assert_eq!(
        state.health_report().2["lastJournal"],
        status["lastJournal"]
    );
    // A fresh cache recovers the measurement from disk, as startup does.
    state.health_cache.write().unwrap().last_journal = None;
    state.refresh_health_cache();
    assert_eq!(
        state.health_report().2["lastJournal"],
        status["lastJournal"]
    );
    std::fs::remove_file(
        state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .join(hex16(&row.pub_id))
            .join("journal.bin"),
    )
    .unwrap();
    let missing = state.status(&json!({}));
    assert_eq!(missing["lastJournal"]["state"], json!("unknown"));
    assert_eq!(missing["lastJournal"]["plaintextBytes"], json!(null));
    assert!(missing["lastJournal"]["error"].is_string());
    assert_eq!(
        state.health_report().2["lastJournal"],
        status["lastJournal"]
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}
