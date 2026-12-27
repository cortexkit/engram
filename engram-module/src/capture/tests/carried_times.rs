//! A backup says how old the data is that it took over from an earlier one.

use crate::test_support::*;
use crate::*;
use serde_json::Value;
use std::collections::BTreeMap;

fn capture(state: &EngramState) -> (u64, BTreeMap<String, u64>) {
    let run = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    let generation = run["generation"].as_u64().unwrap();
    (generation, read_times(state, Some(generation)))
}

#[test]
fn an_entry_that_is_taken_over_twice_keeps_the_time_at_which_it_was_read() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    write_fleet_module(&data_home, "notes", "notes/tree", 0x22);
    let (_, first) = capture(&state);
    assert_eq!(first["alpha/tree"], first["notes/tree"], "one backup");

    write_fleet_descriptor(&data_home, "notes", "{");
    let mut before = first["alpha/tree"];
    for _ in 0..2 {
        let (_, times) = capture(&state);
        assert_eq!(times["notes/tree"], first["notes/tree"]);
        assert!(
            times["alpha/tree"] > before,
            "it was read again, although every byte was backed up before"
        );
        before = times["alpha/tree"];
    }

    write_fleet_module(&data_home, "notes", "notes/tree", 0x22);
    let (_, times) = capture(&state);
    assert_eq!(times["notes/tree"], times["alpha/tree"]);
    assert!(times["notes/tree"] > before);
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

/// Data that can't be read is found at two moments: while the backup is planned,
/// and while it reads the module.
#[test]
fn a_database_that_cannot_be_read_keeps_the_time_of_its_last_copy() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    super::set_aside::write_whole_db_module(&data_home, "approvals");
    let connection = write_fleet_sparse_page_db_module(&data_home, "spending", 20, 20);
    let (_, first) = capture(&state);
    drop(connection);
    super::set_aside::lose_the_log(&data_home.join("spending/store.db"));
    super::set_aside::damage(&data_home.join("approvals/store.db"));

    let (_, times) = capture(&state);

    for entry in ["approvals/store", "spending/store"] {
        assert_eq!(times[entry], first[entry], "{entry}");
    }
    assert!(times["alpha/tree"] > first["alpha/tree"]);
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

/// Without the signed contents list of the earlier backup, its capture time in
/// the database still tells that the copy is older than the new backup.
#[test]
fn an_unreadable_contents_list_leaves_the_time_of_the_earlier_backup() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    for (module, byte) in [("alpha", 0x11), ("notes", 0x22), ("plans", 0x33)] {
        write_fleet_module(&data_home, module, &format!("{module}/tree"), byte);
    }
    let (generation, _) = capture(&state);
    let store = state.store.as_ref().unwrap();
    let row = store.generation(Some(generation)).unwrap().unwrap();
    let manifest = staging_dir_of(&state, &row).join(hex16(&row.manifest_object_id));
    std::fs::remove_file(manifest).unwrap();
    for module in ["notes", "plans"] {
        write_fleet_descriptor(&data_home, module, "{");
    }

    let mut times = BTreeMap::new();
    let log = captured_log(|| times = capture(&state).1);

    for entry in ["notes/tree", "plans/tree"] {
        assert_eq!(times[entry], row.created_at * 1_000_000, "{entry}");
    }
    assert!(times["alpha/tree"] >= times["notes/tree"]);
    let said = log
        .iter()
        .filter(|line| line.contains("the age of data taken over from the previous backup"));
    assert_eq!(said.count(), 1, "{log:?}");
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

#[test]
fn the_answers_name_the_age_of_what_was_taken_over() {
    let _kdf_slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, data_home, state, params)) = fleet_worker_fixture([0xe4; 16]) else {
        return;
    };
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    write_fleet_module(&data_home, "notes", "notes/tree", 0x22);
    let back_up = || {
        let run = state.backup_run_management(&params).unwrap();
        assert_eq!(run["published"], true, "{run}");
        run["generation"].as_u64().unwrap()
    };
    let with = |extra: Value| {
        let mut params = params.clone();
        for (name, value) in extra.as_object().unwrap() {
            params[name] = value.clone();
        }
        params
    };
    let listed = |generation: u64| -> BTreeMap<String, Option<u64>> {
        let page = state
            .backup_browse(&with(json!({"generation": generation})))
            .unwrap();
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                (
                    item["entry"].as_str().unwrap().to_owned(),
                    item.get("readAtMs").map(|at| at.as_u64().unwrap()),
                )
            })
            .collect()
    };
    let first = back_up();
    let read_at = read_times(&state, Some(first))["notes/tree"] / 1_000;
    write_fleet_descriptor(&data_home, "notes", "{");
    let second = back_up();

    let expected = |notes: Option<u64>| {
        BTreeMap::from([
            ("alpha/tree".to_string(), None),
            ("notes/tree".to_string(), notes),
        ])
    };
    assert_eq!(listed(first), expected(None));
    assert_eq!(listed(second), expected(Some(read_at)));

    let target = data_home.join("restored");
    let restore = |extra: Value| {
        let mut request = with(json!({"generation": second, "targetRoot": target}));
        for (name, value) in extra.as_object().unwrap() {
            request[name] = value.clone();
        }
        state.restore_run(&request).unwrap()
    };
    let older = json!({"notes/tree": read_at});
    assert_eq!(restore(json!({"dryRun": true}))["readAtMs"], older);
    let fresh = restore(json!({"paths": ["alpha/tree"]}));
    assert!(fresh.get("readAtMs").is_none(), "{fresh}");
    // The only entry of this restore is still older than the backup.
    let taken_over = restore(json!({"paths": ["notes/tree/data.bin"]}));
    assert_eq!(taken_over["readAtMs"], older);
    release_store_device_leases(&state);
    drop(state);
    wait_for_store_closed(&data_home.join("engram"));
    drop(worker);
    std::fs::remove_dir_all(data_home).unwrap();
}
