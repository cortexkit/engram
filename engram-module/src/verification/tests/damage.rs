use crate::test_support::*;
use crate::*;
use engram_core::staging::{entry_closure, Journal};
use std::collections::BTreeSet;

/// The cloud as the check sees it after it lost some objects.
struct LossyCloud {
    target: cloud::CloudTarget,
    lost: BTreeSet<[u8; 16]>,
}

impl CloudObjectReader for LossyCloud {
    fn read_object(&self, id: &[u8; 16]) -> Result<Option<Vec<u8>>, CloudReadError> {
        if self.lost.contains(id) {
            return Ok(None);
        }
        self.target
            .get_object(id, ObjectReadCaller::ScheduledVerify)
            .map_err(CloudReadError::from)
    }
}

fn objects(journal: &Journal, entry_id: &str) -> BTreeSet<[u8; 16]> {
    entry_closure(&journal.entries[entry_id])
        .map(|reference| reference.object_id)
        .collect()
}

/// A lost object must not be built into every backup from then on, while the
/// data it held is still on this computer.
#[test]
fn the_backup_after_a_failed_check_leaves_the_damage_behind() {
    let _kdf_slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, data_home, state, params)) = fleet_worker_fixture([0xe5; 16]) else {
        return;
    };
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    std::fs::write(data_home.join("alpha/tree/large"), vec![0x5a; 3_000_000]).unwrap();
    write_fleet_module(&data_home, "beta", "beta/tree", 0x22);
    let database = write_fleet_sparse_page_db_module(&data_home, "spending", 60, 60);
    let back_up = || {
        let run = state.backup_run_management(&params).unwrap();
        assert_eq!(run["published"], true);
        (run["generation"].clone(), run_journal(&state, &run))
    };
    let (_, before) = back_up();
    let damaged = ["alpha/tree", "spending/store"];
    let lost: BTreeSet<_> = damaged
        .iter()
        .flat_map(|entry_id| objects(&before, entry_id))
        .collect();
    assert!(lost.is_disjoint(&objects(&before, "beta/tree")));

    let ks = state.enrollment().unwrap();
    let target = state
        .cloud_worker_target(&params, &ks, state.keystore.as_ref())
        .unwrap();
    *state.verify_cloud_override.lock().unwrap() = Some(Arc::new(LossyCloud {
        target,
        lost: lost.clone(),
    }));
    let now = backup_app::now_ms() / 1000;
    let check = state.scheduled_verify_tick(&params, now, true).unwrap();
    assert_eq!(
        check.outcome,
        engram_store::ScheduledVerifyOutcome::Failed,
        "{check:?}"
    );

    let (generation, after) = back_up();
    for entry_id in damaged {
        assert!(
            objects(&after, entry_id).is_disjoint(&lost),
            "{entry_id} was built on a lost object again"
        );
    }
    assert_eq!(
        objects(&after, "beta/tree"),
        objects(&before, "beta/tree"),
        "undamaged data isn't uploaded again"
    );
    let next_day = now + SCHEDULED_VERIFY_INTERVAL_SECS;
    let check = state
        .scheduled_verify_tick(&params, next_day, true)
        .unwrap();
    assert_eq!(
        check.outcome,
        engram_store::ScheduledVerifyOutcome::Ok,
        "{check:?}"
    );

    // Uploaded whole once; the backup after that reuses its pages again.
    let (_, third) = back_up();
    assert!(!objects(&third, "spending/store").is_disjoint(&objects(&after, "spending/store")));

    let target_root = data_home.join("restored");
    let mut restore = params.clone();
    restore["generation"] = generation;
    restore["targetRoot"] = json!(target_root);
    state.restore_run(&restore).unwrap();
    assert_eq!(
        std::fs::read(target_root.join("alpha_tree/large")).unwrap(),
        vec![0x5a; 3_000_000]
    );
    drop(database);
    drop(worker);
}

/// The contents list of a backup is stored in pieces, and a backup uses each
/// piece whose content hasn't changed again. For something that nobody edits, a
/// lost piece would otherwise be named by every backup from then on.
#[test]
fn the_backup_after_a_failed_check_replaces_every_lost_piece_of_the_contents_list() {
    let _kdf_slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, data_home, state, params)) = fleet_worker_fixture([0xe6; 16]) else {
        return;
    };
    for (module, entry_id, byte) in [
        ("alpha", "alpha/tree", 0x11),
        ("beta", "beta/tree", 0x22),
        ("gamma", "gamma/tree", 0x33),
    ] {
        write_fleet_module(&data_home, module, entry_id, byte);
    }
    let store = state.store.as_ref().unwrap();
    // The pieces that hold each entry in the backup just made.
    let back_up = || {
        let run = state.backup_run_management(&params).unwrap();
        assert_eq!(run["published"], true);
        let row = store
            .generation(run["generation"].as_u64())
            .unwrap()
            .unwrap();
        let root = pieced_root_for_row(&state, &row);
        move |entry_id: &str| -> BTreeSet<[u8; 16]> {
            root.entries
                .iter()
                .find(|entry| entry.entry_id == entry_id)
                .unwrap()
                .spans
                .iter()
                .map(|span| root.pieces[span.piece as usize].object_id)
                .collect()
        }
    };
    let before = back_up();
    let lost: BTreeSet<_> = before("alpha/tree")
        .union(&before("gamma/tree"))
        .copied()
        .collect();
    assert_eq!(lost.len(), 2);
    assert!(lost.is_disjoint(&before("beta/tree")));

    let ks = state.enrollment().unwrap();
    let target = state
        .cloud_worker_target(&params, &ks, state.keystore.as_ref())
        .unwrap();
    *state.verify_cloud_override.lock().unwrap() = Some(Arc::new(LossyCloud {
        target,
        lost: lost.clone(),
    }));
    let now = backup_app::now_ms() / 1000;
    let check = state.scheduled_verify_tick(&params, now, true).unwrap();
    assert_eq!(
        check.outcome,
        engram_store::ScheduledVerifyOutcome::Failed,
        "{check:?}"
    );

    let after = back_up();
    for entry_id in ["alpha/tree", "gamma/tree"] {
        assert!(
            after(entry_id).is_disjoint(&lost),
            "{entry_id} is named by a lost piece again"
        );
    }
    assert_eq!(
        after("beta/tree"),
        before("beta/tree"),
        "an undamaged piece is used again"
    );
    let next_day = now + SCHEDULED_VERIFY_INTERVAL_SECS;
    let check = state
        .scheduled_verify_tick(&params, next_day, true)
        .unwrap();
    assert_eq!(
        check.outcome,
        engram_store::ScheduledVerifyOutcome::Ok,
        "{check:?}"
    );
    drop(worker);
}

/// Between finding the damage and noting it, the check asks the cloud whether the
/// whole backup was deleted. A backup that a person starts while that answer is
/// on its way must not be built on the lost data.
#[test]
fn a_backup_started_before_the_damage_is_noted_is_refused() {
    use std::{sync::mpsc, time::Duration};
    const WAIT: Duration = Duration::from_secs(60);
    let _kdf_slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, data_home, state, params)) = fleet_worker_fixture([0xe7; 16]) else {
        return;
    };
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    let run = state.backup_run_management(&params).unwrap();
    assert_eq!(run["published"], true);
    let lost = objects(&run_journal(&state, &run), "alpha/tree");
    let ks = state.enrollment().unwrap();
    let target = state
        .cloud_worker_target(&params, &ks, state.keystore.as_ref())
        .unwrap();
    *state.verify_cloud_override.lock().unwrap() = Some(Arc::new(LossyCloud {
        target,
        lost: lost.clone(),
    }));

    let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
    let (asked, question) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let mut released = Some(released);
    proxy.hold_responses(Box::new(move |request| {
        if !request.path.contains("/state") {
            return None;
        }
        let released = released.take()?;
        let asked = asked.clone();
        Some(Box::new(move || {
            let _ = asked.send(());
            let _ = released.recv_timeout(WAIT);
        }))
    }));
    let mut check_params = params.clone();
    check_params["workerUrl"] = json!(proxy.url());
    let now = backup_app::now_ms() / 1000;
    std::thread::scope(|scope| {
        let check = scope.spawn(|| state.scheduled_verify_tick(&check_params, now, true));
        let waiting = question.recv_timeout(WAIT);
        let backup = state.backup_run_management(&params);
        let _ = release.send(());
        let check = check.join().unwrap().unwrap();
        waiting.expect("the check asks whether the backup was deleted");
        assert_eq!(
            check.outcome,
            engram_store::ScheduledVerifyOutcome::Failed,
            "{check:?}"
        );
        assert_eq!(backup.unwrap_err().0, "busy");
    });

    let run = state.backup_run_management(&params).unwrap();
    assert_eq!(run["published"], true);
    assert!(objects(&run_journal(&state, &run), "alpha/tree").is_disjoint(&lost));
    drop(worker);
}

/// One check can meet both. Data that only couldn't be read is still in the
/// cloud, and uploading it again would cost the person hours on a slow line.
#[test]
fn only_the_damaged_objects_of_a_failed_check_are_uploaded_again() {
    let _kdf_slot = kdf();
    let (data_home, state) = fleet_backup_test_fixture();
    let failure = |object: u8, kind| json!({"object": hex16(&[object; 16]), "kind": kind});
    state.back_up_damaged_objects_again(&[
        failure(1, "cloud_read_error"),
        failure(2, "integrity"),
        failure(3, "local_read_error"),
    ]);
    let store = state.store.as_ref().unwrap();
    assert_eq!(store.publication_replan_exclusions().unwrap(), [[2; 16]]);
    drop(state);
    std::fs::remove_dir_all(data_home).unwrap();
}

/// What the check noted must outlive every upload that comes before the module
/// with the damage is read again. `between` makes such uploads.
fn damage_is_left_behind_after(
    marker: u8,
    before_check: impl FnOnce(&EngramState, &serde_json::Value),
    between: impl FnOnce(&Arc<EngramState>, &serde_json::Value, &std::path::Path),
) {
    let _kdf_slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, data_home, state, params)) = fleet_worker_fixture([marker; 16]) else {
        return;
    };
    let state = Arc::new(state);
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    std::fs::write(data_home.join("alpha/tree/large"), vec![0x5a; 3_000_000]).unwrap();
    let root = repos::tests::unlinked_dir(&data_home).join("project");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("note"), b"project").unwrap();
    register_test_roots(&state, vec![root]);
    let back_up = || {
        let run = state.backup_run_management(&params).unwrap();
        assert_eq!(run["published"], true);
        run_journal(&state, &run)
    };
    let lost = objects(&back_up(), "alpha/tree");
    before_check(&state, &params);

    let ks = state.enrollment().unwrap();
    let target = state
        .cloud_worker_target(&params, &ks, state.keystore.as_ref())
        .unwrap();
    *state.verify_cloud_override.lock().unwrap() = Some(Arc::new(LossyCloud {
        target,
        lost: lost.clone(),
    }));
    let now = backup_app::now_ms() / 1000;
    let check = state.scheduled_verify_tick(&params, now, true).unwrap();
    assert_eq!(
        check.outcome,
        engram_store::ScheduledVerifyOutcome::Failed,
        "{check:?}"
    );

    between(&state, &params, &data_home);
    assert!(
        objects(&back_up(), "alpha/tree").is_disjoint(&lost),
        "the next backup was built on lost objects"
    );
    drop(worker);
}

#[test]
fn a_project_backup_keeps_what_the_check_found() {
    damage_is_left_behind_after(
        0xd2,
        |_, _| {},
        |state, _, _| {
            let request = json!({"projectId": "project", "requestKey": "one"});
            tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(crate::capture::project::handle(state, request))
                .unwrap();
        },
    );
}

#[test]
fn uploading_a_waiting_backup_keeps_what_the_check_found() {
    damage_is_left_behind_after(
        0xd3,
        |state, params| {
            let mut params = params.clone();
            params["captureOnly"] = json!(true);
            state.backup_run_management(&params).unwrap();
        },
        |state, params, _| {
            assert_eq!(state.backup_publish(params).unwrap()["published"], true);
        },
    );
}

/// The backup carries the module's earlier copy, lost objects included.
#[test]
fn a_backup_that_cannot_read_the_catalog_keeps_what_the_check_found() {
    damage_is_left_behind_after(
        0xd4,
        |_, _| {},
        |state, params, data_home| {
            let catalog = data_home.join("alpha/engram-catalog.json");
            let good = std::fs::read(&catalog).unwrap();
            std::fs::write(&catalog, "{").unwrap();
            let run = state.backup_run_management(params).unwrap();
            assert_eq!(run["published"], true);
            std::fs::write(&catalog, good).unwrap();
        },
    );
}
