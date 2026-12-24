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
