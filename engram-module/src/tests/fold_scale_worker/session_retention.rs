use super::*;
use engram_core::{commit::DecodedSessionCommit, session_index::RunningSha256};
use engram_worker_harness::{HarnessBindings, WorkerHarness};
use serde_json::Value;

const RECORD: usize = 40;
const STREAM: &str = "s";

struct SmallFolds;
impl SmallFolds {
    fn new() -> Self {
        WRITER_FOLD_LIMITS.with(|limits| {
            limits.set(Some(FoldLimits {
                tail_byte_budget: 64,
                fanout: 3,
                slots: 128,
            }))
        });
        Self
    }
}
impl Drop for SmallFolds {
    fn drop(&mut self) {
        WRITER_FOLD_LIMITS.with(|limits| limits.set(None));
    }
}

fn fixture(id: [u8; 16]) -> Option<SessionFixFixture> {
    let fixture = session_fix_worker_with_bindings(
        id,
        HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    )?;
    session_fix_acquire(&fixture.2, &fixture.3, id);
    session_fix_pub(&fixture.2, id, engram_store::LeasePubOk::Ok);
    Some(fixture)
}

fn payload() -> Vec<u8> {
    (0..16 * RECORD)
        .map(|at| ((at * 7 + at / RECORD * 13) % 251) as u8)
        .collect()
}

fn history(state: &EngramState, target: &cloud::CloudTarget, id: [u8; 16]) {
    let ks = state.enrollment().unwrap();
    for record in payload().chunks(RECORD) {
        append(state, id, STREAM, record.to_vec());
        state
            .drive_session_writer_once(target, &ks, id, true)
            .unwrap();
    }
    assert_eq!(
        head(target, &ks, id).streams[0].end,
        (16 * RECORD) as u64,
        "ordinary daemon folds must publish the complete history"
    );
}

fn head(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    id: [u8; 16],
) -> engram_core::commit::SessionCommitV2 {
    let (_, token) = read_current_session_token(target, ks, id, crate::ObjectReadCaller::Other).unwrap().unwrap();
    let decoded = session::state::read_authenticated_commit(
        target,
        ks,
        token.body.folded_commit.as_ref().unwrap(),
        None, crate::ObjectReadCaller::Other,
    )
    .unwrap();
    let DecodedSessionCommit::V2(signed) = decoded else {
        panic!("plane three must publish ESC2")
    };
    signed.body
}

fn closed_slabs(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    id: [u8; 16],
) -> (usize, Vec<[u8; 16]>) {
    let commit = head(target, ks, id);
    let mut leaves = 0;
    let mut slabs = Vec::new();
    for reference in commit
        .history
        .closed_super_indexes
        .iter()
        .chain(commit.history.open_super_index.iter())
    {
        let index = session::state::read_index(target, ks, reference, Level::Super, crate::ObjectReadCaller::Other).unwrap();
        for entry in index.entries {
            let leaf = session::state::read_index(target, ks, &entry.obj, Level::Leaf, crate::ObjectReadCaller::Other).unwrap();
            if leaf.entries.iter().any(|entry| entry.kind == Kind::Slab) {
                leaves += 1;
            }
            slabs.extend(
                leaf.entries
                    .into_iter()
                    .filter(|entry| entry.kind == Kind::Slab)
                    .map(|entry| entry.obj.object_id),
            );
        }
    }
    if let Some(reference) = &commit.history.open_leaf {
        let leaf = session::state::read_index(target, ks, reference, Level::Leaf, crate::ObjectReadCaller::Other).unwrap();
        slabs.extend(
            leaf.entries
                .into_iter()
                .filter(|entry| entry.kind == Kind::Slab)
                .map(|entry| entry.obj.object_id),
        );
    }
    slabs.extend(commit.history.open_slab.iter().map(|slab| slab.object_id));
    (leaves, slabs)
}

fn request_trim(state: &EngramState, id: [u8; 16]) -> u64 {
    let floor = (8 * RECORD) as u64;
    let store = state.store.as_ref().unwrap();
    store
        .declare_session_checkpoint(id, STREAM, floor, (16 * RECORD) as u64, 3)
        .unwrap();
    store.request_session_trim(id, STREAM, floor, 3).unwrap();
    floor
}

fn drive(state: &EngramState, target: &cloud::CloudTarget, id: [u8; 16]) {
    state
        .drive_session_writer_once(target, &state.enrollment().unwrap(), id, false)
        .unwrap();
}

fn finish(state: &EngramState, target: &cloud::CloudTarget, id: [u8; 16]) {
    for _ in 0..16 {
        drive(state, target, id);
        if state
            .store
            .as_ref()
            .unwrap()
            .compaction_cursor(id)
            .unwrap()
            .is_none()
        {
            return;
        }
    }
    panic!("compaction sweep must finish");
}

fn cloud_rows(
    worker: &WorkerHarness,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    id: [u8; 16],
    objects: &[[u8; 16]],
) -> Value {
    let (db, _) =
        engram_worker_harness::open_account_do(worker.persist_dir(), ks.account_id).unwrap();
    let closure = stored_closure(&db, id);
    let open: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM v3_claim_batches WHERE domain=1 AND owner=?1 AND state IN (0,2)",
            [id.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    json!({"closure":closure, "openClaims":open, "objects": objects.iter().map(|object| json!({"object_id":object,"protected":closure.contains(object),"present":target.get_object(object, crate::ObjectReadCaller::Other).unwrap().is_some()})).collect::<Vec<_>>()})
}

#[test]
fn session_trim_sweep_releases_only_superseded_cloud_roots_real_worker() {
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _limits = SmallFolds::new();
    let id = [0xf5; 16];
    let Some((worker, path, state, target, _params)) = fixture(id) else {
        return;
    };
    history(&state, &target, id);
    let ks = state.enrollment().unwrap();
    let (leaves, slabs) = closed_slabs(&target, &ks, id);
    assert!(
        leaves >= 5,
        "ordinary daemon folds must close at least five record leaves, got {leaves}"
    );
    let before = cloud_rows(&worker, &target, &ks, id, &slabs);
    assert!(
        !before["closure"].as_array().unwrap().is_empty(),
        "cloud roots must exist before trimming"
    );
    assert!(
        before["objects"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["protected"] == true),
        "every history slab starts protected in the Worker"
    );
    let floor = request_trim(&state, id);
    drive(&state, &target, id);
    assert!(
        state
            .store
            .as_ref()
            .unwrap()
            .compaction_cursor(id)
            .unwrap()
            .is_some(),
        "five leaves require a bounded multi-step sweep"
    );
    finish(&state, &target, id);
    assert_eq!(head(&target, &ks, id).streams[0].floor, floor);
    let (_, token) = read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
        .unwrap()
        .unwrap();
    settle_now(&state, &target, &ks, id, token.body.token_seq);
    drive(&state, &target, id);
    let (_, retained) = closed_slabs(&target, &ks, id);
    let after = cloud_rows(&worker, &target, &ks, id, &slabs);
    let dropped: Vec<_> = after["objects"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| !retained.iter().any(|id| json!(id) == row["object_id"]))
        .collect();
    assert!(
        !dropped.is_empty(),
        "sweep must supersede real slabs: {after}"
    );
    assert_eq!(
        after["openClaims"], 0,
        "CAS must leave no provisional claim contributor"
    );
    for row in dropped {
        assert_eq!(
            row["protected"], false,
            "superseded slabs leave the committed closure"
        );
        assert_eq!(
            row["present"], true,
            "superseded bytes remain readable before the sweep grace"
        );
    }
    let kept = cloud_rows(&worker, &target, &ks, id, &retained);
    assert!(
        !retained.is_empty(),
        "retained history and open slab must remain"
    );
    assert!(
        kept["objects"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["protected"] == true && row["present"] == true),
        "retained slabs stay protected: {kept}"
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn session_trim_takeover_imports_floor_and_finishes_sweep_real_worker() {
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _limits = SmallFolds::new();
    let id = [0xf6; 16];
    let Some((worker, path, state, target, params)) = fixture(id) else {
        return;
    };
    let other_ks = second_device(&worker, &state);
    history(&state, &target, id);
    let floor = request_trim(&state, id);
    drive(&state, &target, id);
    assert!(
        state
            .store
            .as_ref()
            .unwrap()
            .compaction_cursor(id)
            .unwrap()
            .is_some(),
        "takeover must interrupt an unfinished sweep"
    );
    let (other_path, other) = ceremony_test_state();
    other
        .keystore
        .as_ref()
        .unwrap()
        .store_recovered(&other_ks)
        .unwrap();
    other.session_register(&params).unwrap();
    let other_target = cloud::CloudTarget::new(worker.base_url(), target.jwt.clone(), None);
    other_target.ensure_worker_token(&other_ks).unwrap();
    let mut take = params.clone();
    take["confirm"] = json!(true);
    assert_eq!(
        other.session_force_take(&take).unwrap()["leaseState"],
        "active"
    );
    let mirror = other
        .store
        .as_ref()
        .unwrap()
        .session_confirmed_state(id)
        .unwrap()
        .unwrap();
    let stream = mirror
        .streams
        .iter()
        .find(|stream| stream.label == STREAM)
        .unwrap();
    assert_eq!(stream.floor, floor, "new holder imports the signed floor");
    assert!(
        other
            .store
            .as_ref()
            .unwrap()
            .compaction_cursor(id)
            .unwrap()
            .is_some(),
        "new holder imports the unfinished sweep"
    );
    assert_eq!(
        other
            .store
            .as_ref()
            .unwrap()
            .session_wal_held_range(id)
            .unwrap(),
        Some((9, 16)),
        "each imported record keeps its original cloud sequence"
    );
    let records = replay(&other_target, &other_ks, id);
    let suffix: Vec<_> = records
        .into_iter()
        .filter(|record| record.stream == STREAM)
        .flat_map(|record| record.bytes)
        .collect();
    assert_eq!(
        suffix,
        payload()[floor as usize..],
        "takeover imports exact bytes from the floor"
    );
    let mut digest =
        RunningSha256::from_parts(stream.sha_chaining, &stream.sha_tail, floor).unwrap();
    digest.update(&suffix);
    use sha2::{Digest, Sha256};
    assert_eq!(
        digest.finish().as_slice(),
        Sha256::digest(payload()).as_slice(),
        "imported floor midstate preserves the full digest"
    );
    finish(&other, &other_target, id);
    assert!(other
        .store
        .as_ref()
        .unwrap()
        .compaction_cursor(id)
        .unwrap()
        .is_none());
    // Device renewal does not renew a container. A returning process must bind
    // before admission; clear only its ephemeral binding to model that restart
    // and make the normal door perform the authoritative container read/bind.
    let old_ks = state.enrollment().unwrap();
    let before = read_current_session_token(&other_target, &other_ks, id, crate::ObjectReadCaller::Other)
        .unwrap()
        .unwrap()
        .1
        .body;
    let held = state
        .store
        .as_ref()
        .unwrap()
        .session_wal_held_range(id)
        .unwrap();
    target
        .session_runtime(old_ks.account_id)
        .unwrap()
        .lock()
        .unwrap()
        .invalidate(id);
    assert_eq!(
        session_door::require_writable_lease(&state, id, Some(target.clone())).unwrap_err()["error"],
        "lease_held_elsewhere"
    );
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .session_wal_held_range(id)
            .unwrap(),
        held
    );
    assert_ne!(
        state
            .store
            .as_ref()
            .unwrap()
            .get_lease_state(id)
            .unwrap()
            .unwrap()
            .state,
        engram_store::LeaseState::Active,
        "returning holder's bind must observe the takeover"
    );
    assert!(
        matches!(
            state
                .drive_session_writer_once(&target, &old_ks, id, false)
                .unwrap(),
            session::WriterOutcome::Deferred(session::WriterDeferral::LeaseNotActive(_))
        ),
        "former holder refuses publication after the fenced bind"
    );
    let after = read_current_session_token(&other_target, &other_ks, id, crate::ObjectReadCaller::Other)
        .unwrap()
        .unwrap()
        .1
        .body;
    assert_eq!(
        after, before,
        "returning former holder must not change the cloud head"
    );
    drop((state, other));
    std::fs::remove_dir_all(path).unwrap();
    std::fs::remove_dir_all(other_path).unwrap();
}
