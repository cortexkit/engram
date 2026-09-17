use engram_core::cloud::reclamation::{
    assert_quota_invariant, claim_delete, confirm_delete, delete_generation, demote_entry,
    next_phase, SchedulerPhase, PAGE_MAP_OBJECT_TYPE,
};
use engram_core::cloud::rows::{
    AccountRows, Effect, EntryState, GenerationEntryRow, GenerationRow, GenerationState, IdSet,
    MemRows, ObjectRow, ObjectState, Registers, SupportRow,
};

fn object(id: u8, wire_len: u64) -> ObjectRow {
    ObjectRow {
        object_id: [id; 16],
        object_type: PAGE_MAP_OBJECT_TYPE,
        state: ObjectState::Live,
        wire_len,
        wire_b3: [id; 32],
        upload_seq: u64::from(id),
        refcount: 1,
        unreferenced_since: Some(0),
    }
}

#[test]
fn page_map_chain_retires_and_quota_moves_only_at_delete_confirm() {
    let device = [1; 16];
    let entry = [2; 16];
    let base = object(10, 101);
    let patch_one = object(11, 47);
    let patch_two = object(12, 53);
    let ids = IdSet::new(vec![
        base.object_id,
        patch_one.object_id,
        patch_two.object_id,
    ])
    .unwrap();
    let total_wire = base.wire_len + patch_one.wire_len + patch_two.wire_len;
    let mut rows = MemRows::new();
    rows.apply(&[
        Effect::InsertObject(base.clone()),
        Effect::InsertObject(patch_one.clone()),
        Effect::InsertObject(patch_two.clone()),
        Effect::InsertGeneration(GenerationRow {
            device,
            rank: 1,
            manifest_id: [20; 16],
            commit_hash: [21; 32],
            parent_manifest_id: None,
            published_at: 1,
            key_epoch: 1,
            state: GenerationState::Retained,
            retire_after: Some(2),
        }),
        Effect::InsertGenerationEntry(GenerationEntryRow {
            device,
            rank: 1,
            entry_pseudonym: entry,
            disposition: 0,
            object_count: 3,
            entry_state: EntryState::Retained,
        }),
        Effect::InsertSupport(SupportRow {
            device,
            rank: 1,
            object_id: base.object_id,
            active_entries: 1,
        }),
        Effect::InsertSupport(SupportRow {
            device,
            rank: 1,
            object_id: patch_one.object_id,
            active_entries: 1,
        }),
        Effect::InsertSupport(SupportRow {
            device,
            rank: 1,
            object_id: patch_two.object_id,
            active_entries: 1,
        }),
        Effect::UpdateRegisters(Registers {
            used_bytes: total_wire,
            quota_bytes: 10_000,
            current_rank: 2,
        }),
    ])
    .unwrap();
    rows.entry_supports
        .insert((device, 1, entry), ids.as_slice().to_vec());

    let mut used_after_each_step = Vec::new();
    rows.apply(&demote_entry(&rows, device, 1, entry, 10).unwrap())
        .unwrap();
    used_after_each_step.push(rows.registers().unwrap().used_bytes);
    for id in ids.iter() {
        assert_eq!(rows.object(id).unwrap().unwrap().refcount, 0);
    }

    for id in ids.iter() {
        rows.apply(&claim_delete(&rows, *id, 10).unwrap()).unwrap();
    }
    used_after_each_step.push(rows.registers().unwrap().used_bytes);
    // R2 delete execution is external I/O and deliberately has no row/quota effect.
    used_after_each_step.push(rows.registers().unwrap().used_bytes);

    for id in ids.iter() {
        rows.apply(&confirm_delete(&rows, *id, 11).unwrap())
            .unwrap();
    }
    used_after_each_step.push(rows.registers().unwrap().used_bytes);
    // Intent revoke also performs only external idempotent I/O.
    used_after_each_step.push(rows.registers().unwrap().used_bytes);

    rows.apply(&[
        Effect::UpdateEntryState {
            dev: device,
            rank: 1,
            entry,
            state: EntryState::Retired,
        },
        Effect::UpdateGenerationState {
            dev: device,
            rank: 1,
            state: GenerationState::Deleting(None),
        },
    ])
    .unwrap();
    rows.apply(&delete_generation(&rows, device, 1).unwrap())
        .unwrap();
    used_after_each_step.push(rows.registers().unwrap().used_bytes);

    assert_eq!(
        used_after_each_step,
        vec![total_wire, total_wire, total_wire, 0, 0, 0]
    );
    assert_eq!(rows.generation(&device, 1).unwrap(), None);
    for id in ids.iter() {
        assert_eq!(
            rows.object(id).unwrap().unwrap().state,
            ObjectState::Deleted
        );
    }
    assert_quota_invariant(&rows, &ids).unwrap();

    let mut phase = Some(SchedulerPhase::RetentionDemotion);
    let mut ordered = Vec::new();
    while let Some(current) = phase {
        ordered.push(current);
        phase = next_phase(current);
    }
    assert_eq!(
        ordered,
        vec![
            SchedulerPhase::RetentionDemotion,
            SchedulerPhase::DeleteClaim,
            SchedulerPhase::DeleteExecute,
            SchedulerPhase::DeleteConfirm,
            SchedulerPhase::IntentRevoke,
            SchedulerPhase::GenerationDeletion,
        ]
    );
}
