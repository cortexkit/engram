use engram_core::cloud::reconstruction::{
    admit_reconstructed_payload, begin_reconstruction, reattest_with_restored_pin,
    reclaim_after_reconstruction, unfreeze_reconstruction, DeleteIntent, ReconstructionError,
    ReconstructionState, SurvivingPayload,
};
use engram_core::cloud::rows::{AccountRows, MemRows, ObjectState, TaskKind};

#[test]
fn do_loss_replays_intent_freezes_reattests_and_restored_pin_refuses_reclaim() {
    let device = [1; 16];
    let object_id = [2; 16];
    let wire_b3 = [3; 32];
    let mut state = ReconstructionState::begin([device]);
    state.replay_intent(DeleteIntent {
        object_id,
        wire_b3,
        episode_seq: 17,
    });
    assert_eq!(
        state
            .admit_payload(SurvivingPayload {
                object_id,
                object_type: 9,
                wire_len: 4096,
                wire_b3,
            })
            .unwrap(),
        ObjectState::DeletePending
    );
    assert_eq!(state.used_bytes(), 4096);
    assert_eq!(
        state.reclaim_after_rebuild(object_id),
        Err(ReconstructionError::ReclamationFrozen)
    );

    state.restore_pin(object_id).unwrap();
    state.reattest_device(device, [object_id]).unwrap();
    state.unfreeze().unwrap();
    assert!(!state.frozen());
    assert_eq!(
        state.reclaim_after_rebuild(object_id),
        Err(ReconstructionError::RestoredPin)
    );
}

#[test]
fn row_backed_reconstruction_restores_pin_before_unfreeze() {
    let device = [7; 16];
    let object_id = [8; 16];
    let wire_b3 = [9; 32];
    let intent = DeleteIntent {
        object_id,
        wire_b3,
        episode_seq: 3,
    };
    let mut rows = MemRows::new();
    rows.apply(&begin_reconstruction(vec![device], 100).unwrap())
        .unwrap();
    rows.apply(
        &admit_reconstructed_payload(
            &rows,
            SurvivingPayload {
                object_id,
                object_type: 9,
                wire_len: 4096,
                wire_b3,
            },
            Some(&intent),
            101,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(rows.registers().unwrap().used_bytes, 4096);
    assert_eq!(
        reclaim_after_reconstruction(&rows, object_id, 102),
        Err(ReconstructionError::ReclamationFrozen)
    );

    rows.apply(
        &reattest_with_restored_pin(
            &rows, [7; 16], 1, [10; 16], object_id, [11; 16], 103, 10_000,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(rows.task(TaskKind::Reconstruction).unwrap().is_none());
    assert!(rows.task(TaskKind::Freeze).unwrap().is_some());
    rows.apply(&unfreeze_reconstruction(&rows).unwrap())
        .unwrap();
    assert!(rows.task(TaskKind::Freeze).unwrap().is_none());
    assert_eq!(
        reclaim_after_reconstruction(&rows, object_id, 104),
        Err(ReconstructionError::RestoredPin)
    );
}

#[test]
fn surviving_payload_with_mismatched_intent_is_refused() {
    let object_id = [4; 16];
    let mut state = ReconstructionState::begin([]);
    state.replay_intent(DeleteIntent {
        object_id,
        wire_b3: [5; 32],
        episode_seq: 1,
    });
    assert_eq!(
        state.admit_payload(SurvivingPayload {
            object_id,
            object_type: 9,
            wire_len: 1,
            wire_b3: [6; 32],
        }),
        Err(ReconstructionError::IntentBindingMismatch)
    );
}
