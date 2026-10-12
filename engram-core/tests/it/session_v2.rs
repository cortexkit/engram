use engram_core::cloud::reconstruction::{
    admit_reconstructed_payload, begin_reconstruction, reattest_with_restored_pin,
    reclaim_after_reconstruction, unfreeze_reconstruction, DeleteIntent, ReconstructionError,
    ReconstructionState, SurvivingPayload,
};
use engram_core::cloud::rows::{AccountRows, Effect, MemRows, ObjectState, TaskKind};

#[test]
fn do_loss_replays_intent_freezes_reattests_and_restored_pin_refuses_reclaim() {
    let device = [1; 16];
    let object_id = [2; 16];
    let wire_b3 = [3; 32];
    let mut state = ReconstructionState::begin([device]);
    assert!(state.frozen());
    assert_eq!(
        state.unfreeze(),
        Err(ReconstructionError::ReattestationIncomplete)
    );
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
        state.object(&object_id).unwrap().state,
        ObjectState::DeletePending
    );
    assert_eq!(
        state.reclaim_after_rebuild(object_id),
        Err(ReconstructionError::ReclamationFrozen)
    );

    state.restore_pin(object_id).unwrap();
    state.reattest_device(device, [object_id]).unwrap();
    assert_eq!(
        state.object(&object_id).unwrap().state,
        ObjectState::DeletePending
    );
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
    rows.apply(&[
        Effect::UpdateRoster(engram_core::cloud::rows::RosterState {
            devices: vec![device],
        }),
        Effect::InsertGeneration(engram_core::cloud::rows::GenerationRow {
            device,
            rank: 1,
            manifest_id: [99; 16],
            commit_hash: [0; 32],
            parent_manifest_id: None,
            published_at: 1,
            key_epoch: 0,
            state: engram_core::cloud::rows::GenerationState::Retained,
            retire_after: None,
        }),
    ])
    .unwrap();
    rows.apply(&begin_reconstruction(&rows, 100).unwrap())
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
            &rows, [7; 16], [7; 16], 1, [10; 16], object_id, [11; 16], 103, 10_000,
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

#[test]
fn reconstructed_payload_admission_is_exactly_idempotent() {
    let object_id = [20; 16];
    let intent = DeleteIntent {
        object_id,
        wire_b3: [21; 32],
        episode_seq: 1,
    };
    let payload = SurvivingPayload {
        object_id,
        object_type: 9,
        wire_len: 17,
        wire_b3: intent.wire_b3,
    };
    let mut rows = MemRows::new();
    rows.apply(&admit_reconstructed_payload(&rows, payload.clone(), Some(&intent), 1).unwrap())
        .unwrap();
    assert!(
        admit_reconstructed_payload(&rows, payload.clone(), Some(&intent), 2)
            .unwrap()
            .is_empty()
    );

    for mismatched in [
        SurvivingPayload {
            object_type: 8,
            ..payload.clone()
        },
        SurvivingPayload {
            wire_len: 18,
            ..payload.clone()
        },
        SurvivingPayload {
            wire_b3: [22; 32],
            ..payload.clone()
        },
    ] {
        assert_eq!(
            admit_reconstructed_payload(&rows, mismatched, Some(&intent), 2),
            Err(ReconstructionError::IntentBindingMismatch)
        );
    }

    for other_payload in [
        SurvivingPayload {
            object_id: [23; 16],
            object_type: 9,
            wire_len: 1,
            wire_b3: intent.wire_b3,
        },
        SurvivingPayload {
            object_id,
            object_type: 9,
            wire_len: 1,
            wire_b3: [24; 32],
        },
    ] {
        assert_eq!(
            admit_reconstructed_payload(&MemRows::new(), other_payload, Some(&intent), 2),
            Err(ReconstructionError::IntentBindingMismatch)
        );
    }
}

#[test]
fn repeated_reattestation_does_not_duplicate_support_or_pin_effects() {
    let device = [25; 16];
    let object_id = [26; 16];
    let intent = DeleteIntent {
        object_id,
        wire_b3: [27; 32],
        episode_seq: 1,
    };
    let mut rows = MemRows::new();
    rows.apply(&[
        Effect::UpdateRoster(engram_core::cloud::rows::RosterState {
            devices: vec![device],
        }),
        Effect::InsertGeneration(engram_core::cloud::rows::GenerationRow {
            device,
            rank: 1,
            manifest_id: [99; 16],
            commit_hash: [0; 32],
            parent_manifest_id: None,
            published_at: 1,
            key_epoch: 0,
            state: engram_core::cloud::rows::GenerationState::Retained,
            retire_after: None,
        }),
    ])
    .unwrap();
    rows.apply(&begin_reconstruction(&rows, 1).unwrap())
        .unwrap();
    rows.apply(
        &admit_reconstructed_payload(
            &rows,
            SurvivingPayload {
                object_id,
                object_type: 9,
                wire_len: 10,
                wire_b3: intent.wire_b3,
            },
            Some(&intent),
            2,
        )
        .unwrap(),
    )
    .unwrap();
    rows.apply(
        &reattest_with_restored_pin(
            &rows, device, device, 1, [28; 16], object_id, [29; 16], 3, 100,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        rows.generation_entries(&device, 1, None)
            .unwrap()
            .rows
            .len(),
        1
    );
    assert_eq!(
        rows.entry_support(&device, 1, &[28; 16], None)
            .unwrap()
            .rows,
        vec![object_id]
    );
    rows.apply(&begin_reconstruction(&rows, 4).unwrap())
        .unwrap();
    let repeated = reattest_with_restored_pin(
        &rows, device, device, 1, [28; 16], object_id, [29; 16], 5, 100,
    )
    .unwrap();
    assert!(repeated.iter().all(|effect| !matches!(
        effect,
        Effect::InsertGeneration(_)
            | Effect::InsertGenerationEntry(_)
            | Effect::InsertSupport(_)
            | Effect::InsertEntrySupport { .. }
            | Effect::UpdateObjectRefcount { .. }
            | Effect::InsertPin(_)
    )));
    rows.apply(&repeated).unwrap();
    assert_eq!(rows.object(&object_id).unwrap().unwrap().refcount, 1);
    assert_eq!(rows.pins_on(&device, 1, None).unwrap().rows.len(), 1);
}

#[test]
fn concurrent_session_claims_share_one_account_quota_transaction() {
    use engram_core::cloud::rows::{
        session_claim, AccountRows, Effect, MemRows, ObjectRow, ObjectState, Registers,
        SessionProvenance,
    };

    fn claim(session: u8, object: u8) -> ObjectRow {
        ObjectRow {
            object_id: [object; 16],
            object_type: engram_core::envelope::ObjectType::Token as u8,
            state: ObjectState::Claimed,
            wire_len: 6,
            wire_b3: [object; 32],
            upload_seq: 0,
            refcount: 0,
            unreferenced_since: None,
            session_provenance: Some(SessionProvenance {
                session_ref: [session; 16],
                claim_seq: 1,
                first_seq: 0,
                last_seq: 0,
                account_generation: 1,
                key_epoch: 0,
            }),
            claim_expiry: Some(100),
        }
    }

    let mut rows = MemRows::new();
    rows.apply(&[Effect::UpdateRegisters(Registers {
        account_generation: 1,
        quota_bytes: 10,
        ..Registers::default()
    })])
    .unwrap();
    let first = session_claim(&rows, claim(1, 11), 1).unwrap();
    rows.apply(&first).unwrap();
    assert_eq!(
        session_claim(&rows, claim(2, 12), 1),
        Err(engram_core::cloud::rows::RowsError::Conflict(
            "storage_ceiling_exceeded".into()
        ))
    );
    assert_eq!(rows.registers().unwrap().used_bytes, 6);
    assert!(rows.object(&[11; 16]).unwrap().is_some());
    assert!(rows.object(&[12; 16]).unwrap().is_none());
}

#[test]
fn zero_quota_session_claim_uses_publish_default() {
    use engram_core::cloud::rows::{
        session_claim, AccountRows, Effect, MemRows, ObjectRow, ObjectState, Registers, RowsError,
        SessionProvenance,
    };
    let mut rows = MemRows::new();
    rows.apply(&[Effect::UpdateRegisters(Registers {
        account_generation: 1,
        ..Registers::default()
    })])
    .unwrap();
    let claim = ObjectRow {
        object_id: [11; 16],
        object_type: engram_core::envelope::ObjectType::Token as u8,
        state: ObjectState::Claimed,
        wire_len: 10 << 30,
        wire_b3: [11; 32],
        upload_seq: 0,
        refcount: 0,
        unreferenced_since: None,
        session_provenance: Some(SessionProvenance {
            session_ref: [1; 16],
            claim_seq: 1,
            first_seq: 0,
            last_seq: 0,
            account_generation: 1,
            key_epoch: 0,
        }),
        claim_expiry: Some(100),
    };
    rows.apply(&session_claim(&rows, claim.clone(), 1).unwrap())
        .unwrap();
    assert_eq!(rows.registers().unwrap().quota_bytes, 10 << 30);
    assert_eq!(rows.registers().unwrap().used_bytes, 10 << 30);
    let mut over = claim;
    over.object_id = [12; 16];
    over.wire_len = 1;
    over.session_provenance.as_mut().unwrap().claim_seq = 2;
    assert_eq!(
        session_claim(&rows, over, 1),
        Err(RowsError::Conflict("storage_ceiling_exceeded".into()))
    );
    assert!(rows.object(&[12; 16]).unwrap().is_none());
}
