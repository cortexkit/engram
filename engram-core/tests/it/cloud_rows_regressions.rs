use engram_core::cloud::reclamation::{claim_delete, demote_entry, RECLAMATION_GRACE_MS};
use engram_core::cloud::reconstruction::{admit_reconstructed_payload, SurvivingPayload};
use engram_core::cloud::rows::*;

fn object(id: ObjectId) -> ObjectRow {
    ObjectRow {
        object_id: id,
        object_type: 9,
        state: ObjectState::Live,
        wire_len: 1,
        wire_b3: [1; 32],
        upload_seq: 0,
        refcount: 0,
        unreferenced_since: Some(1),
        session_provenance: None,
        claim_expiry: None,
    }
}
fn generation() -> GenerationRow {
    GenerationRow {
        device: [1; 16],
        rank: 1,
        manifest_id: [2; 16],
        commit_hash: [0; 32],
        parent_manifest_id: None,
        published_at: 1,
        key_epoch: 0,
        state: GenerationState::Retained,
        retire_after: None,
    }
}
fn entry(n: u16) -> GenerationEntryRow {
    let mut id = [0; 16];
    id[..2].copy_from_slice(&n.to_be_bytes());
    GenerationEntryRow {
        device: [1; 16],
        rank: 1,
        entry_pseudonym: id,
        disposition: 0,
        object_count: 0,
        entry_state: EntryState::Retained,
    }
}
#[test]
fn demotion_reads_entry_beyond_first_page() {
    let mut rows = MemRows::new();
    rows.apply(&[Effect::InsertGeneration(generation())])
        .unwrap();
    for n in 0..300 {
        rows.apply(&[Effect::InsertGenerationEntry(entry(n))])
            .unwrap();
    }
    assert!(demote_entry(&rows, [1; 16], 1, entry(299).entry_pseudonym, 2).is_ok());
}
#[test]
fn generation_cursor_survives_deleted_boundary_and_rejects_malformed() {
    let mut rows = MemRows::new();
    for n in 0..300 {
        rows.apply(&[Effect::InsertGenerationEntry(entry(n))])
            .unwrap();
    }
    let first = rows.generation_entries(&[1; 16], 1, None).unwrap();
    rows.apply(&[Effect::DeleteGenerationEntry {
        dev: [1; 16],
        rank: 1,
        entry: entry(255).entry_pseudonym,
    }])
    .unwrap();
    assert_eq!(
        rows.generation_entries(&[1; 16], 1, first.next)
            .unwrap()
            .rows
            .len(),
        44
    );
    assert!(rows
        .generation_entries(&[1; 16], 1, Some("bogus".into()))
        .is_err());
}
#[test]
fn reconstructed_unknown_requires_explicit_reclaim() {
    let mut rows = MemRows::new();
    let payload = SurvivingPayload {
        object_id: [3; 16],
        object_type: 9,
        wire_len: 1,
        wire_b3: [1; 32],
    };
    rows.apply(&admit_reconstructed_payload(&rows, payload, None, 1).unwrap())
        .unwrap();
    assert!(claim_delete(&rows, [3; 16], RECLAMATION_GRACE_MS + 2).is_err());
}
#[test]
fn settled_session_retry_preserves_unreferenced_stamp() {
    let mut rows = MemRows::new();
    rows.apply(&[Effect::UpdateRegisters(Registers {
        account_generation: 1,
        quota_bytes: 100,
        ..Registers::default()
    })])
    .unwrap();
    let mut tail = object([4; 16]);
    tail.session_provenance = Some(SessionProvenance {
        session_ref: [5; 16],
        claim_seq: 1,
        first_seq: 0,
        last_seq: 0,
        account_generation: 1,
        key_epoch: 0,
    });
    tail.claim_expiry = Some(100);
    rows.apply(&[Effect::InsertObject(tail.clone())]).unwrap();
    rows.apply(&session_claim(&rows, tail, 2).unwrap()).unwrap();
    assert_eq!(
        rows.object(&[4; 16]).unwrap().unwrap().unreferenced_since,
        Some(1)
    );
}
#[test]
fn session_claim_rejects_unbounded_expiry() {
    let mut rows = MemRows::new();
    rows.apply(&[Effect::UpdateRegisters(Registers {
        account_generation: 1,
        quota_bytes: 100,
        ..Registers::default()
    })])
    .unwrap();
    let mut tail = object([4; 16]);
    tail.session_provenance = Some(SessionProvenance {
        session_ref: [5; 16],
        claim_seq: 1,
        first_seq: 0,
        last_seq: 0,
        account_generation: 1,
        key_epoch: 0,
    });
    tail.claim_expiry = Some(u64::MAX);
    assert!(session_claim(&rows, tail, 2).is_err());
}
#[test]
fn settled_session_tail_observes_reclamation_grace() {
    let mut rows = MemRows::new();
    let mut tail = object([4; 16]);
    tail.session_provenance = Some(SessionProvenance {
        session_ref: [5; 16],
        claim_seq: 1,
        first_seq: 0,
        last_seq: 0,
        account_generation: 1,
        key_epoch: 0,
    });
    tail.claim_expiry = Some(2);
    rows.apply(&[Effect::InsertObject(tail)]).unwrap();
    assert!(claim_delete(&rows, [4; 16], 3).is_err());
}

#[test]
fn reconstruction_begin_never_emits_roster_replacement() {
    let mut rows = MemRows::new();
    rows.apply(&[Effect::UpdateRoster(RosterState {
        devices: vec![[1; 16]],
    })])
    .unwrap();
    let effects = engram_core::cloud::reconstruction::begin_reconstruction(&rows, 1).unwrap();
    assert!(!effects.iter().any(|e| matches!(e, Effect::UpdateRoster(_))));
    rows.apply(&effects).unwrap();
    let required: Vec<Pseudonym> = serde_json::from_str(
        rows.task(TaskKind::Reconstruction)
            .unwrap()
            .unwrap()
            .cursor
            .as_deref()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(required, vec![[1; 16]]);
}
#[test]
fn reattest_refuses_unenrolled_device_and_unbounded_pin() {
    use engram_core::cloud::reconstruction::{begin_reconstruction, reattest_with_restored_pin};
    let mut rows = MemRows::new();
    rows.apply(&begin_reconstruction(&MemRows::new(), 1).unwrap())
        .unwrap();
    rows.apply(&[
        Effect::InsertGeneration(generation()),
        Effect::UpdateRoster(RosterState {
            devices: vec![[1; 16]],
        }),
        Effect::InsertObject(object([3; 16])),
    ])
    .unwrap();
    assert!(reattest_with_restored_pin(
        &rows, [9; 16], [1; 16], 1, [1; 16], [3; 16], [4; 16], 2, 100
    )
    .is_err());
    assert!(reattest_with_restored_pin(
        &rows,
        [1; 16],
        [1; 16],
        1,
        [1; 16],
        [3; 16],
        [4; 16],
        2,
        u64::MAX
    )
    .is_err());
}

#[test]
fn reattest_refuses_in_flight_deletes_before_adding_support_or_a_pin() {
    use engram_core::cloud::reconstruction::{begin_reconstruction, reattest_with_restored_pin};
    for claimed in [[3; 16], generation().manifest_id, [5; 16]] {
        let mut rows = MemRows::new();
        rows.apply(&begin_reconstruction(&MemRows::new(), 1).unwrap())
            .unwrap();
        rows.apply(&[
            Effect::InsertGeneration(generation()),
            Effect::UpdateRoster(RosterState {
                devices: vec![[1; 16]],
            }),
            Effect::InsertObject(object([3; 16])),
            Effect::InsertSupport(SupportRow {
                device: [1; 16],
                rank: 1,
                object_id: [5; 16],
                active_entries: 0,
            }),
            Effect::InsertDelete(DeleteRow {
                object_id: claimed,
                scheduled_at: 1,
                token: DeleteToken {
                    object_id: claimed,
                    wire_b3: [0; 32],
                    account_generation: 1,
                    episode_seq: 1,
                },
            }),
        ])
        .unwrap();
        assert!(
            reattest_with_restored_pin(
                &rows, [1; 16], [1; 16], 1, [1; 16], [3; 16], [4; 16], 2, 100
            )
            .is_err(),
            "reattest must refuse an in-flight object, manifest or supported-object delete"
        );
    }
}

#[test]
fn shared_manifest_is_not_nominated_until_last_generation_deletes() {
    use engram_core::cloud::reclamation::delete_generation;
    let mut rows = MemRows::new();
    let mut manifest = object([2; 16]);
    manifest.object_type = engram_core::envelope::ObjectType::Manifest as u8;
    let mut deleting = generation();
    deleting.state = GenerationState::Deleting(None);
    let mut retained = generation();
    retained.rank = 2;
    rows.apply(&[
        Effect::InsertObject(manifest),
        Effect::InsertGeneration(deleting),
        Effect::InsertGeneration(retained),
    ])
    .unwrap();
    rows.set_request_time(2);
    rows.apply(&delete_generation(&rows, [1; 16], 1).unwrap())
        .unwrap();
    assert_eq!(
        rows.object(&[2; 16]).unwrap().unwrap().state,
        ObjectState::Live
    );
}
#[test]
fn reattest_restores_shared_support_count_and_requires_generation() {
    use engram_core::cloud::reconstruction::{begin_reconstruction, reattest_with_restored_pin};
    let mut rows = MemRows::new();
    rows.apply(&[
        Effect::UpdateRoster(RosterState {
            devices: vec![[1; 16]],
        }),
        Effect::InsertObject(object([3; 16])),
    ])
    .unwrap();
    rows.apply(&begin_reconstruction(&rows, 1).unwrap())
        .unwrap();
    assert!(reattest_with_restored_pin(
        &rows, [1; 16], [1; 16], 1, [1; 16], [3; 16], [4; 16], 2, 100
    )
    .is_err());
    rows.apply(&[
        Effect::InsertGeneration(generation()),
        Effect::InsertSupport(SupportRow {
            device: [1; 16],
            rank: 1,
            object_id: [3; 16],
            active_entries: 0,
        }),
    ])
    .unwrap();
    rows.apply(
        &reattest_with_restored_pin(
            &rows, [1; 16], [1; 16], 1, [1; 16], [3; 16], [4; 16], 2, 100,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        rows.support(&[1; 16], 1, &IdSet::new(vec![[3; 16]]).unwrap())
            .unwrap()[0]
            .active_entries,
        1
    );
    assert_eq!(rows.object(&[3; 16]).unwrap().unwrap().refcount, 1);
    assert!(reattest_with_restored_pin(
        &rows, [9; 16], [1; 16], 1, [1; 16], [3; 16], [4; 16], 2, 100
    )
    .is_err());
}
#[test]
fn settlement_accepts_1024_roots_but_refuses_1025() {
    let mut rows = MemRows::new();
    rows.apply(&[Effect::UpdateRegisters(Registers {
        account_generation: 1,
        quota_bytes: 5000,
        ..Registers::default()
    })])
    .unwrap();
    let session = [5; 16];
    let holder = [6; 16];
    for n in 0..512u128 {
        rows.apply(&[Effect::InsertSessionRoot {
            session_ref: session,
            device: holder,
            object_id: n.to_be_bytes(),
        }])
        .unwrap();
    }
    let mut ids = Vec::new();
    let mut heads = Vec::new();
    for n in 512..1025u128 {
        let mut tail = object(n.to_be_bytes());
        tail.session_provenance = Some(SessionProvenance {
            session_ref: session,
            claim_seq: n as u64,
            first_seq: 0,
            last_seq: 0,
            account_generation: 1,
            key_epoch: 0,
        });
        tail.claim_expiry = Some(100);
        rows.apply(&session_claim(&rows, tail.clone(), 1).unwrap())
            .unwrap();
        ids.push(tail.object_id);
        heads.push(SessionSettleHead {
            binding: SessionSettleBinding {
                object_id: tail.object_id,
                object_type: tail.object_type,
                wire_len: tail.wire_len,
                wire_b3: tail.wire_b3,
            },
            matched: true,
        });
    }
    let (effects, report) =
        session_settle(&rows, &session, &holder, &ids[..512], &heads[..512], 2).unwrap();
    assert_eq!(report.settled.len(), 512);
    rows.apply(&effects).unwrap();
    assert_eq!(
        rows.session_roots(&session, &holder)
            .unwrap()
            .unwrap()
            .roots
            .len(),
        1024
    );
    assert!(
        matches!(session_settle(&rows, &session, &holder, &ids[512..], &heads[512..], 2), Err(RowsError::Conflict(code)) if code == "session_settle_roots_cap_exceeded")
    );
}
#[test]
fn superseded_acquire_is_not_evidence_of_a_fork() {
    use engram_core::cloud::session_lease::*;
    let state = ClientState {
        lease: LeaseState::AcquireAmbiguous,
        ..ClientState::default()
    };
    let transition = transition(state, LeaseEvent::AcquireSuperseded);
    assert_ne!(transition.state.lease, LeaseState::Forked);
    assert!(!transition.effects.contains(&LeaseEffect::SurfaceFork));
}

#[test]
fn quota_observation_includes_open_reservation_allotments() {
    let mut rows = MemRows::new();
    rows.apply(&[
        Effect::InsertReservation(ReservationRow {
            pub_id: [1; 16],
            state: ReservationState::Open,
            bytes: 40,
            unspent_allotment: 40,
            created_at: 1,
            expires_at: 100,
        }),
        Effect::UpdateRegisters(Registers {
            used_bytes: 40,
            ..Registers::default()
        }),
    ])
    .unwrap();
    let observation =
        engram_core::cloud::reclamation::quota_observation(&rows, &IdSet::new(vec![]).unwrap())
            .unwrap();
    assert_eq!(observation.invariant_bytes, 40);
}
#[test]
fn model_reserve_retry_with_new_idempotency_key_does_not_recharge() {
    use engram_core::cloud::{account::AccountDo, types::Envelope};
    let mut account = AccountDo::new(100);
    account.roster.insert(1, false);
    let env = Envelope {
        device: 1,
        account_generation: account.generation,
        idem: 1,
        attempt: 1,
    };
    let result = account.reserve(&env, 1, 10, 40, &Default::default());
    assert_eq!(
        account.reserve(&Envelope { idem: 2, ..env }, 1, 10, 40, &Default::default()),
        result
    );
    assert_eq!(account.used_bytes, 40);
}

#[test]
fn reattest_refuses_unbounded_pin_expiry() {
    use engram_core::cloud::reconstruction::{begin_reconstruction, reattest_with_restored_pin};
    let mut rows = MemRows::new();
    rows.apply(&[
        Effect::UpdateRoster(RosterState {
            devices: vec![[1; 16]],
        }),
        Effect::InsertGeneration(generation()),
        Effect::InsertObject(object([3; 16])),
    ])
    .unwrap();
    rows.apply(&begin_reconstruction(&rows, 1).unwrap())
        .unwrap();
    assert!(reattest_with_restored_pin(
        &rows,
        [1; 16],
        [1; 16],
        1,
        [1; 16],
        [3; 16],
        [4; 16],
        2,
        u64::MAX
    )
    .is_err());
}
