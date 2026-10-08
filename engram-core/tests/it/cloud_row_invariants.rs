use engram_core::cloud::reclamation::{claim_delete, demote_entry, RECLAMATION_GRACE_MS};
use engram_core::cloud::reconstruction::{begin_reconstruction, reattest_with_restored_pin};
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
#[test]
fn reconstruction_begin_preserves_progress() {
    let mut rows = MemRows::new();
    rows.apply(&[Effect::UpdateRoster(RosterState {
        devices: vec![[1; 16], [2; 16]],
    })])
    .unwrap();
    rows.apply(&begin_reconstruction(&rows, 1).unwrap())
        .unwrap();
    rows.apply(&[Effect::SetTask(TaskRow {
        kind: TaskKind::Reconstruction,
        cursor: Some(serde_json::to_string(&vec![[2u8; 16]]).unwrap()),
        deadline: 1,
    })])
    .unwrap();
    let before = rows.task(TaskKind::Reconstruction).unwrap();
    rows.apply(&begin_reconstruction(&rows, 2).unwrap())
        .unwrap();
    assert_eq!(rows.task(TaskKind::Reconstruction).unwrap(), before);
    rows.apply(&[Effect::ClearTask(TaskKind::Reconstruction)])
        .unwrap();
    assert!(begin_reconstruction(&rows, 3).unwrap().is_empty());
}
#[test]
fn reattestation_counts_each_distinct_edge() {
    let mut rows = MemRows::new();
    rows.apply(&[
        Effect::UpdateRoster(RosterState {
            devices: vec![[1; 16], [2; 16]],
        }),
        Effect::InsertGeneration(generation()),
        Effect::InsertObject(object([3; 16])),
        Effect::InsertObject(object([4; 16])),
    ])
    .unwrap();
    rows.apply(&begin_reconstruction(&rows, 1).unwrap())
        .unwrap();
    for id in [[3; 16], [3; 16], [4; 16]] {
        rows.apply(
            &reattest_with_restored_pin(&rows, [1; 16], [1; 16], 1, [7; 16], id, [9; 16], 2, 100)
                .unwrap(),
        )
        .unwrap();
        assert!(!rows.entry_edge_count_mismatch(&[1; 16], 1).unwrap());
    }
    assert_eq!(
        rows.generation_entry(&[1; 16], 1, &[7; 16])
            .unwrap()
            .unwrap()
            .object_count,
        2
    );
}
#[test]
fn refcount_underflow_refuses_and_rolls_back_batch() {
    let mut rows = MemRows::new();
    rows.apply(&[Effect::InsertObject(object([3; 16]))])
        .unwrap();
    assert!(rows
        .apply(&[
            Effect::UpdateObjectState {
                id: [3; 16],
                state: ObjectState::DeletePending
            },
            Effect::UpdateObjectRefcount {
                id: [3; 16],
                delta: -1
            }
        ])
        .is_err());
    assert_eq!(
        rows.object(&[3; 16]).unwrap().unwrap().state,
        ObjectState::Live
    );
}
#[test]
fn support_underflow_refuses_and_rolls_back_batch() {
    let mut rows = MemRows::new();
    rows.apply(&[Effect::InsertSupport(SupportRow {
        device: [1; 16],
        rank: 1,
        object_id: [3; 16],
        active_entries: 0,
    })])
    .unwrap();
    assert!(rows
        .apply(&[Effect::UpdateSupportActiveEntries {
            dev: [1; 16],
            rank: 1,
            id: [3; 16],
            delta: -1
        }])
        .is_err());
}
#[test]
fn dropping_index_root_restarts_descendant_grace() {
    let mut rows = MemRows::new();
    let now = RECLAMATION_GRACE_MS + 5;
    rows.set_request_time(now);
    rows.apply(&[
        Effect::InsertObject(object([3; 16])),
        Effect::UpsertIndexRegistration(IndexRegistration {
            declared_at: 0,
            declared_by: [0; 16],
            index_id: [8; 16],
            level: IndexLevel::Leaf,
            child_count: 1,
            set_digest: [0; 32],
            finalized: true,
        }),
        Effect::InsertIndexChild {
            index_id: [8; 16],
            child: IndexChild {
                child_id: [3; 16],
                kind: IndexChildKind::Slab,
            },
        },
        Effect::InsertSessionRoot {
            session_ref: [5; 16],
            device: [1; 16],
            object_id: [8; 16],
        },
    ])
    .unwrap();
    rows.apply(&[Effect::RemoveSessionRoot {
        session_ref: [5; 16],
        device: [1; 16],
        object_id: [8; 16],
    }])
    .unwrap();
    assert_eq!(
        rows.object(&[3; 16]).unwrap().unwrap().unreferenced_since,
        Some(now)
    );
    assert!(claim_delete(&rows, [3; 16], now + 1).is_err());
    assert!(claim_delete(&rows, [3; 16], now + RECLAMATION_GRACE_MS).is_ok());
}
#[test]
fn index_chunk_cannot_overfill_declaration() {
    let mut rows = MemRows::new();
    rows.apply(
        &declare_index(
            &rows,
            IndexRegistration {
                declared_at: 0,
                declared_by: [0; 16],
                index_id: [8; 16],
                level: IndexLevel::Leaf,
                child_count: 1,
                set_digest: *blake3::hash(&[3; 16]).as_bytes(),
                finalized: false,
            },
            [1; 16],
        )
        .unwrap(),
    )
    .unwrap();
    let child = IndexChild {
        child_id: [3; 16],
        kind: IndexChildKind::Slab,
    };
    rows.apply(
        register_index_chunk(&rows, [8; 16], &[child.clone(), child])
            .unwrap()
            .effects(),
    )
    .unwrap();
    assert!(register_index_chunk(
        &rows,
        [8; 16],
        &[IndexChild {
            child_id: [4; 16],
            kind: IndexChildKind::Slab
        }]
    )
    .is_err());
    assert!(finalize_index(&rows, [8; 16]).is_ok());
}
#[test]
fn invalid_final_index_chunk_is_refused_without_poisoning() {
    let mut rows = MemRows::new();
    rows.apply(
        &declare_index(
            &rows,
            IndexRegistration {
                declared_at: 0,
                declared_by: [0; 16],
                index_id: [8; 16],
                level: IndexLevel::Leaf,
                child_count: 1,
                set_digest: *blake3::hash(&[3; 16]).as_bytes(),
                finalized: false,
            },
            [1; 16],
        )
        .unwrap(),
    )
    .unwrap();
    let outcome = register_index_chunk(
        &rows,
        [8; 16],
        &[IndexChild {
            child_id: [4; 16],
            kind: IndexChildKind::Slab,
        }],
    )
    .unwrap();
    assert!(matches!(outcome, IndexChunkOutcome::ChildrenMismatch(_)));
    rows.apply(outcome.effects()).unwrap();
    assert!(rows.index_children(&[8; 16], None).unwrap().is_empty());
    assert!(matches!(
        register_index_chunk(
            &rows,
            [8; 16],
            &[IndexChild {
                child_id: [3; 16],
                kind: IndexChildKind::Slab
            }]
        )
        .unwrap(),
        IndexChunkOutcome::Applied(_)
    ));
}
#[test]
fn mem_pending_replacement_and_manifest_union_match_storage() {
    let mut rows = MemRows::new();
    let pending = PendingRow {
        pub_id: [1; 16],
        object_id: [3; 16],
        object_type: 9,
        wire_len: 1,
        wire_b3: [1; 32],
        state: ObjectState::Claimed,
        in_closure: false,
    };
    rows.apply(&[
        Effect::InsertPending(pending.clone()),
        Effect::InsertPending(PendingRow {
            pub_id: [2; 16],
            ..pending
        }),
        Effect::InsertGeneration(generation()),
        Effect::InsertSupport(SupportRow {
            device: [1; 16],
            rank: 1,
            object_id: [2; 16],
            active_entries: 0,
        }),
        Effect::DeleteSupport {
            dev: [1; 16],
            rank: 1,
            id: [2; 16],
        },
    ])
    .unwrap();
    assert!(rows
        .reservation_claims(&[1; 16], None)
        .unwrap()
        .rows
        .is_empty());
    assert_eq!(
        rows.object_generations(&[2; 16], None).unwrap().rows,
        vec![([1; 16], 1)]
    );
}
#[test]
fn mem_remaining_scans_page_and_validate_cursors() {
    let mut rows = MemRows::new();
    for n in 0..300u128 {
        let id = n.to_be_bytes();
        rows.apply(&[
            Effect::InsertReservationHold(ReservationHoldRow {
                pub_id: id,
                object_id: [3; 16],
                kind: ReservationHoldKind::Reuse,
            }),
            Effect::InsertReservation(ReservationRow {
                pub_id: id,
                state: ReservationState::Open,
                bytes: 0,
                unspent_allotment: 0,
                created_at: 0,
                expires_at: 1,
            }),
            Effect::InsertPin(PinRow {
                pin_id: id,
                device: [1; 16],
                rank: 1,
                created_at: 0,
                expires_at: 1,
            }),
            Effect::InsertDelete(DeleteRow {
                object_id: id,
                scheduled_at: 1,
                token: DeleteToken {
                    object_id: id,
                    wire_b3: [1; 32],
                    account_generation: 1,
                    episode_seq: 1,
                },
            }),
        ])
        .unwrap();
    }
    let first = rows.open_holds_on(&[3; 16], None).unwrap();
    assert_eq!(
        rows.open_holds_on(&[3; 16], first.next).unwrap().rows.len(),
        44
    );
    let first = rows.expired_reservations(2, None).unwrap();
    assert_eq!(
        rows.expired_reservations(2, first.next).unwrap().rows.len(),
        44
    );
    let first = rows.expired_pins(2, None).unwrap();
    assert_eq!(rows.expired_pins(2, first.next).unwrap().rows.len(), 44);
    let first = rows.pending_deletes(None).unwrap();
    assert_eq!(rows.pending_deletes(first.next).unwrap().rows.len(), 44);
    assert!(rows.pending_deletes(Some("bogus".into())).is_err());
}
#[test]
fn demotion_honors_live_pin_beyond_first_page_but_not_expired_pins() {
    let mut rows = MemRows::new();
    rows.apply(&[
        Effect::InsertGeneration(generation()),
        Effect::InsertGenerationEntry(GenerationEntryRow {
            device: [1; 16],
            rank: 1,
            entry_pseudonym: [7; 16],
            disposition: 0,
            object_count: 0,
            entry_state: EntryState::Retained,
        }),
    ])
    .unwrap();
    for n in 0..257u128 {
        rows.apply(&[Effect::InsertPin(PinRow {
            pin_id: n.to_be_bytes(),
            device: [1; 16],
            rank: 1,
            created_at: 0,
            expires_at: if n == 256 { 100 } else { 1 },
        })])
        .unwrap();
    }
    assert!(demote_entry(&rows, [1; 16], 1, [7; 16], 2).is_err());
    assert!(demote_entry(&rows, [1; 16], 1, [7; 16], 100).is_ok());
}
#[test]
fn acquiring_new_term_requests_persistence() {
    use engram_core::cloud::session_lease::*;
    let result = transition(
        ClientState {
            lease: LeaseState::TakeoverVerify,
            ..ClientState::default()
        },
        LeaseEvent::AcquireSucceeded { term: 2 },
    );
    assert!(result.effects.contains(&LeaseEffect::Persist));
}
#[test]
fn sync_challenge_expires_at_its_deadline() {
    use engram_core::cloud::sync::*;
    let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let challenge = issue_challenge(
        &[2; 32],
        [3; 16],
        key.verifying_key().to_bytes(),
        1,
        [4; 16],
    );
    let now = challenge.expires_at_ms;
    let request = sign_request(&key, challenge, now, [5; 32]);
    let enrolled = [device_pseudonym(&key.verifying_key().to_bytes())].into();
    assert_eq!(
        verify_request(&[2; 32], &enrolled, &request, now),
        Err(SyncError::ChallengeExpired)
    );
}
#[test]
fn account_expiry_keeps_live_upload_charge() {
    use engram_core::cloud::{
        account::{AccountDo, UploadBinding},
        types::Envelope,
    };
    let mut rows = AccountDo::new(100);
    rows.roster.insert(1, false);
    let env = Envelope {
        device: 1,
        account_generation: rows.generation,
        idem: 1,
        attempt: 1,
    };
    rows.reserve_with_uploads(&env, 1, 1, 40, &Default::default(), &[3].into());
    let binding = UploadBinding {
        pub_id: Some(1),
        attempt: 1,
        object_type: 9,
        bytes: 10,
        wire_b3: 1,
    };
    rows.put_claim(&Envelope { idem: 2, ..env }, 3, binding);
    rows.put_finalize(&Envelope { idem: 3, ..env }, 3, binding);
    rows.tick(24);
    assert_eq!(rows.used_bytes, 10);
}

#[test]
fn generation_delete_requires_server_clock() {
    use engram_core::cloud::reclamation::delete_generation;
    let mut rows = MemRows::new();
    let mut gen = generation();
    gen.state = GenerationState::Deleting(None);
    let mut manifest = object([2; 16]);
    manifest.object_type = engram_core::envelope::ObjectType::Manifest as u8;
    rows.apply(&[
        Effect::InsertGeneration(gen),
        Effect::InsertObject(manifest),
    ])
    .unwrap();
    assert!(delete_generation(&rows, [1; 16], 1).is_err());
    rows.set_request_time(RECLAMATION_GRACE_MS + 5);
    rows.apply(&delete_generation(&rows, [1; 16], 1).unwrap())
        .unwrap();
    assert!(claim_delete(&rows, [2; 16], RECLAMATION_GRACE_MS + 6).is_err());
}
#[test]
fn unfinished_index_digest_mismatch_cleans_up_and_correct_retry_finalizes() {
    let mut rows = MemRows::new();
    let declaration = IndexRegistration {
        declared_at: 0,
        declared_by: [0; 16],
        index_id: [8; 16],
        level: IndexLevel::Leaf,
        child_count: 1,
        set_digest: *blake3::hash(&[3; 16]).as_bytes(),
        finalized: false,
    };
    rows.apply(&declare_index(&rows, declaration, [1; 16]).unwrap())
        .unwrap();
    // Simulate an interrupted upload written before completing chunks were
    // digest-checked. Finalization must still repair that stored poison.
    rows.apply(&[Effect::InsertIndexChild {
        index_id: [8; 16],
        child: IndexChild {
            child_id: [4; 16],
            kind: IndexChildKind::Slab,
        },
    }])
    .unwrap();
    let outcome = finalize_index(&rows, [8; 16]).unwrap();
    assert!(matches!(outcome, IndexFinalizeOutcome::ChildrenMismatch(_)));
    rows.apply(outcome.effects()).unwrap();
    assert!(rows.index_children(&[8; 16], None).unwrap().is_empty());
    assert!(session_settle_heads_needed(&rows, &[1; 16], &[[8; 16]], 1).is_err());
    rows.apply(
        register_index_chunk(
            &rows,
            [8; 16],
            &[IndexChild {
                child_id: [3; 16],
                kind: IndexChildKind::Slab,
            }],
        )
        .unwrap()
        .effects(),
    )
    .unwrap();
    let outcome = finalize_index(&rows, [8; 16]).unwrap();
    assert!(matches!(outcome, IndexFinalizeOutcome::Finalized(_)));
    rows.apply(outcome.effects()).unwrap();
    assert!(
        rows.index_registration(&[8; 16])
            .unwrap()
            .unwrap()
            .finalized
    );
}
#[test]
fn unfinished_index_sweep_preserves_finalized_membership() {
    let mut rows = MemRows::new();
    rows.set_request_time(5);
    for id in [[8; 16], [9; 16]] {
        rows.apply(
            &declare_index(
                &rows,
                IndexRegistration {
                    declared_at: 0,
                    declared_by: [0; 16],
                    index_id: id,
                    level: IndexLevel::Leaf,
                    child_count: 0,
                    set_digest: *blake3::hash(&[]).as_bytes(),
                    finalized: false,
                },
                [1; 16],
            )
            .unwrap(),
        )
        .unwrap();
    }
    rows.apply(finalize_index(&rows, [9; 16]).unwrap().effects())
        .unwrap();
    assert!(
        sweep_unfinished_indexes(&rows, UNFINISHED_INDEX_TTL_MS + 4, None)
            .unwrap()
            .0
            .is_empty()
    );
    rows.apply(
        &sweep_unfinished_indexes(&rows, UNFINISHED_INDEX_TTL_MS + 5, None)
            .unwrap()
            .0,
    )
    .unwrap();
    assert!(rows.index_registration(&[8; 16]).unwrap().is_none());
    assert!(
        rows.index_registration(&[9; 16])
            .unwrap()
            .unwrap()
            .finalized
    );
}

#[test]
fn restored_live_pin_blocks_delete_confirmation_after_claim() {
    use engram_core::cloud::reclamation::confirm_delete;
    let mut rows = MemRows::new();
    rows.apply(&[
        Effect::InsertObject(object([3; 16])),
        Effect::InsertGeneration(generation()),
        Effect::InsertSupport(SupportRow {
            device: [1; 16],
            rank: 1,
            object_id: [3; 16],
            active_entries: 0,
        }),
    ])
    .unwrap();
    let now = RECLAMATION_GRACE_MS + 2;
    rows.apply(&claim_delete(&rows, [3; 16], now).unwrap())
        .unwrap();
    let token = rows.delete_claim(&[3; 16]).unwrap().unwrap().token;
    rows.apply(&[Effect::InsertPin(PinRow {
        pin_id: [9; 16],
        device: [1; 16],
        rank: 1,
        created_at: now,
        expires_at: now + 1,
    })])
    .unwrap();
    assert!(
        matches!(confirm_delete(&rows,&token,now),Err(RowsError::Conflict(code)) if code=="object_generation_pinned")
    );
    assert!(confirm_delete(&rows, &token, now + 1).is_err()); // Missing quota, not expired evidence.
}
#[test]
fn publication_tasks_are_independent_and_earliest_deadline_wins() {
    let mut rows = MemRows::new();
    let a = object_cursor(&[1; 16]);
    let b = object_cursor(&[2; 16]);
    rows.apply(&[
        Effect::SetTask(TaskRow {
            kind: TaskKind::HeadCas,
            cursor: Some(format!("{a}|0")),
            deadline: 5,
        }),
        Effect::SetTask(TaskRow {
            kind: TaskKind::HeadCas,
            cursor: Some(format!("{b}|0")),
            deadline: 10,
        }),
    ])
    .unwrap();
    assert_eq!(rows.task(TaskKind::HeadCas).unwrap().unwrap().deadline, 5);
    rows.apply(&[
        Effect::ClearStagedSettlement([1; 16]),
        Effect::ClearTask(TaskKind::HeadCas),
    ])
    .unwrap();
    assert_eq!(rows.task(TaskKind::HeadCas).unwrap().unwrap().deadline, 10);
}
#[test]
fn sql_integer_boundary_is_refused_by_name_in_core() {
    use engram_core::cloud::reconstruction::{admit_reconstructed_payload, SurvivingPayload};
    let rows = MemRows::new();
    let payload = SurvivingPayload {
        object_id: [3; 16],
        object_type: 9,
        wire_len: MAX_SQL_INTEGER + 1,
        wire_b3: [1; 32],
    };
    assert!(
        matches!(admit_reconstructed_payload(&rows,payload,None,1),Err(engram_core::cloud::reconstruction::ReconstructionError::Rows(RowsError::InvalidInput(code))) if code=="wire_len_outside_sql_integer_range")
    );
}

#[test]
fn deleting_support_preserves_manifest_generation_membership() {
    let mut rows = MemRows::new();
    rows.apply(&[
        Effect::InsertGeneration(generation()),
        Effect::InsertSupport(SupportRow {
            device: [1; 16],
            rank: 1,
            object_id: [2; 16],
            active_entries: 0,
        }),
        Effect::DeleteSupport {
            dev: [1; 16],
            rank: 1,
            id: [2; 16],
        },
    ])
    .unwrap();
    assert_eq!(
        rows.object_generations(&[2; 16], None).unwrap().rows,
        vec![([1; 16], 1)]
    );
}
#[test]
fn account_delete_confirmation_refuses_quota_underflow() {
    use engram_core::cloud::account::{
        AccountDo, DeleteEntry, ObjectRow as ModelObject, ObjectState as ModelState, OpResult,
    };
    let mut rows = AccountDo::new(100);
    let token = DeleteEntry {
        account_generation: rows.generation,
        delete_token: 1,
        object_type: 9,
        bytes: 10,
        wire_b3: 1,
    };
    rows.objects.insert(
        3,
        ModelObject {
            bytes: 10,
            pin_count: 0,
            object_type: 9,
            upload_seq: 0,
            wire_b3: 1,
            state: ModelState::DeletePending,
        },
    );
    rows.pending_r2_delete.insert(3, token);
    assert!(matches!(
        rows.delete_confirm(rows.generation, 3, token),
        OpResult::Denied(_)
    ));
    assert!(rows.objects.contains_key(&3));
}

#[test]
fn a_completing_chunk_clears_partial_poison_and_correct_retry_finalizes() {
    let mut rows = MemRows::new();
    let mut hash = blake3::Hasher::new();
    hash.update(&[3; 16]);
    hash.update(&[4; 16]);
    rows.apply(
        &declare_index(
            &rows,
            IndexRegistration {
                declared_at: 0,
                declared_by: [0; 16],
                index_id: [8; 16],
                level: IndexLevel::Leaf,
                child_count: 2,
                set_digest: *hash.finalize().as_bytes(),
                finalized: false,
            },
            [1; 16],
        )
        .unwrap(),
    )
    .unwrap();
    rows.apply(&[Effect::InsertIndexChild {
        index_id: [8; 16],
        child: IndexChild {
            child_id: [99; 16],
            kind: IndexChildKind::Slab,
        },
    }])
    .unwrap();
    let a = IndexChild {
        child_id: [3; 16],
        kind: IndexChildKind::Slab,
    };
    let b = IndexChild {
        child_id: [4; 16],
        kind: IndexChildKind::Slab,
    };
    let refusal = register_index_chunk(&rows, [8; 16], std::slice::from_ref(&a)).unwrap();
    assert!(matches!(refusal, IndexChunkOutcome::ChildrenMismatch(_)));
    rows.apply(refusal.effects()).unwrap();
    assert!(rows.index_children(&[8; 16], None).unwrap().is_empty());
    for child in [a, b] {
        rows.apply(
            register_index_chunk(&rows, [8; 16], &[child])
                .unwrap()
                .effects(),
        )
        .unwrap();
    }
    rows.apply(finalize_index(&rows, [8; 16]).unwrap().effects())
        .unwrap();
    assert!(
        rows.index_registration(&[8; 16])
            .unwrap()
            .unwrap()
            .finalized
    );
}

#[test]
fn reattestation_preserves_observed_edge_counts_on_existing_entries() {
    let mut rows = MemRows::new();
    rows.apply(&[
        Effect::UpdateRoster(RosterState {
            devices: vec![[1; 16], [2; 16]],
        }),
        Effect::InsertGeneration(generation()),
        Effect::InsertObject(object([3; 16])),
        Effect::InsertGenerationEntry(GenerationEntryRow {
            device: [1; 16],
            rank: 1,
            entry_pseudonym: [7; 16],
            disposition: 0,
            object_count: 5,
            entry_state: EntryState::Retained,
        }),
    ])
    .unwrap();
    rows.apply(&begin_reconstruction(&rows, 1).unwrap())
        .unwrap();
    rows.apply(
        &reattest_with_restored_pin(
            &rows, [1; 16], [1; 16], 1, [7; 16], [3; 16], [9; 16], 2, 100,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        rows.entry_edges_seen[&([1; 16], 1, [7; 16])],
        1,
        "only the observed new edge is counted"
    );
    assert!(
        rows.entry_edge_count_mismatch(&[1; 16], 1).unwrap(),
        "missing old edges remain visible"
    );
}
