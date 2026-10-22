use engram_core::cloud::reclamation::{
    assert_quota_invariant, claim_delete, confirm_delete, delete_generation, demote_entry,
};

/// Grace window every non-session delete claim must be past (section 7.3 of CLOUD_PLANE_V2_RECLAMATION.md).
const G: u64 = engram_core::cloud::reclamation::RECLAMATION_GRACE_MS;
use engram_core::cloud::rows::{
    AccountRows, DeleteRow, Effect, EntryState, GenerationEntryRow, GenerationRow, GenerationState,
    IdSet, MemRows, ObjectRow, ObjectState, PinRow, Registers, SupportRow,
};

fn object(id: u8, wire_len: u64) -> ObjectRow {
    ObjectRow {
        object_id: [id; 16],
        object_type: engram_core::envelope::ObjectType::PageMap as u8,
        state: ObjectState::Live,
        wire_len,
        wire_b3: [id; 32],
        upload_seq: u64::from(id),
        refcount: 1,
        unreferenced_since: Some(0),
        session_provenance: None,
        claim_expiry: None,
    }
}

fn retained_entry_rows(pin_expires_at: Option<u64>) -> MemRows {
    let device = [31; 16];
    let entry = [32; 16];
    let object_id = [33; 16];
    let mut rows = MemRows::new();
    let mut effects = vec![
        Effect::InsertObject(ObjectRow {
            object_id,
            object_type: engram_core::envelope::ObjectType::PageMap as u8,
            state: ObjectState::Live,
            wire_len: 10,
            wire_b3: [34; 32],
            upload_seq: 1,
            refcount: 1,
            unreferenced_since: None,
            session_provenance: None,
            claim_expiry: None,
        }),
        Effect::InsertGeneration(GenerationRow {
            device,
            rank: 1,
            manifest_id: [35; 16],
            commit_hash: [36; 32],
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
            object_count: 1,
            entry_state: EntryState::Retained,
        }),
        Effect::InsertSupport(SupportRow {
            device,
            rank: 1,
            object_id,
            active_entries: 1,
        }),
        Effect::InsertEntrySupport {
            dev: device,
            rank: 1,
            entry,
            id: object_id,
        },
    ];
    if let Some(expires_at) = pin_expires_at {
        effects.push(Effect::InsertPin(PinRow {
            pin_id: [37; 16],
            device,
            rank: 1,
            created_at: 0,
            expires_at,
        }));
    }
    rows.apply(&effects).unwrap();
    rows
}

fn delete_candidate(state: ObjectState, refcount: u64, unreferenced_since: Option<u64>) -> MemRows {
    let mut rows = MemRows::new();
    rows.apply(&[
        Effect::InsertObject(ObjectRow {
            object_id: [41; 16],
            object_type: engram_core::envelope::ObjectType::PageMap as u8,
            state,
            wire_len: 10,
            wire_b3: [42; 32],
            upload_seq: 1,
            refcount,
            unreferenced_since,
            session_provenance: None,
            claim_expiry: None,
        }),
        Effect::UpdateRegisters(Registers {
            used_bytes: 10,
            quota_bytes: 100,
            current_rank: 0,
            ..Registers::default()
        }),
    ])
    .unwrap();
    rows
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
    let mut manifest = object(20, 0);
    manifest.object_type = engram_core::envelope::ObjectType::Manifest as u8;
    manifest.refcount = 0;
    let mut rows = MemRows::new();
    rows.apply(&[
        Effect::InsertObject(manifest.clone()),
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
            ..Registers::default()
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
        assert_eq!(
            rows.support(&device, 1, &IdSet::new(vec![*id]).unwrap())
                .unwrap()[0]
                .active_entries,
            0
        );
    }

    // While the entry is Quarantined it is still in the protective set, so
    // its objects cannot be claimed yet (§4: claimable only once every entry
    // holding them has left Quarantined).
    for id in ids.iter() {
        assert_eq!(
            claim_delete(&rows, *id, G + 10),
            Err(engram_core::cloud::rows::RowsError::Conflict(
                "object_protectively_referenced".into()
            ))
        );
    }
    rows.apply(&[Effect::UpdateEntryState {
        dev: device,
        rank: 1,
        entry,
        state: EntryState::Retired,
    }])
    .unwrap();
    for id in ids.iter() {
        rows.apply(&claim_delete(&rows, *id, G + 10).unwrap())
            .unwrap();
    }
    used_after_each_step.push(rows.registers().unwrap().used_bytes);
    // R2 delete execution is external I/O and deliberately has no row/quota effect.
    used_after_each_step.push(rows.registers().unwrap().used_bytes);

    for id in ids.iter() {
        rows.apply(
            &confirm_delete(
                &rows,
                &rows.delete_claim(id).unwrap().unwrap().token,
                G + 11,
            )
            .unwrap(),
        )
        .unwrap();
    }
    used_after_each_step.push(rows.registers().unwrap().used_bytes);
    // Intent revoke also performs only external idempotent I/O.
    used_after_each_step.push(rows.registers().unwrap().used_bytes);

    assert_eq!(
        rows.object(&manifest.object_id).unwrap().unwrap().state,
        ObjectState::Live,
        "retiring every entry must not retire the generation manifest"
    );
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
    rows.set_request_time(G + 1);
    rows.apply(&delete_generation(&rows, device, 1).unwrap())
        .unwrap();
    used_after_each_step.push(rows.registers().unwrap().used_bytes);

    assert_eq!(
        used_after_each_step,
        vec![total_wire, total_wire, total_wire, 0, 0, 0]
    );
    assert_eq!(rows.generation(&device, 1).unwrap(), None);
    assert_eq!(
        rows.object(&manifest.object_id).unwrap().unwrap().state,
        ObjectState::DeletePending
    );
    assert!(rows
        .object_generations(&manifest.object_id, None)
        .unwrap()
        .rows
        .is_empty());
    for id in ids.iter() {
        assert_eq!(
            rows.object(id).unwrap().unwrap().state,
            ObjectState::Deleted
        );
    }
    assert_quota_invariant(&rows, &ids).unwrap();
}

/// The grace length is a storage policy decision, so its value is pinned here
/// in days, independently of the constant: changing it must turn this red.
/// Both sides of the boundary are checked, so a longer or a shorter grace
/// fails as surely as a missing one.
#[test]
fn deletion_becomes_eligible_seven_days_after_the_last_reference_and_not_before() {
    const SEVEN_DAYS_MS: u64 = 7 * 24 * 60 * 60 * 1000;
    let since = 1_000;
    let rows = delete_candidate(ObjectState::Live, 0, Some(since));
    assert_eq!(
        claim_delete(&rows, [41; 16], since + SEVEN_DAYS_MS - 1),
        Err(engram_core::cloud::rows::RowsError::Conflict(
            "delete_grace_not_elapsed".into()
        )),
        "one millisecond short of seven days the object is still in grace"
    );
    assert!(
        claim_delete(&rows, [41; 16], since + SEVEN_DAYS_MS).is_ok(),
        "deletion must become eligible exactly seven days after the last reference"
    );
}

#[test]
fn quota_and_reclamation_guards_cover_independent_refusal_arms() {
    let mut wrong_quota = delete_candidate(ObjectState::Live, 0, Some(0));
    wrong_quota
        .apply(&[Effect::UpdateRegisters(Registers {
            used_bytes: 9,
            quota_bytes: 100,
            current_rank: 0,
            ..Registers::default()
        })])
        .unwrap();
    assert!(assert_quota_invariant(&wrong_quota, &IdSet::new(vec![[41; 16]]).unwrap()).is_err());

    // Each refusal names its code. A never-unreferenced object is refused by
    // the candidate check and ALSO by the grace check after it, so a bare
    // `is_err()` stays green with the candidate check's arm deleted.
    let refused = |rows: &MemRows, now: u64| match claim_delete(rows, [41; 16], now) {
        Err(engram_core::cloud::rows::RowsError::Conflict(code)) => code,
        other => panic!("expected a named conflict, got {other:?}"),
    };
    assert_eq!(
        refused(&delete_candidate(ObjectState::Claimed, 0, Some(0)), G + 10),
        "object_not_delete_candidate"
    );
    assert_eq!(
        refused(&delete_candidate(ObjectState::Live, 1, Some(0)), G + 10),
        "object_not_delete_candidate"
    );
    assert_eq!(
        refused(&delete_candidate(ObjectState::Live, 0, None), G + 10),
        "object_not_delete_candidate"
    );
    assert_eq!(
        refused(&delete_candidate(ObjectState::Live, 0, Some(11)), G + 10),
        "delete_grace_not_elapsed"
    );
    assert!(claim_delete(
        &delete_candidate(ObjectState::Live, 0, Some(9)),
        [41; 16],
        G + 10
    )
    .is_ok());
    // Inside the grace window the claim is refused whatever time a caller
    // passes that is not yet `unreferenced_since + grace`.
    assert_eq!(
        claim_delete(
            &delete_candidate(ObjectState::Live, 0, Some(9)),
            [41; 16],
            G + 8
        ),
        Err(engram_core::cloud::rows::RowsError::Conflict(
            "delete_grace_not_elapsed".into()
        ))
    );

    // The token matches the object's digest and the account's generation, so
    // the object's state and the presence of the delete row are the only
    // things that differ between the refused arms and the accepted control.
    // With a mismatched digest every arm is refused for the digest instead.
    let token = engram_core::cloud::rows::DeleteToken {
        object_id: [41; 16],
        wire_b3: [42; 32],
        account_generation: 0,
        episode_seq: 1,
    };
    let with_delete_row = |state: ObjectState| {
        let mut rows = delete_candidate(state, 0, Some(0));
        rows.apply(&[Effect::InsertDelete(DeleteRow {
            object_id: [41; 16],
            scheduled_at: 10,
            token: token.clone(),
        })])
        .unwrap();
        rows
    };
    assert!(
        confirm_delete(&with_delete_row(ObjectState::DeletePending), &token, 11).is_ok(),
        "control: a delete-pending object with its delete row confirms"
    );
    let mismatch = Err(engram_core::cloud::rows::RowsError::Conflict(
        "delete_token_mismatch".into(),
    ));
    assert_eq!(
        confirm_delete(&with_delete_row(ObjectState::Live), &token, 11),
        mismatch,
        "an object that is not delete-pending must not confirm"
    );
    assert_eq!(
        confirm_delete(
            &delete_candidate(ObjectState::DeletePending, 0, Some(0)),
            &token,
            11
        ),
        mismatch,
        "a token with no delete row must not confirm"
    );
}

#[test]
fn demotion_uses_strict_pin_expiry_and_decrements_support() {
    assert!(demote_entry(&retained_entry_rows(Some(11)), [31; 16], 1, [32; 16], 10).is_err());
    for expires_at in [9, 10] {
        let mut rows = retained_entry_rows(Some(expires_at));
        rows.apply(&demote_entry(&rows, [31; 16], 1, [32; 16], 10).unwrap())
            .unwrap();
        assert_eq!(
            rows.support(&[31; 16], 1, &IdSet::new(vec![[33; 16]]).unwrap())
                .unwrap()[0]
                .active_entries,
            0
        );
    }
}

#[test]
fn delete_episodes_reject_stale_reused_and_cross_account_tokens() {
    let mut rows = delete_candidate(ObjectState::Live, 0, Some(0));
    rows.apply(&claim_delete(&rows, [41; 16], G + 10).unwrap())
        .unwrap();
    let first = rows.delete_claim(&[41; 16]).unwrap().unwrap().token;
    assert_eq!(first.episode_seq, 1);
    assert!(claim_delete(&rows, [41; 16], G + 10).is_err());
    let mut forged = first.clone();
    forged.account_generation += 1;
    assert!(confirm_delete(&rows, &forged, G + 11).is_err());
    forged = first.clone();
    forged.wire_b3[0] ^= 1;
    assert!(confirm_delete(&rows, &forged, G + 11).is_err());
    // The forged tokens above are refused because they differ from the stored
    // delete row, before the generation fence is consulted. The fence is
    // reached by the GENUINE token once the account's generation moves on
    // under it, as a reseed between claim and confirm would.
    let mut reseeded = rows.clone();
    reseeded
        .apply(&[Effect::UpdateRegisters(Registers {
            account_generation: rows.registers().unwrap().account_generation + 1,
            ..rows.registers().unwrap()
        })])
        .unwrap();
    assert_eq!(
        confirm_delete(&reseeded, &first, G + 11),
        Err(engram_core::cloud::rows::RowsError::Conflict(
            "delete_token_mismatch".into()
        )),
        "a delete token from an earlier account generation must not confirm"
    );
    // Control: the same token on the un-reseeded rows confirms.
    rows.apply(&confirm_delete(&rows, &first, G + 11).unwrap())
        .unwrap();
    assert!(confirm_delete(&rows, &first, G + 12).is_err());
    rows.apply(&[
        Effect::UpdateObjectState {
            id: [41; 16],
            state: ObjectState::Live,
        },
        Effect::UpdateRegisters(Registers {
            used_bytes: 10,
            ..rows.registers().unwrap()
        }),
    ])
    .unwrap();
    rows.apply(&claim_delete(&rows, [41; 16], G + 12).unwrap())
        .unwrap();
    let second = rows.delete_claim(&[41; 16]).unwrap().unwrap().token;
    assert_eq!(second.episode_seq, 2);
    assert!(confirm_delete(&rows, &first, G + 13).is_err());
    assert!(confirm_delete(&rows, &second, G + 13).is_ok());
}

#[test]
fn session_reclaim_respects_episode_boundary_and_shared_quota() {
    use engram_core::cloud::rows::{session_claim, RowsError, SessionProvenance};
    let mut rows = MemRows::new();
    rows.apply(&[Effect::UpdateRegisters(Registers {
        quota_bytes: 10,
        ..Registers::default()
    })])
    .unwrap();
    let mut claim = object(70, 10);
    claim.session_provenance = Some(SessionProvenance {
        session_ref: [1; 16],
        claim_seq: 1,
        first_seq: 1,
        last_seq: 2,
        account_generation: 0,
        key_epoch: 1,
    });
    claim.claim_expiry = Some(100);
    rows.apply(&session_claim(&rows, claim.clone(), 1).unwrap())
        .unwrap();
    let mut competing = claim.clone();
    competing.object_id = [71; 16];
    competing.session_provenance.as_mut().unwrap().session_ref = [2; 16];
    assert!(
        matches!(session_claim(&rows, competing, 1), Err(RowsError::Conflict(code)) if code == "storage_ceiling_exceeded")
    );
    assert_eq!(rows.registers().unwrap().used_bytes, 10);
    rows.apply(&[
        Effect::UpdateObjectState {
            id: claim.object_id,
            state: ObjectState::DeletePending,
        },
        Effect::UpdateObjectUnreferencedSince {
            id: claim.object_id,
            at: Some(2),
        },
    ])
    .unwrap();
    rows.apply(&session_claim(&rows, claim.clone(), 3).unwrap())
        .unwrap();
    assert_eq!(
        rows.object(&claim.object_id).unwrap().unwrap().state,
        ObjectState::Claimed
    );
    assert_eq!(rows.registers().unwrap().used_bytes, 10);
    rows.apply(&[
        Effect::UpdateObjectState {
            id: claim.object_id,
            state: ObjectState::DeletePending,
        },
        Effect::UpdateObjectUnreferencedSince {
            id: claim.object_id,
            at: Some(4),
        },
        // The expiry sweep's record for a lapsed claim no head named, which
        // lets `claim_delete` take it without grace once the claim expired.
        Effect::SetSessionClaimFate {
            id: claim.object_id,
            fate: engram_core::cloud::rows::SessionClaimFate::Abandoned,
        },
    ])
    .unwrap();
    assert!(claim_delete(&rows, claim.object_id, 99).is_err());
    rows.apply(&claim_delete(&rows, claim.object_id, 100).unwrap())
        .unwrap();
    let token = rows.delete_claim(&claim.object_id).unwrap().unwrap().token;
    claim.claim_expiry = Some(200);
    assert!(
        matches!(session_claim(&rows, claim, 101), Err(RowsError::Conflict(code)) if code == "delete_pending_reuse")
    );
    assert!(confirm_delete(&rows, &token, 180_099).is_err());
    rows.apply(&confirm_delete(&rows, &token, 180_100).unwrap())
        .unwrap();
    assert_eq!(rows.registers().unwrap().used_bytes, 0);
}

#[test]
fn manifest_is_not_an_entry_reclamation_candidate() {
    for state in [ObjectState::Live, ObjectState::ProtectedUnknown] {
        let mut rows = MemRows::new();
        let mut manifest = object(91, 10);
        manifest.object_type = engram_core::envelope::ObjectType::Manifest as u8;
        manifest.state = state;
        manifest.refcount = 0;
        rows.apply(&[Effect::InsertObject(manifest)]).unwrap();
        assert_eq!(
            claim_delete(&rows, [91; 16], G + 100),
            Err(engram_core::cloud::rows::RowsError::Conflict(
                "manifest_requires_generation_delete".into()
            ))
        );
        assert_eq!(rows.object(&[91; 16]).unwrap().unwrap().state, state);
        assert!(rows.delete_claim(&[91; 16]).unwrap().is_none());
    }
    let mut rows = MemRows::new();
    let mut manifest = object(91, 10);
    manifest.object_type = engram_core::envelope::ObjectType::Manifest as u8;
    manifest.state = ObjectState::DeletePending;
    manifest.refcount = 0;
    rows.apply(&[Effect::InsertObject(manifest)]).unwrap();
    rows.apply(&claim_delete(&rows, [91; 16], G + 100).unwrap())
        .unwrap();
    assert!(rows.delete_claim(&[91; 16]).unwrap().is_some());
}

#[test]
fn delete_confirm_refuses_an_object_attested_as_a_session_root_after_its_claim() {
    let mut rows = delete_candidate(ObjectState::Live, 0, Some(0));
    rows.apply(&claim_delete(&rows, [41; 16], G + 10).unwrap())
        .unwrap();
    let token = rows.delete_claim(&[41; 16]).unwrap().unwrap().token;
    // A session attests the object as one of its roots after the claim.
    rows.apply(&[Effect::InsertSessionRoot {
        session_ref: [7; 16],
        device: [8; 16],
        object_id: [41; 16],
    }])
    .unwrap();
    assert_eq!(
        confirm_delete(&rows, &token, G + 11),
        Err(engram_core::cloud::rows::RowsError::Conflict(
            "session_root_protected".into()
        ))
    );
}
