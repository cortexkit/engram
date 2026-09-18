//! Gateway transition disposition at baseline `8795b18`.
//!
//! This record is intentionally committed before the row-backed publish implementation.  Every
//! production function in `engram-core/src/cloud/gateway.rs` whose responsibility is sync,
//! reclamation, reconstruction, or account-side session handling has exactly one terminal
//! disposition below. The named destination modules belong to the remaining row-backed gateway
//! migration; after that move, handlers call the pure decisions retained in `gateway.rs` and never
//! hydrate an account-wide `Gateway`.
//!
//! `GatewayState` and `Gateway::load` cannot be removed while the non-publish v1 routes still
//! compile. Their deletion is therefore part of the terminal row-backed cutover, together with
//! these remaining production consumers: `engram-worker/src/sql_state.rs::load`,
//! `engram-worker/src/sql_state.rs::migrate_v2`,
//! `engram-worker/src/sql_state.rs::migrate_v3_schema`,
//! `engram-worker/src/account_do.rs::EngramAccountDo::checkout_wide_gateway`,
//! `engram-worker/src/account_do.rs::EngramAccountDo::load_wide_state`, and the non-publish arms of
//! `engram-worker/src/account_do.rs::EngramAccountDo::handle_explicit_wide_op`.
//!
//! ## Sync
//!
//! There is no sync function resident in `gateway.rs` at `8795b18`; the v1 projected-head recovery
//! lives outside this file.  The row-backed implementation therefore starts in the named new module
//! `engram-core/src/cloud/sync_v2.rs`.
//!
//! ## Reclamation
//!
//! | `gateway.rs` function | disposition |
//! |---|---|
//! | `registry_state_protects_generic_gc` | rewritten in place as a pure lifecycle decision called by `reclamation_v2.rs` |
//! | `retired_object_tombstone` | rewritten in place as a pure tombstone encoder called by `reclamation_v2.rs` |
//! | `retired_object_tombstone_token` | rewritten in place as a pure tombstone decoder called by `reclamation_v2.rs` |
//! | `manifest_retire_plan_digest` | deleted; v2 has no client-authored retirement plan |
//! | `gc_snapshot_page_digest` | deleted; v2 has no client-authored GC snapshot |
//! | `expired_reservation_refund` | rewritten in place as a pure quota decision called by `reclamation_v2.rs` |
//! | `expired_reservation_delete_entry` | rewritten in place as a pure delete-row decision called by `reclamation_v2.rs` |
//! | `Gateway::mark_retired` | deleted with account-wide dirty tracking |
//! | `Gateway::mark_delete_queue` | deleted with account-wide dirty tracking |
//! | `Gateway::mark_generation_registry` | deleted with the v1 retention registry |
//! | `Gateway::mark_delete_attribution` | deleted with client-authored delete attribution |
//! | `Gateway::mark_retire_receipt` | deleted with client-authored retirement plans |
//! | `Gateway::mark_rank_hi` | deleted with the v1 retention registry |
//! | `Gateway::bump_registry_generation` | deleted with the v1 retention registry |
//! | `Gateway::active_quarantines` | moved to `engram-core/src/cloud/reclamation_v2.rs` |
//! | `Gateway::inventory` | deleted; v2 has no lease-cut inventory route |
//! | `Gateway::snapshot_protected_ids` | deleted; row indexes replace account snapshots |
//! | `Gateway::snapshot_rows` | deleted; row indexes replace account snapshots |
//! | `Gateway::snapshot_digest_material` | deleted with GC snapshots |
//! | `Gateway::snapshot_digest` | deleted with GC snapshots |
//! | `Gateway::snapshot_page_inner` | deleted with GC snapshots |
//! | `Gateway::gc_snapshot` | deleted with `/gc-snapshot` |
//! | `Gateway::gc_preview` | deleted with `/gc-preview` |
//! | `Gateway::validate_delete_token` | moved to `engram-core/src/cloud/reclamation_v2.rs` |
//! | `Gateway::confirm_r2_delete` | moved to `engram-core/src/cloud/reclamation_v2.rs` |
//! | `Gateway::release_pin_counts` | deleted; row effects update support counts |
//! | `Gateway::bump_pin_protection_generation` | deleted; row task state supplies the fence |
//! | `Gateway::bump_gc_protection_generation` | deleted; row task state supplies the fence |
//! | `Gateway::expire_restore_pins` | moved to `engram-core/src/cloud/reclamation_v2.rs` |
//! | `Gateway::lease_acquire` | deleted; v2 has one server-owned scheduler |
//! | `Gateway::lease_renew` | deleted; v2 has one server-owned scheduler |
//! | `Gateway::lease_release` | deleted; v2 has one server-owned scheduler |
//! | `Gateway::gc_plan` | deleted; v2 has no client-authored GC plan |
//! | `Gateway::gc_unquarantine` | deleted; rescue is a server-owned row task |
//! | `Gateway::manifest_retire` | deleted; retirement is a server-owned row task |
//! | `Gateway::is_protected_outside_entry` | deleted; row reverse indexes answer this predicate |
//! | `Gateway::manifest_rescue` | deleted; rescue is a server-owned row task |
//! | `Gateway::retention_policy_set` | moved to `engram-core/src/cloud/reclamation_v2.rs` |
//! | `Gateway::register_historical` | deleted with retention migration |
//! | `Gateway::revalidate_retained_closures` | deleted with retention migration |
//! | `Gateway::registration_complete` | deleted with retention migration |
//! | `Gateway::migration_exclude` | deleted with retention migration |
//! | `Gateway::registry_projection` | deleted with `/registry-projection` |
//! | `Gateway::expire_reservations` | moved to `engram-core/src/cloud/reclamation_v2.rs` |
//! | `Gateway::head_rank` | deleted; keyed row reads replace the v1 registry projection |
//! | `Gateway::in_window` | rewritten in place as a pure retention-window decision called by `reclamation_v2.rs` |
//! | `Gateway::entry_pinned` | deleted; `pins_on` is the row-indexed source of truth |
//! | `Gateway::registry_protected_ids` | deleted with the v1 retention registry |
//! | `Gateway::root_is_exclusive` | deleted; row reverse indexes answer this predicate |
//! | `Gateway::demote_out_of_window` | moved to `engram-core/src/cloud/reclamation_v2.rs` |
//!
//! Restore-pin request parsing and its pure fence helpers are restore-route residents, not
//! reclamation residents, so they are intentionally outside this inventory.
//!
//! ## Reconstruction
//!
//! | `gateway.rs` function | disposition |
//! |---|---|
//! | `Gateway::reseed_inventory_pending` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::reseed_register_object` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::reseed_register_retired` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::set_reconstruction_cursor` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::set_reconstruction_used_bytes` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::complete_reseed_inventory` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::do_reseed` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::reseed_confirm` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//! | `Gateway::reseed_override` | moved to `engram-core/src/cloud/reconstruction_v2.rs` |
//!
//! ## Account-side session handling
//!
//! | `gateway.rs` function | disposition |
//! |---|---|
//! | `parse_session_ref` | rewritten in place as a pure parser called by `session_v2.rs` |
//! | `session_op_class` | rewritten in place as a pure operation classifier called by `session_v2.rs` |
//! | `verify_put_claim_fences` | rewritten in place as a pure claim decision called by publish and `session_v2.rs` |
//! | `Gateway::mint_handle_key` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::session_register` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::session_register_retry` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::refresh_session_index_fence` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::session_roots_attest` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::session_retire` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::apply_session_retirement` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::authorize_session_op` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::apply_session_settlement` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::missing_session_roots_attesters` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::session_index` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::pending_session_reseed` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::unresolved_token_cas_authorization` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::acknowledge_session_reseed` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::session_recovery_wire` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::put_claim_with_session` | moved to `engram-core/src/cloud/session_v2.rs` |
//! | `Gateway::abort_session_claim` | moved to `engram-core/src/cloud/session_v2.rs` |
//!
//! `Gateway::load` and `GatewayState` are deleted at the terminal step described above.  Generic
//! dispatch (`Gateway::process` and `Gateway::process_with_seed`) is deleted with the final v1 route;
//! it is not moved because v2 capabilities are separate route enums rather than one operation-byte
//! multiplexer.

use engram_core::cloud::gateway::{
    is_closure_member_type, is_publication_object_type, verify_head_cas_fences,
    verify_object_reserve_fences, verify_put_claim_fences, GatewayError, HeadCasFenceInput,
    HeadCasRequest, ObjectReserveFenceInput, ObjectReservePinRefusal, ObjectReserveRequest,
    PutClaimFenceInput, PutClaimObjectAction, PutReservationFence, UploadBinding,
};
use engram_core::envelope::ObjectType;

fn put_claim_input() -> PutClaimFenceInput {
    PutClaimFenceInput {
        account_exists: true,
        account_generation: 7,
        quota_bytes: 10_000,
        used_bytes: 100,
        purging: false,
        reseed_inventory_pending: false,
        reseed_unconfirmed: false,
        retired: false,
        object: None,
        existing_binding: None,
        reservation: Some(PutReservationFence {
            bytes: 1_000,
            state: 0,
            expires_do_ms: 1_000,
        }),
        reservation_authorizes_object: true,
        reservation_claimed_bytes: 0,
        session_state: None,
        session_claim_seq_hi: None,
        existing_session_tail: None,
        session_protection_generation: 0,
    }
}

fn binding(object_type: u8) -> UploadBinding {
    UploadBinding {
        pub_id: Some([0x11; 16]),
        attempt: 0,
        object_type,
        bytes: 128,
        wire_b3: [0x22; 32],
    }
}

#[test]
fn publication_class_admits_page_map_and_refuses_unknown_discriminant() {
    assert!(is_publication_object_type(ObjectType::PageMap as u8));
    assert!(!is_publication_object_type(0xff));

    let accepted = verify_put_claim_fences(
        &put_claim_input(),
        7,
        &binding(ObjectType::PageMap as u8),
        100,
        None,
        None,
    )
    .expect("PageMap is a reservation-backed publication object");
    assert_eq!(accepted.object_action, PutClaimObjectAction::InsertPending);

    assert_eq!(
        verify_put_claim_fences(&put_claim_input(), 7, &binding(0xff), 100, None, None),
        Err(GatewayError::Precondition("unknown object type"))
    );
}

#[test]
fn closure_member_allowlist_admits_page_map_but_refuses_local_only_types() {
    assert!(is_closure_member_type(ObjectType::Chunk as u8));
    assert!(is_closure_member_type(ObjectType::Slab as u8));
    assert!(is_closure_member_type(ObjectType::PageMap as u8));
    assert!(!is_closure_member_type(ObjectType::DedupMap as u8));

    // Collectibility is a separate envelope policy, not the closure predicate.
    assert!(ObjectType::PageMap.is_gc_collectible());
    assert!(!ObjectType::DedupMap.is_gc_collectible());
}

#[test]
fn local_only_put_claim_stays_outside_the_publication_class() {
    assert_eq!(
        verify_put_claim_fences(
            &put_claim_input(),
            7,
            &binding(ObjectType::DedupMap as u8),
            100,
            None,
            None,
        ),
        Err(GatewayError::Precondition(
            "non-publication upload must not claim a reservation"
        ))
    );
}

#[test]
fn closure_member_refusal_messages_use_the_named_policy() {
    let reserve = ObjectReserveRequest {
        pub_id: [1; 16],
        attempt: 0,
        intent_digest: [2; 32],
        bytes: 10,
        pins: vec![[3; 16]],
        upload_ids: vec![],
    };
    let reserve_input = ObjectReserveFenceInput {
        existing: None,
        pub_id_intent_matches: true,
        pin_refusal: Some(ObjectReservePinRefusal::WrongType),
        upload_refusal: None,
        pin_counts_available: true,
        used_bytes: 0,
        quota_bytes: 100,
        pin_generation: 0,
        gc_protection_generation: 0,
    };
    assert_eq!(
        verify_object_reserve_fences(&reserve_input, &reserve, 0),
        Err(GatewayError::Precondition(
            "reuse pin is not a closure-member type"
        ))
    );

    let head_request = HeadCasRequest {
        pseudonym: [4; 16],
        pub_id: [1; 16],
        attempt: 0,
        expected: None,
        new_ref: ([5; 16], [6; 32], 0, 0),
    };
    let head_input = HeadCasFenceInput {
        reservation: Some(PutReservationFence {
            bytes: 10,
            state: 0,
            expires_do_ms: 100,
        }),
        new_head_is_upload: true,
        publication_members_registered: true,
        publication_member_bindings_match: true,
        publication_members_live: true,
        reuse_pins_held: true,
        current_head: None,
        pin_generation: 0,
        gc_protection_generation: 0,
        pin_count: 0,
        closure_count: 1,
        migration_pending: false,
        new_head_object_type: Some(ObjectType::Manifest as u8),
        closure_members_present: true,
        closure_members_collectible: false,
        rank_hi: None,
        registry_entry_count: 0,
        last_retire_executed_at_ms: None,
        retention_registry_generation: 0,
        retention_n: 1,
    };
    assert_eq!(
        verify_head_cas_fences(&head_input, &head_request, 1),
        Err(GatewayError::Precondition(
            "closure member is not a closure-member type"
        ))
    );
}

#[test]
fn publish_client_builder_uses_the_closed_named_operation_set() {
    let request = engram_core::client_ops::PublishRequest::ClaimBatch {
        pub_id: [0x91; 16],
        claims: vec![engram_core::client_ops::PublishClaim {
            object_id: [0x92; 16],
            object_type: ObjectType::PageMap as u8,
            wire_len: 4096,
            wire_b3: [0x93; 32],
        }],
    };
    let body =
        engram_core::client_ops::publish_request(&engram_core::client_ops::PublishEnvelope {
            control_head: [0x94; 32],
            request,
        })
        .unwrap();
    let decoded: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(decoded["control_head"], serde_json::json!(vec![0x94; 32]));
    assert_eq!(decoded["op"], "claim_batch");
    assert_eq!(
        decoded["claims"][0]["object_type"],
        ObjectType::PageMap as u8
    );
}

#[test]
fn reservation_pin_path_refuses_a_non_closure_member_type() {
    use ed25519_dalek::SigningKey;
    use engram_core::cloud::gateway::{Gateway, GatewayHydration, GatewayOk, GatewayState};
    use engram_core::control::{
        bmk_commitment, record_hash, record_to_bytes, sign_record, RecordBody,
    };

    let device = SigningKey::from_bytes(&[0x51; 32]);
    let genesis = sign_record(
        [0; 32],
        0,
        &device,
        RecordBody::Genesis {
            account_id: [0x52; 16],
            keyset_id: [0x53; 16],
            device_pseudonym: [0x54; 16],
            recovery_authority_pubkey: SigningKey::from_bytes(&[0x55; 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: bmk_commitment(&[0x53; 16], 0, &[0x56; 32]),
            wrapper_locator: [0x57; 32],
            ts: 1,
        },
    );
    let mut gateway = Gateway::load(GatewayState::from_hydration(GatewayHydration {
        quota_bytes: 1 << 30,
        ..Default::default()
    }))
    .unwrap();
    let genesis_context = engram_core::client_ops::OpContext {
        account_id: [0x52; 16],
        control_head: [0; 32],
        account_generation: 0,
        expiry_do_ms: 10_000,
    };
    let genesis_wire = engram_core::client_ops::genesis_create(
        &device,
        &genesis_context,
        record_to_bytes(&genesis),
        [0x58; 24],
    );
    assert!(matches!(
        gateway.process(&genesis_wire, 100),
        Ok(GatewayOk::GenesisCreated { .. })
    ));

    let control_head = record_hash(&genesis);
    let context = engram_core::client_ops::OpContext {
        account_id: [0x52; 16],
        control_head,
        account_generation: 0,
        expiry_do_ms: 10_000,
    };
    let archive_id = [0x59; 16];
    let first_pub = [0x5a; 16];
    let reserve_archive = engram_core::client_ops::object_reserve(
        &device,
        &context,
        first_pub,
        0,
        [0x5b; 32],
        128,
        &[],
        &[archive_id],
        [0x5c; 24],
    );
    assert_eq!(
        gateway.process(&reserve_archive, 101),
        Ok(GatewayOk::Reserved)
    );
    let archive_binding = UploadBinding {
        pub_id: Some(first_pub),
        attempt: 0,
        object_type: ObjectType::HeaderArchive as u8,
        bytes: 128,
        wire_b3: [0x5d; 32],
    };
    gateway
        .put_claim(0, archive_id, archive_binding.clone(), 102)
        .unwrap();
    gateway
        .put_finalize(0, archive_id, &archive_binding, 103)
        .unwrap();

    let reserve_with_bad_pin = engram_core::client_ops::object_reserve(
        &device,
        &context,
        [0x5e; 16],
        0,
        [0x5f; 32],
        1,
        &[archive_id],
        &[],
        [0x60; 24],
    );
    assert_eq!(
        gateway.process(&reserve_with_bad_pin, 104),
        Err(GatewayError::Precondition(
            "reuse pin is not a closure-member type"
        ))
    );
}

#[test]
fn publication_declaration_validates_exact_membership_and_multiplicity() {
    use engram_core::client_ops::{
        PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationSupport,
        PublishClaim,
    };
    let entry = PublicationEntry {
        entry_pseudonym: [1; 16],
        disposition: PublicationDisposition::Captured,
        object_count: 1,
    };
    let object = PublishClaim {
        object_id: [2; 16],
        object_type: 0,
        wire_len: 100,
        wire_b3: [3; 32],
    };
    let edge = PublicationSupport {
        entry_pseudonym: entry.entry_pseudonym,
        object_id: object.object_id,
    };
    let declaration = PublicationDeclaration {
        entries: vec![entry.clone()],
        closure: vec![object.clone()],
        support: vec![edge.clone()],
    };
    assert_eq!(declaration.validate(), Ok(()));
    let wire = serde_json::to_vec(&declaration).unwrap();
    assert_eq!(
        serde_json::from_slice::<PublicationDeclaration>(&wire).unwrap(),
        declaration
    );
    let mut shared = declaration.clone();
    shared.entries.push(PublicationEntry {
        entry_pseudonym: [4; 16],
        ..entry.clone()
    });
    shared.support.push(PublicationSupport {
        entry_pseudonym: [4; 16],
        ..edge.clone()
    });
    assert_eq!(shared.validate(), Ok(()));

    let mut bad = declaration.clone();
    bad.entries.push(entry.clone());
    assert_eq!(bad.validate(), Err("duplicate_publication_entry"));
    let mut bad = declaration.clone();
    bad.closure.push(object);
    assert_eq!(bad.validate(), Err("duplicate_publication_object"));
    let mut bad = declaration.clone();
    bad.support.push(edge);
    assert_eq!(bad.validate(), Err("duplicate_publication_support"));
    let mut bad = declaration.clone();
    bad.support[0].entry_pseudonym = [9; 16];
    assert_eq!(bad.validate(), Err("publication_support_entry_missing"));
    let mut bad = declaration.clone();
    bad.support[0].object_id = [9; 16];
    assert_eq!(bad.validate(), Err("publication_support_object_missing"));
    let mut bad = declaration.clone();
    bad.entries[0].disposition = PublicationDisposition::Skipped("capture_failed".into());
    assert_eq!(bad.validate(), Err("publication_support_not_captured"));
    let mut bad = declaration.clone();
    bad.entries[0].disposition = PublicationDisposition::Excluded("device_local".into());
    assert_eq!(bad.validate(), Err("publication_support_not_captured"));
    let mut bad = declaration.clone();
    bad.entries[0].object_count = 2;
    assert_eq!(bad.validate(), Err("publication_entry_count_mismatch"));
    let mut bad = declaration.clone();
    bad.support.clear();
    bad.entries[0].object_count = 0;
    assert_eq!(bad.validate(), Err("publication_object_without_support"));
}

#[test]
fn publication_declaration_caps_reject_before_graph_validation() {
    use engram_core::client_ops::{
        PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationSupport,
        PublishClaim, PUBLICATION_ENTRY_CAP, PUBLICATION_OBJECT_CAP, PUBLICATION_SUPPORT_CAP,
    };
    let mut declaration = PublicationDeclaration {
        entries: vec![],
        closure: vec![],
        support: vec![],
    };
    declaration.entries = vec![
        PublicationEntry {
            entry_pseudonym: [0; 16],
            disposition: PublicationDisposition::Captured,
            object_count: 0
        };
        PUBLICATION_ENTRY_CAP + 1
    ];
    assert_eq!(declaration.validate(), Err("publication_entry_cap"));
    declaration.entries.clear();
    declaration.closure = vec![
        PublishClaim {
            object_id: [0; 16],
            object_type: 0,
            wire_len: 0,
            wire_b3: [0; 32]
        };
        PUBLICATION_OBJECT_CAP + 1
    ];
    assert_eq!(declaration.validate(), Err("publication_object_cap"));
    declaration.closure.clear();
    declaration.support = vec![
        PublicationSupport {
            entry_pseudonym: [0; 16],
            object_id: [0; 16]
        };
        PUBLICATION_SUPPORT_CAP + 1
    ];
    assert_eq!(declaration.validate(), Err("publication_support_cap"));
}

#[test]
fn publication_declaration_accepts_each_admission_boundary() {
    use engram_core::client_ops::{
        PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationSupport,
        PublishClaim, PUBLICATION_ENTRY_CAP, PUBLICATION_OBJECT_CAP, PUBLICATION_SUPPORT_CAP,
    };
    assert_eq!(PUBLICATION_ENTRY_CAP, 4_096);
    assert_eq!(PUBLICATION_OBJECT_CAP, 65_536);
    assert_eq!(PUBLICATION_SUPPORT_CAP, 1_048_576);
    let mut declaration = PublicationDeclaration {
        entries: (0..4_096u128)
            .map(|id| PublicationEntry {
                entry_pseudonym: id.to_le_bytes(),
                disposition: PublicationDisposition::Excluded("device_local".into()),
                object_count: 0,
            })
            .collect(),
        closure: vec![],
        support: vec![],
    };
    assert_eq!(declaration.validate(), Ok(()));
    declaration.entries = vec![PublicationEntry {
        entry_pseudonym: [1; 16],
        disposition: PublicationDisposition::Captured,
        object_count: 65_536,
    }];
    declaration.closure = (0..65_536u128)
        .map(|id| PublishClaim {
            object_id: id.to_le_bytes(),
            object_type: 0,
            wire_len: 0,
            wire_b3: [0; 32],
        })
        .collect();
    declaration.support = declaration
        .closure
        .iter()
        .map(|member| PublicationSupport {
            entry_pseudonym: [1; 16],
            object_id: member.object_id,
        })
        .collect();
    assert_eq!(declaration.validate(), Ok(()));
    for id in 2..=16u8 {
        declaration.entries.push(PublicationEntry {
            entry_pseudonym: [id; 16],
            disposition: PublicationDisposition::Captured,
            object_count: 65_536,
        });
        declaration
            .support
            .extend(declaration.closure.iter().map(|member| PublicationSupport {
                entry_pseudonym: [id; 16],
                object_id: member.object_id,
            }));
    }
    assert_eq!(declaration.support.len(), 1_048_576);
    assert_eq!(declaration.validate(), Ok(()));
}

#[test]
fn publication_pages_bind_exact_order_length_and_cursor() {
    use engram_core::client_ops::{
        PublicationDeclaration, PublicationDisposition, PublicationEntry, PublicationRecord,
        PublicationSupport, PublishClaim,
    };
    let mut declaration = PublicationDeclaration {
        entries: vec![PublicationEntry {
            entry_pseudonym: [1; 16],
            disposition: PublicationDisposition::Captured,
            object_count: 256,
        }],
        closure: vec![],
        support: vec![],
    };
    for id in 0..256u128 {
        declaration.closure.push(PublishClaim {
            object_id: id.to_le_bytes(),
            object_type: 0,
            wire_len: 12,
            wire_b3: [2; 32],
        });
        declaration.support.push(PublicationSupport {
            entry_pseudonym: [1; 16],
            object_id: id.to_le_bytes(),
        });
    }
    assert_eq!(declaration.validate(), Ok(()));
    assert_eq!(declaration.len(), 513);
    assert!(!declaration.is_empty());
    let first = declaration.page(0).unwrap();
    assert_eq!(first.len(), 256);
    assert!(matches!(first[0], PublicationRecord::Entry(_)));
    assert!(matches!(first[255], PublicationRecord::Object(_)));
    assert_eq!(declaration.verify_page(0, &first), Ok(()));
    let second = declaration.page(256).unwrap();
    assert_eq!(second.len(), 256);
    assert!(matches!(second[0], PublicationRecord::Object(_)));
    assert!(matches!(second[1], PublicationRecord::Support(_)));
    assert_eq!(declaration.verify_page(256, &second), Ok(()));
    let last = declaration.page(512).unwrap();
    assert_eq!(
        last,
        vec![PublicationRecord::Support(PublicationSupport {
            entry_pseudonym: [1; 16],
            object_id: 255u128.to_le_bytes()
        })]
    );
    assert_eq!(declaration.verify_page(512, &last), Ok(()));
    assert!(declaration.page(513).unwrap().is_empty());
    assert_eq!(
        declaration.verify_page(513, &[]),
        Err("publication_page_mismatch")
    );
    assert_eq!(declaration.page(514), Err("invalid_publication_cursor"));
    assert_eq!(
        declaration.page(u64::MAX),
        Err("invalid_publication_cursor")
    );
    assert_eq!(
        declaration.verify_page(1, &first),
        Err("publication_page_mismatch")
    );
    assert_eq!(
        declaration.verify_page(0, &first[..255]),
        Err("publication_page_mismatch")
    );
    let mut long = first.clone();
    long.push(second[0].clone());
    assert_eq!(
        declaration.verify_page(0, &long),
        Err("publication_page_mismatch")
    );
    let mut substitute = first.clone();
    substitute[1] = second[0].clone();
    assert_eq!(
        declaration.verify_page(0, &substitute),
        Err("publication_page_mismatch")
    );
    for sparse in [
        PublicationDeclaration {
            entries: declaration.entries.clone(),
            closure: vec![],
            support: vec![],
        },
        PublicationDeclaration {
            entries: vec![],
            closure: declaration.closure.clone(),
            support: vec![],
        },
        PublicationDeclaration {
            entries: vec![],
            closure: vec![],
            support: declaration.support.clone(),
        },
    ] {
        assert!(!sparse.is_empty());
    }
    let empty = PublicationDeclaration {
        entries: vec![],
        closure: vec![],
        support: vec![],
    };
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
}
