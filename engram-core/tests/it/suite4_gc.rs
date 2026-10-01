//! Adversarial schedules for the production GC lifecycle. Assertions are
//! deliberately refusal-oriented: each race proves the losing operation
//! cannot create a deletable protected object or authorize stale deletion.

use std::collections::{BTreeMap, BTreeSet};

use engram_core::cloud::account::{
    AccountDo, ObjectState, OpResult, UploadBinding, MODEL_CHUNK, MODEL_GC_GRACE,
};
use engram_core::cloud::types::{CommitRef, Envelope};

const SWEEPER: u64 = 1;
const UPLOADER: u64 = 2;
const RESTORER: u64 = 3;

fn env(device: u64, generation: u64, idem: u64, attempt: u32) -> Envelope {
    Envelope {
        device,
        account_generation: generation,
        idem,
        attempt,
    }
}

fn account() -> AccountDo {
    let mut account = AccountDo::new(1_000_000);
    account.roster.insert(SWEEPER, false);
    account.roster.insert(UPLOADER, false);
    account.roster.insert(RESTORER, false);
    account
}

fn heads(account: &AccountDo) -> BTreeMap<u64, Option<CommitRef>> {
    account
        .heads
        .iter()
        .map(|(device, cell)| (*device, cell.0))
        .collect()
}

fn lease(account: &mut AccountDo, idem: u64) {
    assert_eq!(
        account.lease_acquire(&env(SWEEPER, account.generation, idem, 0), idem),
        OpResult::PinOk
    );
}

fn quarantine(account: &mut AccountDo, object_id: u64, idem: u64) -> OpResult {
    lease(account, idem - 1);
    account.gc_quarantine(
        &env(SWEEPER, account.generation, idem, 0),
        &heads(account),
        account.pin_generation,
        account.gc_protection_generation,
        &[object_id].into(),
    )
}

fn delete(account: &mut AccountDo, object_id: u64, idem: u64) -> OpResult {
    lease(account, idem - 1);
    account.gc_delete(
        &env(SWEEPER, account.generation, idem, 0),
        &heads(account),
        account.pin_generation,
        account.gc_protection_generation,
        &[object_id].into(),
    )
}

#[test]
fn upload_register_head_interleavings_refuse_q_and_d() {
    let object_id = 500;
    let publication = 11;
    let uploads: BTreeSet<u64> = [object_id].into();
    let binding = UploadBinding {
        pub_id: Some(publication),
        attempt: 0,
        object_type: MODEL_CHUNK,
        bytes: 100,
        wire_b3: 0xAA,
    };

    // Reservation first: its upload set protects the id before a row
    // exists, while UploadPending, and after registration until head CAS.
    let mut account = account();
    assert_eq!(
        account.reserve_with_uploads(
            &env(UPLOADER, 0, 1, 0),
            publication,
            1,
            100,
            &BTreeSet::new(),
            &uploads,
        ),
        OpResult::Reserved { ok: true }
    );
    account.put_claim(&env(UPLOADER, 0, 2, 0), object_id, binding);
    lease(&mut account, 3);
    let q = account.gc_quarantine(
        &env(SWEEPER, 0, 4, 0),
        &heads(&account),
        account.pin_generation,
        account.gc_protection_generation,
        &uploads,
    );
    assert!(
        matches!(q, OpResult::Denied(_)),
        "open upload was quarantined"
    );
    assert!(matches!(
        account.objects[&object_id].state,
        ObjectState::UploadPending
    ));
    account.tick(2);
    lease(&mut account, 90);
    let d = account.gc_delete(
        &env(SWEEPER, 0, 91, 0),
        &heads(&account),
        account.pin_generation,
        account.gc_protection_generation,
        &uploads,
    );
    assert!(
        matches!(d, OpResult::Denied(_)),
        "open upload reached DeletePending"
    );
    assert!(!account.pending_r2_delete.contains_key(&object_id));

    account.put_finalize(&env(UPLOADER, 0, 5, 0), object_id, binding);
    let head = CommitRef {
        object_id,
        commit_hash: 77,
    };
    assert_eq!(
        account.head_cas(&env(UPLOADER, 0, 6, 0), publication, None, head),
        OpResult::HeadCasOk { new_head: head }
    );
    account.tick(MODEL_GC_GRACE);
    // Even after reservation finalization, the current head object is a
    // direct protection and cannot enter Q, hence cannot enter D.
    lease(&mut account, 7);
    let q = account.gc_quarantine(
        &env(SWEEPER, 0, 8, 0),
        &heads(&account),
        account.pin_generation,
        account.gc_protection_generation,
        &uploads,
    );
    assert!(
        matches!(q, OpResult::Denied(_)),
        "head object was quarantined"
    );
    assert!(!account.pending_r2_delete.contains_key(&object_id));
}

#[test]
fn pin_land_expiry_and_delete_pending_have_one_winner() {
    let object_id = 500;

    // Pin wins: delete must refuse while pin count is nonzero.
    let mut pin_first = account();
    pin_first.put_object(object_id, 100);
    assert_eq!(quarantine(&mut pin_first, object_id, 11), OpResult::PinOk);
    pin_first.tick(MODEL_GC_GRACE);
    assert_eq!(
        pin_first.restore_pin_set(&env(RESTORER, 0, 12, 0), &[object_id].into(), 72),
        OpResult::PinOk
    );
    assert!(matches!(
        delete(&mut pin_first, object_id, 14),
        OpResult::Denied(_)
    ));
    assert!(!pin_first.pending_r2_delete.contains_key(&object_id));

    // DeletePending wins: a later restore pin is refused rather than
    // pretending it protects bytes the Worker may already have deleted.
    let mut delete_first = account();
    delete_first.put_object(object_id, 100);
    delete_first.used_bytes = 100;
    assert_eq!(
        quarantine(&mut delete_first, object_id, 21),
        OpResult::PinOk
    );
    delete_first.tick(MODEL_GC_GRACE);
    assert_eq!(
        delete(&mut delete_first, object_id, 23),
        OpResult::DeletePending
    );
    assert_eq!(
        delete_first.restore_pin_set(&env(RESTORER, 0, 24, 0), &[object_id].into(), 72),
        OpResult::PinRefused
    );
    assert!(matches!(
        delete_first.objects[&object_id].state,
        ObjectState::DeletePending
    ));

    // Expiry bumps the protection generation. A D mark prepared while
    // the pin existed cannot execute merely because the pin lapsed.
    let mut expiry = account();
    expiry.put_object(object_id, 100);
    assert_eq!(quarantine(&mut expiry, object_id, 31), OpResult::PinOk);
    expiry.tick(MODEL_GC_GRACE - 1);
    assert_eq!(
        expiry.restore_pin_set(&env(RESTORER, 0, 32, 0), &[object_id].into(), 1),
        OpResult::PinOk
    );
    let stale_generation = expiry.pin_generation;
    let stale_gc_generation = expiry.gc_protection_generation;
    lease(&mut expiry, 33);
    expiry.tick(1);
    let stale = expiry.gc_delete(
        &env(SWEEPER, 0, 34, 0),
        &heads(&expiry),
        stale_generation,
        stale_gc_generation,
        &[object_id].into(),
    );
    assert!(
        matches!(stale, OpResult::Denied(_)),
        "pin expiry did not stale D-plan"
    );
    assert!(!expiry.pending_r2_delete.contains_key(&object_id));
}

#[test]
fn rescue_then_requarantine_gets_a_fresh_full_grace() {
    let object_id = 500;
    let mut account = account();
    account.put_object(object_id, 100);
    assert_eq!(quarantine(&mut account, object_id, 41), OpResult::PinOk);
    let first_at = match account.objects[&object_id].state {
        ObjectState::Quarantined { quarantined_at, .. } => quarantined_at,
        _ => panic!("first quarantine missing"),
    };
    account.tick(MODEL_GC_GRACE - 1);
    assert_eq!(
        account.gc_unquarantine(&env(UPLOADER, 0, 42, 0), &[object_id].into()),
        OpResult::PinOk
    );
    assert_eq!(quarantine(&mut account, object_id, 44), OpResult::PinOk);
    let second_at = match account.objects[&object_id].state {
        ObjectState::Quarantined { quarantined_at, .. } => quarantined_at,
        _ => panic!("second quarantine missing"),
    };
    assert!(second_at > first_at);
    account.tick(MODEL_GC_GRACE - 1);
    assert!(matches!(
        delete(&mut account, object_id, 46),
        OpResult::Denied(_)
    ));
    assert!(!account.pending_r2_delete.contains_key(&object_id));
}

#[test]
fn concurrent_put_claims_cannot_invert_row_and_blob_binding() {
    for conflicting_first in [false, true] {
        let mut account = account();
        let id = 700;
        let publication = 70;
        let uploads = [id].into();
        account.reserve_with_uploads(
            &env(UPLOADER, 0, 50, 0),
            publication,
            1,
            200,
            &BTreeSet::new(),
            &uploads,
        );
        let a = UploadBinding {
            pub_id: Some(publication),
            attempt: 0,
            object_type: MODEL_CHUNK,
            bytes: 100,
            wire_b3: 1,
        };
        let b = UploadBinding { wire_b3: 2, ..a };
        let (first, second) = if conflicting_first { (b, a) } else { (a, b) };
        assert_eq!(
            account.put_claim(&env(UPLOADER, 0, 51, 0), id, first),
            OpResult::PutClaimed
        );
        assert!(matches!(
            account.put_claim(&env(UPLOADER, 0, 52, 0), id, second),
            OpResult::Denied(_)
        ));
        assert_eq!(account.upload_bindings[&id], first);
        assert_eq!(account.objects[&id].wire_b3, first.wire_b3);
    }
}

#[test]
fn delete_pending_batch_never_exposes_a_torn_queue_commit() {
    let ids: BTreeSet<u64> = [500, 501].into();
    let mut account = account();
    for id in &ids {
        account.put_object(*id, 100);
    }
    lease(&mut account, 60);
    assert_eq!(
        account.gc_quarantine(&env(SWEEPER, 0, 61, 0), &heads(&account), 0, 0, &ids,),
        OpResult::PinOk
    );
    account.tick(MODEL_GC_GRACE);
    lease(&mut account, 62);
    assert_eq!(
        account.gc_delete(
            &env(SWEEPER, 0, 63, 0),
            &heads(&account),
            account.pin_generation,
            account.gc_protection_generation,
            &ids,
        ),
        OpResult::DeletePending
    );
    for id in ids {
        assert!(matches!(
            account.objects[&id].state,
            ObjectState::DeletePending
        ));
        assert!(account.pending_r2_delete.contains_key(&id));
    }
    assert_eq!(
        account.pending_r2_delete.len(),
        2,
        "batch was partially queued"
    );
}

#[test]
fn retired_reput_and_delayed_delete_retry_cannot_hit_new_bytes() {
    let id = 500;
    let mut account = account();
    account.put_object(id, 100);
    account.used_bytes = 100;
    quarantine(&mut account, id, 71);
    account.tick(MODEL_GC_GRACE);
    assert_eq!(delete(&mut account, id, 73), OpResult::DeletePending);
    let token = account.pending_r2_delete[&id];
    assert_eq!(
        account.delete_confirm(0, id, token),
        OpResult::DeleteConfirmed
    );

    let retry = UploadBinding {
        pub_id: None,
        attempt: 0,
        object_type: MODEL_CHUNK,
        bytes: 100,
        wire_b3: 999,
    };
    assert!(matches!(
        account.put_claim(&env(UPLOADER, 0, 74, 0), id, retry),
        OpResult::Denied(_)
    ));
    assert_eq!(
        account.delete_confirm(0, id, token),
        OpResult::DeleteConfirmed
    );
    assert!(!account.objects.contains_key(&id));
}

#[test]
fn do_loss_before_head_delete_and_callback_fences_old_authority() {
    let id = 500;
    let mut account = account();
    account.put_object(id, 100);
    account.used_bytes = 100;

    // Loss before HEAD: the old publication envelope cannot land after
    // generation advance, even if the object row was reconstructed.
    let old_head = env(UPLOADER, 0, 81, 0);
    account.generation = 1;
    let result = account.head_cas(
        &old_head,
        8,
        None,
        CommitRef {
            object_id: id,
            commit_hash: 1,
        },
    );
    assert!(matches!(result, OpResult::Denied(_)));
    assert!(account.heads.is_empty());

    // Build pending work in the current generation, then lose the DO
    // again before callback. The old-generation callback cannot retire
    // anything in the reconstructed generation.
    quarantine(&mut account, id, 83);
    account.tick(MODEL_GC_GRACE);
    assert_eq!(delete(&mut account, id, 85), OpResult::DeletePending);
    let token = account.pending_r2_delete[&id];
    account.generation = 2;
    assert!(
        !account.validate_delete_token(1, id, token),
        "old-generation Worker retained physical delete authority"
    );
    assert!(matches!(
        account.delete_confirm(1, id, token),
        OpResult::Denied(_)
    ));
    assert!(account.objects.contains_key(&id));
    assert!(account.pending_r2_delete.contains_key(&id));
}

#[test]
fn head_aba_invalidates_a_plan_even_when_the_head_set_returns() {
    let mut account = account();
    account.put_object(500, 100);
    let h0 = CommitRef {
        object_id: 900,
        commit_hash: 1,
    };
    let h1 = CommitRef {
        object_id: 901,
        commit_hash: 2,
    };

    assert_eq!(
        account.reserve(&env(UPLOADER, 0, 100, 0), 100, 1, 1, &BTreeSet::new()),
        OpResult::Reserved { ok: true }
    );
    assert!(matches!(
        account.head_cas(&env(UPLOADER, 0, 101, 0), 100, None, h0),
        OpResult::HeadCasOk { .. }
    ));
    lease(&mut account, 102);
    let prepared_heads = heads(&account);
    let prepared_pin_generation = account.pin_generation;
    let prepared_gc_generation = account.gc_protection_generation;

    assert_eq!(
        account.reserve(&env(UPLOADER, 0, 103, 0), 103, 2, 1, &BTreeSet::new()),
        OpResult::Reserved { ok: true }
    );
    assert!(matches!(
        account.head_cas(&env(UPLOADER, 0, 104, 0), 103, Some(h0), h1),
        OpResult::HeadCasOk { .. }
    ));
    assert_eq!(
        account.reserve(&env(UPLOADER, 0, 105, 0), 105, 3, 1, &BTreeSet::new()),
        OpResult::Reserved { ok: true }
    );
    assert!(matches!(
        account.head_cas(&env(UPLOADER, 0, 106, 0), 105, Some(h1), h0),
        OpResult::HeadCasOk { .. }
    ));
    assert_eq!(
        heads(&account),
        prepared_heads,
        "test did not construct an ABA head set"
    );

    let result = account.gc_quarantine(
        &env(SWEEPER, 0, 107, 0),
        &prepared_heads,
        prepared_pin_generation,
        prepared_gc_generation,
        &[500].into(),
    );
    assert!(
        matches!(result, OpResult::Denied(_)),
        "head ABA preserved stale GC authority"
    );
    assert!(matches!(account.objects[&500].state, ObjectState::Live));
}
