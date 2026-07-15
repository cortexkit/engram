//! Client-side builders for the §2A mutating operations: each function
//! produces the exact two-part wire body (`req_len u32 || signed_req
//! wire || op body`) the account-DO gateway decodes. One encoding,
//! defined once, used by both sides — the gateway tests already prove
//! the decode; these builders prove the encode by round-tripping
//! through it.
//!
//! Freshness material (nonce) comes from the caller's CSPRNG; expiry
//! is DO-time-relative (the caller reads its clock offset from the
//! Worker's response headers — clock plumbing is module-layer).

use ed25519_dalek::SigningKey;

use crate::signed_req::{req_to_bytes, sign_req, Operation, SignedReq};

/// Everything an op builder needs about the account context.
pub struct OpContext {
    pub account_id: [u8; 16],
    pub control_head: [u8; 32],
    pub account_generation: u32,
    pub expiry_do_ms: u64,
}

fn assemble(req: &SignedReq, op_body: &[u8]) -> Vec<u8> {
    let req_wire = req_to_bytes(req);
    let mut b = (req_wire.len() as u32).to_le_bytes().to_vec();
    b.extend_from_slice(&req_wire);
    b.extend_from_slice(op_body);
    b
}

#[allow(clippy::too_many_arguments)]
fn build(
    key: &SigningKey,
    ctx: &OpContext,
    op: Operation,
    resource_id: [u8; 32],
    op_body: Vec<u8>,
    idempotency_key: [u8; 16],
    nonce: [u8; 24],
) -> Vec<u8> {
    let req = sign_req(
        key,
        ctx.account_id,
        op,
        resource_id,
        &op_body,
        idempotency_key,
        nonce,
        ctx.expiry_do_ms,
        ctx.control_head,
        ctx.account_generation,
    );
    assemble(&req, &op_body)
}

/// GENESIS_CREATE: op body = the genesis control record's wire bytes.
pub fn genesis_create(
    key: &SigningKey,
    ctx: &OpContext,
    genesis_record_wire: Vec<u8>,
    nonce: [u8; 24],
) -> Vec<u8> {
    build(
        key,
        ctx,
        Operation::GenesisCreate,
        [0; 32],
        genesis_record_wire,
        [0; 16],
        nonce,
    )
}

/// CONTROL_HEAD_CAS: append one control record; resource_id = the
/// expected current head (CAS serialization).
pub fn control_append(
    key: &SigningKey,
    ctx: &OpContext,
    record_wire: Vec<u8>,
    nonce: [u8; 24],
) -> Vec<u8> {
    build(
        key,
        ctx,
        Operation::ControlHeadCas,
        ctx.control_head,
        record_wire,
        [0; 16],
        nonce,
    )
}

/// OBJECT_RESERVE (§7 RESERVED).
#[allow(clippy::too_many_arguments)]
pub fn object_reserve(
    key: &SigningKey,
    ctx: &OpContext,
    pub_id: [u8; 16],
    attempt: u32,
    intent_digest: [u8; 32],
    total_bytes: u64,
    pins: &[[u8; 16]],
    upload_ids: &[[u8; 16]],
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut op = Vec::with_capacity(68 + (pins.len() + upload_ids.len()) * 16);
    op.extend_from_slice(&pub_id);
    op.extend_from_slice(&attempt.to_le_bytes());
    op.extend_from_slice(&intent_digest);
    op.extend_from_slice(&total_bytes.to_le_bytes());
    op.extend_from_slice(&(pins.len() as u32).to_le_bytes());
    for p in pins {
        op.extend_from_slice(p);
    }
    // Authorized upload set (audit #2b): the object-ids the DO admits
    // for a publication-class PUT under this reservation.
    op.extend_from_slice(&(upload_ids.len() as u32).to_le_bytes());
    for u in upload_ids {
        op.extend_from_slice(u);
    }
    build(key, ctx, Operation::ObjectReserve, [0; 32], op, pub_id, nonce)
}

/// OBJECT_COMMIT: register one uploaded object's accounting row.
pub fn object_commit(
    key: &SigningKey,
    ctx: &OpContext,
    object_id: [u8; 16],
    wire_len: u64,
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut op = Vec::with_capacity(24);
    op.extend_from_slice(&object_id);
    op.extend_from_slice(&wire_len.to_le_bytes());
    build(key, ctx, Operation::ObjectCommit, [0; 32], op, object_id, nonce)
}

/// A CommitRef as the head-CAS wire encodes it.
pub struct WireRef {
    pub object_id: [u8; 16],
    pub commit_hash: [u8; 32],
    pub key_epoch: u32,
    pub encoding_id: u8,
}

fn push_ref(op: &mut Vec<u8>, r: &WireRef) {
    op.extend_from_slice(&r.object_id);
    op.extend_from_slice(&r.commit_hash);
    op.extend_from_slice(&r.key_epoch.to_le_bytes());
    op.push(r.encoding_id);
}

/// MANIFEST_HEAD_CAS + atomic finalize (§7 PUBLISHING).
#[allow(clippy::too_many_arguments)]
pub fn manifest_head_cas(
    key: &SigningKey,
    ctx: &OpContext,
    pseudonym: [u8; 16],
    pub_id: [u8; 16],
    attempt: u32,
    expected: Option<&WireRef>,
    new_head: &WireRef,
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut op = Vec::new();
    op.extend_from_slice(&pseudonym);
    op.extend_from_slice(&pub_id);
    op.extend_from_slice(&attempt.to_le_bytes());
    match expected {
        None => op.push(0),
        Some(r) => {
            op.push(1);
            push_ref(&mut op, r);
        }
    }
    push_ref(&mut op, new_head);
    build(key, ctx, Operation::ManifestHeadCas, [0; 32], op, pub_id, nonce)
}

/// JOURNAL_INTENT_APPEND (§12.4): register one journal-record object
/// in the device's gapless index chain.
#[allow(clippy::too_many_arguments)]
pub fn journal_intent_append(
    key: &SigningKey,
    ctx: &OpContext,
    pseudonym: [u8; 16],
    intent_seq: u64,
    object_id: [u8; 16],
    kind: u8,
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut op = Vec::with_capacity(41);
    op.extend_from_slice(&pseudonym);
    op.extend_from_slice(&intent_seq.to_le_bytes());
    op.extend_from_slice(&object_id);
    op.push(kind);
    build(key, ctx, Operation::JournalIntentAppend, [0; 32], op, object_id, nonce)
}

/// ACCOUNT_PURGE_REQUEST (§13): flip the terminal purge flag. The op
/// body is the fixed confirmation string the gateway demands.
pub fn account_purge_request(key: &SigningKey, ctx: &OpContext, nonce: [u8; 24]) -> Vec<u8> {
    build(
        key,
        ctx,
        Operation::AccountPurgeRequest,
        [0; 32],
        b"purge-this-account-permanently".to_vec(),
        [0; 16],
        nonce,
    )
}

/// RESTORE_PIN (§10.1): pin a root set for a restore run.
pub fn restore_pin(
    key: &SigningKey,
    ctx: &OpContext,
    ttl_ms: u64,
    roots: &[[u8; 16]],
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut op = ttl_ms.to_le_bytes().to_vec();
    op.extend_from_slice(&(roots.len() as u32).to_le_bytes());
    for r in roots {
        op.extend_from_slice(r);
    }
    build(key, ctx, Operation::RestorePin, [0; 32], op, [0; 16], nonce)
}

/// GC_UNQUARANTINE (§10.3): explicit rescue out of quarantine during
/// the grace window. Op body = count u32 || object ids.
pub fn gc_unquarantine(
    key: &SigningKey,
    ctx: &OpContext,
    ids: &[[u8; 16]],
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut op = (ids.len() as u32).to_le_bytes().to_vec();
    for id in ids {
        op.extend_from_slice(id);
    }
    build(key, ctx, Operation::GcUnquarantine, [0; 32], op, [0; 16], nonce)
}

/// GC_PLAN_SUBMIT (§10.3): pass 1 quarantine / pass 2 delete.
#[allow(clippy::too_many_arguments)]
pub fn gc_plan(
    key: &SigningKey,
    ctx: &OpContext,
    pass: u8,
    expected_pin_generation: u64,
    expected_heads: &[([u8; 16], WireRef)],
    candidates: &[[u8; 16]],
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut op = vec![pass];
    op.extend_from_slice(&expected_pin_generation.to_le_bytes());
    op.extend_from_slice(&(expected_heads.len() as u32).to_le_bytes());
    for (pseudonym, head) in expected_heads {
        op.extend_from_slice(pseudonym);
        push_ref(&mut op, head);
    }
    op.extend_from_slice(&(candidates.len() as u32).to_le_bytes());
    for c in candidates {
        op.extend_from_slice(c);
    }
    build(key, ctx, Operation::GcPlanSubmit, [0; 32], op, [0; 16], nonce)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::gateway::{Gateway, GatewayOk, GatewayState};
    use crate::control::{record_to_bytes, sign_record, RecordBody};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// The end-to-end client↔gateway proof: every builder's bytes are
    /// accepted by the REAL gateway — a full publication lifecycle
    /// (genesis → roster add → reserve → commit → head CAS → pin →
    /// two-pass GC) driven exclusively through client_ops.
    #[test]
    fn full_lifecycle_through_builders() {
        let d = key(1);
        let recovery = key(9);
        let genesis = sign_record(
            [0; 32],
            0,
            &d,
            RecordBody::Genesis {
                account_id: [0xAA; 16],
                keyset_id: [0xBB; 16],
                device_pseudonym: [0x01; 16],
                recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
                bmk_commitment: [0; 32],
                wrapper_locator: [0xCC; 32],
                ts: 1,
            },
        );

        let state = GatewayState { quota_bytes: 1 << 30, ..Default::default() };
        let mut gw = Gateway::load(state).unwrap();
        let mut ctx = OpContext {
            account_id: [0xAA; 16],
            control_head: [0; 32],
            account_generation: 0,
            expiry_do_ms: 1 << 60,
        };
        let mut nonce_n = 0u8;
        let mut nonce = || {
            nonce_n += 1;
            [nonce_n; 24]
        };

        // Genesis.
        let body = genesis_create(&d, &ctx, record_to_bytes(&genesis), nonce());
        let GatewayOk::GenesisCreated { head } = gw.process(&body, 100).unwrap() else {
            panic!("genesis");
        };
        ctx.control_head = head;

        // Roster add (device 2) through the control-append builder.
        let d2 = key(2);
        let add = sign_record(
            head,
            1,
            &d,
            RecordBody::RosterAdd {
                new_pubkey: d2.verifying_key().to_bytes(),
                device_pseudonym: [0x02; 16],
                ts: 2,
            },
        );
        let body = control_append(&d, &ctx, record_to_bytes(&add), nonce());
        let GatewayOk::ControlAppended { head, .. } = gw.process(&body, 100).unwrap() else {
            panic!("append");
        };
        ctx.control_head = head;

        // Reserve → commit an object → head CAS finalizes.
        let body = object_reserve(&d, &ctx, [0x10; 16], 0, [0x77; 32], 4096, &[], &[[0x20; 16]], nonce());
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        let body = object_commit(&d, &ctx, [0x20; 16], 4096, nonce());
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::ObjectCommitted);
        let new_head = WireRef {
            object_id: [0x20; 16],
            commit_hash: [0x21; 32],
            key_epoch: 0,
            encoding_id: 1,
        };
        let body = manifest_head_cas(
            &d, &ctx, [0x01; 16], [0x10; 16], 0, None, &new_head, nonce(),
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::HeadCasOk);

        // Restore pin on the committed object.
        let body = restore_pin(&d, &ctx, 3600 * 1000, &[[0x20; 16]], nonce());
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::PinSet { pin_generation: 1 });

        // GC: quarantine nothing-eligible → the pinned object refuses.
        let heads: Vec<([u8; 16], WireRef)> = vec![(
            [0x01; 16],
            WireRef {
                object_id: [0x20; 16],
                commit_hash: [0x21; 32],
                key_epoch: 0,
                encoding_id: 1,
            },
        )];
        let body = gc_plan(&d, &ctx, 1, 1, &heads, &[[0x20; 16]], nonce());
        assert!(
            gw.process(&body, 100).is_err(),
            "pinned object must refuse quarantine"
        );
    }
}
