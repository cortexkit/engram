#[path = "support/control_capacity.rs"]
mod fixture;

use ed25519_dalek::SigningKey;
use engram_core::control::{record_hash, verify_append, RecordBody};
use fixture::{
    assert_chain_tail, assert_head_and_roster, expect, genesis, key, next, pseudonym,
    recovery_append, roster_append, seed_history, start_worker, ACCOUNT,
};

fn add(device: &SigningKey) -> RecordBody {
    RecordBody::RosterAdd {
        new_pubkey: device.verifying_key().to_bytes(),
        device_pseudonym: pseudonym(device),
        ts: 2,
    }
}

fn revoke(device: &SigningKey) -> RecordBody {
    RecordBody::RosterRevoke {
        revoked_pubkey: device.verifying_key().to_bytes(),
        reason_class: 1,
        ts: 3,
    }
}

fn rotate(recovery: &SigningKey) -> RecordBody {
    RecordBody::KeyRotate {
        new_key_epoch: 1,
        new_wrapper_locator: [8; 32],
        new_wrapper_ct_hash: *blake3::hash(&rotation_copy()).as_bytes(),
        new_recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
        bmk_commitment: [10; 32],
        ts: 4,
    }
}

/// The recovery copy that `rotate` names.
fn rotation_copy() -> Vec<u8> {
    let mut wire = vec![7; 96];
    wire[..4].copy_from_slice(b"ENGW");
    wire
}

fn gc_plan() -> RecordBody {
    RecordBody::GcPlan {
        plan_digest: [7; 32],
        sweep_epoch: 1,
        ts: 5,
    }
}

fn reset(bootstrap: &SigningKey, recovery: &SigningKey, wrapper_epoch: u32) -> RecordBody {
    RecordBody::RecoveryReset {
        new_device_pubkey: bootstrap.verifying_key().to_bytes(),
        device_pseudonym: pseudonym(bootstrap),
        recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
        wrapper_epoch,
        ts: 6,
    }
}

fn rekey(old: &SigningKey, new: &SigningKey) -> RecordBody {
    RecordBody::RosterRekey {
        old_pubkey: old.verifying_key().to_bytes(),
        new_pubkey: new.verifying_key().to_bytes(),
        device_pseudonym: pseudonym(old),
        ts: 7,
    }
}

fn at_capacity_boundary(records: usize) {
    let Some(mut worker) = start_worker() else {
        return;
    };
    let mut client = worker.client_for_account(ACCOUNT).unwrap();
    let mut recovered = worker.client_for_account(ACCOUNT).unwrap();
    let (owner, authority, victim, bootstrap, confirmed) = (key(1), key(2), key(3), key(4), key(5));
    let genesis = genesis(&client, &owner, &authority);
    let added = next(&genesis, &owner, add(&victim));
    let revoked = next(&added, &owner, revoke(&victim));
    let mut chain = vec![genesis, added, revoked];
    // Legacy plans are valid chain history, even though /roster no longer
    // admits them as new records.
    while chain.len() < records {
        chain.push(next(chain.last().unwrap(), &owner, gc_plan()));
    }
    seed_history(&mut worker, &chain);
    let head = chain.last().unwrap();
    let devices = [pseudonym(&owner)];
    let with_bootstrap = [pseudonym(&owner), pseudonym(&bootstrap)];
    client
        .mint_worker_token(ACCOUNT, &owner, record_hash(head), 1)
        .unwrap();
    if records >= 4088 {
        let ordinary = next(head, &owner, add(&confirmed));
        expect(
            roster_append(
                &client,
                &ordinary,
                &[pseudonym(&owner), pseudonym(&confirmed)],
            ),
            409,
            "control_chain_full",
            "ordinary append in reserve",
        );
        let renewal = next(
            head,
            &owner,
            RecordBody::RecoveryRenew {
                new_recovery_authority_pubkey: authority.verifying_key().to_bytes(),
                new_wrapper_locator: [8; 32],
                new_wrapper_ct_hash: [9; 32],
                wrapper_epoch: 0,
                ts: 4,
            },
        );
        expect(
            roster_append(&client, &renewal, &devices),
            409,
            "control_chain_full",
            "recovery renewal in reserve",
        );
    }
    let reset = next(head, &authority, reset(&bootstrap, &authority, 0));
    let response = recovery_append(&client, &reset);
    if records == 4095 {
        expect(response, 409, "control_chain_full", "reset at 4,095");
        assert_head_and_roster(&client, head, &devices);
        assert_chain_tail(&client, std::slice::from_ref(head));
        return;
    }
    expect(response, 200, "", &format!("reset at {records} records"));
    assert_head_and_roster(&client, &reset, &with_bootstrap);
    if records == 4094 {
        // Reopen the object to exercise replay of the pending confirmation,
        // not just the cache entry from the reset append.
        worker.with_worker_stopped(|_| Ok(())).unwrap();
        let rotation = next(&reset, &owner, rotate(&authority));
        expect(
            roster_append(&client, &rotation, &with_bootstrap),
            409,
            "control_chain_full",
            "pending rotation cannot take confirmation's slot",
        );
        let unrelated = next(&reset, &owner, rekey(&owner, &confirmed));
        expect(
            roster_append(&client, &unrelated, &with_bootstrap),
            409,
            "control_chain_full",
            "unrelated rekey cannot take confirmation's slot",
        );
    }
    recovered
        .mint_worker_token(ACCOUNT, &bootstrap, record_hash(&reset), 1)
        .unwrap();
    let confirmation = next(&reset, &bootstrap, rekey(&bootstrap, &confirmed));
    expect(
        roster_append(&recovered, &confirmation, &with_bootstrap),
        200,
        "",
        &format!("rekey after reset at {records} records"),
    );
    assert_head_and_roster(&recovered, &confirmation, &with_bootstrap);
    assert_chain_tail(&recovered, &[reset, confirmation]);
}

#[test]
fn control_capacity_confirms_reset_at_4087() {
    at_capacity_boundary(4087);
}

#[test]
fn control_capacity_confirms_reset_at_4088() {
    at_capacity_boundary(4088);
}

#[test]
fn control_capacity_reset_needs_two_slots_and_protects_the_last_one() {
    at_capacity_boundary(4095);
    at_capacity_boundary(4094);
}

#[test]
fn control_capacity_accepts_a_second_reset_before_first_rekey() {
    let Some(mut worker) = start_worker() else {
        return;
    };
    let client = worker.client_for_account(ACCOUNT).unwrap();
    let (owner, authority, first, second, first_live, second_live) =
        (key(1), key(2), key(3), key(4), key(5), key(6));
    let mut chain = vec![genesis(&client, &owner, &authority)];
    while chain.len() < 4087 {
        chain.push(next(chain.last().unwrap(), &owner, gc_plan()));
    }
    seed_history(&mut worker, &chain);
    let one = next(
        chain.last().unwrap(),
        &authority,
        reset(&first, &authority, 0),
    );
    expect(
        recovery_append(&client, &one),
        200,
        "",
        "first reset outside reserve",
    );
    chain.push(one);
    let two = next(
        chain.last().unwrap(),
        &authority,
        reset(&second, &authority, 0),
    );
    let roster = verify_append(&chain, &two).unwrap();
    assert_eq!(
        roster.devices.get(&first.verifying_key().to_bytes()),
        Some(&pseudonym(&first))
    );
    assert_eq!(
        roster.devices.get(&second.verifying_key().to_bytes()),
        Some(&pseudonym(&second))
    );
    expect(
        recovery_append(&client, &two),
        200,
        "",
        "second reset in reserve",
    );
    let devices = [pseudonym(&owner), pseudonym(&first), pseudonym(&second)];
    let mut client = client;
    client
        .mint_worker_token(ACCOUNT, &second, record_hash(&two), 1)
        .unwrap();
    let confirmed_two = next(&two, &second, rekey(&second, &second_live));
    expect(
        roster_append(&client, &confirmed_two, &devices),
        200,
        "",
        "second rekey first",
    );
    client
        .mint_worker_token(ACCOUNT, &first, record_hash(&confirmed_two), 1)
        .unwrap();
    let confirmed_one = next(&confirmed_two, &first, rekey(&first, &first_live));
    expect(
        roster_append(&client, &confirmed_one, &devices),
        200,
        "",
        "first rekey second",
    );
    assert_head_and_roster(&client, &confirmed_one, &devices);
    assert_chain_tail(&client, &[two, confirmed_two, confirmed_one]);
}

#[test]
fn control_roster_accepts_device_kinds_but_recovery_requires_its_jwt_route() {
    let Some(worker) = start_worker() else { return };
    let mut client = worker.client_for_account(ACCOUNT).unwrap();
    let (owner, authority, second, bootstrap, confirmed) = (key(1), key(2), key(3), key(4), key(5));
    let genesis = genesis(&client, &owner, &authority);
    client
        .mint_worker_token(ACCOUNT, &owner, record_hash(&genesis), 1)
        .unwrap();
    let devices = [pseudonym(&owner)];
    let with_bootstrap = [pseudonym(&owner), pseudonym(&bootstrap)];
    let added = next(&genesis, &owner, add(&second));
    let revoked = next(&added, &owner, revoke(&second));
    let rotated = next(&revoked, &owner, rotate(&authority));
    expect(
        client
            .put_device_wrapper(ACCOUNT, &owner, &[8; 32], &rotation_copy(), 1)
            .unwrap(),
        200,
        "",
        "the rotation's recovery copy",
    );
    for (record, roster, kind) in [
        (
            &added,
            &[pseudonym(&owner), pseudonym(&second)][..],
            "RosterAdd",
        ),
        (&revoked, &devices[..], "RosterRevoke"),
        (&rotated, &devices[..], "KeyRotate"),
    ] {
        expect(roster_append(&client, record, roster), 200, "", kind);
    }
    let reset = next(&rotated, &authority, reset(&bootstrap, &authority, 1));
    expect(
        roster_append(&client, &reset, &with_bootstrap),
        403,
        "record_kind_not_allowed",
        "RecoveryReset on /roster",
    );
    let plan = next(&rotated, &owner, gc_plan());
    expect(
        roster_append(&client, &plan, &devices),
        403,
        "record_kind_not_allowed",
        "GcPlan on /roster",
    );
    assert_head_and_roster(&client, &rotated, &devices);
    expect(
        recovery_append(&client, &reset),
        200,
        "",
        "same reset on /recovery with JWT",
    );

    client
        .mint_worker_token(ACCOUNT, &bootstrap, record_hash(&reset), 1)
        .unwrap();
    let confirmation = next(&reset, &bootstrap, rekey(&bootstrap, &confirmed));
    expect(
        roster_append(&client, &confirmation, &with_bootstrap),
        200,
        "",
        "RosterRekey",
    );
    assert_head_and_roster(&client, &confirmation, &with_bootstrap);
    assert_chain_tail(
        &client,
        &[genesis, added, revoked, rotated, reset, confirmation],
    );
}
