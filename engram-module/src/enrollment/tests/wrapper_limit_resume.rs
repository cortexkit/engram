use super::wrapper_signed::enrolled_worker;
use crate::enrollment::revoke::prepare_revoke;
use crate::test_support::kdf;
use crate::*;
use ed25519_dalek::SigningKey;
use engram_core::account::build_wrapper_payload;
use engram_core::control::{self, RecordBody};
use engram_core::wrapper::{seal_wrapper, ArgonParams};
use engram_worker_harness::{V2Credential, WorkerHarness};

fn owned_wrappers(worker: &mut WorkerHarness, account: [u8; 16]) -> i64 {
    worker
        .with_worker_stopped(|persist| {
            let (db, _) = engram_worker_harness::open_account_do(persist, account)?;
            db.query_row("SELECT count(*) FROM v2_wrappers", [], |row| row.get(0))
                .map_err(|error| error.to_string())
        })
        .unwrap()
}

#[test]
fn stranded_revoke_resumes_when_first_alarm_frees_a_wrapper_slot() {
    revoke_on_a_full_account([0x9d; 16], false);
}

#[test]
fn a_revoke_on_an_account_full_of_old_copies_completes_at_once() {
    revoke_on_a_full_account([0x9e; 16], true);
}

/// `readable` says whether the Worker can tell from their headers that the
/// copies filling the account belong to past key epochs.
fn revoke_on_a_full_account(account: [u8; 16], readable: bool) {
    let _kdf = kdf();
    let Some((mut worker, path, state, code)) = enrolled_worker(account) else {
        return;
    };
    let lost = fold_scale_worker::second_device(&worker, &state);
    let ks = state.enrollment().unwrap();
    let signer = SigningKey::from_bytes(&ks.device_seed);
    let mut client = worker.client_for_account(account).unwrap();
    let params = json!({"confirm": true, "devicePseudonym": hex16(&lost.device_pseudonym),
                        "workerUrl": worker.base_url(), "accountJwt": client.account_jwt()});
    let target = cloud::CloudTarget::new(worker.base_url(), client.account_jwt().into(), None);
    let mut chain =
        decode_verified_chain(&target.get_chain_with_account_jwt(&account, 0).unwrap()).unwrap();
    let kf = state.keystore.as_ref().unwrap();

    // Seed the state a pre-retirement Worker would have kept: an owned copy for
    // each epoch. The historical copies only fill slots; the current copy
    // must also seal the epoch and keys named by the synthetic history.
    let authority = SigningKey::from_bytes(&[0x25; 32]);
    let mut bmks = zeroize::Zeroizing::new(ks.bmks.clone());
    bmks.extend((1..=63u8).map(|epoch| (u32::from(epoch), [epoch; 32])));
    let payload = build_wrapper_payload(
        &ks.keyset_id,
        &bmks,
        &authority,
        &control::record_hash(&chain[0]),
    );
    let current_copy = seal_wrapper(
        &code,
        &account,
        &ks.keyset_id,
        63,
        ArgonParams::default(),
        [0x63; 16],
        [0x63; 24],
        &payload,
    )
    .unwrap();
    let first_rotation = chain.len();
    let mut head = ks.control_head;
    // The seeded copies are this device's signed uploads for key epoch 1: the
    // Worker refuses an unsigned upload once the account exists.
    client
        .mint_worker_token(account, &signer, ks.control_head, ks.account_generation)
        .unwrap();
    let mut old_copy = ks.wrapper_wire.clone();
    if !readable {
        // A format from a newer release. The Worker leaves such a copy alone
        // unless the history names it, so an upload can't make room and the
        // account stays full until the background scan of the history.
        old_copy[4] = 0xff;
        worker
            .with_worker_stopped(|persist| {
                let (db, _) = engram_worker_harness::open_account_do(persist, account)?;
                db.execute("DELETE FROM v2_wrappers", [])
                    .map_err(|error| error.to_string())
            })
            .unwrap();
        let reply = client
            .put_device_wrapper(account, &signer, &[0xee; 32], &old_copy, 1)
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
    }
    for epoch in 1..=63u8 {
        let locator = [epoch; 32];
        assert_ne!(locator, ks.wrapper_locator);
        let wrapper = if epoch == 63 {
            &current_copy
        } else {
            &old_copy
        };
        let reply = client
            .put_device_wrapper(account, &signer, &locator, wrapper, 1)
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
        let bmk = [epoch; 32];
        let epoch = u32::from(epoch);
        let record = control::sign_record(
            head,
            chain.len() as u64,
            &signer,
            RecordBody::KeyRotate {
                new_key_epoch: epoch,
                new_wrapper_locator: locator,
                new_wrapper_ct_hash: *blake3::hash(wrapper).as_bytes(),
                new_recovery_authority_pubkey: authority.verifying_key().to_bytes(),
                bmk_commitment: control::bmk_commitment(&ks.keyset_id, epoch, &bmk),
                ts: chain.len() as u64,
            },
        );
        head = control::record_hash(&record);
        kf.update_after_rotation(
            epoch,
            bmk,
            locator,
            wrapper.clone(),
            head,
            record.seq,
            ks.roster_devices.clone(),
        )
        .unwrap();
        chain.push(record);
    }
    worker
        .with_worker_stopped(|persist| {
            let (mut db, _) = engram_worker_harness::open_account_do(persist, account)?;
            let mut seed = || -> rusqlite::Result<()> {
                let tx = db.transaction()?;
                for record in &chain[first_rotation..] {
                    tx.execute(
                        "INSERT INTO v2_control_chain(seq,wire) VALUES(?,?)",
                        rusqlite::params![
                            i64::try_from(record.seq).unwrap(),
                            control::record_to_bytes(record)
                        ],
                    )?;
                }
                tx.execute(
                    "UPDATE v2_control_meta SET control_head=? WHERE id=1",
                    [head],
                )?;
                tx.execute("DELETE FROM v2_wrapper_backfill", [])?;
                tx.commit()
            };
            seed().map_err(|error| error.to_string())
        })
        .unwrap();

    if readable {
        assert_eq!(owned_wrappers(&mut worker, account), 64);
        let done = state.revoke(&params).unwrap();
        assert_eq!(done["rotation"], "landed");
        assert_eq!(done["keyEpoch"], 64);
        assert_eq!(owned_wrappers(&mut worker, account), 1);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
        return;
    }

    // Land only the journaled revoke, as a daemon that reserved no wrapper
    // slot could do. Its first rotation attempt must hit the full account.
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    let roster = control::verify_chain(&chain).unwrap();
    let journal = prepare_revoke(
        &params,
        &ks,
        store,
        &chain,
        &roster,
        (lost.device_pseudonym, None),
    )
    .unwrap();
    client
        .mint_worker_token(account, &signer, head, ks.account_generation)
        .unwrap();
    let record = control::record_from_bytes(&journal.attempts[0]).unwrap();
    let revoke_head = control::record_hash(&record);
    let reply = client.post_v2(account, "roster", &json!({"operation": "control_head_cas", "expected_head": head,
        "new_head": revoke_head, "seq": record.seq, "record": journal.attempts[0], "devices": [ks.device_pseudonym]}), V2Credential::WorkerToken).unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(owned_wrappers(&mut worker, account), 64);
    let refusal = state.revoke(&params).unwrap_err();
    assert_eq!(refusal.0, "wrapper_count_limit", "{refusal:?}");
    assert_eq!(store.revoke_journal().unwrap().as_ref(), Some(&journal));
    let wal = store.rotation_wal().unwrap().unwrap();
    assert_eq!(wal.new_epoch, 64);

    client
        .mint_worker_token(account, &signer, revoke_head, ks.account_generation)
        .unwrap();
    let alarm = client
        .post_v2(
            account,
            "test-usage",
            &json!({"op": "wrapper_retirement_alarm"}),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(alarm.status, 200, "{}", alarm.text());
    assert_eq!(alarm.text(), "wrapper retirement page");
    // The first alarm only scans one page. It must free space without removing
    // the committed epoch's wrapper; the live rotation can retire the rest.
    assert!((1..64).contains(&owned_wrappers(&mut worker, account)));
    assert!(target.get_wrapper(&[63; 32]).unwrap().is_some());

    let resumed = state.revoke(&params).unwrap();
    assert_eq!(resumed["rotation"], "landed");
    assert_eq!(resumed["keyEpoch"], 64);
    assert!(store.revoke_journal().unwrap().is_none());
    assert!(store.rotation_wal().unwrap().is_none());
    let readback = target.get_chain_with_account_jwt(&account, 0).unwrap();
    assert_eq!(readback.len(), chain.len() + 2);
    assert_eq!(readback[chain.len()], journal.attempts[0]);
    assert_eq!(readback.last().unwrap(), &wal.control_record);
    assert_eq!(owned_wrappers(&mut worker, account), 1);

    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
