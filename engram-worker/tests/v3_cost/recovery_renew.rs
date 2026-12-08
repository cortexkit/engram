use super::*;
use engram_core::cloud::sync::device_pseudonym;
use engram_core::wrapper::seal_wrapper_v2;

fn format_2(acct: &Acct, epoch: u32) -> Vec<u8> {
    seal_wrapper_v2(
        &[0x30; 32].into(),
        &acct.id,
        &[0x21; 16],
        epoch,
        [0x31; 16],
        [0x32; 24],
        &[0x33; 40],
    )
    .unwrap()
}

fn legacy_copy() -> Vec<u8> {
    let mut wire = wrapper_wire(96);
    wire[4] = 1;
    wire[5..9].copy_from_slice(&0u32.to_le_bytes());
    wire
}

fn expect_status(response: Response, status: u16) {
    assert_eq!(response.status(), status, "{}", response.text().unwrap());
}

fn assert_reply(response: Response, status: u16, expected: Value) {
    let actual_status = response.status();
    let text = response.text().unwrap();
    assert_eq!(actual_status, status, "{text}");
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), expected);
}

fn expect_refused(response: Response, code: &str) {
    assert_reply(response, 409, json!({"code": code}));
}

#[test]
fn recovery_renew_wrapper_put_binds_format_2_at_the_current_epoch() {
    let Some(runtime) = runtime_or_skip() else {
        return;
    };
    let mut harness = WorkerHarness::start(runtime, &[]).unwrap();
    let acct = open(&harness, [0x91; 16], [0x51; 32]);
    let current = format_2(&acct, 0);
    let next = format_2(&acct, 1);
    let legacy = legacy_copy();
    let locator = [0x34; 32];

    expect_refused(
        wrapper_put_at(&acct, locator, &next, 0),
        "wrapper_epoch_mismatch",
    );
    expect_refused(
        wrapper_put_at(&acct, locator, &legacy, 0),
        "wrapper_epoch_mismatch",
    );
    expect_status(wrapper_get(&acct, locator), 404);
    assert_eq!(wrapper_sql(&mut harness, &acct), (0, 0, 0, 0));

    expect_status(wrapper_put_at(&acct, locator, &current, 0), 200);
    expect_status(wrapper_put_at(&acct, locator, &current, 0), 200);
    assert_eq!(
        wrapper_get(&acct, locator).bytes().unwrap().as_ref(),
        current
    );
    expect_refused(
        wrapper_put_at(&acct, locator, &next, 1),
        "wrapper_locator_bound_differently",
    );

    // Both formats still stage a rotation using the next-epoch signature.
    expect_status(wrapper_put_at(&acct, [0x35; 32], &next, 1), 200);
    expect_status(wrapper_put_at(&acct, [0x36; 32], &legacy, 1), 200);
    let charged = (current.len() + next.len() + legacy.len()) as i64;
    assert_eq!(wrapper_sql(&mut harness, &acct), (charged, charged, 3, 0));
}

fn append(acct: &Acct, record: &control::ControlRecord, devices: &[[u8; 16]]) -> Response {
    acct.post_json(
        "roster",
        &json!({
            "operation": "control_head_cas", "expected_head": record.parent,
            "new_head": control::record_hash(record), "seq": record.seq,
            "record": control::record_to_bytes(record), "devices": devices,
        }),
    )
}

fn expect_readers_not_ready(response: Response, devices: &[[u8; 16]]) {
    let mut computers = devices.iter().map(|id| hex_of(id)).collect::<Vec<_>>();
    computers.sort_unstable();
    assert_reply(
        response,
        409,
        json!({"code": "readers_not_ready", "detail": {"computers": computers}}),
    );
}

fn change_rows(
    harness: &mut WorkerHarness,
    acct: &Acct,
    change: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<()>,
) {
    harness
        .with_worker_stopped(|persist| {
            let (db, _) = engram_worker_harness::open_account_do(persist, acct.id)?;
            change(&db).map_err(|error| error.to_string())
        })
        .unwrap();
}

#[test]
fn recovery_renew_refuses_missing_wrappers_and_unready_readers_then_retires_old_copy() {
    let Some(runtime) = runtime_or_skip() else {
        return;
    };
    let mut harness = WorkerHarness::start(runtime, &[]).unwrap();
    let acct = open(&harness, [0x92; 16], [0x51; 32]);
    let old = [0x24; 32];
    let new = [0x34; 32];
    let legacy = legacy_copy();
    let replacement = format_2(&acct, 0);
    let hash = *blake3::hash(&replacement).as_bytes();
    expect_status(wrapper_put_at(&acct, old, &legacy, 1), 200);

    let other_key = SigningKey::from_bytes(&[0x52; 32])
        .verifying_key()
        .to_bytes();
    let other = device_pseudonym(&other_key);
    let devices = [acct.device, other];
    let add = control::sign_record(
        acct.head,
        1,
        &acct.key,
        RecordBody::RosterAdd {
            new_pubkey: other_key,
            device_pseudonym: other,
            ts: 2,
        },
    );
    expect_status(append(&acct, &add, &devices), 200);
    let new_authority = SigningKey::from_bytes(&[0x53; 32])
        .verifying_key()
        .to_bytes();
    let renewal = |locator, digest, wrapper_epoch| {
        control::sign_record(
            control::record_hash(&add),
            2,
            &acct.key,
            RecordBody::RecoveryRenew {
                new_recovery_authority_pubkey: new_authority,
                new_wrapper_locator: locator,
                new_wrapper_ct_hash: digest,
                wrapper_epoch,
                ts: 3,
            },
        )
    };
    let record = renewal(new, hash, 0);

    expect_readers_not_ready(append(&acct, &record, &devices), &devices);
    change_rows(&mut harness, &acct, |db| {
        db.execute(
            "INSERT INTO v2_control_readers VALUES (?,2),(?,1)",
            rusqlite::params![acct.key.verifying_key().as_bytes(), other_key],
        )?;
        Ok(())
    });
    expect_readers_not_ready(append(&acct, &record, &devices), &[other]);
    change_rows(&mut harness, &acct, |db| {
        db.execute("UPDATE v2_control_readers SET control_reader=2", [])?;
        db.execute("DELETE FROM v2_roster_keys WHERE device=?", [other])?;
        Ok(())
    });
    expect_readers_not_ready(append(&acct, &record, &devices), &[other]);
    change_rows(&mut harness, &acct, |db| {
        db.execute(
            "INSERT INTO v2_roster_keys(device,pubkey) VALUES (?,?)",
            rusqlite::params![other, other_key],
        )?;
        Ok(())
    });

    expect_refused(append(&acct, &record, &devices), "wrapper_missing");
    assert_eq!(wrapper_get(&acct, old).bytes().unwrap().as_ref(), legacy);
    let legacy_target = [0x35; 32];
    expect_status(wrapper_put_at(&acct, legacy_target, &legacy, 1), 200);
    let wrong_format = renewal(legacy_target, *blake3::hash(&legacy).as_bytes(), 0);
    expect_refused(
        append(&acct, &wrong_format, &devices),
        "wrapper_frame_mismatch",
    );
    assert_eq!(wrapper_get(&acct, old).bytes().unwrap().as_ref(), legacy);

    expect_status(wrapper_put_at(&acct, new, &replacement, 0), 200);
    let wrong_hash = renewal(new, [0x75; 32], 0);
    expect_refused(
        append(&acct, &wrong_hash, &devices),
        "wrapper_hash_mismatch",
    );
    assert_eq!(wrapper_get(&acct, old).bytes().unwrap().as_ref(), legacy);
    let wrong_epoch = renewal(new, hash, 1);
    assert_reply(
        append(&acct, &wrong_epoch, &devices),
        400,
        json!({"code":"control_record_invalid"}),
    );

    let retained = (legacy.len() + replacement.len()) as i64;
    let charged = retained + legacy.len() as i64;
    assert_eq!(wrapper_sql(&mut harness, &acct), (charged, charged, 3, 0));
    expect_status(append(&acct, &record, &devices), 200);
    expect_status(wrapper_get(&acct, old), 404);
    assert_eq!(
        wrapper_get(&acct, new).bytes().unwrap().as_ref(),
        replacement
    );
    assert_eq!(wrapper_sql(&mut harness, &acct), (retained, retained, 2, 0));

    // Restore the old binding and make the backfill start from scratch. It
    // must find the renewal on its own and keep the replacement copy.
    expect_status(wrapper_put_at(&acct, old, &legacy, 1), 200);
    change_rows(&mut harness, &acct, |db| {
        db.execute("DELETE FROM v2_wrapper_backfill", [])?;
        Ok(())
    });
    wrapper_alarm(&acct);
    expect_status(wrapper_get(&acct, old), 404);
    assert_eq!(
        wrapper_get(&acct, new).bytes().unwrap().as_ref(),
        replacement
    );
    assert_eq!(wrapper_sql(&mut harness, &acct), (retained, retained, 2, 0));
}
