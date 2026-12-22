use ed25519_dalek::SigningKey;
use engram_core::control::{
    record_hash, record_to_bytes, sign_record, ControlRecord, LifecycleAct, RecordBody,
};
use engram_worker_harness::{
    HttpResponse, RuntimeAvailability, V2Credential, WorkerClient, WorkerHarness,
};
use serde_json::json;

const ACCOUNT: [u8; 16] = [0xC6; 16];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn pseudonym(key: &SigningKey) -> [u8; 16] {
    engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes())
}

fn next(chain: &[ControlRecord], signer: &SigningKey, body: RecordBody) -> ControlRecord {
    sign_record(
        record_hash(chain.last().unwrap()),
        chain.len() as u64,
        signer,
        body,
    )
}

fn revoke(target: &SigningKey) -> RecordBody {
    RecordBody::RosterRevoke {
        revoked_pubkey: target.verifying_key().to_bytes(),
        reason_class: 1,
        ts: 2,
    }
}

fn rotate(epoch: u32) -> RecordBody {
    RecordBody::KeyRotate {
        new_key_epoch: epoch,
        new_wrapper_locator: [8; 32],
        new_wrapper_ct_hash: *blake3::hash(&rotation_copy()).as_bytes(),
        new_recovery_authority_pubkey: key(0).verifying_key().to_bytes(),
        bmk_commitment: [10; 32],
        ts: 3,
    }
}

/// The recovery copy that every `rotate` names.
fn rotation_copy() -> Vec<u8> {
    let mut wire = vec![7; 96];
    wire[..4].copy_from_slice(b"ENGW");
    wire
}

fn gc_plan() -> RecordBody {
    RecordBody::GcPlan {
        plan_digest: [7; 32],
        sweep_epoch: 1,
        ts: 2,
    }
}

fn status(response: HttpResponse, expected: u16, code: &str, label: &str) {
    assert_eq!(response.status, expected, "{label}: {}", response.text());
    if expected != 200 {
        assert_eq!(response.json().unwrap()["code"], code, "{label}");
    }
}

fn roster_append(
    client: &WorkerClient,
    record: &ControlRecord,
    devices: &[[u8; 16]],
) -> HttpResponse {
    client
        .post_v2(
            ACCOUNT,
            "roster",
            &json!({
                "operation": "control_head_cas", "expected_head": record.parent,
                "new_head": record_hash(record), "seq": record.seq,
                "record": record_to_bytes(record), "devices": devices,
            }),
            V2Credential::WorkerToken,
        )
        .unwrap()
}

fn full(response: HttpResponse, label: &str) {
    status(response, 409, "control_chain_full", label);
}

fn assert_chain_bytes(client: &WorkerClient, expected: &[ControlRecord]) {
    let mut route = "chain?from=0".to_string();
    let mut records = expected.iter();
    loop {
        let response = client
            .get_v2(ACCOUNT, &route, V2Credential::AccountJwt)
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        let mut bytes = response.body.as_slice();
        while !bytes.is_empty() {
            let (length, rest) = bytes.split_at(4);
            let (wire, rest) =
                rest.split_at(u32::from_le_bytes(length.try_into().unwrap()) as usize);
            let record = records
                .next()
                .expect("readback returned an unexpected record");
            assert_eq!(
                wire,
                record_to_bytes(record),
                "readback at sequence {}",
                record.seq
            );
            bytes = rest;
        }
        let Some(cursor) = response.header("x-engram-next-cursor") else {
            break;
        };
        route = format!("chain?from=0&cursor={cursor}");
    }
    assert_eq!(records.len(), 0, "readback did not return the entire chain");
}

fn seed_chain(worker: &mut WorkerHarness, client: &WorkerClient) -> Vec<ControlRecord> {
    let owner = key(2);
    let genesis = sign_record(
        [0; 32],
        0,
        &owner,
        RecordBody::Genesis {
            account_id: ACCOUNT,
            keyset_id: [1; 16],
            device_pseudonym: pseudonym(&owner),
            recovery_authority_pubkey: key(0).verifying_key().to_bytes(),
            bmk_commitment: [5; 32],
            wrapper_locator: [6; 32],
            ts: 1,
        },
    );
    status(client.post_v2(ACCOUNT, "lifecycle", &json!({
        "operation": "genesis_create", "account_generation": 1, "quota_bytes": 1_000_000,
        "device": pseudonym(&owner), "control_head": record_hash(&genesis),
        "control_record": record_to_bytes(&genesis),
    }), V2Credential::AccountJwt).unwrap(), 200, "", "genesis");

    let mut chain = vec![genesis];
    // Devices 2 through 9 each revoke a different victim; device 11 revokes
    // itself. Device 10 can still revoke device 29 at the boundary.
    for seed in (1..=11).filter(|seed| *seed != 2).chain(21..=29) {
        let new = key(seed);
        chain.push(next(
            &chain,
            &owner,
            RecordBody::RosterAdd {
                new_pubkey: new.verifying_key().to_bytes(),
                device_pseudonym: pseudonym(&new),
                ts: 2,
            },
        ));
    }
    for seed in 2..=9 {
        chain.push(next(&chain, &key(seed), revoke(&key(seed + 19))));
    }
    chain.push(next(&chain, &key(11), revoke(&key(11))));
    while chain.len() < 4087 {
        chain.push(next(&chain, &owner, gc_plan()));
    }

    // Seed verified history in one offline transaction rather than sending
    // thousands of fixture HTTP writes. All appends under test go through HTTP.
    let roster = engram_core::control::verify_chain(&chain).unwrap();
    worker
        .with_worker_stopped(|persist| {
            let (mut db, _) = engram_worker_harness::open_account_do(persist, ACCOUNT)?;
            let tx = db.transaction().map_err(|error| error.to_string())?;
            let insert = || -> rusqlite::Result<()> {
                let mut statement =
                    tx.prepare("INSERT INTO v2_control_chain (seq, wire) VALUES (?, ?)")?;
                for record in &chain[1..] {
                    statement.execute(rusqlite::params![
                        i64::try_from(record.seq).unwrap(),
                        record_to_bytes(record)
                    ])?;
                }
                tx.execute(
                    "UPDATE v2_control_meta SET control_head = ? WHERE id=1",
                    [&roster.head],
                )?;
                for (pubkey, device) in &roster.devices {
                    tx.execute(
                        "INSERT OR IGNORE INTO v2_roster (device) VALUES (?)",
                        [device],
                    )?;
                    tx.execute(
                        "INSERT OR IGNORE INTO v2_roster_keys (device, pubkey) VALUES (?, ?)",
                        rusqlite::params![device, pubkey],
                    )?;
                }
                Ok(())
            };
            insert()
                .and_then(|()| tx.commit())
                .map_err(|error| error.to_string())
        })
        .unwrap();
    chain
}

#[test]
fn control_chain_reserves_eight_slots_for_active_revokers_and_remains_readable() {
    let runtime = match engram_worker_harness::runtime_availability() {
        RuntimeAvailability::Available(runtime) => runtime,
        RuntimeAvailability::Missing(reason) => {
            assert!(
                !engram_worker_harness::worker_runtime_required(),
                "{reason}"
            );
            eprintln!("SKIP control chain reserve: {reason}");
            return;
        }
    };
    let mut worker = WorkerHarness::start(runtime, &[]).unwrap();
    let mut owner = worker.client_for_account(ACCOUNT).unwrap();
    let mut other = worker.client_for_account(ACCOUNT).unwrap();
    let mut chain = seed_chain(&mut worker, &owner);
    let head = record_hash(chain.last().unwrap());
    owner.mint_worker_token(ACCOUNT, &key(2), head, 1).unwrap();
    other.mint_worker_token(ACCOUNT, &key(1), head, 1).unwrap();

    let devices: Vec<_> = (1..=10).map(|seed| pseudonym(&key(seed))).collect();
    let record = next(&chain, &key(10), revoke(&key(29)));
    status(
        roster_append(&owner, &record, &devices),
        200,
        "",
        "revoke at 4,087",
    );
    chain.push(record);
    assert_eq!(chain.len(), 4088);

    let new_device = key(30);
    let ordinary = next(
        &chain,
        &key(1),
        RecordBody::RosterAdd {
            new_pubkey: new_device.verifying_key().to_bytes(),
            device_pseudonym: pseudonym(&new_device),
            ts: 3,
        },
    );
    let mut expanded = devices.clone();
    expanded.push(pseudonym(&new_device));
    full(
        roster_append(&other, &ordinary, &expanded),
        "another device's ordinary append at 4,088",
    );
    let not_a_revoker = next(&chain, &key(1), rotate(1));
    full(
        roster_append(&other, &not_a_revoker, &devices),
        "rotation by a device that never revoked",
    );
    let inactive = next(&chain, &key(11), rotate(1));
    full(
        roster_append(&owner, &inactive, &devices),
        "rotation by an inactive revoker",
    );

    let lifecycle = next(
        &chain,
        &key(1),
        RecordBody::Lifecycle(LifecycleAct::QuotaRaise {
            quota_bytes: 2_000_000,
        }),
    );
    full(
        other
            .post_v2(
                ACCOUNT,
                "lifecycle",
                &json!({ "operation": "signed_act", "record": record_to_bytes(&lifecycle) }),
                V2Credential::WorkerToken,
            )
            .unwrap(),
        "lifecycle append at 4,088",
    );
    let deletion = next(
        &chain,
        &key(1),
        RecordBody::Lifecycle(LifecycleAct::DeleteGenerations {
            device: pseudonym(&key(1)),
            ranks: vec![(1, [1; 16])],
        }),
    );
    full(
        other
            .post_v2(
                ACCOUNT,
                "lifecycle",
                &json!({ "operation": "signed_act", "record": record_to_bytes(&deletion) }),
                V2Credential::WorkerToken,
            )
            .unwrap(),
        "DeleteGenerations append at 4,088",
    );
    // Recovery at 4,088 now succeeds and is covered by v3_control_capacity.
    // Leave these slots free to check that all eight revokers can rotate.
    assert_chain_bytes(&owner, &chain);

    status(
        owner
            .put_device_wrapper(ACCOUNT, &key(2), &[8; 32], &rotation_copy(), 1)
            .unwrap(),
        200,
        "",
        "the rotations' recovery copy",
    );
    for (epoch, seed) in (1..=8).zip(2..=9) {
        let revoker = key(seed);
        let record = next(&chain, &revoker, rotate(epoch));
        status(
            roster_append(&owner, &record, &devices),
            200,
            "",
            "pending revoker rotates in reserve",
        );
        chain.push(record);
        if epoch == 1 {
            let repeat = next(&chain, &revoker, rotate(2));
            full(
                roster_append(&owner, &repeat, &devices),
                "same signer has already rotated after revoking",
            );
        }
    }
    assert_eq!(chain.len(), 4096);
    // A cold fold has to replay all 4,096 records before refusing the append.
    worker.with_worker_stopped(|_| Ok(())).unwrap();
    let extra = next(&chain, &key(10), rotate(9));
    full(
        roster_append(&owner, &extra, &devices),
        "pending revoker cannot exceed 4,096",
    );
    assert_chain_bytes(&owner, &chain);
}
