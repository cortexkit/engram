use ed25519_dalek::SigningKey;
use engram_core::control::{
    record_hash, record_to_bytes, sign_record, verify_chain, ControlRecord, RecordBody,
};
use engram_worker_harness::{
    open_account_do, runtime_availability, worker_runtime_required, HttpResponse,
    RuntimeAvailability, V2Credential, WorkerClient, WorkerHarness,
};
use serde_json::json;

pub(super) const ACCOUNT: [u8; 16] = [0xA1; 16];

pub(super) fn start_worker() -> Option<WorkerHarness> {
    match runtime_availability() {
        RuntimeAvailability::Available(runtime) => {
            Some(WorkerHarness::start(runtime, &[]).unwrap())
        }
        RuntimeAvailability::Missing(reason) => {
            assert!(!worker_runtime_required(), "{reason}");
            eprintln!("SKIP control chain capacity: {reason}");
            None
        }
    }
}

pub(super) fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub(super) fn pseudonym(key: &SigningKey) -> [u8; 16] {
    engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes())
}

pub(super) fn expect(response: HttpResponse, status: u16, code: &str, label: &str) -> HttpResponse {
    assert_eq!(response.status, status, "{label}: {}", response.text());
    if status != 200 {
        assert_eq!(response.json().unwrap()["code"], code, "{label}");
    }
    response
}

pub(super) fn genesis(
    client: &WorkerClient,
    owner: &SigningKey,
    recovery: &SigningKey,
) -> ControlRecord {
    let device = pseudonym(owner);
    let record = sign_record(
        [0; 32],
        0,
        owner,
        RecordBody::Genesis {
            account_id: ACCOUNT,
            keyset_id: [1; 16],
            device_pseudonym: device,
            recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
            bmk_commitment: [5; 32],
            wrapper_locator: [6; 32],
            ts: 1,
        },
    );
    expect(client.post_v2(ACCOUNT, "lifecycle", &json!({
        "operation": "genesis_create", "account_generation": 1, "quota_bytes": 1_000_000,
        "device": device, "control_head": record_hash(&record),
        "control_record": record_to_bytes(&record),
    }), V2Credential::AccountJwt).unwrap(), 200, "", "genesis");
    record
}

pub(super) fn next(parent: &ControlRecord, signer: &SigningKey, body: RecordBody) -> ControlRecord {
    sign_record(record_hash(parent), parent.seq + 1, signer, body)
}

pub(super) fn seed_history(worker: &mut WorkerHarness, chain: &[ControlRecord]) {
    let roster = verify_chain(chain).unwrap();
    // Seed the prefix offline so each boundary test sends only the appends it
    // is testing through HTTP. The Worker still verifies the history on load.
    worker
        .with_worker_stopped(|persist| {
            let (mut db, _) = open_account_do(persist, ACCOUNT)?;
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
                tx.execute("DELETE FROM v2_roster_keys", [])?;
                tx.execute("DELETE FROM v2_roster", [])?;
                for (pubkey, device) in &roster.devices {
                    tx.execute("INSERT INTO v2_roster (device) VALUES (?)", [device])?;
                    tx.execute(
                        "INSERT INTO v2_roster_keys (device, pubkey) VALUES (?, ?)",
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
}

pub(super) fn roster_append(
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

pub(super) fn recovery_append(client: &WorkerClient, record: &ControlRecord) -> HttpResponse {
    client
        .post_v2(
            ACCOUNT,
            "recovery",
            &json!({ "record": record_to_bytes(record) }),
            V2Credential::AccountJwt,
        )
        .unwrap()
}

pub(super) fn assert_head_and_roster(
    client: &WorkerClient,
    head: &ControlRecord,
    devices: &[[u8; 16]],
) {
    let state = expect(
        client
            .get_v2(ACCOUNT, "state", V2Credential::AccountJwt)
            .unwrap(),
        200,
        "",
        "account state readback",
    )
    .json()
    .unwrap();
    assert_eq!(
        state["control_head"],
        engram_worker_harness::hex(&record_hash(head))
    );
    let mut got: Vec<String> =
        serde_json::from_value::<Vec<String>>(state["roster"].clone()).unwrap();
    got.sort_unstable();
    let mut expected: Vec<_> = devices
        .iter()
        .map(|device| engram_worker_harness::hex(device))
        .collect();
    expected.sort_unstable();
    assert_eq!(got, expected);
}

pub(super) fn assert_chain_tail(client: &WorkerClient, records: &[ControlRecord]) {
    let route = format!("chain?from={}", records[0].seq);
    let response = expect(
        client
            .get_v2(ACCOUNT, &route, V2Credential::AccountJwt)
            .unwrap(),
        200,
        "",
        "control chain readback",
    );
    let mut expected = Vec::new();
    for record in records {
        let wire = record_to_bytes(record);
        expected.extend_from_slice(&(wire.len() as u32).to_le_bytes());
        expected.extend(wire);
    }
    assert_eq!(response.body, expected);
}
