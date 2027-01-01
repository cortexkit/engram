use super::*;
use crate::test_sqlite::Sqlite;
use ed25519_dalek::SigningKey;
use engram_core::signed_req::{req_to_bytes, sign_req};
use rows_sql::control_reader::DELETE_GENERATIONS_CONTROL_READER;
use rows_sql::{
    CountingSql, Effect, InstanceGauge, Registers, RequestCounters, RosterKeyBinding, RosterState,
    SqlRows,
};
use serde::Deserialize;

const ACCOUNT: [u8; 16] = [1; 16];
const HEAD: [u8; 32] = [2; 32];
const DEVICE: [u8; 16] = [3; 16];
const NOW: u64 = 1_000_000;

fn set_roster(rows: &mut SqlRows<Sqlite>, entries: &[(&SigningKey, [u8; 16])]) {
    rows.apply(&[Effect::UpdateRoster(RosterState {
        devices: entries.iter().map(|(_, device)| *device).collect(),
    })])
    .unwrap();
    rows.replace_roster_bindings(
        &entries
            .iter()
            .map(|(key, device)| RosterKeyBinding {
                pubkey: key.verifying_key().to_bytes(),
                device: *device,
            })
            .collect::<Vec<_>>(),
    )
    .unwrap();
}

fn setup() -> (Arc<Sqlite>, SqlRows<Sqlite>, SigningKey) {
    let backend = Arc::new(Sqlite::new());
    // The deployed schema already has these tables when the Worker upgrades.
    backend
        .connection
        .lock()
        .unwrap()
        .execute_batch(
            "CREATE TABLE v2_roster (device BLOB PRIMARY KEY);
         CREATE TABLE v2_roster_keys (device BLOB PRIMARY KEY, pubkey BLOB NOT NULL UNIQUE);
         CREATE TABLE v2_nonces (nonce BLOB PRIMARY KEY, seen_at INTEGER NOT NULL);",
        )
        .unwrap();
    let mut rows = SqlRows::new(CountingSql::new(
        Arc::clone(&backend),
        RequestCounters::new(Arc::new(InstanceGauge::new("reader reports".into()))),
    ))
    .with_request_time(NOW);
    rows.prepare_unenrolled_schema().unwrap();
    rows.apply(&[
        Effect::SetControlHead(HEAD),
        Effect::UpdateRegisters(Registers {
            account_generation: 1,
            ..Default::default()
        }),
    ])
    .unwrap();
    let key = SigningKey::from_bytes(&[4; 32]);
    set_roster(&mut rows, &[(&key, DEVICE)]);
    (backend, rows, key)
}

fn resource_id(reader: u32) -> [u8; 32] {
    let mut id = [0; 32];
    id[..13].copy_from_slice(CONTROL_READER_RESOURCE_TAG);
    id[13..17].copy_from_slice(&reader.to_le_bytes());
    id
}

fn request(key: &SigningKey, nonce: u8, id: [u8; 32]) -> Vec<u8> {
    request_at_head(key, nonce, id, HEAD)
}

fn request_at_head(key: &SigningKey, nonce: u8, id: [u8; 32], head: [u8; 32]) -> Vec<u8> {
    let body = b"\x0dengram-worker\x84\x03\x00\x00";
    let signed = req_to_bytes(&sign_req(
        key,
        ACCOUNT,
        Operation::DeviceAuth,
        id,
        body,
        [nonce; 16],
        [nonce; 24],
        NOW + 120_000,
        head,
        1,
    ));
    let mut wire = (signed.len() as u32).to_le_bytes().to_vec();
    wire.extend_from_slice(&signed);
    wire.extend_from_slice(body);
    wire
}

fn mint(rows: &SqlRows<Sqlite>, wire: &[u8]) -> rows_sql::R<String> {
    rows.atomic(|| mint_and_record_auth(&mut rows.fork(), ACCOUNT, wire, Some([5; 32])))?
        .map(|mint| mint.token)
        .ok_or_else(|| RowsError::Conflict("device_not_enrolled".into()))
}

fn stored_reader(backend: &Sqlite, key: &SigningKey) -> Option<u32> {
    use rusqlite::OptionalExtension;
    backend
        .connection
        .lock()
        .unwrap()
        .query_row(
            "SELECT control_reader FROM v2_control_readers WHERE pubkey=?",
            [key.verifying_key().as_bytes()],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
}

#[test]
fn control_reader_resource_id_is_exact_and_signed() {
    let exact = *b"controlReader\x78\x56\x34\x12\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    assert_eq!(resource_id(0x1234_5678), exact);
    assert_eq!(decode_resource_id(&exact).unwrap(), Some(0x1234_5678));
    assert_eq!(decode_resource_id(&[0; 32]).unwrap(), None);

    let (backend, rows, key) = setup();
    let mut bad_padding = exact;
    bad_padding[31] = 1;
    assert!(matches!(
        mint(&rows, &request(&key, 1, bad_padding)),
        Err(RowsError::Conflict(code)) if code == "device_auth_operation_mismatch"
    ));

    let mut wire = request(&key, 2, exact);
    let end = 4 + u32::from_le_bytes(wire[..4].try_into().unwrap()) as usize;
    let mut signed = req_from_bytes(&wire[4..end]).unwrap();
    signed.resource_id = resource_id(1);
    wire[4..end].copy_from_slice(&req_to_bytes(&signed));
    assert!(matches!(
        mint(&rows, &wire),
        Err(RowsError::Conflict(code)) if code == "device_auth_refused:Req(BadSignature)"
    ));
    assert_eq!(stored_reader(&backend, &key), None);
    assert!(!rows.nonce_seen(&[2; 24]).unwrap());
}

#[test]
fn mint_keeps_latest_control_reader_not_highest_and_legacy_clears_it() {
    let (backend, rows, key) = setup();
    let blocked = || rows.devices_below_delete_generations_reader().unwrap();
    assert_eq!(DELETE_GENERATIONS_CONTROL_READER, 1);
    assert_eq!(blocked(), [DEVICE]);

    let first = request(&key, 1, resource_id(2));
    mint(&rows, &first).unwrap();
    assert_eq!(stored_reader(&backend, &key), Some(2));
    assert!(blocked().is_empty());

    mint(&rows, &request(&key, 2, resource_id(0))).unwrap();
    assert_eq!(stored_reader(&backend, &key), Some(0));
    assert_eq!(blocked(), [DEVICE]);
    assert!(matches!(
        mint(&rows, &first),
        Err(RowsError::Conflict(code)) if code == "device_auth_fence:NonceReplayed"
    ));
    assert_eq!(stored_reader(&backend, &key), Some(0));

    mint(&rows, &request(&key, 3, resource_id(1))).unwrap();
    assert!(blocked().is_empty());
    mint(&rows, &request(&key, 4, [0; 32])).unwrap();
    assert_eq!(stored_reader(&backend, &key), None);
    assert_eq!(blocked(), [DEVICE]);
}

#[test]
fn below_threshold_includes_unreported_but_not_revoked_devices() {
    let (backend, mut rows, key) = setup();
    let never = SigningKey::from_bytes(&[6; 32]);
    let revoked = SigningKey::from_bytes(&[7; 32]);
    let replacement = SigningKey::from_bytes(&[8; 32]);
    let (never_id, revoked_id) = ([9; 16], [10; 16]);
    set_roster(
        &mut rows,
        &[(&key, DEVICE), (&never, never_id), (&revoked, revoked_id)],
    );
    mint(&rows, &request(&key, 1, resource_id(1))).unwrap();
    mint(&rows, &request(&revoked, 2, resource_id(0))).unwrap();
    assert_eq!(
        rows.devices_below_delete_generations_reader().unwrap(),
        [never_id, revoked_id]
    );

    set_roster(&mut rows, &[(&key, DEVICE), (&never, never_id)]);
    assert_eq!(stored_reader(&backend, &revoked), Some(0));
    assert_eq!(
        rows.devices_below_delete_generations_reader().unwrap(),
        [never_id]
    );
    assert!(matches!(
        mint(&rows, &request(&revoked, 3, resource_id(1))),
        Err(RowsError::Conflict(code)) if code == "device_not_enrolled"
    ));
    assert_eq!(stored_reader(&backend, &revoked), Some(0));

    // The old key's report must not stand in for the new key of the same device.
    set_roster(&mut rows, &[(&replacement, DEVICE), (&never, never_id)]);
    assert_eq!(
        rows.devices_below_delete_generations_reader().unwrap(),
        [DEVICE, never_id]
    );
}

#[test]
fn refused_mint_commits_roster_backfill_without_recording_auth() {
    use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};
    use rows_sql::ChainRow;

    let (backend, mut rows, enrolled) = setup();
    let genesis = sign_record(
        [0; 32],
        0,
        &enrolled,
        RecordBody::Genesis {
            account_id: ACCOUNT,
            keyset_id: [6; 16],
            device_pseudonym: DEVICE,
            recovery_authority_pubkey: [7; 32],
            bmk_commitment: [8; 32],
            wrapper_locator: [9; 32],
            ts: 1,
        },
    );
    let head = record_hash(&genesis);
    rows.apply(&[
        Effect::InsertChain(ChainRow {
            seq: 0,
            wire: record_to_bytes(&genesis),
        }),
        Effect::SetControlHead(head),
    ])
    .unwrap();
    rows.replace_roster_bindings(&[]).unwrap();
    let enrolled_key = enrolled.verifying_key().to_bytes();
    assert_eq!(rows.bound_device(&enrolled_key).unwrap(), None);

    let stranger = SigningKey::from_bytes(&[10; 32]);
    let wire = request_at_head(&stranger, 1, resource_id(1), head);
    assert!(matches!(
        mint(&rows, &wire),
        Err(RowsError::Conflict(code)) if code == "device_not_enrolled"
    ));
    assert_eq!(rows.bound_device(&enrolled_key).unwrap(), Some(DEVICE));
    assert!(!rows.nonce_seen(&[1; 24]).unwrap());
    assert_eq!(stored_reader(&backend, &stranger), None);
}

#[test]
fn report_write_failure_rolls_back_nonce_consumption() {
    let (backend, rows, key) = setup();
    let wire = request(&key, 1, resource_id(1));
    *backend.fail_matching.lock().unwrap() = Some("INSERT INTO v2_control_readers".into());
    assert!(matches!(mint(&rows, &wire), Err(RowsError::Storage(_))));
    assert!(!rows.nonce_seen(&[1; 24]).unwrap());
    *backend.fail_matching.lock().unwrap() = None;
    mint(&rows, &wire).unwrap();
    assert!(rows.nonce_seen(&[1; 24]).unwrap());
    assert_eq!(stored_reader(&backend, &key), Some(1));
}

#[test]
fn reporting_mint_leaves_legacy_roster_and_nonce_row_shapes_readable() {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyRosterKey {
        device: Vec<u8>,
        pubkey: Vec<u8>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyNonce {
        nonce: Vec<u8>,
        seen_at: u64,
    }

    let (backend, rows, key) = setup();
    mint(&rows, &request(&key, 1, resource_id(1))).unwrap();
    assert_eq!(stored_reader(&backend, &key), Some(1));

    // Decode the entire rows, so leaving extra fields in the old tables fails.
    let bindings = rows
        .counting()
        .query_typed::<LegacyRosterKey>("SELECT * FROM v2_roster_keys", &[])
        .unwrap();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].device, DEVICE);
    assert_eq!(bindings[0].pubkey, key.verifying_key().to_bytes());
    assert_eq!(rows.roster().unwrap().devices, [DEVICE]);
    let before = rows.counting().counters().snapshot().rows_read;
    assert!(rows.device_enrolled(&DEVICE).unwrap());
    assert_eq!(rows.counting().counters().snapshot().rows_read, before + 1);
    assert!(!rows.device_enrolled(&[9; 16]).unwrap());
    let nonces = rows
        .counting()
        .query_typed::<LegacyNonce>("SELECT * FROM v2_nonces", &[])
        .unwrap();
    assert_eq!(nonces.len(), 1);
    assert_eq!(nonces[0].nonce, [1; 24]);
    assert_eq!(nonces[0].seen_at, NOW);
}
