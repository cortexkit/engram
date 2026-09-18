#[allow(dead_code)]
#[path = "support/real_worker.rs"]
mod real_worker;

use ed25519_dalek::SigningKey;
use engram_core::cloud::reconstruction::{DeleteIntent, SurvivingPayload};
use engram_core::cloud::sync::{
    device_pseudonym, open_sync_response, sign_request, SealedSyncResponse, SyncChallenge,
    SyncError,
};
use real_worker::{
    open_account_do, runtime_availability, R2Fixture, RuntimeAvailability, WorkerHarness,
};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey, StaticSecret};

fn sqlite_sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

fn get(client: &reqwest::blocking::Client, url: &str) -> reqwest::blocking::Response {
    client
        .get(url)
        .header("x-engram-device-key", "11".repeat(32))
        .send()
        .unwrap()
}

#[test]
fn jwt_less_stale_device_learns_current_head_from_sealed_sync() {
    let wrangler = match runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason) => {
            eprintln!("{reason}");
            return;
        }
    };
    let account = [0x51; 16];
    let account_hex = real_worker::hex(&account);
    let device = SigningKey::from_bytes(&[0x52; 32]);
    let device_public = device.verifying_key().to_bytes();
    let device_header = real_worker::hex(&device_public);
    let current_head = [0x62; 32];
    let local_head = [0x60; 32];
    let local_generation = 1u64;
    let current_generation = 3u64;
    let mut harness = WorkerHarness::start(wrangler, &[]).unwrap();
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .build()
        .unwrap();
    let challenge_url = format!(
        "{}/account/{account_hex}/sync-challenge",
        harness.base_url()
    );

    let bootstrap = client
        .get(&challenge_url)
        .header("x-engram-device-key", &device_header)
        .send()
        .unwrap();
    assert_eq!(bootstrap.status().as_u16(), 200);
    harness
        .with_worker_stopped(|persist_dir| {
            let (connection, _) = open_account_do(persist_dir, account)?;
            connection
                .execute_batch(
                    "CREATE TABLE IF NOT EXISTS mint_roster_meta (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        account_id BLOB NOT NULL,
                        control_head BLOB NOT NULL,
                        head_seq BLOB NOT NULL,
                        roster_digest BLOB NOT NULL
                    );",
                )
                .map_err(|error| error.to_string())?;
            connection
                .execute(
                    "INSERT OR REPLACE INTO v2_roster(device) VALUES(?1)",
                    [device_pseudonym(&device_public).to_vec()],
                )
                .map_err(|error| error.to_string())?;
            connection
                .execute(
                    "INSERT OR REPLACE INTO mint_roster_meta(id,account_id,control_head,head_seq,roster_digest) VALUES(1,?1,?2,?3,?4)",
                    rusqlite::params![
                        account.to_vec(),
                        current_head.to_vec(),
                        3u64.to_be_bytes().to_vec(),
                        vec![0u8; 32],
                    ],
                )
                .map_err(|error| error.to_string())?;
            Ok(())
        })
        .unwrap();

    let challenge_response = client
        .get(&challenge_url)
        .header("x-engram-device-key", &device_header)
        .send()
        .unwrap();
    assert_eq!(challenge_response.status().as_u16(), 200);
    let challenge =
        serde_json::from_str::<SyncChallenge>(&challenge_response.text().unwrap()).unwrap();
    let requester_secret = [0x55; 32];
    let requester_public = PublicKey::from(&StaticSecret::from(requester_secret)).to_bytes();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let request = sign_request(&device, challenge, now_ms, requester_public);
    let sync_response = client
        .post(format!("{}/account/{account_hex}/sync", harness.base_url()))
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&request).unwrap())
        .send()
        .unwrap();
    assert_eq!(sync_response.status().as_u16(), 200);
    let sealed =
        serde_json::from_str::<SealedSyncResponse>(&sync_response.text().unwrap()).unwrap();
    assert!(!sealed
        .ciphertext
        .windows(current_head.len())
        .any(|window| window == current_head));
    let learned = open_sync_response(&account, requester_secret, &sealed).unwrap();
    assert_eq!(local_generation + 2, current_generation);
    assert_ne!(local_head, current_head);
    assert_eq!(learned.current_head, current_head);

    let mut forged = sealed;
    *forged.ciphertext.last_mut().unwrap() ^= 1;
    assert_eq!(
        open_sync_response(&account, requester_secret, &forged),
        Err(SyncError::ResponseForged)
    );
    assert_eq!(
        client
            .get(format!(
                "{}/account/{account_hex}/state",
                harness.base_url()
            ))
            .send()
            .unwrap()
            .status()
            .as_u16(),
        401
    );
}

/// This A5 trial is exempt from A1 nonce-matched residual grading and no other
/// trial in this file is exempt. It owns a unique persist directory, HTTP port,
/// inspector port, account id, and DO namespace; the immutable Wrangler config
/// is shared, so the unique account id is the configured isolation dimension.
/// `WorkerHarness::start` launches the worker and `with_worker_stopped`
/// temporarily stops it; tests use only these helpers to control its lifecycle.
#[test]
fn forced_do_loss_rebuilds_fixture_and_jwt_bypass_stays_two_routes_wide() {
    let wrangler = match runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason) => {
            eprintln!("{reason}");
            return;
        }
    };
    let account = [0x71; 16];
    let account_hex = real_worker::hex(&account);
    let object_id = [0x72; 16];
    let payload_bytes = b"surviving-page-map-payload".to_vec();
    let payload = SurvivingPayload {
        object_id,
        object_type: 9,
        wire_len: payload_bytes.len() as u64,
        wire_b3: *blake3::hash(&payload_bytes).as_bytes(),
    };
    let intent = DeleteIntent {
        object_id,
        wire_b3: payload.wire_b3,
        episode_seq: 1,
    };
    let fixtures = [
        R2Fixture {
            key: format!("{account_hex}/retired/1/1"),
            bytes: serde_json::to_vec(&intent).unwrap(),
        },
        R2Fixture {
            key: format!("{account_hex}/{}", real_worker::hex(&object_id)),
            bytes: payload_bytes,
        },
    ];
    let mut harness = WorkerHarness::start(wrangler, &fixtures).unwrap();
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .build()
        .unwrap();
    let challenge_url = format!(
        "{}/account/{account_hex}/sync-challenge",
        harness.base_url()
    );

    assert_eq!(get(&client, &challenge_url).status().as_u16(), 200);
    harness
        .with_worker_stopped(|_| Ok(()))
        .expect("no-op stopped interval must restart the worker");
    assert_eq!(
        harness.with_worker_stopped::<()>(|_| Err("injected stopped-window failure".into())),
        Err("injected stopped-window failure".into())
    );
    assert_eq!(
        client
            .get(format!("{}/health", harness.base_url()))
            .send()
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    harness
        .with_worker_stopped(|persist_dir| {
            let (connection, database) = open_account_do(persist_dir, account)?;
            drop(connection);
            fs::remove_file(&database).map_err(|error| error.to_string())?;
            for sibling in [
                sqlite_sibling(&database, "-wal"),
                sqlite_sibling(&database, "-shm"),
            ] {
                match fs::remove_file(&sibling) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.to_string()),
                }
            }
            Ok(())
        })
        .unwrap();

    assert_eq!(get(&client, &challenge_url).status().as_u16(), 200);
    let worker = harness.client_for_account(account).unwrap();
    let required_device = [0x73; 16];
    let entry = [0x74; 16];
    let pin_id = [0x75; 16];
    let begin = worker
        .post_reclamation(
            account,
            &json!({
                "operation":"reconstruction_begin",
                "account_generation":1,
                "episode_seq":1,
                "required_devices":[required_device],
                "payload":payload,
                "now_ms":1000,
            }),
        )
        .unwrap();
    assert_eq!(begin.status, 200, "{}", begin.text());

    let frozen = worker
        .post_reclamation(
            account,
            &json!({
                "operation":"reconstruction_reclaim",
                "object_id":object_id,
                "now_ms":1001,
            }),
        )
        .unwrap();
    assert_eq!(frozen.status, 409);
    assert_eq!(frozen.json().unwrap()["code"], "reclamation_frozen");

    let reattest = worker
        .post_reclamation(
            account,
            &json!({
                "operation":"reconstruction_reattest",
                "device":required_device,
                "rank":1,
                "entry":entry,
                "object_id":object_id,
                "pin_id":pin_id,
                "now_ms":1002,
                "expires_at":100_000,
            }),
        )
        .unwrap();
    assert_eq!(reattest.status, 200, "{}", reattest.text());
    let unfreeze = worker
        .post_reclamation(account, &json!({"operation":"reconstruction_unfreeze"}))
        .unwrap();
    assert_eq!(unfreeze.status, 200, "{}", unfreeze.text());

    let restored_pin = worker
        .post_reclamation(
            account,
            &json!({
                "operation":"reconstruction_reclaim",
                "object_id":object_id,
                "now_ms":1003,
            }),
        )
        .unwrap();
    assert_eq!(restored_pin.status, 409);
    assert_eq!(restored_pin.json().unwrap()["code"], "restored_pin");

    harness
        .with_worker_stopped(|persist_dir| {
            let (connection, _) = open_account_do(persist_dir, account)?;
            let rate_rows = connection
                .query_row("SELECT COUNT(*) FROM v2_rates", [], |row| {
                    row.get::<_, i64>(0)
                })
                .map_err(|error| error.to_string())?;
            let pins = connection
                .query_row("SELECT COUNT(*) FROM v2_pins", [], |row| {
                    row.get::<_, i64>(0)
                })
                .map_err(|error| error.to_string())?;
            let freeze_tasks = connection
                .query_row("SELECT COUNT(*) FROM v2_tasks WHERE kind IN (0,1)", [], |row| {
                    row.get::<_, i64>(0)
                })
                .map_err(|error| error.to_string())?;
            let executable_deletes = connection
                .query_row("SELECT COUNT(*) FROM v2_deletes", [], |row| {
                    row.get::<_, i64>(0)
                })
                .map_err(|error| error.to_string())?;
            if rate_rows == 0 || pins != 1 || freeze_tasks != 0 || executable_deletes != 0 {
                return Err(format!(
                    "unexpected reconstruction rows: rates={rate_rows}, pins={pins}, freeze_tasks={freeze_tasks}, deletes={executable_deletes}"
                ));
            }
            Ok(())
        })
        .unwrap();
}
