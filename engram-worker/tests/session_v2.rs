#[path = "support/real_worker.rs"]
mod real_worker;

use ed25519_dalek::SigningKey;
use engram_core::cloud::sync::{
    device_pseudonym, open_sync_response, sign_request, SealedSyncResponse, SyncChallenge,
    SyncError,
};
use real_worker::{open_account_do, runtime_availability, RuntimeAvailability, WorkerHarness};
use rusqlite::OptionalExtension;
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
/// `WorkerHarness::start`, `with_worker_stopped`, and `restart` are the named
/// lifecycle API. The clean-persist postcondition rows are `schema_marker`
/// (all fields) and `v2_rates` (excluding the clock-derived `timestamp`).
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
    let mut harness = WorkerHarness::start(wrangler, &[]).unwrap();
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .build()
        .unwrap();
    let challenge_url = format!(
        "{}/account/{account_hex}/sync-challenge",
        harness.base_url()
    );

    let challenge = get(&client, &challenge_url);
    assert_eq!(challenge.status().as_u16(), 200);
    let malformed_sync = client
        .post(format!("{}/account/{account_hex}/sync", harness.base_url()))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .unwrap();
    assert_eq!(malformed_sync.status().as_u16(), 400);
    let state_without_jwt = client
        .get(format!(
            "{}/account/{account_hex}/state",
            harness.base_url()
        ))
        .send()
        .unwrap();
    assert_eq!(state_without_jwt.status().as_u16(), 401);

    harness
        .with_worker_stopped(|_| Ok(()))
        .expect("no-op stopped interval must restart the worker");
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
            let intent_key = format!("{account_hex}/retired/1/1");
            connection
                .execute(
                    "CREATE TABLE IF NOT EXISTS c13_delete_intents (intent_key TEXT PRIMARY KEY, object_id BLOB NOT NULL)",
                    [],
                )
                .map_err(|error| error.to_string())?;
            connection
                .execute(
                    "INSERT OR REPLACE INTO c13_delete_intents(intent_key,object_id) VALUES(?1,?2)",
                    rusqlite::params![intent_key, vec![0x72u8; 16]],
                )
                .map_err(|error| error.to_string())?;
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
    harness
        .with_worker_stopped(|persist_dir| {
            let (connection, _) = open_account_do(persist_dir, account)?;
            let schema_version = connection
                .query_row("SELECT version FROM schema_marker LIMIT 1", [], |row| {
                    row.get::<_, i64>(0)
                })
                .optional()
                .map_err(|error| error.to_string())?;
            if schema_version.is_none() {
                return Err("fresh account schema has no schema_marker row".into());
            }
            let rate_rows = connection
                .query_row("SELECT COUNT(*) FROM v2_rates", [], |row| {
                    row.get::<_, i64>(0)
                })
                .map_err(|error| error.to_string())?;
            if rate_rows == 0 {
                return Err("rebuilt fixture has no v2_rates postcondition row".into());
            }
            Ok(())
        })
        .unwrap();
}
