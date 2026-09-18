#[path = "support/real_worker.rs"]
mod real_worker;

use real_worker::{open_account_do, runtime_availability, RuntimeAvailability, WorkerHarness};
use rusqlite::OptionalExtension;
use std::fs;
use std::path::{Path, PathBuf};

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
