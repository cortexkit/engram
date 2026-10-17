//! Engram is registered with the daemon before it can answer a route.bind:
//! the daemon registers it on its HELLO, and only then does engram open and
//! migrate its managed store from the descriptor in the HELLO_ACK. Its frame
//! loop reads nothing until that work is done. Engram therefore registers as
//! not ready and declares itself ready once its frame loop runs, and the test
//! harness waits for that declaration rather than for registration alone.
//!
//! The test below holds engram inside that window on purpose by holding the
//! write lock of its store file, so the store migrations wait (within the
//! store's 5s busy timeout) until the test lets go.

use std::time::Duration;

use serde_json::{json, Value};
use subc_protocol::{BindIdentity, ErrorBody, FrameType, RouteTarget};

use crate::support::{self, MODULE_ID};

/// The daemon's route.bind budget in this test. It is far shorter than the
/// time the store is held, so a route.open the daemon relays to engram while
/// engram is still opening its store fails as `module_timeout`, which is the
/// failure the full suite used to hit at random under load.
const BIND_BUDGET: Duration = Duration::from_secs(1);

/// How long the store stays locked after engram has registered. Longer than
/// `BIND_BUDGET`, shorter than the store's 5s busy timeout, so engram's
/// migrations wait for the lock instead of failing on it.
const STORE_HOLD: Duration = Duration::from_millis(2500);

/// Create the store file at the path the daemon will hand engram, in WAL
/// mode, and hold its write lock. The one table created is the migration
/// runner's own version table with its exact DDL, which the runner creates
/// with `IF NOT EXISTS`, so engram's store ends up as if this never ran.
fn hold_engram_store(daemon: &support::TestDaemon) -> rusqlite::Connection {
    let store = daemon
        .temp_dir
        .join("data/cortexkit")
        .join(MODULE_ID)
        .join("store.db");
    std::fs::create_dir_all(store.parent().unwrap()).unwrap();
    let conn = rusqlite::Connection::open(&store).unwrap();
    let mode: String = conn
        .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS cortexkit_schema_version (\
             namespace TEXT NOT NULL, \
             version INTEGER NOT NULL, \
             applied_at_unix INTEGER NOT NULL, \
             PRIMARY KEY (namespace, version)\
         ); BEGIN IMMEDIATE;",
    )
    .unwrap();
    conn
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_open_waits_for_engram_to_declare_ready_after_opening_its_store() {
    let daemon = support::start_daemon_with_storage_and_bind_budget(BIND_BUDGET).await;
    let store_lock = hold_engram_store(&daemon);
    let _module = support::spawn_engram_module(&daemon.connection_file_path);

    // Registered: the daemon has answered engram's HELLO. Engram is now
    // blocked opening its store, so it must not have declared itself ready.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let registration = loop {
        if let Some(registration) = daemon.registry.get_module(MODULE_ID).unwrap() {
            break registration;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "engram did not register within 60s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let release = tokio::time::Instant::now() + STORE_HOLD;
    assert!(
        !registration.ready,
        "engram declared itself ready while its store open was still blocked"
    );

    // A route.open in this window is refused at once as warming, instead of
    // being relayed as a bind that engram cannot read before the budget ends.
    let mut early = support::connect_consumer(&daemon.connection_file_path).await;
    let opened_at = tokio::time::Instant::now();
    let frame = support::control_rpc(
        &mut early,
        1,
        json!({
            "op": "route.open",
            "target": RouteTarget::ManagementSurface { module_id: MODULE_ID.into() },
            "identity": BindIdentity::new(&daemon.temp_dir, "engram-e2e", "early"),
        }),
    )
    .await;
    let answered_in = opened_at.elapsed();
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "route.open while engram is opening its store must be refused: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let error: ErrorBody = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(
        (
            error.code.as_str(),
            error.detail.as_ref().map(|d| &d["reason"])
        ),
        ("module_warming", Some(&Value::from("declared_not_ready"))),
        "{error:?} after {answered_in:?}"
    );
    assert!(
        tokio::time::Instant::now() < release,
        "the store was released before the refusal arrived, so the refusal proves nothing"
    );

    // The harness's own setup path, started while the store is still held:
    // it must wait for readiness, so its route.open lands after the release.
    let release_store = async move {
        tokio::time::sleep_until(release).await;
        drop(store_lock);
    };
    let harness_setup = async {
        support::wait_for_registration(&daemon.registry, MODULE_ID, Duration::from_secs(60)).await;
        let mut consumer = support::connect_consumer(&daemon.connection_file_path).await;
        support::route_open(&mut consumer, &daemon.temp_dir, 1).await
    };
    let ((), route) = tokio::join!(release_store, harness_setup);
    assert_ne!(route.0, 0, "route.open after readiness must bind a channel");
}
