//! Engram is registered with the daemon before it can answer a route.bind:
//! the daemon registers it on its HELLO, and only then does engram open and
//! migrate its managed store from the descriptor in the HELLO_ACK. Its frame
//! loop reads nothing until that work is done. Engram therefore registers as
//! not ready and declares itself ready once its frame loop runs, and the test
//! harness waits for that declaration rather than for registration alone.
//!
//! The first test below holds engram inside that window on purpose by holding
//! the write lock of its store file, so the store migrations wait (within the
//! store's 5s busy timeout) until the test lets go. The last two answer
//! engram's readiness declaration from a stand-in daemon, once refusing it and
//! once accepting it, and read what engram's health then reports.

use std::time::Duration;

use serde_json::{json, Value};
use subc_protocol::{
    session::{HealthStatus, ModuleControlRequest, ModuleControlResponse},
    BindIdentity, ErrorBody, Flags, Frame, FrameType, Priority, RouteTarget, PROTOCOL_VERSION,
};
use subc_transport::{
    authenticate_server, generate_daemon_id, generate_key, read_frame, write_atomic, write_frame,
    ConnectionInfo, Endpoint, SCHEMA_VERSION,
};
use tokio::net::{TcpListener, TcpStream};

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
    if crate::support::run_as_ckdev_test() {
        return;
    }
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

/// How the stand-in daemon answers engram's readiness declaration.
enum ReadinessReply {
    Accept,
    Refuse {
        code: &'static str,
        message: &'static str,
    },
}

/// Read frames from engram until one matches `wanted`, failing after 60s.
async fn next_frame_where(stream: &mut TcpStream, wanted: impl Fn(&Frame) -> bool) -> Frame {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let frame = read_frame(stream)
                .await
                .unwrap()
                .expect("engram closed its connection to the stand-in daemon");
            if wanted(&frame) {
                return frame;
            }
        }
    })
    .await
    .expect("engram did not send the expected frame within 60s")
}

fn control_frame(ty: FrameType, corr: u64, body: &impl serde::Serialize) -> Frame {
    Frame::build(
        ty,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        serde_json::to_vec(body).unwrap(),
    )
    .unwrap()
}

/// Run engram against a stand-in daemon that authenticates it, answers its
/// HELLO without managed storage, answers its readiness declaration with
/// `reply`, and then asks engram for a health check over the same
/// connection, the way subc's supervisor probes it. Returns that health
/// check's status, detail and metrics.
async fn health_after_readiness_reply(
    reply: ReadinessReply,
) -> (HealthStatus, String, Option<Value>) {
    let temp_dir = support::unique_temp_dir("engram-readiness-reply");
    std::fs::create_dir_all(&temp_dir).unwrap();
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let conn = ConnectionInfo {
        schema: SCHEMA_VERSION,
        endpoints: vec![Endpoint {
            host: std::net::Ipv4Addr::LOCALHOST.to_string(),
            port: listener.local_addr().unwrap().port(),
        }],
        key: generate_key().unwrap(),
        daemon_id: generate_daemon_id().unwrap(),
        pid: std::process::id(),
        daemon_ver: "engram-readiness-stand-in".to_owned(),
        wire_version: Some(PROTOCOL_VERSION),
    };
    let connection_file = temp_dir.join("subc-conn.json");
    write_atomic(&connection_file, &conn).unwrap();
    let _module = support::spawn_engram_module(&connection_file);

    let (mut stream, _) = tokio::time::timeout(Duration::from_secs(60), listener.accept())
        .await
        .expect("engram did not connect within 60s")
        .unwrap();
    authenticate_server(
        &mut stream,
        &conn.key,
        &conn.daemon_id,
        &conn.daemon_ver,
        Duration::from_secs(10),
    )
    .await
    .unwrap();

    let hello = next_frame_where(&mut stream, |frame| frame.header.ty == FrameType::Hello).await;
    let hello_body: Value = serde_json::from_slice(&hello.body).unwrap();
    assert_eq!(
        hello_body["manifest"]["ready"],
        json!(false),
        "engram must register as not ready"
    );
    let ack = control_frame(
        FrameType::HelloAck,
        hello.header.corr,
        &json!({
            "negotiated_ver": PROTOCOL_VERSION,
            "subc_ops": [],
            "subc_capabilities": [],
        }),
    );
    write_frame(&mut stream, &ack).await.unwrap();

    let declaration = next_frame_where(&mut stream, |frame| {
        frame.header.ty == FrameType::Request && frame.header.channel == 0
    })
    .await;
    let declared: Value = serde_json::from_slice(&declaration.body).unwrap();
    assert_eq!(
        (declared["op"].as_str(), declared["ready"].as_bool()),
        (Some("catalog.update"), Some(true)),
        "engram's first request must declare it ready: {declared}"
    );
    let answer = match reply {
        ReadinessReply::Accept => control_frame(
            FrameType::Response,
            declaration.header.corr,
            &json!({ "op": "catalog.update" }),
        ),
        ReadinessReply::Refuse { code, message } => control_frame(
            FrameType::Error,
            declaration.header.corr,
            &ErrorBody::new(code, message),
        ),
    };
    write_frame(&mut stream, &answer).await.unwrap();

    // Engram reads its frames in order, so this probe is answered after the
    // readiness reply above has been handled. Its correlation id differs from
    // the declaration's on purpose: the reply must not be read as an answer
    // to anything else.
    const PROBE_CORR: u64 = 77;
    let probe = control_frame(
        FrameType::Request,
        PROBE_CORR,
        &ModuleControlRequest::HealthCheck {},
    );
    write_frame(&mut stream, &probe).await.unwrap();
    let health = next_frame_where(&mut stream, |frame| {
        frame.header.channel == 0 && frame.header.corr == PROBE_CORR
    })
    .await;
    assert_eq!(
        health.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&health.body)
    );
    let _ = std::fs::remove_dir_all(&temp_dir);
    match serde_json::from_slice(&health.body).unwrap() {
        ModuleControlResponse::HealthCheck {
            status,
            detail,
            metrics,
        } => (status, detail.unwrap_or_default(), metrics),
        other => panic!("health.check answered with {other:?}"),
    }
}

/// A daemon that refuses engram's readiness declaration refuses every
/// route.open to engram as warming from then on, so engram's health must say
/// so by name rather than leave the refusal on stderr.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_readiness_declaration_degrades_health_with_the_daemons_reason() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let (status, detail, metrics) = health_after_readiness_reply(ReadinessReply::Refuse {
        code: "catalog_update_frozen_field",
        message: "stand-in daemon refuses the declaration",
    })
    .await;
    assert_eq!(status, HealthStatus::Degraded, "{detail}");
    assert!(
        detail.starts_with(
            "readiness_refused: catalog_update_frozen_field: stand-in daemon refuses the declaration;"
        ),
        "{detail}"
    );
    assert_eq!(
        metrics.unwrap()["readinessRefused"],
        json!("catalog_update_frozen_field: stand-in daemon refuses the declaration")
    );
}

/// An accepted declaration is consumed without effect: engram keeps
/// answering on the connection and health names no readiness refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accepted_readiness_declaration_leaves_health_without_a_refusal() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let (_status, detail, metrics) = health_after_readiness_reply(ReadinessReply::Accept).await;
    assert!(!detail.contains("readiness_refused"), "{detail}");
    assert_eq!(metrics.unwrap()["readinessRefused"], Value::Null);
}
