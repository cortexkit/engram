//! Unit tests must never resolve configuration through the operator's HOME.
use std::path::PathBuf;

#[path = "../../engram-core/src/test_support.rs"]
mod kdf_support;
pub(crate) use kdf_support::kdf;

pub(crate) mod manifest_cloud;

fn privacy_trampoline_path() -> PathBuf {
    let path = cortexkit_test_support::cargo_profile_bin("ckdev-privacy-trampoline");
    // Without it every macOS launch is refused, and the test would fail
    // later on a module that never started, which names the wrong cause.
    #[cfg(target_os = "macos")]
    assert!(
        path.exists(),
        "ckdev-privacy-trampoline is not built at {}: run `cargo build -p engram-module \
         --bin ckdev-privacy-trampoline` first",
        path.display()
    );
    path
}

#[test]
fn privacy_trampoline_lookup_supports_both_cargo_layouts() {
    const EXPECTED: &str = "ENGRAM_TEST_EXPECTED_TRAMPOLINE";
    if let Some(expected) = std::env::var_os(EXPECTED) {
        let path = privacy_trampoline_path();
        assert_eq!(path, PathBuf::from(expected));
        assert!(path.is_file());
        return;
    }

    let root = cortexkit_test_support::ScratchDir::new("engram-trampoline-layout");
    for (layout, relative_exe) in [
        ("legacy", "deps/ckdev-layout-test"),
        ("nested", "build/engram-module/hash/out/ckdev-layout-test"),
    ] {
        let profile = root.path().join(layout).join("debug");
        let executable = profile.join(format!("{relative_exe}{}", std::env::consts::EXE_SUFFIX));
        std::fs::create_dir_all(executable.parent().unwrap()).unwrap();
        // Each fixture has only its own layout, so the nested case cannot
        // accidentally resolve through a deps directory left by an older Cargo.
        let expected = profile.join(format!(
            "ckdev-privacy-trampoline{}",
            std::env::consts::EXE_SUFFIX
        ));
        std::fs::write(&expected, b"lookup fixture, never executed").unwrap();
        std::fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
        // The child gets a cleared environment, as every child engram starts
        // must (the launch-nonce source scan enforces it); Windows still
        // needs SYSTEMROOT to load system libraries.
        let output = std::process::Command::new(&executable)
            .env_clear()
            .envs(std::env::var_os("SYSTEMROOT").map(|root| ("SYSTEMROOT", root)))
            .args([
                "--exact",
                "test_support::privacy_trampoline_lookup_supports_both_cargo_layouts",
                "--nocapture",
            ])
            .env(EXPECTED, &expected)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{layout} layout: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
    }
}

thread_local! {
    static CONFIG_ROOT: PathBuf = {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!("engram-unit-config-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        std::fs::create_dir_all(&root).unwrap();
        root
    };
}

pub(crate) fn config_home() -> Option<PathBuf> {
    CONFIG_ROOT.with(|root| {
        crate::config::config_home_from(
            &|key| (key == "XDG_CONFIG_HOME").then(|| root.as_os_str().to_owned()),
            cfg!(windows),
        )
    })
}

#[test]
fn hostile_home_config_is_not_read_by_module_unit_tests() {
    if std::env::var_os("ENGRAM_TEST_HOSTILE_HOME_CHILD").is_some() {
        let config = crate::config::default_path().unwrap();
        let state = crate::EngramState::default();
        crate::settings::config_files(&state.settings, &config);
        assert!(state.settings.error().is_none(), "read hostile HOME config");
        let status = state.status(&serde_json::json!({}));
        assert!(status.is_object());
        return;
    }
    let root = std::env::temp_dir().join(format!("engram-hostile-home-{}", std::process::id()));
    // Plant the hostile config wherever the operator's environment would point
    // a real daemon: HOME's .config on Unix, and APPDATA on Windows.
    for config in [root.join(".config/cortexkit"), root.join("cortexkit")] {
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(config.join("engram.jsonc"), r#"{"unknownHostileKey":true}"#).unwrap();
    }
    // Windows resolves the temp directory from TMP or TEMP and otherwise falls
    // back to the system directory, which an ordinary account can't write; the
    // child needs a writable temp directory for its private config root.
    let windows_env: Vec<(&str, PathBuf)> = if cfg!(windows) {
        vec![
            ("APPDATA", root.clone()),
            ("TMP", std::env::temp_dir()),
            ("TEMP", std::env::temp_dir()),
        ]
    } else {
        Vec::new()
    };
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .args([
            "--exact",
            "test_support::hostile_home_config_is_not_read_by_module_unit_tests",
            "--nocapture",
            "--color",
            "never",
        ])
        .env("HOME", &root)
        .env("ENGRAM_TEST_HOSTILE_HOME_CHILD", "1")
        .envs(windows_env)
        .output()
        .unwrap();
    std::fs::remove_dir_all(root).unwrap();
    assert!(
        output.status.success(),
        "hostile-HOME child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    // A successful libtest exit can also mean the exact filter selected
    // nothing, so require the summary line of exactly one passing test.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout
            .lines()
            .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;")),
        "hostile-HOME child did not execute exactly one passing test: {stdout}"
    );
}

use crate::*;

/// A served chain whose record at sequence number `i` hashes to `[i; 32]`.
pub(crate) fn chain_hashes(len: u8) -> Vec<[u8; 32]> {
    (0..len).map(|seq| [seq; 32]).collect()
}

/// A /health double that answers a scripted sequence of responses and counts
/// how many requests it received. The COUNT is the load-bearing part: it is
/// the only way to prove an outcome was not retried.
pub(crate) fn health_double(
    responses: Vec<(u16, String)>,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        for (status, body) in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut request = [0u8; 1024];
            let received = stream.read(&mut request).unwrap_or(0);
            if received == 0 {
                return;
            }
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (format!("http://{address}"), seen)
}

pub(crate) fn budget_row(
    seq: u64,
    at: u64,
    generation_closure_objects: Option<u64>,
    entry_objects: Option<std::collections::BTreeMap<String, u64>>,
) -> engram_store::GenerationRow {
    engram_store::GenerationRow {
        device_seq: seq,
        pub_id: [seq as u8; 16],
        commit_hash: [2; 32],
        manifest_object_id: [3; 16],
        key_epoch: 0,
        chunk_policy: engram_store::ChunkPolicy::ContentDefined,
        entry_count: 1,
        staged_bytes: 100,
        uploaded_bytes: None,
        uploaded_objects: None,
        capture_skips: None,
        generation_closure_objects,
        generation_closure_entries: entry_objects,
        reused_objects: None,
        created_at: at,
        published: true,
        new_objects: None,
        new_bytes: None,
        entry_new: None,
        full_backup: true,
    }
}

pub(crate) fn management_bind_frame(
    principal: serde_json::Value,
    scope: serde_json::Value,
) -> Frame {
    management_bind_frame_with_peer(
        9,
        3,
        principal,
        scope,
        subc_protocol::peer::RouteBindPeer::new(),
    )
}

/// Let the last upload of this computer have found the backup of another one
/// that uses the same entry.
pub(crate) fn stop_as_a_copy(state: &EngramState) {
    state.health_cache.write().unwrap().last_publish_failure = Some(health::PublishFailure {
        generation_seq: 1,
        code: "publish_cloud_equivocation_detected".into(),
        at: 1_790_000_000,
        used_bytes: None,
        quota_bytes: None,
        ready_at_ms: None,
    });
}

pub(crate) fn desktop_management_bind_frame() -> Frame {
    desktop_management_bind_frame_at(9, 3)
}

pub(crate) fn desktop_management_bind_frame_at(route_channel: u16, epoch: u32) -> Frame {
    operator_app_bind_frame_at(route_channel, epoch, "alfonso-desktop")
}

pub(crate) fn operator_app_bind_frame(app: &str) -> Frame {
    operator_app_bind_frame_at(9, 3, app)
}

fn operator_app_bind_frame_at(route_channel: u16, epoch: u32, app: &str) -> Frame {
    use subc_protocol::peer::{OperatorApp, RouteBindPeer};

    management_bind_frame_with_peer(
        route_channel,
        epoch,
        json!({"kind": "direct"}),
        serde_json::Value::Null,
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new(app, 42))),
    )
}

fn management_bind_frame_with_peer(
    route_channel: u16,
    epoch: u32,
    principal: serde_json::Value,
    scope: serde_json::Value,
    peer: subc_protocol::peer::RouteBindPeer,
) -> Frame {
    let request: ModuleControlRequest = serde_json::from_value(json!({
        "op": "route.bind",
        "route_channel": route_channel,
        "epoch": epoch,
        "target": {"kind": "management_surface", "module_id": "engram"},
        "identity": subc_protocol::BindIdentity::new("engram-test", "session-1"),
        "principal": principal,
        "scope": scope
    }))
    .expect("fixture is a valid protocol bind, not a decode refusal");
    Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        control_flags(),
        0,
        0,
        42,
        subc_protocol::peer::encode_route_bind(&request, &peer).unwrap(),
    )
    .unwrap()
}

pub(crate) async fn management_bind_refusal(frame: Frame) -> ErrorBody {
    let (tx, mut rx) = mpsc::channel::<Frame>(4);
    assert!(handle_frame(frame, &tx, &Arc::new(EngramState::default()))
        .await
        .unwrap());
    let response = rx.try_recv().expect("bind receives a refusal");
    assert_eq!(response.header.ty, FrameType::Error);
    assert_eq!(response.header.channel, 0);
    assert_eq!(response.header.epoch, 0);
    assert_eq!(response.header.corr, 42);
    assert_eq!(response.header.ver, PROTOCOL_VERSION);
    let error: ErrorBody = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(error.code, "management_bind_forbidden");
    assert!(rx.try_recv().is_err(), "refusal must not also ack the bind");
    error
}

pub(crate) fn remove_all_but_open_store(path: &std::path::Path) {
    if cfg!(not(windows)) {
        return std::fs::remove_dir_all(path).unwrap();
    }
    for entry in std::fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name().to_string_lossy().starts_with("store.db") {
            continue;
        }
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            std::fs::remove_dir_all(entry.path()).unwrap();
        } else {
            std::fs::remove_file(entry.path()).unwrap();
        }
    }
}

/// Seed a ledger that separates publish staleness from capture
/// staleness: optionally one published generation whose publish time is
/// `published_age_secs` in the past (None = never published), plus
/// `staged` fresh staged-unpublished generations so capture recency
/// reads as now. The publish time is backdated through a direct ledger
/// write — the same raw-connection seeding the skip-measurement tests
/// use — because `complete_publication` honestly stamps the current
/// time and a stalled publish is exactly what cannot be produced by
/// calling it.
pub(crate) fn publish_staleness_fixture(
    published_age_secs: Option<u64>,
    staged: u64,
) -> (std::path::PathBuf, EngramState) {
    let (path, state) = ceremony_test_state();
    // Enroll locally so backup.status exercises its enrolled staleness
    // path rather than short-circuiting to not_enrolled.
    state.enroll(&json!({"localOnly": true})).unwrap();
    state.record_capture_failure_gate_evaluation(false);
    let store = state.store.as_ref().expect("fixture store");
    let stage = |seq: u64| {
        store
            .record_generation_full(
                store.reserve_generation().expect("reserve a generation"),
                [seq as u8; 16],
                [seq as u8; 32],
                [seq as u8; 16],
                0,
                engram_store::ChunkPolicy::ContentDefined,
                1,
                1,
                &[],
                None,
            )
            .expect("stage a generation")
    };
    if let Some(age_secs) = published_age_secs {
        let published = stage(1);
        store
            .complete_publication(published, 0, 0, 1, [9; 16])
            .expect("publish the first generation");
        let connection = rusqlite::Connection::open(path.join("store.db")).unwrap();
        connection
            .execute(
                "UPDATE generations SET published_at = unixepoch() - ?1
                     WHERE device_seq = ?2",
                rusqlite::params![age_secs as i64, published as i64],
            )
            .expect("backdate the publish time");
        drop(connection);
        for seq in 2..(2 + staged) {
            stage(seq);
        }
    } else {
        for seq in 1..=staged {
            stage(seq);
        }
    }
    (path, state)
}

pub(crate) fn test_now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// A staged unpublished generation whose publish was interrupted: the
/// attempt row names the CURRENT publication id (rotations move it off
/// the generation row's original), the reservation is still live, and
/// `claimed` claim-batch rows exist of which `uploaded` carry the
/// migration-38 upload marker.
pub(crate) fn interrupted_publish_fixture(
    state: &EngramState,
    expires_at_ms: u64,
    claimed: u64,
    uploaded: u64,
) -> (u64, [u8; 16]) {
    let store = state.store.as_ref().unwrap();
    let generation = store
        .record_generation_full(
            store.reserve_generation().unwrap(),
            [0x71; 16],
            [0x72; 32],
            [0x73; 16],
            0,
            engram_store::ChunkPolicy::ContentDefined,
            1,
            4096,
            &[],
            None,
        )
        .unwrap();
    let pub_id = [0x74; 16];
    store
        .put_publication_attempt(&engram_store::PublicationAttemptRow {
            generation_seq: generation,
            pub_id,
            attempt: 1,
        })
        .unwrap();
    store
        .put_publication_reservation(&engram_store::PublicationReservationRow {
            pub_id,
            bytes: 4096,
            expires_at: expires_at_ms,
        })
        .unwrap();
    for batch_seq in 0..claimed {
        store
            .put_publication_claim_batch(&engram_store::PublicationClaimBatchRow {
                pub_id,
                batch_seq,
                claims_json: b"[]".to_vec(),
                reply_json: b"null".to_vec(),
            })
            .unwrap();
    }
    for batch_seq in 0..uploaded {
        store
            .mark_publication_claim_batch_uploaded(pub_id, batch_seq, 1)
            .unwrap();
    }
    (generation, pub_id)
}

/// Read one HTTP request head and body from a mock-server connection.
pub(crate) fn mock_read_request(stream: &mut std::net::TcpStream) -> (String, String, Vec<u8>) {
    let (method, path, body, _) = mock_read_request_with_headers(stream);
    (method, path, body)
}

pub(crate) fn mock_read_request_with_headers(
    stream: &mut std::net::TcpStream,
) -> (
    String,
    String,
    Vec<u8>,
    std::collections::BTreeMap<String, String>,
) {
    use std::io::Read;
    // Some mock servers poll a non-blocking listener. On macOS an accepted
    // socket inherits that flag, so a read before the request arrives
    // returned WouldBlock and panicked the server under load. Reads here
    // must block, bounded by the timeout below.
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    let mut request = Vec::new();
    let head_end = loop {
        let mut chunk = [0u8; 8192];
        let received = stream.read(&mut chunk).unwrap();
        assert!(received > 0, "the module must send a request");
        request.extend_from_slice(&chunk[..received]);
        if let Some(end) = request.windows(4).position(|part| part == b"\r\n\r\n") {
            break end;
        }
    };
    let head = String::from_utf8_lossy(&request[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next().unwrap_or_default().split(' ');
    let method = request_line.next().unwrap_or_default().to_string();
    let path = request_line.next().unwrap_or_default().to_string();
    let headers: std::collections::BTreeMap<_, _> = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect();
    let content_length = headers
        .get("content-length")
        .map_or(0, |value| value.parse::<usize>().unwrap_or(0));
    let mut body = request[head_end + 4..].to_vec();
    while body.len() < content_length {
        let mut chunk = [0u8; 8192];
        let received = stream.read(&mut chunk).unwrap();
        assert!(received > 0, "request body truncated");
        body.extend_from_slice(&chunk[..received]);
    }
    body.truncate(content_length);
    (method, path, body, headers)
}

pub(crate) fn mock_respond(stream: &mut std::net::TcpStream, content_type: &str, body: &[u8]) {
    use std::io::Write;
    let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();
}

/// Parks the second v3 claim batch so health can be compared with the
/// durable first-batch marker while publication is still in flight.
pub(crate) fn mock_publish_server(release_second_batch: std::sync::mpsc::Receiver<()>) -> String {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        use engram_core::cloud::v3::{
            publish_wire::{Envelope, Reply, Request, Stored},
            session::Hex,
        };
        let mut committed: Option<([u8; 16], [u8; 32])> = None;
        // A claim batch ends together with its reservation.
        let mut reserved_until = 0;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(360);
        listener.set_nonblocking(true).unwrap();
        while std::time::Instant::now() < deadline {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(std::time::Duration::from_millis(2));
                continue;
            };
            stream.set_nonblocking(false).unwrap();
            let (method, path, body) = mock_read_request(&mut stream);
            if method == "PUT" {
                mock_respond(
                    &mut stream,
                    "application/json",
                    &serde_json::to_vec(&Stored {
                        stored: true,
                        receipt: Hex([0x31; 16]),
                    })
                    .unwrap(),
                );
                continue;
            }
            if method == "GET" && path.ends_with("/state") {
                mock_respond(&mut stream,"application/json",&serde_json::to_vec(&json!({"calling_device_head":committed.map(|(id,hash)|json!({"manifest_id":hex16(&id),"head_hash":hex32(&hash)}))})).unwrap());
                if committed.is_some() {
                    return;
                }
                continue;
            }
            let reply = if body.starts_with(b"ECP3") {
                Reply::Staged
            } else {
                let envelope: Envelope = serde_json::from_slice(&body).unwrap();
                match envelope.request {
                    Request::Reserve {
                        pub_id, expires_at, ..
                    } => {
                        reserved_until = expires_at;
                        Reply::Reserved { pub_id }
                    }
                    Request::ClaimBatch {
                        batch_seq, claims, ..
                    } => {
                        assert_eq!(claims.len(), if batch_seq == 0 { 4096 } else { 1 });
                        assert!(claims.windows(2).all(|w| w[0].object_id < w[1].object_id));
                        if batch_seq == 1 {
                            release_second_batch
                                .recv_timeout(std::time::Duration::from_secs(180))
                                .unwrap();
                        }
                        Reply::Claimed {
                            batch_id: Hex([batch_seq as u8; 16]),
                            expires_at: reserved_until,
                            receipts: claims.iter().map(|_| Hex([0x32; 16])).collect(),
                        }
                    }
                    Request::CommitBegin(_) => Reply::Staged,
                    Request::Commit {
                        manifest_id,
                        head_hash,
                        rank,
                        ..
                    } => {
                        committed = Some((manifest_id.0, head_hash.0));
                        Reply::HeadCasCommitted { manifest_id, rank }
                    }
                }
            };
            mock_respond(
                &mut stream,
                "application/json",
                &serde_json::to_vec(&reply).unwrap(),
            );
        }
        panic!("publish did not complete before mock deadline");
    });
    url
}

pub(crate) fn due_capture_inputs() -> engram_core::scheduler::SchedulerInputs {
    engram_core::scheduler::SchedulerInputs {
        now_ms: 1_000_000,
        on_ac: true,
        network_metered: false,
        metered_upload_optin: false,
        last_full_capture_ms: 0,
        last_any_capture_ms: 0,
        event_trigger_pending: false,
    }
}

/// One scheduler tick in fleet-discovery mode, the way the daemon's own
/// loop runs it: no descriptor is named, so the tick captures whatever
/// module catalogs the data home holds.
pub(crate) async fn fleet_scheduler_tick(state: &Arc<EngramState>) {
    capture_scheduler_tick(
        Arc::clone(state),
        &due_capture_inputs(),
        |_| json!({ "captureOnly": true }),
    )
    .await;
}

pub(crate) fn backup_acquisitions(state: &EngramState) -> usize {
    state
        .run_acquisitions
        .lock()
        .unwrap()
        .iter()
        .filter(|(kind, _)| *kind == RunKind::Backup)
        .count()
}

/// Latch a failure streak at the ceiling under the environment `params`
/// describes, exactly the way a scheduler that kept failing latches one,
/// and return that environment.
pub(crate) fn arm_capture_ceiling(state: &EngramState, params: &serde_json::Value) -> [u8; 32] {
    let environment = capture_environment_token(state, params);
    let store = state.store.as_ref().expect("fixture store");
    for attempt in 0..CAPTURE_FAILURE_CEILING {
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some(&format!("scheduler failure {attempt}")),
                None,
                Some(environment),
                engram_store::CaptureCaller::Scheduler,
            )
            .expect("seed the scheduler streak");
    }
    assert!(
        capture_failure_gate_holds(state, environment) == Some(true),
        "precondition: the ceiling must be armed under this environment"
    );
    environment
}

pub(crate) fn backup_test_fixture() -> (
    std::path::PathBuf,
    EngramState,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let (path, state) = ceremony_test_state();
    state.enroll(&json!({"localOnly": true})).unwrap();
    let (source, descriptor) = backup_test_source(&path);
    (path, state, source, descriptor)
}

pub(crate) fn backup_test_source(
    path: &std::path::Path,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let source = path.join("capture-source");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/data.bin"), vec![0x5a; 96_000]).unwrap();
    let descriptor = path.join("capture-catalog.json");
    std::fs::write(
        &descriptor,
        r#"{"schema_version":1,"module_id":"configs","entries":[
                {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
    )
    .unwrap();
    (source, descriptor)
}

/// Legacy metering samples paired with the v3 register/sweep projection.
/// Deliberately different v2 totals ensure status never reads the old ledger.
pub(crate) fn captured_state(name: &str) -> serde_json::Value {
    let capture: serde_json::Value = serde_json::from_str(include_str!(
        "../tests/fixtures/state_reclamation_capture.json"
    ))
    .unwrap();
    let mut state = capture[name].clone();
    let populated = name == "populated";
    state["v3"] = json!({
        "registers": {
            "used_bytes":"94000", "unspent_allotment":"100", "claimed_bytes":"88900", "claimed_objects":"19",
            "pending_claim_bytes":"123", "pending_claim_objects":"2", "abandoned_kept_bytes":"456", "abandoned_kept_objects":"3",
            "deleting_bytes":"789", "deleting_objects":"4", "live_bytes":"87532", "live_objects":"10",
            "wrapper_bytes":"5000", "uploaded_bytes":"100000"
        },
        "sweep": {"epoch":if populated {"17"} else {"0"}, "phase":if populated {"scan"} else {"idle"}, "last_completed_at_ms":null}
    });
    state
}

pub(crate) const GC_KEYS: [&str; 11] = [
    "configured",
    "error",
    "account",
    "retentionKeepGenerations",
    "retentionKeepDays",
    "pendingDeletion",
    "objectStates",
    "refundedPendingDeletion",
    "reclamationTasks",
    "signinCodes",
    "metering",
];

pub(crate) fn keys(value: &serde_json::Value) -> std::collections::BTreeSet<&str> {
    value
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect()
}

pub(crate) fn backup_verification_fixture() -> (std::path::PathBuf, EngramState, u64, u64) {
    let (path, state, source, descriptor) = backup_test_fixture();
    let captured = state
        .backup_run_management(&json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }))
        .unwrap();
    let total_chunks = captured["totalChunks"].as_u64().unwrap();
    assert!(
        total_chunks > 0,
        "verification fixture needs data references"
    );
    let generation = captured["generation"].as_u64().unwrap();
    (path, state, generation, total_chunks)
}

pub(crate) fn restore_safety_fixture(
    include_live_only_file: bool,
) -> (
    std::path::PathBuf,
    EngramState,
    u64,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let (path, state, source, descriptor) = backup_test_fixture();
    state
        .backup_run_management(&json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }))
        .unwrap();
    let generation = state
        .store
        .as_ref()
        .unwrap()
        .unpublished_generation(None)
        .unwrap()
        .unwrap();
    let target_root = path.join("restore-target");
    let live_entry = target_root.join("configs_tree");
    std::fs::create_dir_all(&live_entry).unwrap();
    std::fs::write(live_entry.join("data.bin"), vec![0x5a; 96_000]).unwrap();
    if include_live_only_file {
        std::fs::write(live_entry.join("extra"), b"newer live data").unwrap();
    }
    (path, state, generation.device_seq, target_root, live_entry)
}

#[cfg(unix)]
pub(crate) fn empty_restore_safety_fixture() -> (
    std::path::PathBuf,
    EngramState,
    u64,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let (path, state, source, descriptor) = backup_test_fixture();
    std::fs::remove_file(source.join("tree/data.bin")).unwrap();
    state
        .backup_run_management(&json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }))
        .unwrap();
    let generation = state
        .store
        .as_ref()
        .unwrap()
        .unpublished_generation(None)
        .unwrap()
        .unwrap();
    let target_root = path.join("restore-target");
    let live_entry = target_root.join("configs_tree");
    std::fs::create_dir_all(&live_entry).unwrap();
    std::fs::write(live_entry.join("extra"), b"newer live data").unwrap();
    (path, state, generation.device_seq, target_root, live_entry)
}

#[cfg(unix)]
pub(super) struct UnreadablePathGuard {
    pub(crate) path: std::path::PathBuf,
    pub(crate) permissions: Option<std::fs::Permissions>,
}

#[cfg(unix)]
impl UnreadablePathGuard {
    pub(super) fn new(path: &std::path::Path) -> Self {
        use std::os::unix::fs::PermissionsExt;

        assert!(
            !rustix::process::geteuid().is_root(),
            "permission tests require non-root"
        );
        let permissions = std::fs::metadata(path).unwrap().permissions();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
        Self {
            path: path.to_path_buf(),
            permissions: Some(permissions),
        }
    }

    pub(crate) fn restore(&mut self) {
        if let Some(permissions) = self.permissions.take() {
            std::fs::set_permissions(&self.path, permissions).unwrap();
        }
    }
}

#[cfg(unix)]
impl Drop for UnreadablePathGuard {
    fn drop(&mut self) {
        if let Some(permissions) = self.permissions.take() {
            let _ = std::fs::set_permissions(&self.path, permissions);
        }
    }
}

#[cfg(unix)]
pub(crate) fn assert_unreadable_target_error(error: &(String, String), target: &std::path::Path) {
    assert_eq!(error.0, "restore_failed");
    assert!(error.1.contains("TargetRead"), "{}", error.1);
    assert!(
        error.1.contains(&target.to_string_lossy().into_owned()),
        "unreadable target path missing from refusal: {}",
        error.1
    );
    assert!(
        error.1.contains("PermissionDenied"),
        "underlying I/O reason missing from refusal: {}",
        error.1
    );
}

pub(crate) fn assert_restore_work_root_empty(data_dir: &std::path::Path) {
    let restore_root = data_dir.join("restore");
    let entries = std::fs::read_dir(&restore_root)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    assert!(
        entries.is_empty(),
        "restore work root retained scratch entries: {entries:?}"
    );
    let scratch: Vec<_> = std::fs::read_dir(data_dir.join("restore-target"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .contains(".engram-restore-")
        })
        .map(|entry| entry.path())
        .collect();
    assert!(
        scratch.is_empty(),
        "target-local scratch retained plaintext after pre-install refusal: {scratch:?}"
    );
}

pub(crate) fn restore_journal_row_count(data_dir: &std::path::Path) -> i64 {
    let connection = rusqlite::Connection::open(data_dir.join("store.db")).unwrap();
    connection
        .query_row("SELECT COUNT(*) FROM restore_journal", [], |row| row.get(0))
        .unwrap()
}

pub(crate) fn stage_historical_colliding_manifest(
    state: &EngramState,
) -> engram_store::GenerationRow {
    // Capture now rejects the colliding entry IDs `a/b` and `a_b`, but
    // restore must still defend against signed generations produced before
    // capture adopted restore's derived-key collision rule.
    let entries = ["a/b", "a_b"].map(|entry_id| engram_core::commit::Entry {
        entry_id: entry_id.to_string(),
        adapter_version: 1,
        class: 2,
        capture_stamp: 1,
        cursor_authority: 0,
        items: vec![],
    });
    stage_historical_manifest(state, &entries)
}

pub(crate) fn stage_historical_manifest(
    state: &EngramState,
    entries: &[engram_core::commit::Entry],
) -> engram_store::GenerationRow {
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    let reservation = store.reserve_generation().unwrap();
    let device_seq = reservation.device_seq();
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let commit = engram_core::commit::SignedCommit::build(
        engram_core::commit::CommitHeader {
            fmt_features: 0,
            writer_device_id: ks.device_pseudonym,
            writer_device_seq: device_seq,
            control_head: ks.control_head,
            parents: vec![],
            key_epoch: 0,
            entries_hash: [0; 32],
            state_root: [0; 32],
            checkpoint: false,
            checkpoint_anchors: vec![],
            header_archives: vec![],
        },
        entries,
        &signer,
    )
    .unwrap();
    let pub_id = [0xb1; 16];
    let manifest_object_id = [0xb2; 16];
    let plaintext = commit.to_manifest_plaintext(entries).unwrap();
    let manifest_context = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: manifest_object_id,
        object_type: engram_core::envelope::ObjectType::Manifest,
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let wire = engram_core::envelope::seal(
        &ks.bmk_for_epoch(0).unwrap(),
        &manifest_context,
        &[0xb3; 24],
        &plaintext,
    )
    .unwrap();
    let staging_dir = state
        .keystore
        .as_ref()
        .unwrap()
        .data_dir()
        .join("staging")
        .join(hex16(&pub_id));
    std::fs::create_dir_all(&staging_dir).unwrap();
    std::fs::write(staging_dir.join(hex16(&manifest_object_id)), &wire).unwrap();
    store
        .record_generation_full(
            reservation,
            pub_id,
            commit.commit_hash(),
            manifest_object_id,
            0,
            engram_store::ChunkPolicy::ContentDefined,
            entries.len() as u64,
            wire.len() as u64,
            &[],
            None,
        )
        .unwrap();
    store.generation(Some(device_seq)).unwrap().unwrap()
}

/// A fresh directory with a short name directly in the temp directory.
pub(crate) fn short_test_dir(label: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "eg-{label}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

pub(crate) fn startup_restore_proofs(
    entry_id: &str,
) -> (
    Vec<engram_core::restore::PlannedChange>,
    engram_core::restore::PreparedEntry,
) {
    use engram_core::restore::{PlannedAction, PlannedChange, PreparedEntry, PreparedNode};
    (
        vec![PlannedChange {
            entry_id: entry_id.into(),
            path: "data.bin".into(),
            action: PlannedAction::Replace,
            bytes: b"restored data".len() as u64,
            target_fingerprint: Some(*blake3::hash(b"file\0pre-restore data").as_bytes()),
        }],
        PreparedEntry {
            nodes: std::collections::BTreeMap::from([(
                "data.bin".into(),
                PreparedNode {
                    digest: *blake3::hash(b"restored data").as_bytes(),
                    bytes: b"restored data".len() as u64,
                    symlink: false,
                },
            )]),
            original_absent: false,
            ..Default::default()
        },
    )
}

pub(crate) fn startup_restore_fixture(
    restore_id: [u8; 16],
    state: &str,
    park_original: bool,
    valid_detail: bool,
) -> (
    std::path::PathBuf,
    cortexkit_store_types::StorageDescriptor,
    std::path::PathBuf,
) {
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

    let path = ceremony_test_dir();
    std::fs::create_dir_all(&path).unwrap();
    let descriptor = StorageDescriptor {
        module_id: "engram-startup-restore-test".into(),
        storage_namespace: "engram".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let store = engram_store::EngramStore::open(&descriptor).unwrap();
    let entry_id = "configs/tree";
    let live_entry = path.join("restore-target").join("configs_tree");
    std::fs::create_dir_all(&live_entry).unwrap();
    std::fs::write(live_entry.join("data.bin"), b"restored data").unwrap();
    if park_original {
        let undo_entry = path
            .join("restore")
            .join(hex16(&restore_id))
            .join("undo")
            .join("configs_tree");
        std::fs::create_dir_all(&undo_entry).unwrap();
        std::fs::write(undo_entry.join("data.bin"), b"pre-restore data").unwrap();
    }
    let detail_blob = if valid_detail {
        let consented_plan = if park_original {
            startup_restore_proofs(entry_id).0
        } else {
            Default::default()
        };
        Some(
            serde_json::to_vec(&RestoreJournalDetail {
                paths: None,
                target_root: path.join("restore-target"),
                keep_backup: true,
                consented_plan,
                scratch_dirs: Default::default(),
                targets: Default::default(),
                preparations: Default::default(),
                damaged: Default::default(),
            })
            .unwrap(),
        )
    } else {
        Some(b"invalid".to_vec())
    };
    store
        .put_restore_state(&engram_store::RestoreRow {
            restore_id,
            entry_id: entry_id.into(),
            state: state.into(),
            detail_blob,
        })
        .unwrap();
    drop(store);
    (path, descriptor, live_entry)
}

pub(crate) fn add_startup_restore_row(
    descriptor: &cortexkit_store_types::StorageDescriptor,
    restore_id: [u8; 16],
    entry_id: &str,
    state: &str,
) {
    let store = engram_store::EngramStore::open(descriptor).unwrap();
    let detail_blob = store
        .restore_rows(restore_id)
        .unwrap()
        .into_iter()
        .next()
        .expect("the startup fixture must create the first row")
        .detail_blob;
    store
        .put_restore_state(&engram_store::RestoreRow {
            restore_id,
            entry_id: entry_id.into(),
            state: state.into(),
            detail_blob,
        })
        .unwrap();
}

/// Sweep at `now` and again a day later, because expired originals are removed
/// only when a second look agrees. Returns what the second look did.
pub(crate) fn sweep_expired_copies(state: &EngramState, now: i64) -> RestoreRetentionSweep {
    let first = state.sweep_restore_retention(now);
    assert!(first.removed_pre_restore_copies.is_empty());
    state.sweep_restore_retention(now + EXPIRED_COPY_SECOND_LOOK_SECS)
}

pub(crate) fn assert_legacy_safety_copy_never_expires(unreadable: bool) {
    let restore_id = [if unreadable { 0xC2 } else { 0xC3 }; 16];
    let (path, descriptor, _) = startup_restore_fixture(restore_id, "committed", false, true);
    let state = startup_restore_state(&path, &descriptor);
    let store = state.store.as_ref().unwrap();
    let mut row = store.restore_rows(restore_id).unwrap().remove(0);
    if unreadable {
        row.detail_blob = Some(b"unreadable".to_vec());
    } else {
        let mut detail: RestoreJournalDetail =
            serde_json::from_slice(row.detail_blob.as_ref().unwrap()).unwrap();
        detail.keep_backup = false;
        row.detail_blob = Some(serde_json::to_vec(&detail).unwrap());
    }
    store.put_restore_state(&row).unwrap();
    let backup = path.join("restore-backups").join(hex16(&restore_id));
    std::fs::create_dir_all(&backup).unwrap();
    std::fs::write(backup.join("private"), b"irreplaceable").unwrap();
    assert!(sweep_expired_copies(
        &state,
        unix_now_secs() + PRE_RESTORE_COPY_RETENTION_SECS + 1
    )
    .removed_pre_restore_copies
    .is_empty());
    assert_eq!(
        std::fs::read(backup.join("private")).unwrap(),
        b"irreplaceable"
    );
    assert!(
        state.pre_restore_copies_status(&state.restore_run_statuses())[0]["expiresUnix"].is_null()
    );
    assert_eq!(
        state.pre_restore_copies_status(&state.restore_run_statuses())[0]["runState"],
        "committed"
    );
}

pub(crate) fn startup_restore_state(
    path: &std::path::Path,
    descriptor: &cortexkit_store_types::StorageDescriptor,
) -> EngramState {
    EngramState {
        store: Some(engram_store::EngramStore::open(descriptor).unwrap()),
        keystore: Some(keystore::KeystoreFile::new(path)),
        ..Default::default()
    }
}

pub(crate) async fn production_startup_result(
    descriptor: &cortexkit_store_types::StorageDescriptor,
) -> Result<(), ModuleError> {
    let ack_body = serde_json::to_vec(&json!({
        "negotiated_ver": PROTOCOL_VERSION,
        "subc_ops": [],
        "subc_capabilities": [],
        "storage": serde_json::to_value(descriptor).unwrap(),
    }))
    .unwrap();
    let ack = Frame::build(
        FrameType::HelloAck,
        control_flags(),
        0,
        0,
        HELLO_CORR,
        ack_body,
    )
    .unwrap();
    let (mut module_side, mut subc_side) = tokio::io::duplex(64 * 1024);
    write_frame(&mut subc_side, &ack).await.unwrap();
    let (writer, mut reader) = mpsc::channel(EGRESS_BUFFER);
    let config = ModuleConfig {
        connection_file_path: std::path::PathBuf::from("unused-in-startup-test"),
        module_id: DEFAULT_MODULE_ID.into(),
    };

    let (result, ()) = tokio::join!(
        module_loop(&mut module_side, writer, &config, std::time::Instant::now()),
        async {
            // Hold the connection until the asynchronous store open has
            // completed and boot recovery has claimed its guard.
            while let Some(frame) = reader.recv().await {
                if frame.header.ty == FrameType::Request && frame.header.corr == READY_CORR {
                    subc_side.shutdown().await.unwrap();
                    break;
                }
            }
        },
    );
    result
}

pub(crate) async fn drive_production_startup(
    descriptor: &cortexkit_store_types::StorageDescriptor,
) {
    production_startup_result(descriptor).await.unwrap();
}

pub(crate) fn restore_run_last_updated(state: &EngramState, restore_id: [u8; 16]) -> i64 {
    state
        .store
        .as_ref()
        .unwrap()
        .restore_run_summaries()
        .unwrap()
        .into_iter()
        .find(|summary| summary.restore_id == restore_id)
        .expect("run is journaled")
        .last_updated_at
}

pub(crate) fn plant_pre_restore_copy(path: &std::path::Path, restore_id: [u8; 16]) -> PathBuf {
    let copy = path.join("restore-backups").join(hex16(&restore_id));
    std::fs::create_dir_all(copy.join("configs_tree")).unwrap();
    std::fs::write(copy.join("configs_tree/data.bin"), b"pre-restore data").unwrap();
    copy
}

pub(crate) fn fleet_backup_test_fixture() -> (std::path::PathBuf, EngramState) {
    let data_home = ceremony_test_dir();
    let (_, state) = ceremony_test_state_at(data_home.join("engram"));
    state.enroll(&json!({"localOnly": true})).unwrap();
    (data_home, state)
}

/// The fifteen methods SCHEMAS.stage2.md lists as presence-gated. A test
/// below holds this list equal to the one the dispatch actually gates.
pub(crate) const GATED_METHOD_NAMES: [&str; 15] = [
    "engram.purge",
    "engram.unenroll",
    "engram.retention_set",
    "engram.quota_set",
    "engram.enroll",
    "engram.recover",
    "engram.recovery_confirm",
    "engram.revoke",
    "engram.enroll_approve",
    "engram.enroll_complete",
    "engram.export_generation",
    "engram.generation_retirement_backfill",
    "restore.run",
    "session.force_take",
    "session.park_repair",
];

/// Connect the operator on this route, as the daemon does before it sends a
/// request.
pub(crate) fn bind_operator(state: &EngramState, channel: u16, epoch: u32) {
    state.management_routes.lock().unwrap().insert(
        channel,
        session_offsets_watch::Binding {
            epoch,
            principal: Some(subc_protocol::Principal::Direct),
            scoped: false,
            operator_app: None,
            paired_desktop: false,
            paired_peer_name: None,
            local_module: false,
            join_computer: None,
        },
    );
}

/// The names of the management operations that the manifest declares.
pub(crate) fn manifest_operations() -> std::collections::BTreeSet<String> {
    manifest(DEFAULT_MODULE_ID)
        .provides
        .iter()
        .find_map(|role| match role {
            subc_protocol::manifest::ProviderRole::ManagementSurface { operations, .. } => {
                let names = operations.iter().map(|operation| operation.name.clone());
                Some(names.collect())
            }
            _ => None,
        })
        .unwrap()
}

/// Drive `handle_management_request` up to the presence gate, so the test
/// sees exactly the decision the gate makes. An empty `subc_ops` is the
/// daemon that does not advertise `operator.confirm`, the branch an older
/// daemon takes.
pub(crate) async fn presence_refusal(
    state: &Arc<EngramState>,
    method: &str,
    params: &serde_json::Value,
) -> (String, String) {
    let request = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        3,
        0,
        1,
        serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel::<Frame>(1);
    bind_operator(state, 3, 0);
    handle_management_request(request, &tx, state)
        .await
        .unwrap();
    let response = rx.try_recv().expect("a refusal reply on the route");
    assert_eq!(response.header.ty, FrameType::Error, "{method}");
    let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    (
        body["code"].as_str().unwrap().to_owned(),
        body["detail"]["daemonCode"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    )
}

/// Every gated method routed through one table: the arguments it needs,
/// and whether `approval::prepare` refuses it as unconfigured before it
/// asks for presence. Validation runs first, so a request missing its
/// confirmation phrase would never reach the gate. Recovery, retention,
/// export, unenroll and the approveBlob half of enroll completion need
/// cloud settings or a purged account that this fixture does not carry;
/// their refusal comes from that check, and the integration suite drives
/// their presence branch against a real daemon.
pub(crate) fn gated_method_cases() -> Vec<(&'static str, serde_json::Value, bool)> {
    let code = engram_core::wrapper::generate_code(&[7; 16]);
    vec![
        (
            "engram.purge",
            json!({"confirmPhrase": "delete my cloud backups permanently"}),
            true,
        ),
        (
            "engram.unenroll",
            json!({"confirmPhrase": "delete my local engram enrollment"}),
            true,
        ),
        (
            "engram.retention_set",
            json!({"keepGenerations": 3, "keepDays": 7}),
            true,
        ),
        ("engram.quota_set", json!({"quotaBytes": 4096}), true),
        ("engram.enroll", json!({"localOnly": true}), false),
        (
            "engram.recover",
            json!({"accountId": "11".repeat(16), "recoveryCode": code.as_str()}),
            true,
        ),
        (
            "engram.recovery_confirm",
            json!({"recoveryCode": code.as_str()}),
            false,
        ),
        (
            "engram.revoke",
            json!({"devicePseudonym": "22".repeat(16)}),
            false,
        ),
        (
            "engram.enroll_approve",
            json!({"confirm": true, "challengeId": engram_core::jwt::b64url_encode(&[3; 32])}),
            false,
        ),
        (
            "engram.enroll_complete",
            json!({"challengeBlob": "AA", "approveBlob": "AA"}),
            true,
        ),
        (
            "engram.export_generation",
            json!({"generationSeq": 1, "dir": "/nonexistent/export"}),
            true,
        ),
        (
            "engram.generation_retirement_backfill",
            json!({
                "deviceSeq": 9,
                "pubId": "33".repeat(16),
                "commitHash": "44".repeat(32),
                "evidence": "independent ledger",
                "confirm": "BACKFILL RETIRED GENERATION EVIDENCE",
            }),
            false,
        ),
        (
            "restore.run",
            json!({"generation": 1, "paths": ["magic-context/store"], "overwrite": true}),
            false,
        ),
        (
            "session.force_take",
            json!({"sessionRef": "55".repeat(16), "confirm": true}),
            false,
        ),
        (
            "session.park_repair",
            json!({"sessionRef": "55".repeat(16), "abandon": true}),
            false,
        ),
    ]
}

pub(crate) fn register_test_roots(state: &EngramState, roots: Vec<PathBuf>) {
    *state.repo_roots_override.lock().unwrap() = Some(Ok(roots));
}

pub(crate) const SMALL_MANIFEST_LIMIT: u64 = 4 * 1024 + 43;

pub(crate) fn add_manifest_pressure_repos(
    path: &std::path::Path,
    state: &EngramState,
) -> Vec<String> {
    let root = repos::tests::unlinked_dir(path).join("checkout");
    repos::tests::init_repo(&root, "docs/\nsettings\n");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    // Distinct member digests make the compressed manifest exceed a small
    // bucket without needing a production-sized fleet or large payloads.
    for index in 0..400u32 {
        std::fs::write(root.join(format!("docs/{index}")), index.to_le_bytes()).unwrap();
    }
    std::fs::write(root.join("settings"), b"optional repo settings").unwrap();
    register_test_roots(state, vec![root.clone()]);
    vec![
        repos::entry_id(&root, "docs"),
        repos::file_entry_id(&root, "settings"),
    ]
}

pub(crate) fn add_small_repo_for_pieced_two_gen(
    path: &std::path::Path,
    state: &EngramState,
) -> (Vec<String>, std::path::PathBuf) {
    let root = repos::tests::unlinked_dir(path).join("checkout");
    repos::tests::init_repo(&root, "docs/\nsettings\n");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    for index in 0..5u32 {
        std::fs::write(root.join(format!("docs/{index}")), vec![index as u8; 64]).unwrap();
    }
    std::fs::write(root.join("settings"), b"repo settings").unwrap();
    register_test_roots(state, vec![root.clone()]);
    let ids = vec![
        repos::entry_id(&root, "docs"),
        repos::file_entry_id(&root, "settings"),
    ];
    (ids, root)
}

pub(crate) fn pieced_root_rows(
    state: &EngramState,
    row: &engram_store::GenerationRow,
) -> Vec<engram_core::commit::ObjRef> {
    let ks = state.enrollment().unwrap();
    let kf = state.keystore.as_ref().unwrap();
    let staging_root = kf.data_dir().join("staging");
    let staging_dir = staging_root.join(hex16(&row.pub_id));
    let wire = std::fs::read(staging_dir.join(hex16(&row.manifest_object_id)))
        .or_else(|_| {
            let target = state
                .cloud_worker_target(&serde_json::json!({}), &ks, Some(kf))
                .or_else(|| state.cloud_target(&serde_json::json!({})));
            target
                .as_ref()
                .and_then(|target| {
                    target
                        .get_object(&row.manifest_object_id, crate::ObjectReadCaller::Other)
                        .ok()
                })
                .flatten()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no manifest"))
        })
        .unwrap();
    let bmk = ks.bmk_for_epoch(row.key_epoch).unwrap();
    let context = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: row.manifest_object_id,
        object_type: engram_core::envelope::ObjectType::Manifest,
        key_epoch: row.key_epoch,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let plaintext = engram_core::envelope::open(&bmk, &context, &wire).unwrap();
    let own_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let mut roster_keys = vec![own_key.verifying_key()];
    roster_keys.extend(
        ks.roster_devices
            .iter()
            .filter_map(|(key, _)| ed25519_dalek::VerifyingKey::from_bytes(key).ok()),
    );
    let expected = generation_commit_ref(row);
    let authenticated = engram_core::commit::verify_manifest_root_object(
        row.manifest_object_id,
        &plaintext,
        &expected,
        None,
        &roster_keys,
    )
    .unwrap();
    match authenticated {
        engram_core::commit::AuthenticatedManifest::Pieced(authenticated) => {
            authenticated.root.pieces
        }
        engram_core::commit::AuthenticatedManifest::Unpieced(_) => {
            panic!("capture must write the pieced format")
        }
    }
}

/// When the data of each entry was read, as the signed root of a backup says.
/// The newest backup if no number is given.
pub(crate) fn read_times(
    state: &EngramState,
    generation: Option<u64>,
) -> std::collections::BTreeMap<String, u64> {
    let store = state.store.as_ref().unwrap();
    let row = store.generation(generation).unwrap().unwrap();
    pieced_root_for_row(state, &row)
        .entries
        .into_iter()
        .map(|entry| (entry.entry_id, entry.capture_stamp))
        .collect()
}

pub(crate) fn pieced_root_for_row(
    state: &EngramState,
    row: &engram_store::GenerationRow,
) -> engram_core::commit::PiecedRoot {
    let ks = state.enrollment().unwrap();
    let kf = state.keystore.as_ref().unwrap();
    let staging_root = kf.data_dir().join("staging");
    let staging_dir = staging_root.join(hex16(&row.pub_id));
    let wire = std::fs::read(staging_dir.join(hex16(&row.manifest_object_id))).unwrap();
    let bmk = ks.bmk_for_epoch(row.key_epoch).unwrap();
    let context = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: row.manifest_object_id,
        object_type: engram_core::envelope::ObjectType::Manifest,
        key_epoch: row.key_epoch,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let plaintext = engram_core::envelope::open(&bmk, &context, &wire).unwrap();
    let own_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let mut roster_keys = vec![own_key.verifying_key()];
    roster_keys.extend(
        ks.roster_devices
            .iter()
            .filter_map(|(key, _)| ed25519_dalek::VerifyingKey::from_bytes(key).ok()),
    );
    let expected = generation_commit_ref(row);
    let authenticated = engram_core::commit::verify_manifest_root_object(
        row.manifest_object_id,
        &plaintext,
        &expected,
        None,
        &roster_keys,
    )
    .unwrap();
    match authenticated {
        engram_core::commit::AuthenticatedManifest::Pieced(authenticated) => authenticated.root,
        engram_core::commit::AuthenticatedManifest::Unpieced(_) => {
            panic!("capture must write the pieced format")
        }
    }
}

/// A page-db module whose database is mostly free pages: `rows` rows of
/// about one page each, all but the first `kept` deleted again, so their
/// pages sit on the freelist and are backed up as zeros. The returned
/// connection keeps the database's write-ahead log in place.
pub(crate) fn write_fleet_sparse_page_db_module(
    data_home: &std::path::Path,
    module_id: &str,
    rows: i64,
    kept: i64,
) -> rusqlite::Connection {
    let module_dir = data_home.join(module_id);
    std::fs::create_dir_all(&module_dir).unwrap();
    let connection = rusqlite::Connection::open(module_dir.join("store.db")).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL;
                 CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
        )
        .unwrap();
    let transaction = connection.unchecked_transaction().unwrap();
    for id in 1..=rows {
        let blob: Vec<u8> = (0..3_000i64)
            .map(|i| ((id * 7_919 + i * 31) % 251) as u8)
            .collect();
        transaction
            .execute("INSERT INTO t(id, v) VALUES (?1, ?2)", (id, blob))
            .unwrap();
    }
    transaction.commit().unwrap();
    connection
        .execute("DELETE FROM t WHERE id > ?1", [kept])
        .unwrap();
    std::fs::write(
            module_dir.join("engram-catalog.json"),
            format!(
                r#"{{"schema_version":1,"module_id":"{module_id}","entries":[
                    {{"entry_id":"{module_id}/store","class":"portable","mechanism":"page-db","path":"store.db","writer_interaction":"read-transaction-live"}}
                ]}}"#
            ),
        )
        .unwrap();
    connection
}

pub(crate) fn write_fleet_module(
    data_home: &std::path::Path,
    module_id: &str,
    entry_id: &str,
    byte: u8,
) {
    write_fleet_module_entries(data_home, module_id, &[(entry_id, "tree", byte)]);
}

pub(crate) fn write_fleet_module_entries(
    data_home: &std::path::Path,
    module_id: &str,
    entries: &[(&str, &str, u8)],
) {
    let module_dir = data_home.join(module_id);
    let declarations = entries
            .iter()
            .map(|(entry_id, path, byte)| {
                std::fs::create_dir_all(module_dir.join(path)).unwrap();
                std::fs::write(module_dir.join(path).join("data.bin"), vec![*byte; 96_000])
                    .unwrap();
                format!(
                    r#"{{"entry_id":"{entry_id}","class":"portable","mechanism":"filetree","path":"{path}"}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",");
    std::fs::write(
        module_dir.join("engram-catalog.json"),
        format!(r#"{{"schema_version":1,"module_id":"{module_id}","entries":[{declarations}]}}"#),
    )
    .unwrap();
}

/// Write a directory that is a COPY of another module's data dir: the
/// descriptor it carries still declares `claimed_module`, which is what a
/// `cp -a` snapshot beside the real module looks like on disk.
pub(crate) fn write_fleet_directory_copy(
    data_home: &std::path::Path,
    directory: &str,
    claimed_module: &str,
    entries: &[(&str, &str, u8)],
) {
    let copy_dir = data_home.join(directory);
    let declarations = entries
            .iter()
            .map(|(entry_id, path, byte)| {
                std::fs::create_dir_all(copy_dir.join(path)).unwrap();
                std::fs::write(copy_dir.join(path).join("data.bin"), vec![*byte; 96_000]).unwrap();
                format!(
                    r#"{{"entry_id":"{entry_id}","class":"portable","mechanism":"filetree","path":"{path}"}}"#
                )
            })
            .collect::<Vec<_>>()
            .join(",");
    std::fs::create_dir_all(&copy_dir).unwrap();
    std::fs::write(
        copy_dir.join("engram-catalog.json"),
        format!(
            r#"{{"schema_version":1,"module_id":"{claimed_module}","entries":[{declarations}]}}"#
        ),
    )
    .unwrap();
}

pub(crate) fn write_fleet_descriptor(
    data_home: &std::path::Path,
    directory: &str,
    descriptor: &str,
) {
    let module_dir = data_home.join(directory);
    std::fs::create_dir_all(&module_dir).unwrap();
    std::fs::write(module_dir.join("engram-catalog.json"), descriptor).unwrap();
}

pub(crate) async fn backup_status_wire_reply(
    state: &Arc<EngramState>,
    corr: u64,
) -> serde_json::Value {
    let request = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        3,
        0,
        corr,
        serde_json::to_vec(&json!({
            "method": BACKUP_STATUS_OP,
            "params": {},
        }))
        .unwrap(),
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel::<Frame>(1);
    bind_operator(state, 3, 0);
    handle_management_request(request, &tx, state)
        .await
        .unwrap();
    let response = rx.try_recv().expect("backup.status response frame");
    assert_eq!(
        response.header.ty,
        FrameType::Response,
        "the wire contract test must inspect a successful backup.status response"
    );
    serde_json::from_slice(&response.body).expect("backup.status response body must be JSON")
}

pub(crate) fn fleet_module<'a>(
    reply: &'a serde_json::Value,
    module_id: &str,
) -> Option<&'a serde_json::Value> {
    reply
        .pointer("/result/fleet")?
        .as_array()?
        .iter()
        .find(|module| module.get("module").and_then(serde_json::Value::as_str) == Some(module_id))
}

pub(crate) fn planned_entry<'a>(
    reply: &'a serde_json::Value,
    module_id: &str,
    entry_id: &str,
) -> Option<&'a serde_json::Value> {
    fleet_module(reply, module_id)?
        .get("plannedEntries")?
        .as_array()?
        .iter()
        .find(|entry| entry.get("entryId").and_then(serde_json::Value::as_str) == Some(entry_id))
}

pub(crate) fn wire_contract_failure(errors: &mut Vec<String>, path: &str, consequence: &str) {
    errors.push(format!(
        "backup.status wire field `{path}` changed: a status reader {consequence}"
    ));
}

/// A PageDb source of ~150 pages under a one-entry descriptor.
pub(crate) fn page_db_fixture(
    data_home: &std::path::Path,
) -> (rusqlite::Connection, serde_json::Value) {
    let source = data_home.join("page-source");
    std::fs::create_dir_all(&source).unwrap();
    let connection = rusqlite::Connection::open(source.join("state.db")).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL;
                 CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
        )
        .unwrap();
    let transaction = connection.unchecked_transaction().unwrap();
    for id in 0..1_000u32 {
        transaction
            .execute("INSERT INTO t (v) VALUES (?1)", [vec![id as u8; 512]])
            .unwrap();
    }
    transaction.commit().unwrap();
    connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    let descriptor = data_home.join("page-catalog.json");
    std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"page-test","entries":[
                {"entry_id":"page-test/db","class":"portable","mechanism":"page-db","path":"state.db","writer_interaction":"read-transaction-live"}
            ]}"#,
        )
        .unwrap();
    let params = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    (connection, params)
}

pub(crate) struct CapturedPageObjects(pub(crate) std::collections::HashMap<[u8; 16], Vec<u8>>);

impl engram_core::restore::ChunkSource for CapturedPageObjects {
    fn fetch(
        &self,
        object: &engram_core::commit::ObjRef,
        _object_type: engram_core::envelope::ObjectType,
    ) -> Result<Vec<u8>, engram_core::restore::RestoreError> {
        self.0.get(&object.object_id).cloned().ok_or(
            engram_core::restore::RestoreError::ObjectCorrupt(object.object_id),
        )
    }
}

pub(crate) struct ClearCapturePassHook;

impl Drop for ClearCapturePassHook {
    fn drop(&mut self) {
        capture_pass_test_hook::clear();
    }
}

/// Change a few rows, touching only a handful of the ~150 pages.
pub(crate) fn touch_a_few_pages(connection: &rusqlite::Connection, byte: u8) {
    for id in [3, 400, 900] {
        connection
            .execute("UPDATE t SET v = ?1 WHERE id = ?2", (vec![byte; 512], id))
            .unwrap();
    }
    connection
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
}

/// Treat every generation so far as a full backup. A fixture that names one
/// module, because its data home is a shared temporary directory, uses this
/// where the test needs what the nightly backup would have left behind.
pub(crate) fn count_generations_as_full(state: &EngramState) {
    let database = state.keystore.as_ref().unwrap().data_dir().join("store.db");
    rusqlite::Connection::open(database)
        .unwrap()
        .execute("UPDATE generations SET full_backup=1", [])
        .unwrap();
    state.refresh_health_cache();
}

/// Capture, then mark the generation published in the local ledger: the
/// state a landed publish leaves behind, without a cloud.
pub(crate) fn capture_and_mark_published(
    state: &EngramState,
    params: &serde_json::Value,
) -> (serde_json::Value, engram_store::GenerationRow) {
    let mut capture_cost = None;
    let run = state
        .backup_run_inner(
            params,
            &mut capture_cost,
            engram_store::CaptureCaller::Management,
        )
        .unwrap();
    let store = state.store.as_ref().unwrap();
    let seq = run["generation"].as_u64().unwrap();
    store
        .complete_publication_with_page_db_deaths(
            seq,
            0,
            0,
            1,
            [1; 16],
            Some(&page_db_head_deaths(&run_journal(state, &run))),
        )
        .unwrap();
    (run, store.generation(Some(seq)).unwrap().unwrap())
}

/// The PageDb map tip a generation's manifest names for `entry_id`.
pub(crate) fn staged_page_map_tip(
    state: &EngramState,
    generation: &engram_store::GenerationRow,
    entry_id: &str,
) -> engram_core::staging::ChunkRef {
    let ks = state.enrollment().unwrap();
    let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
    let journal = engram_core::staging::Staging {
        bmk: &bmk,
        chunker_bmk_epoch0: &bmk,
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        key_epoch: generation.key_epoch,
        dir: state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .join(hex16(&generation.pub_id)),
    }
    .resume()
    .unwrap();
    journal.entries[entry_id][0].chunks[0].clone()
}

/// The staged journal of the generation a `backup.run` reply names.
pub(crate) fn run_journal(
    state: &EngramState,
    run: &serde_json::Value,
) -> engram_core::staging::Journal {
    let store = state.store.as_ref().unwrap();
    let generation = store
        .generation(Some(run["generation"].as_u64().unwrap()))
        .unwrap()
        .unwrap();
    let ks = state.enrollment().unwrap();
    let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
    engram_core::staging::Staging {
        bmk: &bmk,
        chunker_bmk_epoch0: &bmk,
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        key_epoch: generation.key_epoch,
        dir: state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .join(hex16(&generation.pub_id)),
    }
    .resume()
    .unwrap()
}

/// Six small files in one filetree entry (they share one pack), and the
/// capture-only `backup.run` parameters for them.
pub(crate) fn pack_fixture(data_home: &std::path::Path) -> serde_json::Value {
    let source = data_home.join("pack-source");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    for index in 0..6u8 {
        std::fs::write(
            source.join("tree").join(format!("f{index}")),
            vec![index; 50_000],
        )
        .unwrap();
    }
    let descriptor = data_home.join("pack-catalog.json");
    std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"pack-test","entries":[
                {"entry_id":"pack-test/tree","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
        )
        .unwrap();
    json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    })
}

pub(crate) fn cached_head_key(
    state: &EngramState,
    entry_id: &str,
) -> Option<engram_core::capture_db::PageMapCacheKey> {
    let ks = state.enrollment().unwrap();
    let bmk = ks.bmk_for_epoch(0).unwrap();
    page_map_cache(state.keystore.as_ref().unwrap(), &ks, &bmk).peek_key(entry_id)
}

/// Rows of 900 bytes, about four to a 4 KiB page, whose content depends on
/// the row and the round that last wrote it.
pub(crate) fn squeeze_row(id: i64, round: i64) -> Vec<u8> {
    (0..900i64)
        .map(|i| ((id * 131 + i * 7 + round * 17 + (i * id) % 97) % 251) as u8)
        .collect()
}

/// What a fleet capture that met rejected descriptors must show: the
/// generation landed with only the valid `alpha` module, each rejected
/// directory is reported with its reason and nothing carried (it never had
/// a good generation), and the durable rejection names every one of them.
pub(crate) fn assert_rejected_module_not_captured(
    state: &EngramState,
    result: &serde_json::Value,
    rejected: &[&str],
    reason_fragment: &str,
) {
    assert_eq!(result["entries"], json!(1), "only alpha: {result}");
    for directory in rejected {
        let row = result["fleet"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["module"] == *directory)
            .unwrap_or_else(|| panic!("{directory} is reported: {result}"));
        assert_eq!(row["status"], json!("invalid"), "{row}");
        assert!(
            row["error"].as_str().unwrap().contains(reason_fragment),
            "{row}"
        );
        assert_eq!(row["carriedEntries"], json!([]), "{row}");
    }
    let journal = run_journal(state, result);
    assert_eq!(
        journal.entries.keys().collect::<Vec<_>>(),
        ["alpha/state"],
        "nothing is captured under a rejected descriptor's name"
    );
    let rejection = state.status(&json!({}))["descriptorRejection"].clone();
    assert_eq!(rejection["state"], json!("active"), "{rejection}");
    let named = rejection["modules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|module| module["module"].as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    assert_eq!(named, rejected);
}

/// A page-db module whose descriptor excludes its `log` table (which has
/// an index), beside its kept `state` table. The returned connection keeps
/// the database's write-ahead log in place while the test runs.
pub(crate) fn write_fleet_excluding_page_db_module(
    data_home: &std::path::Path,
    module_id: &str,
) -> rusqlite::Connection {
    let module_dir = data_home.join(module_id);
    std::fs::create_dir_all(&module_dir).unwrap();
    let connection = rusqlite::Connection::open(module_dir.join("store.db")).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL;
                 PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE state(id INTEGER PRIMARY KEY, v TEXT);
                 CREATE TABLE log(id INTEGER PRIMARY KEY, at INTEGER, msg TEXT);
                 CREATE INDEX log_at ON log(at);
                 INSERT INTO state(v) VALUES ('kept-1'), ('kept-2');
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000)
                   INSERT INTO log(at, msg) SELECT i, 'log line ' || i FROM n;",
        )
        .unwrap();
    std::fs::write(
            module_dir.join("engram-catalog.json"),
            format!(
                r#"{{"schema_version":1,"module_id":"{module_id}","entries":[
                    {{"entry_id":"{module_id}/store","class":"portable","mechanism":"page-db","path":"store.db","writer_interaction":"read-transaction-live","exclude_tables":["log"]}}
                ]}}"#
            ),
        )
        .unwrap();
    connection
}

pub(crate) fn three_published_generations() -> (std::path::PathBuf, EngramState) {
    let (path, state, source, descriptor) = backup_test_fixture();
    let capture = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });
    for _ in 0..3 {
        state.backup_run_management(&capture).unwrap();
    }
    let store = state.store.as_ref().unwrap();
    let generations = store.list_unpublished_generations().unwrap();
    assert_eq!(generations.len(), 3);
    for (index, generation) in generations.iter().enumerate() {
        store
            .complete_publication(
                generation.device_seq,
                generation.staged_bytes,
                generation.entry_count,
                (index + 1) as u64,
                [index as u8 + 1; 16],
            )
            .unwrap();
    }
    for generation in &generations[..generations.len() - 1] {
        std::fs::remove_dir_all(path.join("staging").join(hex16(&generation.pub_id))).unwrap();
    }
    (path, state)
}

/// Stands in for the cloud: serves sealed objects from a directory and
/// counts every read, so a test can prove how many objects a verify fetched
/// and can corrupt the cloud copy without touching local staging.
pub(crate) struct DirectoryCloud {
    pub(crate) dir: std::path::PathBuf,
    pub(crate) reads: std::sync::atomic::AtomicU64,
}

impl CloudObjectReader for DirectoryCloud {
    fn read_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, CloudReadError> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match std::fs::read(self.dir.join(hex16(object_id))) {
            Ok(wire) => Ok(Some(wire)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(CloudReadError(error.to_string())),
        }
    }
}

impl DirectoryCloud {
    pub(crate) fn reads(&self) -> u64 {
        self.reads.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Deterministic, incompressible bytes, so each file is its own chunks and
/// no two files deduplicate.
pub(crate) fn noise(seed: u8, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    blake3::Hasher::new()
        .update(&[seed])
        .finalize_xof()
        .fill(&mut out);
    out
}

pub(crate) const MIXED_TREE_FILES: usize = 6;

/// One published generation holding a page-db entry, a whole-db entry and
/// a filetree entry of several chunk-sized files, plus a copy of its
/// objects installed as this state's cloud.
pub(crate) struct MixedGeneration {
    pub(crate) data_home: std::path::PathBuf,
    pub(crate) state: EngramState,
    pub(crate) row: engram_store::GenerationRow,
    pub(crate) cloud: Arc<DirectoryCloud>,
    pub(crate) _page_source: rusqlite::Connection,
}

impl MixedGeneration {
    pub(crate) fn new() -> Self {
        Self::with_first_tree_file_len(1100 * 1024)
    }

    pub(crate) fn with_first_tree_file_len(first_tree_file_len: usize) -> Self {
        let (data_home, state) = fleet_backup_test_fixture();
        let source = data_home.join("mixed-source");
        std::fs::create_dir_all(source.join("tree")).unwrap();
        // Each file is larger than the filetree pack member limit, so it is
        // chunked into objects of its own rather than packed into a shared
        // slab.
        for index in 0..MIXED_TREE_FILES {
            let len = if index == 0 {
                first_tree_file_len
            } else {
                1100 * 1024
            };
            std::fs::write(
                source.join(format!("tree/file-{index}.bin")),
                noise(index as u8, len),
            )
            .unwrap();
        }
        let whole = rusqlite::Connection::open(source.join("whole.db")).unwrap();
        whole
            .execute_batch(
                "CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);
                     INSERT INTO t (v) VALUES (zeroblob(2000)), (zeroblob(3000));",
            )
            .unwrap();
        drop(whole);
        let pages = rusqlite::Connection::open(source.join("pages.db")).unwrap();
        pages
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                     CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
            )
            .unwrap();
        let transaction = pages.unchecked_transaction().unwrap();
        for id in 0..1_000u32 {
            transaction
                .execute("INSERT INTO t (v) VALUES (?1)", [vec![id as u8; 512]])
                .unwrap();
        }
        transaction.commit().unwrap();
        pages
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        let descriptor = data_home.join("mixed-catalog.json");
        std::fs::write(
                &descriptor,
                r#"{"schema_version":1,"module_id":"mixed","entries":[
                    {"entry_id":"mixed/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"},
                    {"entry_id":"mixed/whole","class":"portable","mechanism":"whole-db","path":"whole.db","writer_interaction":"backup-api-live"},
                    {"entry_id":"mixed/tree","class":"portable","mechanism":"filetree","path":"tree"}
                ]}"#,
            )
            .unwrap();
        let (_, row) = capture_and_mark_published(
            &state,
            &json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "captureOnly": true,
            }),
        );
        // The cloud copy is taken from staging after the capture, which is
        // exactly what a publish uploads.
        let cloud_dir = data_home.join("cloud-objects");
        std::fs::create_dir_all(&cloud_dir).unwrap();
        for object in std::fs::read_dir(staging_dir_of(&state, &row)).unwrap() {
            let object = object.unwrap();
            if object.file_type().unwrap().is_file() {
                std::fs::copy(object.path(), cloud_dir.join(object.file_name())).unwrap();
            }
        }
        let cloud = Arc::new(DirectoryCloud {
            dir: cloud_dir,
            reads: Default::default(),
        });
        *state.verify_cloud_override.lock().unwrap() =
            Some(Arc::clone(&cloud) as Arc<dyn CloudObjectReader>);
        Self {
            data_home,
            state,
            row,
            cloud,
            _page_source: pages,
        }
    }

    /// The objects verification plans for one entry, read from staging.
    pub(crate) fn planned_objects(
        &self,
        entry_id: &str,
    ) -> Vec<engram_core::restore::VerifyObject> {
        let ks = Arc::new(self.state.enrollment().unwrap());
        let staging_root = self
            .state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging");
        let source = VerifySource {
            read_source: VerifyReadSource::Local,
            staging_dir: staging_dir_of(&self.state, &self.row),
            staging_root: staging_root.into(),
            cloud: None,
            keystore: Arc::clone(&ks),
            local_reads: Default::default(),
            cloud_reads: Default::default(),
        };
        let wire = source
            .read_wire_optional(&self.row.manifest_object_id)
            .unwrap()
            .unwrap();
        let staging_root = self
            .state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging");
        let staging_dir = staging_root.join(hex16(&self.row.pub_id));
        let mut fetch_piece = {
            let staging_root = staging_root.clone();
            let staging_dir = staging_dir.clone();
            move |object_id: [u8; 16]| -> Result<Option<Vec<u8>>, String> {
                let name = hex16(&object_id);
                match read_staged_file_optional(&staging_dir.join(&name)) {
                    Ok(Some(wire)) => return Ok(Some(wire)),
                    Ok(None) => {}
                    Err(problem) => return Err(problem),
                }
                if let Ok(dirs) = std::fs::read_dir(&staging_root) {
                    for dir in dirs.flatten() {
                        match read_staged_file_optional(&dir.path().join(&name)) {
                            Ok(Some(wire)) => return Ok(Some(wire)),
                            Ok(None) => {}
                            Err(problem) => return Err(problem),
                        }
                    }
                }
                Ok(None)
            }
        };
        let entries = decode_generation_manifest(&self.row, &ks, &wire, &mut fetch_piece).unwrap();
        let entry = entries
            .iter()
            .find(|entry| entry.entry_id == entry_id)
            .expect("entry in manifest");
        engram_core::restore::plan_entry_verification(entry, &source).objects
    }

    /// One page-db slab of the page-db entry.
    pub(crate) fn a_page_slab(&self) -> [u8; 16] {
        self.planned_objects("mixed/pages")
            .iter()
            .find(|object| matches!(object, engram_core::restore::VerifyObject::PageSlab { .. }))
            .expect("the page-db entry plans at least one slab")
            .object_id()
    }

    pub(crate) fn verify(&self, extra: serde_json::Value) -> serde_json::Value {
        let mut params = json!({ "generation": self.row.device_seq });
        for (key, value) in extra.as_object().unwrap() {
            params[key] = value.clone();
        }
        self.state.backup_verify(&params).unwrap()
    }
}

impl Drop for MixedGeneration {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.data_home);
    }
}

pub(crate) fn staging_dir_of(
    state: &EngramState,
    row: &engram_store::GenerationRow,
) -> std::path::PathBuf {
    state
        .keystore
        .as_ref()
        .unwrap()
        .data_dir()
        .join("staging")
        .join(hex16(&row.pub_id))
}

/// Flip one byte in the middle of a sealed object file.
pub(crate) fn corrupt_object_file(path: &std::path::Path) -> Vec<u8> {
    let original = std::fs::read(path).unwrap();
    let mut corrupted = original.clone();
    let middle = corrupted.len() / 2;
    corrupted[middle] ^= 0x01;
    std::fs::write(path, corrupted).unwrap();
    original
}

pub(crate) fn failure_entries(report: &serde_json::Value) -> Vec<String> {
    report["failures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|failure| failure["entry"].as_str().unwrap().to_string())
        .collect()
}

pub(crate) fn restore_test_entry(
    entry_id: &str,
    object_id: [u8; 16],
) -> engram_core::commit::Entry {
    engram_core::commit::Entry {
        entry_id: entry_id.to_string(),
        adapter_version: 1,
        class: 2,
        capture_stamp: 1,
        cursor_authority: 0,
        items: vec![engram_core::commit::Item {
            path: "payload".to_string(),
            kind: engram_core::commit::ItemKind::File,
            mode: 0o644,
            raw_len: 1,
            digest: [0; 32],
            data: vec![engram_core::commit::DataRef::Whole {
                obj: engram_core::commit::ObjRef {
                    object_id,
                    digest: [0; 32],
                    encoding_id: 1,
                    key_epoch: 0,
                    raw_len: 1,
                    wire_len: 1,
                    wire_b3: [0; 32],
                },
            }],
            symlink_target: String::new(),
        }],
    }
}

pub(crate) fn ceremony_test_dir_path(at_micros: u64) -> std::path::PathBuf {
    // Parallel test threads share a PID and can observe one clock tick.
    // The counter removes that race; entropy also avoids stale-path reuse.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let mut entropy = [0u8; 8];
    getrandom::getrandom(&mut entropy).expect("OS CSPRNG");
    std::env::temp_dir().join(format!(
        "engram-ceremony-test-{}-{}-{}-{}",
        std::process::id(),
        at_micros,
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        hex_bytes(&entropy),
    ))
}

pub(crate) fn ceremony_test_dir() -> std::path::PathBuf {
    let path = ceremony_test_dir_path(now_micros());
    std::fs::create_dir_all(&path).unwrap();
    path
}

pub(crate) fn ceremony_test_storage_descriptor(
    path: &std::path::Path,
) -> cortexkit_store_types::StorageDescriptor {
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

    StorageDescriptor {
        module_id: "engram-ceremony-test".into(),
        storage_namespace: "engram".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.join("store.db").to_string_lossy().into_owned(),
        },
    }
}

/// Wait until the store's writer lease is free to take, then drop that lease.
///
/// A restore's pin release runs on a detached thread that holds a `CloudTarget`
/// clone carrying store handles; the writer lease is held until that thread's
/// store drops. Use after dropping the fixture's own state and before removing
/// the directory on Windows. Panics after 45s if the lease is still held, or on
/// any lease error other than contention.
pub(crate) fn wait_for_store_closed(store_dir: &std::path::Path) {
    wait_for_lease(&ceremony_test_storage_descriptor(store_dir));
}

/// [`wait_for_store_closed`] for a store under another descriptor.
pub(crate) fn wait_for_lease(descriptor: &cortexkit_store_types::StorageDescriptor) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
    loop {
        match cortexkit_store::acquire_store_lease(descriptor) {
            Ok(lease) => {
                drop(lease);
                return;
            }
            Err(cortexkit_store::StoreError::Lease(cortexkit_store::LeaseError::Held {
                ..
            })) => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the writer lease of {descriptor:?} is still held"
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(error) => panic!("the writer lease of {descriptor:?} failed: {error:?}"),
        }
    }
}

/// Opens a test store and keystore under one isolated fixture directory.
pub(crate) fn ceremony_test_state() -> (std::path::PathBuf, EngramState) {
    ceremony_test_state_at(ceremony_test_dir())
}

pub(crate) fn ceremony_test_state_at(
    path: std::path::PathBuf,
) -> (std::path::PathBuf, EngramState) {
    std::fs::create_dir_all(&path).unwrap();
    let descriptor = ceremony_test_storage_descriptor(&path);
    // A program that another test starts at this moment holds a copy of the lease's
    // file until it runs, also after the computer of this test has stopped.
    let mut tries = 0;
    let store = loop {
        match engram_store::EngramStore::open(&descriptor) {
            Err(engram_store::EngramStoreError::Store(cortexkit_store::StoreError::Lease(
                cortexkit_lease::LeaseError::Held { .. },
            ))) if tries < 50 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            opened => break opened.unwrap(),
        }
    };
    let keystore = keystore::KeystoreFile::new(&path);
    let connection_file_path = path.join("subc-conn.json");
    (
        path,
        EngramState {
            operator: Default::default(),
            confirmed_restore: Default::default(),
            restore_preview: Default::default(),
            settings: Arc::new(settings::Current::for_test(config::EngramConfig::default())),
            signals: Default::default(),
            store: Some(store),
            keystore: Some(keystore),
            connection_file_path,
            repo_roots_override: std::sync::Mutex::new(Some(Ok(Vec::new()))),
            run_slot: Default::default(),
            active_run: Default::default(),
            backup_jobs: Default::default(),
            backup_request_keys: Default::default(),
            unrecovered_restore_runs: Default::default(),
            restore_recovery_failures: Default::default(),
            restore_cleanup_pending: Default::default(),
            restore_recovery_ambiguities: Default::default(),
            run_acquisitions: Default::default(),
            capture_environment_derivations: Default::default(),
            verify_cloud_override: Default::default(),
            health_cache: Default::default(),
            backup_usage_cache: Default::default(),
            backup_activity: Default::default(),
            backup_browse_cache: Default::default(),
            process_started_at: tokio::time::Instant::now(),
            backup_setup: Default::default(),
            backup_join_incoming: Default::default(),
            membership: Default::default(),
            key_change: Default::default(),
            account_removal: Default::default(),
            key_refresh: Default::default(),
            replacement: Default::default(),
            capture_failure_gate: Default::default(),
            in_flight_ops: Default::default(),
            session_lane: Default::default(),
            session_handoff_fence: Default::default(),
            session_progress_health: Default::default(),
            session_background: Default::default(),
            fragment_deletions: Default::default(),
            session_door_stale_head: Default::default(),
            hub_cuts: Default::default(),
            archive_tickets: Default::default(),
            session_routes: Default::default(),
            management_routes: Default::default(),
            request_budget: Default::default(),
            offsets_watches: Default::default(),
            session_door_metrics: Default::default(),
            repo_listing_cache: Default::default(),
            journal_summaries: Default::default(),
            repo_piece_decode_count: Default::default(),
            consecutive_stale_dedup_self_heals: Default::default(),
            unreadable_waiting_backups: Default::default(),
            upload_outage: Default::default(),
            readiness_refusal: Default::default(),
            store_failure: None,
            store_path: None,
            store_check_damage: Default::default(),
            store_open_started_at: None,
            catalog_write_error: None,
            retired_cache_warnings: Default::default(),
        },
    )
}

/// Releases the process-cached device-lease entries whose release targets hold
/// clones of `state`'s store.
///
/// A `CloudTarget` built by `EngramState` carries store clones for its usage
/// observer and sync cleanup, and the device-lease registry keeps each target's
/// `release_target` after the `EngramState` is dropped. Until those entries are
/// forgotten, the store's SQLite connection and `.lease` file stay open, which
/// Windows refuses to delete from a directory being removed.
pub(crate) fn release_store_device_leases(state: &EngramState) {
    if let Some(ks) = state.enrollment() {
        crate::session::device_lease::forget_account(ks.account_id, ks.device_pseudonym);
    }
}

/// Releases cached store holders, drops `state`, and removes its data directory.
///
/// Callers must also drop their own local store, connection, target, and lease
/// driver handles before calling this; those locals live until the end of their
/// scope rather than when `state` is dropped.
pub(crate) fn close_state_and_remove_dir(
    state: impl std::borrow::Borrow<EngramState>,
    path: &std::path::Path,
) {
    release_store_device_leases(state.borrow());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// Dropping the receiver wakes the watch, but only yielding lets it release
/// the database on a single-threaded runtime. Windows needs that before unlink.
pub(crate) async fn close_watched_route(
    state: std::sync::Arc<EngramState>,
    route: impl Sized,
    path: &std::path::Path,
) {
    drop(route);
    // The overview also starts discovery independently of its response channel.
    state.backup_setup.stop();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while std::sync::Arc::strong_count(&state) != 1 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("watch did not release its state after the receiver closed");
    close_state_and_remove_dir(state, path);
}

/// Copy fixture data into a new owner-only file rather than inheriting permissions.
pub(crate) fn copy_private_fixture_file(source: &std::path::Path, dest: &std::path::Path) {
    let mut source = std::fs::File::open(source).unwrap();
    let mut dest = engram_core::private_fs::open_options()
        .create_new(true)
        .open(dest)
        .unwrap();
    std::io::copy(&mut source, &mut dest).unwrap();
}

#[cfg(any(unix, windows))]
#[test]
fn fixture_file_copy_creates_a_private_destination() {
    let root = cortexkit_test_support::ScratchDir::new("engram-private-fixture-copy");
    let source = root.path().join("source");
    let dest = root.path().join("copy");
    std::fs::write(&source, b"fixture data").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(windows)]
    cortexkit_lease::test_support::grant_everyone(root.path());

    copy_private_fixture_file(&source, &dest);

    assert_eq!(std::fs::read(&dest).unwrap(), b"fixture data");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(dest.metadata().unwrap().permissions().mode() & 0o077, 0);
    }
    #[cfg(windows)]
    engram_core::private_fs::verify_private(&dest).unwrap();
}

/// Writes a consistent SQLite snapshot of `source` into a new file at `dest`,
/// replacing any previous file there, and closes it before returning.
///
/// `VACUUM INTO` reads committed pages through SQLite instead of copying a
/// database file while it is live, and never reads raw pages through a locked
/// file handle.
pub(crate) fn snapshot_sqlite_db(source: &std::path::Path, dest: &std::path::Path) {
    let _ = std::fs::remove_file(dest);
    rusqlite::Connection::open(source)
        .unwrap()
        .execute("VACUUM INTO ?1", [dest.to_str().unwrap()])
        .unwrap();
}

pub(crate) fn production_startup_result_blocking(
    descriptor: &cortexkit_store_types::StorageDescriptor,
) -> Result<(), ModuleError> {
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(production_startup_result(descriptor))
}

pub(crate) fn drive_production_startup_blocking(
    descriptor: &cortexkit_store_types::StorageDescriptor,
) {
    production_startup_result_blocking(descriptor).unwrap();
}

pub(crate) fn staged_manifest_commit(
    state: &EngramState,
    generation: &engram_store::GenerationRow,
) -> engram_core::commit::SignedCommit {
    let ks = state.enrollment().unwrap();
    let manifest_wire = std::fs::read(
        state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("staging")
            .join(hex16(&generation.pub_id))
            .join(hex16(&generation.manifest_object_id)),
    )
    .unwrap();
    let manifest_context = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: generation.manifest_object_id,
        object_type: engram_core::envelope::ObjectType::Manifest,
        key_epoch: generation.key_epoch,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
    let plaintext = engram_core::envelope::open(&bmk, &manifest_context, &manifest_wire).unwrap();
    let own_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let mut roster_keys = vec![own_key.verifying_key()];
    roster_keys.extend(
        ks.roster_devices
            .iter()
            .filter_map(|(key, _)| ed25519_dalek::VerifyingKey::from_bytes(key).ok()),
    );
    let expected = engram_core::commit::CommitRef {
        object_id: generation.manifest_object_id,
        commit_hash: generation.commit_hash,
        key_epoch: generation.key_epoch,
        encoding_id: engram_core::envelope::Encoding::Zstd as u8,
    };
    let authenticated = engram_core::commit::verify_manifest_root_object(
        generation.manifest_object_id,
        &plaintext,
        &expected,
        None,
        &roster_keys,
    )
    .expect("staged manifest must verify");
    let commit = authenticated.commit().clone();
    let verifying_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed).verifying_key();
    assert!(
        commit.verify(&verifying_key),
        "manifest signature must verify"
    );
    assert_eq!(
        commit.commit_hash(),
        generation.commit_hash,
        "staged manifest must be the generation ledger commit"
    );
    commit
}

pub(crate) fn enroll_local_only(state: &EngramState) {
    let enrolled = state.enroll(&json!({"localOnly": true})).unwrap();
    assert_eq!(enrolled["complete"], true);
}

/// Record this state's enrollment as a cloud enrollment, as the cloud's first
/// worker token would. Only a cloud enrollment reaches the cloud address, so a
/// test that models a cloud-backed computer on top of a local-only test
/// enrollment calls this.
pub(crate) fn mark_cloud_enrollment(state: &EngramState) {
    let ks = state.enrollment().unwrap();
    state
        .keystore
        .as_ref()
        .unwrap()
        .mark_cloud_account(ks.account_id)
        .unwrap();
}

/// Supply a live device bind and its local Active mirror for door-only tests.
pub(crate) fn activate_session_lease(state: &EngramState, session_ref: [u8; 16]) {
    let ks = state.enrollment().unwrap();
    session::device_lease::bind_fixture(
        &cloud::CloudTarget::new(
            "http://offline-session-fixture".into(),
            "fixture".into(),
            None,
        ),
        ks.account_id,
        ks.device_pseudonym,
        session_ref,
    );
    state
        .store
        .as_ref()
        .unwrap()
        .put_lease_state(&engram_store::LeaseRow {
            session_ref,
            state: engram_store::LeaseState::Active,
            pub_ok: engram_store::LeasePubOk::Ok,
            classification_term: Some(1),
            classification_token_hash: Some([0; 32]),
            classification_cloud_durable: Some(false),
            last_token_hash: None,
            acquire_id: None,
            ack_through_seq: 0,
            renewal_deadline_unix_ms: Some(session_wall_now_ms() + 60_000),
        })
        .unwrap();
}

/// Let this computer go on with conversations of `device`, which stays listed in
/// the account. Without it, only a person can take them over here.
pub(crate) fn goes_on_for(state: &EngramState, device: [u8; 16]) {
    let store = state.store.as_ref().unwrap();
    store
        .record_lost_computers([device], session_wall_now_ms())
        .unwrap();
}

pub(crate) fn door_admit(
    state: &EngramState,
    session_ref: [u8; 16],
    from: u64,
    bytes: &[u8],
) -> Result<serde_json::Value, serde_json::Value> {
    session_door::execute(
        state,
        "reserved:mc",
        "session.admit",
        &json!({"sessionRef": hex16(&session_ref), "fromOffset": from, "bytes": hex_bytes(bytes)}),
    )
}

pub(crate) fn cut_item(session_ref: [u8; 16], bytes: &[u8]) -> engram_core::cut::CutItem {
    use sha2::Digest;
    engram_core::cut::CutItem {
        session_ref,
        stream: "reserved:mc".into(),
        end_offset: bytes.len() as u64,
        digest: sha2::Sha256::digest(bytes).into(),
    }
}

fn seed_legacy_cut(state: &EngramState, cut_id: [u8; 16], session_ref: [u8; 16]) {
    let outcome = state
        .store
        .as_ref()
        .unwrap()
        .seal_session_cut(
            cut_id,
            &[cut_item(session_ref, b"abc")],
            state.enrollment().unwrap().device_pseudonym,
        )
        .unwrap();
    assert!(
        matches!(outcome, engram_store::CutOutcome::Row(row) if row.state == engram_store::CutState::Pending)
    );
}

/// Leaves both sessions refusing admits. Session 1 belongs to a published
/// cut that was handed to another device: its `session_handed_off` row (the
/// latch) refuses admits with container_handed_off, and the cut row carries
/// legacy cloud coordination. Session 2 has a pending cut, which refuses
/// admits with cut_pending_handoff. The read cache also gets one cached object
/// for the account.
pub(crate) fn build_session_door_state(state: &EngramState) -> std::path::PathBuf {
    for session in [[1; 16], [2; 16]] {
        activate_session_lease(state, session);
        door_admit(state, session, 0, b"abc").unwrap();
    }
    seed_legacy_cut(state, [9; 16], [1; 16]);
    let store = state.store.as_ref().unwrap();
    store
        .resolve_session_cut([9; 16], engram_store::CutState::Published, None)
        .unwrap();
    store.start_cut_handoff([9; 16]).unwrap();
    seed_legacy_cut(state, [7; 16], [2; 16]);
    assert_eq!(
        door_admit(state, [1; 16], 3, b"d").unwrap_err()["error"],
        "container_handed_off"
    );
    assert_eq!(
        door_admit(state, [2; 16], 3, b"d").unwrap_err()["error"],
        "cut_pending_handoff"
    );
    let ks = state.enrollment().unwrap();
    session_door::read_cache(state, &ks, [1; 16])
        .unwrap()
        .put([5; 16], b"previous account ciphertext")
        .unwrap();
    let cache_dir = session_door::read_cache_dir(&state.keystore.as_ref().unwrap().data_dir());
    assert_eq!(std::fs::read_dir(&cache_dir).unwrap().count(), 1);
    cache_dir
}

pub(crate) fn cache_files(cache_dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    match std::fs::read_dir(cache_dir) {
        Ok(entries) => entries.map(|entry| entry.unwrap().path()).collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!("reading the read-cache directory: {error}"),
    }
}

pub(crate) fn make_staged_generation_stale(
    path: &std::path::Path,
    state: &EngramState,
    ks: &keystore::Keystore,
    generation: &engram_store::GenerationRow,
) -> engram_core::staging::Journal {
    let published = state
        .store
        .as_ref()
        .unwrap()
        .newest_published_generation()
        .unwrap()
        .unwrap();
    let bmk = ks.bmk_for_epoch(generation.key_epoch).unwrap();
    let staging = engram_core::staging::Staging {
        bmk: &bmk,
        chunker_bmk_epoch0: &bmk,
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        key_epoch: generation.key_epoch,
        dir: path.join("staging").join(hex16(&generation.pub_id)),
    };
    let mut journal = staging.resume().unwrap();
    let mut mismatched_object_id = published.manifest_object_id;
    mismatched_object_id[0] ^= 0xff;
    journal
        .publication
        .as_mut()
        .expect("captured generation must have a publication plan")
        .expected_head = Some(engram_core::staging::StagedCommitRef {
        object_id: mismatched_object_id,
        commit_hash: published.commit_hash,
        key_epoch: published.key_epoch,
        encoding_id: 1,
    });
    let published_head = engram_store::PublicationHead {
        device_seq: published.device_seq,
        object_id: published.manifest_object_id,
        commit_hash: published.commit_hash,
        key_epoch: published.key_epoch,
        encoding_id: 1,
    };
    assert!(EngramState::generation_is_stale(
        Some(&journal),
        Some(&published_head)
    ));
    // The staging engine's id minter cannot return an error. The run
    // has already drawn from the same source, so a failure here means
    // the OS lost its CSPRNG mid-run, and the resulting panic is answered
    // as an internal_error by the management dispatcher.
    let mut mint = || {
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).expect("OS CSPRNG");
        id
    };
    staging.write_journal(&journal, &mut mint, &[]).unwrap();
    journal
}

pub(crate) fn staged_successor_after_published_head() -> (
    std::path::PathBuf,
    EngramState,
    keystore::Keystore,
    engram_store::GenerationRow,
) {
    let (path, state, source, descriptor) = backup_test_fixture();
    let ks = state.enrollment().unwrap();
    let capture = json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "captureOnly": true,
    });

    state.backup_run_management(&capture).unwrap();
    let store = state.store.as_ref().unwrap();
    let published = store.unpublished_generation(None).unwrap().unwrap();
    store
        .complete_publication(
            published.device_seq,
            published.staged_bytes,
            published.entry_count,
            1,
            [0xA1; 16],
        )
        .unwrap();

    state.backup_run_management(&capture).unwrap();
    let successor = store.unpublished_generation(None).unwrap().unwrap();
    (path, state, ks, successor)
}

pub(crate) fn publish_status_generation(
    state: &EngramState,
    capture: &serde_json::Value,
) -> engram_store::GenerationRow {
    state
        .backup_run_management(capture)
        .expect("capture status fixture");
    let store = state.store.as_ref().unwrap();
    let generation = store
        .unpublished_generation(None)
        .unwrap()
        .expect("captured generation");
    store
        .complete_publication(
            generation.device_seq,
            generation.staged_bytes,
            generation.entry_count,
            1,
            [0xB1; 16],
        )
        .unwrap();
    store
        .generation(Some(generation.device_seq))
        .unwrap()
        .expect("published generation row")
}

pub(crate) static SESSION_FIX_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) type SessionFixFixture = (
    engram_worker_harness::WorkerHarness,
    std::path::PathBuf,
    EngramState,
    cloud::CloudTarget,
    serde_json::Value,
);

pub(crate) fn session_fix_worker(marker: [u8; 16]) -> Option<SessionFixFixture> {
    session_fix_worker_with_bindings(marker, Default::default())
}

pub(crate) fn session_fix_worker_with_bindings(
    marker: [u8; 16],
    bindings: engram_worker_harness::HarnessBindings,
) -> Option<SessionFixFixture> {
    session_worker_fixture(marker, bindings)
}

pub(crate) fn session_v3_worker(marker: [u8; 16]) -> Option<SessionFixFixture> {
    session_worker_fixture(marker, Default::default())
}

pub(crate) fn session_worker_fixture(
    marker: [u8; 16],
    bindings: engram_worker_harness::HarnessBindings,
) -> Option<SessionFixFixture> {
    session_worker_fixture_with_quota(marker, bindings, 1_000_000_000)
}

pub(crate) fn session_worker_fixture_with_quota(
    marker: [u8; 16],
    bindings: engram_worker_harness::HarnessBindings,
    quota: u64,
) -> Option<SessionFixFixture> {
    session_worker_fixture_at(marker, bindings, quota, ceremony_test_dir)
}

/// A real-Worker fixture whose data home holds only what the test puts there,
/// so a full capture finds the test's modules and nothing else. Returns the
/// data home; the daemon's own directory is `engram` inside it.
pub(crate) fn fleet_worker_fixture(marker: [u8; 16]) -> Option<UploadRetryFixture> {
    fleet_worker_fixture_with_bindings(marker, Default::default())
}

pub(crate) fn fleet_worker_fixture_with_bindings(
    marker: [u8; 16],
    bindings: engram_worker_harness::HarnessBindings,
) -> Option<UploadRetryFixture> {
    let (worker, path, state, _target, params) =
        session_worker_fixture_at(marker, bindings, 1_000_000_000, || {
            ceremony_test_dir().join("engram")
        })?;
    state.settings.test_cloud_url(&worker.base_url());
    Some((worker, path.parent().unwrap().into(), state, params))
}

thread_local! {
    /// The recovery code of the account that the last Worker fixture made.
    pub(crate) static WORKER_FIXTURE_RECOVERY_CODE: std::cell::RefCell<String> =
        const { std::cell::RefCell::new(String::new()) };
}

/// What the account service answers about this account's credit from now on.
pub(crate) fn set_ledger_credit(
    client: &engram_worker_harness::WorkerClient,
    account: [u8; 16],
    credit: serde_json::Value,
) {
    let reply = client
        .post_v2(
            account,
            "test-usage",
            &json!({"op":"stub","path":"/__stub/rules",
                "body":{"account":engram_core::ulid::encode(account),"credit":credit}}),
            engram_worker_harness::V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
}

fn session_worker_fixture_at(
    marker: [u8; 16],
    bindings: engram_worker_harness::HarnessBindings,
    quota: u64,
    data_dir: impl FnOnce() -> PathBuf,
) -> Option<SessionFixFixture> {
    use engram_worker_harness::{runtime_availability, RuntimeAvailability, WorkerHarness};
    let runtime = match runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason) => {
            assert!(
                    !engram_worker_harness::worker_runtime_required(),
                    "real Worker runtime is required: {reason}; install it with `npm ci --prefix engram-worker --ignore-scripts`, or set `ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=1` to explicitly allow this test to skip"
                );
            eprintln!("SKIP session fix Worker: {reason}");
            return None;
        }
    };
    let worker = WorkerHarness::start_with_bindings(runtime, &[], bindings).unwrap();
    let client = worker.client_for_account(marker).unwrap();
    if bindings.credit {
        set_ledger_credit(
            &client,
            marker,
            json!({"mode":"prepaid","state":"ok","since_ms":null,"delete_after_ms":null,"version":1}),
        );
    }
    let jwt = client.account_jwt().to_owned();
    let (path, state) = ceremony_test_state_at(data_dir());
    let enrolled = state
        .enroll_legacy(&json!({"accountJwt": jwt, "quotaBytes": quota}))
        .unwrap();
    state
        .recovery_confirm(&json!({"recoveryCode": enrolled["recoveryCode"]}))
        .unwrap();
    WORKER_FIXTURE_RECOVERY_CODE.set(enrolled["recoveryCode"].as_str().unwrap().into());
    let ks = state.enrollment().unwrap();
    let target = cloud::CloudTarget::new(worker.base_url(), jwt.clone(), None);
    // Backup uploads skip bootstrap once genesis is on the Worker, so seed the
    // recovery copy before appending the record that names it.
    target
        .put_wrapper(&ks.wrapper_locator, &ks.wrapper_wire)
        .unwrap();
    cloud::publish_genesis_blocking(
        &target,
        ks.account_id,
        ks.device_seed,
        ks.genesis_wire.clone(),
        quota,
    )
    .unwrap();
    let params =
        json!({"sessionRef": hex16(&marker), "workerUrl": worker.base_url(), "accountJwt": jwt});
    state.session_register(&params).unwrap();
    Some((worker, path, state, target, params))
}

pub(crate) type UploadRetryFixture = (
    engram_worker_harness::WorkerHarness,
    std::path::PathBuf,
    EngramState,
    serde_json::Value,
);

pub(crate) fn upload_retry_fixture(marker: [u8; 16]) -> Option<UploadRetryFixture> {
    let (worker, path, state, _target, mut params) = session_v3_worker(marker)?;
    let source = path.join("upload-source");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/data.bin"), vec![0x5a; 96_000]).unwrap();
    let descriptor = path.join("upload-catalog.json");
    std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
    params["descriptorPath"] = json!(descriptor);
    params["sourceRoot"] = json!(source);
    Some((worker, path, state, params))
}

/// Seeds the local Worker when the enrollment fixture created only local state.
pub(crate) fn publish_test_genesis(
    state: &EngramState,
    worker: &engram_worker_harness::WorkerHarness,
    jwt: &str,
    quota: u64,
) {
    let ks = state.enrollment().unwrap();
    let target = crate::cloud::CloudTarget::new(worker.base_url(), jwt.to_owned(), None);
    target
        .put_wrapper(&ks.wrapper_locator, &ks.wrapper_wire)
        .unwrap();
    crate::cloud::publish_genesis_blocking(
        &target,
        ks.account_id,
        ks.device_seed,
        ks.genesis_wire.clone(),
        quota,
    )
    .unwrap();
}

/// Joins another computer, called `name`, to the account of `first` and backs it
/// up once. Returns its folder and its ID.
pub(crate) fn join_with_a_backup(
    first: &EngramState,
    worker: &engram_worker_harness::WorkerHarness,
    source: &serde_json::Value,
    name: &'static str,
) -> (std::path::PathBuf, String) {
    use enrollment::device_name::TEST_NAME;
    struct Reset(Option<&'static str>);
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_NAME.set(self.0);
        }
    }
    let (path, joining) = ceremony_test_state();
    let account = first.enrollment().unwrap().account_id;
    let url = worker.base_url();
    let request = joining
        .enroll_request(&json!({"accountId": hex16(&account)}))
        .unwrap();
    let challenge = first
        .enroll_challenge(&json!({"requestBlob": request["requestBlob"]}))
        .unwrap();
    let approval = first
        .enroll_approve(&json!({
            "confirm": true, "challengeId": challenge["challengeId"], "workerUrl": url,
        }))
        .unwrap();
    let _reset = Reset(TEST_NAME.replace(Some(name)));
    let complete = joining
        .enroll_complete(&json!({
            "challengeBlob": challenge["challengeBlob"],
            "approveBlob": approval["approveBlob"], "workerUrl": url,
        }))
        .unwrap();
    let mut capture = source.clone();
    capture.as_object_mut().unwrap().remove("accountJwt");
    assert_eq!(
        joining.backup_run_management(&capture).unwrap()["published"],
        true
    );
    let id = complete["devicePseudonym"].as_str().unwrap().to_owned();
    (path, id)
}

pub(crate) fn v3_verification_after_expiry(foreign_holder: bool) {
    use session::lease_driver::{CloudLeaseTransport, LeaseTransport};
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(None));
            TAKEOVER_VERIFY_BEFORE_IMPORT.with(|hook| hook.borrow_mut().take());
        }
    }
    let _reset = Reset;
    let _kdf = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let session = [if foreign_holder { 0xda } else { 0xdb }; 16];
    let Some((worker, path, state, target, params)) = session_v3_worker(session) else {
        return;
    };
    session_fix_acquire(&state, &target, session);
    session_fix_pub(&state, session, engram_store::LeasePubOk::Ok);
    door_admit(&state, session, 0, b"aa").unwrap();
    let peer = foreign_holder.then(|| fold_scale_worker::second_device(&worker, &state));
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    state
        .drive_session_writer_once(&target, &ks, session, false)
        .unwrap();
    let mut row = store.get_lease_state(session).unwrap().unwrap();
    let old_term = row.classification_term.unwrap();
    row.state = engram_store::LeaseState::TakeoverVerify;
    store.put_lease_state(&row).unwrap();
    let union = store.session_protected_union(session).unwrap();
    let uploaded = store.writer_uploaded_through(session).unwrap();
    let runtime = target.session_runtime(ks.account_id).unwrap();
    let future = target.session_status(ks.account_id, session).unwrap()["expiryDoMs"]
        .as_u64()
        .unwrap();
    let jwt = params["accountJwt"].as_str().unwrap().to_owned();
    let url = target.base_url.clone();
    let calls = std::rc::Rc::new(std::cell::Cell::new(0));
    let observed = calls.clone();
    TAKEOVER_VERIFY_BEFORE_IMPORT.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            observed.set(observed.get() + 1);
            assert_eq!(
                observed.get(),
                1,
                "verified history must not be walked again"
            );
            cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(Some(future)));
            runtime.lock().unwrap().expire_for_test();
            if let Some(peer) = &peer {
                let other = cloud::CloudTarget::new(url.clone(), jwt.clone(), None);
                other.ensure_worker_token(peer).unwrap();
                let mut transport = CloudLeaseTransport {
                    target: other,
                    account_id: peer.account_id,
                    session_ref: session,
                    holder: peer.device_pseudonym,
                };
                transport.acquire(session, [7; 16], false).unwrap();
            }
        }));
    });
    let result = state.complete_takeover_verify(&target, &ks, session);
    assert_eq!(calls.get(), 1);
    assert_eq!(store.session_wal_watermark(session).unwrap(), 1);
    if foreign_holder {
        assert_eq!(result.unwrap_err().0, "takeover_verification_failed");
        assert_eq!(store.session_protected_union(session).unwrap(), union);
        assert_eq!(store.writer_uploaded_through(session).unwrap(), uploaded);
        assert!(door_admit(&state, session, 2, b"bb").is_err());
        assert_eq!(store.session_wal_watermark(session).unwrap(), 1);
    } else {
        result.unwrap();
        let renewed = store.get_lease_state(session).unwrap().unwrap();
        assert_eq!(renewed.state, engram_store::LeaseState::Active);
        assert!(renewed.classification_term.unwrap() > old_term);
        assert_eq!(
            door_admit(&state, session, 2, b"bb").unwrap()["durableOffset"],
            4
        );
    }
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

pub(crate) struct F1PendingCas {
    pub(crate) fixture: SessionFixFixture,
    pub(crate) proxy: engram_worker_harness::proxy::RecordingProxy,
    pub(crate) request: engram_core::cloud::session_gateway::TokenCasRequest,
}

pub(crate) fn f1_pending_cas(session: [u8; 16]) -> Option<F1PendingCas> {
    let (worker, path, state, _target, mut params) = session_v3_worker(session)?;
    let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
    params["workerUrl"] = json!(proxy.url());
    let target = cloud::CloudTarget::new(
        proxy.url(),
        params["accountJwt"].as_str().unwrap().into(),
        None,
    );
    let ks = state.enrollment().unwrap();
    target.ensure_worker_token(&ks).unwrap();
    assert_eq!(
        session_door::require_writable_lease(&state, session, Some(target.clone())).unwrap_err()
            ["error"],
        "lease_acquiring"
    );
    let store = state.store.as_ref().unwrap();
    store.append_session_wal(session, b"hello").unwrap();
    session::lease_driver::TOKEN_CAS_TEST_HOOK.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(|| {
            panic!("interrupt after token upload before CAS")
        }))
    });
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || state.drive_session_writer_once(&target, &ks, session, false)
    ))
    .is_err());
    let encoded = store.session_cas_intent_v3(session).unwrap().unwrap();
    let request = engram_core::cloud::session_gateway::TokenCasRequest::decode(&encoded).unwrap();
    assert!(store
        .session_upload_receipts_v3(session)
        .unwrap()
        .iter()
        .any(|proof| proof.object_id.0 == request.new_blob.object_id));
    Some(F1PendingCas {
        fixture: (worker, path, state, target, params),
        proxy,
        request,
    })
}

pub(crate) fn f1_token_collision_remints(deleting: bool) {
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let session = [if deleting { 0xe8 } else { 0xe7 }; 16];
    let Some((worker, _path, state, _target, params)) = session_v3_worker(session) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    let proxy = engram_worker_harness::proxy::RecordingProxy::start(worker.base_url()).unwrap();
    let target = cloud::CloudTarget::new(
        proxy.url(),
        params["accountJwt"].as_str().unwrap().into(),
        None,
    );
    target.ensure_worker_token(&ks).unwrap();
    assert_eq!(
        session_door::require_writable_lease(&state, session, Some(target.clone())).unwrap_err()
            ["error"],
        "lease_acquiring"
    );
    let store = state.store.as_ref().unwrap();
    store.append_session_wal(session, b"hello").unwrap();
    let refused_id = std::sync::Arc::new(std::sync::Mutex::new(None));
    let observed = refused_id.clone();
    let client = worker.client_for_account(ks.account_id).unwrap();
    let mut injected = false;
    proxy.set_fault(Some(Box::new(move |request| {
            if let Some(body)=request.json_body.as_ref().filter(|body|body["operation"]=="v3.session_claim_batch") {
                for value in body["claims"].as_array().unwrap() {
                    let claim:engram_core::client_ops::PublishClaim=serde_json::from_value(value.clone()).unwrap();
                    if claim.object_type==engram_core::envelope::ObjectType::Token as u8 && observed.lock().unwrap().is_none() {
                        *observed.lock().unwrap()=Some(claim.object_id);
                    }
                }
            }
            let object=*observed.lock().unwrap();
            if let Some(object)=object {
                let token_put=request.method=="PUT" && request.path.ends_with(&hex16(&object));
                let token_claim=request.json_body.as_ref().is_some_and(|body|body["operation"]=="v3.session_claim_batch");
                if !injected && ((deleting && token_claim) || (!deleting && token_put)) {
                    injected=true;
                    // The deletion gate refuses a claim; a conflicting R2 object
                    // refuses the following PUT. Neither may reuse the token id.
                    let data=if deleting {json!({"action":"deleted","id":object,"deleted_at":0,"state":0})}
                        else {json!({"action":"object","key":format!("{}/{}",hex16(&ks.account_id),hex16(&object)),"bytes":[1,2,3]})};
                    let reply=client.post_v2(ks.account_id,"test-v3",&json!({"operation":"sweep_fixture","data":data}),engram_worker_harness::V2Credential::AccountJwt).unwrap();
                    assert_eq!(reply.status,200,"{}",reply.text());
                }
            }
            None
        })));
    proxy.take_requests();
    let refused = state
        .drive_session_writer_once(&target, &ks, session, false)
        .err()
        .expect("the token upload must be refused");
    assert!(
        refused.1.contains(if deleting {
            "ObjectBeingDeleted"
        } else {
            "ObjectExists"
        }),
        "{refused:?}"
    );
    let object = refused_id.lock().unwrap().unwrap();
    assert!(
        store.session_cas_intent_v3(session).unwrap().is_none(),
        "refused token must not remain replayable"
    );
    assert!(store
        .session_upload_receipts_v3(session)
        .unwrap()
        .iter()
        .all(|proof| proof.object_id.0 != object));
    let refused_requests = proxy.take_requests();
    let slab = refused_requests
        .iter()
        .filter_map(|r| r.json_body.as_ref())
        .filter(|body| body["operation"] == "v3.session_claim_batch")
        .flat_map(|body| body["claims"].as_array().unwrap())
        .map(|value| {
            serde_json::from_value::<engram_core::client_ops::PublishClaim>(value.clone()).unwrap()
        })
        .find(|claim| claim.object_type == engram_core::envelope::ObjectType::Slab as u8)
        .unwrap()
        .object_id;
    if !deleting {
        assert!(
            refused_requests
                .iter()
                .any(|r| r.method == "PUT" && r.path.ends_with(&hex16(&object))),
            "the real R2 PUT must refuse the conflicting object"
        );
    }
    proxy.set_fault(None);
    let retry_at = store
        .writer_schedule(session)
        .unwrap()
        .map_or(0, |schedule| schedule.0);
    let wait = retry_at.saturating_sub(session_wall_now_ms());
    assert!(wait < 2_000);
    std::thread::sleep(std::time::Duration::from_millis(wait + 1));
    state
        .drive_session_writer_once(&target, &ks, session, false)
        .unwrap();
    let (_, current) = session::device_lease::read(&target, ks.account_id, session).unwrap();
    let current = current.unwrap();
    assert_eq!(current.head.seq, 1);
    assert_ne!(current.head.token_object_id.unwrap().0, object);
    let retried = proxy.take_requests();
    assert!(
        !retried
            .iter()
            .any(|r| r.method == "PUT" && r.path.ends_with(&hex16(&object))),
        "the refused id must never be retried"
    );
    let (_, token) = read_current_session_token(&target, &ks, session, ObjectReadCaller::Other)
        .unwrap()
        .unwrap();
    if deleting {
        // The whole claim was refused; it conferred no grant for the slab.
        assert_ne!(token.body.tails[0].object_id, slab);
    } else {
        assert_eq!(token.body.tails[0].object_id, slab);
        assert!(!retried
            .iter()
            .any(|r| r.method == "PUT" && r.path.ends_with(&hex16(&slab))));
    }
    assert_eq!(store.session_wal_watermark(session).unwrap(), 1);
}

pub(crate) fn session_fix_acquire(
    state: &EngramState,
    target: &cloud::CloudTarget,
    session_ref: [u8; 16],
) {
    let ks = state.enrollment().unwrap();
    target.ensure_worker_token(&ks).unwrap();
    let transport = session::lease_driver::CloudLeaseTransport {
        target: target.clone(),
        account_id: ks.account_id,
        session_ref,
        holder: ks.device_pseudonym,
    };
    let store = state.store.as_ref().unwrap();
    let mut driver =
        session::lease_driver::LeaseDriver::load(store, session_ref, transport).unwrap();
    driver.acquire(false).unwrap();
    state
        .complete_takeover_verify(target, &ks, session_ref)
        .unwrap();
    session_fix_pub(state, session_ref, engram_store::LeasePubOk::QuotaBlocked);
}

pub(crate) fn session_fix_pub(
    state: &EngramState,
    session_ref: [u8; 16],
    value: engram_store::LeasePubOk,
) {
    let store = state.store.as_ref().unwrap();
    let mut row = store.get_lease_state(session_ref).unwrap().unwrap();
    row.pub_ok = value;
    store.put_lease_state(&row).unwrap();
}

pub(crate) fn seed_speculative_fold_union(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
) -> engram_store::SessionProtectedUnionRow {
    let plan = store
        .pending_writer_fold_plan(session_ref)
        .unwrap()
        .unwrap();
    let journal = read_fold_journal(store, session_ref).unwrap();
    let publication = journal
        .publications
        .iter()
        .find(|publication| publication.plan == plan)
        .unwrap();
    let request = engram_core::cloud::session_gateway::TokenCasRequest::decode_with_optional_ack(
        &publication.cas_payload,
    )
    .unwrap();
    // Older writers persisted this binding before CAS. Seed that on-disk
    // state explicitly so the takeover repair remains covered after writers
    // stop publishing speculative unions to the attestation table.
    store
        .put_session_protected_union(
            session_ref,
            request.new_blob.object_id,
            plan.token_seq,
            &request.protected_union,
        )
        .unwrap();
    store.session_protected_union(session_ref).unwrap().unwrap()
}

pub(crate) fn run_takeover_with_speculative_union(with_active_speculative: bool) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(None));
        }
    }
    let _reset = Reset;
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"takeover-union!!";
    let Some((_worker, path, state, target, params)) = session_fix_worker(marker) else {
        return;
    };
    session_fix_acquire(&state, &target, marker);
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    store
        .put_writer_fold_state(&engram_store::WriterFoldState {
            session_ref: marker,
            barrier_count: 0,
            tail_bytes: 0,
            last_fold_unix_ms: session_wall_now_ms(),
        })
        .unwrap();
    door_admit(&state, marker, 0, b"aa").unwrap();
    state
        .drive_session_writer(&target, &ks, marker, false)
        .unwrap();
    let (confirmed_blob, confirmed) =
        read_current_session_token(&target, &ks, marker, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
    assert!(confirmed.body.folded_commit.is_none());
    assert_eq!(confirmed.body.tails.len(), 1);
    // This head names just its token object and one data tail. Keep an
    // independent list so a faulty union reconstruction cannot bless itself.
    let confirmed_objects = [confirmed_blob.object_id, confirmed.body.tails[0].object_id];
    let read_roots = || {
        let (_, container) = session::device_lease::read(&target, ks.account_id, marker).unwrap();
        let container = container.unwrap();
        let mut objects: Vec<_> = container.set.into_iter().map(|id| id.0).collect();
        objects.extend(container.head.token_object_id.map(|id| id.0));
        objects
    };
    let assert_cloud_protection = || {
        let objects = read_roots();
        for id in confirmed_objects {
            assert!(
                objects.contains(&id),
                "committed head/set lost object {}",
                hex16(&id)
            );
            assert!(target
                .get_object(&id, crate::ObjectReadCaller::Other)
                .unwrap()
                .is_some());
        }
    };
    assert_cloud_protection();
    assert_cloud_protection();

    let active = [0xa7; 16];
    let active_before = if with_active_speculative {
        let mut params = params.clone();
        params["sessionRef"] = json!(hex16(&active));
        state.session_register(&params).unwrap();
        session_fix_acquire(&state, &target, active);
        session_fix_pub(&state, active, engram_store::LeasePubOk::Ok);
        store
            .put_writer_fold_state(&engram_store::WriterFoldState {
                session_ref: active,
                barrier_count: 0,
                tail_bytes: 0,
                last_fold_unix_ms: session_wall_now_ms(),
            })
            .unwrap();
        door_admit(&state, active, 0, b"xx").unwrap();
        state
            .drive_session_writer(&target, &ks, active, false)
            .unwrap();
        let status = target.session_status(ks.account_id, active).unwrap();
        door_admit(&state, active, 2, b"yy").unwrap();
        WRITER_FOLD_CRASH.with(|point| point.set(Some("after_cas_sent")));
        let interrupted = state.drive_session_writer(&target, &ks, active, true);
        WRITER_FOLD_CRASH.with(|point| point.set(None));
        assert!(interrupted
            .err()
            .expect("Active fold interruption must be reached")
            .1
            .contains("after_cas_sent"));
        let speculative = seed_speculative_fold_union(store, active);
        assert_eq!(
            speculative.token_seq,
            status["tokenSeq"].as_u64().unwrap() + 1
        );
        Some((
            speculative,
            status,
            store.pending_writer_fold_plan(active).unwrap(),
        ))
    } else {
        None
    };

    door_admit(&state, marker, 2, b"bb").unwrap();
    WRITER_FOLD_CRASH.with(|point| point.set(Some("after_cas_sent")));
    let interrupted = state.drive_session_writer(&target, &ks, marker, true);
    WRITER_FOLD_CRASH.with(|point| point.set(None));
    assert!(interrupted
        .err()
        .expect("fold interruption must be reached")
        .1
        .contains("after_cas_sent"));
    let pending = store.pending_writer_fold_plan(marker).unwrap().unwrap();
    let speculative = seed_speculative_fold_union(store, marker);
    assert_eq!(speculative.token_seq, confirmed.body.token_seq + 1);
    assert_eq!(speculative.token_seq, pending.token_seq);
    assert_eq!(
        store.session_root(marker).unwrap().unwrap().token_seq,
        confirmed.body.token_seq
    );
    let remote = target.session_status(ks.account_id, marker).unwrap();
    assert_eq!(remote["tokenSeq"], confirmed.body.token_seq);

    // Advance the test clock to the grant's expiry and model the LocalOnly
    // state renewal readback would record, then run acquisition and verification.
    let expiry = remote["expiryDoMs"].as_u64().unwrap();
    cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(Some(expiry)));
    target
        .session_runtime(ks.account_id)
        .unwrap()
        .lock()
        .unwrap()
        .expire_for_test();
    let mut row = store.get_lease_state(marker).unwrap().unwrap();
    row.state = engram_store::LeaseState::LocalOnly;
    row.renewal_deadline_unix_ms = None;
    store.put_lease_state(&row).unwrap();
    store
        .put_lease_loss_cause(marker, Some(engram_store::LeaseLossCause::Expired))
        .unwrap();
    // An expired attempt can already have been discarded by the normal
    // writer's reconciliation. Its protected-union row still survives.
    reconcile_pending_fold(store, &target, &ks, marker).unwrap();
    assert!(store.pending_writer_fold_plan(marker).unwrap().is_none());
    assert_eq!(
        store.session_protected_union(marker).unwrap(),
        Some(speculative)
    );
    let transport = session::lease_driver::CloudLeaseTransport {
        target: target.clone(),
        account_id: ks.account_id,
        session_ref: marker,
        holder: ks.device_pseudonym,
    };
    session::lease_driver::LeaseDriver::load(store, marker, transport)
        .unwrap()
        .recover_binding()
        .unwrap();
    assert_eq!(
        store.get_lease_state(marker).unwrap().unwrap().state,
        engram_store::LeaseState::TakeoverVerify
    );
    assert_eq!(
        door_admit(&state, marker, 4, b"cc").unwrap_err()["error"],
        "lease_acquiring"
    );

    assert_cloud_protection();
    let verification = state.complete_takeover_verify(&target, &ks, marker);
    assert!(verification.is_ok(), "takeover must adopt the confirmed head despite a newer uncommitted local union: {verification:?}");
    assert_eq!(
        store.get_lease_state(marker).unwrap().unwrap().state,
        engram_store::LeaseState::Active
    );
    assert_eq!(store.lease_loss_cause(marker).unwrap(), None);
    let inherited = store.session_protected_union(marker).unwrap().unwrap();
    assert_eq!(inherited.token_seq, confirmed.body.token_seq);
    assert_eq!(inherited.token_object_id, confirmed_blob.object_id);
    let after = read_roots();
    for object in confirmed_objects {
        assert!(
            inherited.roots.contains(&object),
            "confirmed object lost local protection: {}",
            hex16(&object)
        );
        assert!(
            after.contains(&object),
            "confirmed object lost cloud protection: {}",
            hex16(&object)
        );
    }
    assert_cloud_protection();
    let admitted = door_admit(&state, marker, 4, b"cc").unwrap();
    assert_eq!(admitted["durableOffset"], 6);
    assert_eq!(door_offsets(&state, marker).unwrap()["durableOffset"], 6);
    if let Some((speculative, status, pending)) = active_before {
        assert_eq!(
            store.get_lease_state(active).unwrap().unwrap().state,
            engram_store::LeaseState::Active
        );
        assert_eq!(
            store.session_protected_union(active).unwrap(),
            Some(speculative)
        );
        assert_eq!(store.pending_writer_fold_plan(active).unwrap(), pending);
        assert_eq!(
            store.session_root(active).unwrap().unwrap().token_seq,
            status["tokenSeq"]
        );
        let after = target.session_status(ks.account_id, active).unwrap();
        for field in [
            "tokenSeq",
            "currentObjectId",
            "currentBlobB3",
            "term",
            "holder",
        ] {
            assert_eq!(
                after[field], status[field],
                "Active session changed: {field}"
            );
        }
        // A device lease lapse invalidates every bind on that device. The
        // other container's WAL and journal stay intact, but its former
        // per-container grant is no longer permission to append.
        let held = store.session_wal_held_range(active).unwrap();
        assert_eq!(
            door_admit(&state, active, 4, b"zz").unwrap_err()["error"],
            "lease_unavailable"
        );
        assert_eq!(store.session_wal_held_range(active).unwrap(), held);
        assert_eq!(door_offsets(&state, active).unwrap()["durableOffset"], 4);
    }
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

pub(crate) fn session_idle_settle_publications(
    state: &EngramState,
    target: &cloud::CloudTarget,
    session: [u8; 16],
) {
    let store = state.store.as_ref().unwrap();
    let ks = state.enrollment().unwrap();
    reconcile_pending_fold(store, target, &ks, session).unwrap();
    let journal = read_fold_journal(store, session).unwrap();
    assert!(journal.publications.is_empty() && journal.expiries.is_empty());
    assert!(store.pending_writer_fold_plan(session).unwrap().is_none());
    assert_eq!(
        journal.confirmed_last_seq,
        store.session_wal_watermark(session).unwrap()
    );
}

pub(crate) fn session_idle_settle(
    state: &EngramState,
    target: &cloud::CloudTarget,
    session: [u8; 16],
) {
    let ks = state.enrollment().unwrap();
    for _ in 0..4 {
        state
            .drive_session_writer(target, &ks, session, true)
            .unwrap()
            .require_upload()
            .unwrap();
        session_idle_settle_publications(state, target, session);
        if target.session_status(ks.account_id, session).unwrap()["lastCasWasFold"] == true {
            return;
        }
    }
    panic!("final fold did not publish");
}

pub(crate) fn session_idle_age(state: &EngramState, session: [u8; 16]) {
    let store = state.store.as_ref().unwrap();
    let _journal = FOLD_RECOVERY_LANE.lock().unwrap();
    let mut journal = read_fold_journal(store, session).unwrap();
    journal.idle_observation = Some(IdleSessionObservation {
        term: store
            .get_lease_state(session)
            .unwrap()
            .unwrap()
            .classification_term
            .unwrap(),
        last_seq: store.session_wal_watermark(session).unwrap(),
        since_unix_ms: session_wall_now_ms()
            - session::writer::FOLD_IDLE.as_millis() as u64
            - 1_000,
    });
    write_fold_journal(store, session, &journal).unwrap();
}

/// The ways a container release can fail to complete. Each must end in a
/// state the stream leaves by itself, with no operator step.
#[derive(Clone, Copy)]
pub(crate) enum ReleaseFailure {
    /// The Worker never applies the release.
    Refused,
    /// The release lands but its reply is lost.
    ReplyLost,
    /// The release is interrupted after Handoff was persisted and the
    /// local binding dropped, before anything was sent.
    Interrupted,
}

pub(crate) fn idle_release_recovers(marker: [u8; 16], failure: ReleaseFailure) {
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, path, state, target, params)) = session_fix_worker(marker) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().unwrap();
    let lease = || store.get_lease_state(marker).unwrap().unwrap();
    let released = || {
        session::device_lease::read(&target, ks.account_id, marker)
            .unwrap()
            .1
            .unwrap()
            .released
    };
    session_fix_acquire(&state, &target, marker);
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    door_admit(&state, marker, 0, b"aa").unwrap();
    session_idle_settle(&state, &target, marker);
    session_idle_age(&state, marker);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let observed = cloud::CloudTarget::new(
        proxy.url(),
        params["accountJwt"].as_str().unwrap().into(),
        None,
    );
    observed.ensure_worker_token(&ks).unwrap();
    session::device_lease::alias_fixture(&observed, ks.account_id, ks.device_pseudonym);
    proxy.take_requests();
    let lane = state.session_lane_for(marker);
    let release_request = |request: &engram_worker_harness::proxy::ProxiedRequest| {
        request
            .json_body
            .as_ref()
            .is_some_and(|b| b["operation"] == "v3.container_release")
    };
    match failure {
        ReleaseFailure::Refused => {
            // Readback shows the row still bound here with a live lease,
            // so the stream keeps its lease instead of waiting in Handoff,
            // and the next idle pass releases it although the failed
            // attempt already dropped the local binding.
            proxy.set_fault(Some(Box::new(move |request| {
                release_request(request).then_some(ProxyFault::InternalError)
            })));
            {
                let _lane = lane.lock().unwrap();
                assert!(state.release_idle_session(&observed, &ks, marker).is_err());
            }
            assert_eq!(
                lease().state,
                engram_store::LeaseState::Active,
                "a release readback proves did not land must not strand Handoff"
            );
            assert!(!released());
            proxy.set_fault(None);
            session_idle_age(&state, marker);
        }
        ReleaseFailure::ReplyLost => {
            // The Worker keeps the holder and term on a released row, so
            // only its released flag tells this apart from a release that
            // never arrived.
            let mut dropped = false;
            proxy.set_fault(Some(Box::new(move |request| {
                (release_request(request) && !std::mem::replace(&mut dropped, true))
                    .then_some(ProxyFault::DropResponse)
            })));
        }
        ReleaseFailure::Interrupted => {
            // The resumed release reads the row, sees it still bound here
            // and sends the release without the binding it evicted.
            let term = lease().classification_term.unwrap();
            {
                let _journal = FOLD_RECOVERY_LANE.lock().unwrap();
                let mut journal = read_fold_journal(store, marker).unwrap();
                journal.idle_release_term = Some(term);
                write_fold_journal(store, marker, &journal).unwrap();
            }
            let mut row = lease();
            row.state = engram_store::LeaseState::Handoff;
            store.put_lease_state(&row).unwrap();
            observed
                .session_runtime(ks.account_id)
                .unwrap()
                .lock()
                .unwrap()
                .invalidate(marker);
        }
    }
    {
        let _lane = lane.lock().unwrap();
        let outcome = state.release_idle_session(&observed, &ks, marker);
        assert!(
            matches!(outcome, Ok(IdleSessionRelease::Released)),
            "the release must complete without an operator: {outcome:?}"
        );
    }
    proxy.set_fault(None);
    assert!(proxy.take_requests().iter().any(release_request));
    assert_eq!(lease().state, engram_store::LeaseState::Inactive);
    assert!(released());
    assert_eq!(
        state.session_read(&params).unwrap()["records"],
        json!([{"stream":"reserved:mc","offset":0,"walBytes":hex_bytes(b"aa")}])
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// Door `session.offsets` as the `reserved:mc` participant.
pub(crate) fn door_offsets(
    state: &EngramState,
    session_ref: [u8; 16],
) -> Result<serde_json::Value, serde_json::Value> {
    session_door::execute(
        state,
        "reserved:mc",
        "session.offsets",
        &json!({"sessionRef": hex16(&session_ref)}),
    )
}

pub(crate) fn admit_during_scheduler_upload() {
    use engram_worker_harness::proxy::RecordingProxy;
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"session-fix-0005";
    let Some((worker, path, state, _target, params)) =
        session_worker_fixture(marker, Default::default())
    else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let target = cloud::CloudTarget::new(
        proxy.url(),
        params["accountJwt"].as_str().unwrap().into(),
        None,
    );
    session_fix_acquire(&state, &target, marker);
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    door_admit(&state, marker, 0, b"aa").unwrap();
    // Exercise the bounded container writer, not the routine journal path.
    request_session_flush(&state, marker).unwrap();
    // Stall the first object PUT, which is the writer's tail upload, until
    // the test lets it continue. The proxy holds every other request
    // behind it too, so the whole pass waits inside its cloud I/O.
    let (reached_tx, reached) = std::sync::mpsc::channel::<()>();
    let (release, release_rx) = std::sync::mpsc::channel::<()>();
    let mut gate = Some((reached_tx, release_rx));
    proxy.set_fault(Some(Box::new(move |request| {
        if request.method == "PUT" {
            if let Some((reached, release)) = gate.take() {
                let _ = reached.send(());
                let _ = release.recv_timeout(std::time::Duration::from_secs(120));
            }
        }
        None
    })));
    let slow = cloud::CloudTarget::new(
        proxy.url(),
        params["accountJwt"].as_str().unwrap().to_owned(),
        None,
    );
    let (during, stalled_pass_last_seq) = std::thread::scope(|scope| {
        let state = &state;
        let writer = scope.spawn(move || {
            state.session_writer_scheduler_tick(&slow, &mut SessionWriterScheduler::default())
        });
        reached
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("the scheduler's writer pass must reach its tail upload");
        let (done, answered) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let first = door_admit(state, marker, 2, b"bb");
            let second = door_admit(state, marker, 4, b"cc");
            let offsets = door_offsets(state, marker);
            let digest = session_door::execute(
                state,
                "reserved:mc",
                "session.digest",
                &json!({"sessionRef":hex16(&marker)}),
            );
            let _ = done.send((first, second, offsets, digest));
        });
        // Let the stalled upload continue before asserting, so a failure
        // does not leave the writer thread blocked.
        let during = answered.recv_timeout(std::time::Duration::from_secs(20));
        let _ = release.send(());
        writer.join().unwrap();
        let token_last_seq = read_session_token_fields(
            &target,
            &state.enrollment().unwrap(),
            marker,
            crate::ObjectReadCaller::Other,
        )
        .unwrap()
        .1;
        (during, token_last_seq)
    });
    let (first, second, offsets, digest) =
        during.expect("door admit, offsets or digest waited behind the writer's upload");
    assert_eq!(first.unwrap()["durableOffset"], 4);
    assert_eq!(second.unwrap()["durableOffset"], 6);
    assert_eq!(offsets.unwrap()["durableOffset"], 6);
    let digest = digest.unwrap();
    assert_eq!(digest["end"], 6);
    use sha2::{Digest, Sha256};
    assert_eq!(digest["digest"], hex_bytes(&Sha256::digest(b"aabbcc")));
    assert_eq!(
        stalled_pass_last_seq, 1,
        "the stalled pass uploads only through the WAL end it read before uploading"
    );
    proxy.set_fault(None);
    // Later writer passes run without the injected upload stall. A fold
    // publication awaiting settlement can make a pass upload nothing, so
    // allow a few passes.
    let ks = state.enrollment().unwrap();
    let mut offsets = json!(null);
    for _ in 0..8 {
        let _ = state.drive_session_writer(&target, &ks, marker, false);
        offsets = door_offsets(&state, marker).unwrap();
        if offsets["cloudOffset"] == 6 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    assert_eq!(
        offsets,
        json!({"durableOffset": 6, "cloudOffset": 6, "cloudBackup": true})
    );
    let store = state.store.as_ref().unwrap();
    assert_eq!(store.session_wal_watermark(marker).unwrap(), 3);
    assert_eq!(
        read_session_token_fields(
            &target,
            &state.enrollment().unwrap(),
            marker,
            crate::ObjectReadCaller::Other
        )
        .unwrap()
        .1,
        3
    );
    let mut read_params = params.clone();
    read_params["stream"] = json!("reserved:mc");
    let records = state.session_read(&read_params).unwrap()["records"].clone();
    assert_eq!(
        records,
        json!([
            {"stream": "reserved:mc", "offset": 0, "walBytes": hex_bytes(b"aa")},
            {"stream": "reserved:mc", "offset": 2, "walBytes": hex_bytes(b"bb")},
            {"stream": "reserved:mc", "offset": 4, "walBytes": hex_bytes(b"cc")},
        ]),
        "the cloud stream holds each admitted record once, in order"
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

pub(crate) fn handoff_admit_race() {
    let _kdf_slot = crate::test_support::kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let marker = *b"session-fix-0006";
    let Some((_worker, path, state, target, params)) =
        session_worker_fixture(marker, Default::default())
    else {
        return;
    };
    session_fix_acquire(&state, &target, marker);
    session_fix_pub(&state, marker, engram_store::LeasePubOk::Ok);
    door_admit(&state, marker, 0, b"aa").unwrap();
    state
        .drive_session_writer(&target, &state.enrollment().unwrap(), marker, true)
        .unwrap()
        .require_upload()
        .unwrap();
    let (at_window_tx, at_window) = std::sync::mpsc::channel::<()>();
    let (resume, resume_rx) = std::sync::mpsc::channel::<()>();
    let (handed, early, admitted) = std::thread::scope(|scope| {
        let state = &state;
        let params = &params;
        let handoff = scope.spawn(move || {
            HANDOFF_FENCE_TEST_HOOK.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    let _ = at_window_tx.send(());
                    let _ = resume_rx.recv_timeout(std::time::Duration::from_secs(120));
                }))
            });
            session_mutation(state, SESSION_HANDOFF_OP, params)
        });
        at_window
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("the handoff must reach its final local WAL read");
        let (done, answered) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let _ = done.send(door_admit(state, marker, 2, b"bb"));
        });
        let early = answered
            .recv_timeout(std::time::Duration::from_secs(2))
            .ok();
        let _ = resume.send(());
        let handed = handoff.join().unwrap();
        let admitted = match early.clone() {
            Some(admitted) => admitted,
            None => answered
                .recv_timeout(std::time::Duration::from_secs(120))
                .expect("the admit must answer once the handoff has released"),
        };
        (handed, early, admitted)
    });
    let token_last_seq = read_session_token_fields(
        &target,
        &state.enrollment().unwrap(),
        marker,
        crate::ObjectReadCaller::Other,
    )
    .unwrap()
    .1;
    let wal_end = state
        .store
        .as_ref()
        .unwrap()
        .session_wal_watermark(marker)
        .unwrap();
    assert!(
            !(admitted.is_ok() && handed.is_ok() && token_last_seq < wal_end),
            "an acknowledged admit was left out of the released head: admit {admitted:?}, handoff {handed:?}, token last_seq {token_last_seq}, local WAL end {wal_end}"
        );
    assert!(
        early.is_none(),
        "the admit landed inside the handoff's final window: {early:?}"
    );
    assert_eq!(handed.unwrap()["leaseState"], "inactive");
    assert!(admitted.is_err(), "{admitted:?}");
    assert_eq!(wal_end, 1);
    assert_eq!(token_last_seq, 1);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

pub(crate) fn assert_session_settled(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    seq: u64,
) {
    // CAS settles its uploads atomically; observing the head proves settlement.
    let status = target.session_status(ks.account_id, session_ref).unwrap();
    assert!(
        status["tokenSeq"].as_u64().is_some_and(|head| head >= seq),
        "head has not committed token {seq}: {status}"
    );
}

/// Every v3 publish claim names a new object, never a reused member.
pub(crate) fn durable_upload_claim_batch(
    pub_id: [u8; 16],
    object_id: [u8; 16],
) -> engram_store::PublicationClaimBatchRow {
    use engram_core::cloud::v3::{publish_wire::Reply, session::Hex};
    let claims = vec![engram_core::client_ops::PublishClaim {
        object_id,
        object_type: engram_core::envelope::ObjectType::Slab as u8,
        wire_len: 4096,
        wire_b3: [0x11; 32],
    }];
    engram_store::PublicationClaimBatchRow {
        pub_id,
        batch_seq: 0,
        claims_json: serde_json::to_vec(&claims).unwrap(),
        reply_json: serde_json::to_vec(&Reply::Claimed {
            batch_id: Hex([0x22; 16]),
            expires_at: 1,
            receipts: vec![Hex([0x23; 16])],
        })
        .unwrap(),
    }
}

pub(crate) fn enrollment_intent_fixture(
    challenge_id: [u8; 32],
) -> engram_store::EnrollmentIntentRow {
    engram_store::EnrollmentIntentRow {
        challenge_id,
        account_id: [0x31; 16],
        request_digest: [0x32; 32],
        request_blob: vec![1],
        challenge_blob: vec![2],
        transcript_hash: [0x34; 32],
        responder_signing_public: [0x35; 32],
        initiator_signing_public: [0x36; 32],
        initiator_ephemeral_public: [0x37; 32],
        expected_head: [0x38; 32],
        expected_seq: 7,
        new_pseudonym: [0x39; 16],
        record_wire: vec![4, 5, 6],
        created_at: 10,
        expires_at: i64::MAX,
    }
}

pub(crate) fn enrolled_local_state() -> (std::path::PathBuf, EngramState, [u8; 16]) {
    let (path, state) = ceremony_test_state();
    enroll_local_only(&state);
    let account_id = state.enrollment().unwrap().account_id;
    (path, state, account_id)
}

pub(crate) fn stale_publish_recovery_fixture(
) -> (std::path::PathBuf, EngramState, engram_store::GenerationRow) {
    let (path, state, source, descriptor) = backup_test_fixture();
    // Too large to pack, so the file is chunked and the durable map holds
    // whole rows for these tests to evict.
    std::fs::write(source.join("tree/data.bin"), vec![0x5a; 1_200_000]).unwrap();
    state
        .backup_run_management(&json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }))
        .unwrap();
    let store = state.store.as_ref().unwrap();
    let generation = store.unpublished_generation(None).unwrap().unwrap();
    store
        .put_publication_attempt(&engram_store::PublicationAttemptRow {
            generation_seq: generation.device_seq,
            pub_id: generation.pub_id,
            attempt: 0,
        })
        .unwrap();
    store
        .put_publication_claim_batch(&engram_store::PublicationClaimBatchRow {
            pub_id: generation.pub_id,
            batch_seq: 0,
            claims_json: vec![0xC1],
            reply_json: vec![0xC2],
        })
        .unwrap();
    (path, state, generation)
}

pub(crate) fn staged_local_publication(
) -> (std::path::PathBuf, EngramState, engram_store::GenerationRow) {
    let (path, state, source, descriptor) = backup_test_fixture();
    state
        .backup_run_management(&json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }))
        .unwrap();
    let store = state.store.as_ref().unwrap();
    let generation = store.unpublished_generation(None).unwrap().unwrap();
    store
        .complete_publication(
            generation.device_seq,
            generation.staged_bytes,
            generation.entry_count,
            1,
            [0xE1; 16],
        )
        .unwrap();
    (path, state, generation)
}

#[derive(Default)]
pub(crate) struct ExportObjectReader {
    pub(crate) objects: std::collections::BTreeMap<[u8; 16], Vec<u8>>,
}

impl export::CloudObjectReader for ExportObjectReader {
    fn get_object(&self, object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
        Ok(self.objects.get(object_id).cloned())
    }
}

/// An export reader that serves no objects (staging holds the closure)
/// and the given control chain and wrapper.
pub(crate) struct ChainExportReader {
    pub(crate) chain: Vec<Vec<u8>>,
    pub(crate) wrapper: ([u8; 32], Vec<u8>),
}

impl export::CloudObjectReader for ChainExportReader {
    fn get_object(&self, _object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
        Ok(None)
    }

    fn control_chain(
        &self,
        _account_id: &[u8; 16],
    ) -> Result<Option<Vec<Vec<u8>>>, cloud::CloudError> {
        Ok(Some(self.chain.clone()))
    }

    fn get_wrapper(&self, locator: &[u8; 32]) -> Result<Option<Vec<u8>>, cloud::CloudError> {
        Ok((locator == &self.wrapper.0).then(|| self.wrapper.1.clone()))
    }
}

/// The fixture's chain extended so its original device (which signed the
/// staged generation) is revoked by a second device, and the keystore that
/// second device would hold: its own key, a roster without the signer.
pub(crate) fn chain_with_signer_revoked(state: &EngramState) -> (Vec<Vec<u8>>, keystore::Keystore) {
    let original = state.enrollment().unwrap();
    let genesis = engram_core::control::record_from_bytes(&original.genesis_wire).unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&original.device_seed);
    let successor = ed25519_dalek::SigningKey::from_bytes(&[0x5c; 32]);
    let successor_pseudonym = [0x5d; 16];
    let add = engram_core::control::sign_record(
        engram_core::control::record_hash(&genesis),
        genesis.seq + 1,
        &signer,
        engram_core::control::RecordBody::RosterAdd {
            new_pubkey: successor.verifying_key().to_bytes(),
            device_pseudonym: successor_pseudonym,
            ts: 1,
        },
    );
    let revoke = engram_core::control::sign_record(
        engram_core::control::record_hash(&add),
        add.seq + 1,
        &successor,
        engram_core::control::RecordBody::RosterRevoke {
            revoked_pubkey: signer.verifying_key().to_bytes(),
            reason_class: 1,
            ts: 2,
        },
    );
    let chain = vec![genesis, add, revoke];
    let roster = engram_core::control::verify_chain(&chain).expect("fixture chain verifies");
    assert!(!roster
        .devices
        .contains_key(&signer.verifying_key().to_bytes()));
    let mut successor_keystore = state.enrollment().unwrap();
    successor_keystore.device_seed = successor.to_bytes();
    successor_keystore.device_pseudonym = successor_pseudonym;
    successor_keystore.roster_devices = roster
        .devices
        .iter()
        .map(|(pubkey, pseudonym)| (*pubkey, *pseudonym))
        .collect();
    (
        chain
            .iter()
            .map(engram_core::control::record_to_bytes)
            .collect(),
        successor_keystore,
    )
}

pub(crate) fn staged_payload_id(
    path: &std::path::Path,
    state: &EngramState,
    generation: &engram_store::GenerationRow,
) -> [u8; 16] {
    let keystore = state.enrollment().unwrap();
    let manifest_wire = std::fs::read(
        path.join("staging")
            .join(hex16(&generation.pub_id))
            .join(hex16(&generation.manifest_object_id)),
    )
    .unwrap();
    let staging_dir = path.join("staging").join(hex16(&generation.pub_id));
    let staging_root = path.join("staging");
    let mut fetch_piece = {
        let staging_dir = staging_dir.clone();
        let staging_root = staging_root.clone();
        move |object_id: [u8; 16]| -> Result<Option<Vec<u8>>, String> {
            let name = hex16(&object_id);
            match read_staged_file_optional(&staging_dir.join(&name)) {
                Ok(Some(wire)) => return Ok(Some(wire)),
                Ok(None) => {}
                Err(problem) => return Err(problem),
            }
            if let Ok(dirs) = std::fs::read_dir(&staging_root) {
                for dir in dirs.flatten() {
                    match read_staged_file_optional(&dir.path().join(&name)) {
                        Ok(Some(wire)) => return Ok(Some(wire)),
                        Ok(None) => {}
                        Err(problem) => return Err(problem),
                    }
                }
            }
            Ok(None)
        }
    };
    decode_generation_manifest(generation, &keystore, &manifest_wire, &mut fetch_piece)
        .unwrap()
        .iter()
        .flat_map(|entry| &entry.items)
        .flat_map(|item| &item.data)
        .next()
        .map(|data| match data {
            engram_core::commit::DataRef::Whole { obj } => obj.object_id,
            engram_core::commit::DataRef::Slice { slab, .. } => slab.object_id,
        })
        .unwrap()
}

pub(crate) struct PublishedHeadReadFault {
    pub(crate) database_path: std::path::PathBuf,
    pub(crate) armed: bool,
}

impl PublishedHeadReadFault {
    pub(crate) fn new(database_path: &std::path::Path) -> Self {
        let connection = rusqlite::Connection::open(database_path).unwrap();
        connection
            .execute_batch(
                "ALTER TABLE generations RENAME TO readable_generations;
                     CREATE VIEW generations AS
                     SELECT CASE WHEN published = 1
                                 THEN CAST(device_seq AS TEXT)
                                 ELSE device_seq
                            END AS device_seq,
                            readable_generations.*
                     FROM readable_generations;
                     CREATE TRIGGER delete_generations_fault_view
                     INSTEAD OF DELETE ON generations
                     BEGIN
                         DELETE FROM readable_generations
                         WHERE device_seq = OLD.device_seq;
                     END;",
            )
            .unwrap();
        Self {
            database_path: database_path.to_path_buf(),
            armed: true,
        }
    }

    pub(crate) fn restore(&mut self) {
        if self.armed {
            let connection = rusqlite::Connection::open(&self.database_path).unwrap();
            connection
                .execute_batch(
                    "DROP TRIGGER delete_generations_fault_view;
                         DROP VIEW generations;
                         ALTER TABLE readable_generations RENAME TO generations;",
                )
                .unwrap();
            self.armed = false;
        }
    }
}

impl Drop for PublishedHeadReadFault {
    fn drop(&mut self) {
        self.restore();
    }
}

/// A worker URL nothing listens on: the cloud is configured but every
/// request to it fails at connect.
pub(crate) const UNREACHABLE_WORKER_URL: &str = "http://127.0.0.1:1";

/// Serves an account's control chain and refuses every other route,
/// recording each request line so a test can prove nothing was sent.
pub(crate) struct ChainOnlyServer {
    pub(crate) url: String,
    pub(crate) requests: Arc<std::sync::Mutex<Vec<String>>>,
    pub(crate) stop: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) thread: Option<std::thread::JoinHandle<()>>,
}

impl ChainOnlyServer {
    pub(crate) fn start(chain: Vec<Vec<u8>>) -> Self {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (seen, stopping) = (Arc::clone(&requests), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stopping.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                let (method, path, _) = mock_read_request(&mut stream);
                seen.lock().unwrap().push(format!("{method} {path}"));
                if method == "GET" && path.contains("/chain") {
                    let mut body = Vec::new();
                    for wire in &chain {
                        body.extend_from_slice(&(wire.len() as u32).to_le_bytes());
                        body.extend_from_slice(wire);
                    }
                    mock_respond(&mut stream, "application/octet-stream", &body);
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        });
        Self {
            url,
            requests,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for ChainOnlyServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        let _ = std::net::TcpStream::connect(self.url.trim_start_matches("http://"));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// A cloud reader that panics, standing in for any op that hits a broken
/// invariant mid-run.
pub(crate) struct PanickingCloud;

impl CloudObjectReader for PanickingCloud {
    fn read_object(&self, _object_id: &[u8; 16]) -> Result<Option<Vec<u8>>, CloudReadError> {
        panic!("cloud reader invariant broken");
    }
}

/// Run `work` and return the lines this thread logged meanwhile, each as its
/// level, text and fields, without the time.
pub(crate) fn captured_log(work: impl FnOnce()) -> Vec<String> {
    use tracing_subscriber::layer::SubscriberExt as _;

    let dir = tempfile::tempdir().unwrap();
    let mut config = cortexkit_log::Config::in_dir(DEFAULT_MODULE_ID, dir.path());
    config.spec = Some("debug".into());
    let (layer, _) = cortexkit_log::layer(config).unwrap();
    let subscriber =
        tracing_subscriber::registry().with(layer.with_crates(crate::logging::crates()));
    tracing::subscriber::with_default(subscriber, work);
    let mut files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    files
        .iter()
        .flat_map(|file| {
            std::fs::read_to_string(file)
                .unwrap()
                .lines()
                .map(|line| {
                    let line = cortexkit_log::parse_line(line).unwrap();
                    let level = format!("{:?}", line.level).to_uppercase();
                    format!("{level} {}", line.body)
                })
                .collect::<Vec<_>>()
        })
        .collect()
}
