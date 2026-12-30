//! Operator confirmation through a real supervised module and scripted daemon.

use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};
use subc_protocol::FrameType;
use tokio::net::TcpStream;

use crate::support::{self, ModuleProcess, TestDaemon};

type Route = (u16, u32);

async fn rpc(stream: &mut TcpStream, route: Route, method: &str, params: Value) -> Value {
    let frame =
        support::route_request(stream, route, 100, json!({"method":method,"params":params})).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{method}: {}",
        String::from_utf8_lossy(&frame.body)
    );
    serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].take()
}

async fn refused(
    stream: &mut TcpStream,
    route: Route,
    method: &str,
    params: Value,
    code: &str,
) -> Value {
    let frame =
        support::route_request(stream, route, 101, json!({"method":method,"params":params})).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "{method} must refuse with {code}"
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], code, "{method}: {body}");
    body
}

async fn fixture(
    script: &str,
    limits: Option<subc_daemon::operator_confirm::OperatorLimits>,
) -> (TestDaemon, ModuleProcess, TcpStream, Route) {
    let daemon =
        support::start_daemon_with_operator_script(true, None, None, Some(script), limits).await;
    support::open_route_on(daemon).await
}

fn home(daemon: &TestDaemon) -> PathBuf {
    daemon.temp_dir.join("data/cortexkit/engram")
}

#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    files: BTreeMap<PathBuf, [u8; 32]>,
    tables: BTreeMap<String, Vec<String>>,
}

/// A file the test fixture writes itself, which a refused request must leave
/// byte-identical. Everything else under the data home is engram's own output.
fn is_fixture_file(path: &Path) -> bool {
    path.starts_with(support::temp_root())
        && !path.components().any(|part| {
            matches!(
                part.as_os_str().to_str(),
                Some("data" | "records" | "staging" | "restore" | "store.db" | "keystore.json")
            )
        })
}

/// Every file under `dir`, recursively.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(files_under(&path));
        } else {
            files.push(path);
        }
    }
    files
}

fn snapshot(daemon: &TestDaemon) -> Snapshot {
    let mut files = BTreeMap::new();
    // Two kinds of file say something here, and only two. Files the fixture
    // writes itself are compared by digest, so a refused request cannot
    // rewrite one. Files engram seals or publishes take a fresh nonce on every
    // write, so their digests differ between two snapshots of the same state
    // and comparing them would only show that publications happened; those are
    // compared by name instead, inside the data home and under any restore
    // target. The store's own files, once open, cannot be read from this
    // process on Windows while the daemon holds them, and the table rows below
    // compare that state instead.
    for root in [home(daemon), daemon.temp_dir.join("targets")] {
        if !root.is_dir() {
            continue;
        }
        for path in files_under(&root) {
            let relative = path.strip_prefix(&root).unwrap().to_path_buf();
            let digest = if is_fixture_file(&path) {
                *blake3::hash(&std::fs::read(&path).unwrap()).as_bytes()
            } else {
                [0u8; 32]
            };
            files.insert(relative, digest);
        }
    }
    let db = rusqlite::Connection::open_with_flags(
        home(daemon).join("store.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let names = db.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap()
        .query_map([], |row| row.get::<_,String>(0)).unwrap().collect::<Result<Vec<_>,_>>().unwrap();
    let mut tables = BTreeMap::new();
    for name in names {
        let query = format!("SELECT * FROM \"{}\"", name.replace('"', "\"\""));
        let mut statement = db.prepare(&query).unwrap();
        let columns = statement.column_count();
        let mut rows = statement
            .query_map([], |row| {
                let fields = (0..columns)
                    .map(|column| row.get_ref(column).map(|value| format!("{value:?}")))
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(fields.join("|"))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        rows.sort();
        tables.insert(name, rows);
    }
    Snapshot { files, tables }
}

#[derive(Clone, Copy)]
enum Setup {
    Empty,
    Retirement,
    PendingRecovery,
    Enrolled,
    PurgedEnrollment,
    Restore,
    Transfer,
    Session,
    Parked,
}

impl Setup {
    fn approvals(self) -> usize {
        match self {
            Self::Empty | Self::Retirement | Self::Transfer | Self::Session => 0,
            _ => 1,
        }
    }
}

async fn setup(
    daemon: &TestDaemon,
    stream: &mut TcpStream,
    route: Route,
    kind: Setup,
) -> Option<String> {
    let code = if kind.approvals() > 0 {
        if matches!(kind, Setup::PendingRecovery) {
            daemon.vault.state().no_recovery_key = true;
        }
        let enrolled = rpc(stream, route, "engram.enroll", json!({"localOnly":true})).await;
        assert_eq!(enrolled["complete"], true);
        if matches!(kind, Setup::PendingRecovery) {
            let path = home(daemon).join("keystore.json");
            let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            state["genesis_recovery_confirmed"] = json!(false);
            std::fs::write(path, serde_json::to_vec(&state).unwrap()).unwrap();
        }
        enrolled["recoveryCode"].as_str().map(str::to_owned)
    } else {
        None
    };
    if matches!(kind, Setup::Retirement) {
        // Retirement repair only accepts allocated identities. Reserve the
        // claimed range so a missing approval would actually write a tombstone.
        let db = rusqlite::Connection::open(home(daemon).join("store.db")).unwrap();
        assert_eq!(
            db.execute(
                "UPDATE generation_seq_watermark SET reserved_through=9 WHERE id=1",
                []
            )
            .unwrap(),
            1
        );
    }
    if matches!(kind, Setup::PurgedEnrollment) {
        let path = home(daemon).join("keystore.json");
        let mut keystore: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        keystore["cloud_purged"] = json!(true);
        std::fs::write(path, serde_json::to_vec(&keystore).unwrap()).unwrap();
        std::fs::create_dir_all(home(daemon).join("staging/operator-sentinel")).unwrap();
        std::fs::write(
            home(daemon).join("staging/operator-sentinel/keep"),
            b"retained backup bytes",
        )
        .unwrap();
    }
    if matches!(kind, Setup::Restore) {
        let source = daemon.temp_dir.join("source");
        std::fs::create_dir_all(source.join("store")).unwrap();
        std::fs::write(source.join("store/value"), b"historical backup").unwrap();
        let descriptor = daemon.temp_dir.join("catalog.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"magic-context","entries":[{"entry_id":"magic-context/store","class":"portable","mechanism":"filetree","path":"store"}]}"#).unwrap();
        rpc(
            stream,
            route,
            "backup.run",
            json!({"descriptorPath":descriptor,"sourceRoot":source,"captureOnly":true}),
        )
        .await;
        let target = daemon.temp_dir.join("targets");
        std::fs::create_dir_all(target.join("magic-context_store")).unwrap();
        std::fs::write(target.join("magic-context_store/value"), b"live original").unwrap();
        std::fs::write(
            target.join("magic-context_store/live-only"),
            b"not in backup",
        )
        .unwrap();
    }
    if matches!(kind, Setup::Session | Setup::Parked) {
        rpc(
            stream,
            route,
            "session.register",
            json!({"sessionRef":"55".repeat(16)}),
        )
        .await;
        if matches!(kind, Setup::Parked) {
            let db = rusqlite::Connection::open(home(daemon).join("store.db")).unwrap();
            assert_eq!(
                db.execute(
                    "UPDATE lease_state SET state='parked' WHERE session_ref=?1",
                    [&[0x55u8; 16][..]]
                )
                .unwrap(),
                1
            );
        }
    }
    code
}

fn ordinary_params(method: &str, daemon: &TestDaemon, code: Option<&str>) -> Value {
    let generated = engram_core::wrapper::generate_code(&[7; 16]);
    let cloud = json!({"workerUrl":"http://127.0.0.1:1","accountJwt":"operator-test-jwt"});
    let mut params = match method {
        "engram.enroll" => json!({"localOnly":true}),
        "engram.recover" => json!({"accountId":"11".repeat(16),"recoveryCode":generated.as_str()}),
        "engram.recovery_confirm" => json!({"recoveryCode":code.unwrap()}),
        "engram.enroll_approve" => {
            json!({"confirm":true,"challengeId":engram_core::jwt::b64url_encode(&[3;32])})
        }
        "engram.purge" => json!({"confirmPhrase":"delete my cloud backups permanently"}),
        "engram.unenroll" => json!({"confirmPhrase":"delete my local engram enrollment"}),
        "engram.retention_set" => json!({"keepGenerations":3,"keepDays":7}),
        "engram.quota_set" => json!({"quotaBytes":4096}),
        "engram.export_generation" => {
            json!({"generationSeq":1,"dir":daemon.temp_dir.join("targets/export")})
        }
        "engram.generation_retirement_backfill" => {
            json!({"deviceSeq":9,"pubId":"33".repeat(16),"commitHash":"44".repeat(32),"evidence":"independent ledger","confirm":"BACKFILL RETIRED GENERATION EVIDENCE"})
        }
        "restore.run" => {
            json!({"generation":1,"targetRoot":daemon.temp_dir.join("targets"),"paths":["magic-context/store"],"overwrite":true,"keepBackup":false})
        }
        "session.force_take" => json!({"sessionRef":"55".repeat(16),"confirm":true}),
        "session.park_repair" => json!({"sessionRef":"55".repeat(16),"abandon":true}),
        _ => panic!("no test arguments for {method}"),
    };
    if !matches!(
        method,
        "engram.enroll"
            | "engram.unenroll"
            | "engram.generation_retirement_backfill"
            | "session.force_take"
            | "restore.run"
            | "engram.recovery_confirm"
    ) {
        params
            .as_object_mut()
            .unwrap()
            .extend(cloud.as_object().unwrap().clone());
    }
    params
}

async fn transfer_params(stream: &mut TcpStream, route: Route) -> Value {
    use engram_core::enrollment::*;
    let request = rpc(
        stream,
        route,
        "engram.enroll_request",
        json!({"accountId":"11".repeat(16)}),
    )
    .await;
    let request =
        engram_core::jwt::b64url_decode(request["requestBlob"].as_str().unwrap()).unwrap();
    let challenge = build_challenge(&request, [4; 32], [5; 32])
        .unwrap()
        .challenge_wire;
    let transfer = EnrollmentTransfer {
        account_id: [0x11; 16],
        keyset_id: [2; 16],
        bmks: vec![(0, [3; 32])],
        genesis_wire: vec![4],
        control_records: vec![vec![4]],
        last_data_root: vec![5; 32],
        last_control_root: [6; 32],
        token_roots: vec![],
        retired_terminal_roots: vec![],
    };
    let approve = seal_approve_blob(&request, &challenge, [5; 32], &transfer).unwrap();
    json!({"challengeBlob":engram_core::jwt::b64url_encode(&challenge),"approveBlob":engram_core::jwt::b64url_encode(&approve)})
}

/// Whether the prompt says that its files go into `path`. A temporary folder
/// can be so deep that the prompt leaves out the middle of its path.
fn shows_path(text: &str, path: &Value) -> bool {
    let path = path.as_str().unwrap();
    let (_, rest) = text
        .split_once(" into \"")
        .expect("the prompt names a folder");
    let (shown, _) = rest.split_once('"').unwrap();
    match shown.split_once("...") {
        None => shown == path,
        Some((start, end)) => {
            start.len() > 3 && end.len() > 3 && path.starts_with(start) && path.ends_with(end)
        }
    }
}

async fn decline_preserves_state(method: &str, kind: Setup) {
    let script = format!("{}decline\n", "approve\n".repeat(kind.approvals()));
    let (daemon, _module, mut stream, route) = fixture(&script, None).await;
    let code = setup(&daemon, &mut stream, route, kind).await;
    let params = if matches!(kind, Setup::Transfer) {
        transfer_params(&mut stream, route).await
    } else {
        ordinary_params(method, &daemon, code.as_deref())
    };
    let before = snapshot(&daemon);
    let shown = support::prompt_events(&daemon.operator_events).len();
    assert_eq!(
        shown,
        kind.approvals(),
        "setup approval must come from the scripted provider"
    );
    let error = refused(
        &mut stream,
        route,
        method,
        params.clone(),
        "operator_declined",
    )
    .await;
    assert_eq!(error["detail"]["daemonCode"], "operator_declined");
    assert_eq!(
        snapshot(&daemon),
        before,
        "{method}: declined approval changed disk or store state"
    );
    let prompts = support::prompt_events(&daemon.operator_events);
    assert_eq!(
        prompts.len(),
        shown + 1,
        "{method} must show its own scripted prompt"
    );
    let text = prompts.last().unwrap()["text"].as_str().unwrap();
    assert!(
        text.starts_with("approve a request from Backup and Restore: "),
        "{text}"
    );
    assert!(text.ends_with("(requested by a local program)"), "{text}");
    if let Some(code) = code {
        assert!(
            !text.contains(&code),
            "recovery codes must not enter presence prompts"
        );
    }
    match method {
        "restore.run" => {
            assert!(text.contains("Context and Memory Manager"), "{text}");
            let target = &params["targetRoot"];
            assert!(
                shows_path(text, target),
                "restore confirmation for {target}: {text}"
            );
            assert!(text.contains("existing files are replaced or deleted, without a copy"));
        }
        "engram.retention_set" => {
            assert!(text.contains("3 generations"));
            assert!(text.contains("7 days"));
        }
        "engram.quota_set" => assert!(text.contains("4096 bytes")),
        "engram.export_generation" => assert!(shows_path(text, &params["dir"])),
        _ => {}
    }
}

macro_rules! decline_case {
    ($name:ident, $method:literal, $setup:ident) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() {
            if support::run_as_ckdev_test() {
                return;
            }
            let _kdf_slot = support::kdf();
            decline_preserves_state($method, Setup::$setup).await;
        }
    };
}

decline_case!(
    decline_enroll_preserves_store_and_disk,
    "engram.enroll",
    Empty
);
decline_case!(
    decline_recover_preserves_store_and_disk,
    "engram.recover",
    Empty
);
decline_case!(
    decline_recovery_confirm_preserves_store_and_disk,
    "engram.recovery_confirm",
    PendingRecovery
);
decline_case!(
    decline_enroll_approve_preserves_store_and_disk,
    "engram.enroll_approve",
    Enrolled
);
decline_case!(
    decline_enroll_complete_preserves_store_and_disk,
    "engram.enroll_complete",
    Transfer
);
#[test]
fn decline_revoke_preserves_store_and_disk() {
    use engram_worker_harness::proxy::RecordingProxy;

    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let proxy = RecordingProxy::start("http://127.0.0.1:1".into()).unwrap();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            for legacy in [false, true] {
                let (daemon, _module, mut stream, route) =
                    fixture("approve\ndecline\n", None).await;
                daemon.vault.state().no_recovery_key = legacy;
                let enrolled = rpc(
                    &mut stream,
                    route,
                    "engram.enroll",
                    json!({"localOnly":true}),
                )
                .await;
                assert_eq!(enrolled["complete"], true);
                assert_eq!(enrolled["recoveryCode"].is_string(), legacy);
                let dir = home(&daemon);
                let keystore = std::fs::read(dir.join("keystore.json")).unwrap();
                let state: Value = serde_json::from_slice(&keystore).unwrap();
                let wrapper =
                    serde_json::from_value::<Vec<u8>>(state["wrapper_wire"].clone()).unwrap();
                let frame = engram_core::wrapper::parse_wrapper_frame(&wrapper).unwrap();
                assert_eq!(frame.recovery_key_id.is_none(), legacy);
                let before = snapshot(&daemon);
                // Where SQLite permits another process to read its open files,
                // also check the database and WAL bytes, not just the rows.
                #[cfg(unix)]
                let read_store = || {
                    ["store.db", "store.db-wal"].map(|name| match std::fs::read(dir.join(name)) {
                        Ok(bytes) => Some(bytes),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                        Err(error) => panic!("reading {name}: {error}"),
                    })
                };
                #[cfg(unix)]
                let store = read_store();
                assert_eq!(support::prompt_events(&daemon.operator_events).len(), 1);
                let device = "22".repeat(16);
                let error = refused(
                    &mut stream,
                    route,
                    "engram.revoke",
                    json!({"confirm":true,"devicePseudonym":device,"workerUrl":proxy.url()}),
                    "operator_declined",
                )
                .await;
                assert_eq!(error["detail"]["daemonCode"], "operator_declined");
                let requests = proxy.take_requests();
                assert!(requests.is_empty(), "declined revoke sent {requests:?}");
                assert_eq!(std::fs::read(dir.join("keystore.json")).unwrap(), keystore);
                #[cfg(unix)]
                assert!(
                    read_store() == store,
                    "declined revoke changed the SQLite database or WAL"
                );
                assert_eq!(
                    snapshot(&daemon),
                    before,
                    "declined revoke changed disk or store state"
                );
                let prompts = support::prompt_events(&daemon.operator_events);
                assert_eq!(prompts.len(), 2, "revoke must ask exactly once");
                let text = prompts[1]["text"].as_str().unwrap();
                assert!(
                    text.starts_with("approve a request from Backup and Restore: "),
                    "{text}"
                );
                assert!(text.ends_with("(requested by a local program)"), "{text}");
                // This computer's name was never read, so the question shows the
                // start of its ID.
                let removal = "remove computer 22222222";
                if let Some(code) = enrolled["recoveryCode"].as_str() {
                    assert!(
                        text.contains(&format!("{removal} from your backups")),
                        "{text}"
                    );
                    assert!(text.contains("show a new recovery code"), "{text}");
                    assert!(
                        !text.contains(code),
                        "recovery codes must not enter presence prompts"
                    );
                } else {
                    assert!(
                        text.contains(&format!("{removal} and change the backup keys")),
                        "{text}"
                    );
                    assert!(text.contains("your recovery key still works"), "{text}");
                    assert!(text.contains("Move its Fonsos first"), "{text}");
                }
            }
        });
}
decline_case!(
    decline_purge_preserves_store_and_disk,
    "engram.purge",
    Enrolled
);
decline_case!(
    decline_unenroll_preserves_store_and_disk,
    "engram.unenroll",
    PurgedEnrollment
);
decline_case!(
    decline_retention_set_preserves_store_and_disk,
    "engram.retention_set",
    Enrolled
);
decline_case!(
    decline_quota_set_preserves_store_and_disk,
    "engram.quota_set",
    Enrolled
);
decline_case!(
    decline_export_generation_preserves_store_and_disk,
    "engram.export_generation",
    Enrolled
);
decline_case!(
    decline_retirement_backfill_preserves_store_and_disk,
    "engram.generation_retirement_backfill",
    Retirement
);
decline_case!(
    decline_restore_run_preserves_store_and_disk,
    "restore.run",
    Restore
);
decline_case!(
    decline_force_take_preserves_store_and_disk,
    "session.force_take",
    Session
);
decline_case!(
    decline_park_repair_preserves_store_and_disk,
    "session.park_repair",
    Parked
);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approval_is_never_cached_for_legacy_confirmation_retries() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let (daemon, _module, mut stream, route) = fixture("approve\napprove\napprove\n", None).await;
    let code = setup(&daemon, &mut stream, route, Setup::PendingRecovery)
        .await
        .unwrap();
    let params = json!({"recoveryCode": code});
    let first = rpc(
        &mut stream,
        route,
        "engram.recovery_confirm",
        params.clone(),
    )
    .await;
    assert_eq!(first["complete"], true);
    assert_eq!(support::prompt_events(&daemon.operator_events).len(), 2);
    refused(
        &mut stream,
        route,
        "engram.recovery_confirm",
        params,
        "no_confirmation_pending",
    )
    .await;
    let prompts = support::prompt_events(&daemon.operator_events);
    assert_eq!(
        prompts.len(),
        3,
        "a second confirmation needs its own approval, even with no work left"
    );
    assert!(prompts
        .iter()
        .all(|event| !event["text"].as_str().unwrap().contains(&code)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unavailable_presence_preserves_store_and_disk() {
    if support::run_as_ckdev_test() {
        return;
    }
    let (daemon, _module, mut stream, route) = fixture("unavailable\n", None).await;
    let before = snapshot(&daemon);
    let error = refused(
        &mut stream,
        route,
        "engram.enroll",
        json!({"localOnly":true}),
        "operator_presence_unavailable",
    )
    .await;
    assert_eq!(
        error["detail"]["daemonCode"],
        "operator_presence_unavailable"
    );
    assert_eq!(error["detail"]["reason"], "provider_error");
    assert_eq!(snapshot(&daemon), before);
    assert!(!home(&daemon).join("keystore.json").exists());
    assert_eq!(support::prompt_events(&daemon.operator_events).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hung_presence_times_out_without_enrollment() {
    if support::run_as_ckdev_test() {
        return;
    }
    let limits = subc_daemon::operator_confirm::OperatorLimits {
        prompt_timeout: Duration::from_millis(100),
        stuck_grace: Duration::from_millis(100),
        ..Default::default()
    };
    let (daemon, _module, mut stream, route) = fixture("hang\n", Some(limits)).await;
    let before = snapshot(&daemon);
    refused(
        &mut stream,
        route,
        "engram.enroll",
        json!({"localOnly":true}),
        "operator_presence_unavailable",
    )
    .await;
    assert_eq!(snapshot(&daemon), before);
    assert!(!home(&daemon).join("keystore.json").exists());
    assert_eq!(support::prompt_events(&daemon.operator_events).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_requests_do_not_consume_any_presence_prompt() {
    if support::run_as_ckdev_test() {
        return;
    }
    let root = tempfile::Builder::new()
        .prefix("op")
        .tempdir_in(support::temp_root())
        .unwrap();
    // Simulate an earlier test process leaving a prompt behind and the OS
    // reusing its PID. Each process started its fixture counter at zero.
    let old_dir = root
        .path()
        .join(format!("engram-e2e-daemon-{}-0", std::process::id()));
    cortexkit_lease::create_private_dir(&old_dir).unwrap();
    let stale_events = old_dir.join("operator.events");
    let stale_prompt = "{\"event\":\"prompt_shown\",\"text\":\"previous ckdev prompt\"}\n";
    std::fs::write(&stale_events, stale_prompt).unwrap();

    let daemon = support::start_daemon_with_operator_script_in(root.path(), "decline\n").await;
    assert!(daemon.temp_dir.starts_with(root.path()));
    let (daemon, _module, mut stream, route) = support::open_route_on(daemon).await;
    let before = snapshot(&daemon);
    for (method, params) in [
        ("engram.enroll", json!({"localOnly":"true"})),
        (
            "engram.recover",
            json!({"accountId":"bad","recoveryCode":"bad"}),
        ),
        ("engram.recovery_confirm", json!({"recoveryCode":"bad"})),
        (
            "engram.enroll_approve",
            json!({"confirm":true,"challengeId":"AQ"}),
        ),
        (
            "engram.enroll_complete",
            json!({"challengeBlob":"AQ","approveBlob":"!"}),
        ),
        (
            "engram.revoke",
            json!({"confirm":true,"devicePseudonym":"bad"}),
        ),
        ("engram.purge", json!({"confirmPhrase":"yes"})),
        ("engram.unenroll", json!({"confirmPhrase":"yes"})),
        ("engram.retention_set", json!({"keepGenerations":0})),
        ("engram.quota_set", json!({"quotaBytes":-1})),
        (
            "engram.export_generation",
            json!({"generationSeq":1,"dir":""}),
        ),
        (
            "engram.generation_retirement_backfill",
            json!({"deviceSeq":1}),
        ),
        ("restore.run", json!({"targetRoot":42})),
        (
            "session.force_take",
            json!({"sessionRef":"55".repeat(16),"confirm":false}),
        ),
        ("session.park_repair", json!({"sessionRef":"55".repeat(16)})),
    ] {
        let frame = support::route_request(
            &mut stream,
            route,
            102,
            json!({"method":method,"params":params}),
        )
        .await;
        assert_eq!(frame.header.ty, FrameType::Error, "{method}");
        let error: Value = serde_json::from_slice(&frame.body).unwrap();
        assert!(
            !error["code"].as_str().unwrap().starts_with("operator_"),
            "{method}: {error}"
        );
        assert!(
            support::prompt_events(&daemon.operator_events).is_empty(),
            "{method} prompted on malformed arguments"
        );
        assert_eq!(
            snapshot(&daemon),
            before,
            "{method} changed state on malformed arguments"
        );
    }
    refused(
        &mut stream,
        route,
        "engram.enroll",
        json!({"localOnly":true}),
        "operator_declined",
    )
    .await;
    assert_eq!(
        support::prompt_events(&daemon.operator_events).len(),
        1,
        "the unconsumed scripted answer must still be reachable"
    );
    assert_eq!(snapshot(&daemon), before);
    assert_eq!(std::fs::read_to_string(stale_events).unwrap(), stale_prompt);
}
