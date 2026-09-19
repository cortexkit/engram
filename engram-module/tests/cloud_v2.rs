#![forbid(unsafe_code)]

mod support;

use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
};

use ed25519_dalek::SigningKey;
use engram_worker_harness::{
    hex, runtime_availability, RuntimeAvailability, V2Credential, WorkerHarness,
};
use serde_json::Value;
use subc_protocol::FrameType;

use support::{open_engram_route_with_storage, route_request};

fn required_runtime() -> Option<std::path::PathBuf> {
    match runtime_availability() {
        RuntimeAvailability::Available(path) => Some(path),
        RuntimeAvailability::Missing(reason) => {
            let required = std::env::var("ENGRAM_REAL_WORKER_REQUIRED")
                .ok()
                .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
            if required {
                panic!("A0 required real-Worker runtime is absent: {reason}");
            }
            eprintln!("SKIP cloud_v2: real-Worker runtime is absent: {reason}");
            None
        }
    }
}

async fn rpc(
    stream: &mut tokio::net::TcpStream,
    route: (u16, u32),
    corr: u64,
    method: &str,
    params: Value,
) -> Value {
    let frame = route_request(
        stream,
        route,
        corr,
        serde_json::json!({ "method": method, "params": params }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{method} failed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    serde_json::from_slice(&frame.body).unwrap()
}

fn bytes<const N: usize>(value: &Value, field: &str) -> [u8; N] {
    let values = value[field].as_array().expect("keystore byte array");
    assert_eq!(values.len(), N, "keystore {field} length");
    std::array::from_fn(|index| values[index].as_u64().unwrap() as u8)
}

#[test]
fn enroll_capture_publish_incremental_reuse_and_restore_from_real_worker() {
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xC2; 16];
    let mut worker_client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = worker_client.account_jwt().to_string();
    let worker_url = worker.base_url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
    let enrolled = rpc(
        &mut consumer,
        route,
        10,
        "engram.enroll",
        serde_json::json!({
            "accountJwt": account_jwt,
            "quotaBytes": 96_u64 * 1024 * 1024 * 1024,
        }),
    )
    .await;
    assert_eq!(enrolled["result"]["account"], hex(&account_id));
    let recovery_code = enrolled["result"]["recoveryCode"].as_str().unwrap();
    rpc(
        &mut consumer,
        route,
        11,
        "engram.recovery_confirm",
        serde_json::json!({ "recoveryCode": recovery_code }),
    )
    .await;

    let source = daemon.temp_dir.join("source");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/stable.bin"), vec![0x51; 180_000]).unwrap();
    std::fs::write(source.join("tree/changing.txt"), b"first generation\n").unwrap();
    let descriptor = daemon.temp_dir.join("engram-catalog.json");
    std::fs::write(
        &descriptor,
        r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
    )
    .unwrap();

    let cloud_params = |descriptor: &std::path::Path, source: &std::path::Path| {
        serde_json::json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": worker_url,
            "accountJwt": worker_client.account_jwt(),
        })
    };
    let first = rpc(
        &mut consumer,
        route,
        12,
        "backup.run",
        cloud_params(&descriptor, &source),
    )
    .await;
    assert_eq!(first["result"]["published"], true, "{first}");

    let status = rpc(
        &mut consumer,
        route,
        13,
        "backup.status",
        serde_json::json!({
            "workerUrl": worker_url,
            "accountJwt": worker_client.account_jwt(),
        }),
    )
    .await;
    let entries = status["result"]["lastGeneration"]["entries"]
        .as_array()
        .expect("backup.status.lastGeneration.entries[]");
    assert_eq!(entries.len(), 1, "{status}");

    std::fs::write(source.join("tree/changing.txt"), b"second generation\n").unwrap();
    let mut second_params = cloud_params(&descriptor, &source);
    second_params["testExpireFirstReservation"] = Value::Bool(true);
    let second = rpc(
        &mut consumer,
        route,
        14,
        "backup.run",
        second_params,
    )
    .await;
    assert_eq!(
        second["result"]["cloud"]["reservationRetries"].as_u64(),
        Some(1),
        "an expired initial reservation must be abandoned and replaced: {second}"
    );
    let reused = second["result"]["cloud"]["reusedObjects"]
        .as_u64()
        .expect("v2 publish reuse count");
    assert!(
        reused > 0,
        "incremental publish must classify Reuse: {second}"
    );

    let keystore: Value = serde_json::from_slice(
        &std::fs::read(daemon.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap(),
    )
    .unwrap();
    let device_seed = bytes::<32>(&keystore, "device_seed");
    let device_pseudonym = bytes::<16>(&keystore, "device_pseudonym");
    let control_head = bytes::<32>(&keystore, "control_head");
    let account_generation = keystore["account_generation"].as_u64().unwrap() as u32;
        let generations = tokio::task::block_in_place(|| {
            worker_client
                .mint_worker_token(
                    account_id,
                    &SigningKey::from_bytes(&device_seed),
                    control_head,
                    account_generation,
                )
                .expect("mint independent read token");
            worker_client
                .get_v2_with_header(
                    account_id,
                    "generations",
                    V2Credential::WorkerToken,
                    "x-engram-device-pseudonym",
                    &hex(&device_pseudonym),
                )
                .expect("GET /generations")
        });
    assert_eq!(generations.status, 200, "{}", generations.text());
        let generations_body = generations.json().unwrap();
        let rows = generations_body["rows"].as_array().unwrap();
    assert!(rows
        .iter()
        .any(|row| row["rank"] == 1 && row["commit_hash"].is_string()));
    assert!(rows
        .iter()
        .any(|row| row["rank"] == 2 && row["commit_hash"].is_string()));

    let staging = daemon.temp_dir.join("data/cortexkit/engram/staging");
    std::fs::remove_dir_all(&staging).expect("published staging exists");
    let restored = daemon.temp_dir.join("restored");
    rpc(
        &mut consumer,
        route,
        15,
        "restore.run",
        serde_json::json!({
            "generation": 1,
            "targetRoot": restored,
            "workerUrl": worker_url,
            "accountJwt": worker_client.account_jwt(),
        }),
    )
    .await;
    assert_eq!(
        std::fs::read(restored.join("configs_tree/changing.txt")).unwrap(),
        b"first generation\n"
    );
    });
}

struct VersionOneWorker {
    url: String,
    _thread: thread::JoinHandle<()>,
}

impl VersionOneWorker {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            for mut stream in listener.incoming().flatten().take(4) {
                let mut request = [0u8; 4096];
                let _ = stream.read(&mut request);
                let body = br#"{"status":"ok","version":1}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
                stream.write_all(body).unwrap();
            }
        });
        Self {
            url,
            _thread: handle,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rb2_preflight_refuses_version_one_before_cloud_mutation() {
    let worker = VersionOneWorker::start();
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
    let enrolled = rpc(
        &mut consumer,
        route,
        30,
        "engram.enroll",
        serde_json::json!({ "localOnly": true }),
    )
    .await;
    let code = enrolled["result"]["recoveryCode"].as_str().unwrap();
    rpc(
        &mut consumer,
        route,
        31,
        "engram.recovery_confirm",
        serde_json::json!({ "recoveryCode": code }),
    )
    .await;
    let source = daemon.temp_dir.join("rb2-source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("value"), b"rb2").unwrap();
    let descriptor = daemon.temp_dir.join("rb2-catalog.json");
    std::fs::write(
        &descriptor,
        r#"{"schema_version":1,"module_id":"rb2","entries":[{"entry_id":"rb2/value","class":"portable","mechanism":"filetree","path":"value"}]}"#,
    )
    .unwrap();
    let frame = route_request(
        &mut consumer,
        route,
        32,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": worker.url,
            "accountJwt": "not-used-before-version-preflight",
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], "cloud_plane_version_mismatch", "{body}");
}

/// RB-1 runs the export against the pre-v2 worker on purpose: it precedes the
/// worker deploy and only reads objects. So the export must NOT be gated by the
/// cloud-plane version preflight that refuses mutation above. The control arm
/// (`rb2_preflight_refuses_version_one_before_cloud_mutation`) proves the same
/// worker does refuse a mutating call; this arm proves the export gets past the
/// preflight and fails, if at all, on something later than the version.
#[tokio::test]
async fn rb1_export_is_not_gated_by_the_cloud_plane_version_preflight() {
    let worker = VersionOneWorker::start();
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
    let enrolled = rpc(
        &mut consumer,
        route,
        40,
        "engram.enroll",
        serde_json::json!({ "localOnly": true }),
    )
    .await;
    let code = enrolled["result"]["recoveryCode"].as_str().unwrap();
    rpc(
        &mut consumer,
        route,
        41,
        "engram.recovery_confirm",
        serde_json::json!({ "recoveryCode": code }),
    )
    .await;
    let dir = daemon.temp_dir.join("rb1-export");
    let frame = route_request(
        &mut consumer,
        route,
        42,
        serde_json::json!({ "method": "engram.export_generation", "params": {
            "generationSeq": 1,
            "dir": dir,
            "workerUrl": worker.url,
            "accountJwt": "not-used-before-version-preflight",
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_ne!(
        body["code"], "cloud_plane_version_mismatch",
        "export must not be refused on the worker version: {body}"
    );
}
