//! Engram's keys in the vault, end to end through the real claustrum client:
//! the pinned wire samples, where an enrolled engram keeps its keys, the
//! migration of a keystore written before the keys moved, and how each vault
//! failure reaches engram's callers.

use crate::support::{self, stub_vault};

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::Digest;
use subc_protocol::FrameType;
use tokio::net::TcpStream;

use stub_vault::{handle, refusal, Scripted, StubItem, StubReply, VaultState};
use support::*;

/// Copied verbatim from claustrum at tag `module-secret-vectors-v1` (commit
/// 072d876ddbcc14de9682dcd52ac06288132bb42f),
/// `crates/credentials-module/tests/fixtures/module_secret_wire_contract.json`.
const FIXTURE: &[u8] = include_bytes!("../fixtures/module_secret_wire_contract.json");
const FIXTURE_SHA256: &str = "d41f3d2b2fdec3a9904fe2783484de0409422face908567ece7f47b8ebaa23d2";

fn fixture() -> Value {
    serde_json::from_slice(FIXTURE).unwrap()
}

/// A sample as the wire carries it: compact JSON, keys in order.
fn sample(group: &str, case: &str) -> Vec<u8> {
    serde_json::to_vec(&fixture()[group][case]).unwrap()
}

fn response(reply: StubReply) -> Vec<u8> {
    match reply {
        StubReply::Response(body) => body,
        other => panic!("expected a response, got {other:?}"),
    }
}

#[test]
fn the_fixture_is_claustrums_tagged_copy() {
    let digest = sha2::Sha256::digest(FIXTURE);
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hex, FIXTURE_SHA256);
}

/// The stand-in vault answers each request exactly as the pinned samples say
/// claustrum does, so engram's tests exercise the client against the
/// producer's own bytes.
#[test]
fn the_stub_vault_answers_with_the_pinned_samples_byte_for_byte() {
    let item = |version, value: &[u8], protected| StubItem {
        version,
        value: value.to_vec(),
        protected,
        corrupt: false,
    };
    // The samples' state: `key` at version 2 holding [4, 5], and a protected
    // item at version 1 holding [6].
    let seeded = || VaultState {
        items: [
            ("key".to_string(), item(2, &[4, 5], false)),
            ("protected".to_string(), item(1, &[6], true)),
        ]
        .into(),
        ..Default::default()
    };
    let request = |method: &str, params: Value| json!({"method": method, "params": params});

    let mut state = seeded();
    assert_eq!(
        response(handle(
            &mut state,
            &request("module_secret.list", json!({}))
        )),
        sample("success", "list")
    );
    assert_eq!(
        response(handle(
            &mut state,
            &request("module_secret.get", json!({"name": "key"}))
        )),
        sample("success", "get")
    );
    assert_eq!(
        response(handle(
            &mut state,
            &request("module_secret.get", json!({"name": "protected"}))
        )),
        sample("success", "get_protected")
    );
    state.items.get_mut("key").unwrap().corrupt = true;
    assert_eq!(
        response(handle(
            &mut state,
            &request("module_secret.list", json!({}))
        )),
        sample("success", "list_corrupt")
    );
    assert_eq!(
        response(handle(
            &mut state,
            &request("module_secret.get", json!({"name": "key"}))
        )),
        sample("refusals", "corrupt")
    );

    let mut empty = VaultState::default();
    assert_eq!(
        response(handle(
            &mut empty,
            &request("module_secret.list", json!({}))
        )),
        sample("success", "list_empty")
    );
    assert_eq!(
        response(handle(
            &mut empty,
            &request("module_secret.put", json!({"name": "key", "value": "BAU="}))
        )),
        sample("success", "create")
    );
    assert_eq!(
        response(handle(
            &mut empty,
            &request(
                "module_secret.put",
                json!({"name": "key", "value": "BAU=", "expected_version": 1})
            )
        )),
        sample("success", "replace")
    );
    assert_eq!(
        response(handle(
            &mut empty,
            &request(
                "module_secret.put",
                json!({"name": "protected", "value": "Bg==", "protected": true})
            )
        )),
        sample("success", "create_protected")
    );

    let mut state = seeded();
    assert_eq!(
        response(handle(
            &mut state,
            &request(
                "module_secret.put",
                json!({"name": "key", "value": "BAU=", "expected_version": 1})
            )
        )),
        sample("refusals", "module_secret_version_conflict")
    );
    assert_eq!(
        response(handle(
            &mut state,
            &request("module_secret.delete", json!({"name": "protected"}))
        )),
        sample("refusals", "module_secret_protected")
    );
    assert_eq!(
        response(handle(
            &mut state,
            &request("module_secret.get", json!({"name": "key", "extra": 1}))
        )),
        sample("refusals", "invalid_params")
    );
    assert_eq!(
        response(handle(
            &mut state,
            &request(
                "module_secret.delete",
                json!({"name": "key", "expected_version": 2})
            )
        )),
        sample("success", "delete")
    );
    assert_eq!(
        response(handle(
            &mut state,
            &request("module_secret.get", json!({"name": "key"}))
        )),
        sample("refusals", "not_found")
    );
    state.item_limit = Some(1);
    assert_eq!(
        response(handle(
            &mut state,
            &request(
                "module_secret.put",
                json!({"name": "other", "value": "BAU="})
            )
        )),
        sample("refusals", "module_secret_limit")
    );
    for code in ["vault_locked", "store_error"] {
        assert_eq!(response(refusal(code)), sample("refusals", code));
    }
    // Every refusal sample is covered above or by `refusal` directly.
    assert_eq!(fixture()["refusals"].as_object().unwrap().len(), 8);
}

fn keystore_path(daemon: &TestDaemon) -> PathBuf {
    daemon
        .temp_dir
        .join("data/cortexkit")
        .join(MODULE_ID)
        .join("keystore.json")
}

fn keystore_json(daemon: &TestDaemon) -> serde_json::Map<String, Value> {
    serde_json::from_slice::<Value>(&std::fs::read(keystore_path(daemon)).unwrap())
        .unwrap()
        .as_object()
        .unwrap()
        .clone()
}

const SECRET_FIELDS: [&str; 3] = ["device_seed", "pending_device_seed", "bmks"];

fn has_secret_field(daemon: &TestDaemon) -> bool {
    let body = keystore_json(daemon);
    SECRET_FIELDS.iter().any(|name| body.contains_key(*name))
}

async fn enroll_locally(consumer: &mut TcpStream, route: (u16, u32)) {
    let frame = route_request(
        consumer,
        route,
        3,
        json!({ "method": "engram.enroll", "params": { "localOnly": true } }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "engram.enroll: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["complete"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vault_recovery_seal_is_called_with_engram_own_admission() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
    let claims = engram_core::jwt::b64url_encode(br#"{"sub":"11111111111111111111111111111111"}"#);
    let request = json!({
        "method": "engram.enroll",
        "params": {"accountJwt": format!("h.{claims}.s"), "quotaBytes": 1024},
    });
    daemon.vault.state().no_recovery_key = true;
    let refused = route_request(&mut consumer, route, 3, request.clone()).await;
    assert_eq!(refused.header.ty, FrameType::Error);
    assert_eq!(
        serde_json::from_slice::<Value>(&refused.body).unwrap()["code"],
        "recovery_key_missing"
    );
    assert!(!keystore_path(&daemon).exists());

    daemon.vault.state().no_recovery_key = false;
    let frame = route_request(&mut consumer, route, 4, request).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let reply: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(reply["result"]["complete"], true);
    assert!(reply["result"].get("recoveryCode").is_none());
    let vault = daemon.vault.state();
    let calls = vault
        .calls
        .iter()
        .filter(|call| call.method == "recovery.derived_key")
        .collect::<Vec<_>>();
    assert_eq!(calls.len(), 2);
    for call in calls {
        assert_eq!(call.params, json!({"purpose": "engram/recovery-copy/v1"}));
        assert!(call.own_claim);
        assert_eq!(
            call.principal,
            Some(subc_protocol::Principal::Reserved {
                module_id: "engram".into()
            })
        );
    }
}

async fn backup_status(consumer: &mut TcpStream, route: (u16, u32), corr: u64) -> Value {
    let frame = route_request(
        consumer,
        route,
        corr,
        json!({ "method": "backup.status", "params": {} }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "backup.status: {}",
        String::from_utf8_lossy(&frame.body)
    );
    serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
}

fn vault_keys(daemon: &TestDaemon) -> StubItem {
    daemon
        .vault
        .state()
        .items
        .get("keys")
        .cloned()
        .expect("the vault holds engram's keys")
}

/// An enrolled engram's keys are in the vault as a format 1 item it reached
/// with its own claim, never protected, and the keystore holds none. A
/// keystore written before the keys moved migrates on the next start, ending
/// with the same keys in the vault and none in the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enrolled_keys_live_in_the_vault_and_a_legacy_keystore_migrates() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let (daemon, module, mut consumer, route) = open_engram_route_with_storage().await;
    enroll_locally(&mut consumer, route).await;

    let keys = vault_keys(&daemon);
    assert!(!keys.protected, "unenroll must be able to delete the keys");
    assert!(
        keys.value.starts_with(b"{\"format\":1,\"account_id\":\""),
        "{}",
        String::from_utf8_lossy(&keys.value)
    );
    assert!(!has_secret_field(&daemon), "the keystore holds no secret");
    assert!(
        daemon.vault.state().calls.iter().all(|call| call.own_claim),
        "every vault call is engram's own claim"
    );
    assert!(
        daemon
            .vault
            .state()
            .calls
            .iter()
            .all(|call| call.params.get("protected").is_none()),
        "engram never sets protected"
    );

    // Put the keystore back in the shape a pre-vault build wrote, and leave
    // the vault without keys, as on the first start of the new build.
    let mut legacy = keystore_json(&daemon);
    legacy.extend(stub_vault::legacy_secret_fields(&keys.value));
    std::fs::write(
        keystore_path(&daemon),
        serde_json::to_vec_pretty(&legacy).unwrap(),
    )
    .unwrap();
    daemon.vault.state().items.clear();
    let (_module, mut consumer, route) = crash_and_restart_engram_route(&daemon, module).await;

    assert_eq!(
        backup_status(&mut consumer, route, 10).await["keystoreError"],
        Value::Null
    );
    let migrated = vault_keys(&daemon);
    assert_eq!(migrated.value, keys.value, "the same keys, byte for byte");
    assert!(
        !has_secret_field(&daemon),
        "the migration stripped the file"
    );
}

/// A vault that predates module secrets (`unknown_method`), a locked vault, a
/// failing vault store, and a vault that does not admit engram (`not_found`
/// on `list`) all leave engram's keys unavailable, never missing and never
/// "not enrolled"; engram serves them again once the vault answers, without a
/// restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vault_failures_reach_callers_as_unavailable_keys() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let (daemon, mut module, mut consumer, route) = open_engram_route_with_storage().await;
    enroll_locally(&mut consumer, route).await;

    let scripts = [
        (
            "unknown_method",
            Scripted::Error {
                code: "unknown_method".into(),
                message: "unknown method 'module_secret.list'".into(),
            },
        ),
        (
            "vault_locked",
            Scripted::Response(sample("refusals", "vault_locked")),
        ),
        (
            "store_error",
            Scripted::Response(sample("refusals", "store_error")),
        ),
        (
            "not_found",
            Scripted::Response(sample("refusals", "not_found")),
        ),
    ];
    let bytes = std::fs::read(keystore_path(&daemon)).unwrap();
    let keys = vault_keys(&daemon);
    for (code, script) in scripts {
        {
            let mut vault = daemon.vault.state();
            vault.calls.clear();
            vault.script = Some(script);
        }
        // Start with a cold cache for each refusal. Recovery below must
        // happen with this same process and without any operator request.
        let (restarted, mut consumer, route) =
            crash_and_restart_engram_route(&daemon, module).await;
        module = restarted;
        let status = backup_status(&mut consumer, route, 10).await;
        assert_eq!(status["enrolled"], true);
        assert_eq!(status["storeReady"], true);
        assert_eq!(status["roster"]["enrolledDevices"], 1);
        let error = status["keystoreError"].as_str().unwrap();
        assert!(error.starts_with("keys_unavailable:"), "{error}");
        assert!(error.contains(code), "{code}: {error}");
        let refused = route_request(
            &mut consumer,
            route,
            11,
            json!({ "method": "backup.publish", "params": {} }),
        )
        .await;
        assert_eq!(refused.header.ty, FrameType::Error);
        let body: Value = serde_json::from_slice(&refused.body).unwrap();
        assert_eq!(body["code"], "keys_unavailable", "{body}");
        let local = route_request(
            &mut consumer,
            route,
            13,
            json!({ "method": "session.status", "params": {} }),
        )
        .await;
        assert_eq!(local.header.ty, FrameType::Response);
        let body: Value = serde_json::from_slice(&local.body).unwrap();
        assert_eq!(body["result"]["sessions"], json!([]));
        assert_eq!(std::fs::read(keystore_path(&daemon)).unwrap(), bytes);
        assert_eq!(vault_keys(&daemon), keys);
        {
            let mut vault = daemon.vault.state();
            assert!(vault
                .calls
                .iter()
                .all(|call| call.method == "module_secret.list"));
            vault.script = None;
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        while !daemon
            .vault
            .state()
            .calls
            .iter()
            .any(|call| call.method == "module_secret.get")
        {
            assert!(
                Instant::now() < deadline,
                "the background retry did not read the keys after {code}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // The stub records get just before replying. Allow it to finish in
        // engram before checking that the key error was cleared.
        loop {
            let status = backup_status(&mut consumer, route, 12).await;
            if status["keystoreError"].is_null() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the keys did not come back after {code}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// A hex string as bytes.
fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat()
}

/// The keys a `keys` item value holds, named for the scan's report.
fn secrets_of(keys: &Value) -> Vec<(String, Vec<u8>)> {
    let mut secrets = vec![(
        "device_seed".to_string(),
        unhex(keys["device_seed"].as_str().unwrap()),
    )];
    if let Some(pending) = keys["pending_device_seed"].as_str() {
        secrets.push(("pending_device_seed".to_string(), unhex(pending)));
    }
    for pair in keys["bmks"].as_array().unwrap() {
        secrets.push((
            format!("bmk epoch {}", pair[0]),
            unhex(pair[1].as_str().unwrap()),
        ));
    }
    secrets
}

/// A running engram whose keystore held a pending rekey seed and three BMK
/// epochs migrates them into the vault, and afterwards no file it wrote holds
/// any of them: not its state file, staging or ledger in the managed store,
/// and not its captured log, in any encoding the scan knows. The same scan
/// flags every key in the keystore file as it was before the migration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_file_engram_writes_holds_a_key_after_migration() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let (daemon, module, mut consumer, route) = open_engram_route_with_storage().await;
    enroll_locally(&mut consumer, route).await;

    // The enrolled keys plus a pending rekey seed and two more BMK epochs, in
    // a keystore of the shape a build from before the keys moved wrote.
    let mut keys: Value = serde_json::from_slice(&vault_keys(&daemon).value).unwrap();
    keys["pending_device_seed"] = json!(hex(blake3::hash(b"a pending rekey seed").as_bytes()));
    let bmks = keys["bmks"].as_array_mut().unwrap();
    for epoch in [1u32, 2] {
        let bmk = blake3::hash(format!("bmk {epoch}").as_bytes());
        bmks.push(json!([epoch, hex(bmk.as_bytes())]));
    }
    let secrets = secrets_of(&keys);
    assert_eq!(secrets.len(), 5, "device seed, pending seed, three BMKs");
    let mut legacy = keystore_json(&daemon);
    legacy.extend(stub_vault::legacy_secret_fields(
        &serde_json::to_vec(&keys).unwrap(),
    ));
    std::fs::write(
        keystore_path(&daemon),
        serde_json::to_vec_pretty(&legacy).unwrap(),
    )
    .unwrap();
    daemon.vault.state().items.clear();
    let before = support::secret_scan::scan_file(&keystore_path(&daemon), &secrets);
    for (name, _) in &secrets {
        assert!(
            before.iter().any(|finding| finding.secret == *name),
            "the legacy keystore's {name} is flagged: {before:?}"
        );
    }
    let (module, mut consumer, route) = crash_and_restart_engram_route(&daemon, module).await;
    assert_eq!(
        backup_status(&mut consumer, route, 10).await["keystoreError"],
        Value::Null
    );
    let migrated: Value = serde_json::from_slice(&vault_keys(&daemon).value).unwrap();
    assert_eq!(migrated, keys, "the vault holds the planted keys");
    assert!(!has_secret_field(&daemon));

    // A capture after the migration writes staging and the ledger.
    let source = daemon.temp_dir.join("src");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/a.toml"), b"alpha = 1\n").unwrap();
    let descriptor = daemon.temp_dir.join("engram-catalog.json");
    std::fs::write(
        &descriptor,
        r#"{"schema_version":1,"module_id":"configs","entries":[
            {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}
        ]}"#,
    )
    .unwrap();
    let frame = route_request(
        &mut consumer,
        route,
        11,
        json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "captureOnly": true,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "backup.run: {}",
        String::from_utf8_lossy(&frame.body)
    );

    // Everything engram wrote: its data directory with the log in it and the
    // managed store live under `data`; its stderr is captured under
    // `module-logs`.
    let data = daemon.temp_dir.join("data");
    let logs = daemon.temp_dir.join("module-logs");
    assert!(keystore_path(&daemon).is_file());
    assert!(logs.join("engram.stderr.log").is_file());
    assert!(
        support::log_lines(&daemon.temp_dir)
            .iter()
            .any(|line| line.contains("a backup is done")),
        "the log that is scanned below covers the backup"
    );
    assert!(support::secret_scan::file_count(&data) > 2);
    let keystore = keystore_path(&daemon);
    let lease =
        support::secret_scan::sqlite_store_lease(keystore.parent().unwrap(), MODULE_ID, "default");
    let mut live = support::secret_scan::scan_live_tree(&data, &secrets, &lease);
    live.extend(support::secret_scan::scan_tree(&logs, &secrets));
    assert!(
        live.is_empty(),
        "keys in files before module stop: {live:?}"
    );

    module.stop().await;
    support::secret_scan::assert_store_lease_present(&lease);
    assert!(support::secret_scan::file_count(&data) > 2);
    let mut after = support::secret_scan::scan_tree(&data, &secrets);
    after.extend(support::secret_scan::scan_tree(&logs, &secrets));
    assert!(after.is_empty(), "keys in files engram wrote: {after:?}");
}
