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
    let code = body["result"]["recoveryCode"].as_str().unwrap().to_string();
    let frame = route_request(
        consumer,
        route,
        4,
        json!({ "method": "engram.recovery_confirm", "params": { "recoveryCode": code } }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "engram.recovery_confirm: {}",
        String::from_utf8_lossy(&frame.body)
    );
}

async fn keystore_error(consumer: &mut TcpStream, route: (u16, u32), corr: u64) -> Value {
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
    serde_json::from_slice::<Value>(&frame.body).unwrap()["result"]["keystoreError"].clone()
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

/// The keys item's hex fields as the integer arrays a pre-vault keystore
/// file stored them in.
fn legacy_secret_fields(keys: &[u8]) -> serde_json::Map<String, Value> {
    let item: Value = serde_json::from_slice(keys).unwrap();
    let bytes = |hex: &Value| -> Value {
        let hex = hex.as_str().unwrap();
        json!((0..hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
            .collect::<Vec<u8>>())
    };
    let mut fields = serde_json::Map::new();
    fields.insert("device_seed".into(), bytes(&item["device_seed"]));
    if let Some(pending) = item.get("pending_device_seed") {
        fields.insert("pending_device_seed".into(), bytes(pending));
    }
    let bmks: Vec<Value> = item["bmks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| json!([pair[0], bytes(&pair[1])]))
        .collect();
    fields.insert("bmks".into(), json!(bmks));
    fields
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
    legacy.extend(legacy_secret_fields(&keys.value));
    std::fs::write(
        keystore_path(&daemon),
        serde_json::to_vec_pretty(&legacy).unwrap(),
    )
    .unwrap();
    daemon.vault.state().items.clear();
    let (_module, mut consumer, route) = crash_and_restart_engram_route(&daemon, module).await;

    assert_eq!(keystore_error(&mut consumer, route, 10).await, Value::Null);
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
    let (daemon, module, mut consumer, route) = open_engram_route_with_storage().await;
    enroll_locally(&mut consumer, route).await;

    let scripts = [
        Scripted::Error {
            code: "unknown_method".into(),
            message: "unknown method 'module_secret.list'".into(),
        },
        Scripted::Response(sample("refusals", "vault_locked")),
        Scripted::Response(sample("refusals", "store_error")),
        Scripted::Response(sample("refusals", "not_found")),
    ];
    daemon.vault.state().script = Some(scripts[0].clone());
    // A restart drops the keys engram holds in memory, so each status below
    // has to ask the vault.
    let (_module, mut consumer, route) = crash_and_restart_engram_route(&daemon, module).await;
    for (index, script) in scripts.iter().enumerate() {
        daemon.vault.state().script = Some(script.clone());
        let error = keystore_error(&mut consumer, route, 10 + index as u64).await;
        let text = error.as_str().unwrap_or_default();
        assert!(
            text.contains("backup keys are unavailable"),
            "{script:?}: {error}"
        );
        assert!(!text.contains("no backup keys"), "{script:?}: {error}");
    }

    daemon.vault.state().script = None;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if keystore_error(&mut consumer, route, 20).await == Value::Null {
            break;
        }
        assert!(Instant::now() < deadline, "the keys did not come back");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
