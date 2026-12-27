use std::time::Duration;

use serde_json::json;
use subc_protocol::{
    config::{ConfigLayer, ConfigLayerSnapshot, ConfigStatus, CONFIG_GATE_CAPABILITY},
    Frame, FrameType, PROTOCOL_VERSION,
};
use tokio::sync::mpsc;

use super::*;
use crate::{EngramState, HealthStatus};

const MODULE: &str = "engram";

// The registration exchange follows subc-client-rs 0.41.4, src/config/tests.rs:
// Sample::config_declaration, declared, and
// config_sdk_declares_fetches_applies_next_generation_and_nacks_without_losing_view.
// The literal envelope pins the bytes emitted by the SDK for the equivalent
// declaration; the schema itself is Engram's, not the sample module's.
#[tokio::test]
async fn declaration_schema_and_sdk_wire_bytes() {
    let path = crate::test_support::short_test_dir("declare").join("engram.jsonc");
    let mut rig = Rig::managed(&path);
    let declare = rig.next().await;
    let request: ConfigDeclareRequest = serde_json::from_slice(&declare.body).unwrap();
    // The SDK re-exports the same subc-config Schema the daemon uses.
    let schema = Schema::new(request.schema).expect("the daemon must accept the declared schema");
    assert_eq!(schema.defaults(), json!({"meteredUploadOptin":false}));
    let expected = format!(
        r#"{{"op":"config.declare","schema":{},"user_file":{},"project_dirs":[]}}"#,
        schema_json(),
        json!(path)
    );
    assert_eq!(declare.body, expected.as_bytes());
    let startup = crate::ModuleConfig {
        connection_file_path: path,
        module_id: MODULE.into(),
    };
    assert!(crate::hello_body(&startup)
        .control_ops
        .unwrap()
        .iter()
        .any(|op| op == subc_protocol::config::CONFIG_REVIEW_OP));
    rig.finish().await;
}

#[test]
fn metered_upload_optin_has_no_platform_filter_and_defaults_off() {
    let schema = schema();
    let setting = &schema.normalized()["properties"]["meteredUploadOptin"];
    assert_eq!(setting["default"], json!(false));
    assert!(setting.get("x-ck-platforms").is_none());
}

#[test]
fn backup_hour_is_validated_and_live_applied_to_the_scheduler() {
    use chrono::Timelike;
    use engram_core::scheduler::HOURLY_MS;
    let state = new_state();
    let mut inputs = crate::test_support::due_capture_inputs();
    inputs.now_ms = 1_772_780_100_000;
    inputs.last_full_capture_ms = inputs.now_ms - 13 * HOURLY_MS;
    let current_hour = chrono::DateTime::from_timestamp_millis(inputs.now_ms as i64)
        .unwrap()
        .with_timezone(&chrono::Local)
        .hour();
    let prepared = || {
        crate::capture::scheduler::prepare_scheduler_capture(&state, &inputs, |_| json!({}))
            .is_some()
    };
    for (generation, hour, due) in [(1, (current_hour + 1) % 24, false), (2, current_hour, true)] {
        let value = json!({"backupHour": hour});
        let review = review_value(value.clone());
        assert!(review.refusals.is_empty());
        let change = review
            .fields
            .iter()
            .find(|field| field.path == "/backupHour")
            .unwrap();
        assert_eq!(change.new, RecordedValue::new(json!(hour)));
        assert_eq!(change.apply, ApplyKind::Live);
        config_apply(
            &state.settings,
            MODULE,
            &ConfigView::new(
                generation,
                value,
                Default::default(),
                vec![],
                ConfigStatus::Active,
            ),
        )
        .unwrap();
        assert_eq!(prepared(), due);
    }
    for invalid in [json!(-1), json!(24), json!(2.5), json!("2"), Value::Null] {
        assert!(!review_value(json!({"backupHour": invalid}))
            .refusals
            .is_empty());
    }
    let removed = view(3, ConfigStatus::Active, None);
    config_apply(&state.settings, MODULE, &removed).unwrap();
    assert!(
        !prepared(),
        "removing the preference restores the 24-hour cadence"
    );
}

fn review_value(value: Value) -> ConfigReviewReply {
    review_with_base(
        ConfigLayer::User,
        Some(value.to_string().into_bytes()),
        None,
    )
}

fn review_with_base(
    layer: ConfigLayer,
    bytes: Option<Vec<u8>>,
    base: Option<ConfigView>,
) -> ConfigReviewReply {
    let generation = base.as_ref().map_or(0, |v| v.generation);
    config_review(
        MODULE,
        ConfigReviewRequest::new(
            generation,
            vec![ConfigLayerSnapshot::file(
                MODULE,
                layer,
                "/isolated/engram.jsonc",
                bytes,
            )],
            base,
        ),
    )
}

#[test]
fn review_refuses_invalid_shapes_and_unknown_keys_by_name() {
    // Removed setting names get exactly the refusal an unknown key gets, with
    // the key named in the pointer, rather than a special rule or silent drop.
    let unknown = review_value(json!({"workerURL":"https://example.com"}));
    assert!(unknown.fields.is_empty());
    assert_eq!(unknown.refusals.len(), 1, "{:?}", unknown.refusals);
    assert_eq!(unknown.refusals[0].code, "value_invalid");
    assert_eq!(unknown.refusals[0].paths, ["/workerURL"]);
    assert!(unknown.refusals[0]
        .reasons
        .iter()
        .any(|why| why.contains("declared schema")));

    for (value, path) in [
        (json!({"jwtPath":null}), "/jwtPath"),
        (json!({"jwtPath":"retired.jwt"}), "/jwtPath"),
        (json!({"workspaceRoots":[]}), "/workspaceRoots"),
        (
            json!({"restoreKinds":{"session":[{"module":"broca"}]}}),
            "/restoreKinds",
        ),
        (json!({"restoreKinds":[]}), "/restoreKinds"),
        (json!({"workerUrl":"https://worker.example"}), "/workerUrl"),
        (json!({"workerUrl":""}), "/workerUrl"),
        (json!({"workerURL":"https://example.com"}), "/workerURL"),
    ] {
        let reply = review_value(value.clone());
        assert!(reply.fields.is_empty(), "{value}");
        assert_eq!(reply.refusals.len(), 1, "{value}: {:?}", reply.refusals);
        let refusal = &reply.refusals[0];
        assert_eq!(refusal.code, unknown.refusals[0].code, "{value}");
        assert_eq!(refusal.paths, [path], "{value}");
        assert_eq!(
            refusal.reasons, unknown.refusals[0].reasons,
            "{value} must be refused like any unknown key"
        );
    }

    let wrong_type = review_value(json!({"meteredUploadOptin":1}));
    assert!(wrong_type.fields.is_empty());
    assert!(wrong_type
        .refusals
        .iter()
        .any(|item| item.paths == ["/meteredUploadOptin"]
            && item
                .reasons
                .iter()
                .any(|why| why.contains("declared schema"))));

    let workspace = review_with_base(
        ConfigLayer::Workspace,
        Some(br#"{"meteredUploadOptin":true}"#.to_vec()),
        None,
    );
    assert_eq!(workspace.refusals[0].code, "layer_forbidden");
    let duplicate = review_with_base(
        ConfigLayer::User,
        Some(br#"{"backupHour":1,"backupHour":2}"#.to_vec()),
        None,
    );
    assert!(duplicate.refusals[0].reasons[0].contains("duplicate key"));
}

#[test]
fn review_emits_rows_for_the_supplied_base() {
    let base = view(3, ConfigStatus::Active, Some(4));
    let bytes = r#"{ /* a comment */ "backupHour":5, "meteredUploadOptin":false }"#;
    let reply = review_with_base(
        ConfigLayer::User,
        Some(bytes.as_bytes().to_vec()),
        Some(base),
    );
    assert!(reply.refusals.is_empty(), "{:?}", reply.refusals);
    assert_eq!(
        reply
            .fields
            .iter()
            .map(|f| f.path.as_str())
            .collect::<Vec<_>>(),
        ["/backupHour", "/meteredUploadOptin"]
    );
    assert!(reply.fields.iter().all(|f| f.module_id == MODULE
        && f.apply == ApplyKind::Live
        && f.new_source == Layer::User));
    assert_eq!(reply.fields[0].old, RecordedValue::new(json!(4)));
    assert_eq!(reply.fields[0].new, RecordedValue::new(json!(5)));
    assert_eq!(reply.fields[1].old_source, Layer::Default);
    assert_eq!(reply.fields[1].old, RecordedValue::new(json!(false)));
    assert_eq!(reply.fields[1].new, RecordedValue::new(json!(false)));
}

/// Every `(pointer, default)` the schema declares. The pointer is where the
/// default's value sits in a settings document: a named property adds its
/// name, and an array's item schema stands for the first element.
fn declared_defaults(schema: &Value, pointer: &str, found: &mut Vec<(String, Value)>) {
    if let Some(default) = schema.get("default") {
        found.push((pointer.to_owned(), default.clone()));
    }
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        for (name, child) in properties {
            declared_defaults(child, &format!("{pointer}/{name}"), found);
        }
    }
    if let Some(items) = schema.get("items") {
        declared_defaults(items, &format!("{pointer}/0"), found);
    }
}

/// The Settings screen offers a field's declared default as its starting
/// value, so every default must pass the same review a live edit gets: the
/// daemon's schema check, then Engram's own parser.
#[test]
fn every_declared_default_passes_live_review() {
    let nothing_set = review_with_base(ConfigLayer::User, None, None);
    assert!(
        nothing_set.refusals.is_empty(),
        "{:?}",
        nothing_set.refusals
    );

    let mut declared = Vec::new();
    declared_defaults(&schema_json(), "", &mut declared);
    let pointers: Vec<_> = declared
        .iter()
        .map(|(pointer, _)| pointer.as_str())
        .collect();
    assert!(
        ["/meteredUploadOptin"]
            .iter()
            .all(|top| pointers.contains(top)),
        "the walk must reach every top-level setting: {pointers:?}"
    );
    for (pointer, default) in declared {
        let mut value = json!({});
        let (parent, key) = pointer.rsplit_once('/').expect("a pointer below the root");
        match value.pointer_mut(parent) {
            Some(Value::Object(object)) => {
                object.insert(key.to_owned(), default.clone());
            }
            _ => panic!("no place for the default at {pointer} in the sample settings"),
        }
        let reply = review_value(value.clone());
        assert!(
            reply.refusals.is_empty(),
            "default {default} at {pointer} is refused in {value}: {:?}",
            reply.refusals
        );
    }
}

#[test]
fn doctor_validate_user_file_uses_managed_review_alone() {
    assert_eq!(
        doctor_validate_user_file(
            b"{ // a comment\n  \"backupHour\": 4, \"meteredUploadOptin\": true }\n",
            "/isolated/engram.jsonc",
        ),
        Ok(())
    );
    assert_eq!(
        doctor_validate_user_file(b"{}", "/isolated/engram.jsonc"),
        Ok(())
    );
    // A file that does not parse reports an invalid setting without a pointer.
    for broken in [&b"{ not json"[..], &b"{\"backupHour\":"[..]] {
        assert_eq!(
            doctor_validate_user_file(broken, "/isolated/engram.jsonc"),
            Err(String::new())
        );
    }
    assert_eq!(
        doctor_validate_user_file(br#"{"backupHour":24}"#, "/isolated/engram.jsonc"),
        Err("/backupHour".to_owned())
    );
    for (body, pointer) in [
        (&br#"{"unknownSetting":true}"#[..], "/unknownSetting"),
        (&br#"{"jwtPath":"retired.jwt"}"#[..], "/jwtPath"),
        (&br#"{"workspaceRoots":[]}"#[..], "/workspaceRoots"),
        (&br#"{"restoreKinds":[]}"#[..], "/restoreKinds"),
        (&br#"{"workerUrl":"https://old.example"}"#[..], "/workerUrl"),
    ] {
        assert_eq!(
            doctor_validate_user_file(body, "/isolated/engram.jsonc"),
            Err(pointer.to_owned())
        );
    }
}

#[tokio::test]
async fn apply_updates_call_sites_and_keeps_last_good_on_refusal() {
    let root = crate::test_support::short_test_dir("managed");
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("engram.jsonc");
    std::fs::write(&path, "this file must not be read by Engram").unwrap();
    let mut rig = Rig::managed(&path);
    assert!(rig.state.settings.get().is_err());
    rig.declare().await;
    rig.reply_get(json!({"op":"config.get", "active":view(0, ConfigStatus::Unstamped, None)}))
        .await;
    rig.hint(1);
    let mut pending = view(1, ConfigStatus::Pending, Some(3));
    pending.attempt = Some(101);
    pending.effective["meteredUploadOptin"] = json!(true);
    rig.reply_get(json!({"op":"config.get", "active":null, "pending":pending}))
        .await;
    let ack = rig.next().await;
    assert_eq!(
        ack.body,
        br#"{"op":"config.applied","generation":1,"attempt":101,"result":"ack","reasons":[]}"#
    );
    assert_eq!(rig.state.settings.get().unwrap().backup_hour, Some(3));
    assert!(rig.state.settings.get().unwrap().metered_upload_optin);
    assert_eq!(rig.state.health_report().2["configError"], Value::Null);
    rig.reply(&ack, FrameType::Response, json!({"op":"config.applied"}));

    rig.hint(2);
    pending.status = ConfigStatus::Active;
    let mut invalid = view(2, ConfigStatus::Pending, None);
    invalid.effective["backupHour"] = json!(24);
    invalid.attempt = Some(102);
    rig.reply_get(json!({"op":"config.get", "active":pending, "pending":invalid}))
        .await;
    let nack = rig.next().await;
    let body: Value = serde_json::from_slice(&nack.body).unwrap();
    assert_eq!(body["op"], "config.applied");
    assert_eq!(body["attempt"], 102);
    assert_eq!(body["result"], "nack");
    assert!(body["reasons"][0].as_str().unwrap().contains("/backupHour"));
    assert_eq!(rig.state.settings.get().unwrap().backup_hour, Some(3));
    let (status, _, metrics) = rig.state.health_report();
    assert_eq!(status, HealthStatus::Degraded);
    assert!(metrics["configError"]
        .as_str()
        .unwrap()
        .contains("/backupHour"));
    rig.finish().await;
    std::fs::remove_dir_all(root).unwrap();
}

// subc-client-rs 0.41.4, src/config/tests.rs:
// config_sdk_gated_declare_and_first_get_have_typed_no_approved_config_and_never_read_files
// and config_sdk_missing_capability_only_calls_existing_file_reader.
#[tokio::test]
async fn old_daemon_loads_the_file_once_but_managed_refusal_does_not() {
    let root = crate::test_support::short_test_dir("legacy");
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("engram.jsonc");
    std::fs::write(
        &path,
        r#"{ // a comment
        "backupHour": 6
    }"#,
    )
    .unwrap();
    let state = new_state();
    let (writer, mut outgoing) = mpsc::channel(4);
    let session = Session::new(MODULE.into(), PROTOCOL_VERSION, &[]);
    assert!(session
        .start_with_paths(Arc::clone(&state), writer, Some(&path))
        .is_none());
    assert!(outgoing.try_recv().is_err());
    let mut rig = Rig::managed(&path);
    let declare = rig.next().await;
    rig.reply(
        &declare,
        FrameType::Error,
        json!({"code":"config_gated", "message":"not approved"}),
    );
    rig.hint(0);
    let get = rig.next().await;
    assert_eq!(get.body, br#"{"op":"config.get"}"#);
    assert!(rig
        .state
        .settings
        .get()
        .unwrap_err()
        .contains("config_gated"));
    assert!(rig.state.health_report().2["configError"].is_string());
    rig.finish().await;

    std::fs::remove_dir_all(root).unwrap();
    let cfg = state.settings.get().unwrap();
    assert_eq!(cfg.backup_hour, Some(6));
}

#[tokio::test]
async fn managed_settings_change_on_delivery_not_on_direct_file_edits() {
    let root = crate::test_support::short_test_dir("managed-live");
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("engram.jsonc");
    std::fs::write(&path, r#"{"backupHour":1}"#).unwrap();
    let mut rig = Rig::managed(&path);
    assert!(rig.state.settings.get().is_err());
    rig.declare().await;

    let mut first = view(1, ConfigStatus::Pending, Some(11));
    first.attempt = Some(101);
    first.effective["meteredUploadOptin"] = json!(true);
    rig.reply_get(json!({"op":"config.get", "pending":first}))
        .await;
    let ack = rig.next().await;
    assert_eq!(
        ack.body,
        br#"{"op":"config.applied","generation":1,"attempt":101,"result":"ack","reasons":[]}"#
    );
    rig.reply(&ack, FrameType::Response, json!({"op":"config.applied"}));

    std::fs::write(&path, r#"{"backupHour":13}"#).unwrap();
    let before = rig.state.settings.get().unwrap();
    assert_eq!(before.backup_hour, Some(11));
    assert!(before.metered_upload_optin);

    rig.hint(2);
    let mut second = view(2, ConfigStatus::Pending, Some(12));
    second.attempt = Some(102);
    rig.reply_get(json!({"op":"config.get", "pending":second}))
        .await;
    let ack = rig.next().await;
    assert_eq!(
        ack.body,
        br#"{"op":"config.applied","generation":2,"attempt":102,"result":"ack","reasons":[]}"#
    );
    let after = rig.state.settings.get().unwrap();
    assert_eq!(after.backup_hour, Some(12));
    assert!(!after.metered_upload_optin);
    rig.finish().await;
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn relative_managed_path_is_refused_as_needing_attention() {
    let state = new_state();
    let (writer, _outgoing) = mpsc::channel(1);
    let session = Session::new(
        MODULE.into(),
        PROTOCOL_VERSION,
        &[CONFIG_GATE_CAPABILITY.into()],
    );

    assert!(session
        .start_with_paths(
            Arc::clone(&state),
            writer,
            Some(Path::new("relative/engram.jsonc")),
        )
        .is_none());

    let error = state.settings.error().unwrap();
    assert!(error.contains("absolute"), "{error}");
    assert!(error.contains("settings need attention"), "{error}");
}

#[tokio::test(start_paused = true)]
async fn a_lost_settings_get_retries_without_another_push() {
    let root = crate::test_support::short_test_dir("managed-retry");
    std::fs::create_dir_all(&root).unwrap();
    let mut rig = Rig::managed(&root.join("engram.jsonc"));
    rig.declare().await;
    let active = view(1, ConfigStatus::Active, Some(11));
    rig.reply_get(json!({"op":"config.get", "active":active}))
        .await;
    rig.hint(2);
    let lost = rig.next().await;
    assert_eq!(lost.body, br#"{"op":"config.get"}"#);

    tokio::time::sleep(Duration::from_millis(10_500)).await;
    assert!(matches!(
        rig.outgoing.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(
        rig.state.settings.get().unwrap().backup_hour,
        Some(11),
        "a transient read failure must leave the prior settings in use"
    );

    let mut updated = view(2, ConfigStatus::Pending, Some(12));
    updated.attempt = Some(102);
    rig.reply_get(json!({"op":"config.get", "pending":updated}))
        .await;
    let ack = rig.next().await;
    assert_eq!(
        ack.body,
        br#"{"op":"config.applied","generation":2,"attempt":102,"result":"ack","reasons":[]}"#
    );
    assert_eq!(rig.state.settings.get().unwrap().backup_hour, Some(12));
    rig.reply(&ack, FrameType::Response, json!({"op":"config.applied"}));

    rig.hint(3);
    let mut invalid = view(3, ConfigStatus::Pending, None);
    invalid.effective["backupHour"] = json!(24);
    invalid.attempt = Some(103);
    rig.reply_get(json!({"op":"config.get", "pending":invalid}))
        .await;
    let nack = rig.next().await;
    assert_eq!(
        serde_json::from_slice::<Value>(&nack.body).unwrap()["result"],
        "nack"
    );
    rig.reply(&nack, FrameType::Response, json!({"op":"config.applied"}));
    assert!(
        tokio::time::timeout(Duration::from_secs(65), rig.outgoing.recv())
            .await
            .is_err()
    );

    rig.finish().await;
    std::fs::remove_dir_all(root).unwrap();
}

/// Both settings paths leave `engram.jsonc` byte-identical, un-rewritten, and
/// without new files beside it or in the module data directory.
#[tokio::test]
async fn start_with_paths_leaves_user_file_bytes_and_folders_unchanged() {
    for managed in [false, true] {
        for (label, original, expected_ok) in [
            (
                "valid",
                "{\r\n  // keep this comment\r\n  \"backupHour\": 4, /* and this */\r\n  \"meteredUploadOptin\": true\r\n}\r\n",
                true,
            ),
            ("broken", "{\n  // truncated\n  \"backupHour\": ", false),
            (
                "unknown-key",
                "{\n  \"backupHour\": 4,\n  \"mysterySetting\": 1\n}\n",
                false,
            ),
            (
                "removed-key",
                "{\n  \"workerUrl\": \"https://old.example\",\n  \"backupHour\": 4\n}\n",
                false,
            ),
        ] {
            let root = crate::test_support::short_test_dir(&format!(
                "no-write-{}-{label}",
                if managed { "managed" } else { "startup" }
            ));
            let config_dir = root.join("config");
            let path = config_dir.join("engram.jsonc");
            std::fs::create_dir_all(&config_dir).unwrap();
            std::fs::write(&path, original.as_bytes()).unwrap();
            #[cfg(unix)]
            let mode_before = {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
                0o640
            };
            let mtime_before = std::fs::metadata(&path).unwrap().modified().unwrap();
            let dir_mtime_before = std::fs::metadata(&config_dir).unwrap().modified().unwrap();
            let entries_before = folder_entries(&root);
            std::thread::sleep(Duration::from_millis(20));

            let state = new_state();
            let (writer, mut outgoing) = mpsc::channel(8);
            let capabilities = if managed {
                vec![CONFIG_GATE_CAPABILITY.to_owned()]
            } else {
                Vec::new()
            };
            let session = Session::new(MODULE.into(), PROTOCOL_VERSION, &capabilities);
            let task = session.start_with_paths(Arc::clone(&state), writer.clone(), Some(&path));

            if managed {
                let task = task.expect("managed start spawns the session task");
                let declare = tokio::time::timeout(Duration::from_secs(2), outgoing.recv())
                    .await
                    .expect("config.declare timed out")
                    .expect("outgoing channel open");
                let declare_body: Value = serde_json::from_slice(&declare.body).unwrap();
                assert_eq!(declare_body["op"], "config.declare");
                // The file is untouched already when the daemon is asked to
                // review it.
                assert_eq!(std::fs::read(&path).unwrap(), original.as_bytes(), "{label}");

                if expected_ok {
                    send_control(
                        &session,
                        &writer,
                        declare.header.corr,
                        FrameType::Response,
                        json!({"op":"config.declare"}),
                    );
                    let get = tokio::time::timeout(Duration::from_secs(2), outgoing.recv())
                        .await
                        .expect("config.get timed out")
                        .expect("outgoing channel open");
                    assert_eq!(get.body, br#"{"op":"config.get"}"#);
                    send_control(
                        &session,
                        &writer,
                        get.header.corr,
                        FrameType::Response,
                        json!({"op":"config.get", "active":view(0, ConfigStatus::Active, Some(4))}),
                    );
                    wait_until(|| state.settings.get().is_ok()).await;
                } else {
                    send_control(
                        &session,
                        &writer,
                        declare.header.corr,
                        FrameType::Error,
                        json!({"code":"config_refused","message":"test daemon refused settings"}),
                    );
                    wait_until(|| state.settings.error().is_some()).await;
                }
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                assert!(task.is_none(), "startup read does not spawn a task");
                if expected_ok {
                    let loaded = state.settings.get().unwrap();
                    assert_eq!(loaded.backup_hour, Some(4));
                    assert!(loaded.metered_upload_optin);
                    assert!(state.settings.error().is_none());
                } else {
                    let error = state.settings.error().expect("invalid file is refused");
                    if label == "unknown-key" {
                        assert!(error.contains("mysterySetting"), "{error}");
                    } else if label == "removed-key" {
                        assert!(error.contains("workerUrl"), "{error}");
                    }
                }
            }

            let context = format!("{label} (managed={managed})");
            assert_eq!(
                std::fs::read(&path).unwrap(),
                original.as_bytes(),
                "{context}: file bytes changed"
            );
            assert_eq!(
                std::fs::metadata(&path).unwrap().modified().unwrap(),
                mtime_before,
                "{context}: file mtime changed"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    mode_before,
                    "{context}: file permissions changed"
                );
            }
            assert_eq!(
                folder_entries(&root),
                entries_before,
                "{context}: folder contents changed"
            );
            assert_eq!(
                std::fs::metadata(&config_dir).unwrap().modified().unwrap(),
                dir_mtime_before,
                "{context}: settings directory mtime changed"
            );
            std::fs::remove_dir_all(&root).unwrap();
        }
    }
}

fn folder_entries(root: &Path) -> Vec<std::path::PathBuf> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            out.push(path.strip_prefix(root).unwrap().to_path_buf());
            if path.is_dir() {
                walk(&path, root, out);
            }
        }
    }
    let mut entries = Vec::new();
    walk(root, root, &mut entries);
    entries.sort();
    entries
}

fn send_control(
    session: &Session,
    writer: &mpsc::Sender<Frame>,
    corr: u64,
    ty: FrameType,
    body: Value,
) {
    let frame = Frame::build(
        ty,
        crate::control_flags(),
        0,
        0,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    assert!(session.handle(&frame, writer));
}

async fn wait_until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("condition timed out");
}

// subc-client-rs 0.41.4, src/config/tests.rs:
// config_sdk_slow_apply_does_not_block_health_review_drain_or_stop.
// Use a protocol snapshot and pin the review reply's envelope and correlation.
#[tokio::test]
async fn review_is_routed_while_declaration_is_outstanding() {
    let path = crate::test_support::short_test_dir("review").join("engram.jsonc");
    let mut rig = Rig::managed(&path);
    let _declare = rig.next().await;
    let review = ConfigReviewRequest::new(
        0,
        vec![ConfigLayerSnapshot::file(
            MODULE,
            ConfigLayer::User,
            path.to_str().unwrap(),
            Some(br#"{"jwtPath":"removed"}"#.to_vec()),
        )],
        None,
    );
    rig.inject(
        FrameType::Request,
        304,
        serde_json::to_value(review).unwrap(),
    );
    let reply = rig.next().await;
    assert_eq!(reply.header.ty, FrameType::Response);
    assert_eq!(reply.header.corr, 304);
    let body: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(
        body,
        json!({"op":"config.review", "fields":[], "refusals":[{"code":"value_invalid", "paths":["/jwtPath"], "reasons":["setting does not match the declared schema or layer"]}]})
    );
    rig.finish().await;
}

fn view(generation: u64, status: ConfigStatus, backup_hour: Option<u8>) -> ConfigView {
    let mut effective = json!({"meteredUploadOptin":false});
    if let Some(hour) = backup_hour {
        effective["backupHour"] = json!(hour);
    }
    ConfigView::new(generation, effective, Default::default(), vec![], status)
}

fn new_state() -> Arc<EngramState> {
    Arc::new(EngramState {
        settings: Current::default().into(),
        ..EngramState::default()
    })
}

struct Rig {
    state: Arc<EngramState>,
    session: Arc<Session>,
    writer: mpsc::Sender<Frame>,
    outgoing: mpsc::Receiver<Frame>,
    task: tokio::task::JoinHandle<()>,
}

impl Rig {
    fn managed(path: &Path) -> Self {
        let state = new_state();
        let session = Session::new(
            MODULE.into(),
            PROTOCOL_VERSION,
            &[CONFIG_GATE_CAPABILITY.into()],
        );
        let (writer, outgoing) = mpsc::channel(8);
        let task = session
            .start_with_paths(Arc::clone(&state), writer.clone(), Some(path))
            .unwrap();
        Self {
            state,
            session,
            writer,
            outgoing,
            task,
        }
    }

    async fn next(&mut self) -> Frame {
        let frame = tokio::time::timeout(Duration::from_secs(2), self.outgoing.recv())
            .await
            .expect("settings frame timed out")
            .unwrap();
        assert_eq!(frame.header.ver, PROTOCOL_VERSION);
        assert_eq!(frame.header.channel, 0);
        assert_eq!(frame.header.epoch, 0);
        frame
    }

    fn inject(&self, ty: FrameType, corr: u64, body: Value) {
        let frame = Frame::build(
            ty,
            crate::control_flags(),
            0,
            0,
            corr,
            serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        assert!(self.session.handle(&frame, &self.writer));
    }

    fn reply(&self, request: &Frame, ty: FrameType, body: Value) {
        assert_eq!(request.header.ty, FrameType::Request);
        self.inject(ty, request.header.corr, body);
    }

    fn hint(&self, generation: u64) {
        self.inject(
            FrameType::Push,
            0,
            json!({"op":"config.changed", "generation":generation, "fields":[]}),
        );
    }

    async fn declare(&mut self) {
        let declare = self.next().await;
        let parsed: ConfigDeclareRequest = serde_json::from_slice(&declare.body).unwrap();
        assert_eq!(parsed.schema, schema_json());
        self.reply(
            &declare,
            FrameType::Response,
            json!({"op":"config.declare"}),
        );
    }

    async fn reply_get(&mut self, body: Value) {
        let get = self.next().await;
        assert_eq!(get.body, br#"{"op":"config.get"}"#);
        self.reply(&get, FrameType::Response, body);
    }

    async fn finish(self) {
        self.task.abort();
        assert!(self.task.await.unwrap_err().is_cancelled());
    }
}
