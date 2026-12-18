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
    assert_eq!(
        schema.defaults(),
        json!({"workerUrl":"", "meteredUploadOptin":false, "restoreKinds":[]})
    );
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
    let removed = view(3, ConfigStatus::Active, "");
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
fn review_refuses_invalid_shapes_and_legacy_keys_by_name() {
    for (value, path, reason) in [
        (json!({"jwtPath":null}), "/jwtPath", JWT_REMOVED),
        (
            json!({"workspaceRoots":[]}),
            "/workspaceRoots",
            ROOTS_REMOVED,
        ),
        (
            json!({"restoreKinds":{"session":[{"module":"broca"}]}}),
            "/restoreKinds",
            OLD_MAP,
        ),
        (
            json!({"workerUrl":"http://localhost.dev"}),
            "/workerUrl",
            "exact loopback",
        ),
        (
            json!({"workerUrl":"http://127.1"}),
            "/workerUrl",
            "exact loopback",
        ),
        (
            json!({"workerUrl":"http://localhost@elsewhere"}),
            "/workerUrl",
            "exact loopback",
        ),
        (json!({"workerUrl":"https://"}), "/workerUrl", "valid URL"),
        (
            json!({"workerUrl":"https://worker.example/a?b"}),
            "/workerUrl",
            "query or fragment",
        ),
        (
            json!({"workerUrl":"https://worker.example/a#b"}),
            "/workerUrl",
            "query or fragment",
        ),
        (json!({"workerUrl":null}), "/workerUrl", "declared schema"),
        (
            json!({"workerURL":"https://example.com"}),
            "/workerURL",
            "declared schema",
        ),
        (
            json!({"meteredUploadOptin":1}),
            "/meteredUploadOptin",
            "declared schema",
        ),
        (
            json!({"restoreKinds":[{"kind":"  ","participants":[{"module":"broca"}]}]}),
            "/restoreKinds",
            "kind must be a nonempty",
        ),
        (
            json!({"restoreKinds":[{"kind":"session","participants":[]}]}),
            "/restoreKinds/0/participants",
            "declared schema",
        ),
        (
            json!({"restoreKinds":[{"kind":"session","participants":[{}]}]}),
            "/restoreKinds/0/participants/0/module",
            "declared schema",
        ),
        (
            json!({"restoreKinds":[{"kind":"session","participants":[{"module":" "}]}]}),
            "/restoreKinds",
            "module must be a nonempty",
        ),
        (
            json!({"restoreKinds":[{"kind":"session","participants":[{"module":"broca","paths":[]}]}]}),
            "/restoreKinds/0/participants/0/paths",
            "declared schema",
        ),
        (
            json!({"restoreKinds":[{"kind":"","participants":[{"module":"broca"}]}]}),
            "/restoreKinds/0/kind",
            "declared schema",
        ),
        (
            json!({"restoreKinds":[{"kind":"session","participants":[{"module":""}]}]}),
            "/restoreKinds/0/participants/0/module",
            "declared schema",
        ),
        (
            json!({"restoreKinds":[{"kind":"session","participants":[{"module":"broca","source":""}]}]}),
            "/restoreKinds/0/participants/0/source",
            "declared schema",
        ),
        (
            json!({"restoreKinds":[{"kind":"session","participants":[{"module":"broca","paths":[""]}]}]}),
            "/restoreKinds/0/participants/0/paths/0",
            "declared schema",
        ),
        (
            json!({"restoreKinds":[{"kind":"session","participants":[{"module":"broca","paths":["../x"]}]}]}),
            "/restoreKinds",
            "invalid relative path template",
        ),
        (
            json!({"restoreKinds":[{"kind":"session","participants":[{"module":"broca","source":"/tmp/x"}]}]}),
            "/restoreKinds",
            "invalid relative path template",
        ),
        (
            json!({"restoreKinds":[{"kind":"session","participants":[{"module":"broca","source":"C:/tmp/x"}]}]}),
            "/restoreKinds",
            "invalid relative path template",
        ),
        (
            json!({"restoreKinds":[{"kind":"session","participants":[{"module":"broca","source":"dir/{unexpected}"}]}]}),
            "/restoreKinds",
            "invalid relative path template",
        ),
        (
            json!({"restoreKinds":[{"kind":"session","participants":[{"module":"broca","source":null}]}]}),
            "/restoreKinds/0/participants/0/source",
            "declared schema",
        ),
        (
            json!({"restoreKinds":[{"kind":"session","participants":[{"module":"broca","other":false}]}]}),
            "/restoreKinds/0/participants/0/other",
            "declared schema",
        ),
        (
            json!({"restoreKinds":[{"kind":"session","participants":[{"module":"broca"}]},{"kind":"session","participants":[{"module":"other"}]}]}),
            "/restoreKinds",
            "duplicates an earlier kind",
        ),
    ] {
        let reply = review_value(value.clone());
        assert!(reply.fields.is_empty(), "{value}");
        assert!(
            reply
                .refusals
                .iter()
                .any(|item| item.paths == [path]
                    && item.reasons.iter().any(|why| why.contains(reason))),
            "{value}: {:?}",
            reply.refusals
        );
    }
    let workspace = review_with_base(
        ConfigLayer::Workspace,
        Some(br#"{"workerUrl":"https://example.com"}"#.to_vec()),
        None,
    );
    assert_eq!(workspace.refusals[0].code, "layer_forbidden");
    let duplicate = review_with_base(
        ConfigLayer::User,
        Some(br#"{"workerUrl":"","workerUrl":""}"#.to_vec()),
        None,
    );
    assert!(duplicate.refusals[0].reasons[0].contains("duplicate key"));
}

#[test]
fn review_emits_rows_for_the_supplied_base_and_keeps_array_order() {
    let base = view(3, ConfigStatus::Active, "https://old.example");
    let proposed = json!([
        {"kind":"z", "participants":[{"module":"two"}, {"module":"one", "paths":["wal/{id}.wal"], "source":"wal/{id}.wal"}]},
        {"kind":"a", "participants":[{"module":"three"}]}
    ]);
    let bytes = format!(
        r#"{{ /* keep the given order */ "restoreKinds":{proposed}, "workerUrl":"https://old.example/", "meteredUploadOptin":false }}"#
    );
    let reply = review_with_base(ConfigLayer::User, Some(bytes.into_bytes()), Some(base));
    assert!(reply.refusals.is_empty(), "{:?}", reply.refusals);
    assert_eq!(
        reply
            .fields
            .iter()
            .map(|f| f.path.as_str())
            .collect::<Vec<_>>(),
        ["/meteredUploadOptin", "/restoreKinds", "/workerUrl"]
    );
    assert!(reply.fields.iter().all(|f| f.module_id == MODULE
        && f.apply == ApplyKind::Live
        && f.new_source == Layer::User));
    assert_eq!(reply.fields[0].old_source, Layer::Default);
    assert_eq!(reply.fields[0].old, RecordedValue::new(json!(false)));
    assert_eq!(reply.fields[0].new, RecordedValue::new(json!(false)));
    assert_eq!(reply.fields[1].new, RecordedValue::new(proposed.clone()));
    assert_eq!(
        reply.fields[2].old,
        RecordedValue::new(json!("https://old.example"))
    );
    assert_eq!(
        reply.fields[2].new,
        RecordedValue::new(json!("https://old.example/"))
    );
    let ordered = config::parse_restore_kinds(&proposed).unwrap();
    assert_eq!(ordered.0[0].0, "z");
    assert_eq!(ordered.0[1].0, "a");
    assert_eq!(ordered["z"][0].module, "two");
    assert_eq!(ordered["z"][1].module, "one");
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
/// daemon's schema check, then Engram's own parser. A default inside a
/// restore kind is judged in place, inside an otherwise valid restore kind,
/// because the parser only ever sees whole settings documents.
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
        ["/workerUrl", "/meteredUploadOptin", "/restoreKinds"]
            .iter()
            .all(|top| pointers.contains(top)),
        "the walk must reach every top-level setting: {pointers:?}"
    );
    for (pointer, default) in declared {
        let mut value = json!({"restoreKinds": [{
            "kind": "session",
            "participants": [{"module": "broca", "paths": ["wal/{id}.wal"], "source": "wal/{id}.wal"}]
        }]});
        let (parent, key) = pointer.rsplit_once('/').expect("a pointer below the root");
        match value.pointer_mut(parent) {
            Some(Value::Object(object)) => {
                object.insert(key.to_owned(), default.clone());
            }
            Some(Value::Array(array)) => array[0] = default.clone(),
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

#[tokio::test]
async fn apply_updates_call_sites_despite_conversion_refusal_and_keeps_last_good() {
    let root = crate::test_support::short_test_dir("managed");
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("engram.jsonc");
    std::fs::write(&path, "this file must not be read by Engram").unwrap();
    let mut rig = Rig::managed(&path);
    assert!(rig.state.settings.get().is_err());
    rig.declare().await;
    rig.reply_get(json!({"op":"config.get", "active":view(0, ConfigStatus::Unstamped, "")}))
        .await;
    rig.hint(1);
    let mut pending = view(1, ConfigStatus::Pending, "https://worker.example/");
    pending.attempt = Some(101);
    pending.effective["meteredUploadOptin"] = json!(true);
    rig.reply_get(json!({"op":"config.get", "active":null, "pending":pending}))
        .await;
    let ack = rig.next().await;
    assert_eq!(
        ack.body,
        br#"{"op":"config.applied","generation":1,"attempt":101,"result":"ack","reasons":[]}"#
    );
    let selected_url = tokio::task::spawn_blocking({
        let state = Arc::clone(&rig.state);
        move || {
            state
                .cloud_target_for_publish(&Value::Null)
                .unwrap()
                .unwrap()
                .base_url
                .clone()
        }
    })
    .await
    .unwrap();
    assert_eq!(selected_url, "https://worker.example");
    assert!(rig.state.settings.get().unwrap().metered_upload_optin);
    assert_eq!(rig.state.health_report().2["configError"], Value::Null);
    rig.reply(&ack, FrameType::Response, json!({"op":"config.applied"}));

    rig.hint(2);
    pending.status = ConfigStatus::Active;
    let mut invalid = view(2, ConfigStatus::Pending, "http://not-loopback.example");
    invalid.attempt = Some(102);
    rig.reply_get(json!({"op":"config.get", "active":pending, "pending":invalid}))
        .await;
    let nack = rig.next().await;
    let body: Value = serde_json::from_slice(&nack.body).unwrap();
    assert_eq!(body["op"], "config.applied");
    assert_eq!(body["attempt"], 102);
    assert_eq!(body["result"], "nack");
    assert!(body["reasons"][0]
        .as_str()
        .unwrap()
        .contains("exact loopback"));
    assert_eq!(
        rig.state.settings.get().unwrap().worker_url.as_deref(),
        Some("https://worker.example")
    );
    let (status, _, metrics) = rig.state.health_report();
    assert_eq!(status, HealthStatus::Degraded);
    assert_eq!(metrics["cloudConfigured"], true);
    assert!(metrics["configError"]
        .as_str()
        .unwrap()
        .contains("exact loopback"));
    rig.finish().await;
    std::fs::remove_dir_all(root).unwrap();
}

// subc-client-rs 0.41.4, src/config/tests.rs:
// config_sdk_gated_declare_and_first_get_have_typed_no_approved_config_and_never_read_files
// and config_sdk_missing_capability_only_calls_existing_file_reader.
#[tokio::test]
async fn old_daemon_loads_legacy_map_once_but_managed_refusal_does_not() {
    let root = crate::test_support::short_test_dir("legacy");
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("engram.jsonc");
    std::fs::write(&path, r#"{ // legacy spelling
        "workerUrl":"http://127.0.0.1:8787/",
        "restoreKinds":{"session":[{"module":"first"}, {"module":"second","paths":["wal/{id}.wal"]}]}
    }"#).unwrap();
    let state = new_state();
    let (writer, mut outgoing) = mpsc::channel(4);
    let session = Session::new(MODULE.into(), PROTOCOL_VERSION, &[]);
    assert!(session
        .start_in_data_dir(Arc::clone(&state), writer, Some(&path), &root.join("data"),)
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
    assert_eq!(cfg.worker_url.as_deref(), Some("http://127.0.0.1:8787"));
    let participants = &cfg.restore_kinds["session"];
    assert_eq!(participants[0].module, "first");
    assert_eq!(participants[1].module, "second");
    assert_eq!(participants[1].paths, Some(vec!["wal/{id}.wal".into()]));
}

#[tokio::test]
async fn managed_settings_change_on_delivery_not_on_direct_file_edits() {
    let root = crate::test_support::short_test_dir("managed-live");
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("engram.jsonc");
    std::fs::write(&path, r#"{"workerUrl":"https://local.example"}"#).unwrap();
    let mut rig = Rig::managed(&path);
    assert!(rig.state.settings.get().is_err());
    rig.declare().await;

    let mut first = view(1, ConfigStatus::Pending, "https://one.example");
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

    std::fs::write(&path, r#"{"workerUrl":"https://edited.example"}"#).unwrap();
    let before = rig.state.settings.get().unwrap();
    assert_eq!(before.worker_url.as_deref(), Some("https://one.example"));
    assert!(before.metered_upload_optin);

    rig.hint(2);
    let mut second = view(2, ConfigStatus::Pending, "https://two.example");
    second.attempt = Some(102);
    rig.reply_get(json!({"op":"config.get", "pending":second}))
        .await;
    let ack = rig.next().await;
    assert_eq!(
        ack.body,
        br#"{"op":"config.applied","generation":2,"attempt":102,"result":"ack","reasons":[]}"#
    );
    let after = rig.state.settings.get().unwrap();
    assert_eq!(after.worker_url.as_deref(), Some("https://two.example"));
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
        .start_in_data_dir(
            Arc::clone(&state),
            writer,
            Some(Path::new("relative/engram.jsonc")),
            Path::new("unused-data"),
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
    let active = view(1, ConfigStatus::Active, "https://one.example");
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
        rig.state.settings.get().unwrap().worker_url.as_deref(),
        Some("https://one.example"),
        "a transient read failure must leave the prior settings in use"
    );

    let mut updated = view(2, ConfigStatus::Pending, "https://two.example");
    updated.attempt = Some(102);
    rig.reply_get(json!({"op":"config.get", "pending":updated}))
        .await;
    let ack = rig.next().await;
    assert_eq!(
        ack.body,
        br#"{"op":"config.applied","generation":2,"attempt":102,"result":"ack","reasons":[]}"#
    );
    assert_eq!(
        rig.state.settings.get().unwrap().worker_url.as_deref(),
        Some("https://two.example")
    );
    rig.reply(&ack, FrameType::Response, json!({"op":"config.applied"}));

    rig.hint(3);
    let mut invalid = view(3, ConfigStatus::Pending, "http://not-loopback.example");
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

#[tokio::test]
async fn old_jsonc_converts_once_before_declaration_and_keeps_a_private_backup() {
    let root = crate::test_support::short_test_dir("convert-once");
    let config_dir = root.join("config");
    let data_dir = root.join("data/cortexkit/engram");
    let path = config_dir.join("engram.jsonc");
    std::fs::create_dir_all(&config_dir).unwrap();
    let original = concat!(
        "{\r\n",
        "  // keep the root comment\r\n",
        "  \"workerUrl\": \"https://worker.example\", /* keep the worker comment */\r\n",
        "  \"restoreKinds\": {\r\n",
        "    \"session\": [{\"module\": \"broca\"}]\r\n",
        "  },\r\n",
        "  \"jwtPath\": \"retired.jwt\"\r\n",
        "}\r\n"
    );
    std::fs::write(&path, original).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    }

    let mut first = Rig::managed_at(&path, &data_dir);
    let declaration = first.next().await;
    let declaration: ConfigDeclareRequest = serde_json::from_slice(&declaration.body).unwrap();
    assert_eq!(Path::new(&declaration.user_file), path);
    let converted = std::fs::read(&path).unwrap();
    assert_ne!(
        converted,
        original.as_bytes(),
        "the file must already be converted when the daemon receives config.declare"
    );
    let text = std::str::from_utf8(&converted).unwrap();
    assert!(text.contains("// keep the root comment"));
    assert!(text.contains("/* keep the worker comment */"));
    assert!(text.contains("\r\n"));
    let value = config::parse_jsonc(&converted).unwrap();
    assert!(value.get("jwtPath").is_none());
    assert_eq!(
        value["restoreKinds"],
        json!([{"kind":"session", "participants":[{"module":"broca"}]}])
    );
    first.finish().await;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640,
            "conversion preserves the user file's mode"
        );
    }

    let backups = || {
        std::fs::read_dir(&data_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("engram.jsonc.pre-settings-conversion-")
            })
            .collect::<Vec<_>>()
    };
    let first_backups = backups();
    assert_eq!(first_backups.len(), 1);
    assert_eq!(
        std::fs::read(&first_backups[0]).unwrap(),
        original.as_bytes()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&first_backups[0])
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    #[cfg(windows)]
    cortexkit_lease::test_support::assert_owner_only(&first_backups[0], false, true);

    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    std::thread::sleep(Duration::from_millis(20));
    let mut second = Rig::managed_at(&path, &data_dir);
    let _declaration = second.next().await;
    second.finish().await;
    assert_eq!(std::fs::read(&path).unwrap(), converted);
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        modified
    );
    assert_eq!(backups(), first_backups);
    std::fs::remove_dir_all(root).unwrap();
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
        json!({"op":"config.review", "fields":[], "refusals":[{"code":"value_invalid", "paths":["/jwtPath"], "reasons":[JWT_REMOVED]}]})
    );
    rig.finish().await;
}

fn view(generation: u64, status: ConfigStatus, url: &str) -> ConfigView {
    ConfigView::new(
        generation,
        json!({"workerUrl":url,"meteredUploadOptin":false,"restoreKinds":[]}),
        Default::default(),
        vec![],
        status,
    )
}

fn new_state() -> Arc<EngramState> {
    Arc::new(EngramState {
        settings: Current::default(),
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
        Self::managed_at(path, &path.parent().unwrap().join("data"))
    }

    fn managed_at(path: &Path, data_dir: &Path) -> Self {
        let state = new_state();
        let session = Session::new(
            MODULE.into(),
            PROTOCOL_VERSION,
            &[CONFIG_GATE_CAPABILITY.into()],
        );
        let (writer, outgoing) = mpsc::channel(8);
        let task = session
            .start_in_data_dir(Arc::clone(&state), writer.clone(), Some(path), data_dir)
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
