//! Cross-module unit restore orchestration.
//!
//! This module deliberately keeps the owner wire envelopes separate. Broca's
//! management surface wraps its result in `{result: ...}`, while Magic
//! Context's state-import surface returns the state-import value directly.
//! Treating those envelopes as interchangeable would turn a protocol drift
//! into a false successful restore.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use engram_core::{
    commit::Entry,
    restore::{self, ChunkSource},
};
use engram_store::{EngramStore, RestoreUnitRow};
use serde_json::{json, Value};
use subc_protocol::{BindIdentity, ErrorBody, Flags, Frame, FrameType, Priority, RouteTarget};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::net::TcpStream;

use crate::config::EngramConfig;

const OWNER_IMPORT_OP: &str = "import_unit";

#[derive(Debug)]
enum OwnerWireError {
    Transport(String),
}

#[derive(Debug, Clone, PartialEq)]
enum OwnerReply {
    Imported,
    Refused(Value),
}

/// Sanitize before looking up a generation or touching the filesystem. The
/// unit id is also used as the owner session identity, so accepting a path
/// separator here would cross both the temp-tree and route identity boundary.
pub fn sanitize_unit_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err("id must match [A-Za-z0-9._-]+".into());
    }
    Ok(())
}

pub fn substitute_template(template: &str, id: &str) -> Result<String, String> {
    sanitize_unit_id(id)?;
    let value = template.replace("{id}", id);
    if value.is_empty()
        || value.starts_with('/')
        || value
            .split('/')
            .any(|segment| segment.is_empty() || segment == "..")
        || value.contains('{')
        || value.contains('}')
    {
        return Err(format!("invalid restore path template '{template}'"));
    }
    if !restore::validate_restore_path(&value) {
        return Err(format!("invalid restore path '{value}'"));
    }
    Ok(value)
}

fn command_hex(command_id: &[u8; 16]) -> String {
    command_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn id_from_param(value: Option<&str>) -> Result<[u8; 16], (String, String)> {
    let Some(value) = value else {
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).expect("OS CSPRNG");
        return Ok(id);
    };
    if value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut id = [0u8; 16];
        for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
            id[index] = (hex_value(pair[0]) << 4) | hex_value(pair[1]);
        }
        Ok(id)
    } else {
        // A stable compact form is useful to callers that keep a run token in
        // a JSON database rather than exposing a hexadecimal implementation
        // detail. The token is still persisted as the canonical 16-byte key.
        let digest = blake3::hash(value.as_bytes());
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest.as_bytes()[..16]);
        Ok(id)
    }
}

fn hex_value(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

fn unit_result(
    generation: u64,
    kind: &str,
    id: &str,
    run_id: &[u8; 16],
    command_id: &[u8; 16],
    outcomes: &[Value],
) -> Value {
    json!({
        "generation": generation,
        "kind": kind,
        "id": id,
        "runId": run_id.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
        "commandId": command_hex(command_id),
        "owners": outcomes,
    })
}

fn outcome_imported(module: &str) -> Value {
    json!({"module": module, "status": "imported", "retryable": false})
}

fn outcome_refused(module: &str, refusal: Value) -> Value {
    let retryable = refusal
        .get("code")
        .and_then(Value::as_str)
        .is_some_and(|code| code == "session_live");
    json!({
        "module": module,
        "status": "refused",
        "refusal": refusal,
        "retryable": retryable,
    })
}

fn outcome_transport_error(module: &str, message: impl Into<String>) -> Value {
    json!({
        "module": module,
        "status": "transport_error",
        "error": message.into(),
        "retryable": true,
    })
}

/// Parse the frozen Broca envelope. The owner response is the same wrapped
/// shape used by `session.import`; a bare object is intentionally rejected.
fn parse_broca_envelope(value: &Value) -> Result<OwnerReply, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "broca response must be an object".to_string())?;
    let result = object
        .get("result")
        .ok_or_else(|| "broca response must contain result".to_string())?;
    if !result.is_object() {
        return Err("broca result must be an object".into());
    }
    if let Some(refusal) = result.get("refusal") {
        return Ok(OwnerReply::Refused(refusal.clone()));
    }
    if result.get("status").and_then(Value::as_str) == Some("refused") {
        return Ok(OwnerReply::Refused(result.clone()));
    }
    // SessionImportResponse has no status discriminator. The frozen part of
    // this agreement is the outer result wrapper; import_unit may add
    // owner-specific fields without changing that envelope.
    Ok(OwnerReply::Imported)
}

/// Parse the frozen Magic Context state-import envelope. Its response is the
/// raw state-import object rather than the daemon's `{result: ...}` wrapper.
fn parse_magic_context_envelope(value: &Value) -> Result<OwnerReply, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "magic-context response must be an object".to_string())?;
    let ok = object
        .get("ok")
        .and_then(Value::as_bool)
        .ok_or_else(|| "magic-context response must contain boolean ok".to_string())?;
    if ok {
        return Ok(OwnerReply::Imported);
    }
    let refusal = object
        .get("refusal")
        .or_else(|| object.get("conflict"))
        .cloned()
        .or_else(|| {
            let mut fields = object.clone();
            fields.remove("ok");
            (!fields.is_empty()).then_some(Value::Object(fields))
        })
        .ok_or_else(|| "magic-context refusal must contain refusal or conflict".to_string())?;
    Ok(OwnerReply::Refused(refusal))
}

fn parse_owner_response(module: &str, value: &Value) -> Result<OwnerReply, String> {
    if module == "subconscious-broca" || module.ends_with("-broca") || module == "broca" {
        parse_broca_envelope(value)
    } else if module == "magic-context" || module.ends_with("-magic-context") {
        parse_magic_context_envelope(value)
    } else {
        Err(format!(
            "no pinned import_unit envelope for owner module '{module}'"
        ))
    }
}

fn refusal_for_error(module: &str, body: &ErrorBody) -> Option<OwnerReply> {
    let broca = matches!(
        body.code.as_str(),
        "lineage_exists" | "session_live" | "digest_mismatch" | "structurally_invalid"
    );
    let magic_context = body.code == "state_conflict" || body.code == "conflict";
    if (module == "subconscious-broca" || module.ends_with("-broca") || module == "broca") && broca
        || (module == "magic-context" || module.ends_with("-magic-context")) && magic_context
    {
        let refusal = serde_json::from_str::<Value>(&body.message).unwrap_or_else(|_| {
            json!({"code": body.code, "message": body.message})
        });
        Some(OwnerReply::Refused(refusal))
    } else {
        None
    }
}

async fn read_terminal(stream: &mut TcpStream, corr: u64) -> Result<Frame, OwnerWireError> {
    loop {
        let frame = read_frame(stream)
            .await
            .map_err(|error| OwnerWireError::Transport(error.to_string()))?
            .ok_or_else(|| OwnerWireError::Transport("owner connection closed".into()))?;
        if frame.header.ty == FrameType::Ping {
            let pong = Frame::build_with_version(
                frame.header.ver,
                FrameType::Pong,
                frame.header.flags,
                frame.header.channel,
                frame.header.epoch,
                frame.header.corr,
                Vec::new(),
            )
            .map_err(|error| OwnerWireError::Transport(error.to_string()))?;
            write_frame(stream, &pong)
                .await
                .map_err(|error| OwnerWireError::Transport(error.to_string()))?;
            continue;
        }
        if frame.header.corr == corr
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return Ok(frame);
        }
    }
}

async fn call_owner_wire(
    connection_file_path: &Path,
    module: &str,
    unit_id: &str,
    project_root: &Path,
    params: Value,
) -> Result<OwnerReply, OwnerWireError> {
    let connection = connection_file::read(connection_file_path)
        .map_err(|error| OwnerWireError::Transport(format!("read connection file: {error}")))?;
    let endpoint = connection
        .endpoints
        .first()
        .ok_or_else(|| OwnerWireError::Transport("connection file has no endpoints".into()))?;
    let mut stream = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .map_err(|error| OwnerWireError::Transport(format!("connect to subc: {error}")))?;
    authenticate_client(&mut stream, &connection, std::time::Duration::from_secs(2))
        .await
        .map_err(|error| OwnerWireError::Transport(format!("authenticate to subc: {error}")))?;

    let identity = BindIdentity {
        project_root: project_root.to_path_buf(),
        harness: "engram-restore-unit".into(),
        session: unit_id.into(),
    };
    let consumer_identity = match (
        std::env::var(subc_protocol::SUBC_MODULE_ID_ENV).ok(),
        std::env::var(subc_protocol::SUBC_LAUNCH_NONCE_ENV).ok(),
    ) {
        (Some(module_id), Some(launch_nonce))
            if !module_id.is_empty() && !launch_nonce.is_empty() =>
        {
            Some(json!({"module_id": module_id, "launch_nonce": launch_nonce}))
        }
        _ => None,
    };
    let route_corr = 1u64;
    let mut route_open = json!({
        "op": "route.open",
        "target": RouteTarget::ManagementSurface { module_id: module.into() },
        "identity": identity,
    });
    if let Some(consumer_identity) = consumer_identity {
        route_open["consumer_identity"] = consumer_identity;
    }
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        route_corr,
        serde_json::to_vec(&route_open)
            .map_err(|error| OwnerWireError::Transport(error.to_string()))?,
    )
    .map_err(|error| OwnerWireError::Transport(error.to_string()))?;
    write_frame(&mut stream, &frame)
        .await
        .map_err(|error| OwnerWireError::Transport(error.to_string()))?;
    let route_response = read_terminal(&mut stream, route_corr).await?;
    if route_response.header.ty == FrameType::Error {
        let error: ErrorBody = serde_json::from_slice(&route_response.body).map_err(|parse| {
            OwnerWireError::Transport(format!("route.open error is malformed: {parse}"))
        })?;
        return Err(OwnerWireError::Transport(format!(
            "{}: {}",
            error.code, error.message
        )));
    }
    let route: Value = serde_json::from_slice(&route_response.body).map_err(|error| {
        OwnerWireError::Transport(format!("route.open response is malformed: {error}"))
    })?;
    let channel = route
        .get("route_channel")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            OwnerWireError::Transport("route.open response has no route_channel".into())
        })? as u16;
    let epoch = route
        .get("route_epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| OwnerWireError::Transport("route.open response has no route_epoch".into()))?
        as u32;

    let request_corr = 2u64;
    let request = json!({"method": OWNER_IMPORT_OP, "params": params});
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        request_corr,
        serde_json::to_vec(&request)
            .map_err(|error| OwnerWireError::Transport(error.to_string()))?,
    )
    .map_err(|error| OwnerWireError::Transport(error.to_string()))?;
    write_frame(&mut stream, &frame)
        .await
        .map_err(|error| OwnerWireError::Transport(error.to_string()))?;
    let response = read_terminal(&mut stream, request_corr).await?;
    if response.header.ty == FrameType::Error {
        let error: ErrorBody = serde_json::from_slice(&response.body).map_err(|parse| {
            OwnerWireError::Transport(format!("owner error is malformed: {parse}"))
        })?;
        if let Some(reply) = refusal_for_error(module, &error) {
            return Ok(reply);
        }
        return Err(OwnerWireError::Transport(format!(
            "owner rejected import_unit: {}: {}",
            error.code, error.message
        )));
    }
    let body: Value = serde_json::from_slice(&response.body).map_err(|error| {
        OwnerWireError::Transport(format!("owner response is malformed: {error}"))
    })?;
    parse_owner_response(module, &body)
        .map_err(|error| OwnerWireError::Transport(format!("owner envelope rejected: {error}")))
}

/// Execute a unit restore after the caller has verified and opened the
/// generation manifest. The owner callback is invoked strictly in config
/// order; each participant's temp root is removed immediately after that
/// callback returns, including transport failures.
pub fn execute(
    params: &Value,
    config: &EngramConfig,
    entries: &[Entry],
    source: &dyn ChunkSource,
    staging_root: &Path,
    store: &EngramStore,
    connection_file_path: &Path,
) -> Result<Value, (String, String)> {
    let kind = params
        .get("kind")
        .and_then(Value::as_str)
        .ok_or(("invalid_request".into(), "kind required".into()))?;
    let id = params
        .get("id")
        .and_then(Value::as_str)
        .ok_or(("invalid_request".into(), "id required".into()))?;
    sanitize_unit_id(id).map_err(|error| ("id_invalid".into(), error))?;
    let generation = params
        .get("generation")
        .and_then(Value::as_u64)
        .ok_or(("invalid_request".into(), "generation required".into()))?;
    let participants = config.restore_kinds.get(kind).ok_or((
        "unknown_kind".into(),
        format!("restore kind '{kind}' is not configured"),
    ))?;

    let run_id = id_from_param(params.get("runId").and_then(Value::as_str))?;
    let existing = store
        .restore_unit_run(run_id)
        .map_err(|error| ("store_failed".into(), error.to_string()))?;
    let (command_id, prior_outcomes, prior_state) = match existing {
        Some(row) => {
            if row.kind != kind || row.unit_id != id || row.generation != generation {
                return Err((
                    "run_mismatch".into(),
                    "runId names a different restore unit".into(),
                ));
            }
            let outcomes = serde_json::from_slice::<Vec<Value>>(&row.owner_outcomes_json)
                .map_err(|error| ("store_failed".into(), format!("stored outcomes: {error}")))?;
            (row.command_id, outcomes, row.state)
        }
        None => {
            let mut command_id = [0u8; 16];
            getrandom::getrandom(&mut command_id).expect("OS CSPRNG");
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs() as i64)
                .unwrap_or(0);
            store
                .create_restore_unit_run(&RestoreUnitRow {
                    run_id,
                    kind: kind.into(),
                    unit_id: id.into(),
                    generation,
                    command_id,
                    state: "persisted".into(),
                    owner_outcomes_json: b"[]".to_vec(),
                    created_at: now,
                })
                .map_err(|error| ("store_failed".into(), error.to_string()))?;
            (command_id, Vec::new(), "persisted".into())
        }
    };
    if prior_state == "completed" {
        return Ok(unit_result(
            generation,
            kind,
            id,
            &run_id,
            &command_id,
            &prior_outcomes,
        ));
    }

    let temp_root = staging_root.join("restore-unit").join(
        run_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    );
    if temp_root.exists() {
        fs::remove_dir_all(&temp_root)
            .map_err(|error| ("materialization_failed".into(), error.to_string()))?;
    }
    fs::create_dir_all(&temp_root)
        .map_err(|error| ("materialization_failed".into(), error.to_string()))?;
    let cleanup = TempTreeGuard(temp_root.clone());
    store
        .update_restore_unit_run(run_id, "materializing", b"[]")
        .map_err(|error| ("store_failed".into(), error.to_string()))?;
    let mut prepared = Vec::with_capacity(participants.len());
    for (index, participant) in participants.iter().enumerate() {
        let paths = participant.paths.as_ref().map(|templates| {
            templates
                .iter()
                .map(|template| substitute_template(template, id))
                .collect::<Result<Vec<_>, _>>()
        });
        let paths = match paths {
            None => None,
            Some(Ok(paths)) => Some(paths),
            Some(Err(error)) => return Err(("template_invalid".into(), error)),
        };
        let root = temp_root.join(format!("participant-{index}"));
        restore::materialize_selected(entries, paths.as_deref(), source, &root).map_err(
            |error| {
                (
                    "materialization_failed".into(),
                    format!("{}: {error:?}", participant.module),
                )
            },
        )?;
        let source = match participant.source.as_deref() {
            Some(template) => substitute_template(template, id)
                .map_err(|error| ("template_invalid".into(), error))
                .map(|path| root.join(path))?,
            None => root.clone(),
        };
        if !source.exists()
            || fs::symlink_metadata(&source)
                .map(|metadata| metadata.file_type().is_symlink())
                .unwrap_or(true)
        {
            return Err((
                "materialization_failed".into(),
                format!(
                    "{}: source path is absent or is a symlink",
                    participant.module
                ),
            ));
        }
        prepared.push((participant, root, source));
    }

    store
        .update_restore_unit_run(
            run_id,
            "invoking",
            &serde_json::to_vec(&prior_outcomes).unwrap(),
        )
        .map_err(|error| ("store_failed".into(), error.to_string()))?;
    let project_root = params
        .get("projectRoot")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let mut outcomes = prior_outcomes;
    for (participant, root, source) in prepared {
        let mut owner_params = json!({
            "kind": kind,
            "id": id,
            "source": source,
            "commandId": command_hex(&command_id),
        });
        if let Some(mode) = params.get("mode") {
            owner_params["mode"] = mode.clone();
        }
        let reply = tokio::runtime::Handle::current().block_on(call_owner_wire(
            connection_file_path,
            &participant.module,
            id,
            &project_root,
            owner_params,
        ));
        let outcome = match reply {
            Ok(OwnerReply::Imported) => outcome_imported(&participant.module),
            Ok(OwnerReply::Refused(refusal)) => outcome_refused(&participant.module, refusal),
            Err(OwnerWireError::Transport(message)) => {
                outcome_transport_error(&participant.module, message)
            }
        };
        // The owner may rewrite its source in place. It is intentionally not
        // digest-checked here; only the pre-call materialization is trusted.
        let _ = fs::remove_dir_all(root);
        outcomes.push(outcome);
        store
            .update_restore_unit_run(run_id, "invoking", &serde_json::to_vec(&outcomes).unwrap())
            .map_err(|error| ("store_failed".into(), error.to_string()))?;
    }
    store
        .update_restore_unit_run(run_id, "completed", &serde_json::to_vec(&outcomes).unwrap())
        .map_err(|error| ("store_failed".into(), error.to_string()))?;
    drop(cleanup);
    Ok(unit_result(
        generation,
        kind,
        id,
        &run_id,
        &command_id,
        &outcomes,
    ))
}

struct TempTreeGuard(PathBuf);

impl Drop for TempTreeGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_and_template_validation_happens_before_substitution() {
        assert!(sanitize_unit_id("session_01.ok").is_ok());
        assert!(sanitize_unit_id("session/01").is_err());
        assert_eq!(
            substitute_template("wal/{id}.wal", "s-1").unwrap(),
            "wal/s-1.wal"
        );
        assert!(substitute_template("../wal/{id}.wal", "s-1").is_err());
        assert!(substitute_template("wal/{id}.wal", "s/1").is_err());
    }

    #[test]
    fn owner_envelopes_are_not_interchangeable() {
        let broca = json!({
            "result": {
                "run_id": "r",
                "synthesized_tool_results": 0,
                "dropped_orphan_tool_results": 0,
                "already_imported": false
            }
        });
        assert_eq!(parse_broca_envelope(&broca), Ok(OwnerReply::Imported));
        assert!(parse_magic_context_envelope(&broca).is_err());

        let mc = json!({"ok": true, "imported": 1, "duplicate": false});
        assert_eq!(parse_magic_context_envelope(&mc), Ok(OwnerReply::Imported));
        assert!(parse_broca_envelope(&mc).is_err());

        let conflict = json!({
            "ok": false,
            "live_rows": 3,
            "live_coverage_ordinal": 10,
            "artifact_coverage_ordinal": 8,
            "live_last_activity_ms": 99
        });
        assert_eq!(
            parse_magic_context_envelope(&conflict),
            Ok(OwnerReply::Refused(json!({
                "live_rows": 3,
                "live_coverage_ordinal": 10,
                "artifact_coverage_ordinal": 8,
                "live_last_activity_ms": 99
            })))
        );
    }
}
