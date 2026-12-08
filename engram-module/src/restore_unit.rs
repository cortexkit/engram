//! Cross-module unit restore orchestration.
//!
//! This module deliberately keeps the owner wire envelopes separate. Broca's
//! management surface wraps its result in `{result: ...}`, while Magic
//! Context's state-import surface returns the state-import value directly.
//! Treating those envelopes as interchangeable would turn a protocol drift
//! into a false successful restore.

use std::{
    fs,
    future::Future,
    path::{Path, PathBuf},
    time::Duration,
};

use engram_core::{
    commit::Entry,
    restore::{self, ChunkSource},
};
use engram_store::{EngramStore, RestoreUnitRow};
use serde_json::{json, Value};
use subc_protocol::{BindIdentity, ErrorBody, RouteTarget};

use crate::config::{EngramConfig, RestoreParticipant};

const OWNER_IMPORT_OP: &str = "import_unit";
/// The longest one owner's `import_unit` may take, connect to reply.
///
/// The call runs under the restore run guard, so an owner that accepts the
/// route and then never answers would otherwise hold every later restore
/// behind it for good. An import is a bounded local install (a session WAL, a
/// state file), so ten minutes is far past an honest one. A call that runs out
/// is recorded as a retryable transport error; the retry reuses the run's
/// command id, which owners treat as idempotent, so a late landing is safe.
const OWNER_IMPORT_DEADLINE: Duration = Duration::from_secs(10 * 60);
const PARTICIPANT_PLAN_DIGEST_DOMAIN: &[u8] = b"engram/restore-unit/participant-plan/v1";

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedParticipant {
    module: String,
    paths: Option<Vec<String>>,
    source: Option<String>,
}

#[derive(Debug)]
pub(crate) enum OwnerWireError {
    Transport(String),
}

#[derive(Debug, Clone, PartialEq)]
enum OwnerReply {
    Imported,
    Refused(Value),
}

trait OwnerCaller {
    fn call(
        &mut self,
        module: &str,
        unit_id: &str,
        params: Value,
    ) -> Result<OwnerReply, OwnerWireError>;
}

struct WireOwnerCaller {
    connection_file_path: PathBuf,
    deadline: Duration,
}

#[cfg(test)]
type OwnerCallHook = Box<dyn FnMut(&str, Value) -> Result<OwnerReply, OwnerWireError>>;

#[cfg(test)]
thread_local! {
    static OWNER_CALL_HOOK: std::cell::RefCell<Option<OwnerCallHook>> = const { std::cell::RefCell::new(None) };
}

impl OwnerCaller for WireOwnerCaller {
    fn call(
        &mut self,
        module: &str,
        unit_id: &str,
        params: Value,
    ) -> Result<OwnerReply, OwnerWireError> {
        #[cfg(test)]
        if let Some(reply) = OWNER_CALL_HOOK.with(|hook| {
            hook.borrow_mut()
                .as_mut()
                .map(|call| call(module, params.clone()))
        }) {
            return reply;
        }
        block_on_bounded(
            self.deadline,
            call_owner_wire(&self.connection_file_path, module, unit_id, params),
        )
        .map_err(|elapsed| {
            OwnerWireError::Transport(format!(
                "owner {module} did not answer {OWNER_IMPORT_OP} within {elapsed:?}"
            ))
        })?
    }
}

/// Drive one owner call from blocking code, giving up after `deadline`.
///
/// Every owner call connects, authenticates, and then reads until the owner
/// answers, and only the handshake carries its own bound; an owner that takes
/// the request and goes quiet would block the caller forever. `Err` carries
/// the deadline that ran out.
///
/// The callers run on the blocking pool, inside the module's runtime. Without
/// one (a tool or test driving the module directly) a private single-threaded
/// runtime runs the call rather than panicking.
pub(crate) fn block_on_bounded<F: Future>(
    deadline: Duration,
    future: F,
) -> Result<F::Output, Duration> {
    let bounded = async move { tokio::time::timeout(deadline, future).await };
    let outcome = match tokio::runtime::Handle::try_current() {
        Ok(handle) => handle.block_on(bounded),
        Err(_) => match tokio::runtime::Builder::new_current_thread()
            .on_thread_start(|| {
                crate::thread_protection::protect_current_thread("owner call runtime")
            })
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime.block_on(bounded),
            Err(error) => {
                eprintln!("engram: no runtime for an owner call and none could be built: {error}");
                return Err(Duration::ZERO);
            }
        },
    };
    outcome.map_err(|_| deadline)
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

fn resolve_participant_plan(
    participants: &[RestoreParticipant],
    id: &str,
) -> Result<Vec<ResolvedParticipant>, String> {
    participants
        .iter()
        .map(|participant| {
            let paths = participant
                .paths
                .as_ref()
                .map(|templates| {
                    templates
                        .iter()
                        .map(|template| substitute_template(template, id))
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?;
            let source = participant
                .source
                .as_deref()
                .map(|template| substitute_template(template, id))
                .transpose()?;
            Ok(ResolvedParticipant {
                module: participant.module.clone(),
                paths,
                source,
            })
        })
        .collect()
}

fn participant_entries(
    participant: &ResolvedParticipant,
    entries: &[Entry],
    participants: &[ResolvedParticipant],
) -> Result<Vec<Entry>, (String, String)> {
    let owner_prefix = format!("{}/", participant.module);
    if let Some(paths) = &participant.paths {
        // Only participants' pieces are read; an unrelated module's piece
        // must not be required to resolve a path for this owner.
        for entry in entries.iter().filter(|entry| {
            !entry.entry_id.starts_with(&owner_prefix)
                && entry.entry_id.split_once('/').is_some_and(|(owner, _)| {
                    participants
                        .iter()
                        .any(|participant| participant.module == owner)
                })
        }) {
            if let Some(item) = entry.items.iter().find(|item| paths.contains(&item.path)) {
                return Err((
                    "entry_owner_mismatch".into(),
                    format!(
                        "{}: path '{}' belongs to entry '{}' owned by another module",
                        participant.module, item.path, entry.entry_id
                    ),
                ));
            }
        }
    }
    let owned = entries
        .iter()
        .filter(|entry| entry.entry_id.starts_with(&owner_prefix))
        .cloned()
        .collect::<Vec<_>>();
    if owned.is_empty() {
        return Err((
            "no_owned_entries".into(),
            format!(
                "{}: no owned entries in this generation",
                participant.module
            ),
        ));
    }
    Ok(owned)
}

fn hash_framed_bytes(hasher: &mut blake3::Hasher, value: &[u8]) {
    let len = u64::try_from(value.len()).expect("participant plan field length fits u64");
    hasher.update(&len.to_le_bytes());
    hasher.update(value);
}

fn participant_plan_digest(participants: &[ResolvedParticipant]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PARTICIPANT_PLAN_DIGEST_DOMAIN);
    let participant_count =
        u64::try_from(participants.len()).expect("participant plan count fits u64");
    hasher.update(&participant_count.to_le_bytes());
    for participant in participants {
        hash_framed_bytes(&mut hasher, participant.module.as_bytes());
        match &participant.paths {
            Some(paths) => {
                hasher.update(&[1]);
                let path_count =
                    u64::try_from(paths.len()).expect("participant path count fits u64");
                hasher.update(&path_count.to_le_bytes());
                for path in paths {
                    hash_framed_bytes(&mut hasher, path.as_bytes());
                }
            }
            None => {
                hasher.update(&[0]);
            }
        }
        match &participant.source {
            Some(source) => {
                hasher.update(&[1]);
                hash_framed_bytes(&mut hasher, source.as_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
    }
    *hasher.finalize().as_bytes()
}

fn command_hex(command_id: &[u8; 16]) -> String {
    crate::hex_bytes(command_id)
}

pub(super) fn id_from_param(value: Option<&str>) -> Result<[u8; 16], (String, String)> {
    let Some(value) = value else {
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).expect("OS CSPRNG");
        return Ok(id);
    };
    if let Some(id) = crate::cloud::hex_array::<16>(value) {
        return Ok(id);
    }
    // A run id this module returned is always 32 hex digits. Anything else
    // made only of hex digits is one of those cut short or mistyped, and
    // hashing it would quietly start a NEW run instead of resuming the one
    // the caller meant, so it is refused.
    if value.is_empty() || value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err((
            "invalid_request".into(),
            "runId must be the 32-hex-digit id a previous run returned, or a caller token \
             that is not hexadecimal"
                .into(),
        ));
    }
    // A stable compact form is useful to callers that keep a run token in
    // a JSON database rather than exposing a hexadecimal implementation
    // detail. The token is still persisted as the canonical 16-byte key.
    let digest = blake3::hash(value.as_bytes());
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest.as_bytes()[..16]);
    Ok(id)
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
        "runId": crate::hex_bytes(run_id),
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

fn outcome_is_terminal(outcome: &Value) -> bool {
    match outcome.get("status").and_then(Value::as_str) {
        Some("imported") => true,
        Some("refused") => outcome.get("retryable").and_then(Value::as_bool) == Some(false),
        _ => false,
    }
}

fn prior_owner_is_terminal(outcomes: &[Value], module: &str) -> bool {
    outcomes.iter().any(|outcome| {
        outcome.get("module").and_then(Value::as_str) == Some(module)
            && outcome_is_terminal(outcome)
    })
}

fn replace_owner_outcome(outcomes: &mut Vec<Value>, outcome: Value) {
    let module = outcome
        .get("module")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if let Some(existing) = module.as_deref().and_then(|module| {
        outcomes
            .iter_mut()
            .find(|outcome| outcome.get("module").and_then(Value::as_str) == Some(module))
    }) {
        *existing = outcome;
    } else {
        outcomes.push(outcome);
    }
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

/// The owners whose `import_unit` envelope is pinned, recognised by module
/// name in one place so the envelope parser and the error mapping cannot
/// disagree about which owner a module is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnerFamily {
    Broca,
    MagicContext,
}

fn owner_family(module: &str) -> Option<OwnerFamily> {
    if module == "subconscious-broca" || module.ends_with("-broca") || module == "broca" {
        Some(OwnerFamily::Broca)
    } else if module == "magic-context" || module.ends_with("-magic-context") {
        Some(OwnerFamily::MagicContext)
    } else {
        None
    }
}

fn parse_owner_response(module: &str, value: &Value) -> Result<OwnerReply, String> {
    match owner_family(module) {
        Some(OwnerFamily::Broca) => parse_broca_envelope(value),
        Some(OwnerFamily::MagicContext) => parse_magic_context_envelope(value),
        None => Err(format!(
            "no pinned import_unit envelope for owner module '{module}'"
        )),
    }
}

fn refusal_for_error(module: &str, body: &ErrorBody) -> Option<OwnerReply> {
    let typed_refusal = match owner_family(module)? {
        OwnerFamily::Broca => matches!(
            body.code.as_str(),
            "lineage_exists" | "session_live" | "digest_mismatch" | "structurally_invalid"
        ),
        OwnerFamily::MagicContext => body.code == "state_conflict" || body.code == "conflict",
    };
    if typed_refusal {
        // Some owners put refusal fields in the message. Keep those fields,
        // but the error body's code and detail take precedence over message text.
        let mut refusal = serde_json::from_str::<serde_json::Map<String, Value>>(&body.message)
            .unwrap_or_else(|_| {
                serde_json::Map::from_iter([("message".into(), json!(body.message))])
            });
        refusal.insert("code".into(), json!(body.code));
        if let Some(detail) = &body.detail {
            refusal.insert("detail".into(), detail.clone());
        }
        Some(OwnerReply::Refused(Value::Object(refusal)))
    } else {
        None
    }
}

/// Opens its own connection per call, and must keep doing so.
///
/// A socket killed without FIN/RST — host sleep/wake is the common cause —
/// reports nothing: writes vanish and the reader blocks, so the only symptom is
/// a request timeout. Caching this stream across calls would therefore let one
/// dead socket silently swallow every later owner call. Connect-use-drop makes
/// that unrepresentable rather than merely unlikely: the cloud legs get the
/// same property from reqwest's pool, which discards a connection on timeout
/// instead of returning it.
async fn call_owner_wire(
    connection_file_path: &Path,
    module: &str,
    unit_id: &str,
    params: Value,
) -> Result<OwnerReply, OwnerWireError> {
    let identity = BindIdentity::new("engram-restore-unit", unit_id);
    match call_owner_method(
        connection_file_path,
        module,
        identity,
        OWNER_IMPORT_OP,
        params,
    )
    .await?
    {
        Err(error) => {
            if let Some(reply) = refusal_for_error(module, &error) {
                return Ok(reply);
            }
            Err(OwnerWireError::Transport(format!(
                "owner rejected import_unit: {}: {}",
                error.code, error.message
            )))
        }
        Ok(body) => parse_owner_response(module, &body).map_err(|error| {
            OwnerWireError::Transport(format!("owner envelope rejected: {error}"))
        }),
    }
}

/// One management-surface call over a fresh self-claim connection. Routing
/// failures remain transport errors; only the owner's typed error is returned
/// as `Ok(Err(error))`. Imports, capture holds and repo enumeration share this
/// path without changing their response envelopes.
pub(crate) async fn call_owner_method(
    connection_file_path: &Path,
    module: &str,
    identity: BindIdentity,
    method: &str,
    params: Value,
) -> Result<Result<Value, ErrorBody>, OwnerWireError> {
    use subc_client_rs::{CallError, CallOptions, ConsumerOptions, SubcConsumer};

    let transport = |error: &dyn std::fmt::Display| OwnerWireError::Transport(error.to_string());
    let consumer = SubcConsumer::connect(connection_file_path, ConsumerOptions::default())
        .await
        .map_err(|error| transport(&error))?;
    let result = async {
        let options = CallOptions {
            timeout: OWNER_IMPORT_DEADLINE,
            ..CallOptions::default()
        };
        let route = consumer
            .open_route(
                RouteTarget::ManagementSurface {
                    module_id: module.into(),
                },
                identity,
                options.clone(),
            )
            .await
            .map_err(|error| transport(&error))?;
        let request = serde_json::to_vec(&json!({"method": method, "params": params}))
            .map_err(|error| transport(&error))?;
        let response = match consumer.request(&route, request, options).await {
            Ok(body) => body,
            Err(CallError::Module(error)) => return Ok(Err(error)),
            Err(error) => return Err(transport(&error)),
        };
        let mut body: Value = serde_json::from_slice(&response).map_err(|error| {
            OwnerWireError::Transport(format!("owner response is malformed: {error}"))
        })?;
        // Management replies carry a result envelope; accepting a bare body
        // would conceal a provider contract mismatch.
        let result = body.get_mut("result").map(Value::take).ok_or_else(|| {
            OwnerWireError::Transport("owner response has no result envelope".into())
        })?;
        Ok(Ok(result))
    }
    .await;
    consumer.close().await;
    result
}

/// Paths, origin report, and warnings to include in a unit-restore reply.
pub struct RestoreUnitContext<'a> {
    pub origin: Value,
    pub warnings: Vec<Value>,
    pub staging_root: &'a Path,
    pub store: &'a EngramStore,
    pub connection_file_path: &'a Path,
    pub recovery: &'a crate::EngramState,
    pub database_names: &'a crate::restore_runtime::database_names::DatabaseRestoreNames,
}

struct HandoffContext<'a> {
    staging_root: &'a Path,
    store: &'a EngramStore,
    recovery: Option<&'a crate::EngramState>,
    database_names: &'a crate::restore_runtime::database_names::DatabaseRestoreNames,
}

pub(crate) struct UnitRun<'a> {
    kind: &'a str,
    id: &'a str,
    generation: u64,
    resolved_plan: Vec<ResolvedParticipant>,
    plan_digest: [u8; 32],
    run_id: [u8; 16],
    command_id: [u8; 16],
    prior_outcomes: Vec<Value>,
    completed: bool,
    new_run: bool,
}

impl<'a> UnitRun<'a> {
    /// Resolve retry identity before any artifact reads. A new run is not
    /// persisted until its owner's selection has been validated.
    pub(crate) fn resolve(
        params: &'a Value,
        config: &EngramConfig,
        store: &EngramStore,
    ) -> Result<Self, (String, String)> {
        let kind = params["kind"]
            .as_str()
            .ok_or(("invalid_request".into(), "kind required".into()))?;
        let id = params["id"]
            .as_str()
            .ok_or(("invalid_request".into(), "id required".into()))?;
        sanitize_unit_id(id).map_err(|error| ("id_invalid".into(), error))?;
        let generation = params["generation"]
            .as_u64()
            .ok_or(("invalid_request".into(), "generation required".into()))?;
        let participants = config.restore_kinds.get(kind).ok_or((
            "unknown_kind".into(),
            format!("restore kind '{kind}' is not configured"),
        ))?;
        let resolved_plan = resolve_participant_plan(participants, id)
            .map_err(|error| ("template_invalid".into(), error))?;
        let mut request_hasher = blake3::Hasher::new();
        request_hasher.update(b"engram/restore-unit/request-plan/v2");
        request_hasher.update(&participant_plan_digest(&resolved_plan));
        match params.get("mode") {
            None => {
                request_hasher.update(&[0]);
            }
            Some(mode) => {
                request_hasher.update(&[1]);
                hash_framed_bytes(
                    &mut request_hasher,
                    &serde_json::to_vec(mode).expect("JSON mode serializes"),
                );
            }
        }
        let plan_digest = *request_hasher.finalize().as_bytes();
        let run_id = match params.get("runId").and_then(Value::as_str) {
            Some(value) => id_from_param(Some(value))?,
            None => store
                .pending_restore_unit_run_for_plan(kind, id, generation, Some(plan_digest))
                .map_err(|error| ("store_failed".into(), error.to_string()))?
                .map(|row| row.run_id)
                .unwrap_or(id_from_param(None)?),
        };
        let existing = store
            .restore_unit_run(run_id)
            .map_err(|error| ("store_failed".into(), error.to_string()))?;
        let new_run = existing.is_none();
        let (command_id, prior_outcomes, completed) = match existing {
            Some(row) => {
                if row.kind != kind
                    || row.unit_id != id
                    || row.generation != generation
                    || row.participant_plan_digest != Some(plan_digest)
                {
                    return Err((
                        "run_mismatch".into(),
                        "runId names a different restore unit".into(),
                    ));
                }
                let outcomes = serde_json::from_slice::<Vec<Value>>(&row.owner_outcomes_json)
                    .map_err(|error| {
                        ("store_failed".into(), format!("stored outcomes: {error}"))
                    })?;
                (row.command_id, outcomes, row.state == "completed")
            }
            None => {
                let mut command_id = [0u8; 16];
                getrandom::getrandom(&mut command_id).expect("OS CSPRNG");
                (command_id, Vec::new(), false)
            }
        };
        Ok(Self {
            kind,
            id,
            generation,
            resolved_plan,
            plan_digest,
            run_id,
            command_id,
            prior_outcomes,
            completed,
            new_run,
        })
    }

    pub(crate) fn remaining_modules(&self) -> impl Iterator<Item = &str> {
        self.resolved_plan
            .iter()
            .filter(|participant| {
                !self.completed
                    && !prior_owner_is_terminal(&self.prior_outcomes, &participant.module)
            })
            .map(|participant| participant.module.as_str())
    }
}

/// Execute a unit restore after the caller has verified and opened the
/// generation manifest. The owner callback is invoked strictly in config
/// order; each participant's temp root is removed immediately after that
/// callback returns, including transport failures.
pub(crate) fn execute(
    params: &Value,
    run: UnitRun<'_>,
    entries: &[Entry],
    source: &dyn ChunkSource,
    context: RestoreUnitContext<'_>,
) -> Result<Value, (String, String)> {
    let mut caller = WireOwnerCaller {
        connection_file_path: context.connection_file_path.to_path_buf(),
        deadline: OWNER_IMPORT_DEADLINE,
    };
    execute_with_recovery(
        params,
        run,
        entries,
        source,
        &mut caller,
        HandoffContext {
            staging_root: context.staging_root,
            store: context.store,
            recovery: Some(context.recovery),
            database_names: context.database_names,
        },
    )
    .map(|mut result| {
        result["origin"] = context.origin;
        result["warnings"] = json!(context.warnings);
        result
    })
}

#[cfg(test)]
fn execute_with_caller(
    params: &Value,
    config: &EngramConfig,
    entries: &[Entry],
    source: &dyn ChunkSource,
    staging_root: &Path,
    store: &EngramStore,
    caller: &mut dyn OwnerCaller,
) -> Result<Value, (String, String)> {
    let run = UnitRun::resolve(params, config, store)?;
    execute_with_recovery(
        params,
        run,
        entries,
        source,
        caller,
        HandoffContext {
            staging_root,
            store,
            recovery: None,
            database_names: &Default::default(),
        },
    )
}

fn execute_with_recovery(
    params: &Value,
    run: UnitRun<'_>,
    entries: &[Entry],
    source: &dyn ChunkSource,
    caller: &mut dyn OwnerCaller,
    handoff: HandoffContext<'_>,
) -> Result<Value, (String, String)> {
    let HandoffContext {
        staging_root,
        store,
        recovery,
        database_names,
    } = handoff;
    let UnitRun {
        kind,
        id,
        generation,
        resolved_plan,
        plan_digest,
        run_id,
        command_id,
        prior_outcomes,
        completed,
        new_run,
    } = run;
    if completed {
        return Ok(unit_result(
            generation,
            kind,
            id,
            &run_id,
            &command_id,
            &prior_outcomes,
        ));
    }

    // Validate every pending selection before any owner sees plaintext. An
    // owner with a durable outcome no longer needs its artifacts.
    let mut owned_entries = resolved_plan
        .iter()
        .map(|participant| {
            if prior_owner_is_terminal(&prior_outcomes, &participant.module) {
                Ok(Vec::new())
            } else {
                participant_entries(participant, entries, &resolved_plan)
            }
        })
        .collect::<Result<Vec<_>, _>>()?;

    let temp_root = staging_root
        .join("restore-unit")
        .join(crate::hex_bytes(&run_id));
    if let Some(state) = recovery {
        // The owner decides its own install location. Only the entry IDs and
        // the plaintext handoff path are visible here.
        state.check_restore_recovery_entries(
            resolved_plan
                .iter()
                .zip(&owned_entries)
                .filter(|(participant, _)| {
                    !prior_owner_is_terminal(&prior_outcomes, &participant.module)
                })
                .flat_map(|(_, entries)| entries.iter().map(|entry| entry.entry_id.as_str())),
        )?;
        state.check_restore_recovery_staging(&temp_root)?;
    }
    if new_run {
        store
            .create_restore_unit_run(&RestoreUnitRow {
                run_id,
                kind: kind.into(),
                unit_id: id.into(),
                generation,
                command_id,
                participant_plan_digest: Some(plan_digest),
                state: "persisted".into(),
                owner_outcomes_json: b"[]".to_vec(),
                created_at: crate::unix_now_secs(),
            })
            .map_err(|error| ("store_failed".into(), error.to_string()))?;
    }
    if temp_root.exists() {
        fs::remove_dir_all(&temp_root).map_err(|error| {
            // An owner may still hold files of an earlier attempt's handoff
            // tree open. Nothing has been materialized or imported by this
            // call yet, so the caller can close it and retry.
            if crate::is_sharing_violation(&error) {
                let imported = prior_outcomes
                    .iter()
                    .filter(|outcome| {
                        outcome.get("status").and_then(Value::as_str) == Some("imported")
                    })
                    .filter_map(|outcome| outcome.get("module").and_then(Value::as_str))
                    .collect::<Vec<_>>();
                crate::target_in_use_refusal(
                    &temp_root,
                    &if imported.is_empty() {
                        "No owner has imported this restore unit yet.".to_string()
                    } else {
                        format!(
                            "Owners that already imported this restore unit keep their import: {}.",
                            imported.join(", ")
                        )
                    },
                )
            } else {
                ("materialization_failed".into(), error.to_string())
            }
        })?;
    }
    engram_core::private_fs::create_dir_all(&temp_root)
        .map_err(|error| ("materialization_failed".into(), error.to_string()))?;
    set_private_dir(&temp_root)
        .map_err(|error| ("materialization_failed".into(), error.to_string()))?;
    let cleanup = TempTreeGuard(temp_root.clone());
    store
        .update_restore_unit_run(
            run_id,
            "materializing",
            &serde_json::to_vec(&prior_outcomes).unwrap(),
        )
        .map_err(|error| ("store_failed".into(), error.to_string()))?;
    let mut prepared = Vec::with_capacity(resolved_plan.len());
    for (index, participant) in resolved_plan.iter().enumerate() {
        if prior_owner_is_terminal(&prior_outcomes, &participant.module) {
            continue;
        }
        let root = temp_root.join(format!("participant-{index}"));
        let materialization_error = |error| match error {
            restore::RestoreError::ObjectReadUnavailable(error) => {
                crate::object_read_refusal(&error, &participant.module)
            }
            error => (
                "materialization_failed".into(),
                format!("{}: {error:?}", participant.module),
            ),
        };
        let owned = &mut owned_entries[index];
        let paths = participant
            .paths
            .as_ref()
            .map(|paths| {
                paths
                    .iter()
                    .map(|path| database_names.unit_path(owned, path))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()
            .map_err(materialization_error)?;
        let owner_source = participant
            .source
            .as_ref()
            .map(|path| database_names.unit_path(owned, path))
            .transpose()
            .map_err(materialization_error)?;
        database_names
            .project(owned)
            .map_err(materialization_error)?;
        restore::materialize_selected(owned, paths.as_deref(), source, &root)
            .map_err(materialization_error)?;
        let source = match owner_source {
            Some(path) => root.join(path),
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
    verify_private_tree(&temp_root).map_err(|error| ("materialization_failed".into(), error))?;

    store
        .update_restore_unit_run(
            run_id,
            "invoking",
            &serde_json::to_vec(&prior_outcomes).unwrap(),
        )
        .map_err(|error| ("store_failed".into(), error.to_string()))?;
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
        let reply = caller.call(&participant.module, id, owner_params);
        let outcome = match reply {
            Ok(OwnerReply::Imported) => outcome_imported(&participant.module),
            Ok(OwnerReply::Refused(refusal)) => outcome_refused(&participant.module, refusal),
            Err(OwnerWireError::Transport(message)) => {
                outcome_transport_error(&participant.module, message)
            }
        };
        // The owner may rewrite its source in place. It is intentionally not
        // digest-checked here; only the pre-call materialization is trusted.
        replace_owner_outcome(&mut outcomes, outcome);
        // Record the landed outcome before cleanup so a retry skips this owner.
        store
            .update_restore_unit_run(run_id, "invoking", &serde_json::to_vec(&outcomes).unwrap())
            .map_err(|error| ("store_failed".into(), error.to_string()))?;
        fs::remove_dir_all(root).map_err(|error| {
            (
                "cleanup_failed".into(),
                format!(
                    "{}: remove decrypted participant tree: {error}",
                    participant.module
                ),
            )
        })?;
    }
    let final_state = if resolved_plan.iter().all(|participant| {
        outcomes.iter().any(|outcome| {
            outcome.get("module").and_then(Value::as_str) == Some(participant.module.as_str())
                && outcome_is_terminal(outcome)
        })
    }) {
        "completed"
    } else {
        "invoking"
    };
    store
        .update_restore_unit_run(run_id, final_state, &serde_json::to_vec(&outcomes).unwrap())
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

#[cfg(unix)]
fn set_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

// Windows narrows the handoff root with a protected owner-only DACL that
// does not propagate into existing children; materialization creates every
// child owner-only itself.
#[cfg(not(unix))]
fn set_private_dir(path: &Path) -> std::io::Result<()> {
    engram_core::private_fs::protect_directory(path)
}

#[cfg(unix)]
fn verify_private_tree(root: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| format!("inspect private restore tree: {error}"))?;
        let mode = metadata.permissions().mode() & 0o7777;
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "private restore tree contains symlink {}",
                path.display()
            ));
        }
        if metadata.is_dir() {
            if mode != 0o700 {
                return Err(format!(
                    "private restore directory {} has mode {mode:o}, expected 700",
                    path.display()
                ));
            }
            for entry in fs::read_dir(&path)
                .map_err(|error| format!("inspect private restore tree: {error}"))?
            {
                stack.push(
                    entry
                        .map_err(|error| format!("inspect private restore tree: {error}"))?
                        .path(),
                );
            }
        } else if metadata.is_file() {
            if mode != 0o600 {
                return Err(format!(
                    "private restore file {} has mode {mode:o}, expected 600",
                    path.display()
                ));
            }
        } else {
            return Err(format!(
                "private restore tree contains special file {}",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Windows reads each entry's owner and DACL, refusing anything not
/// owner-only, any unreadable descriptor, any reparse point and any entry
/// that is neither a regular file nor a directory.
#[cfg(windows)]
fn verify_private_tree(root: &Path) -> Result<(), String> {
    crate::private_data::verify_private_tree(root)
        .map_err(|error| format!("private restore tree refused: {error}"))
}

#[cfg(not(any(unix, windows)))]
fn verify_private_tree(root: &Path) -> Result<(), String> {
    Err(format!(
        "private restore tree {} cannot be verified on this platform",
        root.display()
    ))
}

impl Drop for TempTreeGuard {
    fn drop(&mut self) {
        // Rust's Drop implementation cannot return cleanup errors. The restore run
        // records each owner result before removing this decrypted tree, so failed
        // removal leaves a run whose cleanup can be retried.
        match fs::remove_dir_all(&self.0) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                eprintln!(
                    "failed to remove decrypted restore-unit tree {}: {error}",
                    self.0.display()
                );
                return;
            }
        }
        if let Some(parent) = self.0.parent() {
            let empty = match fs::read_dir(parent) {
                Ok(mut entries) => entries.next().is_none(),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
                Err(error) => {
                    eprintln!(
                        "failed to inspect restore-unit staging directory {}: {error}",
                        parent.display()
                    );
                    return;
                }
            };
            if empty {
                match fs::remove_dir(parent) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => eprintln!(
                        "failed to remove empty restore-unit staging directory {}: {error}",
                        parent.display()
                    ),
                }
            }
        }
    }
}

#[cfg(test)]
mod catalog_name_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::{BTreeMap, HashMap, VecDeque},
        panic::{catch_unwind, AssertUnwindSafe},
    };
    use subc_protocol::{Flags, Frame, FrameType, Priority};
    use subc_transport::{read_frame, write_frame};

    use crate::config::RestoreParticipant;
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
    use engram_core::commit::{DataRef, Item, ItemKind, ObjRef};
    use engram_core::envelope::ObjectType;
    use engram_core::restore::RestoreError;

    struct SimSource(HashMap<[u8; 16], Vec<u8>>);

    impl ChunkSource for SimSource {
        fn fetch(
            &self,
            object: &ObjRef,
            _object_type: ObjectType,
        ) -> Result<Vec<u8>, RestoreError> {
            self.0
                .get(&object.object_id)
                .cloned()
                .ok_or(RestoreError::ObjectCorrupt(object.object_id))
        }
    }

    #[derive(Clone)]
    enum SimResponse {
        Value(Value),
        #[cfg(unix)]
        ValueAndObstructCleanup(Value),
        Transport,
        CrashAfterRecord,
    }

    struct SimOwners {
        responses: BTreeMap<String, VecDeque<SimResponse>>,
        calls: Vec<(String, Value)>,
        #[cfg(unix)]
        cleanup_obstruction: Option<PathBuf>,
        require_live_source: bool,
        assert_private_modes: bool,
    }

    impl SimOwners {
        fn with(responses: impl IntoIterator<Item = (String, SimResponse)>) -> Self {
            let mut queued = BTreeMap::new();
            for (module, response) in responses {
                queued
                    .entry(module)
                    .or_insert_with(VecDeque::new)
                    .push_back(response);
            }
            Self {
                responses: queued,
                calls: Vec::new(),
                #[cfg(unix)]
                cleanup_obstruction: None,
                require_live_source: true,
                assert_private_modes: false,
            }
        }

        fn next(&mut self, module: &str) -> SimResponse {
            self.responses
                .get_mut(module)
                .and_then(VecDeque::pop_front)
                .unwrap_or_else(|| SimResponse::Value(json!({"result": {"status": "imported"}})))
        }

        fn command_ids(&self) -> Vec<String> {
            self.calls
                .iter()
                .filter_map(|(_, params)| params["commandId"].as_str().map(str::to_string))
                .collect()
        }
    }

    impl OwnerCaller for SimOwners {
        fn call(
            &mut self,
            module: &str,
            _unit_id: &str,
            params: Value,
        ) -> Result<OwnerReply, OwnerWireError> {
            if self.require_live_source {
                let source = params["source"].as_str().expect("source path");
                let source = Path::new(source);
                assert!(source.exists(), "source survives until owner call");
                if source.is_file() {
                    fs::read(source).expect("source is readable at owner call");
                } else {
                    fs::read_dir(source).expect("source tree is readable at owner call");
                }
                if self.assert_private_modes {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = |path: &Path| {
                            fs::symlink_metadata(path)
                                .expect("private restore path exists")
                                .permissions()
                                .mode()
                                & 0o7777
                        };
                        let participant_root = source
                            .parent()
                            .and_then(Path::parent)
                            .expect("source has participant root");
                        let temp_root = participant_root
                            .parent()
                            .expect("participant has temp root");
                        assert_eq!(mode(temp_root), 0o700);
                        assert_eq!(mode(participant_root), 0o700);
                        if source.is_file() {
                            assert_eq!(mode(source), 0o600);
                        }
                    }
                }
            }
            #[cfg(unix)]
            let source = params["source"].as_str().map(PathBuf::from);
            self.calls.push((module.to_string(), params));
            let response = self.next(module);
            #[cfg(unix)]
            if matches!(&response, SimResponse::ValueAndObstructCleanup(_)) {
                let source = source.as_deref().expect("cleanup obstruction needs source");
                let participant_root = source
                    .parent()
                    .and_then(Path::parent)
                    .expect("fixture source has participant root");
                let obstruction = participant_root.join("owner-private");
                fs::create_dir(&obstruction).expect("create owner-private directory");
                fs::write(obstruction.join("plaintext"), b"landed owner data")
                    .expect("write cleanup obstruction");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&obstruction, fs::Permissions::from_mode(0o000))
                        .expect("make owner-private directory non-traversable");
                }
                self.cleanup_obstruction = Some(obstruction);
            }
            match response {
                SimResponse::Value(value) => {
                    parse_owner_response(module, &value).map_err(|error| {
                        OwnerWireError::Transport(format!("owner envelope rejected: {error}"))
                    })
                }
                #[cfg(unix)]
                SimResponse::ValueAndObstructCleanup(value) => parse_owner_response(module, &value)
                    .map_err(|error| {
                        OwnerWireError::Transport(format!("owner envelope rejected: {error}"))
                    }),
                SimResponse::Transport => {
                    Err(OwnerWireError::Transport("sim connection refused".into()))
                }
                SimResponse::CrashAfterRecord => {
                    panic!("simulated crash after command persistence")
                }
            }
        }
    }

    fn store() -> (PathBuf, EngramStore) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-restore-unit-e2e-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let store = EngramStore::open(&StorageDescriptor {
            module_id: "engram-test".into(),
            storage_namespace: "engram".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        (dir, store)
    }

    fn fixture() -> (Vec<Entry>, SimSource) {
        let mut source = HashMap::new();
        let mut entries = Vec::new();
        for (index, (path, content)) in [
            ("wal/s-1.wal", b"transcript".as_slice()),
            ("state/mc.sqlite3", b"context".as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let object_id = [index as u8 + 1; 16];
            let digest = *blake3::hash(content).as_bytes();
            source.insert(object_id, content.to_vec());
            entries.push(Entry {
                entry_id: match index {
                    0 => "subconscious-broca/transcript",
                    _ => "magic-context/state",
                }
                .into(),
                adapter_version: 1,
                class: 2,
                capture_stamp: 1,
                cursor_authority: 0,
                items: vec![Item {
                    path: path.into(),
                    kind: ItemKind::File,
                    mode: 0o644,
                    raw_len: content.len() as u64,
                    digest,
                    data: vec![DataRef::Whole {
                        obj: ObjRef {
                            object_id,
                            digest,
                            encoding_id: 1,
                            key_epoch: 0,
                            raw_len: content.len() as u64,
                            wire_len: content.len() as u64,
                            wire_b3: *blake3::hash(content).as_bytes(),
                        },
                    }],
                    symlink_target: String::new(),
                }],
            });
        }
        (entries, SimSource(source))
    }

    fn config() -> EngramConfig {
        EngramConfig {
            restore_kinds: crate::config::RestoreKinds(vec![(
                "session".into(),
                vec![
                    RestoreParticipant {
                        module: "subconscious-broca".into(),
                        paths: Some(vec!["wal/{id}.wal".into()]),
                        source: Some("wal/{id}.wal".into()),
                    },
                    RestoreParticipant {
                        module: "magic-context".into(),
                        paths: Some(vec!["state/mc.sqlite3".into()]),
                        source: Some("state/mc.sqlite3".into()),
                    },
                ],
            )]),
            ..EngramConfig::default()
        }
    }

    fn broca_only_config() -> EngramConfig {
        let mut config = config();
        config
            .restore_kinds
            .get_mut("session")
            .expect("session restore kind")
            .truncate(1);
        config
    }

    fn params() -> Value {
        json!({"kind": "session", "id": "s-1", "generation": 7})
    }

    fn run_id(result: &Value) -> [u8; 16] {
        id_from_param(result["runId"].as_str()).expect("valid result run id")
    }

    #[cfg(unix)]
    fn make_cleanup_traversable(owners: &SimOwners) {
        use std::os::unix::fs::PermissionsExt;
        let obstruction = owners
            .cleanup_obstruction
            .as_ref()
            .expect("owner created cleanup obstruction");
        fs::set_permissions(obstruction, fs::Permissions::from_mode(0o700))
            .expect("make cleanup obstruction traversable");
    }

    fn run(params: &Value, owners: &mut SimOwners) -> (Value, PathBuf, PathBuf) {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let result = execute_with_caller(
            params,
            &config(),
            &entries,
            &source,
            &staging,
            &store,
            owners,
        )
        .unwrap();
        drop(store);
        (result, staging, store_dir)
    }

    fn imported_broca() -> Value {
        json!({"result": {"status": "imported"}})
    }

    fn imported_mc() -> Value {
        json!({"ok": true, "imported": 1})
    }

    #[test]
    fn participant_without_paths_restores_only_its_slash_delimited_owner_entries() {
        struct InspectOwner(usize);
        impl OwnerCaller for InspectOwner {
            fn call(
                &mut self,
                module: &str,
                _unit_id: &str,
                params: Value,
            ) -> Result<OwnerReply, OwnerWireError> {
                assert_eq!(module, "m");
                let root = Path::new(params["source"].as_str().unwrap());
                assert_eq!(fs::read(root.join("wal/s-1.wal")).unwrap(), b"transcript");
                assert_eq!(fs::read(root.join("wal/extra.wal")).unwrap(), b"transcript");
                assert!(
                    !root.join("state/mc.sqlite3").exists(),
                    "module m must not receive mx/state"
                );
                assert_eq!(fs::read_dir(root).unwrap().count(), 1);
                assert_eq!(fs::read_dir(root.join("wal")).unwrap().count(), 2);
                self.0 += 1;
                Ok(OwnerReply::Imported)
            }
        }
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (mut entries, source) = fixture();
        entries[0].entry_id = "m/transcript".into();
        entries[1].entry_id = "mx/state".into();
        let mut extra = entries[0].clone();
        extra.entry_id = "m/extra".into();
        extra.items[0].path = "wal/extra.wal".into();
        entries.push(extra);
        let mut cfg = broca_only_config();
        cfg.restore_kinds.get_mut("session").unwrap()[0] = RestoreParticipant {
            module: "m".into(),
            paths: None,
            source: None,
        };
        let mut owner = InspectOwner(0);
        let result = execute_with_caller(
            &params(),
            &cfg,
            &entries,
            &source,
            &staging,
            &store,
            &mut owner,
        )
        .unwrap();
        assert_eq!(owner.0, 1);
        assert_eq!(result["owners"][0]["status"], "imported");
        assert!(!staging
            .join("restore-unit")
            .join(result["runId"].as_str().unwrap())
            .exists());
    }

    #[test]
    fn participant_with_no_owned_entries_is_refused_before_plaintext_or_owner_calls() {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let mut cfg = broca_only_config();
        cfg.restore_kinds.get_mut("session").unwrap()[0].paths = None;
        cfg.restore_kinds.get_mut("session").unwrap()[0].module = "absent".into();
        let mut owners = SimOwners::with(Vec::<(String, SimResponse)>::new());
        let error = execute_with_caller(
            &params(),
            &cfg,
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .unwrap_err();
        assert_eq!(error.0, "no_owned_entries");
        assert!(error.1.contains("absent"));
        assert!(owners.calls.is_empty());
        assert!(!staging.exists());
    }

    #[test]
    fn explicit_path_owned_only_by_a_nonparticipant_is_refused_as_missing() {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let mut cfg = broca_only_config();
        cfg.restore_kinds.get_mut("session").unwrap()[0].paths =
            Some(vec!["state/mc.sqlite3".into()]);
        let mut owners = SimOwners::with(Vec::<(String, SimResponse)>::new());
        let error = execute_with_caller(
            &params(),
            &cfg,
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .unwrap_err();
        assert_eq!(error.0, "materialization_failed");
        assert!(error.1.contains("subconscious-broca"));
        assert!(error.1.contains("selected restore paths were not found"));
        assert!(error.1.contains("state/mc.sqlite3"));
        assert!(owners.calls.is_empty());
        assert!(!staging.join("restore-unit").exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_unit_restore_rejects_folded_parent_collisions_before_import() {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (mut entries, source) = fixture();
        entries[0].items[0].path = "Foo/x".into();
        entries[1].items[0].path = "foo/y".into();
        entries[1].entry_id = "subconscious-broca/other".into();
        let mut cfg = broca_only_config();
        let participant = &mut cfg.restore_kinds.get_mut("session").unwrap()[0];
        participant.paths = None;
        participant.source = None;
        let mut owners = SimOwners::with([]);
        let error = execute_with_caller(
            &params(),
            &cfg,
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .expect_err("distinct parents must not merge in the owner handoff");
        assert_eq!(error.0, "materialization_failed");
        assert!(
            error.1.contains("Foo") && error.1.contains("foo"),
            "{error:?}"
        );
        assert!(owners.calls.is_empty());

        cfg.restore_kinds.get_mut("session").unwrap()[0].paths = Some(vec!["Foo/x".into()]);
        let result = execute_with_caller(
            &params(),
            &cfg,
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .expect("the unselected colliding parent is not part of the handoff");
        assert_eq!(result["owners"][0]["status"], "imported");
        assert_eq!(owners.calls.len(), 1);
        drop(store);
        fs::remove_dir_all(store_dir).unwrap();
    }

    #[test]
    fn explicit_path_collision_between_participants_is_refused_before_owner_calls() {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let mut cfg = config();
        cfg.restore_kinds.get_mut("session").unwrap()[0].paths =
            Some(vec!["state/mc.sqlite3".into()]);
        let mut owners = SimOwners::with(Vec::<(String, SimResponse)>::new());
        let error = execute_with_caller(
            &params(),
            &cfg,
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .unwrap_err();
        assert_eq!(error.0, "entry_owner_mismatch");
        assert!(error.1.contains("magic-context/state"));
        assert!(owners.calls.is_empty());
        assert!(!staging.exists());
    }

    #[test]
    fn explicit_run_refuses_changed_mode_before_returning_completed_outcomes() {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let mut owners = SimOwners::with(Vec::<(String, SimResponse)>::new());
        let cfg = broca_only_config();
        let result = execute_with_caller(
            &params(),
            &cfg,
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .unwrap();
        let mut retry = params();
        retry["runId"] = result["runId"].clone();
        retry["mode"] = json!("replace");
        let error = execute_with_caller(
            &retry,
            &cfg,
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .unwrap_err();
        assert_eq!(error.0, "run_mismatch");
        assert_eq!(owners.calls.len(), 1);
    }

    #[test]
    fn implicit_retry_with_changed_plan_starts_distinct_run() {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let mut owners = SimOwners::with([("subconscious-broca".into(), SimResponse::Transport)]);
        let mut cfg = broca_only_config();
        let first = execute_with_caller(
            &params(),
            &cfg,
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .unwrap();
        cfg.restore_kinds.get_mut("session").unwrap()[0].source = None;
        let second = execute_with_caller(
            &params(),
            &cfg,
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .unwrap();
        assert_ne!(first["runId"], second["runId"]);
        assert_ne!(first["commandId"], second["commandId"]);
        assert_eq!(owners.calls.len(), 2);
    }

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

    #[test]
    fn ordinary_success_completes_first_pass_and_removes_plaintext_tree() {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let mut owners = SimOwners::with([
            (
                "subconscious-broca".into(),
                SimResponse::Value(imported_broca()),
            ),
            ("magic-context".into(), SimResponse::Value(imported_mc())),
        ]);
        let result = execute_with_caller(
            &params(),
            &config(),
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .unwrap();
        assert_eq!(result["owners"][0]["status"], "imported");
        assert_eq!(result["owners"][1]["status"], "imported");
        assert_eq!(
            owners
                .calls
                .iter()
                .map(|(module, _)| module)
                .collect::<Vec<_>>(),
            vec!["subconscious-broca", "magic-context"]
        );
        assert_eq!(
            store
                .restore_unit_run(run_id(&result))
                .unwrap()
                .expect("persisted restore-unit run")
                .state,
            "completed"
        );
        assert!(!staging.join("restore-unit").exists());
        drop(store);
        let _ = fs::remove_dir_all(store_dir);
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_failure_keeps_landed_outcome_in_reachable_pending_run() {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let mut owners = SimOwners::with([(
            "subconscious-broca".into(),
            SimResponse::ValueAndObstructCleanup(imported_broca()),
        )]);

        let error = execute_with_caller(
            &params(),
            &broca_only_config(),
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .expect_err("non-traversable participant tree prevents cleanup");
        assert_eq!(error.0, "cleanup_failed");

        let pending = store
            .pending_restore_unit_run_for_plan("session", "s-1", 7, None)
            .unwrap()
            .expect("cleanup failure remains retryable");
        assert_eq!(pending.state, "invoking");
        assert_eq!(
            serde_json::from_slice::<Vec<Value>>(&pending.owner_outcomes_json).unwrap(),
            vec![outcome_imported("subconscious-broca")]
        );
        let run_root = staging
            .join("restore-unit")
            .join(command_hex(&pending.run_id));
        assert!(run_root.join("participant-0").exists());

        make_cleanup_traversable(&owners);
        drop(store);
        fs::remove_dir_all(store_dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_pending_retry_removes_plaintext_without_reinvoking_owner() {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let mut owners = SimOwners::with([(
            "subconscious-broca".into(),
            SimResponse::ValueAndObstructCleanup(imported_broca()),
        )]);
        execute_with_caller(
            &params(),
            &broca_only_config(),
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .expect_err("non-traversable participant tree prevents cleanup");
        let pending = store
            .pending_restore_unit_run_for_plan("session", "s-1", 7, None)
            .unwrap()
            .expect("cleanup failure remains retryable");
        let landed_outcomes = pending.owner_outcomes_json.clone();
        assert_eq!(owners.calls.len(), 1);

        make_cleanup_traversable(&owners);
        let result = execute_with_caller(
            &params(),
            &broca_only_config(),
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .unwrap();

        assert_eq!(owners.calls.len(), 1, "landed owner is not called again");
        let completed = store
            .restore_unit_run(pending.run_id)
            .unwrap()
            .expect("persisted restore-unit run");
        assert_eq!(completed.state, "completed");
        assert_eq!(completed.owner_outcomes_json, landed_outcomes);
        assert_eq!(
            result["owners"],
            json!([outcome_imported("subconscious-broca")])
        );
        assert!(!staging.join("restore-unit").exists());

        drop(store);
        fs::remove_dir_all(store_dir).unwrap();
    }

    // Windows-only: an open handle without FILE_SHARE_DELETE blocks deleting a
    // file only on Windows; other platforms have no sharing modes.
    #[cfg(windows)]
    #[test]
    fn windows_held_stale_handoff_tree_refuses_target_in_use_naming_it() {
        use std::os::windows::fs::OpenOptionsExt;
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let mut owners = SimOwners::with([
            (
                "subconscious-broca".into(),
                SimResponse::Value(json!({"result": {"refusal": {"code": "session_live"}}})),
            ),
            ("magic-context".into(), SimResponse::Value(imported_mc())),
        ]);
        let first = execute_with_caller(
            &params(),
            &config(),
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .unwrap();
        // An owner of the earlier attempt still holds a handoff file open.
        let stale = staging
            .join("restore-unit")
            .join(command_hex(&run_id(&first)));
        engram_core::private_fs::create_dir_all(stale.join("participant-0")).unwrap();
        let held_path = stale.join("participant-0/held");
        engram_core::private_fs::write(&held_path, b"held").unwrap();
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x2)
            .open(&held_path)
            .unwrap();
        let calls = owners.calls.len();

        let error = execute_with_caller(
            &params(),
            &config(),
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .expect_err("a held stale handoff tree refuses the retry");
        assert_eq!(error.0, "target_in_use", "{}", error.1);
        let body: Value = serde_json::from_str(&error.1).unwrap();
        assert_eq!(body["path"], stale.display().to_string());
        assert!(
            body["message"].as_str().unwrap().contains("magic-context"),
            "owners that already imported are listed: {body}"
        );
        assert_eq!(owners.calls.len(), calls, "no owner is invoked");
        assert_eq!(fs::read(&held_path).unwrap(), b"held");

        drop(held);
        let mut retry_owners = SimOwners::with([(
            "subconscious-broca".into(),
            SimResponse::Value(imported_broca()),
        )]);
        let result = execute_with_caller(
            &params(),
            &config(),
            &entries,
            &source,
            &staging,
            &store,
            &mut retry_owners,
        )
        .unwrap();
        assert_eq!(result["owners"][0]["status"], "imported");
        assert!(!staging.join("restore-unit").exists());
        drop(store);
        fs::remove_dir_all(store_dir).unwrap();
    }

    #[test]
    fn orchestration_e2e_session_live_is_retryable_and_does_not_block_mc() {
        let mut owners = SimOwners::with([
            (
                "subconscious-broca".into(),
                SimResponse::Value(json!({"result": {"refusal": {"code": "session_live"}}})),
            ),
            ("magic-context".into(), SimResponse::Value(imported_mc())),
        ]);
        let (result, staging, store_dir) = run(&params(), &mut owners);
        assert_eq!(result["owners"][0]["status"], "refused");
        assert_eq!(result["owners"][0]["retryable"], true);
        assert_eq!(result["owners"][1]["status"], "imported");
        assert!(!staging.join("restore-unit").exists());
        let _ = fs::remove_dir_all(store_dir);
    }

    #[test]
    fn orchestration_e2e_mc_conflict_is_verbatim_and_mode_is_opt_in() {
        let conflict = json!({
            "ok": false,
            "conflict": {
                "live_rows": 3,
                "live_coverage_ordinal": 10,
                "artifact_coverage_ordinal": 8,
                "live_last_activity_ms": 99
            }
        });
        for (params, mode_present) in [
            (params(), false),
            (
                json!({"kind":"session","id":"s-1","generation":7,"mode":"replace"}),
                true,
            ),
        ] {
            let mut owners = SimOwners::with([
                (
                    "subconscious-broca".into(),
                    SimResponse::Value(imported_broca()),
                ),
                ("magic-context".into(), SimResponse::Value(conflict.clone())),
            ]);
            let (result, staging, store_dir) = run(&params, &mut owners);
            assert_eq!(result["owners"][1]["status"], "refused");
            assert_eq!(result["owners"][1]["refusal"], conflict["conflict"]);
            assert_eq!(owners.calls[1].1.get("mode").is_some(), mode_present);
            assert!(!staging.join("restore-unit").exists());
            let _ = fs::remove_dir_all(store_dir);
        }
    }

    #[test]
    fn orchestration_e2e_transport_error_is_typed_and_remaining_owner_runs() {
        let mut owners = SimOwners::with([
            ("subconscious-broca".into(), SimResponse::Transport),
            ("magic-context".into(), SimResponse::Value(imported_mc())),
        ]);
        let (result, staging, store_dir) = run(&params(), &mut owners);
        assert_eq!(result["owners"][0]["status"], "transport_error");
        assert_eq!(result["owners"][1]["status"], "imported");
        assert_eq!(owners.calls.len(), 2);
        assert!(!staging.join("restore-unit").exists());
        let _ = fs::remove_dir_all(store_dir);
    }

    #[test]
    fn orchestration_e2e_resume_skips_imported_owner_and_retries_transport_error() {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let mut owners = SimOwners::with([
            (
                "subconscious-broca".into(),
                SimResponse::Value(imported_broca()),
            ),
            ("magic-context".into(), SimResponse::Transport),
        ]);
        let first = execute_with_caller(
            &params(),
            &config(),
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .unwrap();
        assert_eq!(first["owners"][0]["status"], "imported");
        assert_eq!(first["owners"][1]["status"], "transport_error");
        owners
            .responses
            .get_mut("magic-context")
            .unwrap()
            .push_back(SimResponse::Value(imported_mc()));

        let second = execute_with_caller(
            &params(),
            &config(),
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .unwrap();
        assert_eq!(second["owners"][0]["status"], "imported");
        assert_eq!(second["owners"][1]["status"], "imported");
        assert_eq!(
            store
                .restore_unit_run(run_id(&second))
                .unwrap()
                .expect("resumed run remains durable")
                .state,
            "completed"
        );
        assert_eq!(
            owners
                .calls
                .iter()
                .map(|(module, _)| module.as_str())
                .collect::<Vec<_>>(),
            vec!["subconscious-broca", "magic-context", "magic-context"]
        );
        let command_ids = owners.command_ids();
        assert_eq!(command_ids.len(), 3);
        assert!(command_ids.windows(2).all(|ids| ids[0] == ids[1]));
        assert_eq!(second["commandId"], command_ids[0]);
        let _ = fs::remove_dir_all(store_dir);
    }

    #[test]
    fn daemon_retry_and_replay_do_not_read_finished_owners_pieces() {
        use crate::test_support::*;

        let _kdf_slot = kdf();
        let (home, mut state) = fleet_backup_test_fixture();
        write_fleet_module(&home, "alpha", "alpha/state", 0x11);
        write_fleet_module(&home, "beta", "beta/state", 0x22);
        let (_, generation) = capture_and_mark_published(&state, &json!({"captureOnly": true}));
        let root = pieced_root_for_row(&state, &generation);
        assert_eq!(root.pieces.len(), 2);
        let staging = staging_dir_of(&state, &generation);
        let piece = |entry_index: usize| {
            staging.join(crate::hex16(
                &root.pieces[root.entries[entry_index].spans[0].piece as usize].object_id,
            ))
        };

        let config_path = home.join("unit-config.json");
        fs::write(
            &config_path,
            json!({"restoreKinds": [{"kind": "fixture", "participants": [
                {"module": "alpha"}, {"module": "beta"}
            ]}]})
            .to_string(),
        )
        .unwrap();
        state.settings =
            crate::settings::Current::for_test(crate::config::load(&config_path).unwrap().unwrap());

        OWNER_CALL_HOOK.with(|hook| {
            hook.replace(Some(Box::new(|module, _| match module {
                "alpha" => Ok(OwnerReply::Imported),
                "beta" => Err(OwnerWireError::Transport("lost owner connection".into())),
                _ => panic!("unexpected owner: {module}"),
            })))
        });
        let params = json!({"generation": generation.device_seq, "kind": "fixture", "id": "test"});
        let first = state.restore_unit(&params).unwrap();
        assert_eq!(first["owners"][0]["status"], "imported");
        assert_eq!(first["owners"][1]["status"], "transport_error");
        fs::remove_file(piece(0)).unwrap();
        OWNER_CALL_HOOK.with(|hook| {
            hook.replace(Some(Box::new(|module, _| {
                assert_eq!(module, "beta", "the finished owner is not called again");
                Ok(OwnerReply::Imported)
            })))
        });

        let retried = state.restore_unit(&params);
        OWNER_CALL_HOOK.with(|hook| hook.take());
        let retried = retried.expect("retry must not require alpha's unavailable piece");
        assert_eq!(retried["runId"], first["runId"]);
        assert_eq!(retried["commandId"], first["commandId"]);
        assert_eq!(retried["origin"], first["origin"]);
        assert_eq!(retried["owners"][1]["status"], "imported");

        fs::remove_file(piece(1)).unwrap();
        let mut replay_params = params;
        replay_params["runId"] = retried["runId"].clone();
        assert_eq!(state.restore_unit(&replay_params).unwrap(), retried);
        drop(state);
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn pending_run_refuses_changed_resolved_plan_without_calls_or_outcome_changes() {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let mut owners = SimOwners::with([
            (
                "subconscious-broca".into(),
                SimResponse::Value(imported_broca()),
            ),
            ("magic-context".into(), SimResponse::Transport),
        ]);
        execute_with_caller(
            &params(),
            &config(),
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .unwrap();
        let pending = store
            .pending_restore_unit_run_for_plan("session", "s-1", 7, None)
            .unwrap()
            .expect("transport failure keeps the run pending");
        let calls_before_retry = owners.calls.len();

        let mut changed_config = config();
        changed_config.restore_kinds.get_mut("session").unwrap()[0].paths =
            Some(vec!["wal/renamed-s-1.wal".into()]);
        let mut retry = params();
        retry["runId"] = json!(command_hex(&pending.run_id));
        let error = execute_with_caller(
            &retry,
            &changed_config,
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .expect_err("a different resolved owner selection cannot resume the run");

        assert_eq!(error.0, "run_mismatch");
        assert_eq!(owners.calls.len(), calls_before_retry);
        assert_eq!(
            store.restore_unit_run(pending.run_id).unwrap(),
            Some(pending)
        );
        let _ = fs::remove_dir_all(store_dir);
    }

    #[test]
    fn same_template_text_with_different_resolved_expansion_mismatches_run() {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let restore_config = config();
        let participants = &restore_config.restore_kinds["session"];
        // Keep the config text identical while representing a stored expansion
        // from a different resolution context under the otherwise matching run.
        let old_resolved = resolve_participant_plan(participants, "s-2").unwrap();
        let current_resolved = resolve_participant_plan(participants, "s-1").unwrap();
        let old_digest = participant_plan_digest(&old_resolved);
        assert_ne!(old_digest, participant_plan_digest(&current_resolved));
        let pending = RestoreUnitRow {
            run_id: [9; 16],
            kind: "session".into(),
            unit_id: "s-1".into(),
            generation: 7,
            command_id: [8; 16],
            participant_plan_digest: Some(old_digest),
            state: "invoking".into(),
            owner_outcomes_json: b"[]".to_vec(),
            created_at: 11,
        };
        store.create_restore_unit_run(&pending).unwrap();
        let mut owners = SimOwners::with([
            (
                "subconscious-broca".into(),
                SimResponse::Value(imported_broca()),
            ),
            ("magic-context".into(), SimResponse::Value(imported_mc())),
        ]);

        let mut retry = params();
        retry["runId"] = json!(command_hex(&pending.run_id));
        let error = execute_with_caller(
            &retry,
            &restore_config,
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .expect_err("the stored resolved expansion differs from the current expansion");

        assert_eq!(error.0, "run_mismatch");
        assert!(owners.calls.is_empty());
        assert_eq!(
            store.restore_unit_run(pending.run_id).unwrap(),
            Some(pending)
        );
        let _ = fs::remove_dir_all(store_dir);
    }

    #[test]
    fn legacy_pending_run_without_plan_digest_fails_loudly_without_owner_call() {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let pending = RestoreUnitRow {
            run_id: [7; 16],
            kind: "session".into(),
            unit_id: "s-1".into(),
            generation: 7,
            command_id: [6; 16],
            participant_plan_digest: None,
            state: "invoking".into(),
            owner_outcomes_json: serde_json::to_vec(&vec![outcome_imported("subconscious-broca")])
                .unwrap(),
            created_at: 11,
        };
        store.create_restore_unit_run(&pending).unwrap();
        let mut owners =
            SimOwners::with([("magic-context".into(), SimResponse::Value(imported_mc()))]);

        let mut retry = params();
        retry["runId"] = json!(command_hex(&pending.run_id));
        let error = execute_with_caller(
            &retry,
            &config(),
            &entries,
            &source,
            &staging,
            &store,
            &mut owners,
        )
        .expect_err("a legacy run cannot prove which plan produced its outcome");

        assert_eq!(error.0, "run_mismatch");
        assert!(owners.calls.is_empty());
        assert_eq!(
            store.restore_unit_run(pending.run_id).unwrap(),
            Some(pending)
        );
        let _ = fs::remove_dir_all(store_dir);
    }

    #[test]
    fn orchestration_e2e_owner_sees_private_temp_at_call_and_cleanup_after_refusal() {
        let mut owners = SimOwners::with([
            (
                "subconscious-broca".into(),
                SimResponse::Value(json!({"result": {"refusal": {"code": "session_live"}}})),
            ),
            ("magic-context".into(), SimResponse::Value(imported_mc())),
        ]);
        owners.assert_private_modes = true;
        let (_result, staging, store_dir) = run(&params(), &mut owners);
        assert_eq!(owners.calls.len(), 2);
        assert!(!staging.join("restore-unit").exists());
        let _ = fs::remove_dir_all(store_dir);
    }

    #[test]
    fn orchestration_e2e_crash_retry_reuses_command_and_completed_new_run_mints_one() {
        let (store_dir, store) = store();
        let staging = store_dir.join("staging");
        let (entries, source) = fixture();
        let first = catch_unwind(AssertUnwindSafe(|| {
            let mut owners =
                SimOwners::with([("subconscious-broca".into(), SimResponse::CrashAfterRecord)]);
            let _ = execute_with_caller(
                &params(),
                &config(),
                &entries,
                &source,
                &staging,
                &store,
                &mut owners,
            );
        }));
        assert!(first.is_err());

        let mut retry_owners = SimOwners::with([
            (
                "subconscious-broca".into(),
                SimResponse::Value(imported_broca()),
            ),
            ("magic-context".into(), SimResponse::Value(imported_mc())),
        ]);
        let retry = execute_with_caller(
            &params(),
            &config(),
            &entries,
            &source,
            &staging,
            &store,
            &mut retry_owners,
        )
        .unwrap();
        let retry_command = retry_owners.command_ids()[0].clone();
        assert_eq!(retry_command, retry["commandId"]);

        let mut fresh_owners = SimOwners::with([
            (
                "subconscious-broca".into(),
                SimResponse::Value(imported_broca()),
            ),
            ("magic-context".into(), SimResponse::Value(imported_mc())),
        ]);
        let fresh = execute_with_caller(
            &params(),
            &config(),
            &entries,
            &source,
            &staging,
            &store,
            &mut fresh_owners,
        )
        .unwrap();
        assert_ne!(fresh["commandId"], retry["commandId"]);
        assert_ne!(fresh_owners.command_ids()[0], retry_command);
        let _ = fs::remove_dir_all(store_dir);
    }

    #[test]
    fn orchestration_e2e_each_owner_rejects_mutated_envelope() {
        for (module, flat) in [
            ("subconscious-broca", json!({"status": "imported"})),
            ("magic-context", json!({"result": {"ok": true}})),
        ] {
            let mut owners = SimOwners::with([(module.into(), SimResponse::Value(flat))]);
            let (result, staging, store_dir) = run(&params(), &mut owners);
            let index = usize::from(module == "magic-context");
            assert_eq!(result["owners"][index]["status"], "transport_error");
            assert!(result["owners"][index]["error"]
                .as_str()
                .unwrap()
                .contains("envelope"));
            assert!(!staging.join("restore-unit").exists());
            let _ = fs::remove_dir_all(store_dir);
        }
    }

    /// Complete the real handshake and optionally answer each route-open and
    /// owner request. Count routed requests to distinguish the two timeouts.
    fn test_owner_daemon(
        route_open: Option<Value>,
        refusal: Option<Value>,
    ) -> (PathBuf, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use subc_transport::{authenticate_server, ConnectionInfo, Endpoint, SCHEMA_VERSION};
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-silent-owner-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        engram_core::private_fs::create_dir_all(&dir).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let key = vec![0x5A; 32];
        let daemon_id = [7u8; 16];
        let info = ConnectionInfo {
            schema: SCHEMA_VERSION,
            wire_version: None,
            endpoints: vec![Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            key: key.clone(),
            daemon_id,
            pid: std::process::id(),
            daemon_ver: "0.50.3".into(),
        };
        let path = dir.join("connection.json");
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write as _;
        options
            .open(&path)
            .unwrap()
            .write_all(&serde_json::to_vec(&info).unwrap())
            .unwrap();
        let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = requests.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let (mut stream, _) = listener.accept().await.unwrap();
                authenticate_server(
                    &mut stream,
                    &key,
                    &daemon_id,
                    "0.50.3",
                    std::time::Duration::from_secs(5),
                )
                .await
                .unwrap();
                while let Ok(Some(frame)) = read_frame(&mut stream).await {
                    if frame.header.channel != 0 {
                        observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if let Some(refusal) = &refusal {
                            let response = Frame::build(
                                FrameType::Error,
                                frame.header.flags,
                                frame.header.channel,
                                frame.header.epoch,
                                frame.header.corr,
                                serde_json::to_vec(refusal).unwrap(),
                            )
                            .unwrap();
                            write_frame(&mut stream, &response).await.unwrap();
                        }
                        continue;
                    }
                    let body: Value = serde_json::from_slice(&frame.body).unwrap();
                    let reply = match body["op"].as_str() {
                        Some("server.describe") => {
                            json!({"op":"server.describe", "capabilities":[]})
                        }
                        Some("route.open") => {
                            let Some(reply) = route_open.as_ref() else {
                                continue;
                            };
                            let mut reply = reply.clone();
                            reply["op"] = json!("route.open");
                            reply
                        }
                        _ => continue,
                    };
                    let response = Frame::build(
                        FrameType::Response,
                        Flags::new(false, Priority::Passive, false),
                        0,
                        0,
                        frame.header.corr,
                        serde_json::to_vec(&reply).unwrap(),
                    )
                    .unwrap();
                    write_frame(&mut stream, &response).await.unwrap();
                }
            });
        });
        (path, requests)
    }

    /// Run one wire owner call on its own thread and return what it answered,
    /// failing (rather than hanging the suite) if it never returns.
    fn wire_call_within(
        connection: PathBuf,
        deadline: Duration,
        module: &'static str,
    ) -> Result<OwnerReply, String> {
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut caller = WireOwnerCaller {
                connection_file_path: connection,
                deadline,
            };
            let reply = caller.call(module, "s-1", json!({"kind": "session", "id": "s-1"}));
            let _ = sent.send(reply.map_err(|OwnerWireError::Transport(text)| text));
        });
        received
            .recv_timeout(Duration::from_secs(20))
            .expect("the owner call must return on its own deadline, not hang")
    }

    fn wire_owner_outcome(module: &'static str, refusal: Value) -> Value {
        let (connection, requests) = test_owner_daemon(
            Some(json!({"route_channel":3,"route_epoch":1})),
            Some(refusal),
        );
        let OwnerReply::Refused(refusal) =
            wire_call_within(connection, Duration::from_secs(5), module).unwrap()
        else {
            panic!("expected a typed owner refusal");
        };
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
        outcome_refused(module, refusal)
    }

    #[test]
    fn wire_owner_refusal_uses_brocas_error_code() {
        let outcome = wire_owner_outcome(
            "subconscious-broca",
            json!({"code":"session_live","message":"{}"}),
        );
        assert_eq!(outcome["refusal"]["code"], "session_live");
        assert_eq!(outcome["retryable"], true);
    }

    #[test]
    fn wire_owner_refusal_preserves_magic_contexts_coverage_detail() {
        let detail =
            json!({"live_rows":3,"live_coverage_ordinal":10,"artifact_coverage_ordinal":7});
        let outcome = wire_owner_outcome(
            "magic-context",
            json!({"code":"state_conflict","message":"live rows conflict","detail":detail}),
        );
        assert_eq!(outcome["refusal"]["detail"], detail);
        assert_eq!(outcome["retryable"], false);
    }

    /// An owner that accepts the route and never answers the import is cut
    /// off at the call deadline and reads as a retryable transport error,
    /// rather than holding the restore run guard forever. The call also runs
    /// from a thread with no Tokio runtime, which must not panic.
    #[test]
    fn a_silent_owner_is_cut_off_at_the_call_deadline() {
        let (connection, requests) =
            test_owner_daemon(Some(json!({"route_channel": 3, "route_epoch": 1})), None);
        let error = wire_call_within(connection, Duration::from_millis(300), "subconscious-broca")
            .unwrap_err();
        assert!(error.contains("did not answer"), "{error}");
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A route channel or epoch outside its wire width is refused, not
    /// truncated into some other route's address.
    #[test]
    fn an_out_of_range_route_channel_is_refused_not_truncated() {
        let (connection, requests) = test_owner_daemon(
            Some(json!({"route_channel": 65_536 + 3, "route_epoch": 1})),
            None,
        );
        let error =
            wire_call_within(connection, Duration::from_secs(5), "subconscious-broca").unwrap_err();
        assert!(
            error.contains("failed to decode route.open response") && error.contains("u16"),
            "{error}"
        );
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
        let (connection, requests) = test_owner_daemon(
            Some(json!({"route_channel": 3, "route_epoch": u64::from(u32::MAX) + 1})),
            None,
        );
        let error =
            wire_call_within(connection, Duration::from_secs(5), "subconscious-broca").unwrap_err();
        assert!(
            error.contains("failed to decode route.open response") && error.contains("u32"),
            "{error}"
        );
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A hexadecimal runId of the wrong length is a mangled run id, and is
    /// refused instead of being hashed into a new run.
    #[test]
    fn a_mangled_hex_run_id_is_refused_not_hashed_into_a_new_run() {
        let full = "0123456789abcdef0123456789abcdef";
        assert!(id_from_param(Some(full)).is_ok());
        for mangled in ["", &full[..31], &full[1..], "abc"] {
            assert!(
                matches!(id_from_param(Some(mangled)), Err((ref code, _)) if code == "invalid_request"),
                "{mangled:?}"
            );
        }
        // A caller token that is not hexadecimal still maps to a stable id.
        assert_eq!(
            id_from_param(Some("nightly-restore")).unwrap(),
            id_from_param(Some("nightly-restore")).unwrap()
        );
    }
}
