//! A stand-in for claustrum's module-secret methods, registered with every
//! test daemon under claustrum's module id, so an engram enrolled in a test
//! keeps its keys where production does.
//!
//! It speaks the pinned contract (`tests/fixtures/module_secret_wire_contract.json`):
//! replies sit in `result`, refusals are `{"result":{"error":{"class","code"}}}`,
//! and values are standard base64. Like claustrum, it admits only routes the
//! daemon attests as the caller's own claim, and answers anyone else
//! `not_found`. `handle` is a pure function over the stub's state, so a test
//! can compare its replies with the pinned samples byte for byte.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use serde_json::{json, Value};
use subc_protocol::{
    manifest::{
        CapabilityDeclarations, Concurrency, IdentityScope, ManagementOperation,
        ManagementOperationKind, ModuleManifest, ProviderRole,
    },
    peer::{CallerClaim, RouteBindPeer, CALLER_ATTESTATION_CAPABILITY},
    session::{HealthStatus, ModuleControlRequest, ModuleControlResponse},
    Flags, Frame, FrameType, ModuleHelloBody, Principal, Priority, PROTOCOL_VERSION,
};
use subc_transport::{read_frame, write_frame};
use tokio::{net::TcpStream, task::JoinHandle};

/// The module id engram's vault client routes to.
pub(crate) const VAULT_MODULE_ID: &str = "claustrum";

const RECOVERY_DERIVED_KEY: &str = "recovery.derived_key";
const ACCOUNT_TOKEN: &str = "credential.account_token";
const METHODS: [&str; 6] = [
    "module_secret.put",
    "module_secret.get",
    "module_secret.delete",
    "module_secret.list",
    RECOVERY_DERIVED_KEY,
    ACCOUNT_TOKEN,
];

/// The `updated_at_ms` every listed item reports, as in the pinned samples.
const UPDATED_AT_MS: i64 = 123;

/// One stored item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StubItem {
    pub(crate) version: u64,
    pub(crate) value: Vec<u8>,
    pub(crate) protected: bool,
    pub(crate) corrupt: bool,
}

/// A reply the stub sends instead of serving the request.
#[derive(Debug, Clone)]
pub(crate) enum Scripted {
    /// A Response frame with exactly these body bytes.
    Response(Vec<u8>),
    /// A transport Error frame, as a vault that predates module secrets sends
    /// `unknown_method`.
    Error { code: String, message: String },
}

/// One request the stub received.
#[derive(Debug, Clone)]
pub(crate) struct VaultCall {
    pub(crate) method: String,
    pub(crate) params: Value,
    /// Whether the daemon attested the caller's own claim on the route.
    pub(crate) own_claim: bool,
    pub(crate) principal: Option<Principal>,
}

#[derive(Debug, Default)]
pub(crate) struct VaultState {
    pub(crate) items: BTreeMap<String, StubItem>,
    /// When set, every request is answered with this instead.
    pub(crate) script: Option<Scripted>,
    /// When set, creating an item beyond this many refuses `module_secret_limit`.
    pub(crate) item_limit: Option<usize>,
    pub(crate) calls: Vec<VaultCall>,
    pub(crate) no_recovery_key: bool,
    pub(crate) backup_tokens: Option<BackupTokens>,
    pub(crate) reads_asked_over: bool,
    pub(crate) rotate_on_backup_confirmation: Option<(String, Vec<u8>)>,
    pub(crate) recovery_reply: Option<Vec<u8>>,
}

#[derive(Debug)]
pub(crate) struct BackupTokens {
    pub(crate) account: String,
    pub(crate) read: String,
    pub(crate) enable: String,
    pub(crate) expires_at_ms: u64,
}

/// What the stub answers one request with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StubReply {
    Response(Vec<u8>),
    Error { code: String, message: String },
}

fn result(value: Value) -> StubReply {
    StubReply::Response(serde_json::to_vec(&json!({ "result": value })).unwrap())
}

fn recorded_account_reply(name: &str) -> Value {
    static CASES: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| {
        serde_json::from_slice(include_bytes!(
            "../fixtures/backup-enable-token-v1-pretag/cases.json"
        ))
        .unwrap()
    });
    let reply = CASES["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap();
    serde_json::from_str(reply["reply_utf8"].as_str().unwrap()).unwrap()
}

fn recorded_account_refusal(name: &str) -> StubReply {
    StubReply::Response(serde_json::to_vec(&recorded_account_reply(name)).unwrap())
}

/// A module-secret refusal with the class claustrum gives the code.
pub(crate) fn refusal(code: &str) -> StubReply {
    let class = match code {
        "vault_locked" | "store_error" => "transient",
        _ => "permanent",
    };
    result(json!({ "error": { "class": class, "code": code } }))
}

fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(byte))
}

/// Serve one module-secret request against `state`.
pub(crate) fn handle(state: &mut VaultState, request: &Value) -> StubReply {
    if let Some(script) = &state.script {
        return match script {
            Scripted::Response(body) => StubReply::Response(body.clone()),
            Scripted::Error { code, message } => StubReply::Error {
                code: code.clone(),
                message: message.clone(),
            },
        };
    }
    let method = request["method"].as_str().unwrap_or_default();
    let Some(params) = request["params"].as_object() else {
        return refusal("invalid_params");
    };
    if method == RECOVERY_DERIVED_KEY {
        return if params.len() != 1 || request["params"]["purpose"] != "engram/recovery-copy/v1" {
            refusal("invalid_params")
        } else if state.no_recovery_key {
            refusal("no_recovery_key")
        } else {
            StubReply::Response(state.recovery_reply.clone().unwrap_or_else(|| {
                include_bytes!("../../src/enrollment/tests/recovery-derived-key-v1/success.json")
                    .to_vec()
            }))
        };
    }
    if method == ACCOUNT_TOKEN {
        let Some(audience) = request["params"]["audience"].as_str().filter(|_| {
            // A vault that doesn't declare the capability refuses the member.
            let known =
                1 + usize::from(state.reads_asked_over && params.contains_key("asked_over"));
            params.len() == known
        }) else {
            return refusal("invalid_params");
        };
        let Some(tokens) = &mut state.backup_tokens else {
            return recorded_account_refusal("not_signed_in");
        };
        let jwt = match audience {
            "cortexkit-account:backup-read" => tokens.read.clone(),
            "cortexkit-account:backup-enable" => {
                assert!(
                    state.items.contains_key("backup-setup"),
                    "persist setup before opening confirmation"
                );
                if let Some((replacement_token, recovery_reply)) =
                    state.rotate_on_backup_confirmation.take()
                {
                    state.recovery_reply = Some(recovery_reply);
                    std::mem::replace(&mut tokens.enable, replacement_token)
                } else {
                    tokens.enable.clone()
                }
            }
            _ => return recorded_account_refusal("permission_missing"),
        };
        let case = if audience.ends_with(":backup-read") {
            "backup_read_success"
        } else {
            "success_with_name"
        };
        let mut reply = recorded_account_reply(case);
        // Keep the recorded envelope; its synthetic token cannot authorize
        // the independently signed fixture that the local Worker accepts.
        reply["result"]["jwt"] = jwt.into();
        reply["result"]["expires_at_ms"] = tokens.expires_at_ms.into();
        reply["result"]["account"] = tokens.account.clone().into();
        return StubReply::Response(serde_json::to_vec(&reply).unwrap());
    }
    // The params objects are closed.
    let allowed: &[&str] = match method {
        "module_secret.put" => &["name", "value", "expected_version", "protected"],
        "module_secret.get" => &["name"],
        "module_secret.delete" => &["name", "expected_version"],
        "module_secret.list" => &[],
        _ => {
            return StubReply::Error {
                code: "unknown_method".into(),
                message: format!("unknown method '{method}'"),
            }
        }
    };
    if params.keys().any(|key| !allowed.contains(&key.as_str())) {
        return refusal("invalid_params");
    }
    if method == "module_secret.list" {
        let items: Vec<Value> = state
            .items
            .iter()
            .map(|(name, item)| {
                json!({
                    "name": name,
                    "protected": item.protected,
                    "state": if item.corrupt { "corrupt" } else { "active" },
                    "updated_at_ms": UPDATED_AT_MS,
                    "version": item.version,
                })
            })
            .collect();
        return result(json!({ "items": items }));
    }
    let Some(name) = params
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| valid_name(name))
    else {
        return refusal("invalid_params");
    };
    let expected_version = match params.get("expected_version") {
        None => None,
        Some(version) => match version.as_u64() {
            Some(version) => Some(version),
            None => return refusal("invalid_params"),
        },
    };
    match method {
        "module_secret.get" => match state.items.get(name) {
            None => refusal("not_found"),
            Some(item) if item.corrupt => refusal("corrupt"),
            Some(item) => result(json!({
                "name": name,
                "protected": item.protected,
                "value": base64::engine::general_purpose::STANDARD.encode(&item.value),
                "version": item.version,
            })),
        },
        "module_secret.delete" => match state.items.get(name) {
            None => refusal("not_found"),
            Some(item) if item.protected => refusal("module_secret_protected"),
            Some(item) if expected_version.is_some_and(|expected| expected != item.version) => {
                refusal("module_secret_version_conflict")
            }
            Some(_) => {
                state.items.remove(name);
                result(json!({ "deleted": true }))
            }
        },
        _ => {
            let value = match params
                .get("value")
                .and_then(Value::as_str)
                .map(|value| base64::engine::general_purpose::STANDARD.decode(value))
            {
                Some(Ok(value)) if (1..=65_536).contains(&value.len()) => value,
                _ => return refusal("invalid_params"),
            };
            let protected = match params.get("protected") {
                None => false,
                Some(Value::Bool(protected)) => *protected,
                Some(_) => return refusal("invalid_params"),
            };
            let current = state.items.get(name).cloned();
            if current.as_ref().is_some_and(|item| item.protected) {
                return refusal("module_secret_protected");
            }
            if expected_version.is_some()
                && expected_version != current.as_ref().map(|item| item.version)
            {
                return refusal("module_secret_version_conflict");
            }
            if current.is_none()
                && state
                    .item_limit
                    .is_some_and(|limit| state.items.len() >= limit)
            {
                return refusal("module_secret_limit");
            }
            let version = current.as_ref().map_or(1, |item| item.version + 1);
            state.items.insert(
                name.to_owned(),
                StubItem {
                    version,
                    value,
                    protected,
                    corrupt: false,
                },
            );
            result(json!({
                "created": current.is_none(),
                "name": name,
                "version": version,
            }))
        }
    }
}

/// The stand-in vault module, served for as long as this lives.
pub(crate) struct StubVault {
    pub(crate) state: Arc<Mutex<VaultState>>,
    task: JoinHandle<()>,
}

impl Drop for StubVault {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl StubVault {
    pub(crate) fn state(&self) -> std::sync::MutexGuard<'_, VaultState> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Register with the daemon behind `connection_file_path` and serve.
    pub(crate) async fn start(connection_file_path: &std::path::Path) -> Self {
        Self::start_with(connection_file_path, &[]).await
    }

    /// The same with these capabilities in the vault's manifest.
    pub(crate) async fn start_with(
        connection_file_path: &std::path::Path,
        capabilities: &[&str],
    ) -> Self {
        let mut stream = super::connect_consumer(connection_file_path).await;
        let operation = |name: &str| ManagementOperation {
            name: name.to_string(),
            kind: ManagementOperationKind::Mutate,
            description: None,
        };
        let manifest = ModuleManifest::builder(VAULT_MODULE_ID, "0.0.0")
            .protocol_ver(PROTOCOL_VERSION)
            .capabilities(Some(CapabilityDeclarations {
                provides: [CALLER_ATTESTATION_CAPABILITY]
                    .iter()
                    .chain(capabilities)
                    .map(ToString::to_string)
                    .collect(),
                requires: Vec::new(),
                must_never_reach: Vec::new(),
            }))
            .provides(vec![ProviderRole::ManagementSurface {
                concurrency: Concurrency::ModuleManaged,
                operations: METHODS.iter().map(|name| operation(name)).collect(),
                config_schema: json!({ "type": "object" }),
                observability: Vec::new(),
                identity_scope: vec![IdentityScope::Project],
            }])
            .build();
        let hello = ModuleHelloBody {
            manifest,
            protocol_ver: PROTOCOL_VERSION,
            control_ops: None,
            launch_nonce: None,
            module_capabilities: None,
            resume_token: None,
        };
        let frame = Frame::build(
            FrameType::Hello,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            1,
            serde_json::to_vec(&hello).unwrap(),
        )
        .unwrap();
        write_frame(&mut stream, &frame).await.unwrap();
        let ack =
            super::read_frame_timeout_with(&mut stream, std::time::Duration::from_secs(20)).await;
        assert_eq!(
            ack.header.ty,
            FrameType::HelloAck,
            "the stub vault's HELLO was refused: {}",
            String::from_utf8_lossy(&ack.body)
        );
        let state = Arc::new(Mutex::new(VaultState {
            reads_asked_over: capabilities.contains(&"backup-enable-asked-over/v1"),
            ..VaultState::default()
        }));
        if let Some(daemon_dir) = connection_file_path.parent() {
            registry()
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .push((daemon_dir.to_path_buf(), Arc::downgrade(&state)));
        }
        let task = tokio::spawn(serve(stream, Arc::clone(&state)));
        Self { state, task }
    }
}

type Registry = Mutex<Vec<(std::path::PathBuf, std::sync::Weak<Mutex<VaultState>>)>>;

/// Each live stub vault by the temporary directory of the daemon it serves,
/// so a test holding only a keystore path can reach that daemon's vault.
fn registry() -> &'static Registry {
    static REGISTRY: std::sync::OnceLock<Registry> = std::sync::OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

fn vault_for(path: &std::path::Path) -> Option<Arc<Mutex<VaultState>>> {
    registry()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .iter()
        .rev()
        .filter(|(daemon_dir, _)| path.starts_with(daemon_dir))
        .find_map(|(_, state)| state.upgrade())
}

const SECRET_FIELDS: [&str; 3] = ["device_seed", "pending_device_seed", "bmks"];

/// A keys item's hex fields as the integer arrays a keystore file stored them
/// in before the keys moved to the vault.
pub(crate) fn legacy_secret_fields(keys: &[u8]) -> serde_json::Map<String, Value> {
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

/// The whole enrollment at `path` in the shape a keystore file had before the
/// keys moved: the file's state plus its daemon's vault keys, as integer
/// arrays. Tests that sign or open objects as the device read their keys here.
pub(crate) fn keystore_bytes(path: &std::path::Path) -> Vec<u8> {
    let file =
        std::fs::read(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let mut keystore: serde_json::Map<String, Value> = serde_json::from_slice(&file).unwrap();
    let keys = vault_for(path).and_then(|vault| {
        vault
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .items
            .get("keys")
            .map(|item| item.value.clone())
    });
    if let Some(keys) = keys {
        if !SECRET_FIELDS
            .iter()
            .any(|name| keystore.contains_key(*name))
        {
            keystore.extend(legacy_secret_fields(&keys));
        }
    }
    serde_json::to_vec(&keystore).unwrap()
}

/// Replace the enrollment at `path` with `body`, as a test that stages a
/// device's keys does. A body carrying keys is written as a pre-vault
/// keystore and the vault's keys are removed first, so engram migrates the
/// staged keys on its next load instead of reporting a conflict.
pub(crate) fn write_keystore(path: &std::path::Path, body: &[u8]) {
    let staged: serde_json::Map<String, Value> = serde_json::from_slice(body).unwrap();
    if SECRET_FIELDS.iter().any(|name| staged.contains_key(*name)) {
        if let Some(vault) = vault_for(path) {
            vault
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .items
                .remove("keys");
        }
    }
    std::fs::write(path, body).unwrap_or_else(|error| panic!("write {}: {error}", path.display()));
}

fn reply_frame(request: &Frame, ty: FrameType, channel: u16, epoch: u32, body: Vec<u8>) -> Frame {
    Frame::build_with_version(
        request.header.ver,
        ty,
        request.header.flags,
        channel,
        epoch,
        request.header.corr,
        body,
    )
    .unwrap()
}

async fn serve(mut stream: TcpStream, state: Arc<Mutex<VaultState>>) {
    // Whether each bound route's caller is attested as its own claim, by the
    // module-side channel the daemon assigned the route.
    let mut callers = std::collections::HashMap::<u16, (bool, Option<Principal>)>::new();
    while let Ok(Some(frame)) = read_frame(&mut stream).await {
        let response = match frame.header.ty {
            FrameType::Ping if frame.header.channel == 0 => {
                reply_frame(&frame, FrameType::Pong, 0, 0, Vec::new())
            }
            FrameType::Request if frame.header.channel == 0 => {
                let body = match serde_json::from_slice::<ModuleControlRequest>(&frame.body) {
                    Ok(ModuleControlRequest::RouteBind {
                        route_channel,
                        principal,
                        ..
                    }) => {
                        let peer: RouteBindPeer = serde_json::from_slice(&frame.body).unwrap();
                        callers.insert(
                            route_channel,
                            (
                                peer.caller
                                    .is_some_and(|caller| caller.claim == CallerClaim::Own),
                                principal,
                            ),
                        );
                        serde_json::to_vec(&ModuleControlResponse::RouteBindAck {}).unwrap()
                    }
                    Ok(ModuleControlRequest::HealthCheck {}) => {
                        serde_json::to_vec(&ModuleControlResponse::HealthCheck {
                            status: HealthStatus::Ok,
                            detail: None,
                            metrics: None,
                            summary: None,
                        })
                        .unwrap()
                    }
                    _ => continue,
                };
                reply_frame(&frame, FrameType::Response, 0, 0, body)
            }
            FrameType::Request => {
                let request: Value = serde_json::from_slice(&frame.body).unwrap_or(Value::Null);
                let (own_claim, principal) = callers
                    .get(&frame.header.channel)
                    .cloned()
                    .unwrap_or_default();
                let reply = {
                    let mut state = state.lock().unwrap_or_else(|poison| poison.into_inner());
                    state.calls.push(VaultCall {
                        method: request["method"].as_str().unwrap_or_default().to_owned(),
                        params: request["params"].clone(),
                        own_claim,
                        principal: principal.clone(),
                    });
                    // The vault serves only the caller's own space; a caller
                    // it cannot place is told the item does not exist.
                    if (request["method"] == RECOVERY_DERIVED_KEY
                        || request["method"] == ACCOUNT_TOKEN)
                        && (!own_claim
                            || principal
                                != Some(Principal::Reserved {
                                    module_id: "engram".into(),
                                }))
                    {
                        if request["method"] == ACCOUNT_TOKEN {
                            recorded_account_refusal("other_module_with_grant")
                        } else {
                            refusal("not_found")
                        }
                    } else if own_claim || state.script.is_some() {
                        handle(&mut state, &request)
                    } else {
                        refusal("not_found")
                    }
                };
                // The route's epoch must echo on the reply, or the daemon
                // drops it as belonging to a stale binding of the channel.
                match reply {
                    StubReply::Response(body) => reply_frame(
                        &frame,
                        FrameType::Response,
                        frame.header.channel,
                        frame.header.epoch,
                        body,
                    ),
                    StubReply::Error { code, message } => reply_frame(
                        &frame,
                        FrameType::Error,
                        frame.header.channel,
                        frame.header.epoch,
                        serde_json::to_vec(&json!({ "code": code, "message": message })).unwrap(),
                    ),
                }
            }
            _ => continue,
        };
        if write_frame(&mut stream, &response).await.is_err() {
            return;
        }
    }
}
