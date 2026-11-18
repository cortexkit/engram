//! Engram's user settings. Managed delivery uses the last usable snapshot;
//! while activation is disabled, each operation still reads the legacy file.

#[allow(
    dead_code,
    reason = "the release converter is wired up when settings activation is enabled"
)]
mod migration;
mod session;
#[cfg(test)]
mod tests;

use std::{
    path::{Path, PathBuf},
    sync::{Arc, OnceLock, RwLock},
};

use serde_json::Value;
use subc_client_rs::config::{ApplyKind, LayerValue, RecordedValue, Schema, ValidationContext};
use subc_protocol::config::{
    ConfigDeclareRequest, ConfigReviewRefusal, ConfigReviewReply, ConfigReviewRequest, ConfigView,
    FieldChange, Layer,
};

use crate::config::{self, ConfigError, EngramConfig};
pub(crate) use session::Session;

// Before enabling, wire the release converter into the pre-connect JSONC
// upgrade: preserve comments, back up the old bytes, and replace atomically.
pub(crate) const ENABLE_MANAGED_SETTINGS: bool = false;

const SCHEMA_JSON: &str = include_str!("schema.json");
const FIELDS: [&str; 3] = ["/meteredUploadOptin", "/restoreKinds", "/workerUrl"];
const JWT_REMOVED: &str = "jwtPath is ignored; the account token file can be deleted";
const ROOTS_REMOVED: &str = "workspaceRoots removed: repos now declare backups in .engram files";
const OLD_MAP: &str = "restoreKinds must be an array of {kind, participants} objects; the old map form is no longer supported";

fn schema_json() -> Value {
    serde_json::from_str(SCHEMA_JSON).expect("embedded Engram settings must be JSON")
}

fn schema() -> &'static Schema {
    static SCHEMA: OnceLock<Schema> = OnceLock::new();
    SCHEMA.get_or_init(|| {
        Schema::new(schema_json()).expect("embedded Engram settings schema must be valid")
    })
}

fn config_declaration(path: Option<&Path>) -> Result<ConfigDeclareRequest, String> {
    let path = path
        .and_then(Path::to_str)
        .filter(|path| Path::new(path).is_absolute())
        .ok_or_else(|| {
            "cannot declare engram.jsonc: the configuration home has no absolute UTF-8 path"
                .to_owned()
        })?;
    let _ = schema();
    Ok(ConfigDeclareRequest::new(schema_json(), path, vec![]))
}

#[derive(Default)]
struct View {
    usable: Option<Arc<EngramConfig>>,
    error: Option<String>,
}

#[derive(Default)]
pub(crate) struct Current {
    view: RwLock<View>,
    live_file: OnceLock<PathBuf>,
}

impl Current {
    pub(crate) fn get(&self) -> Result<Arc<EngramConfig>, String> {
        if let Some(path) = self.live_file.get() {
            let result = read_file(path).map(Arc::new);
            // The health probe reads the last observation without waiting on
            // filesystem I/O. Unlike delivery, an invalid file refuses work
            // instead of allowing the previous settings to remain in use.
            let previous_error = {
                let mut view = self.view.write().unwrap();
                let previous_error = view.error.take();
                *view = View {
                    usable: result.as_ref().ok().cloned(),
                    error: result.as_ref().err().cloned(),
                };
                previous_error
            };
            if let Err(reason) = &result {
                if previous_error.as_ref() != Some(reason) {
                    eprintln!("engram: config_invalid: {reason}");
                }
            }
            return result;
        }
        let view = self.view.read().unwrap();
        view.usable.clone().ok_or_else(|| {
            view.error
                .clone()
                .unwrap_or_else(|| "waiting for daemon settings".into())
        })
    }

    pub(crate) fn error(&self) -> Option<String> {
        self.view.read().unwrap().error.clone()
    }

    pub(crate) fn refresh_file(&self) {
        if self.live_file.get().is_some() {
            let _ = self.get();
        }
    }

    pub(crate) fn health_state(&self) -> (bool, Option<String>) {
        let view = self.view.read().unwrap();
        let configured = view.usable.as_ref().map_or_else(
            || view.error.is_some(),
            |config| config.worker_url.is_some(),
        );
        (configured, view.error.clone())
    }

    fn replace(&self, config: EngramConfig) {
        *self.view.write().unwrap() = View {
            usable: Some(Arc::new(config)),
            error: None,
        };
    }

    fn refuse(&self, reason: String) {
        eprintln!("engram: config_invalid: {reason}");
        self.view.write().unwrap().error = Some(reason);
    }

    #[cfg(test)]
    pub(crate) fn for_test(config: EngramConfig) -> Self {
        let current = Self::default();
        current.replace(config);
        current
    }

    #[cfg(test)]
    pub(crate) fn test_worker_url(&self, worker_url: &str) {
        let mut cfg = self.get().unwrap().as_ref().clone();
        cfg.worker_url = Some(worker_url.to_owned());
        self.replace(cfg);
    }
}

pub(crate) fn config_files(current: &Current, path: Option<&Path>) {
    let Some(path) = path else {
        eprintln!(
            "engram: config home unresolvable; legacy settings cannot be read, running local-only"
        );
        current.replace(EngramConfig::default());
        return;
    };
    match read_file(path) {
        Ok(config) => current.replace(config),
        Err(reason) => current.refuse(reason),
    }
}

fn config_files_live(current: &Current, path: Option<&Path>) {
    if let Some(path) = path {
        current
            .live_file
            .set(path.to_owned())
            .expect("settings source is selected once at startup");
        current.refresh_file();
    } else {
        config_files(current, None);
    }
}

fn read_file(path: &Path) -> Result<EngramConfig, String> {
    config::load(path)
        .map(Option::unwrap_or_default)
        .map_err(|error| format!("reading {}: {error:?}", path.display()))
}

fn config_apply(current: &Current, module: &str, view: &ConfigView) -> Result<(), String> {
    // The daemon's settings surface owns diagnostics for edits it never
    // delivers. A refused delivery is reported here without dropping the view
    // already in use, and a later valid delivery clears the error.
    let parsed = schema()
        .review_tuple(
            &[LayerValue::new(Layer::User, view.effective.clone())],
            &ValidationContext::new(module, None),
        )
        .map_err(|error| {
            format!(
                "invalid effective settings at {} ({:?})",
                error.path, error.code
            )
        })
        .and_then(|tuple| parse_effective(&tuple.effective).map_err(|(_, reason)| reason));
    match parsed {
        Ok(config) => {
            current.replace(config);
            Ok(())
        }
        Err(reason) => {
            current.refuse(reason.clone());
            Err(reason)
        }
    }
}

fn parse_effective(value: &Value) -> Result<EngramConfig, (&'static str, String)> {
    let worker_url = config::parse_worker_url(
        value["workerUrl"]
            .as_str()
            .expect("schema-validated string"),
    )
    .map_err(|error| ("/workerUrl", reason(error)))?;
    let restore_kinds = config::parse_restore_kinds(&value["restoreKinds"])
        .map_err(|error| ("/restoreKinds", reason(error)))?;
    Ok(EngramConfig {
        worker_url,
        metered_upload_optin: value["meteredUploadOptin"]
            .as_bool()
            .expect("schema-validated boolean"),
        restore_kinds,
    })
}

fn reason(error: ConfigError) -> String {
    match error {
        ConfigError::Unreadable(error) => error.to_string(),
        ConfigError::Malformed(message) => message,
        ConfigError::UnknownKey(key) => format!("unknown setting {key}"),
    }
}

fn refusal(code: &str, path: &str, reason: impl Into<String>) -> ConfigReviewRefusal {
    let paths = if path.is_empty() {
        vec![]
    } else {
        vec![path.to_owned()]
    };
    ConfigReviewRefusal::new(code, paths, vec![reason.into()])
}

fn config_review(module: &str, request: ConfigReviewRequest) -> ConfigReviewReply {
    match review(module, request) {
        Ok(fields) => ConfigReviewReply::new(fields, vec![]),
        Err(refusals) => ConfigReviewReply::new(vec![], refusals),
    }
}

fn review(
    module: &str,
    request: ConfigReviewRequest,
) -> Result<Vec<FieldChange>, Vec<ConfigReviewRefusal>> {
    let mut layers = Vec::new();
    let mut migration_refusals = Vec::new();
    for snapshot in request.layers {
        let layer = snapshot
            .layer
            .known_layer()
            .ok_or_else(|| vec![refusal("layer_forbidden", "", "unknown settings layer")])?;
        let Some(bytes) = snapshot.bytes else {
            continue;
        };
        let value = config::parse_jsonc(&bytes)
            .map_err(|error| vec![refusal("value_invalid", "", reason(error))])?;
        for (key, message) in [
            ("/jwtPath", JWT_REMOVED),
            ("/workspaceRoots", ROOTS_REMOVED),
            ("/restoreKinds", OLD_MAP),
        ] {
            if value
                .pointer(key)
                .is_some_and(|value| key != "/restoreKinds" || value.is_object())
            {
                migration_refusals.push(refusal("value_invalid", key, message));
            }
        }
        layers.push(LayerValue::new(layer, value));
    }
    if !migration_refusals.is_empty() {
        return Err(migration_refusals);
    }
    let tuple = schema()
        .review_tuple(&layers, &ValidationContext::new(module, None))
        .map_err(|error| {
            let code = serde_json::to_value(error.code).expect("refusal code serializes");
            vec![refusal(
                code.as_str().expect("refusal code is a string"),
                &error.path,
                "setting does not match the declared schema or layer",
            )]
        })?;
    parse_effective(&tuple.effective)
        .map_err(|(path, reason)| vec![refusal("value_invalid", path, reason)])?;

    // The daemon treats arrays as atomic fields. Compare raw values, including
    // order, and emit a row for a source change even when the value is equal.
    let fields = FIELDS
        .into_iter()
        .filter_map(|path| {
            let old = request
                .base
                .as_ref()
                .and_then(|view| view.effective.pointer(path));
            let new = tuple.effective.pointer(path);
            let old_source = request
                .base
                .as_ref()
                .and_then(|view| view.sources.get(path))
                .copied()
                .unwrap_or(Layer::Default);
            let new_source = tuple.sources.get(path).copied().unwrap_or(Layer::Default);
            if old == new && old_source == new_source {
                return None;
            }
            let mut change = FieldChange::new(
                module,
                path,
                RecordedValue::new(old.cloned().unwrap_or(Value::Null)),
                RecordedValue::new(new.cloned().unwrap_or(Value::Null)),
                ApplyKind::Live,
            );
            change.old_source = old_source;
            change.new_source = new_source;
            Some(change)
        })
        .collect();
    Ok(fields)
}
