//! Engram's user settings. Managed delivery uses the last usable snapshot;
//! older daemons without settings delivery use a single startup file read.

mod conversion;
#[cfg(test)]
mod docs_tests;
mod migration;
mod session;
#[cfg(test)]
mod tests;

use std::{
    path::Path,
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

pub(crate) const ENABLE_MANAGED_SETTINGS: bool = true;

const SCHEMA_JSON: &str = include_str!("schema.json");
const FIELDS: [&str; 2] = ["/backupHour", "/meteredUploadOptin"];
const JWT_REMOVED: &str = "jwtPath is ignored; the account token file can be deleted";
const ROOTS_REMOVED: &str = "workspaceRoots removed: repos now declare backups in .engram files";
const RESTORE_KINDS_REMOVED: &str = "restoreKinds removed: restore steps are no longer configured";
const WORKER_URL_REMOVED: &str =
    "workerUrl removed: a cloud-enrolled computer uses the built-in cloud address";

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
        .ok_or_else(managed_settings_path_error)?;
    let _ = schema();
    Ok(ConfigDeclareRequest::new(schema_json(), path, vec![]))
}

pub(super) fn managed_settings_path_error() -> String {
    "cannot declare engram.jsonc: the configuration home has no absolute UTF-8 path; \
     settings need attention"
        .to_owned()
}

#[derive(Default)]
struct View {
    usable: Option<Arc<EngramConfig>>,
    error: Option<String>,
}

#[derive(Default)]
pub(crate) struct Current {
    view: RwLock<View>,
    #[cfg(test)]
    test_cloud_url: RwLock<Option<String>>,
}

impl Current {
    pub(crate) fn get(&self) -> Result<Arc<EngramConfig>, String> {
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

    fn replace(&self, config: EngramConfig) {
        let mut view = self.view.write().unwrap();
        if view.error.is_some() || view.usable.as_deref() != Some(&config) {
            tracing::info!(
                is_metered_upload_allowed = config.metered_upload_optin,
                has_backup_hour = config.backup_hour.is_some(),
                "new settings are in use"
            );
        }
        *view = View {
            usable: Some(Arc::new(config)),
            error: None,
        };
    }

    fn refuse(&self, reason: String) {
        tracing::warn!(
            detail = %reason,
            "the settings are not valid; the last valid ones stay in use"
        );
        self.view.write().unwrap().error = Some(reason);
    }

    #[cfg(test)]
    pub(crate) fn for_test(config: EngramConfig) -> Self {
        let current = Self::default();
        current.replace(config);
        current
    }

    /// Point this state's cloud requests at a test Worker. Unit tests share
    /// one process, so they cannot use the process-wide development override
    /// in `cloud_address`; each state carries its own address instead.
    #[cfg(test)]
    pub(crate) fn test_cloud_url(&self, url: &str) {
        *self.test_cloud_url.write().unwrap() = Some(url.trim_end_matches('/').to_owned());
    }

    #[cfg(test)]
    pub(crate) fn test_cloud_address(&self) -> Option<String> {
        self.test_cloud_url.read().unwrap().clone()
    }
}

pub(crate) fn config_files(current: &Current, path: &Path) {
    match read_file(path) {
        Ok(config) => current.replace(config),
        Err(reason) => current.refuse(reason),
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
    Ok(EngramConfig {
        metered_upload_optin: value["meteredUploadOptin"]
            .as_bool()
            .expect("schema-validated boolean"),
        backup_hour: value
            .get("backupHour")
            .map(config::parse_backup_hour)
            .transpose()
            .map_err(|error| ("/backupHour", reason(error)))?,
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

/// Diagnose the user layer without performing the on-disk startup conversion.
/// The returned pointer identifies a setting, never its value or a parse error.
pub(crate) fn doctor_validate_user_file(bytes: &[u8], path: &str) -> Result<(), String> {
    use subc_protocol::config::{ConfigLayer, ConfigLayerSnapshot};

    let value = config::parse_jsonc(bytes).map_err(|_| String::new())?;
    // Conversion validates the in-memory result against the managed schema
    // and semantic validator before it returns any edits.
    if migration::convert(&value).is_ok() {
        return Ok(());
    }
    // The converter intentionally discards the reason on refusal; use the
    // managed review to retain its setting pointer, not its diagnostic text.
    let module = crate::DEFAULT_MODULE_ID;
    let snapshot = ConfigLayerSnapshot::file(module, ConfigLayer::User, path, Some(bytes.to_vec()));
    review(module, ConfigReviewRequest::new(0, vec![snapshot], None))
        .map(|_| ())
        .map_err(|errors| {
            errors
                .into_iter()
                .flat_map(|error| error.paths)
                .next()
                .unwrap_or_default()
        })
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
        // Startup conversion drops these from the user file; a file that
        // still names one is refused with the reason, not as an unknown key.
        for (key, message) in [
            ("/jwtPath", JWT_REMOVED),
            ("/workspaceRoots", ROOTS_REMOVED),
            ("/restoreKinds", RESTORE_KINDS_REMOVED),
            ("/workerUrl", WORKER_URL_REMOVED),
        ] {
            if value.pointer(key).is_some() {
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
