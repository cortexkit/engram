//! engram.jsonc — module config (SUBC ruling: modules read their own
//! config-home file directly; the daemon is never a config relay; the
//! CK app is the future writer). Fail-loud validation: an unreadable
//! or malformed file is an ERROR surfaced in status, never a silent
//! fallback to defaults — a user who wrote config gets exactly what
//! they wrote or a loud refusal.
//!
//! Knobs are deliberately minimal (§14 cadence is fixed policy, not
//! configuration):
//! - workerUrl: the cloud plane endpoint (until CKCRED discovery).
//! - jwtPath: file holding the account JWT (user-managed until
//!   account.cortexkit.io issues tokens; the file, not the token,
//!   lives in config — credentials never sit in config files).
//! - meteredUploadOptin: §14 metered-network upload opt-in. OS path
//!   signals are the primary truth; this only loosens, never tightens.
//! - restoreKinds: ordered owner participants and artifact path templates for
//!   cross-module `restore.unit` operations.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngramConfig {
    pub worker_url: Option<String>,
    pub jwt_path: Option<PathBuf>,
    pub metered_upload_optin: bool,
    pub restore_kinds: BTreeMap<String, Vec<RestoreParticipant>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreParticipant {
    pub module: String,
    pub paths: Option<Vec<String>>,
    pub source: Option<String>,
}

#[derive(Debug)]
pub enum ConfigError {
    // Payloads surface through Debug formatting in the loud error
    // path; none is read programmatically.
    #[allow(dead_code)]
    Unreadable(std::io::Error),
    #[allow(dead_code)]
    Malformed(String),
    #[allow(dead_code)]
    UnknownKey(String),
}

/// Strip // and /* */ comments (JSONC per fleet convention) outside
/// strings, then parse strictly — unknown keys fail loud.
pub fn load(path: &Path) -> Result<Option<EngramConfig>, ConfigError> {
    if !path.exists() {
        return Ok(None); // absent config = defaults, honestly reported
    }
    let raw = std::fs::read_to_string(path).map_err(ConfigError::Unreadable)?;
    let json = strip_comments(&raw);
    let v: serde_json::Value =
        serde_json::from_str(&json).map_err(|e| ConfigError::Malformed(e.to_string()))?;
    let obj = v
        .as_object()
        .ok_or_else(|| ConfigError::Malformed("top level must be an object".into()))?;

    let mut cfg = EngramConfig::default();
    for (k, val) in obj {
        match k.as_str() {
            "workerUrl" => {
                let s = val
                    .as_str()
                    .ok_or_else(|| ConfigError::Malformed("workerUrl must be a string".into()))?;
                if !s.starts_with("https://") && !s.starts_with("http://localhost") {
                    return Err(ConfigError::Malformed(
                        "workerUrl must be https (or http://localhost for dev)".into(),
                    ));
                }
                cfg.worker_url = Some(s.trim_end_matches('/').to_string());
            }
            "jwtPath" => {
                let s = val
                    .as_str()
                    .ok_or_else(|| ConfigError::Malformed("jwtPath must be a string".into()))?;
                cfg.jwt_path = Some(PathBuf::from(s));
            }
            "meteredUploadOptin" => {
                cfg.metered_upload_optin = val.as_bool().ok_or_else(|| {
                    ConfigError::Malformed("meteredUploadOptin must be a boolean".into())
                })?;
            }
            "restoreKinds" => {
                cfg.restore_kinds = parse_restore_kinds(val)?;
            }
            other => return Err(ConfigError::UnknownKey(other.to_string())),
        }
    }
    Ok(Some(cfg))
}

fn parse_restore_kinds(
    value: &serde_json::Value,
) -> Result<BTreeMap<String, Vec<RestoreParticipant>>, ConfigError> {
    let kinds = value
        .as_object()
        .ok_or_else(|| ConfigError::Malformed("restoreKinds must be an object".into()))?;
    let mut parsed = BTreeMap::new();
    for (kind, participants) in kinds {
        if kind.trim().is_empty() {
            return Err(ConfigError::Malformed(
                "restoreKinds keys must be nonempty".into(),
            ));
        }
        let participants = participants.as_array().ok_or_else(|| {
            ConfigError::Malformed(format!("restoreKinds.{kind} must be an array"))
        })?;
        if participants.is_empty() {
            return Err(ConfigError::Malformed(format!(
                "restoreKinds.{kind} must contain at least one participant"
            )));
        }
        let mut result = Vec::with_capacity(participants.len());
        for (index, participant) in participants.iter().enumerate() {
            let object = participant.as_object().ok_or_else(|| {
                ConfigError::Malformed(format!("restoreKinds.{kind}[{index}] must be an object"))
            })?;
            for key in object.keys() {
                if !matches!(key.as_str(), "module" | "paths" | "source") {
                    return Err(ConfigError::UnknownKey(format!(
                        "restoreKinds.{kind}[{index}].{key}"
                    )));
                }
            }
            let module = object
                .get("module")
                .and_then(serde_json::Value::as_str)
                .filter(|module| !module.trim().is_empty())
                .ok_or_else(|| {
                    ConfigError::Malformed(format!(
                        "restoreKinds.{kind}[{index}].module must be a nonempty string"
                    ))
                })?
                .to_string();
            let paths = match object.get("paths") {
                None => None,
                Some(value) => Some(parse_templates(
                    value,
                    &format!("restoreKinds.{kind}[{index}].paths"),
                )?),
            };
            let source = match object.get("source") {
                None => None,
                Some(value) => Some(parse_template(
                    value,
                    &format!("restoreKinds.{kind}[{index}].source"),
                )?),
            };
            result.push(RestoreParticipant {
                module,
                paths,
                source,
            });
        }
        parsed.insert(kind.clone(), result);
    }
    Ok(parsed)
}

fn parse_templates(value: &serde_json::Value, field: &str) -> Result<Vec<String>, ConfigError> {
    let values = value
        .as_array()
        .ok_or_else(|| ConfigError::Malformed(format!("{field} must be an array of strings")))?;
    if values.is_empty() {
        return Err(ConfigError::Malformed(format!("{field} must not be empty")));
    }
    values
        .iter()
        .map(|value| parse_template(value, field))
        .collect()
}

fn parse_template(value: &serde_json::Value, field: &str) -> Result<String, ConfigError> {
    let template = value
        .as_str()
        .ok_or_else(|| ConfigError::Malformed(format!("{field} must contain strings")))?;
    let without_id = template.replace("{id}", "");
    if template.is_empty()
        || template.starts_with('/')
        || template
            .split('/')
            .any(|segment| segment.is_empty() || segment == "..")
        || without_id.contains('{')
        || without_id.contains('}')
    {
        return Err(ConfigError::Malformed(format!(
            "{field} contains an invalid relative path template"
        )));
    }
    Ok(template.to_string())
}

/// The fleet config home: `$XDG_CONFIG_HOME`, or `~/.config` when unset.
pub fn config_home() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
}

/// The conventional config path: ~/.config/cortexkit/engram.jsonc.
pub fn default_path() -> Option<PathBuf> {
    Some(config_home()?.join("cortexkit/engram.jsonc"))
}

/// Read the JWT from the configured file (trimmed). The token is read
/// per use, never cached — the user (or CKCRED later) rotates the file.
pub fn read_jwt(path: &Path) -> Result<String, std::io::Error> {
    Ok(std::fs::read_to_string(path)?.trim().to_string())
}

fn strip_comments(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut in_str = false;
    while i < b.len() {
        let c = b[i] as char;
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < b.len() {
                out.push(b[i + 1] as char);
                i += 2;
                continue;
            }
            if c == '"' {
                in_str = false;
            }
            i += 1;
        } else if c == '"' {
            in_str = true;
            out.push(c);
            i += 1;
        } else if c == '/' && i + 1 < b.len() && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if c == '/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str, content: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "engram-cfg-{}-{}-{name}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn full_config_with_comments_parses() {
        let p = tmp(
            "full.jsonc",
            r#"{
                // the deployed worker
                "workerUrl": "https://engram-worker.example.workers.dev/",
                /* dev JWT file */
                "jwtPath": "/home/u/.config/cortexkit/engram-jwt",
                "meteredUploadOptin": true
            }"#,
        );
        let cfg = load(&p).unwrap().unwrap();
        assert_eq!(
            cfg.worker_url.as_deref(),
            Some("https://engram-worker.example.workers.dev")
        );
        assert!(cfg.metered_upload_optin);
    }

    #[test]
    fn fail_loud_matrix() {
        // Unknown key.
        let p = tmp("unk.jsonc", r#"{"workerURL": "https://x"}"#);
        assert!(matches!(load(&p), Err(ConfigError::UnknownKey(k)) if k == "workerURL"));
        // Non-https URL.
        let p = tmp("http.jsonc", r#"{"workerUrl": "http://evil.example"}"#);
        assert!(matches!(load(&p), Err(ConfigError::Malformed(_))));
        // Malformed JSON.
        let p = tmp("bad.jsonc", "{");
        assert!(matches!(load(&p), Err(ConfigError::Malformed(_))));
        // Wrong type.
        let p = tmp("type.jsonc", r#"{"meteredUploadOptin": "yes"}"#);
        assert!(matches!(load(&p), Err(ConfigError::Malformed(_))));
        // Absent file = None, not error.
        assert!(load(Path::new("/nonexistent/engram.jsonc"))
            .unwrap()
            .is_none());
    }

    #[test]
    fn restore_kinds_parse_in_config_order_and_reject_unknown_nested_keys() {
        let p = tmp(
            "restore.jsonc",
            r#"{
                "restoreKinds": {
                    "session": [
                        {"module": "subconscious-broca", "paths": ["wal/{id}.wal"], "source": "wal/{id}.wal"},
                        {"module": "magic-context", "paths": ["state/mc.sqlite3"], "source": "state/mc.sqlite3"}
                    ]
                }
            }"#,
        );
        let cfg = load(&p).unwrap().unwrap();
        let participants = &cfg.restore_kinds["session"];
        assert_eq!(participants[0].module, "subconscious-broca");
        assert_eq!(participants[1].module, "magic-context");

        let p = tmp(
            "restore-unknown.jsonc",
            r#"{"restoreKinds":{"session":[{"module":"broca","unexpected":true}]}}"#,
        );
        assert!(
            matches!(load(&p), Err(ConfigError::UnknownKey(key)) if key.ends_with(".unexpected"))
        );
    }

    #[test]
    fn restore_templates_reject_traversal_and_absolute_paths() {
        for template in [
            r#"{"restoreKinds":{"session":[{"module":"broca","paths":["../wal/{id}.wal"]}]}}"#,
            r#"{"restoreKinds":{"session":[{"module":"broca","source":"/tmp/{id}"}]}}"#,
        ] {
            let p = tmp("restore-hostile.jsonc", template);
            assert!(matches!(load(&p), Err(ConfigError::Malformed(_))));
        }
    }
}
