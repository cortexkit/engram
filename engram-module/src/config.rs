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

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngramConfig {
    pub worker_url: Option<String>,
    pub jwt_path: Option<PathBuf>,
    pub metered_upload_optin: bool,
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
            other => return Err(ConfigError::UnknownKey(other.to_string())),
        }
    }
    Ok(Some(cfg))
}

/// The conventional config path: ~/.config/cortexkit/engram.jsonc.
pub fn default_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("cortexkit/engram.jsonc"))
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
        assert_eq!(cfg.worker_url.as_deref(), Some("https://engram-worker.example.workers.dev"));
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
        assert!(load(Path::new("/nonexistent/engram.jsonc")).unwrap().is_none());
    }
}
