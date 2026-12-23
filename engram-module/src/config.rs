//! Runtime settings and the JSONC reader for daemons without managed settings.
//! Repo backup is declared by tracked `.engram` files, not by module settings.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngramConfig {
    pub metered_upload_optin: bool,
    pub backup_hour: Option<u8>,
}

/// The startup reader's warnings for removed settings that older files may
/// still carry. Startup conversion normally drops them from the file first.
pub(crate) const RESTORE_KINDS_IGNORED: &str =
    "restoreKinds is ignored; restore steps are no longer configured";
pub(crate) const WORKER_URL_IGNORED: &str =
    "workerUrl is ignored; a cloud-enrolled computer uses the built-in cloud address";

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
    load_with_warning(path, |message| {
        tracing::warn!(
            detail = message,
            "a setting in the settings file is no longer used"
        )
    })
}

fn load_with_warning(
    path: &Path,
    mut warn: impl FnMut(&str),
) -> Result<Option<EngramConfig>, ConfigError> {
    // Only a file that is genuinely absent means defaults. `Path::exists`
    // answers false for ANY stat failure, so a config behind a directory this
    // process cannot search read as absent and silently became defaults.
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(ConfigError::Unreadable(error)),
    };
    let v = parse_jsonc(raw.as_bytes())?;
    let obj = v
        .as_object()
        .ok_or_else(|| ConfigError::Malformed("top level must be an object".into()))?;

    let mut cfg = EngramConfig::default();
    for (k, val) in obj {
        match k.as_str() {
            "workerUrl" => {
                warn(WORKER_URL_IGNORED);
            }
            "jwtPath" => {
                warn("jwtPath is ignored; the account token file can be deleted");
            }
            "meteredUploadOptin" => {
                cfg.metered_upload_optin = val.as_bool().ok_or_else(|| {
                    ConfigError::Malformed("meteredUploadOptin must be a boolean".into())
                })?;
            }
            "backupHour" => cfg.backup_hour = Some(parse_backup_hour(val)?),
            "restoreKinds" => {
                warn(RESTORE_KINDS_IGNORED);
            }
            "workspaceRoots" => {
                return Err(ConfigError::Malformed(
                    "workspaceRoots removed: repos now declare backups in .engram files".into(),
                ));
            }
            other => return Err(ConfigError::UnknownKey(other.to_string())),
        }
    }
    Ok(Some(cfg))
}

pub(crate) fn parse_backup_hour(value: &serde_json::Value) -> Result<u8, ConfigError> {
    value
        .as_u64()
        .filter(|&hour| hour < 24)
        .map(|hour| hour as u8)
        .ok_or_else(|| ConfigError::Malformed("backupHour must be an integer from 0 to 23".into()))
}

pub(crate) fn parse_jsonc(bytes: &[u8]) -> Result<serde_json::Value, ConfigError> {
    let raw = std::str::from_utf8(bytes).map_err(|e| ConfigError::Malformed(e.to_string()))?;
    let json = strip_comments(raw.strip_prefix('\u{feff}').unwrap_or(raw))?;
    // serde_json silently keeps the last occurrence of a key. Review should
    // refuse ambiguity rather than approve whichever entry happened to be last.
    serde_json::from_str::<DuplicateKeyCheck>(&json)
        .map_err(|e| ConfigError::Malformed(e.to_string()))?;
    serde_json::from_str(&json).map_err(|e| ConfigError::Malformed(e.to_string()))
}

/// The fleet config home, resolved the way the daemon resolves its own
/// (`subc-core` `default_config_path`): `$XDG_CONFIG_HOME`, then on
/// Windows `%APPDATA%` or `%USERPROFILE%\AppData\Roaming`, then
/// `$HOME/.config`. An EMPTY variable counts as unset on every rung, as
/// the daemon's `non_empty_os_var` does.
///
/// `cortexkit_store_types::resolve_config_home` now publishes the daemon's
/// ladder, but it returns a relative `.config` when no rung is set. Capture
/// and status lookups instead return `None` in this case, and accept relative
/// XDG values for compatibility. Managed settings use the published helper.
/// The platform guard is a parameter so both arms are testable from any host.
#[cfg(not(test))]
pub fn config_home() -> Option<PathBuf> {
    config_home_from(&|key| std::env::var_os(key), cfg!(windows))
}

#[cfg(test)]
pub fn config_home() -> Option<PathBuf> {
    crate::test_support::config_home()
}

/// The empty-means-unset rule lives HERE, not in the env accessor, so the
/// unit test exercises the shipped filter rather than its own fixture's.
pub(crate) fn config_home_from(
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    windows: bool,
) -> Option<PathBuf> {
    let env = |key: &str| env(key).filter(|value| !value.is_empty());
    if let Some(config_home) = env("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(config_home));
    }
    if windows {
        if let Some(app_data) = env("APPDATA") {
            return Some(PathBuf::from(app_data));
        }
        if let Some(user_profile) = env("USERPROFILE") {
            return Some(PathBuf::from(user_profile).join("AppData").join("Roaming"));
        }
    }
    env("HOME").map(|home| PathBuf::from(home).join(".config"))
}

/// The settings file under the test's isolated config home.
#[cfg(test)]
pub fn default_path() -> Option<PathBuf> {
    Some(config_home()?.join("cortexkit/engram.jsonc"))
}

/// The user file the daemon accepts for managed Engram settings.
///
/// `resolve_config_home` is the daemon's published mirror of its config-home
/// ladder, including its Windows rungs. The daemon refuses a relative
/// declaration path with `path_invalid`, so this wrapper reports it as unavailable instead.
pub fn managed_settings_path() -> Option<PathBuf> {
    managed_settings_path_from_home(cortexkit_store_types::resolve_config_home())
}

fn managed_settings_path_from_home(home: String) -> Option<PathBuf> {
    let path = PathBuf::from(home).join("cortexkit/engram.jsonc");
    path.is_absolute().then_some(path)
}

/// Walks a JSON document only to refuse an object that names a key twice, at
/// any depth.
struct DuplicateKeyCheck;

impl<'de> serde::Deserialize<'de> for DuplicateKeyCheck {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = DuplicateKeyCheck;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value")
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(DuplicateKeyCheck)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(DuplicateKeyCheck)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(DuplicateKeyCheck)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(DuplicateKeyCheck)
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(DuplicateKeyCheck)
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(DuplicateKeyCheck)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<DuplicateKeyCheck>()?.is_some() {}
                Ok(DuplicateKeyCheck)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut seen = std::collections::BTreeSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!("duplicate key `{key}`")));
                    }
                    map.next_value::<DuplicateKeyCheck>()?;
                }
                Ok(DuplicateKeyCheck)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

fn strip_comments(s: &str) -> Result<String, ConfigError> {
    let mut chars = s.chars().peekable();
    let mut out = String::with_capacity(s.len());
    let mut in_string = false;
    while let Some(ch) = chars.next() {
        if in_string {
            out.push(ch);
            if ch == '\\' {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
            out.push(ch);
        } else if ch == '/' && chars.peek() == Some(&'/') {
            chars.next();
            for next in chars.by_ref() {
                if next == '\n' {
                    out.push(next);
                    break;
                }
            }
        } else if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            let mut closed = false;
            while let Some(next) = chars.next() {
                if next == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    closed = true;
                    break;
                }
                if next == '\n' {
                    out.push(next);
                }
            }
            // An unclosed comment would swallow the rest of the file, and a
            // document that is still valid JSON without its tail would load
            // as a config the user never wrote.
            if !closed {
                return Err(ConfigError::Malformed("unterminated /* comment".into()));
            }
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_preserve_unicode_and_escapes() {
        let input = "{ /* café */ \"path\": \"/home/jörg/日本\\\\wal\" // résumé\n}";
        let value: serde_json::Value =
            serde_json::from_str(&strip_comments(input).unwrap()).unwrap();
        assert_eq!(value["path"], "/home/jörg/日本\\wal");
    }

    fn env_of<'a>(
        pairs: &'a [(&'a str, &'a str)],
    ) -> impl Fn(&str) -> Option<std::ffi::OsString> + 'a {
        move |key| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| std::ffi::OsString::from(v))
        }
    }

    /// Mirrors the daemon's ladder rung for rung, both guards, so a drift on
    /// either side reads as a named failure here rather than as engram
    /// reading a config the operator never edited.
    #[test]
    fn config_home_matches_the_daemon_ladder_on_both_platforms() {
        let p = |s: &str| PathBuf::from(s);
        // XDG wins everywhere, including over the Windows rungs.
        let e = env_of(&[
            ("XDG_CONFIG_HOME", "/x"),
            ("APPDATA", "C:\\a"),
            ("HOME", "/h"),
        ]);
        assert_eq!(config_home_from(&e, false), Some(p("/x")));
        assert_eq!(config_home_from(&e, true), Some(p("/x")));
        // An EMPTY XDG_CONFIG_HOME is unset, not a relative root. Before this
        // ladder existed it resolved to `cortexkit/engram.jsonc` under the cwd.
        let e = env_of(&[("XDG_CONFIG_HOME", ""), ("HOME", "/h")]);
        assert_eq!(config_home_from(&e, false), Some(p("/h/.config")));
        // Windows rungs fire only under the Windows guard -- the reverse of
        // insula's defect, where they fired on POSIX hosts carrying APPDATA.
        let e = env_of(&[
            ("APPDATA", "C:\\a"),
            ("USERPROFILE", "C:\\u"),
            ("HOME", "/h"),
        ]);
        assert_eq!(config_home_from(&e, true), Some(p("C:\\a")));
        assert_eq!(config_home_from(&e, false), Some(p("/h/.config")));
        let e = env_of(&[("USERPROFILE", "C:\\u"), ("HOME", "/h")]);
        assert_eq!(
            config_home_from(&e, true),
            Some(p("C:\\u").join("AppData").join("Roaming"))
        );
        // Nothing set: honest None, never a cwd-relative guess.
        assert_eq!(config_home_from(&env_of(&[]), false), None);
    }

    #[test]
    fn managed_settings_path_uses_the_published_home_and_refuses_relative_paths() {
        // An absolute root on every platform; "/x" has no drive on Windows.
        let home = std::env::temp_dir();
        assert_eq!(
            managed_settings_path_from_home(home.to_string_lossy().into_owned()),
            Some(home.join("cortexkit/engram.jsonc"))
        );
        assert_eq!(managed_settings_path_from_home("relative".into()), None);
        assert_eq!(managed_settings_path_from_home(".config".into()), None);
    }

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
                // upload on a phone hotspot too
                "meteredUploadOptin": true,
                "backupHour": 2
            }"#,
        );
        let cfg = load(&p).unwrap().unwrap();
        assert!(cfg.metered_upload_optin);
        assert_eq!(cfg.backup_hour, Some(2));
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn deprecated_jwt_path_loads_with_one_warning_and_is_ignored() {
        let p = tmp(
            "deprecated-jwt.jsonc",
            r#"{"backupHour": 3, "jwtPath":"/missing/account.jwt"}"#,
        );
        let mut warnings = Vec::new();
        let cfg = load_with_warning(&p, |message| warnings.push(message.to_string()))
            .unwrap()
            .unwrap();
        assert_eq!(
            cfg,
            EngramConfig {
                backup_hour: Some(3),
                ..Default::default()
            }
        );
        assert_eq!(
            warnings,
            ["jwtPath is ignored; the account token file can be deleted"]
        );
        std::fs::remove_file(p).unwrap();
    }

    /// A daemon without settings delivery reads the file directly. A file
    /// that still names the removed cloud address loads, with a warning, and
    /// the address is not used: only enrollment decides the cloud target.
    #[test]
    fn removed_worker_url_loads_with_one_warning_and_is_ignored() {
        let p = tmp(
            "removed-worker-url.jsonc",
            r#"{"workerUrl": "https://old-cloud.example", "meteredUploadOptin": false}"#,
        );
        let mut warnings = Vec::new();
        let cfg = load_with_warning(&p, |message| warnings.push(message.to_string()))
            .unwrap()
            .unwrap();
        assert_eq!(cfg, EngramConfig::default());
        assert_eq!(warnings, [WORKER_URL_IGNORED]);
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn removed_restore_kinds_loads_with_one_warning_and_is_ignored() {
        let p = tmp(
            "removed-restore-kinds.jsonc",
            r#"{"meteredUploadOptin": true, "restoreKinds": []}"#,
        );
        let mut warnings = Vec::new();
        let cfg = load_with_warning(&p, |message| warnings.push(message.to_string()))
            .unwrap()
            .unwrap();
        assert!(cfg.metered_upload_optin);
        assert_eq!(warnings, [RESTORE_KINDS_IGNORED]);
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn fail_loud_matrix() {
        // Unknown key.
        let p = tmp("unk.jsonc", r#"{"workerURL": "https://x"}"#);
        assert!(matches!(load(&p), Err(ConfigError::UnknownKey(k)) if k == "workerURL"));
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

    /// Only a genuinely absent file means defaults. A config this process
    /// cannot reach (here, behind a directory it may not search) is an error,
    /// not an empty config.
    #[cfg(unix)]
    #[test]
    fn an_unreachable_config_is_unreadable_not_absent() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "engram-cfg-locked-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("engram.jsonc");
        std::fs::write(&path, r#"{"meteredUploadOptin": true}"#).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let loaded = load(&path);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(
            matches!(loaded, Err(ConfigError::Unreadable(_))),
            "{loaded:?}"
        );
    }

    #[test]
    fn a_key_named_twice_is_refused_at_any_depth() {
        for body in [
            r#"{"backupHour": 1, "backupHour": 2}"#,
            r#"{"restoreKinds": [{"kind": "a", "kind": "b"}]}"#,
        ] {
            let p = tmp("dup.jsonc", body);
            assert!(
                matches!(load(&p), Err(ConfigError::Malformed(ref m)) if m.contains("duplicate key")),
                "{body}"
            );
            std::fs::remove_file(p).unwrap();
        }
    }

    #[test]
    fn an_unterminated_block_comment_is_malformed() {
        let p = tmp(
            "comment.jsonc",
            "{\"meteredUploadOptin\": false} /* \"meteredUploadOptin\": true }",
        );
        assert!(matches!(load(&p), Err(ConfigError::Malformed(_))));
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn workspace_roots_refuses_with_declaration_migration_message() {
        for body in [
            r#"{"workspaceRoots":[]}"#,
            r#"{"workspaceRoots":["/tmp/repos"]}"#,
            r#"{"workspaceRoots":null}"#,
        ] {
            let path = tmp("removed-workspace-roots", body);
            let error = load(&path).expect_err("workspaceRoots must refuse loading");
            let message = format!("{error:?}");
            assert!(message
                .contains("workspaceRoots removed: repos now declare backups in .engram files"));
            std::fs::remove_file(path).unwrap();
        }
    }
}
