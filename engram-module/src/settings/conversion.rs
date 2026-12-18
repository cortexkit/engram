//! One-time, comment-preserving conversion of the user's settings file.
//!
//! Conversion runs before the daemon declaration or the one-time startup read
//! used with older daemons that do not support settings delivery. Every
//! validation and edit finishes before the original bytes are backed up or the
//! file is replaced, so an unrecognized document or failed edit cannot leave
//! a partial conversion behind.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use serde_json::Value;

use super::{
    migration::{convert, Edit},
    Current,
};

enum Outcome {
    Converted(PathBuf),
    Unchanged,
}

pub(super) fn convert_user_file(current: &Current, path: &Path, data_dir: &Path) -> bool {
    match convert_file(path, data_dir) {
        Ok(Outcome::Converted(backup)) => {
            eprintln!(
                "engram: settings converted: {}; original saved to {}",
                path.display(),
                backup.display()
            );
            true
        }
        Ok(Outcome::Unchanged) => {
            eprintln!(
                "engram: settings conversion: {}: nothing to convert",
                path.display()
            );
            true
        }
        Err(reason) => {
            current.refuse(format!(
                "settings conversion refused for {}: {reason}; settings need attention",
                path.display()
            ));
            false
        }
    }
}

fn convert_file(path: &Path, data_dir: &Path) -> Result<Outcome, String> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Outcome::Unchanged),
        Err(error) => return Err(format!("could not inspect the existing file: {error}")),
    };
    let (mut document, old) = subc_jsonc::read_document(path).map_err(|error| error.to_string())?;
    let original = document.as_bytes().to_vec();
    let edits =
        convert(&old).map_err(|_| "the existing settings shape is unrecognized".to_owned())?;
    if edits.is_empty() {
        return Ok(Outcome::Unchanged);
    }

    for edit in edits {
        apply_edit(&mut document, edit)?;
    }
    let converted = parse(&document)?;
    match convert(&converted) {
        Ok(remaining) if remaining.is_empty() => {}
        Ok(_) => {
            return Err("the converted document still requires settings edits".to_owned());
        }
        Err(_) => {
            return Err("the converted document is not valid managed settings".to_owned());
        }
    }

    let backup = save_backup(data_dir, &original)?;
    replace_settings(path, &document, metadata.permissions())?;
    Ok(Outcome::Converted(backup))
}

fn apply_edit(document: &mut String, edit: Edit) -> Result<(), String> {
    #[cfg(test)]
    if FAIL_NEXT_EDIT.with(|flag| flag.replace(false)) {
        let pointer = match &edit {
            Edit::Set { pointer, .. } | Edit::Remove { pointer } => pointer,
            Edit::Rename { from, .. } => from,
        };
        return Err(format!("applying {pointer}: injected JSONC edit failure"));
    }

    match edit {
        Edit::Set { pointer, value } => {
            let path = pointer_path(&pointer)?;
            let path: Vec<_> = path.iter().map(String::as_str).collect();
            subc_jsonc::set_member(document, &path, &value)
                .map_err(|error| format!("applying {pointer}: {error}"))
        }
        Edit::Remove { pointer } => {
            let path = pointer_path(&pointer)?;
            let path: Vec<_> = path.iter().map(String::as_str).collect();
            subc_jsonc::remove_member(document, &path)
                .map_err(|error| format!("applying {pointer}: {error}"))
                .and_then(|removed| {
                    if removed {
                        Ok(())
                    } else {
                        Err(format!("applying {pointer}: the member is absent"))
                    }
                })
        }
        Edit::Rename { from, to } => {
            let old = parse(document)?
                .pointer(&from)
                .cloned()
                .ok_or_else(|| format!("applying {from}: the old member is absent"))?;
            let from_path = pointer_path(&from)?;
            let from_path: Vec<_> = from_path.iter().map(String::as_str).collect();
            let removed = subc_jsonc::remove_member(document, &from_path)
                .map_err(|error| format!("applying rename {from} to {to}: {error}"))?;
            if !removed {
                return Err(format!("applying {from}: the old member is absent"));
            }
            let to_path = pointer_path(&to)?;
            let to_path: Vec<_> = to_path.iter().map(String::as_str).collect();
            subc_jsonc::set_member(document, &to_path, &old)
                .map_err(|error| format!("applying rename {from} to {to}: {error}"))
        }
    }
}

fn pointer_path(pointer: &str) -> Result<Vec<String>, String> {
    let pointer = pointer
        .strip_prefix('/')
        .ok_or_else(|| format!("invalid settings edit pointer {pointer:?}"))?;
    pointer
        .split('/')
        .map(|part| {
            let mut key = String::with_capacity(part.len());
            let mut chars = part.chars();
            while let Some(character) = chars.next() {
                if character != '~' {
                    key.push(character);
                    continue;
                }
                match chars.next() {
                    Some('0') => key.push('~'),
                    Some('1') => key.push('/'),
                    _ => return Err(format!("invalid settings edit pointer escape in {part:?}")),
                }
            }
            Ok(key)
        })
        .collect()
}

fn parse(document: &str) -> Result<Value, String> {
    let json = subc_jsonc::jsonc_to_json(document)
        .map_err(|error| format!("the converted document does not parse: {error}"))?;
    serde_json::from_str(&json)
        .map_err(|error| format!("the converted document does not parse: {error}"))
}

fn save_backup(data_dir: &Path, original: &[u8]) -> Result<PathBuf, String> {
    if !data_dir.is_absolute() {
        return Err(format!(
            "the module data directory is not absolute: {}",
            data_dir.display()
        ));
    }
    engram_core::private_fs::create_dir_all(data_dir).map_err(|error| {
        format!(
            "could not create the module data directory {}: {error}",
            data_dir.display()
        )
    })?;
    let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
    let stamp = now.format("%Y%m%dT%H%M%S%.9fZ");
    let path = data_dir.join(format!("engram.jsonc.pre-settings-conversion-{stamp}"));
    let result = (|| {
        let mut file = engram_core::private_fs::open_options()
            .create_new(true)
            .open(&path)?;
        file.write_all(original)?;
        engram_core::durability::flush_writer(&file)
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&path);
        return Err(format!(
            "could not save the original settings to {}: {error}",
            path.display()
        ));
    }
    Ok(path)
}

fn replace_settings(
    path: &Path,
    document: &str,
    permissions: fs::Permissions,
) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    engram_core::private_fs::create_dir_all(parent).map_err(|error| {
        format!(
            "could not create the settings directory {}: {error}",
            parent.display()
        )
    })?;
    for _ in 0..16 {
        let temporary = temporary_path(path)?;
        match replace_once(&temporary, path, document, permissions.clone()) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Ok(()) => return Ok(()),
            Err(error) => {
                return Err(format!(
                    "could not atomically replace {}: {error}",
                    path.display()
                ))
            }
        }
    }
    Err(format!(
        "could not allocate a unique replacement beside {}",
        path.display()
    ))
}

fn temporary_path(path: &Path) -> Result<PathBuf, String> {
    let mut random = [0u8; 8];
    getrandom::getrandom(&mut random)
        .map_err(|error| format!("could not allocate a replacement filename: {error}"))?;
    Ok(path.with_extension(format!(
        "settings-conversion-{}-{:016x}.tmp",
        std::process::id(),
        u64::from_le_bytes(random)
    )))
}

fn replace_once(
    temporary: &Path,
    path: &Path,
    document: &str,
    permissions: fs::Permissions,
) -> io::Result<()> {
    let result = (|| {
        let mut file = engram_core::private_fs::open_options()
            .create_new(true)
            .open(temporary)?;
        file.set_permissions(permissions)?;
        file.write_all(document.as_bytes())?;
        engram_core::durability::flush_writer(&file)?;
        drop(file);
        rename(temporary, path)
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(temporary);
        return Err(error);
    }
    Ok(())
}

fn rename(temporary: &Path, path: &Path) -> io::Result<()> {
    #[cfg(test)]
    if FAIL_NEXT_RENAME.with(|flag| flag.replace(false)) {
        return Err(io::Error::other("injected settings rename failure"));
    }
    subc_os::durable_replace(temporary, path).map_err(Into::into)
}

#[cfg(test)]
thread_local! {
    static FAIL_NEXT_EDIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_NEXT_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use serde_json::json;

    use super::*;
    use crate::{EngramState, HealthStatus};

    struct Fixture {
        _root: cortexkit_test_support::ScratchDir,
        path: PathBuf,
        data_dir: PathBuf,
        state: Arc<EngramState>,
    }

    impl Fixture {
        fn new(label: &str, original: &str) -> Self {
            let root = cortexkit_test_support::ScratchDir::new(label);
            let path = root.join("config/engram.jsonc");
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, original).unwrap();
            let data_dir = root.path().join("data/cortexkit/engram");
            Self {
                _root: root,
                path,
                data_dir,
                state: Arc::new(EngramState {
                    settings: Current::default(),
                    ..EngramState::default()
                }),
            }
        }

        fn convert(&self) {
            convert_user_file(&self.state.settings, &self.path, &self.data_dir);
        }
    }

    fn backups(data_dir: &Path) -> Vec<PathBuf> {
        match fs::read_dir(data_dir) {
            Ok(entries) => entries
                .map(|entry| entry.unwrap().path())
                .filter(|path| {
                    path.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with("engram.jsonc.pre-settings-conversion-")
                })
                .collect(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => vec![],
            Err(error) => panic!("could not inspect backups: {error}"),
        }
    }

    fn assert_health_names(state: &EngramState, expected: &str) {
        let (status, _, metrics) = state.health_report();
        assert_eq!(status, HealthStatus::Degraded);
        let reason = metrics["configError"].as_str().unwrap();
        assert!(reason.contains("settings need attention"), "{reason}");
        assert!(reason.contains(expected), "{reason}");
    }

    #[test]
    fn new_shape_is_never_rewritten_and_makes_no_backup() {
        let original = concat!(
            "{\n",
            "  // this file is already current\n",
            "  \"meteredUploadOptin\": false,\n",
            "  \"backupHour\": 3\n",
            "}\n"
        );
        let fixture = Fixture::new("engram-settings-noop", original);
        let before = std::fs::metadata(&fixture.path)
            .unwrap()
            .modified()
            .unwrap();
        std::thread::sleep(Duration::from_millis(20));

        fixture.convert();

        assert_eq!(fs::read(&fixture.path).unwrap(), original.as_bytes());
        assert_eq!(
            std::fs::metadata(&fixture.path)
                .unwrap()
                .modified()
                .unwrap(),
            before
        );
        assert!(backups(&fixture.data_dir).is_empty());
        assert!(fixture.state.settings.error().is_none());
    }

    /// The settings file on a computer set up while the cloud address and
    /// restore steps were settings. Startup drops both, keeps every comment and
    /// the remaining setting, and saves the original bytes.
    #[test]
    fn removed_cloud_address_and_restore_steps_are_dropped_keeping_comments() {
        let original = concat!(
            "{\n",
            "  // Engram settings\n",
            "  \"workerUrl\": \"https://old-cloud.example\", // the old cloud address\n",
            "  /* keep uploads off metered networks */\n",
            "  \"meteredUploadOptin\": false,\n",
            "  \"restoreKinds\": []\n",
            "}\n"
        );
        let fixture = Fixture::new("engram-settings-removed-cloud", original);

        fixture.convert();

        let converted = String::from_utf8(fs::read(&fixture.path).unwrap()).unwrap();
        assert!(converted.contains("// Engram settings"), "{converted}");
        assert!(
            converted.contains("/* keep uploads off metered networks */"),
            "{converted}"
        );
        assert!(!converted.contains("workerUrl"), "{converted}");
        assert!(!converted.contains("restoreKinds"), "{converted}");
        assert_eq!(
            parse(&converted).unwrap(),
            json!({"meteredUploadOptin": false})
        );
        let backups = backups(&fixture.data_dir);
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read(&backups[0]).unwrap(), original.as_bytes());
        assert!(fixture.state.settings.error().is_none());

        let only_removed = Fixture::new(
            "engram-settings-only-removed",
            "{\n  // nothing else here\n  \"workerUrl\": \"\",\n  \"restoreKinds\": []\n}\n",
        );
        only_removed.convert();
        let converted = fs::read(&only_removed.path).unwrap();
        assert_eq!(
            parse(std::str::from_utf8(&converted).unwrap()).unwrap(),
            json!({})
        );
    }

    #[test]
    fn unrecognized_file_is_byte_identical_and_health_names_the_shape() {
        let original = b"{\"unknown\":true,\"jwtPath\":\"retired.jwt\"}\n";
        let fixture = Fixture::new(
            "engram-settings-refused",
            std::str::from_utf8(original).unwrap(),
        );

        fixture.convert();

        assert_eq!(fs::read(&fixture.path).unwrap(), original);
        assert!(backups(&fixture.data_dir).is_empty());
        assert_health_names(&fixture.state, "unrecognized");
    }

    #[test]
    fn failed_jsonc_edit_is_byte_identical_and_health_names_the_pointer() {
        let original = "{\"jwtPath\":\"retired.jwt\"}\n";
        let fixture = Fixture::new("engram-settings-edit", original);
        FAIL_NEXT_EDIT.with(|flag| flag.set(true));

        fixture.convert();

        assert_eq!(fs::read(&fixture.path).unwrap(), original.as_bytes());
        assert!(backups(&fixture.data_dir).is_empty());
        assert_health_names(&fixture.state, "/jwtPath");
        assert_health_names(&fixture.state, "injected JSONC edit failure");
    }

    #[test]
    fn failed_rename_leaves_the_original_file_and_a_complete_backup() {
        let original = "{ // keep\n  \"jwtPath\": \"retired.jwt\"\n}\n";
        let fixture = Fixture::new("engram-settings-rename", original);
        FAIL_NEXT_RENAME.with(|flag| flag.set(true));

        fixture.convert();

        assert_eq!(fs::read(&fixture.path).unwrap(), original.as_bytes());
        let backups = backups(&fixture.data_dir);
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read(&backups[0]).unwrap(), original.as_bytes());
        assert_health_names(&fixture.state, "injected settings rename failure");
        let leftovers = fs::read_dir(fixture.path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path != &fixture.path)
            .collect::<Vec<_>>();
        assert!(
            leftovers.is_empty(),
            "temporary files remain: {leftovers:?}"
        );
    }

    #[test]
    fn unwritable_backup_location_does_not_try_another_path() {
        let original = "{\"jwtPath\":\"retired.jwt\"}\n";
        let fixture = Fixture::new("engram-settings-backup", original);
        let data_dir = fixture.data_dir.clone();
        fs::create_dir_all(data_dir.parent().unwrap()).unwrap();
        fs::write(&data_dir, b"occupied").unwrap();

        fixture.convert();

        assert_eq!(fs::read(&fixture.path).unwrap(), original.as_bytes());
        assert_eq!(fs::read(&data_dir).unwrap(), b"occupied");
        assert_health_names(&fixture.state, "module data directory");
    }

    #[test]
    fn set_edit_decodes_pointer_segments_and_preserves_comments() {
        let mut document = "{ // keep\n  \"a/b\": 1\n}\n".to_owned();
        apply_edit(
            &mut document,
            Edit::Set {
                pointer: "/a~1b".into(),
                value: json!(2),
            },
        )
        .unwrap();
        assert!(document.contains("// keep"));
        assert_eq!(parse(&document).unwrap(), json!({"a/b": 2}));
    }

    #[test]
    fn rename_edit_decodes_pointer_segments_and_preserves_comments() {
        let mut document = "{ // keep\n  \"a/b\": {\"~key\": 1}\n}\n".to_owned();
        apply_edit(
            &mut document,
            Edit::Rename {
                from: "/a~1b".into(),
                to: "/renamed".into(),
            },
        )
        .unwrap();
        assert!(document.contains("// keep"));
        assert_eq!(parse(&document).unwrap(), json!({"renamed":{"~key":1}}));
    }
}
