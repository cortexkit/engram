//! One-time, comment-preserving conversion of the user's settings file.
//!
//! Conversion runs only while managed settings activation is enabled, before
//! the daemon declaration or the one-time startup settings read used with older
//! daemons that do not support settings delivery. Every validation and edit
//! finishes before the original bytes are backed up or the file is replaced, so
//! an unrecognized document or failed edit cannot leave a partial conversion
//! behind.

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

struct Selection<'a> {
    source: &'a Path,
    ignored_legacy: Option<&'a Path>,
}

pub(super) fn convert_user_file(
    current: &Current,
    canonical: &Path,
    legacy: Option<&Path>,
    data_dir: &Path,
) -> bool {
    let selection = match select_source(canonical, legacy) {
        Ok(selection) => selection,
        Err(reason) => return refuse(current, canonical, reason),
    };
    if let Some(ignored) = selection.ignored_legacy {
        eprintln!(
            "engram: legacy settings ignored: {}; using canonical {}",
            ignored.display(),
            canonical.display()
        );
    }
    let moved = selection.source != canonical;
    match convert_file(selection.source, canonical, data_dir) {
        Ok(Outcome::Converted(backup)) if moved => {
            eprintln!(
                "engram: settings converted and moved: {} -> {}; original saved to {}",
                selection.source.display(),
                canonical.display(),
                backup.display()
            );
            true
        }
        Ok(Outcome::Converted(backup)) => {
            eprintln!(
                "engram: settings converted: {}; original saved to {}",
                canonical.display(),
                backup.display()
            );
            true
        }
        Ok(Outcome::Unchanged) => {
            eprintln!(
                "engram: settings conversion: {}: nothing to convert",
                canonical.display()
            );
            true
        }
        Err(reason) => refuse(current, canonical, reason),
    }
}

fn refuse(current: &Current, canonical: &Path, reason: String) -> bool {
    current.refuse(format!(
        "settings conversion refused for {}: {reason}; settings need attention",
        canonical.display()
    ));
    false
}

fn select_source<'a>(
    canonical: &'a Path,
    legacy: Option<&'a Path>,
) -> Result<Selection<'a>, String> {
    let legacy = legacy.filter(|legacy| *legacy != canonical);
    let canonical_exists = file_exists(canonical)?;
    let legacy_exists = legacy.map(file_exists).transpose()?.unwrap_or(false);
    Ok(if canonical_exists {
        Selection {
            source: canonical,
            ignored_legacy: legacy.filter(|_| legacy_exists),
        }
    } else if legacy_exists {
        Selection {
            source: legacy.expect("a legacy file exists"),
            ignored_legacy: None,
        }
    } else {
        Selection {
            source: canonical,
            ignored_legacy: None,
        }
    })
}

fn file_exists(path: &Path) -> Result<bool, String> {
    match fs::metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("could not inspect {}: {error}", path.display())),
    }
}

fn convert_file(source: &Path, canonical: &Path, data_dir: &Path) -> Result<Outcome, String> {
    let metadata = match fs::metadata(source) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Outcome::Unchanged),
        Err(error) => return Err(format!("could not inspect the existing file: {error}")),
    };
    let (mut document, old) =
        subc_jsonc::read_document(source).map_err(|error| error.to_string())?;
    let original = document.as_bytes().to_vec();
    let edits =
        convert(&old).map_err(|_| "the existing settings shape is unrecognized".to_owned())?;
    let moved = source != canonical;
    if edits.is_empty() && !moved {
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
    if let Err(reason) = replace_settings(canonical, &document, metadata.permissions()) {
        return Err(if moved {
            rollback_new_file(canonical, reason)
        } else {
            reason
        });
    }
    if moved {
        if let Err(error) = remove_legacy(source) {
            let reason = format!(
                "could not remove the legacy settings {} after writing {}: {error}",
                source.display(),
                canonical.display()
            );
            return Err(rollback_new_file(canonical, reason));
        }
    }
    Ok(Outcome::Converted(backup))
}

fn rollback_new_file(canonical: &Path, reason: String) -> String {
    match fs::remove_file(canonical) {
        Ok(()) => reason,
        Err(error) if error.kind() == io::ErrorKind::NotFound => reason,
        Err(error) => format!(
            "{reason}; removing the incomplete canonical file {} also failed: {error}",
            canonical.display()
        ),
    }
}

fn remove_legacy(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    if FAIL_NEXT_REMOVE.with(|flag| flag.replace(false)) {
        return Err(io::Error::other("injected legacy settings removal failure"));
    }
    fs::remove_file(path)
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
    static FAIL_NEXT_REMOVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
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
            convert_user_file(&self.state.settings, &self.path, None, &self.data_dir);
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
            "  \"workerUrl\": \"https://worker.example\",\n",
            "  \"meteredUploadOptin\": false,\n",
            "  \"restoreKinds\": []\n",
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
    fn legacy_windows_location_moves_to_the_canonical_path() {
        let root = cortexkit_test_support::ScratchDir::new("engram-settings-move");
        let canonical = root.join("canonical-home/cortexkit/engram.jsonc");
        let legacy = root.join("windows-appdata/cortexkit/engram.jsonc");
        let data_dir = root.join("data/cortexkit/engram");
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        let original = concat!(
            "{ // keep this comment\n",
            "  \"workerUrl\": \"https://worker.example\",\n",
            "  \"restoreKinds\": {\"session\": [{\"module\": \"broca\"}]},\n",
            "  \"jwtPath\": \"retired.jwt\"\n",
            "}\n"
        );
        fs::write(&legacy, original).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&legacy, fs::Permissions::from_mode(0o640)).unwrap();
        }
        let state = EngramState::default();

        assert!(convert_user_file(
            &state.settings,
            &canonical,
            Some(&legacy),
            &data_dir,
        ));

        assert!(!legacy.exists());
        let converted = fs::read(&canonical).unwrap();
        let text = std::str::from_utf8(&converted).unwrap();
        assert!(text.contains("// keep this comment"));
        assert_eq!(
            parse(text).unwrap()["restoreKinds"],
            json!([{"kind":"session", "participants":[{"module":"broca"}]}])
        );
        let backups = backups(&data_dir);
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read(&backups[0]).unwrap(), original.as_bytes());
        assert!(state.settings.error().is_none());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&canonical).unwrap().permissions().mode() & 0o777,
                0o640
            );
        }
    }

    #[test]
    fn canonical_file_wins_and_the_legacy_file_is_left_untouched() {
        let root = cortexkit_test_support::ScratchDir::new("engram-settings-canonical-wins");
        let canonical = root.join("canonical-home/cortexkit/engram.jsonc");
        let legacy = root.join("windows-appdata/cortexkit/engram.jsonc");
        let data_dir = root.join("data/cortexkit/engram");
        fs::create_dir_all(canonical.parent().unwrap()).unwrap();
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        let canonical_old = "{\"workerUrl\":\"https://canonical.example\",\"jwtPath\":\"old\"}";
        let legacy_old = "{\"workerUrl\":\"https://legacy.example\",\"jwtPath\":\"old\"}";
        fs::write(&canonical, canonical_old).unwrap();
        fs::write(&legacy, legacy_old).unwrap();
        let state = EngramState::default();

        assert!(convert_user_file(
            &state.settings,
            &canonical,
            Some(&legacy),
            &data_dir,
        ));

        assert_eq!(fs::read(&legacy).unwrap(), legacy_old.as_bytes());
        assert_eq!(
            parse(std::str::from_utf8(&fs::read(&canonical).unwrap()).unwrap()).unwrap()
                ["workerUrl"],
            json!("https://canonical.example")
        );
        let backups = backups(&data_dir);
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read(&backups[0]).unwrap(), canonical_old.as_bytes());
    }

    #[test]
    fn failed_legacy_removal_rolls_back_the_new_canonical_file() {
        let root = cortexkit_test_support::ScratchDir::new("engram-settings-move-rollback");
        let canonical = root.join("canonical-home/cortexkit/engram.jsonc");
        let legacy = root.join("windows-appdata/cortexkit/engram.jsonc");
        let data_dir = root.join("data/cortexkit/engram");
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        let original = "{\"jwtPath\":\"retired.jwt\"}\n";
        fs::write(&legacy, original).unwrap();
        let state = EngramState::default();
        FAIL_NEXT_REMOVE.with(|flag| flag.set(true));

        assert!(!convert_user_file(
            &state.settings,
            &canonical,
            Some(&legacy),
            &data_dir,
        ));

        assert_eq!(fs::read(&legacy).unwrap(), original.as_bytes());
        assert!(!canonical.exists());
        assert_eq!(backups(&data_dir).len(), 1);
        assert_health_names(&state, "injected legacy settings removal failure");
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
