use crate::*;

pub(crate) const ENGRAM_CATALOG_JSON: &[u8] = br#"{
  "schema_version": 1,
  "module_id": "engram",
  "entries": [
    {"entry_id":"engram/store","class":"rebuild","mechanism":"whole-db","writer_interaction":"backup-api-live","path":"store.db"},
    {"entry_id":"engram/settings","class":"portable","mechanism":"filetree","root":"config-home","path":"cortexkit","reason":"Backs up your CortexKit settings so you can recover them if this computer is lost or replaced."},
    {"entry_id":"engram/archives","class":"excluded","path":"archives","reason":"Agent archives are not included in cloud backups. Save a separate copy to keep one outside this computer."},
    {"entry_id":"engram/logs","class":"excluded","path":"logs","reason":"The log of Backup and Restore belongs to this computer and is not included in cloud backups."}
  ]
}"#;

pub(crate) fn write_catalog(data_dir: &Path) -> std::io::Result<()> {
    use std::io::Write as _;

    // The catalog declares `archives/` and `logs/` as excluded. Capture reports
    // every declared exclusion whose path is missing as a skip, so the folders
    // are created here, to keep each backup free of that skip on computers
    // that have never saved an archive.
    let mut folder = std::fs::DirBuilder::new();
    folder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut folder, 0o700);
    folder.create(data_dir.join("archives"))?;
    // The log creates its own folder and says so when it can't. A backup works
    // without a log, so that is no reason to call the catalog unwritten.
    let _ = folder.create(data_dir.join("logs"));

    let catalog_path = data_dir.join(engram_core::catalog_placement::DESCRIPTOR_FILENAME);
    match std::fs::symlink_metadata(&catalog_path) {
        Ok(metadata) if metadata.file_type().is_file() => {
            if std::fs::read(&catalog_path)? == ENGRAM_CATALOG_JSON {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if metadata.permissions().mode() & 0o777 != 0o600 {
                        std::fs::set_permissions(
                            &catalog_path,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                    }
                }
                return Ok(());
            }
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    // The shared replace writes and flushes an owner-only temporary file,
    // renames it over the catalog and confirms the directory. Any error, even
    // after the rename, leaves the catalog reported as not written.
    static NEXT_TEMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut attempts = 0;
    loop {
        attempts += 1;
        let sequence = NEXT_TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!(
            ".{}.{}.{}.tmp",
            engram_core::catalog_placement::DESCRIPTOR_FILENAME,
            std::process::id(),
            sequence
        );
        match engram_core::durability::replace(&data_dir.join(name), &catalog_path, |file| {
            file.write_all(ENGRAM_CATALOG_JSON)
        }) {
            // Another writer holds that temporary name; it was left untouched.
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && attempts < 16 => {
                continue
            }
            result => return result,
        }
    }
}

pub(crate) fn initialize_catalog(data_dir: &Path) -> Option<String> {
    match write_catalog(data_dir) {
        Ok(()) => None,
        Err(error) => {
            let reason = format!("catalog_write_failed: {error}");
            tracing::error!(error = %error, "could not write this module's own backup list");
            Some(reason)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_core::catalog::{self, Class, EntryRoot};

    #[test]
    fn written_catalog_excludes_local_agent_archives_and_the_log() {
        let dir = crate::session::TestDirectory(crate::test_support::ceremony_test_dir());
        write_catalog(&dir.0).unwrap();
        let json = std::fs::read_to_string(
            dir.0
                .join(engram_core::catalog_placement::DESCRIPTOR_FILENAME),
        )
        .unwrap();
        let plan = catalog::plan(&json).unwrap();
        for (id, folder) in [("engram/archives", "archives"), ("engram/logs", "logs")] {
            let excluded = &plan.excluded[id];
            assert_eq!(excluded.class, Class::Excluded);
            assert!(excluded
                .reason
                .as_deref()
                .unwrap()
                .contains("not included in cloud backups"));
            assert!(plan.excluded_filetrees.iter().any(|entry| {
                entry.entry_id == id
                    && entry.class == Class::Excluded
                    && entry.root == EntryRoot::Data
                    && entry.rel_path == Path::new(folder)
            }));
            assert!(!plan.include.iter().any(|entry| entry.entry_id == id));
            // A missing folder would be reported as skipped by every backup.
            assert!(dir.0.join(folder).is_dir());
        }
    }
}
