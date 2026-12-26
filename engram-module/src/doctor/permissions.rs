use std::path::{Path, PathBuf};

use cortexkit_doctor::{
    module::{CheckError, FixOutcome, FixRefusal},
    Finding, PathCategory, Severity,
};

use super::{disk, finding, local::KEYSTORE, path_evidence, store, summaries};

pub(super) const NOT_OWNER_ONLY: &str = "permissions.not_owner_only";
const RUN_CONTAINERS: [&str; 4] = [
    "staging",
    "restore",
    "restore-backups",
    "restore-unconsented",
];

fn inventory(data: &Path) -> Result<Vec<(PathBuf, bool)>, CheckError> {
    let mut paths = vec![(data.to_path_buf(), true)];
    for path in disk::children(data, 1024).map_err(|_| CheckError)? {
        if disk::directory(&path) {
            if RUN_CONTAINERS
                .iter()
                .any(|name| path.file_name().is_some_and(|part| part == *name))
            {
                for run in disk::children(&path, 1024).map_err(|_| CheckError)? {
                    if disk::directory(&run) {
                        paths.push((run, true));
                    }
                }
            }
            paths.push((path, true));
        } else if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                name.starts_with(store::DB)
                    || name.ends_with(".lease")
                    || matches!(
                        name,
                        KEYSTORE
                            | "device-name.json"
                            | crate::publication::newest_backup::FILE
                            | engram_core::catalog_placement::DESCRIPTOR_FILENAME
                    )
            })
            && disk::plain(&path).is_ok_and(|meta| meta.is_some_and(|meta| meta.is_file()))
        {
            paths.push((path, false));
        }
    }
    paths.sort_unstable();
    Ok(paths)
}

#[cfg(unix)]
fn loose(path: &Path, directory: bool) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let bits = if directory { 0o077 } else { 0o044 };
    disk::plain(path)
        .is_ok_and(|meta| meta.is_some_and(|meta| meta.permissions().mode() & bits != 0))
}

#[cfg(windows)]
fn loose(path: &Path, _directory: bool) -> bool {
    use cortexkit_lease::{verify_private, NotPrivate};
    match verify_private(path) {
        Ok(()) | Err(NotPrivate::Io(_)) => false,
        // SQLite makes these two files new whenever it opens the database, so
        // they inherit the folder's access list instead of having their own.
        // Under an owner-only folder nobody else can read them.
        Err(NotPrivate::Unprotected) if sqlite_companion(path) => {
            path.parent().is_none_or(|dir| verify_private(dir).is_err())
        }
        Err(_) => true,
    }
}

#[cfg(windows)]
fn sqlite_companion(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix(store::DB))
        .is_some_and(|suffix| matches!(suffix, "-wal" | "-shm"))
}

pub(super) fn check(data: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let targets: Vec<_> = inventory(data)?
        .into_iter()
        .filter(|(path, directory)| loose(path, *directory))
        // A doctor finding carries at most 16 targets. Rechecking after a fix
        // exposes the next batch without expanding an already confirmed fix.
        .take(16)
        .collect();
    if !targets.is_empty() {
        #[cfg(unix)]
        let plan = {
            use std::os::unix::fs::MetadataExt;
            // A lossy path cannot be confirmed exactly, and changing a file
            // with another hard link would also change an unlisted path.
            let exact = targets.iter().all(|(path, directory)| {
                path.to_str().is_some()
                    && (*directory
                        || disk::plain(path)
                            .is_ok_and(|meta| meta.is_some_and(|meta| meta.nlink() == 1)))
            });
            exact.then_some((false, summaries::PERMISSIONS_RESTRICT_STEP, 30_000))
        };
        // The Windows repair primitives replace the access control list and can
        // grant new rights to the owner, so this check is report-only there.
        #[cfg(windows)]
        let plan = None;
        let evidence = targets
            .into_iter()
            .enumerate()
            .map(|(i, (path, directory))| {
                let kind = if directory { "dir" } else { "file" };
                path_evidence(&format!("{kind}_{i}"), PathCategory::Data, &path)
            })
            .collect::<Result<Vec<_>, _>>()?;
        findings.push(finding(
            NOT_OWNER_ONLY,
            Severity::Warning,
            summaries::PERMISSIONS_NOT_OWNER_ONLY,
            evidence,
            plan,
        )?);
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn tighten(data: &Path, finding: &Finding) -> FixOutcome {
    use super::{failed, store::lease};
    use cortexkit_doctor::EvidenceValue;
    use rustix::fs::{fchmod, open, openat, Mode, OFlags};
    use std::{
        collections::BTreeMap,
        fs::File,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };

    let refuse = || FixOutcome::refused(FixRefusal::PlanChanged);
    let _lease = match lease(data) {
        Ok(lease) => lease,
        Err(outcome) => return outcome,
    };
    let allowed: BTreeMap<_, _> = match inventory(data) {
        Ok(paths) => paths.into_iter().collect(),
        Err(_) => return failed("inventory_failed"),
    };
    let dir_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let Ok(root) = open(data, dir_flags, Mode::empty()) else {
        return refuse();
    };
    let mut targets = Vec::new();
    for item in finding.evidence() {
        let EvidenceValue::Path {
            category: PathCategory::Data,
            path,
        } = item.value()
        else {
            return refuse();
        };
        let path = Path::new(path);
        let directory = item.name().starts_with("dir_");
        if allowed.get(path) != Some(&directory) {
            return refuse();
        }
        let Ok(relative) = path.strip_prefix(data) else {
            return refuse();
        };
        let mut parts = relative.components().peekable();
        let mut current = match root.try_clone() {
            Ok(root) => root,
            Err(_) => return failed("permissions_failed"),
        };
        while let Some(part) = parts.next() {
            let flags = if directory || parts.peek().is_some() {
                dir_flags
            } else {
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC
            };
            current = match openat(&current, part.as_os_str(), flags, Mode::empty()) {
                Ok(file) => file,
                Err(_) => return refuse(),
            };
        }
        let file = File::from(current);
        let Ok(meta) = file.metadata() else {
            return refuse();
        };
        if !(directory && meta.is_dir() || !directory && meta.is_file() && meta.nlink() == 1) {
            return refuse();
        }
        let mode = meta.permissions().mode();
        // Preserve narrower owner access; a privacy repair may not grant any
        // new rights even when the previous owner bits were unusual.
        let mask = if directory { 0o700 } else { 0o600 };
        if mode & 0o7777 != mode & mask {
            targets.push((file, Mode::from_bits_truncate((mode & mask) as _)));
        }
    }
    for (file, mode) in targets {
        if fchmod(file, mode).is_err() {
            return failed("permissions_failed");
        }
    }
    FixOutcome::fixed(Vec::new()).expect("fixed without evidence")
}

#[cfg(windows)]
pub(super) fn tighten(_data: &Path, _finding: &Finding) -> FixOutcome {
    FixOutcome::refused(FixRefusal::PlanChanged)
}
