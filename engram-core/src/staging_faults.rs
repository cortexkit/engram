//! What a capture does when it can't read one entry's own data.
//!
//! One generation covers every module on the computer, so a database that is
//! damaged or a file nobody may read must not end the backup of everything
//! else. A fault of an entry's source is therefore kept apart from a fault on
//! this side (staging, the disk under it, the previous backup's page maps, the
//! object limit): only the first kind may be set aside, because the second
//! would hit every other entry as well and has to be seen.

use super::{
    is_engram_settings, CapturePlan, CaptureRoots, EntryRoot, PageDbClosureNeed, StageError,
    StagedItem,
};
#[cfg(feature = "capture-db")]
use super::{page_db_closure_need, CaptureMechanism, PageDbStatus};
#[cfg(feature = "capture-db")]
use std::collections::BTreeMap;

/// An entry whose source couldn't be read, and why.
#[derive(Debug)]
pub struct SourceFault {
    pub module_id: String,
    pub entry_id: String,
    pub error: StageError,
}

/// Decides what a source fault means for the capture that met it.
pub trait SourceFaults {
    /// Leave the entry out and return what stands in for it: the items of its
    /// last good copy, or `None` if there is no copy. An error ends the
    /// capture.
    fn set_aside(&mut self, fault: SourceFault) -> Result<Option<Vec<StagedItem>>, StageError>;
}

/// For a capture that asked for exactly these entries: any fault ends it.
pub struct RefuseSourceFaults;

impl SourceFaults for RefuseSourceFaults {
    fn set_aside(&mut self, fault: SourceFault) -> Result<Option<Vec<StagedItem>>, StageError> {
        Err(fault.error)
    }
}

/// Whether this process or the computer ran out of something. The path that
/// was being opened then says nothing about the entry it belongs to.
fn out_of_resources(error: &std::io::Error) -> bool {
    if matches!(
        error.kind(),
        std::io::ErrorKind::OutOfMemory | std::io::ErrorKind::StorageFull
    ) {
        return true;
    }
    #[cfg(unix)]
    return error.raw_os_error().is_some_and(|code| {
        code == rustix::io::Errno::MFILE.raw_os_error()
            || code == rustix::io::Errno::NFILE.raw_os_error()
    });
    #[cfg(windows)]
    return error.raw_os_error()
        == Some(windows_sys::Win32::Foundation::ERROR_TOO_MANY_OPEN_FILES as i32);
    #[cfg(not(any(unix, windows)))]
    false
}

impl StageError {
    /// Whether the entry's own data is at fault. Everything else fails the
    /// whole capture.
    pub fn is_source_fault(&self) -> bool {
        match self {
            Self::FiletreeSourceIo { error, .. } => !out_of_resources(error),
            Self::SymlinkRoot(_)
            | Self::WorkspaceRootKindChanged { .. }
            | Self::InvalidItemPath(_)
            | Self::ItemPathCollision { .. }
            | Self::RootUnavailable(_)
            | Self::HoldRefused { .. } => true,
            #[cfg(feature = "capture-db")]
            Self::DbCapture { error, .. } => error.is_source_fault(),
            _ => false,
        }
    }

    /// The fault in words for the backup's report. It names paths, so it never
    /// goes into a log text or a health summary that leaves the computer.
    pub fn source_fault_text(&self) -> String {
        match self {
            Self::FiletreeSourceIo { path, error } => format!("'{}': {error}", path.display()),
            Self::SymlinkRoot(path) => {
                format!("'{}' is a link, and links are not followed", path.display())
            }
            Self::ItemPathCollision { first, second, .. } => format!(
                "'{first}' and '{second}' have the same name on some computers, so they could not \
                 be restored there"
            ),
            Self::HoldRefused { reason, .. } => {
                format!("its module did not pause writing for the backup: {reason}")
            }
            #[cfg(feature = "capture-db")]
            Self::DbCapture { error, .. } => format!("{error:?}"),
            other => format!("{other:?}"),
        }
    }
}

#[cfg(feature = "capture-db")]
impl crate::capture_db::DbCaptureError {
    /// Whether the database itself is at fault: it can't be opened, stays
    /// locked, is damaged or isn't in a mode capture can read.
    pub fn is_source_fault(&self) -> bool {
        matches!(
            self,
            Self::Open(_)
                | Self::Backup(_)
                | Self::PageSweep(_)
                | Self::UnsupportedJournalMode(_)
                | Self::IntegrityFailed(_)
                | Self::ExclusionRefused { .. }
        )
    }
}

impl CaptureRoots<'_> {
    /// Every budgeted entry's need for a [`super::PageDbClosureBudget`]. An
    /// entry whose source can't be sized has no need here and is reported in
    /// `faults` instead; the caller decides whether that ends the capture.
    ///
    /// This only reads sources, so an error here is always about a source
    /// unless the process ran out of something.
    #[cfg(feature = "capture-db")]
    pub fn closure_needs(
        self,
        plan: &CapturePlan,
        previous: &BTreeMap<String, PageDbStatus>,
        faults: &mut Vec<SourceFault>,
    ) -> Result<BTreeMap<String, PageDbClosureNeed>, StageError> {
        let now = std::time::SystemTime::now();
        let mut needs = BTreeMap::new();
        for entry in &plan.include {
            let need = match entry.mechanism {
                CaptureMechanism::Filetree => self.filetree_need(plan, entry, now),
                CaptureMechanism::PageDb => self.page_db_need(entry, previous),
                _ => continue,
            };
            match need {
                Ok(need) => {
                    needs.insert(entry.entry_id.clone(), need);
                }
                Err(error) if error.is_source_fault() => faults.push(SourceFault {
                    module_id: plan.module_id.clone(),
                    entry_id: entry.entry_id.clone(),
                    error,
                }),
                Err(error) => return Err(error),
            }
        }
        Ok(needs)
    }

    #[cfg(feature = "capture-db")]
    pub(super) fn page_db_need(
        self,
        entry: &crate::catalog::PlannedEntry,
        previous: &BTreeMap<String, PageDbStatus>,
    ) -> Result<PageDbClosureNeed, StageError> {
        let base = self.resolve(entry.root)?;
        let path = super::filetree_source_root(base, &entry.rel_path)?;
        let (pages, page_bytes) =
            crate::capture_db::page_db_geometry(&path).map_err(|error| StageError::DbCapture {
                entry_id: entry.entry_id.clone(),
                error: Box::new(error),
            })?;
        Ok(page_db_closure_need(
            pages,
            page_bytes,
            previous.get(&entry.entry_id),
        ))
    }

    pub(super) fn filetree_need(
        self,
        plan: &CapturePlan,
        entry: &crate::catalog::PlannedEntry,
        now: std::time::SystemTime,
    ) -> Result<PageDbClosureNeed, StageError> {
        let is_settings = is_engram_settings(plan, entry);
        match self.filetree_pack_reserve(plan, entry, now, is_settings) {
            // Capture looks at these sources again, in case they appear or
            // become readable after sizing, and reports what it finds then.
            Err(error)
                if (is_settings && error.settings_absence().is_some())
                    || (matches!(entry.root, EntryRoot::Workspace(_))
                        && error.workspace_skip().is_some()) =>
            {
                Ok(PageDbClosureNeed {
                    floor: 0,
                    estimate: 0,
                    weight: 0,
                })
            }
            need => need,
        }
    }
}

#[cfg(all(test, feature = "capture-db"))]
mod tests {
    use super::*;
    use crate::capture_db::DbCaptureError;

    fn reading(error: std::io::Error) -> StageError {
        StageError::FiletreeSourceIo {
            path: "tree/file".into(),
            error,
        }
    }

    fn database(error: DbCaptureError) -> StageError {
        StageError::DbCapture {
            entry_id: "m/store".into(),
            error: Box::new(error),
        }
    }

    #[test]
    fn only_a_fault_of_the_source_can_be_set_aside() {
        for fault in [
            reading(std::io::ErrorKind::PermissionDenied.into()),
            reading(std::io::Error::other("bad sector")),
            StageError::SymlinkRoot("tree".into()),
            database(DbCaptureError::IntegrityFailed("page 4".into())),
            database(DbCaptureError::PageSweep("no -wal".into())),
        ] {
            assert!(fault.is_source_fault(), "{fault:?}");
        }
        for ours in [
            StageError::Io(std::io::ErrorKind::PermissionDenied.into()),
            reading(std::io::ErrorKind::StorageFull.into()),
            database(DbCaptureError::Snapshot("disk full".into())),
            database(DbCaptureError::Io(std::io::ErrorKind::StorageFull.into())),
            database(DbCaptureError::Stage(StageError::Incomplete)),
        ] {
            assert!(!ours.is_source_fault(), "{ours:?}");
        }
    }

    #[test]
    fn a_first_backup_is_sized_by_everything_it_reads() {
        let home = std::env::temp_dir().join(format!("engram-source-bytes-{}", std::process::id()));
        std::fs::create_dir_all(home.join("tree/sub")).unwrap();
        for (path, bytes) in [
            ("tree/a", 5),
            ("tree/sub/b", 7),
            ("tree/sub/c", 0),
            ("pages.db", 100),
            ("pages.db-wal", 20),
            ("whole.db", 40),
            ("whole.db-wal", 1),
        ] {
            std::fs::write(home.join(path), vec![1; bytes]).unwrap();
        }
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"},
                {"entry_id":"m/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"},
                {"entry_id":"m/whole","class":"portable","mechanism":"whole-db","path":"whole.db","writer_interaction":"backup-api-live"},
                {"entry_id":"m/gone","class":"portable","mechanism":"filetree","path":"gone"}
            ]}"#,
        )
        .unwrap();
        let roots = CaptureRoots::new(&home, None);
        assert_eq!(roots.source_bytes(&plan), 12 + 120 + 41);
        assert_eq!(roots.largest_snapshot_bytes(&plan), 41);
        std::fs::remove_dir_all(home).unwrap();
    }

    /// With no file handles left every entry fails to open, which would turn
    /// into a backup made of nothing but old copies.
    #[cfg(unix)]
    #[test]
    fn running_out_of_file_handles_is_not_the_sources_fault() {
        for code in [rustix::io::Errno::MFILE, rustix::io::Errno::NFILE] {
            let error = std::io::Error::from_raw_os_error(code.raw_os_error());
            assert!(!reading(error).is_source_fault(), "{code:?}");
        }
    }
}
