//! What a capture does when it can't read one entry's own data.
//!
//! One generation covers every module on the computer, so a database that is
//! damaged or a file nobody may read must not end the backup of everything
//! else. A fault of an entry's source is therefore kept apart from a fault on
//! this side (staging, the disk under it, the previous backup's page maps, the
//! object limit): only the first kind may be set aside, because the second
//! would hit every other entry as well and has to be seen.

use super::{
    is_engram_settings, CapturePlan, CaptureRoots, CaptureSkipCause, EntryRoot, Journal,
    PageDbClosureNeed, StageError, StagedItem,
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

    /// The items of the last good copy of a folder that people fill, or `None` if
    /// there is no copy. Its source is fine, but the backup has no room for it.
    fn last_copy(&mut self, _entry_id: &str) -> Result<Option<Vec<StagedItem>>, StageError> {
        Ok(None)
    }

    /// The copy that this returned for `entry_id` doesn't fit into the backup
    /// either, so nothing stands in for the entry.
    fn copy_left_out(&mut self, _entry_id: &str) {}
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
    pub(super) fn workspace_skip(&self) -> Option<(CaptureSkipCause, String)> {
        let cause = match self {
            Self::FiletreeSourceIo { error, .. }
                if error.kind() == std::io::ErrorKind::NotFound =>
            {
                CaptureSkipCause::WorkspaceUnavailable
            }
            Self::FiletreeSourceIo { .. } if self.is_source_fault() => {
                CaptureSkipCause::WorkspaceUnreadable
            }
            Self::SymlinkRoot(_) => CaptureSkipCause::WorkspaceSymlink,
            Self::WorkspaceRootKindChanged { .. } => CaptureSkipCause::WorkspaceRootKindChanged,
            Self::InvalidItemPath(_) | Self::ItemPathCollision { .. } => {
                CaptureSkipCause::WorkspaceInvalidName
            }
            _ => return None,
        };
        Some((cause, format!("workspace source skipped: {self:?}")))
    }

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

impl Journal {
    /// Report the paths of a folder that weren't walked. For those in `unread` the
    /// earlier copy stands in: their module's list was rejected, so nobody knows
    /// what it keeps on this computer.
    pub(super) fn record_pruned(
        &mut self,
        entry_id: &str,
        root: &std::path::Path,
        basename: Option<&str>,
        pruned: &[std::path::PathBuf],
        unread: &super::filetree_walk::PrunedPaths,
    ) {
        for path in pruned {
            let reason = if super::filetree_walk::is_pruned(path, unread) {
                self.unreadable_items
                    .entry(entry_id.to_owned())
                    .or_default()
                    .extend(super::filetree_item_path(root, path, basename));
                format!(
                    "not read, because {} and may keep parts of it on this computer; if an earlier \
                     backup has a copy, that one is kept",
                    super::filetree_walk::LIST_REJECTED
                )
            } else {
                "declared non-portable and not walked".into()
            };
            self.record_skip(
                entry_id.to_owned(),
                super::CaptureSkipCause::NonPortablePathPruned,
                format!("path '{}' {reason}", path.display()),
            );
        }
    }

    /// Report the files of a folder that couldn't be read. If nothing in it
    /// could be read, the folder itself is at fault, and an empty entry must
    /// not replace its earlier copy.
    pub(super) fn record_unreadable(
        &mut self,
        entry_id: &str,
        root: &std::path::Path,
        basename: Option<&str>,
        mut unreadable: Vec<std::path::PathBuf>,
        nothing_read: bool,
    ) -> Result<(), StageError> {
        if unreadable.is_empty() {
            return Ok(());
        }
        if nothing_read || unreadable.iter().any(|path| path == root) {
            let refused = StageError::Io(std::io::ErrorKind::PermissionDenied.into());
            return Err(refused.at_source(root));
        }
        unreadable.sort();
        unreadable.dedup();
        self.record_skip(
            entry_id.to_owned(),
            super::CaptureSkipCause::FileUnreadable,
            super::bounded_path_report("could not be read: ", root, basename, &unreadable),
        );
        self.unreadable_items
            .entry(entry_id.to_owned())
            .or_default()
            .extend(
                unreadable
                    .iter()
                    .filter_map(|path| super::filetree_item_path(root, path, basename)),
            );
        Ok(())
    }

    /// Add the earlier copies of the files that this capture couldn't or must not
    /// read, and return how many there are. Without them the new copy of the folder
    /// would replace the only one that still holds these files.
    pub fn keep_unreadable_items(&mut self, entry_id: &str, earlier: Vec<StagedItem>) -> usize {
        let Some(paths) = self.unreadable_items.get(entry_id) else {
            return 0;
        };
        if !self.entries.contains_key(entry_id) {
            return 0;
        }
        let kept = earlier
            .into_iter()
            .filter(|item| {
                paths.iter().any(|path| {
                    item.path
                        .strip_prefix(path.as_str())
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                })
            })
            .collect();
        self.keep_earlier_items(entry_id, kept)
    }

    /// Also keep items deliberately left unread, even if the source folder has
    /// gone. Do not manufacture an empty entry when there was no earlier copy.
    pub fn keep_earlier_items(&mut self, entry_id: &str, mut kept: Vec<StagedItem>) -> usize {
        let count = kept.len();
        if count == 0 {
            return 0;
        }
        kept.extend(self.entries.get(entry_id).into_iter().flatten().cloned());
        kept.sort_by(|a, b| a.path.cmp(&b.path));
        // The folder changed since the earlier copy, so an old name can now
        // clash with a new one. Such an entry couldn't be restored at all.
        if crate::restore::validate_restore_item_paths(
            entry_id,
            kept.iter().map(|item| item.path.as_str()),
        )
        .is_err()
        {
            return 0;
        }
        self.entries.insert(entry_id.to_owned(), kept);
        count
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
        if entry.filled_by_people {
            // It takes what the others leave. An estimate would take room from
            // them, and capture reports whatever is wrong with the source.
            return Ok(PageDbClosureNeed {
                floor: 0,
                estimate: 0,
                weight: 0,
            });
        }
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

    /// The copy's objects are part of the new backup, so they use up its limit
    /// like captured ones. Uncounted, they would push it over the limit when
    /// it's too late to leave something else out.
    #[test]
    fn an_earlier_copy_counts_towards_the_limit() {
        struct Copy(Vec<StagedItem>);
        impl SourceFaults for Copy {
            fn set_aside(&mut self, _: SourceFault) -> Result<Option<Vec<StagedItem>>, StageError> {
                Ok(Some(self.0.clone()))
            }
        }
        #[derive(Default)]
        struct Charged(Vec<(String, usize)>);
        impl crate::staging::PageDbHeadMaps for Charged {
            fn head_map(
                &mut self,
                _: &str,
            ) -> Result<
                Option<(
                    crate::capture_db::MaterializedPageMap,
                    crate::staging::HeadMapSource,
                )>,
                crate::capture_db::PageMapError,
            > {
                Ok(None)
            }
            fn record_closure(
                &mut self,
                entry_id: &str,
                items: &[StagedItem],
            ) -> Result<(), crate::staging::GenerationClosureOverCap> {
                self.0.push((entry_id.into(), items.len()));
                Ok(())
            }
        }

        let home = std::env::temp_dir().join(format!("engram-copy-counts-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(home.join("whole.db"), [7; 8192]).unwrap();
        let plan = crate::catalog::plan(
            r#"{"schema_version":1,"module_id":"m","entries":[
                {"entry_id":"m/whole","class":"portable","mechanism":"whole-db","path":"whole.db","writer_interaction":"backup-api-live"}
            ]}"#,
        )
        .unwrap();
        let copy = StagedItem {
            path: "whole.db".into(),
            mode: 0o600,
            raw_len: 0,
            digest: [0; 32],
            is_db: true,
            chunks: Vec::new(),
            closure_only: Vec::new(),
        };
        let mut charged = Charged::default();
        let journal = crate::staging::Staging {
            bmk: &[1; 32],
            chunker_bmk_epoch0: &[1; 32],
            account_id: [2; 16],
            keyset_id: [3; 16],
            key_epoch: 0,
            dir: home.join("staging"),
        }
        .capture_pass_with_faults(
            &plan,
            CaptureRoots::new(&home, None),
            &mut || [4; 16],
            None,
            crate::staging::CaptureHoldContext {
                hold: &mut crate::staging::NoCaptureHold,
                capture_id: "copy",
            },
            &mut charged,
            crate::staging::CapturePass::All,
            &mut Copy(vec![copy]),
        )
        .unwrap();
        assert_eq!(journal.entries["m/whole"].len(), 1);
        assert_eq!(charged.0, [("m/whole".to_string(), 1)]);
        std::fs::remove_dir_all(home).unwrap();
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
        assert_eq!(roots.largest_snapshot_bytes(&plan, false), 41);
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn only_unreadable_files_come_from_the_earlier_copy() {
        let item = |path: &str, mode| StagedItem {
            path: path.into(),
            mode,
            raw_len: 0,
            digest: [0; 32],
            is_db: false,
            chunks: Vec::new(),
            closure_only: Vec::new(),
        };
        let journal = |paths: &[&str], unreadable: &[&str]| Journal {
            entries: [(
                "repo/x".to_string(),
                paths.iter().map(|path| item(path, 2)).collect(),
            )]
            .into(),
            unreadable_items: [(
                "repo/x".to_string(),
                unreadable.iter().map(|path| path.to_string()).collect(),
            )]
            .into(),
            ..Default::default()
        };
        let earlier = || {
            ["a", "deleted", "locked", "sub/one", "sub/two", "subway"]
                .map(|path| item(path, 1))
                .to_vec()
        };
        let mut capture = journal(&["a", "new"], &["locked", "sub"]);
        assert_eq!(capture.keep_unreadable_items("repo/x", earlier()), 3);
        let items = capture.entries["repo/x"]
            .iter()
            .map(|item| (item.path.as_str(), item.mode))
            .collect::<Vec<_>>();
        assert_eq!(
            items,
            [
                ("a", 2),
                ("locked", 1),
                ("new", 2),
                ("sub/one", 1),
                ("sub/two", 1)
            ]
        );

        let mut clash = journal(&["Locked"], &["locked"]);
        assert_eq!(clash.keep_unreadable_items("repo/x", earlier()), 0);
        assert_eq!(clash.entries["repo/x"].len(), 1, "still restorable");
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
