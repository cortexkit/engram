/// The capture code path that emitted a skip persisted with the generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GenerationCaptureSkipCause {
    EntorhinalUnavailable,
    EntorhinalRefused,
    EntorhinalMalformed,
    RepoRootMissing,
    RepoRootUnreadable,
    RepoPathMissing,
    RepoInvalidInclude,
    RepoUntrackedInclude,
    ManifestUploadLimit,
    RepoOverBackupLimit,
    ExcludedRootSymlink,
    ExcludedPathAbsent,
    NonPortablePathPruned,
    NonRegularFilesystemEntry,
    UnrepresentableItemPath,
    UnimplementedMechanism,
    WorkspaceLinkedWorktree,
    WorkspaceNotGitCheckout,
    WorkspaceSymlink,
    WorkspaceUnavailable,
    WorkspaceUnreadable,
    WorkspaceInvalidName,
    WorkspaceRootKindChanged,
    FiletreeOpenRefused,
    PlainFileOverLimit,
    /// The entry's module descriptor was rejected, so the module was not
    /// captured; the skip row names the module and the entries carried forward
    /// unchanged from an earlier generation in its place.
    DescriptorRejected,
    /// A portable entry's declared source did not exist at capture time. The
    /// entry was not captured; the row says whether its last good copy from
    /// an earlier generation was carried forward in its place.
    PortableSourceAbsent,
    /// No CortexKit settings folder was available on this computer.
    SettingsSourceAbsent,
    /// A PageDb entry's `exclude_tables` could not be emptied in the captured
    /// snapshot (for example, a kept table has a foreign key into an excluded
    /// one). The entry was not captured; the row names the refusal and says
    /// whether its last good copy was carried forward in its place.
    PageDbExclusionRefused,
    /// A module's data was there but could not be read (switched off with its
    /// database closed, damaged, or not readable by this account). Only this
    /// entry was left out; the row says whether its last good copy was carried
    /// forward in its place.
    PortableSourceUnreadable,
    /// The module was left unread because its restore or undo is unfinished.
    RestoreUnfinished,
    /// Files in the settings folder or a project that could not be read. The
    /// rest of the folder was backed up; the row names the files.
    FileUnreadable,
    /// Git can't be started on this computer, so it is unknown whether the
    /// project's list belongs to its checkout. The project was left out.
    GitUnavailable,
    /// Git refused to work in the project's folder, for example because
    /// another user owns it. The project was left out.
    RepoGitRefused,
    /// Files in a folder that people fill whose names a computer that ignores
    /// case can't tell from those of other files there. The rest of the folder
    /// was backed up; the row names the files.
    NamePairLeftOut,
    /// Files in a folder that people fill that did not fit under the object
    /// limit. The rest of the folder was backed up; the row names the files.
    FilesOverBackupLimit,
    /// Nothing new of a folder that people fill fitted under the object limit.
    /// The row says whether its last good copy was carried forward.
    FolderOverBackupLimit,
    /// Files that didn't fit on this computer's disk while staging a backup.
    FilesOverDiskSpace,
    /// The disk didn't have room to stage anything new from the folder.
    FolderOverDiskSpace,
    /// A cause written by a newer build. Skips are stored inside each
    /// generation row, so without this an older build (after a rollback)
    /// would fail to read the whole generation over one unknown word.
    #[serde(other)]
    Unrecognized,
}

impl GenerationCaptureSkipCause {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EntorhinalUnavailable => "entorhinal_unavailable",
            Self::EntorhinalRefused => "entorhinal_refused",
            Self::EntorhinalMalformed => "entorhinal_malformed",
            Self::RepoRootMissing => "repo_root_missing",
            Self::RepoRootUnreadable => "repo_root_unreadable",
            Self::RepoPathMissing => "repo_path_missing",
            Self::RepoInvalidInclude => "repo_invalid_include",
            Self::RepoUntrackedInclude => "repo_untracked_include",
            Self::ManifestUploadLimit => "manifest_upload_limit",
            Self::RepoOverBackupLimit => "repo_over_backup_limit",
            Self::ExcludedRootSymlink => "excluded_root_symlink",
            Self::ExcludedPathAbsent => "excluded_path_absent",
            Self::NonPortablePathPruned => "non_portable_path_pruned",
            Self::NonRegularFilesystemEntry => "non_regular_filesystem_entry",
            Self::UnrepresentableItemPath => "unrepresentable_item_path",
            Self::UnimplementedMechanism => "unimplemented_mechanism",
            Self::WorkspaceLinkedWorktree => "workspace_linked_worktree",
            Self::WorkspaceNotGitCheckout => "workspace_not_git_checkout",
            Self::WorkspaceSymlink => "workspace_symlink",
            Self::WorkspaceUnavailable => "workspace_unavailable",
            Self::WorkspaceUnreadable => "workspace_unreadable",
            Self::WorkspaceInvalidName => "workspace_invalid_name",
            Self::WorkspaceRootKindChanged => "workspace_root_kind_changed",
            Self::FiletreeOpenRefused => "filetree_open_refused",
            Self::PlainFileOverLimit => "plain_file_over_limit",
            Self::DescriptorRejected => "descriptor_rejected",
            Self::PortableSourceAbsent => "portable_source_absent",
            Self::SettingsSourceAbsent => "settings_source_absent",
            Self::PageDbExclusionRefused => "page_db_exclusion_refused",
            Self::PortableSourceUnreadable => "portable_source_unreadable",
            Self::RestoreUnfinished => "restore_unfinished",
            Self::FileUnreadable => "file_unreadable",
            Self::GitUnavailable => "git_unavailable",
            Self::RepoGitRefused => "repo_git_refused",
            Self::NamePairLeftOut => "name_pair_left_out",
            Self::FilesOverBackupLimit => "files_over_backup_limit",
            Self::FolderOverBackupLimit => "folder_over_backup_limit",
            Self::FilesOverDiskSpace => "files_over_disk_space",
            Self::FolderOverDiskSpace => "folder_over_disk_space",
            Self::Unrecognized => "unrecognized",
        }
    }
}

/// One omission attributed to a declared entry while capturing a generation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GenerationCaptureSkip {
    pub entry_id: String,
    pub cause: GenerationCaptureSkipCause,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_limit: Option<RepoBackupLimitSkip>,
}

/// Object-cap measurements for a repo path omitted from a capture.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoBackupLimitSkip {
    pub checkout_path: String,
    pub included_path: String,
    pub projected_objects: u64,
    pub limit: u64,
    pub carried: bool,
    /// What was known about earlier backups of this path when it was left out.
    /// `None` in rows of builds that didn't record it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earlier_copy: Option<EarlierCopy>,
}

/// Whether an uploaded backup still has a path that was left out of a later one.
///
/// Each capture hands this on, so that the answer never needs a search through
/// all backups that were made since.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum EarlierCopy {
    /// No backup is known to have it, or the last one that does may go soon.
    NoneKnown,
    InBackup {
        /// The newest uploaded backup that has it.
        generation: u64,
        /// Numbers start over after all backups were deleted. This tells whether
        /// the number still means the same backup.
        manifest_object_id: [u8; 16],
        /// When its content was read, in Unix milliseconds. That backup may have
        /// taken it over from an even earlier one.
        read_at_ms: u64,
    },
}
