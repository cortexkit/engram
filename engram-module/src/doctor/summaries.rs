//! Person-facing doctor text. File names, settings and measurements are evidence.

pub(super) const STORE_MISSING: &str =
    "Backup and Restore hasn't started on this computer yet, so there's nothing to check.";
pub(super) const STORE_IN_USE: &str =
    "Backup and Restore is running, so its database checks were skipped; stop it to run them.";
pub(super) const STORE_NOT_SQLITE: &str = "Backup and Restore's database can't be read, so it won't start. Your cloud backups are safe; send a doctor report so it can be recovered.";
pub(super) const STORE_CORRUPT: &str = "Backup and Restore's database failed its integrity check. Your cloud backups are safe; send a doctor report so it can be recovered.";
pub(super) const STORE_FREE_SPACE: &str =
    "Backup and Restore's database file holds a lot of unused space.";
pub(super) const STORE_COMPACT_STEP: &str =
    "Compact Backup and Restore's database to give the unused space back to the disk.";
pub(super) const PERMISSIONS_NOT_OWNER_ONLY: &str =
    "Backup and Restore's data folder or files can be read by other accounts on this computer.";
#[cfg(unix)]
pub(super) const PERMISSIONS_RESTRICT_STEP: &str =
    "Make Backup and Restore's data folder and files readable only by you.";
pub(super) const KEYS_ON_DISK: &str = "Backup keys are still in a file on disk. Start Backup and Restore while Credential Vault is running so it moves them into the vault.";
pub(super) const UNENROLL_UNFINISHED: &str = "Removing this computer from backups didn't finish. In Alfonso Desktop, open Backup & Restore and remove this computer again.";
pub(super) const SETTINGS_INVALID: &str = "Backup and Restore's settings can't be used by this build. Open Settings in Alfonso Desktop, choose Backup and Restore, and correct the value shown.";
pub(super) const CATALOG_REJECTED: &str = "A module's backup description is refused, so its data isn't backed up. Send a doctor report for the module named here.";
pub(super) const RESTORE_INTERRUPTED: &str = "An interrupted restore left files behind. Start Backup and Restore; it finishes or undoes the restore when it starts.";
pub(super) const DISK_LOW: &str = "Little space is free on the disk that holds Backup and Restore's data, so new backups can't be prepared. Free space on this disk.";
pub(super) const STORE_NEWER_THAN_PROGRAM: &str = "Backup and Restore's database was upgraded by a newer build, so this build won't start on it. Install that newer build again.";
pub(super) const STAGING_MISSING: &str =
    "A backup waiting to upload lost its files on disk. The next backup captures that data again.";

#[cfg(test)]
#[test]
fn doctor_every_summary_is_at_most_200_characters() {
    for summary in [
        STORE_MISSING,
        STORE_IN_USE,
        STORE_NOT_SQLITE,
        STORE_CORRUPT,
        STORE_FREE_SPACE,
        PERMISSIONS_NOT_OWNER_ONLY,
        KEYS_ON_DISK,
        UNENROLL_UNFINISHED,
        SETTINGS_INVALID,
        CATALOG_REJECTED,
        RESTORE_INTERRUPTED,
        DISK_LOW,
        STORE_NEWER_THAN_PROGRAM,
        STAGING_MISSING,
    ] {
        assert!(
            summary.chars().count() <= 200,
            "summary is too long: {summary}"
        );
    }
}
