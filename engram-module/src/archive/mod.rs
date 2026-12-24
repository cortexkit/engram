pub(crate) mod cleanup;
pub(crate) mod import;
pub(crate) mod ops;
pub(crate) mod tickets;

#[cfg(test)]
mod secrets_tests;

use crate::{keystore::PersistedState, state::enrollment_load_failure, EngramState};

/// The operations that begin, change or remove an archive. They wait until
/// what an interrupted one left behind is cleaned up. Listing and reading
/// finished archives goes on.
pub(crate) const WAIT_FOR_CLEANUP: [&str; 5] = [
    tickets::TICKET_OP,
    ops::DELETE_OP,
    import::BEGIN_OP,
    import::APPEND_OP,
    import::COMMIT_OP,
];

pub(crate) fn require_cleanup(state: &EngramState, method: &str) -> Result<(), (String, String)> {
    use crate::hub_cut_jobs::archive::{cleanup_pending, CLEANUP_SENTENCE};
    if WAIT_FOR_CLEANUP.contains(&method) && cleanup_pending(state) {
        return Err(("unavailable".into(), CLEANUP_SENTENCE.into()));
    }
    Ok(())
}

/// Local-only enrollments have no cloud recovery copy of their backup keys.
fn backs_up_to_cloud(state: &PersistedState) -> bool {
    state.cloud_account || state.cloud_quota_bytes.is_some()
}

/// Whether a new archive is protected by the backup account's keys instead of a
/// password. A purge removed the cloud's recovery copy of those keys, so a file
/// protected by them would be lost once this computer leaves the account.
fn seals_with_account_keys(state: &PersistedState) -> bool {
    backs_up_to_cloud(state) && !state.cloud_purged
}

/// The same question while the keys may be unreadable: `archive.list` and
/// `archive.ticket` answer it without them.
pub(crate) fn new_archives_use_account_keys(state: &EngramState) -> Result<bool, String> {
    Ok(state
        .reporting_enrollment(false)?
        .is_some_and(|enrollment| seals_with_account_keys(&enrollment.state)))
}

/// Listing and restore identify the backup account even if its keys cannot
/// currently be read, and also after a purge: the keys still open the files
/// they protect. A new seal must also check key readiness.
pub(crate) fn cloud_backup_account(state: &EngramState) -> Result<Option<[u8; 16]>, String> {
    Ok(state
        .reporting_enrollment(false)?
        .filter(|enrollment| backs_up_to_cloud(&enrollment.state))
        .map(|enrollment| enrollment.state.account_id))
}

pub(crate) fn archive_seal_account(state: &EngramState) -> Result<Option<[u8; 16]>, String> {
    let Some(keystore) = &state.keystore else {
        return Ok(None);
    };
    let Some(keys) = keystore
        .load_read_only(seals_with_account_keys)
        .map_err(|error| enrollment_load_failure(error).1)?
    else {
        return Ok(None);
    };
    keys.require_current_bmks()
        .map_err(|(_, message)| message)?;
    Ok(Some(keys.account_id))
}
