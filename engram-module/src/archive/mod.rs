pub(crate) mod cleanup;
pub(crate) mod import;
pub(crate) mod ops;
pub(crate) mod tickets;

#[cfg(test)]
mod secrets_tests;

use crate::{keystore::PersistedState, state::enrollment_load_failure, EngramState};

/// Local-only enrollments have no cloud recovery copy of their backup keys.
fn backs_up_to_cloud(state: &PersistedState) -> bool {
    state.cloud_account || state.cloud_quota_bytes.is_some()
}

/// Listing, ticket issuance and restore identify the backup account even if
/// its keys cannot currently be read. A new seal must also check key readiness.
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
        .load_read_only(backs_up_to_cloud)
        .map_err(|error| enrollment_load_failure(error).1)?
    else {
        return Ok(None);
    };
    keys.require_current_bmks()
        .map_err(|(_, message)| message)?;
    Ok(Some(keys.account_id))
}
