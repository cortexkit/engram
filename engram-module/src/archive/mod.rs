pub(crate) mod cleanup;
pub(crate) mod import;
pub(crate) mod ops;
pub(crate) mod tickets;

#[cfg(test)]
mod secrets_tests;

use crate::EngramState;

/// Local-only enrollments have no cloud recovery copy of their backup keys.
pub(crate) fn cloud_backup_account(state: &EngramState) -> Result<Option<[u8; 16]>, String> {
    Ok(state
        .reporting_enrollment(false)?
        .filter(|enrollment| {
            enrollment.state.cloud_account || enrollment.state.cloud_quota_bytes.is_some()
        })
        .map(|enrollment| enrollment.state.account_id))
}
