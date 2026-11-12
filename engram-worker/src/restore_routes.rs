use super::rows_sql::RowsError;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub(crate) enum RestoreRequest {
    #[serde(rename = "pin_set")]
    Set {
        pin_id: [u8; 16],
        device: [u8; 16],
        rank: u64,
        expires_at: u64,
    },
    #[serde(rename = "pin_renew")]
    Renew { pin_id: [u8; 16], expires_at: u64 },
    #[serde(rename = "pin_release")]
    Release { pin_id: [u8; 16] },
}

pub(crate) const MAX_PIN_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;
pub(crate) const MAX_ACCOUNT_PINS: u64 = 64;

pub(crate) fn pin_deadline(now: u64, expires_at: u64) -> std::result::Result<(), RowsError> {
    crate::bounded_sql_integer(expires_at).map_err(|code| RowsError::InvalidInput(code.into()))?;
    if expires_at <= now {
        return Err(RowsError::InvalidInput("pin_expired".into()));
    }
    if expires_at - now > MAX_PIN_LIFETIME_MS {
        return Err(RowsError::InvalidInput("pin_deadline_too_far".into()));
    }
    Ok(())
}
