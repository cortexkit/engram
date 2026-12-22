//! Persisted v3 task codes shared by the executors and the SQL alarm query.
//! Keep this module independent of Worker runtime code: host SQL tests mount
//! `rows_sql` directly, without the rest of the v3 modules.

pub(crate) const RETENTION: i64 = 100;
pub(crate) const PUBLISH_EXPIRY: i64 = 101;
pub(crate) const RESOLUTION: i64 = 102;
pub(crate) const PIN_SWEEP: i64 = 103;
pub(crate) const SWEEP: i64 = 110;
pub(crate) const SESSION_BATCH_EXPIRY: i64 = 120;
pub(crate) const SESSION_INDEX_EXPIRY: i64 = 121;
/// Reserved legacy task code reused by the one-time retired-table cleanup.
pub(crate) const RETIRED_STREAM_CLEANUP: i64 = 99;
/// Late-upload drain after a backup wipe; see `v3::wipe::drain`.
pub(crate) const BACKUP_WIPE_DRAIN: i64 = 130;
/// Confirm an expired credit grace period before starting a backup wipe.
pub(crate) const CREDIT_EXPIRY: i64 = 131;
/// Retry an outstanding account-service notification for the first backup.
pub(crate) const BACKUP_STARTED: i64 = 132;
/// One-time cleanup of the former identity log, records and claims.
pub(crate) const RETIRED_AGENT_SYNC_CLEANUP: i64 = 98;
