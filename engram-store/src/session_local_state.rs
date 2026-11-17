use super::{EngramStore, EngramStoreError};

impl EngramStore {
    /// Whether this device has lease, record, stream-offset, or root/fold state
    /// for a session. Pruned WAL payloads alone do not make a session unknown.
    pub fn session_has_local_state(&self, session_ref: [u8; 16]) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM lease_state WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM session_wal_records WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM session_record_index WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM session_stream_offsets WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM session_roots WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM session_protected_unions WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM session_confirmed_state WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM session_watermarks WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM writer_upload_watermarks WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM writer_fold_state WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM writer_fold_watermarks WHERE session_ref=?1)",
                    [session_ref],
                    |row| row.get(0),
                )
            })
            .map_err(Into::into)
    }
}
