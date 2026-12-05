use super::{cut_fence, get_unsigned, EngramStore, EngramStoreError};
use rusqlite::OptionalExtension;

pub struct SessionWatchFence {
    pub handed_off: bool,
    pub inactive_lease: Option<(u64, Vec<u8>)>,
}

impl EngramStore {
    /// Read the move fence, the inactive lease's term and its fold journal
    /// from one snapshot. A rebind changes both the lease and the journal.
    pub fn session_watch_fence(
        &self,
        session_ref: [u8; 16],
        cloud_backup: bool,
        after_lease_read: impl FnOnce(),
    ) -> Result<SessionWatchFence, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                let handed_off = cut_fence(&tx, session_ref)?.is_some_and(|(_, moved)| moved);
                let inactive_lease = if cloud_backup {
                    let term = tx
                        .query_row(
                            "SELECT classification_term FROM lease_state
                     WHERE session_ref=?1 AND state='inactive' AND classification_term IS NOT NULL",
                            [session_ref],
                            |row| get_unsigned(row, 0),
                        )
                        .optional()?;
                    after_lease_read();
                    term.map(|term| {
                        let journal = tx.query_row(
                        "SELECT fold_recovery_journal FROM writer_fold_state WHERE session_ref=?1",
                        [session_ref],
                        |row| row.get::<_, Vec<u8>>(0),
                    ).optional()?.unwrap_or_default();
                        Ok::<_, rusqlite::Error>((term, journal))
                    })
                    .transpose()?
                } else {
                    None
                };
                tx.commit()?;
                Ok(SessionWatchFence {
                    handed_off,
                    inactive_lease,
                })
            })
            .map_err(Into::into)
    }

    /// Whether this device has lease, record, stream-offset, or root/fold state
    /// for a session. Pruned WAL payloads alone do not make a session unknown.
    pub fn session_has_local_state(&self, session_ref: [u8; 16]) -> Result<bool, EngramStoreError> {
        self.with_visible_hub_history(session_ref, |conn| {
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
    }
}
