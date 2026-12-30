use super::*;

impl EngramStore {
    /// Record small progress rows, creating shared recovery metadata in the
    /// same transaction as the first state. Old runs retain their per-row
    /// format so recovery never mixes two sources of recovery authority.
    /// The encoder runs only when metadata actually needs to be written.
    pub fn record_restore_progress(
        &self,
        restore_id: [u8; 16],
        entry_id: &str,
        state: &str,
        encode_detail: impl FnOnce() -> Result<Vec<u8>, serde_json::Error>,
    ) -> Result<(), EngramStoreError> {
        self.record_restore_progress_detail(restore_id, entry_id, state, None, None, encode_detail)
    }

    /// Commit an entry and remember whose backup supplied the module's data.
    pub fn record_committed_restore_entry(
        &self,
        restore_id: [u8; 16],
        entry_id: &str,
        module_id: &str,
        author: [u8; 16],
        encode_detail: impl FnOnce() -> Result<Vec<u8>, serde_json::Error>,
    ) -> Result<(), EngramStoreError> {
        self.record_restore_progress_detail(
            restore_id,
            entry_id,
            "committed",
            None,
            Some((module_id, author)),
            encode_detail,
        )
    }

    /// Persist newly verified preparation evidence with the state it certifies.
    /// Shared recovery metadata stays write-once. Per-entry evidence lives in
    /// the progress row so preparing many entries does not rewrite a growing run.
    pub fn record_restore_preparation(
        &self,
        restore_id: [u8; 16],
        entry_id: &str,
        state: &str,
        preparation: &[u8],
        encode_detail: impl FnOnce() -> Result<Vec<u8>, serde_json::Error>,
    ) -> Result<(), EngramStoreError> {
        self.record_restore_progress_detail(
            restore_id,
            entry_id,
            state,
            Some(preparation),
            None,
            encode_detail,
        )
    }

    fn record_restore_progress_detail(
        &self,
        restore_id: [u8; 16],
        entry_id: &str,
        state: &str,
        preparation: Option<&[u8]>,
        restored_author: Option<(&str, [u8; 16])>,
        encode_detail: impl FnOnce() -> Result<Vec<u8>, serde_json::Error>,
    ) -> Result<(), EngramStoreError> {
        self.with_restore_location_change(restore_id, |conn| {
            let shared: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM restore_run_details WHERE restore_id=?1)",
                params![restore_id],
                |row| row.get(0),
            )?;
            let mut legacy_detail = None;
            if !shared {
                let legacy: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM restore_journal WHERE restore_id=?1)",
                    params![restore_id],
                    |row| row.get(0),
                )?;
                if legacy && preparation.is_some() {
                    return Err(store_conflict(
                        "prepare a new restore run rather than rewriting legacy recovery metadata",
                    ));
                }
                let detail = encode_detail()
                    .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
                if legacy {
                    legacy_detail = Some(detail);
                } else {
                    conn.execute(
                        "INSERT INTO restore_run_details(restore_id,detail_blob) VALUES(?1,?2)",
                        params![restore_id, detail],
                    )?;
                }
            }
            conn.execute(
                "INSERT INTO restore_journal(restore_id,entry_id,state,detail_blob,updated_at)
                 VALUES(?1,?2,?3,?4,unixepoch())
                 ON CONFLICT(restore_id,entry_id) DO UPDATE SET
                   state=excluded.state,
                   detail_blob=COALESCE(excluded.detail_blob,restore_journal.detail_blob),
                   updated_at=excluded.updated_at",
                params![
                    restore_id,
                    entry_id,
                    state,
                    preparation.or(legacy_detail.as_deref())
                ],
            )?;
            if let Some((module_id, author)) = restored_author {
                restored_authors::insert_restored_author(conn, module_id, author)?;
            }
            Ok(())
        })
    }
}
