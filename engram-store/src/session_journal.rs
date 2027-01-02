use super::*;

pub(crate) mod cloud_tails;
pub use cloud_tails::SessionCloudTail;
pub(super) use cloud_tails::CLOUD_TAILS_MIGRATION;

pub(super) const MIGRATION: Migration = Migration {
    version: 99,
    statements: r#"
        CREATE TABLE session_journal_observations (
            session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
            object_id BLOB NOT NULL CHECK(length(object_id)=16),
            first_missing_ms INTEGER CHECK(first_missing_ms>=0),
            pending_loss BLOB
        ) STRICT;
        CREATE TABLE session_journal_losses (
            session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
            object_id BLOB NOT NULL CHECK(length(object_id)=16),
            loss BLOB NOT NULL,
            PRIMARY KEY(session_ref,object_id)
        ) STRICT;
    "#,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalLossReason {
    Missing,
    Unauthenticated,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct JournalLoss {
    pub copy_id: Option<[u8; 16]>,
    pub object_id: [u8; 16],
    pub head_hash: Option<[u8; 32]>,
    pub first_seq: u64,
    pub last_seq: u64,
    pub reason: JournalLossReason,
    pub time_ms: u64,
}

impl EngramStore {
    pub fn put_durable_watermark(
        &self,
        session_ref: [u8; 16],
        watermark: u64,
    ) -> Result<(), EngramStoreError> {
        self.require_session_scope(session_ref)?;
        self.with_conn_fenced(|conn| advance_durable_watermark(conn, session_ref, watermark))?;
        Ok(())
    }

    pub fn first_missing_journal_observation(
        &self,
        session: [u8; 16],
        object: [u8; 16],
        now_ms: u64,
    ) -> Result<u64, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            conn.query_row(
                "INSERT INTO session_journal_observations(session_ref,object_id,first_missing_ms)
                 VALUES(?1,?2,?3)
                 ON CONFLICT(session_ref) DO UPDATE SET
                   first_missing_ms=CASE WHEN object_id=excluded.object_id
                     THEN COALESCE(first_missing_ms,excluded.first_missing_ms) ELSE excluded.first_missing_ms END,
                   pending_loss=CASE WHEN object_id=excluded.object_id THEN pending_loss END,
                   object_id=excluded.object_id
                 RETURNING first_missing_ms",
                params![session, object, sql_u64(now_ms)?],
                |row| get_unsigned(row, 0),
            )
        })
    }

    pub fn clear_journal_observation(
        &self,
        session: [u8; 16],
        keep_object: Option<[u8; 16]>,
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            conn.execute(
                "DELETE FROM session_journal_observations WHERE session_ref=?1 AND object_id IS NOT ?2",
                params![session, keep_object],
            )?;
            Ok(())
        })
    }

    pub fn stage_journal_loss(
        &self,
        session: [u8; 16],
        loss: &JournalLoss,
    ) -> Result<(), EngramStoreError> {
        if loss.first_seq == 0 || loss.first_seq > loss.last_seq {
            return Err(EngramStoreError::InvalidData(
                "invalid journal loss range".into(),
            ));
        }
        self.with_session_change(Some(session), |conn| {
            let payload = serde_json::to_vec(loss).map_err(|error| index_error(&error.to_string()))?;
            conn.execute(
                "INSERT INTO session_journal_observations(session_ref,object_id,pending_loss)
                 VALUES(?1,?2,?3) ON CONFLICT(session_ref) DO UPDATE SET
                   first_missing_ms=CASE WHEN object_id=excluded.object_id THEN first_missing_ms END,
                   object_id=excluded.object_id,pending_loss=excluded.pending_loss",
                params![session, loss.object_id, payload],
            )?;
            Ok(())
        })
    }

    pub fn pending_journal_loss(
        &self,
        session: [u8; 16],
    ) -> Result<Option<JournalLoss>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner.with_conn_snapshot(|conn| {
            conn.query_row(
                "SELECT pending_loss FROM session_journal_observations WHERE session_ref=?1 AND pending_loss IS NOT NULL",
                [session], journal_loss,
            ).optional()
        }).map_err(Into::into)
    }

    pub fn confirm_journal_loss(
        &self,
        session: [u8; 16],
        object: [u8; 16],
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            let changed = conn.execute(
                "INSERT OR IGNORE INTO session_journal_losses(session_ref,object_id,loss)
                 SELECT session_ref,object_id,pending_loss FROM session_journal_observations
                 WHERE session_ref=?1 AND object_id=?2 AND pending_loss IS NOT NULL",
                params![session, object],
            )?;
            conn.execute(
                "DELETE FROM session_journal_observations WHERE session_ref=?1 AND object_id=?2",
                params![session, object],
            )?;
            Ok(changed != 0)
        })
    }

    pub fn session_journal_losses(
        &self,
        session: [u8; 16],
    ) -> Result<Vec<JournalLoss>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner.with_conn_snapshot(|conn| {
            let mut query = conn.prepare("SELECT loss FROM session_journal_losses WHERE session_ref=?1 ORDER BY object_id")?;
            let rows = query.query_map([session], journal_loss)?;
            rows.collect()
        }).map_err(Into::into)
    }
}

pub(super) fn advance_durable_watermark(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    seq: u64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO session_watermarks(session_ref,durable_watermark,updated_at) VALUES(?1,?2,unixepoch())
         ON CONFLICT(session_ref) DO UPDATE SET durable_watermark=MAX(durable_watermark,excluded.durable_watermark),updated_at=excluded.updated_at",
        params![session, sql_u64(seq)?],
    )?;
    Ok(())
}

fn journal_loss(row: &rusqlite::Row<'_>) -> rusqlite::Result<JournalLoss> {
    let payload: Vec<u8> = row.get(0)?;
    serde_json::from_slice(&payload).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Blob, Box::new(error))
    })
}
