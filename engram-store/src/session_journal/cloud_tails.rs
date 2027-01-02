use super::*;
use engram_core::cloud::v3::{journal_wire::TailView, session::Head};

pub(crate) const CLOUD_TAILS_MIGRATION: Migration = Migration {
    version: 100,
    statements: r#"
        CREATE TABLE session_cloud_tails (
            session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
            object_id BLOB NOT NULL CHECK(length(object_id)=16),
            copy_id BLOB CHECK(length(copy_id)=16),
            base_head BLOB NOT NULL,
            last_seq INTEGER NOT NULL CHECK(last_seq>0),
            stream_ends BLOB NOT NULL,
            checked_instance BLOB CHECK(length(checked_instance)=16),
            PRIMARY KEY(session_ref,object_id)
        ) STRICT;
    "#,
};

#[derive(Debug)]
pub struct SessionCloudTail {
    pub object_id: [u8; 16],
    pub copy_id: Option<[u8; 16]>,
    pub base_head: Head,
    pub last_seq: u64,
    pub stream_ends: BTreeMap<String, u64>,
}

impl EngramStore {
    /// Record lease loss established by a verified cloud read (expired or held
    /// by another device), and downgrade the matching lease row to local-only
    /// in one transaction. A newer renewal or acquisition must remain unchanged.
    pub fn record_cut_lease_loss(
        &self,
        expected: &LeaseRow,
        term: u64,
        token_hash: [u8; 32],
        foreign: bool,
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(expected.session_ref), |conn| {
            let changed = conn.execute(
                "UPDATE lease_state SET state='local_only',classification_term=?2,classification_token_hash=?3,
                 classification_cloud_durable=NULL,acquire_id=NULL,renewal_deadline_unix_ms=NULL,loss_cause=?4,forced=0
                 WHERE session_ref=?1 AND state=?5 AND classification_term IS ?6 AND acquire_id IS ?7
                 AND renewal_deadline_unix_ms IS ?8 AND last_token_hash IS ?9 AND pub_ok=?10",
                params![expected.session_ref, sql_u64(term)?, token_hash,
                    if foreign { "foreign_holder" } else { "expired" }, expected.state.as_str(),
                    expected.classification_term.map(sql_u64).transpose()?, expected.acquire_id,
                    expected.renewal_deadline_unix_ms.map(sql_u64).transpose()?, expected.last_token_hash,
                    expected.pub_ok.as_str()],
            )? == 1;
            if changed && foreign {
                conn.execute("DELETE FROM session_cloud_tails WHERE session_ref=?1", [expected.session_ref])?;
            }
            Ok(changed)
        })
    }

    pub fn put_lease_loss_cause(
        &self,
        session: [u8; 16],
        cause: Option<LeaseLossCause>,
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            conn.execute(
                "UPDATE lease_state SET loss_cause=?2 WHERE session_ref=?1",
                params![session, cause.map(LeaseLossCause::as_str)],
            )?;
            if cause == Some(LeaseLossCause::ForeignHolder) {
                conn.execute(
                    "DELETE FROM session_cloud_tails WHERE session_ref=?1",
                    [session],
                )?;
            }
            Ok(())
        })
    }

    /// Keep the previous confirmed note while the candidate is in flight. An
    /// ordinary save can remove either by sequence without waiting for append.
    pub fn stage_session_cloud_tail(
        &self,
        session: [u8; 16],
        generation: SessionHistoryGeneration,
        term: u64,
        tail: &SessionCloudTail,
    ) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| {
            session_history::check_live_generation(conn, session, Some(generation))?;
            hub_cuts::old_container::check_cloud_writer(conn, session)?;
            hub_cuts::check_hub_writer(conn, session)?;
            let active: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM lease_state WHERE session_ref=?1 AND state='active'
                 AND classification_term=?2 AND loss_cause IS NOT 'foreign_holder')
                 AND NOT EXISTS(SELECT 1 FROM session_container_replacements WHERE session_ref=?1)",
                params![session, sql_u64(term)?], |row| row.get(0),
            )?;
            if !active || retention::session_has_unconfirmed_trim(conn, session)? {
                return Err(store_conflict("journal binding changed"));
            }
            for stream in tail.stream_ends.keys() {
                if hub_cuts::floor_is_local_only(conn, session, stream)? {
                    return Err(store_conflict("journal stream was discarded"));
                }
            }
            let current: Option<(u64, Vec<u8>)> = conn.query_row(
                "SELECT token_seq,token_object_id FROM session_protected_unions WHERE session_ref=?1",
                [session], |row| Ok((row.get::<_, i64>(0)? as u64, row.get(1)?)),
            ).optional()?;
            match (current, tail.base_head.token_object_id) {
                (None, None) if tail.base_head.seq == 0 => {},
                (Some((seq, token)), Some(id)) if seq == tail.base_head.seq && token == id.0 => {},
                _ => return Err(store_conflict("journal base changed")),
            }
            let head = serde_json::to_vec(&tail.base_head).map_err(|e| index_error(&e.to_string()))?;
            let ends =
                serde_json::to_vec(&tail.stream_ends).map_err(|e| index_error(&e.to_string()))?;
            conn.execute(
                "INSERT INTO session_cloud_tails(session_ref,object_id,copy_id,base_head,last_seq,stream_ends)
                 VALUES(?1,?2,?3,?4,?5,?6)",
                params![session, tail.object_id, tail.copy_id, head, sql_u64(tail.last_seq)?, ends],
            )?;
            Ok(())
        })
    }

    pub fn own_session_cloud_tail(
        &self,
        session: [u8; 16],
        tail: TailView,
    ) -> Result<Option<SessionCloudTail>, EngramStoreError> {
        let Some(object) = tail.object_id() else {
            return Ok(None);
        };
        self.with_visible_hub_history(session, |conn| {
            conn.query_row(
                "SELECT base_head,stream_ends FROM session_cloud_tails
                 WHERE session_ref=?1 AND object_id=?2 AND copy_id IS ?3 AND last_seq=?4",
                params![
                    session,
                    object,
                    tail.copy_id.map(|copy| copy.0),
                    sql_u64(tail.last_seq)?
                ],
                |row| {
                    let head: Vec<u8> = row.get(0)?;
                    let ends: Vec<u8> = row.get(1)?;
                    Ok(SessionCloudTail {
                        object_id: object,
                        copy_id: tail.copy_id.map(|copy| copy.0),
                        base_head: serde_json::from_slice(&head)
                            .map_err(|e| index_error(&e.to_string()))?,
                        last_seq: tail.last_seq,
                        stream_ends: serde_json::from_slice(&ends)
                            .map_err(|e| index_error(&e.to_string()))?,
                    })
                },
            )
            .optional()
        })
    }

    /// A WAL watermark can include pruned or repaired sequence numbers. Check
    /// the bounded range the journal itself covers, without reading payloads.
    pub fn holds_session_cloud_tail(
        &self,
        session: [u8; 16],
        saved_through: u64,
        last_seq: u64,
    ) -> Result<bool, EngramStoreError> {
        self.with_visible_hub_history(session, |conn| {
            let history = session_history::resolve_history(
                conn,
                session_history::HistoryScope::Live(session),
            )?;
            let count: u64 = conn.query_row(
                &format!(
                    "SELECT count(*) FROM {} WHERE session_ref=?1 AND seq>?2 AND seq<=?3",
                    history.records
                ),
                params![session, sql_u64(saved_through)?, sql_u64(last_seq)?],
                |row| get_unsigned(row, 0),
            )?;
            Ok(count == last_seq.saturating_sub(saved_through))
        })
    }

    /// After an accepted append the request's exact object is enough. After
    /// startup, call only after comparing the note's object, copy and sequence
    /// to the current cloud row. Never insert here: deletion and a covering
    /// save can run while the request is in flight.
    pub fn confirm_session_cloud_tail(
        &self,
        session: [u8; 16],
        object: [u8; 16],
        instance: [u8; 16],
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            let confirmed = conn.execute(
                "UPDATE session_cloud_tails SET checked_instance=?3 WHERE session_ref=?1 AND object_id=?2",
                params![session, object, instance],
            )? == 1;
            if confirmed {
                conn.execute(
                    "DELETE FROM session_cloud_tails WHERE session_ref=?1 AND object_id<>?2",
                    params![session, object],
                )?;
            }
            Ok(confirmed)
        })
    }

    pub fn forget_session_cloud_tails(
        &self,
        session: [u8; 16],
        except: Option<[u8; 16]>,
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            conn.execute(
                "DELETE FROM session_cloud_tails WHERE session_ref=?1 AND object_id IS NOT ?2",
                params![session, except],
            )?;
            Ok(())
        })
    }

    pub fn clear_session_cloud_tail_covered(
        &self,
        session: [u8; 16],
        through: u64,
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            conn.execute(
                "DELETE FROM session_cloud_tails WHERE session_ref=?1 AND last_seq<=?2",
                params![session, sql_u64(through)?],
            )?;
            Ok(())
        })
    }

    pub fn confirmed_session_cloud_tail_seq(
        &self,
        session: [u8; 16],
        instance: [u8; 16],
    ) -> Result<u64, EngramStoreError> {
        self.with_visible_hub_history(session, |conn| {
            Ok(confirmed(conn, session, instance)?.map_or(0, |(seq, _)| seq))
        })
    }
}

pub(crate) fn confirmed(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    instance: [u8; 16],
) -> rusqlite::Result<Option<(u64, Vec<u8>)>> {
    conn.query_row(
        "SELECT last_seq,stream_ends FROM session_cloud_tails
         WHERE session_ref=?1 AND checked_instance=?2 ORDER BY last_seq DESC LIMIT 1",
        params![session, instance],
        |row| Ok((row.get::<_, i64>(0)? as u64, row.get(1)?)),
    )
    .optional()
}
