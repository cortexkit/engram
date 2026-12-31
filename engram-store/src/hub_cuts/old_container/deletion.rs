use super::*;

/// A pending deletion, bound to the exact discard, cut and enrollment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OldContainerDeletion {
    pub session: [u8; 16],
    pub number: i64,
    pub saved_head: Option<[u8; 16]>,
    cut: [u8; 16],
    account: [u8; 16],
    enrollment: i64,
}

pub(super) fn has_live_records(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session: [u8; 16],
) -> rusqlite::Result<bool> {
    let index = history.index.indexed(" i");
    let floors = history.floors;
    if conn.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM {index} LEFT JOIN {floors} f
                 ON f.session_ref=i.session_ref AND f.stream=i.stream
                 WHERE i.session_ref=?1 AND i.end_offset>COALESCE(f.floor,0))"
        ),
        [session],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(true);
    }

    // Discard hides bytes before the pruner deletes them. A frame without an
    // index row can also still be live; check its boundary against the floor.
    let mut statement = conn.prepare(&format!(
        "SELECT w.bytes FROM {wal} w WHERE w.session_ref=?1 AND NOT EXISTS (
           SELECT 1 FROM {index} WHERE i.session_ref=w.session_ref AND i.seq=w.seq)",
        wal = history.records,
    ))?;
    let mut pending = statement.query([session])?;
    let mut stream_floors = BTreeMap::new();
    while let Some(row) = pending.next()? {
        let bytes = row
            .get_ref(0)?
            .as_blob()
            .map_err(|_| index_error("invalid WAL bytes"))?;
        let Ok(frame) = engram_core::session_index::parse_record_frame(bytes) else {
            // An unframed or malformed row cannot be proved to be discarded.
            return Ok(true);
        };
        let floor = match stream_floors.get(frame.stream) {
            Some(floor) => *floor,
            None => {
                let floor = retention::floor_state_in(conn, history, session, frame.stream)?
                    .map_or(0, |(floor, _, _)| floor);
                stream_floors.insert(frame.stream.to_owned(), floor);
                floor
            }
        };
        if frame.offset.saturating_add(frame.payload.len() as u64) > floor {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn note_if_empty(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session: [u8; 16],
    enrolled_account: Option<[u8; 16]>,
    handed_off: bool,
) -> rusqlite::Result<()> {
    if has_live_records(conn, history, session)? {
        return Ok(());
    }
    crate::container_replacement::archive_restore::consume(conn, session)?;
    held::retire(conn, session, None)?;
    // Discard can retire bytes from a closed local copy, but the computer
    // that received the chat decides what to do with its backup.
    if handed_off || hub_writer_refusal(conn, session)?.is_some() {
        return Ok(());
    }
    let account: Option<Vec<u8>> = conn
        .query_row(
            "SELECT COALESCE(saved_head_account,?2) FROM session_container_records
         WHERE session_ref=?1 AND deletion_note_number IS NULL",
            params![session, enrolled_account],
            |r| r.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()?
        .flatten();
    if let Some(account) = account {
        conn.execute(
            "INSERT INTO session_container_deletion_numbers DEFAULT VALUES",
            [],
        )?;
        let number = conn.last_insert_rowid();
        conn.execute(
            "UPDATE session_container_records SET deletion_note_number=?2,deletion_note_account=?3
             WHERE session_ref=?1 AND deletion_note_number IS NULL",
            params![session, number, account],
        )?;
    }
    Ok(())
}

pub(crate) fn cancel_note(conn: &rusqlite::Connection, session: [u8; 16]) -> rusqlite::Result<()> {
    if session_history::generations_ready(conn)? {
        conn.execute(
            "UPDATE session_container_records SET deletion_note_number=NULL,deletion_note_account=NULL,
               state='not_compared' WHERE session_ref=?1 AND deletion_note_number IS NOT NULL",
            [session],
        )?;
    }
    Ok(())
}

fn eligible(conn: &rusqlite::Connection, attempt: &OldContainerDeletion) -> rusqlite::Result<bool> {
    let session = attempt.session;
    if comparison::enrollment(conn)? != attempt.enrollment
        || hub_writer_refusal(conn, session)?.is_some()
        || cut_fence(conn, session)?.is_some()
        || !retention::reserving_cuts(conn, session)?.is_empty()
    {
        return Ok(false);
    }
    let current = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_container_records WHERE session_ref=?1 AND cut_id=?2
           AND deletion_note_number=?3 AND deletion_note_account=?4
           AND (CASE WHEN saved_head_account=?4 THEN saved_head END) IS ?5)
         AND NOT EXISTS(SELECT 1 FROM backup_wipe_journal WHERE phase<>'complete')
         AND NOT EXISTS(SELECT 1 FROM pending_purge WHERE id=1 AND state='DISPATCHED')
         AND NOT EXISTS(SELECT 1 FROM cloud_state WHERE id=1 AND purged=1)
         AND NOT EXISTS(SELECT 1 FROM session_hub_handoff_progress
             WHERE session_ref=?1 AND state IN ('in_progress','failed','expiring'))",
        params![
            session,
            attempt.cut,
            attempt.number,
            attempt.account,
            attempt.saved_head
        ],
        |r| r.get::<_, bool>(0),
    )?;
    Ok(current
        && !has_live_records(
            conn,
            &resolve_history(conn, HistoryScope::Live(session))?,
            session,
        )?)
}

impl EngramStore {
    pub fn pending_old_container_deletions(
        &self,
        account: [u8; 16],
    ) -> Result<Vec<OldContainerDeletion>, EngramStoreError> {
        self.inner
            .with_conn_snapshot(|conn| {
                if !session_history::generations_ready(conn)? {
                    return Ok(Vec::new());
                }
                let enrollment = comparison::enrollment(conn)?;
                let mut query = conn.prepare(
                    "SELECT session_ref,cut_id,deletion_note_number,
                   CASE WHEN saved_head_account=?1 THEN saved_head END
                 FROM session_container_records WHERE deletion_note_account=?1",
                )?;
                let notes = query
                    .query_map([account], |r| {
                        Ok(OldContainerDeletion {
                            session: fixed_bytes(r.get(0)?, "invalid container session")?,
                            cut: fixed_bytes(r.get(1)?, "invalid container cut")?,
                            number: r.get(2)?,
                            saved_head: r
                                .get::<_, Option<Vec<u8>>>(3)?
                                .map(|head| fixed_bytes(head, "invalid saved head"))
                                .transpose()?,
                            account,
                            enrollment,
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(notes)
            })
            .map_err(Into::into)
    }

    pub fn old_container_deletion_current(
        &self,
        attempt: &OldContainerDeletion,
    ) -> Result<bool, EngramStoreError> {
        self.require_session_scope(attempt.session)?;
        self.inner
            .with_conn_snapshot(|conn| eligible(conn, attempt))
            .map_err(Into::into)
    }

    /// Only call after an authenticated removal or a status read confirming absence.
    pub fn finish_old_container_deletion(
        &self,
        attempt: &OldContainerDeletion,
    ) -> Result<bool, EngramStoreError> {
        self.with_cleanup_change(Some(attempt.session), |conn| {
            if !eligible(conn, attempt)? {
                return Ok(false);
            }
            sealed_cloud::save_fold_floor(conn, attempt.session)?;
            clear_cloud_records_of(conn, attempt.session, true)?;
            held::retire(conn, attempt.session, None)?;
            reset_gone(conn, attempt.account, Some(attempt.session))?;
            Ok(true)
        })
    }
}
