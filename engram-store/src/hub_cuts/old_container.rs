use super::*;

mod comparison;
pub(crate) mod deletion;
pub use comparison::{ComparedContainerBinding, ContainerComparison, ContainerComparisonRecord};
pub use deletion::OldContainerDeletion;

pub(crate) fn reset_after_unenroll(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    if session_history::generations_ready(conn)? {
        conn.execute(
            "UPDATE session_container_records SET state='not_compared' WHERE state='set_aside'",
            [],
        )?;
    }
    Ok(())
}

pub(crate) fn reset_gone(
    conn: &rusqlite::Connection,
    account: [u8; 16],
    session: Option<[u8; 16]>,
) -> rusqlite::Result<()> {
    if session_history::generations_ready(conn)? {
        conn.execute(
            "UPDATE session_container_records SET state='not_compared',
               saved_head=CASE WHEN saved_head_account IS NOT ?1 THEN saved_head END,
               saved_head_account=CASE WHEN saved_head_account IS NOT ?1 THEN saved_head_account END,
               deletion_note_number=CASE WHEN deletion_note_account IS NOT ?1 THEN deletion_note_number END,
               deletion_note_account=CASE WHEN deletion_note_account IS NOT ?1 THEN deletion_note_account END
             WHERE (?2 IS NULL OR session_ref=?2)",
            params![account, session],
        )?;
    }
    Ok(())
}

pub(crate) fn exists(conn: &rusqlite::Connection, session: [u8; 16]) -> rusqlite::Result<bool> {
    if !session_history::generations_ready(conn)? {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_container_records WHERE session_ref=?1)",
        [session],
        |r| r.get(0),
    )
}

pub(crate) fn check_cloud_writer(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<()> {
    if exists(conn, session)? {
        return Err(store_conflict("lease_unavailable"));
    }
    Ok(())
}

pub(crate) fn put_fold_bytes(
    conn: &rusqlite::Connection,
    session_ref: [u8; 16],
    bytes: &[u8],
) -> rusqlite::Result<()> {
    check_cloud_writer(conn, session_ref)?;
    let changed = conn.execute(
        "INSERT INTO writer_fold_state(session_ref,pending_fold) VALUES(?1,?2)
         ON CONFLICT(session_ref) DO UPDATE SET
         cas_sent=CASE WHEN pending_fold IS NULL THEN 0 ELSE cas_sent END,
         pending_fold=excluded.pending_fold
         WHERE pending_fold IS NULL OR pending_fold=excluded.pending_fold",
        params![session_ref, bytes],
    )?;
    if changed != 1 {
        return Err(store_conflict("pending fold cannot be replaced"));
    }
    Ok(())
}

pub(super) fn reset(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    session: [u8; 16],
    account: Option<[u8; 16]>,
) -> rusqlite::Result<()> {
    // Use the same confirmed token as ordinary container removal. An ordinary
    // queued removal has already moved that token out of the union; replacement
    // intents carry empty floors and need not name a head we verified in full.
    conn.execute(
        "INSERT INTO session_container_records(session_ref,state,cut_id,saved_head,saved_head_account)
         SELECT ?1,'not_compared',?2,head,CASE WHEN head IS NOT NULL THEN ?3 END FROM (
           SELECT CASE WHEN ?3 IS NOT NULL THEN COALESCE(
             (SELECT token_object_id FROM session_protected_unions WHERE session_ref=?1),
             (SELECT token_object_id FROM session_container_removals WHERE session_ref=?1 AND pending=1 AND floors<>'{}')
           ) END AS head
         ) WHERE true
         ON CONFLICT(session_ref) DO UPDATE SET state='not_compared',cut_id=excluded.cut_id,
           saved_head=COALESCE(excluded.saved_head,saved_head),
           saved_head_account=COALESCE(excluded.saved_head_account,saved_head_account),
           deletion_note_number=NULL,deletion_note_account=NULL",
        params![session, cut, account],
    )?;
    conn.execute(
        "DELETE FROM session_container_removals WHERE session_ref=?1",
        [session],
    )?;
    conn.execute(
        "DELETE FROM pending_tail_claims WHERE session_ref=?1",
        [session],
    )?;
    conn.execute(
        "DELETE FROM session_cas_intents_v3 WHERE session_ref=?1",
        [session],
    )?;
    conn.execute(
        "UPDATE writer_fold_state SET pending_fold=NULL,cas_sent=0,compaction_cursor=NULL
         WHERE session_ref=?1",
        [session],
    )?;
    Ok(())
}

fn status_for_display(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    older_copy: bool,
    has_obligation: bool,
) -> rusqlite::Result<Option<bool>> {
    // Keep the isolation row for future appends, but an empty chat with no
    // note or saved head has nothing left to report in backup status.
    if has_obligation {
        return Ok(Some(older_copy));
    }
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    Ok(deletion::has_live_records(conn, &history, session)?.then_some(older_copy))
}

impl EngramStore {
    pub fn session_cloud_writer_refusal(
        &self,
        session: [u8; 16],
    ) -> Result<Option<&'static str>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| {
                if exists(conn, session)? {
                    Ok(Some("lease_unavailable"))
                } else {
                    hub_writer_refusal(conn, session)
                }
            })
            .map_err(Into::into)
    }

    pub fn session_has_old_container(&self, session: [u8; 16]) -> Result<bool, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| exists(conn, session))
            .map_err(Into::into)
    }

    pub fn session_old_container_status(
        &self,
        session: [u8; 16],
    ) -> Result<Option<bool>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| {
                if !session_history::generations_ready(conn)? {
                    return Ok(None);
                }
                conn.query_row(
                    "SELECT state='set_aside' OR deletion_note_number IS NOT NULL
                 FROM session_container_records WHERE session_ref=?1",
                    [session],
                    |r| r.get(0),
                )
                .optional()
            })
            .map_err(Into::into)
    }

    /// Isolated sessions, and whether an older copy is set aside or awaiting removal.
    pub fn session_old_container_statuses(
        &self,
    ) -> Result<BTreeMap<[u8; 16], bool>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                if !session_history::generations_ready(conn)? {
                    return Ok(BTreeMap::new());
                }
                let mut query = conn.prepare(
                    "SELECT session_ref,state='set_aside' OR deletion_note_number IS NOT NULL
                 FROM session_container_records",
                )?;
                let rows = query
                    .query_map([], |r| {
                        Ok((
                            fixed_bytes(r.get(0)?, "invalid container record session")?,
                            r.get(1)?,
                        ))
                    })?
                    .collect();
                rows
            })
            .map_err(Into::into)
    }

    /// Just the isolated status to display at the door, not write authority.
    pub fn session_old_container_status_for_display(
        &self,
        session: [u8; 16],
    ) -> Result<Option<bool>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| {
                if !session_history::generations_ready(conn)? {
                    return Ok(None);
                }
                let row = conn
                    .query_row(
                        "SELECT state='set_aside' OR deletion_note_number IS NOT NULL,
                        saved_head IS NOT NULL OR deletion_note_number IS NOT NULL
                 FROM session_container_records WHERE session_ref=?1",
                        [session],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                match row {
                    Some((older_copy, has_obligation)) => {
                        status_for_display(conn, session, older_copy, has_obligation)
                    }
                    None => Ok(None),
                }
            })
            .map_err(Into::into)
    }

    /// `None` marks an isolated chat that should not be listed, even if an old
    /// lease row still exists. Scheduling uses the unfiltered records.
    pub fn session_old_container_statuses_for_display(
        &self,
    ) -> Result<BTreeMap<[u8; 16], Option<bool>>, EngramStoreError> {
        self.inner
            .with_conn_snapshot(|conn| {
                if !session_history::generations_ready(conn)? {
                    return Ok(BTreeMap::new());
                }
                let mut query = conn.prepare(
                    "SELECT session_ref,state='set_aside' OR deletion_note_number IS NOT NULL,
                        saved_head IS NOT NULL OR deletion_note_number IS NOT NULL
                 FROM session_container_records",
                )?;
                let statuses = query
                    .query_map([], |r| {
                        let session = fixed_bytes(r.get(0)?, "invalid container record session")?;
                        Ok((
                            session,
                            status_for_display(conn, session, r.get(1)?, r.get(2)?)?,
                        ))
                    })?
                    .collect();
                statuses
            })
            .map_err(Into::into)
    }

    /// Fetch only absent payloads that the live index proves are in the page.
    /// No fetched bytes are written back; the old container is not a source of
    /// stream bounds or of records the local copy does not know about.
    pub fn read_isolated_session_range(
        &self,
        session: [u8; 16],
        stream: &str,
        position: &SessionReadPosition,
        take: std::ops::Range<u64>,
        fetch: impl FnOnce(&[u64]) -> Result<BTreeMap<u64, Vec<u8>>, HubSourceReadError>,
    ) -> Result<Vec<u8>, HubSourceReadError> {
        let mut out = Vec::new();
        self.visit_isolated_session_range(
            session,
            stream,
            position,
            take.clone(),
            fetch,
            |_, start, payload| {
                let end = start + payload.len() as u64;
                out.extend_from_slice(
                    &payload[(take.start.max(start) - start) as usize
                        ..(take.end.min(end) - start) as usize],
                );
            },
        )?;
        Ok(out)
    }

    /// Visit complete records overlapping the page after checking each against
    /// the live index. The caller must discard its reply if verification fails.
    pub fn visit_isolated_session_range(
        &self,
        session: [u8; 16],
        stream: &str,
        position: &SessionReadPosition,
        take: std::ops::Range<u64>,
        fetch: impl FnOnce(&[u64]) -> Result<BTreeMap<u64, Vec<u8>>, HubSourceReadError>,
        mut visit: impl FnMut(u64, u64, &[u8]),
    ) -> Result<(), HubSourceReadError> {
        if take.start > take.end || take.end > position.end {
            return Err(HubSourceReadError::Mismatch);
        }
        if take.is_empty() {
            return Ok(());
        }
        let held = self.with_visible_history_at(session, Some(position.generation), |conn| {
            let history = resolve_history(conn, HistoryScope::Live(session))?;
            let floor = retention::floor_state_in(conn, &history, session, stream)?;
            if floor
                .as_ref()
                .is_some_and(|(floor, _, _)| take.start < *floor)
            {
                return Ok(None);
            }
            let index = history.index.indexed(" i");
            let wal = history.records;
            let mut query = conn.prepare(&format!(
                "SELECT i.seq,i.start_offset,i.end_offset,i.sha_chaining,i.sha_tail,w.bytes
                 FROM {index} LEFT JOIN {wal} w ON w.session_ref=i.session_ref AND w.seq=i.seq
                 WHERE i.session_ref=?1 AND i.stream=?2 AND i.end_offset>?3
                   AND i.end_offset<=?4 AND i.seq<=?5
                 ORDER BY i.end_offset,i.seq",
            ))?;
            let mut found = query.query(params![
                session,
                stream,
                sql_u64(take.start)?,
                sql_u64(position.end)?,
                sql_u64(position.through)?
            ])?;
            let mut rows = Vec::new();
            let mut start = take.start;
            let mut end = take.start;
            while let Some(row) = found.next()? {
                let at: u64 = get_unsigned(row, 1)?;
                if at >= take.end {
                    break;
                }
                if rows.is_empty() {
                    start = at;
                } else if at != end {
                    return Ok(None);
                }
                end = get_unsigned(row, 2)?;
                rows.push((
                    get_unsigned::<u64>(row, 0)?,
                    end,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Option<Vec<u8>>>(5)?,
                ));
                if end >= take.end {
                    break;
                }
            }
            if end < take.end || start > take.start {
                return Ok(None);
            }
            let hash = if start == 0 {
                Some(RunningSha256::new())
            } else {
                retention::indexed_state_in(conn, &history, session, stream, start)?.and_then(
                    |(_, chaining, tail)| {
                        RunningSha256::from_parts(chaining.try_into().ok()?, &tail, start)
                    },
                )
            };
            Ok(hash.map(|hash| (hash, start, rows)))
        })?;
        let Some((mut hash, mut start, rows)) = held else {
            return Err(HubSourceReadError::Mismatch);
        };
        let missing: Vec<_> = rows
            .iter()
            .filter(|row| row.4.is_none())
            .map(|row| row.0)
            .collect();
        let mut fetched = if missing.is_empty() {
            BTreeMap::new()
        } else {
            fetch(&missing)?
        };
        for (seq, end, chaining, tail, raw) in rows {
            let raw = raw
                .or_else(|| fetched.remove(&seq))
                .ok_or(HubSourceReadError::Gone)?;
            let record = engram_core::session_index::parse_record_frame(&raw)
                .map_err(|_| HubSourceReadError::Mismatch)?;
            if record.stream != stream
                || record.offset != start
                || end.checked_sub(start) != Some(record.payload.len() as u64)
            {
                return Err(HubSourceReadError::Mismatch);
            }
            hash.update(record.payload);
            if hash.chaining_value() != chaining.as_slice() || hash.tail() != tail {
                return Err(HubSourceReadError::Mismatch);
            }
            visit(seq, start, record.payload);
            start = end;
        }
        Ok(())
    }
}
