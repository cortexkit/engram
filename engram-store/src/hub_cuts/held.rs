use super::*;

/// Tombstones still close a bound receiver read, even when the old bytes
/// survive until the receiver releases the generation.
pub(super) fn frozen_floor(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<Option<u64>> {
    conn.query_row(
        "SELECT live_floor FROM session_held_ranges WHERE generation_id=?1 AND session_ref=?2 AND stream=?3",
        params![history.generation().sql_id().unwrap_or(0), session, stream],
        |r| get_unsigned(r, 0),
    ).optional()
}

pub(crate) fn needs_discard_check(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<bool> {
    if !session_history::generations_ready(conn)? {
        return Ok(false);
    }
    if unexplained_ready(conn)?
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM session_unexplained_prefix_records WHERE session_ref=?1)",
            [session],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Ok(true);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_active_held_ranges WHERE session_ref=?1)
             OR EXISTS(SELECT 1 FROM session_container_records WHERE session_ref=?1)",
        [session],
        |r| r.get(0),
    )
}

pub(crate) fn retire(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: Option<&str>,
) -> rusqlite::Result<()> {
    if stream.is_none() {
        crate::fragments::retire_current_bindings(conn, session)?;
    }
    if unexplained_ready(conn)? {
        conn.execute(
            "DELETE FROM session_unexplained_prefix_records
             WHERE session_ref=?1 AND (?2 IS NULL OR stream=?2)",
            params![session, stream],
        )?;
    }
    if session_history::generations_ready(conn)? {
        conn.execute(
            "UPDATE session_held_ranges SET retired=1,arrived_digest=NULL,
                 payload_present_from=NULL,payload_present_count=NULL,payload_present_bytes=NULL
             WHERE (generation_id,session_ref,stream) IN (
                 SELECT generation_id,session_ref,stream FROM session_active_held_ranges
                 WHERE session_ref=?1 AND (?2 IS NULL OR stream=?2))",
            params![session, stream],
        )?;
    }
    Ok(())
}

pub(crate) fn unexplained_ready(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='session_unexplained_prefix_records')",
        [], |r| r.get(0),
    )
}

pub(super) fn last_unexplained_end(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<u64> {
    conn.query_row(
        "SELECT COALESCE(MAX(end_offset),0) FROM session_unexplained_prefix_records
         WHERE session_ref=?1 AND stream=?2",
        params![session, stream],
        |r| get_unsigned(r, 0),
    )
}

pub(crate) fn trim_unexplained(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    through: u64,
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM session_unexplained_prefix_records
         WHERE session_ref=?1 AND stream=?2 AND end_offset<=?3",
        params![session, stream, sql_u64(through)?],
    )?;
    Ok(())
}

pub(crate) fn retire_restored_record(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    end: u64,
    bytes: &[u8],
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM session_unexplained_prefix_records
         WHERE session_ref=?1 AND stream=?2 AND end_offset=?3 AND bytes=?4",
        params![session, stream, sql_u64(end)?, bytes],
    )?;
    Ok(())
}

/// A takeover has no cut or detached generation. Move its held payload out of
/// live history entirely so that every live consumer (including unindexed WAL
/// reads) sees the same gap. Keep the live index checkpoints for verification.
pub(crate) fn hold_unexplained(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    ranges: &[(String, u64, u64, u64)],
) -> rusqlite::Result<()> {
    if ranges.is_empty() {
        return Ok(());
    }
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    let head = conn.query_row(&history.wal_head_sql(), [session], |r| get_unsigned(r, 0))?;
    raise_sequence_floor(conn, session, head)?;
    let held_since = wall_now_ms();
    for (stream, from, through, _) in ranges {
        hold_unexplained_range(conn, &history, session, stream, *from, *through, held_since)?;
    }
    Ok(())
}

pub(super) fn wall_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| {
            i64::try_from(time.as_millis()).unwrap_or(i64::MAX)
        })
}

fn hold_unexplained_range(
    conn: &rusqlite::Connection,
    history: &crate::session_history::ResolvedHistory<'_>,
    session: [u8; 16],
    stream: &str,
    from: u64,
    through: u64,
    held_since: i64,
) -> rusqlite::Result<()> {
    let params = params![session, stream, sql_u64(from)?, sql_u64(through)?];
    conn.execute(
        &format!(
        "INSERT INTO session_unexplained_prefix_records(session_ref,stream,seq,end_offset,bytes,held_since_ms)
         SELECT i.session_ref,i.stream,i.seq,i.end_offset,w.bytes,?5
         FROM {index} i JOIN {records} w USING(session_ref,seq)
         WHERE i.session_ref=?1 AND i.stream=?2 AND i.end_offset>?3 AND i.end_offset<=?4
         AND NOT EXISTS(SELECT 1 FROM session_unexplained_prefix_records h
             WHERE h.session_ref=i.session_ref AND h.stream=i.stream AND h.end_offset=i.end_offset
               AND h.bytes=w.bytes)",
        index=history.index, records=history.records,
    ),
        params![session, stream, sql_u64(from)?, sql_u64(through)?, held_since],
    )?;
    crate::fragments::attach_unexplained(conn, session, stream, through)?;
    let wal = history.records.write()?;
    conn.execute(&format!(
        "DELETE FROM {target} AS w WHERE {generation}w.session_ref=?1 AND w.seq IN (
            SELECT seq FROM {index} WHERE session_ref=?1 AND stream=?2 AND end_offset>?3 AND end_offset<=?4)",
        target=wal.table, generation=wal.filter("w"), index=history.index,
    ), params)?;
    Ok(())
}
