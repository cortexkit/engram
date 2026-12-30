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
