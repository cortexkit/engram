//! How far the modules on this computer have trimmed or discarded a stream.
//!
//! The local floor can't say that alone. It is also raised over records whose
//! only copy was in the cloud, when that copy is given up or replaced. If a
//! more complete copy brings those records back, the stream starts again where
//! its own module left it, not at the start of that copy.

use super::*;

pub(crate) const MODULE_TRIMS_TABLE: &str = "session_module_trims";
pub(crate) const MODULE_TRIMS_MIGRATION: Migration = Migration {
    version: 90,
    statements: "
        CREATE TABLE session_module_trims (
            session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
            stream TEXT NOT NULL,
            floor INTEGER NOT NULL CHECK(floor>0),
            sha_chaining BLOB NOT NULL CHECK(length(sha_chaining)=32),
            sha_tail BLOB NOT NULL CHECK(length(sha_tail)=floor%64),
            PRIMARY KEY(session_ref,stream)
        ) STRICT;
        -- Until now, a floor that a takeover adopted looked like one that this
        -- computer asked for. Take both for a trim here, unless the stream is
        -- known to have lost its older part.
        INSERT INTO session_module_trims(session_ref,stream,floor,sha_chaining,sha_tail)
        SELECT f.session_ref,f.stream,f.floor,f.sha_chaining,f.sha_tail
        FROM session_stream_floors f
        WHERE f.floor>0
          AND NOT EXISTS(SELECT 1 FROM session_lost_prefixes p
              WHERE p.session_ref=f.session_ref AND p.stream=f.stream)
          AND (EXISTS(SELECT 1 FROM session_discard_requests d
                  WHERE d.session_ref=f.session_ref AND d.stream=f.stream AND d.target=f.floor)
              OR EXISTS(SELECT 1 FROM session_trim_requests t
                  WHERE t.session_ref=f.session_ref AND t.stream=f.stream
                    AND t.requested_floor=f.floor));
    ",
};

/// Older schemas are still written during upgrades and by unfinished wipes.
fn ready(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [MODULE_TRIMS_TABLE],
        |row| row.get(0),
    )
}

/// The records below the stream's floor are gone because its module asked for it.
pub(crate) fn record_module_trim(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<()> {
    let HistoryTables { floors, .. } = resolve_history(conn, HistoryScope::Live(session))?;
    if ready(conn)? {
        conn.execute(
            &format!(
                "INSERT INTO session_module_trims(session_ref,stream,floor,sha_chaining,sha_tail)
             SELECT session_ref,stream,floor,sha_chaining,sha_tail FROM {floors}
             WHERE session_ref=?1 AND stream=?2 AND floor>0
             ON CONFLICT(session_ref,stream) DO UPDATE SET floor=excluded.floor,
                 sha_chaining=excluded.sha_chaining,sha_tail=excluded.sha_tail
             WHERE excluded.floor>session_module_trims.floor"
            ),
            params![session, stream],
        )?;
    }
    Ok(())
}

/// A person brought back the part from `floor` on.
pub(crate) fn forget_module_trim(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    floor: u64,
) -> rusqlite::Result<()> {
    if ready(conn)? {
        conn.execute(
            "DELETE FROM session_module_trims WHERE session_ref=?1 AND stream=?2 AND floor>?3",
            params![session, stream, sql_u64(floor)?],
        )?;
    }
    Ok(())
}

/// The lost part of the stream is readable again: let it start where a module
/// here trimmed it, if that is above `cloud_floor`. Returns whether it is.
pub(crate) fn reopen_at_module_trim(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    cloud_floor: u64,
) -> rusqlite::Result<bool> {
    let HistoryTables { floors, .. } = resolve_history(conn, HistoryScope::Live(session))?;
    if !ready(conn)? {
        return Ok(false);
    }
    let changed = conn.execute(
        &format!(
            "UPDATE {target} AS f SET floor=t.floor,sha_chaining=t.sha_chaining,
             sha_tail=t.sha_tail
         FROM session_module_trims t
         WHERE {generation}f.session_ref=?1 AND f.stream=?2 AND t.session_ref=f.session_ref
           AND t.stream=f.stream AND t.floor>?3 AND t.floor<=f.floor",
            target = floors.write()?.table,
            generation = floors.write()?.filter("f")
        ),
        params![session, stream, sql_u64(cloud_floor)?],
    )?;
    Ok(changed == 1)
}
