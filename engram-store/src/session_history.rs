//! Select the physical tables for all four parts of session history together.

use rusqlite::Connection;

use super::{
    index_error, params, record_session_activity_v3, retention, sql_u64, store_conflict, Migration,
    SessionRecordAppend,
};
use rusqlite::OptionalExtension;

pub(super) const GENERATIONS_MIGRATION: Migration = Migration {
    version: 93,
    statements: include_str!("session_generations.sql"),
};

#[cfg(test)]
pub(crate) mod tests;

pub(crate) enum HistoryScope {
    AllLive,
    Live([u8; 16]),
    Cut([u8; 16], [u8; 16]),
}

/// Table names for one selection of session history.
#[doc(hidden)]
pub struct HistoryTables {
    pub records: &'static str,
    pub index: &'static str,
    pub offsets: &'static str,
    pub floors: &'static str,
    pub(crate) index_by_stream: &'static str,
}

pub(crate) const PRE_GENERATIONS: HistoryTables = HistoryTables {
    records: "session_wal_records",
    index: "session_record_index",
    offsets: "session_stream_offsets",
    floors: "session_stream_floors",
    index_by_stream: "session_record_index_stream",
};

pub(crate) const ORIGINAL: HistoryTables = HistoryTables {
    records: "session_original_wal_records",
    index: "session_original_record_index",
    offsets: "session_original_stream_offsets",
    floors: "session_original_stream_floors",
    index_by_stream: "session_record_index_stream",
};

impl HistoryTables {
    pub(crate) fn names(&self) -> [&'static str; 4] {
        [self.records, self.index, self.offsets, self.floors]
    }

    // Payload pruning must not rewind either the allocator or the admission head.
    pub(crate) fn wal_head_sql(&self) -> String {
        format!(
            "SELECT MAX(COALESCE((SELECT MAX(seq) FROM {records} WHERE session_ref=?1),0),COALESCE((SELECT uploaded_through FROM writer_upload_watermarks WHERE session_ref=?1),0),COALESCE((SELECT floor FROM session_sequence_floors WHERE session_ref=?1),0))",
            records = self.records,
        )
    }
}

/// Resolve on the connection that will execute the history statements.
pub(crate) fn resolve_history(
    conn: &Connection,
    scope: HistoryScope,
) -> rusqlite::Result<HistoryTables> {
    match scope {
        HistoryScope::AllLive => (),
        HistoryScope::Live(_session) => (),
        HistoryScope::Cut(_session, _cut) => (),
    }
    // Lifecycle clears may open an older migration chain. No running transfer
    // can switch generations yet, so only the original table names differ.
    let renamed: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
        [ORIGINAL.records],
        |r| r.get(0),
    )?;
    Ok(if renamed { ORIGINAL } else { PRE_GENERATIONS })
}

/// Table names for raw SQL fixtures against the current store's original history.
#[doc(hidden)]
pub const fn test_history_tables() -> HistoryTables {
    ORIGINAL
}

pub(super) fn append_record_conn(
    conn: &rusqlite::Connection,
    session_ref: [u8; 16],
    stream: &str,
    from_offset: Option<u64>,
    payload_len: u64,
    frame: &impl Fn(u64) -> Result<Vec<u8>, String>,
) -> rusqlite::Result<SessionRecordAppend> {
    let history = resolve_history(conn, HistoryScope::Live(session_ref))?;
    let HistoryTables {
        offsets, records, ..
    } = history;
    retention::check_stream_capacity(conn, &history, session_ref, stream)?;
    let offset = conn
        .query_row(
            &format!("SELECT end_offset FROM {offsets} WHERE session_ref=?1 AND stream=?2"),
            params![session_ref, stream],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .unwrap_or(0) as u64;
    if from_offset.is_some_and(|from| from != offset) {
        return Ok(SessionRecordAppend::OffsetMismatch {
            expected_offset: offset,
        });
    }
    let end = offset
        .checked_add(payload_len)
        .ok_or_else(|| index_error("session stream offset overflow"))?;
    let bytes = frame(offset).map_err(|e| index_error(&e))?;
    let record = engram_core::session_index::parse_record_frame(&bytes)
        .map_err(|e| index_error(&e.to_string()))?;
    if record.stream != stream
        || record.offset != offset
        || record.payload.len() as u64 != payload_len
    {
        return Err(index_error(
            "session record frame disagrees with its admission",
        ));
    }
    let previous: i64 =
        conn.query_row(&history.wal_head_sql(), params![session_ref], |r| r.get(0))?;
    let seq = previous
        .checked_add(1)
        .ok_or_else(|| index_error("session sequence overflow"))?;
    conn.execute(
        &format!("INSERT INTO {records}(session_ref,seq,bytes) VALUES(?1,?2,?3)"),
        params![session_ref, seq, bytes],
    )?;
    record_session_activity_v3(conn, session_ref)?;
    index_session_record(conn, &history, session_ref, seq as u64, &record)?;
    conn.execute(&format!("INSERT INTO {offsets}(session_ref,stream,end_offset) VALUES(?1,?2,?3) ON CONFLICT(session_ref,stream) DO UPDATE SET end_offset=excluded.end_offset"), params![session_ref, stream, sql_u64(end)?])?;
    Ok(SessionRecordAppend::Appended {
        seq: seq as u64,
        offset,
        end_offset: end,
    })
}

/// Write one WAL record's index row inside the caller's transaction, carrying
/// the stream's running SHA-256 state forward from its previous row.
///
/// A stream is indexed from offset 0 or its authenticated floor. A record that does not continue
/// the stream's last indexed end (a stream whose earlier records predate the
/// index, or whose earlier records were never stored here) gets no row, and
/// no later record of that stream can chain onto a stale state, because a
/// stream's offsets only grow. A digest lookup then finds no row and reports
/// the digest as unknown rather than wrong.
pub(super) fn index_session_record(
    conn: &rusqlite::Connection,
    history: &HistoryTables,
    session_ref: [u8; 16],
    seq: u64,
    frame: &engram_core::session_index::RecordFrame<'_>,
) -> Result<(), rusqlite::Error> {
    let Some(running) = session_record_running_state(conn, history, session_ref, seq, frame)?
    else {
        return Ok(());
    };
    insert_session_record_index(conn, history, session_ref, seq, frame, &running)
}

pub(super) fn session_record_running_state(
    conn: &rusqlite::Connection,
    history: &HistoryTables,
    session_ref: [u8; 16],
    seq: u64,
    frame: &engram_core::session_index::RecordFrame<'_>,
) -> rusqlite::Result<Option<engram_core::session_index::RunningSha256>> {
    let index = history.index;
    let floor = retention::floor_state_in(conn, history, session_ref, frame.stream)?;
    let floor_offset = floor.as_ref().map_or(0, |(offset, _, _)| *offset);
    let end = frame
        .offset
        .checked_add(frame.payload.len() as u64)
        .ok_or_else(|| index_error("session stream offset overflow"))?;
    if frame.offset < floor_offset && end > floor_offset {
        return Err(store_conflict("record_straddles_floor"));
    }
    if floor.is_some() && end <= floor_offset {
        return Ok(None);
    }
    let previous = if frame.offset == floor_offset && floor.is_some() {
        floor
    } else {
        conn
        .query_row(
            &format!("SELECT end_offset,sha_chaining,sha_tail FROM {index}
             WHERE session_ref=?1 AND stream=?2 AND end_offset>?3 AND seq<?4 ORDER BY seq DESC LIMIT 1"),
            params![session_ref, frame.stream, if floor.is_some() { sql_u64(floor_offset)? } else { -1 }, sql_u64(seq)?],
            |row| {
                Ok((
                    row.get::<_, i64>(0)? as u64,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()?
    };
    let mut running = match previous {
        None if frame.offset == 0 => engram_core::session_index::RunningSha256::new(),
        None => return Ok(None),
        Some((end, _, _)) if end != frame.offset => return Ok(None),
        Some((end, chaining, tail)) => {
            let chaining: [u8; 32] = chaining
                .try_into()
                .map_err(|_| index_error("session index chaining value is malformed"))?;
            engram_core::session_index::RunningSha256::from_parts(chaining, &tail, end)
                .ok_or_else(|| index_error("session index running state is malformed"))?
        }
    };
    running.update(frame.payload);
    Ok(Some(running))
}

pub(super) fn insert_session_record_index(
    conn: &rusqlite::Connection,
    history: &HistoryTables,
    session_ref: [u8; 16],
    seq: u64,
    frame: &engram_core::session_index::RecordFrame<'_>,
    running: &engram_core::session_index::RunningSha256,
) -> rusqlite::Result<()> {
    let index = history.index;
    let end_offset =
        i64::try_from(running.len()).map_err(|_| index_error("session stream offset overflow"))?;
    conn.execute(
        &format!("INSERT INTO {index}(session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail)
         VALUES(?1,?2,?3,?4,?5,?6,?7)"),
        params![
            session_ref,
            sql_u64(seq)?,
            frame.stream,
            sql_u64(frame.offset)?,
            end_offset,
            running.chaining_value(),
            running.tail()
        ],
    )?;
    Ok(())
}
