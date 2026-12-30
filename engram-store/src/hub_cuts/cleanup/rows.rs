use super::*;

const ROW_LIMIT: usize = 32;
const BYTE_LIMIT: u64 = 2 * 1024 * 1024;

pub(super) enum Position {
    Wal(Option<i64>),
    Index(Option<i64>),
    Offsets(Option<String>),
    Floors(Option<String>),
    Tombstones(Option<String>),
}

impl Default for Position {
    fn default() -> Self {
        Self::Wal(None)
    }
}

pub(super) fn step(
    conn: &rusqlite::Connection,
    key: CopyKey,
    pos: &Position,
) -> rusqlite::Result<(Option<Position>, usize)> {
    use Position::*;
    let history = key.history(conn)?;
    match pos {
        Wal(after) => {
            let (last, count) = wal(conn, key, &history, *after)?;
            Ok((Some(last.map_or(Index(None), |seq| Wal(Some(seq)))), count))
        }
        Index(after) => {
            let (last, count) = index(conn, key, &history, *after)?;
            Ok((
                Some(last.map_or(Offsets(None), |seq| Index(Some(seq)))),
                count,
            ))
        }
        Offsets(after) => {
            let (last, count) =
                streams(conn, key, history.offsets, "end_offset", after.as_deref())?;
            Ok((Some(last.map_or(Floors(None), |s| Offsets(Some(s)))), count))
        }
        Floors(after) => {
            let (last, count) = streams(conn, key, history.floors, "floor", after.as_deref())?;
            Ok((
                Some(last.map_or(Tombstones(None), |s| Floors(Some(s)))),
                count,
            ))
        }
        Tombstones(after) => {
            let (last, count) = tombstones(conn, key, after.as_deref())?;
            Ok((last.map(|s| Tombstones(Some(s))), count))
        }
    }
}

// Membership uses the absolute record end. This is also how live discard
// classifies rows ending at its floor; those rows never belong to a hold.
const HELD_RECORD: &str = "EXISTS(SELECT 1 FROM session_held_ranges h
    WHERE h.generation_id=?3 AND h.session_ref=?1 AND h.stream=i.stream
      AND h.retired=0 AND i.end_offset>h.live_floor AND i.end_offset<=h.arrived_end)";

fn wal(
    conn: &rusqlite::Connection,
    key: CopyKey,
    history: &ResolvedHistory<'_>,
    after: Option<i64>,
) -> rusqlite::Result<(Option<i64>, usize)> {
    let generation = key.generation.unwrap_or(0);
    let has_holds: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_held_ranges
                        WHERE generation_id=?1 AND session_ref=?2 AND retired=0)",
        params![generation, key.session],
        |r| r.get(0),
    )?;
    let op = if after.is_some() { ">" } else { ">=" };
    let mut q = conn.prepare_cached(&format!(
        "SELECT w.seq,length(w.bytes),i.seq IS NOT NULL,{HELD_RECORD}
         FROM {} w LEFT JOIN {} i ON i.session_ref=w.session_ref AND i.seq=w.seq
         WHERE w.session_ref=?1 AND w.seq{op}?2 ORDER BY w.seq LIMIT {ROW_LIMIT}",
        history.records, history.index,
    ))?;
    let mut rows = q.query(params![key.session, after.unwrap_or(i64::MIN), generation])?;
    let mut last = None;
    let mut bytes = 0u64;
    let mut remove = Vec::new();
    while let Some(row) = rows.next()? {
        let size = get_unsigned::<u64>(row, 1)?;
        // A legacy opaque WAL row can exceed the normal frame limit. Give
        // such a row its own transaction so it cannot starve the next row.
        if last.is_some() && bytes.saturating_add(size) > BYTE_LIMIT {
            break;
        }
        bytes = bytes.saturating_add(size);
        let seq = row.get(0)?;
        last = Some(seq);
        let (indexed, held): (bool, bool) = (row.get(2)?, row.get(3)?);
        if !held && (indexed || !has_holds || !unindexed_held(conn, key, history, seq)?) {
            remove.push(seq);
        }
    }
    drop(rows);
    Ok((
        last,
        delete_keys(conn, key, history.records, "seq", remove)?,
    ))
}

fn unindexed_held(
    conn: &rusqlite::Connection,
    key: CopyKey,
    history: &ResolvedHistory<'_>,
    seq: i64,
) -> rusqlite::Result<bool> {
    use engram_core::session_index::RECORD_MAGIC;
    let raw = conn.query_row(
        &format!(
            "SELECT CASE WHEN substr(bytes,1,4)=?3 THEN bytes END FROM {}
                   WHERE session_ref=?1 AND seq=?2",
            history.records
        ),
        params![key.session, seq, RECORD_MAGIC],
        |r| r.get::<_, Option<Vec<u8>>>(0),
    )?;
    let Some(raw) = raw else { return Ok(false) };
    let Ok(Some(frame)) = parse_unindexed_wal_frame(&raw) else {
        // An accepted history cannot contain a malformed frame. If the file
        // was edited anyway, do not claim the frame is outside a held range.
        return Ok(true);
    };
    let Some(end) = frame
        .offset
        .checked_add(frame.payload.len() as u64)
        .and_then(|n| i64::try_from(n).ok())
    else {
        return Ok(true);
    };
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_held_ranges WHERE generation_id=?1 AND session_ref=?2
           AND stream=?3 AND retired=0 AND ?4>live_floor AND ?4<=arrived_end)",
        params![key.generation.unwrap_or(0), key.session, frame.stream, end],
        |r| r.get(0),
    )
}

fn index(
    conn: &rusqlite::Connection,
    key: CopyKey,
    history: &ResolvedHistory<'_>,
    after: Option<i64>,
) -> rusqlite::Result<(Option<i64>, usize)> {
    let op = if after.is_some() { ">" } else { ">=" };
    let mut q = conn.prepare_cached(&format!(
        "SELECT i.seq,{HELD_RECORD} FROM {} i
         WHERE i.session_ref=?1 AND i.seq{op}?2 ORDER BY i.seq LIMIT {ROW_LIMIT}",
        history.index,
    ))?;
    let (last, remove) = collect(
        &mut q,
        params![
            key.session,
            after.unwrap_or(i64::MIN),
            key.generation.unwrap_or(0)
        ],
    )?;
    Ok((last, delete_keys(conn, key, history.index, "seq", remove)?))
}

fn streams(
    conn: &rusqlite::Connection,
    key: CopyKey,
    table: session_history::HistoryTable<'_>,
    offset: &str,
    after: Option<&str>,
) -> rusqlite::Result<(Option<String>, usize)> {
    let op = if after.is_some() { ">" } else { ">=" };
    let mut q = conn.prepare_cached(&format!(
        "SELECT s.stream,EXISTS(SELECT 1 FROM session_held_ranges h
            WHERE h.generation_id=?3 AND h.session_ref=?1 AND h.stream=s.stream
                AND h.retired=0 AND s.{offset} BETWEEN h.live_floor AND h.arrived_end)
         FROM {table} s WHERE s.session_ref=?1 AND s.stream{op}?2
         ORDER BY s.stream LIMIT {ROW_LIMIT}"
    ))?;
    let (last, remove) = collect(
        &mut q,
        params![
            key.session,
            after.unwrap_or_default(),
            key.generation.unwrap_or(0)
        ],
    )?;
    Ok((last, delete_keys(conn, key, table, "stream", remove)?))
}

fn tombstones(
    conn: &rusqlite::Connection,
    key: CopyKey,
    after: Option<&str>,
) -> rusqlite::Result<(Option<String>, usize)> {
    let op = if after.is_some() { ">" } else { ">=" };
    let mut q = conn.prepare_cached(&format!(
        "SELECT stream,retired=0 FROM session_held_ranges
         WHERE generation_id=?1 AND session_ref=?2 AND stream{op}?3 ORDER BY stream LIMIT {ROW_LIMIT}"
    ))?;
    let generation = key.generation.unwrap_or(0);
    let (last, remove) = collect::<String>(
        &mut q,
        params![generation, key.session, after.unwrap_or_default()],
    )?;
    let mut delete = conn.prepare_cached("DELETE FROM session_held_ranges WHERE generation_id=?1 AND session_ref=?2 AND stream=?3 AND retired=1")?;
    let mut count = 0;
    for stream in remove {
        count += delete.execute(params![generation, key.session, stream])?;
    }
    Ok((last, count))
}

fn collect<T: Clone + rusqlite::types::FromSql>(
    q: &mut rusqlite::Statement<'_>,
    params: impl rusqlite::Params,
) -> rusqlite::Result<(Option<T>, Vec<T>)> {
    let mut rows = q.query(params)?;
    let mut last = None;
    let mut remove = Vec::new();
    while let Some(row) = rows.next()? {
        let value: T = row.get(0)?;
        if !row.get::<_, bool>(1)? {
            remove.push(value.clone());
        }
        last = Some(value);
    }
    Ok((last, remove))
}

fn delete_keys(
    conn: &rusqlite::Connection,
    copy: CopyKey,
    table: session_history::HistoryTable<'_>,
    column: &str,
    keys: Vec<impl rusqlite::ToSql>,
) -> rusqlite::Result<usize> {
    let target = table.write()?;
    let mut delete = conn.prepare_cached(&format!(
        "DELETE FROM {} AS h WHERE {}h.session_ref=?1 AND h.{column}=?2",
        target.table,
        target.filter("h"),
    ))?;
    let mut count = 0;
    for key in keys {
        count += delete.execute(params![copy.session, key])?;
    }
    Ok(count)
}
