use super::{known, FragmentBinding};
use crate::{
    get_optional_unsigned, get_unsigned, index_error, params, resolve_history, sql_u64,
    EngramStore, EngramStoreError, HistoryScope, SessionHistoryGeneration,
};
use engram_core::session_index::{parse_record_frame, RECORD_MAGIC};
use rusqlite::{Connection, OptionalExtension, Row};

mod cache;
use cache::Summary;

#[derive(Clone, Copy)]
pub enum HeldReason {
    UnprovenGap,
    UnexplainedStartInCloud,
}

pub struct HeldFragment {
    pub session: [u8; 16],
    pub part: [u8; 16],
    pub start: u64,
    pub end: u64,
    pub digest: [u8; 32],
    pub missing_to: Option<u64>,
    pub reason: HeldReason,
    pub held_since_ms: Option<u64>,
    pub binding: Option<FragmentBinding>,
}

pub enum FragmentPage {
    Gone,
    NotBound,
    OutOfRange { end: u64 },
    Bytes { end: u64, bytes: Vec<u8> },
}

struct Source {
    session: [u8; 16],
    part: [u8; 16],
    location: Location,
    held_since_ms: Option<u64>,
    missing_to: Option<u64>,
    binding: Option<FragmentBinding>,
    trim: u64,
    epoch: i64,
    cached: Option<Option<Summary>>,
}

#[derive(Clone, Copy)]
enum Location {
    Move {
        generation: i64,
        floor: u64,
        tip: u64,
    },
    Cloud,
}

const SOURCES: &str = "SELECT f.session_ref,f.part,f.generation_id,f.live_floor,f.arrived_end,
    f.held_since_ms,f.missing_end,b.lifetime,b.header,b.deletion_key,
    f.trim_floor,f.epoch,f.computed,f.start_offset,f.end_offset,f.digest
    FROM session_fragment_sources f LEFT JOIN session_fragment_binds b ON b.id=f.fragment_bind
    WHERE f.stream=?1 AND NOT EXISTS(SELECT 1 FROM fragment_deletion_keys WHERE key=b.deletion_key)";
const ONE_PART: &str = "AND f.session_ref=?2 AND f.part=?3";

impl Source {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            session: row.get(0)?,
            part: row.get(1)?,
            location: if let Some(generation) = row.get(2)? {
                Location::Move {
                    generation,
                    floor: get_unsigned(row, 3)?,
                    tip: get_unsigned(row, 4)?,
                }
            } else {
                Location::Cloud
            },
            held_since_ms: get_optional_unsigned(row, 5)?,
            missing_to: get_optional_unsigned(row, 6)?,
            binding: row
                .get::<_, Option<String>>(7)?
                .map(|lifetime| {
                    Ok::<_, rusqlite::Error>(FragmentBinding {
                        lifetime,
                        header: row.get(8)?,
                        key: row.get(9)?,
                    })
                })
                .transpose()?,
            trim: get_unsigned(row, 10)?,
            epoch: row.get(11)?,
            cached: if row.get(12)? {
                Some(
                    get_optional_unsigned(row, 13)?
                        .map(|start| {
                            Ok::<_, rusqlite::Error>(Summary {
                                start,
                                end: get_unsigned(row, 14)?,
                                digest: row.get(15)?,
                            })
                        })
                        .transpose()?,
                )
            } else {
                None
            },
        })
    }
}

fn one_source(
    conn: &Connection,
    stream: &str,
    session: [u8; 16],
    part: [u8; 16],
) -> rusqlite::Result<Option<Source>> {
    conn.query_row(
        &format!("{SOURCES} {ONE_PART}"),
        params![stream, session, part],
        Source::from_row,
    )
    .optional()
}

impl EngramStore {
    pub fn held_fragments(
        &self,
        stream: &str,
        mut after: Option<[u8; 16]>,
        limit: usize,
    ) -> Result<Vec<HeldFragment>, EngramStoreError> {
        let mut result = Vec::new();
        while result.len() < limit {
            let Some(source) = self.inner.with_read_snapshot(|conn| {
                let mut query = conn
                    .prepare_cached(&format!("{SOURCES} AND f.part>?2 ORDER BY f.part LIMIT 1"))?;
                let after: &[u8] = after.as_ref().map_or(&[], |part| part.as_slice());
                query
                    .query_row(params![stream, after], Source::from_row)
                    .optional()
            })?
            else {
                break;
            };
            let Some(summary) = source.cached else {
                self.build_fragment_cache(stream, source.session, source.part)?;
                continue;
            };
            after = Some(source.part);
            let Some(Summary { start, end, digest }) = summary else {
                continue;
            };
            result.push(HeldFragment {
                session: source.session,
                part: source.part,
                start,
                end,
                digest,
                missing_to: source.missing_to.filter(|to| *to > end),
                held_since_ms: source.held_since_ms,
                reason: match source.location {
                    Location::Move { .. } => HeldReason::UnprovenGap,
                    Location::Cloud => HeldReason::UnexplainedStartInCloud,
                },
                binding: source.binding,
            });
        }
        Ok(result)
    }

    pub fn fragment_binding(
        &self,
        stream: &str,
        session: [u8; 16],
        part: [u8; 16],
    ) -> Result<Option<Option<FragmentBinding>>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_read_snapshot(|conn| {
                Ok(one_source(conn, stream, session, part)?.map(|source| source.binding))
            })
            .map_err(Into::into)
    }

    pub fn read_fragment(
        &self,
        stream: &str,
        session: [u8; 16],
        part: [u8; 16],
        key: [u8; 32],
        from: u64,
        limit: usize,
    ) -> Result<FragmentPage, EngramStoreError> {
        self.require_session_scope(session)?;
        loop {
            let page = self.inner.with_read_snapshot(|conn| {
                let Some(source) = one_source(conn, stream, session, part)? else {
                    return Ok(Some(FragmentPage::Gone));
                };
                if known(conn, key)? {
                    return Ok(Some(FragmentPage::Gone));
                }
                if source.binding.as_ref().is_none_or(|b| b.key != key) {
                    return Ok(Some(FragmentPage::NotBound));
                }
                let Some(summary) = source.cached else {
                    return Ok(None);
                };
                let Some(Summary { start, end, .. }) = summary else {
                    return Ok(Some(FragmentPage::Gone));
                };
                if from < start || from > end {
                    return Ok(Some(FragmentPage::OutOfRange { end }));
                }
                let bytes = seek_page(
                    conn,
                    stream,
                    &source,
                    from,
                    from.saturating_add(limit as u64).min(end),
                    end,
                )?;
                Ok(Some(FragmentPage::Bytes { end, bytes }))
            })?;
            if let Some(page) = page {
                return Ok(page);
            }
            self.build_fragment_cache(stream, session, part)?;
        }
    }

    pub fn drop_fragment(
        &self,
        stream: &str,
        session: [u8; 16],
        part: [u8; 16],
    ) -> Result<bool, EngramStoreError> {
        self.require_session_scope(session)?;
        let dropped = self.with_conn_fenced(|conn| {
            let Some(source) = one_source(conn, stream, session, part)? else { return Ok(false) };
            let count = match source.location {
                Location::Move { .. } => conn.execute(
                    "UPDATE session_held_ranges SET retired=1,arrived_digest=NULL,
                        payload_present_from=NULL,payload_present_count=NULL,payload_present_bytes=NULL
                     WHERE session_ref=?1 AND stream=?2 AND fragment_part=?3 AND retired=0", params![session, stream, part],
                )?,
                Location::Cloud => conn.execute(
                    "DELETE FROM session_unexplained_prefix_records WHERE session_ref=?1 AND stream=?2 AND fragment_part=?3",
                    params![session, stream, part],
                )?,
            };
            Ok(count != 0)
        })?;
        if dropped {
            self.wake_history_cleanup();
        }
        Ok(dropped)
    }
}

fn visit_prefix(
    conn: &Connection,
    source: &Source,
    stream: &str,
    mut visit: impl FnMut(u64, &[u8], Option<i64>),
) -> rusqlite::Result<Option<(u64, u64)>> {
    let trim = source.trim;
    let mut bounds = None;
    let mut accept = |start: u64, data: &[u8], seq: Option<i64>| -> rusqlite::Result<bool> {
        if start < trim || data.is_empty() {
            return Ok(true);
        }
        let next = start
            .checked_add(data.len() as u64)
            .ok_or_else(invalid_record)?;
        if let Some((_, end)) = &mut bounds {
            if start != *end {
                return Ok(false);
            }
            *end = next;
        } else {
            // A trim is itself a module-declared checkpoint, even if it
            // was declared after the part left live history.
            if start != 0 && start != trim && !conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM session_fragment_checkpoints WHERE part=?1 AND start_offset=?2)",
                params![source.part, sql_u64(start)?], |r| r.get::<_, bool>(0),
            )? { return Ok(false); }
            bounds = Some((start, next));
        }
        visit(start, data, seq);
        Ok(true)
    };
    match source.location {
        Location::Cloud => {
            let mut query = conn.prepare_cached(
                "SELECT end_offset,bytes FROM session_unexplained_prefix_records
                WHERE fragment_part=?1 AND end_offset>?2 ORDER BY end_offset",
            )?;
            let mut rows = query.query(params![source.part, sql_u64(trim)?])?;
            while let Some(row) = rows.next()? {
                let raw: Vec<u8> = row.get(1)?;
                count_payload_read();
                let record = parse_record_frame(&raw).map_err(|_| invalid_record())?;
                if record.stream != stream
                    || record.offset.checked_add(record.payload.len() as u64)
                        != Some(get_unsigned::<u64>(row, 0)?)
                {
                    return Err(invalid_record());
                }
                if !accept(record.offset, record.payload, None)? {
                    break;
                }
            }
        }
        Location::Move {
            generation,
            floor,
            tip,
        } => visit_moved(
            conn,
            (source.session, stream, generation, floor.max(trim), tip),
            accept,
        )?,
    }
    Ok(bounds)
}

fn invalid_record() -> rusqlite::Error {
    index_error("invalid held stream record")
}

fn visit_moved(
    conn: &Connection,
    (session, stream, generation, floor, tip): ([u8; 16], &str, i64, u64, u64),
    mut accept: impl FnMut(u64, &[u8], Option<i64>) -> rusqlite::Result<bool>,
) -> rusqlite::Result<()> {
    let history = resolve_history(conn, held_history(generation))?;
    let index = history.index;
    let records = history.records;
    let mut query = conn.prepare_cached(&format!(
        "SELECT seq,start_offset,end_offset FROM {index} WHERE session_ref=?1 AND stream=?2 AND end_offset>?3 AND end_offset<=?4
         UNION ALL SELECT w.seq,NULL,NULL FROM {records} w WHERE w.session_ref=?1 AND substr(w.bytes,1,4)=?5
           AND NOT EXISTS(SELECT 1 FROM {index} i WHERE i.session_ref=?1 AND i.seq=w.seq)
         ORDER BY 1"
    ))?;
    let mut rows = query.query(params![
        session,
        stream,
        sql_u64(floor)?,
        sql_u64(tip)?,
        RECORD_MAGIC
    ])?;
    let mut wal = conn.prepare_cached(&format!(
        "SELECT bytes FROM {records} WHERE session_ref=?1 AND seq=?2"
    ))?;
    let mut seen = false;
    while let Some(row) = rows.next()? {
        let seq: i64 = row.get(0)?;
        let raw: Option<Vec<u8>> = wal
            .query_row(params![session, seq], |r| r.get(0))
            .optional()?;
        let Some(raw) = raw else {
            if seen {
                break;
            }
            continue;
        };
        count_payload_read();
        let record = parse_record_frame(&raw).map_err(|_| invalid_record())?;
        let end = record
            .offset
            .checked_add(record.payload.len() as u64)
            .ok_or_else(invalid_record)?;
        if let Some(start) = get_optional_unsigned::<u64>(row, 1)? {
            if record.stream != stream
                || record.offset != start
                || end != get_unsigned::<u64>(row, 2)?
            {
                return Err(invalid_record());
            }
        }
        if record.stream != stream
            || record.offset < floor
            || end > tip
            || record.payload.is_empty()
        {
            continue;
        }
        if !accept(record.offset, record.payload, Some(seq))? {
            break;
        }
        seen = true;
    }
    Ok(())
}

fn held_history(generation: i64) -> HistoryScope {
    HistoryScope::Physical(SessionHistoryGeneration::from_sql_id(
        (generation != 0).then_some(generation),
    ))
}

fn seek_page(
    conn: &Connection,
    stream: &str,
    source: &Source,
    from: u64,
    through: u64,
    end: u64,
) -> rusqlite::Result<Vec<u8>> {
    if from == through {
        return Ok(Vec::new());
    }
    let sql = match source.location {
        Location::Move { generation, .. } => {
            let records = resolve_history(conn, held_history(generation))?.records;
            format!("SELECT l.end_offset,w.bytes FROM session_fragment_move_records l
                LEFT JOIN {records} w ON w.session_ref=?4 AND w.seq=l.seq
                WHERE l.part=?1 AND l.end_offset>?2 AND l.end_offset<=?3 ORDER BY l.end_offset")
        }
        Location::Cloud => "SELECT end_offset,bytes FROM session_unexplained_prefix_records
            WHERE fragment_part=?1 AND end_offset>?2 AND end_offset<=?3 AND session_ref=?4 ORDER BY end_offset".to_owned(),
    };
    let mut query = conn.prepare_cached(&sql)?;
    let mut rows = query.query(params![
        source.part,
        sql_u64(from)?,
        sql_u64(end)?,
        source.session
    ])?;
    let mut bytes = Vec::new();
    let mut cursor = from;
    while cursor < through {
        let row = rows.next()?.ok_or_else(invalid_record)?;
        let raw: Vec<u8> = row.get(1)?;
        count_payload_read();
        let record = parse_record_frame(&raw).map_err(|_| invalid_record())?;
        let end = get_unsigned::<u64>(row, 0)?;
        if record.stream != stream
            || record.offset > cursor
            || end <= cursor
            || (cursor != from && record.offset != cursor)
            || record.offset.checked_add(record.payload.len() as u64) != Some(end)
        {
            return Err(invalid_record());
        }
        let finished = through.min(end);
        bytes.extend_from_slice(
            &record.payload[(cursor - record.offset) as usize..(finished - record.offset) as usize],
        );
        cursor = finished;
    }
    Ok(bytes)
}

#[cfg(test)]
thread_local! { static PAYLOAD_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

fn count_payload_read() {
    #[cfg(test)]
    PAYLOAD_READS.with(|count| count.set(count.get() + 1));
}

#[cfg(test)]
pub(super) fn take_payload_reads() -> usize {
    PAYLOAD_READS.with(|count| count.replace(0))
}

#[cfg(test)]
pub(super) fn one_source_plan(
    conn: &Connection,
    stream: &str,
    session: [u8; 16],
    part: [u8; 16],
) -> rusqlite::Result<Vec<String>> {
    let mut query = conn.prepare(&format!("EXPLAIN QUERY PLAN {SOURCES} {ONE_PART}"))?;
    let rows = query.query_map(params![stream, session, part], |row| row.get(3))?;
    rows.collect()
}
