use super::*;

type EmptyStream = (String, Option<u64>, Option<(u64, Vec<u8>, Vec<u8>)>);

fn pending_part(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    session: [u8; 16],
) -> rusqlite::Result<Option<i64>> {
    if !takeover_live(conn, cut)? || receiver_fence(conn, session)? != Some(cut) {
        return Ok(None);
    }
    let pending = conn.query_row(
        "SELECT state='pending' FROM session_cut_parts WHERE cut_id=?1 AND session_ref=?2",
        params![cut, session],
        |r| r.get::<_, bool>(0),
    )?;
    pending.then(|| candidate(conn, cut, session)).transpose()
}

fn manifest_streams(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    session: [u8; 16],
) -> rusqlite::Result<BTreeSet<String>> {
    let row = cut_load(conn, cut)?.ok_or_else(|| index_error("missing takeover cut"))?;
    Ok(cut_items(&row)?
        .into_iter()
        .filter(|item| item.session_ref == session)
        .map(|item| item.stream)
        .collect())
}

fn empty_streams(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    named: &BTreeSet<String>,
) -> rusqlite::Result<Vec<EmptyStream>> {
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    let HistoryTables {
        floors, offsets, ..
    } = history;
    let mut query = conn.prepare_cached(&format!("SELECT inv.stream,o.end_offset,f.floor,f.sha_chaining,f.sha_tail
        FROM (SELECT stream FROM {floors} WHERE session_ref=?1 UNION SELECT stream FROM {offsets} WHERE session_ref=?1) inv
        LEFT JOIN {offsets} o ON o.session_ref=?1 AND o.stream=inv.stream
        LEFT JOIN {floors} f ON f.session_ref=?1 AND f.stream=inv.stream ORDER BY inv.stream"))?;
    let mut rows = query.query([session])?;
    let mut empty = Vec::new();
    while let Some(row) = rows.next()? {
        let stream: String = row.get(0)?;
        if named.contains(&stream) {
            continue;
        }
        let end = get_optional_unsigned(row, 1)?;
        let floor = get_optional_unsigned(row, 2)?
            .map(|floor| Ok::<_, rusqlite::Error>((floor, row.get(3)?, row.get(4)?)))
            .transpose()?;
        if end.unwrap_or(0) != 0 || floor.as_ref().is_some_and(|f| f.0 != 0) {
            return Err(store_conflict("cut_import_conflict"));
        }
        empty.push((stream, end, floor));
    }
    Ok(empty)
}

type PartRows = Vec<(i64, Vec<u8>)>;

fn local_page(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    after: Option<i64>,
) -> rusqlite::Result<PartRows> {
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    let HistoryTables { records, index, .. } = history;
    let mut query = conn.prepare_cached(&format!(
        "SELECT w.seq,length(w.bytes) FROM {records} w
        WHERE w.session_ref=?1 AND w.seq>=?2
        AND NOT EXISTS (SELECT 1 FROM {index} i WHERE i.session_ref=?1 AND i.seq=w.seq)
        AND substr(w.bytes,1,4)<>?3 ORDER BY w.seq LIMIT 256"
    ))?;
    let start = match after {
        Some(i64::MAX) => return Ok(Vec::new()),
        Some(after) => after + 1,
        None => i64::MIN,
    };
    let mut rows = query.query(params![
        session,
        start,
        engram_core::session_index::RECORD_MAGIC
    ])?;
    let mut payload = conn.prepare_cached(&format!(
        "SELECT bytes FROM {records} WHERE session_ref=?1 AND seq=?2"
    ))?;
    let mut page = Vec::new();
    let mut bytes = 0usize;
    while let Some(row) = rows.next()? {
        let size = get_unsigned::<usize>(row, 1)?;
        // Historical unframed rows have no size limit. An oversized row is
        // indivisible, so it gets its own transaction rather than being lost.
        if !page.is_empty() && bytes.saturating_add(size) > import::CHUNK_PAYLOAD {
            break;
        }
        let seq: i64 = row.get(0)?;
        let raw = payload.query_row(params![session, seq], |r| r.get(0))?;
        page.push((seq, raw));
        bytes = bytes.saturating_add(size);
    }
    Ok(page)
}

fn part_record(
    conn: &rusqlite::Connection,
    generation: i64,
    seq: i64,
    raw: &[u8],
) -> rusqlite::Result<StagedRecord> {
    let indexed: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM session_generation_record_index WHERE generation_id=?1 AND seq=?2)", params![generation, seq], |r| r.get(0))?;
    if indexed {
        return Ok(StagedRecord::Collision);
    }
    let wal = conn.query_row(
        "SELECT stage_owner IS ?3,bytes=?4 FROM session_generation_wal_records WHERE generation_id=?1 AND seq=?2",
        params![generation, seq, PART_OWNER, raw], |r| Ok((r.get::<_, bool>(0)?, r.get::<_, bool>(1)?)),
    ).optional()?;
    Ok(match wal {
        None => StagedRecord::Missing,
        Some((false, _)) => StagedRecord::Collision,
        Some((true, false)) => StagedRecord::Damaged,
        Some((true, true)) => StagedRecord::Equal,
    })
}

fn copy_empty(
    conn: &rusqlite::Connection,
    generation: i64,
    session: [u8; 16],
    empty: &[EmptyStream],
) -> rusqlite::Result<()> {
    for (stream, end, floor) in empty {
        if let Some(end) = end {
            conn.execute("INSERT INTO session_generation_stream_offsets(generation_id,session_ref,stream,end_offset) VALUES(?1,?2,?3,?4)
                ON CONFLICT(generation_id,stream) DO UPDATE SET end_offset=excluded.end_offset WHERE end_offset<>excluded.end_offset",
                params![generation, session, stream, sql_u64(*end)?])?;
        } else {
            conn.execute("DELETE FROM session_generation_stream_offsets WHERE generation_id=?1 AND stream=?2", params![generation, stream])?;
        }
        if let Some((floor, chaining, tail)) = floor {
            conn.execute("INSERT INTO session_generation_stream_floors(generation_id,session_ref,stream,floor,sha_chaining,sha_tail) VALUES(?1,?2,?3,?4,?5,?6)
                ON CONFLICT(generation_id,stream) DO UPDATE SET floor=excluded.floor,sha_chaining=excluded.sha_chaining,sha_tail=excluded.sha_tail
                WHERE floor<>excluded.floor OR sha_chaining<>excluded.sha_chaining OR sha_tail<>excluded.sha_tail",
                params![generation, session, stream, sql_u64(*floor)?, chaining, tail])?;
        } else {
            conn.execute(
                "DELETE FROM session_generation_stream_floors WHERE generation_id=?1 AND stream=?2",
                params![generation, stream],
            )?;
        }
    }
    Ok(())
}

impl EngramStore {
    /// Finish private session parts independently of stream progress. Checking
    /// the cut in each transaction lets abort interrupt both copy and repair.
    pub fn finish_hub_takeover_parts(&self, cut: [u8; 16]) -> Result<(), EngramStoreError> {
        let sessions: Vec<[u8; 16]> = self.read_staging(|conn| {
            if ReceiverMode::for_cut(conn, cut)? != ReceiverMode::Staged { return Ok(Vec::new()); }
            let mut query = conn.prepare("SELECT session_ref FROM session_cut_parts WHERE cut_id=?1 AND state='pending' ORDER BY session_ref")?;
            let rows = query.query_map([cut], |r| fixed_bytes(r.get(0)?, "invalid session part"))?.collect();
            rows
        })?;
        for session in sessions {
            self.copy_session_part(cut, session, || {})?;
        }
        Ok(())
    }

    pub(super) fn copy_session_part(
        &self,
        cut: [u8; 16],
        session: [u8; 16],
        mut on_progress: impl FnMut(),
    ) -> Result<(), EngramStoreError> {
        let mut after = None;
        let (mut verified, mut missing, mut repair) = (0, false, false);
        loop {
            let page = self.read_staging(|conn| {
                let Some(generation) = pending_part(conn, cut, session)? else {
                    return Ok(None);
                };
                let page = local_page(conn, session, after)?;
                for (seq, raw) in &page {
                    match part_record(conn, generation, *seq, raw)? {
                        StagedRecord::Equal => {
                            verified += 1;
                            repair |= missing;
                        }
                        StagedRecord::Missing => missing = true,
                        StagedRecord::Damaged => repair = true,
                        StagedRecord::Collision => {
                            return Err(store_conflict("cut_import_conflict"))
                        }
                    }
                }
                if page.is_empty() {
                    repair |= staged_counts(conn, generation, PART_OWNER)? != (verified, 0);
                }
                Ok(Some(page.last().map(|(seq, _)| *seq)))
            })?;
            let Some(page) = page else {
                return Ok(());
            };
            after = page;
            if after.is_none() {
                break;
            }
        }
        while repair {
            let removed = self.with_conn_fenced(|conn| {
                pending_part(conn, cut, session)?
                    .map(|generation| delete_owned_batch(conn, generation, PART_OWNER))
                    .transpose()
            })?;
            let Some(removed) = removed else {
                return Ok(());
            };
            repair = removed;
        }
        let mut count = 0;
        let mut bytes = 0u64;
        loop {
            let result = self.with_conn_fenced(|conn| {
                let Some(generation) = pending_part(conn, cut, session)? else { return Ok(None); };
                let page = local_page(conn, session, after)?;
                let mut high = None;
                for (seq, raw) in &page {
                    match part_record(conn, generation, *seq, raw)? {
                        StagedRecord::Equal => {}
                        StagedRecord::Missing => {
                            conn.execute("INSERT INTO session_generation_wal_records(generation_id,session_ref,seq,bytes,stage_owner) VALUES(?1,?2,?3,?4,?5)", params![generation, session, seq, raw, PART_OWNER])?;
                            high = Some(*seq);
                        }
                        StagedRecord::Damaged => return Err(index_error("staged session part changed during copy")),
                        StagedRecord::Collision => return Err(store_conflict("cut_import_conflict")),
                    }
                    count += 1;
                    bytes = bytes.saturating_add(raw.len() as u64);
                }
                let advanced = if let Some(high) = high {
                    conn.execute("UPDATE session_cut_parts SET progress_seq=?3 WHERE cut_id=?1 AND session_ref=?2 AND (progress_seq IS NULL OR progress_seq<?3)", params![cut, session, high])? != 0
                } else { false };
                Ok(Some((page.last().map(|(seq, _)| *seq), advanced)))
            })?;
            let Some((next, advanced)) = result else {
                return Ok(());
            };
            if advanced {
                on_progress();
            }
            let Some(next) = next else {
                break;
            };
            after = Some(next);
        }
        self.complete_session_part(cut, session, count, bytes, after)
    }

    fn complete_session_part(
        &self,
        cut: [u8; 16],
        session: [u8; 16],
        count: usize,
        bytes: u64,
        last_seq: Option<i64>,
    ) -> Result<(), EngramStoreError> {
        let (named, empty) = self.read_staging(|conn| {
            let named = manifest_streams(conn, cut, session)?;
            let empty = empty_streams(conn, session, &named)?;
            Ok((named, empty))
        })?;
        let allowed: Vec<_> = named
            .iter()
            .map(String::as_str)
            .chain(empty.iter().map(|row| row.0.as_str()))
            .collect();
        let allowed = serde_json::to_string(&allowed).map_err(|e| index_error(&e.to_string()))?;
        // A clear can remove an empty stream between attempts. Repair only
        // rows outside the manifest; an imported sibling can stay readable.
        for table in [
            "session_generation_stream_floors",
            "session_generation_stream_offsets",
        ] {
            loop {
                let removed = self.with_conn_fenced(|conn| {
                    let Some(generation) = pending_part(conn, cut, session)? else {return Ok(None);};
                    conn.execute(&format!("DELETE FROM {table} WHERE generation_id=?1 AND stream IN (
                        SELECT stream FROM {table} WHERE generation_id=?1 AND stream NOT IN (SELECT value FROM json_each(?2)) ORDER BY stream LIMIT 256)"),
                        params![generation, allowed]).map(Some)
                })?;
                match removed {
                    None => return Ok(()),
                    Some(0) => break,
                    Some(_) => {}
                }
            }
        }
        for page in empty.chunks(256) {
            let active = self.with_conn_fenced(|conn| {
                let Some(generation) = pending_part(conn, cut, session)? else {
                    return Ok(false);
                };
                copy_empty(conn, generation, session, page)?;
                Ok(true)
            })?;
            if !active {
                return Ok(());
            }
        }
        self.with_conn_fenced(|conn| {
            let Some(generation) = pending_part(conn, cut, session)? else {return Ok(());};
            if staged_counts(conn, generation, PART_OWNER)? != (count, 0) || empty_streams(conn, session, &named)? != empty {
                return Err(index_error("session part changed during copy"));
            }
            let inventory = serde_json::to_vec(&empty).map_err(|e| index_error(&e.to_string()))?;
            let state = serde_json::to_vec(&(count, bytes, last_seq)).map_err(|e| index_error(&e.to_string()))?;
            conn.execute("UPDATE session_cut_parts SET state='complete',stream_inventory=?3,unstreamed_state=?4 WHERE cut_id=?1 AND session_ref=?2", params![cut, session, inventory, state])?;
            maybe_taken(conn, cut)
        })
    }
}
