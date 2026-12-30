use std::path::PathBuf;

use super::*;

// SQLite encodes row keys, descriptors and secondary indexes in addition to
// the frame. Reserve room for those entries as well as the payload bytes.
pub(super) const WAL_ROW: u64 = 96;
pub(super) const INDEX_ROW: u64 = 384;

fn database_path(conn: &rusqlite::Connection) -> rusqlite::Result<PathBuf> {
    conn.path()
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| index_error("receiver store has no file path"))
}

fn local_copy_bytes(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    generation: Option<i64>,
    named: &[&str],
) -> rusqlite::Result<u64> {
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    let HistoryTables {
        records,
        index,
        floors,
        offsets,
    } = history;
    let mut statement = conn.prepare_cached(&format!(
        "SELECT COALESCE(SUM(length(w.bytes)+{WAL_ROW}),0) FROM {records} w
        WHERE w.session_ref=?1 AND NOT EXISTS (SELECT 1 FROM {index} i WHERE i.session_ref=?1 AND i.seq=w.seq)
        AND substr(w.bytes,1,4)<>?3
        AND NOT EXISTS (SELECT 1 FROM session_generation_wal_records c
            WHERE c.generation_id=?2 AND c.stage_owner=-1 AND c.seq=w.seq AND c.bytes=w.bytes)"
    ))?;
    let payload: u64 = statement.query_row(
        params![
            session,
            generation,
            engram_core::session_index::RECORD_MAGIC
        ],
        |r| get_unsigned(r, 0),
    )?;
    let named = serde_json::to_string(named).map_err(|e| index_error(&e.to_string()))?;
    let empty: u64 = conn.query_row(&format!("WITH named AS (SELECT value FROM json_each(?3)) SELECT
        (SELECT COUNT(*) FROM {offsets} o WHERE o.session_ref=?1 AND end_offset=0 AND o.stream NOT IN named AND NOT EXISTS (
            SELECT 1 FROM session_generation_stream_offsets c WHERE c.generation_id=?2 AND c.stream=o.stream AND c.end_offset=o.end_offset))+
        (SELECT COUNT(*) FROM {floors} f WHERE f.session_ref=?1 AND floor=0 AND f.stream NOT IN named AND NOT EXISTS (
            SELECT 1 FROM session_generation_stream_floors c WHERE c.generation_id=?2 AND c.stream=f.stream AND c.floor=f.floor
              AND c.sha_chaining=f.sha_chaining AND c.sha_tail=f.sha_tail))"),
        params![session, generation, named], |r| get_unsigned(r, 0))?;
    Ok(payload.saturating_add(empty.saturating_mul(INDEX_ROW)))
}

fn incoming_bytes(
    conn: &rusqlite::Connection,
    item: &HubImportItem<'_>,
    generation: Option<i64>,
) -> rusqlite::Result<u64> {
    let framing = 17 + item.stream.len() as u64;
    let owner = sql_u64(item.index)?;
    let size = 2 * INDEX_ROW; // offset and floor rows are written on publication
    let Some(generation) = generation else {
        return Ok(size
            .saturating_add(item.end_offset.saturating_sub(item.floor))
            .saturating_add(
                (item.records.len() as u64).saturating_mul(framing + WAL_ROW + INDEX_ROW),
            ));
    };
    let mut present = conn.prepare_cached("SELECT
        EXISTS(SELECT 1 FROM session_generation_wal_records WHERE generation_id=?1 AND seq=?2 AND stage_owner=?3 AND length(bytes)=?4),
        EXISTS(SELECT 1 FROM session_generation_record_index WHERE generation_id=?1 AND seq=?2 AND stage_owner=?3 AND stream=?5 AND start_offset=?6 AND end_offset=?7)")?;
    let mut start = item.floor;
    let mut size = size;
    for &(seq, end) in item.records {
        let frame = end
            .checked_sub(start)
            .ok_or_else(|| store_conflict("verify_failed"))?
            .saturating_add(framing);
        let (has_wal, has_index) = present.query_row(
            params![
                generation,
                sql_u64(seq)?,
                owner,
                sql_u64(frame)?,
                item.stream,
                sql_u64(start)?,
                sql_u64(end)?
            ],
            |r| Ok((r.get::<_, bool>(0)?, r.get::<_, bool>(1)?)),
        )?;
        if !has_wal {
            size = size.saturating_add(frame).saturating_add(WAL_ROW);
        }
        if !has_index {
            size = size.saturating_add(INDEX_ROW);
        }
        start = end;
    }
    Ok(size)
}

fn retained_prefix_bytes(
    conn: &rusqlite::Connection,
    item: &HubImportItem<'_>,
    generation: Option<i64>,
) -> rusqlite::Result<u64> {
    let live = LiveExtent::read(conn, item, None)?;
    if !live.retains_prefix(item) {
        return Ok(0);
    }
    let HistoryTables { records, index, .. } =
        resolve_history(conn, HistoryScope::Live(item.session_ref))?;
    let indexed: u64 = conn.query_row(&format!(
        "SELECT COALESCE(SUM(
          CASE WHEN c.seq IS NULL THEN {INDEX_ROW} ELSE 0 END +
          CASE WHEN w.seq IS NOT NULL AND p.seq IS NULL THEN length(w.bytes)+{WAL_ROW} ELSE 0 END
         ),0) FROM {index} i
         LEFT JOIN {records} w ON w.session_ref=?1 AND w.seq=i.seq
         LEFT JOIN session_generation_record_index c ON c.generation_id=?4 AND c.stage_owner=?5 AND c.seq=i.seq
           AND c.stream=i.stream AND c.start_offset=i.start_offset AND c.end_offset=i.end_offset
           AND c.sha_chaining=i.sha_chaining AND c.sha_tail=i.sha_tail
         LEFT JOIN session_generation_wal_records p ON p.generation_id=?4 AND p.stage_owner=?5 AND p.seq=w.seq AND p.bytes=w.bytes
         WHERE i.session_ref=?1 AND i.stream=?2 AND i.end_offset<=?3"),
        params![item.session_ref, item.stream, sql_u64(item.floor)?, generation, sql_u64(item.index)?], |r| get_unsigned(r, 0),
    )?;
    let mut total = indexed;
    visit_unindexed_wal(conn, item.session_ref, |seq, frame| {
        if frame.stream != item.stream {
            return Ok(());
        }
        let len = frame.payload.len() as u64;
        let end = frame
            .offset
            .checked_add(len)
            .ok_or_else(|| store_conflict("cut_import_conflict"))?;
        if end > item.floor {
            return Ok(());
        }
        let (has_wal, has_index): (bool, bool) = conn.query_row(&format!(
            "SELECT EXISTS(SELECT 1 FROM session_generation_wal_records p JOIN {records} w ON w.session_ref=?1 AND w.seq=p.seq
                  WHERE p.generation_id=?2 AND p.stage_owner=?3 AND p.seq=?4 AND p.bytes=w.bytes),
                 EXISTS(SELECT 1 FROM session_generation_record_index c WHERE c.generation_id=?2 AND c.stage_owner=?3
                   AND c.seq=?4 AND c.stream=?5 AND c.start_offset=?6 AND c.end_offset=?7)"),
            params![item.session_ref, generation, sql_u64(item.index)?, sql_u64(seq)?, item.stream, sql_u64(frame.offset)?, sql_u64(end)?],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if !has_wal {
            total = total.saturating_add(WAL_ROW + 17 + item.stream.len() as u64 + len);
        }
        if end > live.floor_offset() && !has_index {
            total = total.saturating_add(INDEX_ROW);
        }
        Ok(())
    })?;
    Ok(total)
}

impl EngramStore {
    /// Admission has no candidate yet. Reserve the complete copy, not just
    /// the largest stream; a local archive never needs a download spool.
    pub fn archive_restore_space(
        &self,
        manifest: &[HubImportItem<'_>],
    ) -> Result<(PathBuf, u64), EngramStoreError> {
        self.read_staging(|conn| {
            let mut size = 0u64;
            for item in manifest {
                size = size.saturating_add(incoming_bytes(conn, item, None)?);
                size = size.saturating_add(retained_prefix_bytes(conn, item, None)?);
            }
            for session in manifest
                .iter()
                .map(|item| item.session_ref)
                .collect::<BTreeSet<_>>()
            {
                let named: Vec<_> = manifest
                    .iter()
                    .filter(|item| item.session_ref == session)
                    .map(|item| item.stream)
                    .collect();
                size = size.saturating_add(local_copy_bytes(conn, session, None, &named)?);
            }
            Ok((database_path(conn)?, size))
        })
    }

    /// Remaining database growth, pending object indexes, and the last stream
    /// with durable progress. The receiver adds its disk margin and hub spool.
    #[allow(clippy::type_complexity)]
    pub fn staged_takeover_space(
        &self,
        cut: [u8; 16],
        manifest: &[HubImportItem<'_>],
    ) -> Result<Option<(PathBuf, u64, Vec<usize>, Option<usize>)>, EngramStoreError> {
        self.read_staging(|conn| {
            if ReceiverMode::for_cut(conn, cut)? != ReceiverMode::Staged { return Ok(None); }
            let mut size = 0u64;
            let mut pending = Vec::new();
            let mut started = None;
            let mut stream = conn.prepare_cached("SELECT state='imported',progress_seq IS NOT NULL OR local_progress_seq IS NOT NULL FROM session_staged_takeover_streams WHERE cut_id=?1 AND object_index=?2")?;
            for item in manifest {
                let (imported, progressed) = stream.query_row(params![cut, sql_u64(item.index)?], |r| Ok((r.get::<_, bool>(0)?, r.get::<_, bool>(1)?)))?;
                if imported || progressed { started = Some(item.index); }
                if !imported {
                    pending.push(item.index);
                    let generation = candidate(conn, cut, item.session_ref)?;
                    // A zero committed high-water mark cannot have any kept rows.
                    size = size.saturating_add(incoming_bytes(conn, item, progressed.then_some(generation))?);
                    size = size.saturating_add(retained_prefix_bytes(conn, item, progressed.then_some(generation))?);
                }
            }
            let mut parts = conn.prepare_cached("SELECT session_ref FROM session_cut_parts WHERE cut_id=?1 AND state='pending'")?;
            let mut rows = parts.query([cut])?;
            while let Some(row) = rows.next()? {
                let session = fixed_bytes(row.get(0)?, "invalid session part")?;
                let generation = candidate(conn, cut, session)?;
                let named: Vec<_> = manifest.iter().filter(|item| item.session_ref == session).map(|item| item.stream).collect();
                size = size.saturating_add(local_copy_bytes(conn, session, Some(generation), &named)?);
            }
            Ok(Some((database_path(conn)?, size, pending, started)))
        })
    }

    pub fn clear_takeover_disk_failure(&self, cut: [u8; 16]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let jobs = ReceiverMode::for_cut(conn, cut)?.jobs();
            conn.execute(&format!("UPDATE {jobs} SET failure_index=NULL,failure_code=NULL,failure_detail=NULL
                WHERE cut_id=?1 AND phase='importing' AND job_state='running' AND failure_code='receiver_disk_full'"), [cut])?;
            Ok(())
        })
    }
}
