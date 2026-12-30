use std::io::Read;

use super::{
    import::{Record, SpoolRecords},
    *,
};

mod part;
mod space;
#[cfg(test)]
mod tests;

// The session part owns only WAL rows with no stream. Other owners are the
// manifest object indexes, independent of the bytes or index row being repaired.
const PART_OWNER: i64 = -1;
pub(super) const RECORD_ROW_OVERHEAD: usize = (space::WAL_ROW + space::INDEX_ROW) as usize;

pub(super) fn bind_candidate(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    session: [u8; 16],
) -> rusqlite::Result<()> {
    let generation: i64 = conn.query_row(
        "INSERT INTO session_history_generations(session_ref) VALUES(?1) RETURNING generation_id",
        [session],
        |r| r.get(0),
    )?;
    conn.execute(
        "INSERT INTO session_cut_generations(cut_id,session_ref,generation_id,hub_latch_cut_id)
         VALUES(?1,?2,?3,(SELECT cut_id FROM session_hub_latches WHERE session_ref=?2))",
        params![cut, session, generation],
    )?;
    conn.execute(
        "INSERT INTO session_cut_parts(cut_id,session_ref,state) VALUES(?1,?2,'pending')",
        params![cut, session],
    )?;
    Ok(())
}

fn candidate(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    session: [u8; 16],
) -> rusqlite::Result<i64> {
    let (generation, latch_matches): (i64, bool) = conn.query_row(
        "SELECT b.generation_id,b.hub_latch_cut_id IS (SELECT cut_id FROM session_hub_latches WHERE session_ref=?2)
         FROM session_cut_generations b WHERE b.cut_id=?1 AND b.session_ref=?2",
        params![cut, session], |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if !latch_matches {
        return Err(store_conflict("cut_import_conflict"));
    }
    let live = resolve_history(conn, HistoryScope::Live(session))?.generation();
    let bound = resolve_history(conn, HistoryScope::Cut(session, cut))?.generation();
    if bound.sql_id() != Some(generation) || bound == live {
        return Err(index_error(
            "staging requires a private candidate generation",
        ));
    }
    Ok(generation)
}

fn pending_stream(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    item: &HubImportItem<'_>,
) -> rusqlite::Result<Option<i64>> {
    if !takeover_live(conn, cut)? || receiver_fence(conn, item.session_ref)? != Some(cut) {
        return Ok(None);
    }
    let row = cut_load(conn, cut)?.ok_or_else(|| index_error("missing takeover cut"))?;
    let canonical = CutItem {
        session_ref: item.session_ref,
        stream: item.stream.to_owned(),
        end_offset: item.end_offset,
        digest: item.digest,
    };
    if row.hub_stream_indexes.get(&hub_floor_key(&canonical)) != Some(&item.index)
        || row.hub_manifest_floor(&canonical).ok() != Some(item.floor)
        || row.hub_seq_heads.get(&cut_hex(&item.session_ref)) != Some(&item.seq_head)
        || !cut_items(&row)?.contains(&canonical)
    {
        return Err(store_conflict("verify_failed"));
    }
    let pending = conn.query_row(
        "SELECT state='pending' FROM session_staged_takeover_streams WHERE cut_id=?1 AND object_index=?2",
        params![cut, sql_u64(item.index)?], |r| r.get::<_, bool>(0),
    )?;
    pending
        .then(|| candidate(conn, cut, item.session_ref))
        .transpose()
}

#[derive(PartialEq, Eq)]
struct LiveExtent {
    generation: SessionHistoryGeneration,
    floor: Option<(u64, Vec<u8>, Vec<u8>)>,
    stored_end: Option<u64>,
    arrived_end: u64,
    highest_seq: u64,
}

impl LiveExtent {
    fn read(conn: &rusqlite::Connection, item: &HubImportItem<'_>) -> rusqlite::Result<Self> {
        let session = item.session_ref;
        let history = resolve_history(conn, HistoryScope::Live(session))?;
        let floor = retention::floor_state_in(conn, &history, session, item.stream)?;
        let stored_end = conn
            .query_row(
                &format!(
                    "SELECT end_offset FROM {} WHERE session_ref=?1 AND stream=?2",
                    history.offsets
                ),
                params![session, item.stream],
                |r| get_unsigned(r, 0),
            )
            .optional()?;
        let (indexed_end, mut highest_seq) = conn.query_row(
            &format!("SELECT COALESCE(MAX(end_offset),0),COALESCE(MAX(seq),0) FROM {} WHERE session_ref=?1 AND stream=?2", history.index),
            params![session, item.stream], |r| Ok((get_unsigned::<u64>(r, 0)?, get_unsigned::<u64>(r, 1)?)),
        )?;
        let mut arrived_end = indexed_end.max(floor.as_ref().map_or(0, |f| f.0));
        visit_unindexed_wal(conn, session, |seq, frame| {
            if frame.stream == item.stream {
                arrived_end = arrived_end.max(
                    frame
                        .offset
                        .checked_add(frame.payload.len() as u64)
                        .ok_or_else(|| store_conflict("cut_import_conflict"))?,
                );
                highest_seq = highest_seq.max(seq);
            }
            Ok(())
        })?;
        Ok(Self {
            generation: history.generation(),
            floor,
            stored_end,
            arrived_end,
            highest_seq,
        })
    }

    fn store(
        &self,
        conn: &rusqlite::Connection,
        cut: [u8; 16],
        item: &HubImportItem<'_>,
    ) -> rusqlite::Result<()> {
        let (floor, chaining, tail) = self.floor.clone().unwrap_or_else(|| {
            (
                0,
                RunningSha256::new().chaining_value().to_vec(),
                Vec::new(),
            )
        });
        // The empty live extent has the same state at its floor and arrived end.
        conn.execute(
            "INSERT INTO session_cut_stream_baselines(cut_id,session_ref,stream,live_floor,floor_sha_chaining,floor_sha_tail,stored_end,
                arrived_end,arrived_sha_chaining,arrived_sha_tail,highest_local_seq,payload_present_from,payload_present_count,payload_present_bytes)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?5,?6,?9,?4,0,0)
             ON CONFLICT(cut_id,session_ref,stream) DO UPDATE SET live_floor=excluded.live_floor,
                floor_sha_chaining=excluded.floor_sha_chaining,floor_sha_tail=excluded.floor_sha_tail,stored_end=excluded.stored_end,
                arrived_end=excluded.arrived_end,arrived_sha_chaining=excluded.arrived_sha_chaining,arrived_sha_tail=excluded.arrived_sha_tail,
                highest_local_seq=excluded.highest_local_seq,payload_present_from=excluded.payload_present_from,
                payload_present_count=0,payload_present_bytes=0",
            params![cut, item.session_ref, item.stream, sql_u64(floor)?, chaining, tail, self.stored_end.map(sql_u64).transpose()?, sql_u64(self.arrived_end)?, sql_u64(self.highest_seq)?],
        )?;
        Ok(())
    }

    fn check_coordinates(
        &self,
        conn: &rusqlite::Connection,
        item: &HubImportItem<'_>,
    ) -> rusqlite::Result<()> {
        let session = item.session_ref;
        let history = resolve_history(conn, HistoryScope::Live(session))?;
        let end = conn
            .query_row(
                &format!(
                    "SELECT end_offset FROM {} WHERE session_ref=?1 AND stream=?2",
                    history.offsets
                ),
                params![session, item.stream],
                |r| get_unsigned(r, 0),
            )
            .optional()?;
        if self.generation != history.generation()
            || self.stored_end != end
            || self.floor != retention::floor_state_in(conn, &history, session, item.stream)?
        {
            return Err(index_error("live stream changed during staging"));
        }
        Ok(())
    }
}

struct StreamPlan {
    floor: u64,
}

fn plan_stream(live: &LiveExtent, incoming: &HubImportItem<'_>) -> rusqlite::Result<StreamPlan> {
    if live.arrived_end != 0 || live.highest_seq != 0 {
        // Until the incoming stream is proved compatible with the live copy,
        // retry without modifying or discarding live history.
        return Err(index_error(
            "no staged copy plan for a nonempty local stream",
        ));
    }
    if live.stored_end.is_some_and(|end| end > incoming.end_offset) {
        return Err(store_conflict("cut_import_conflict"));
    }
    Ok(StreamPlan {
        floor: incoming.floor,
    })
}

fn delete_owned_batch(
    conn: &rusqlite::Connection,
    generation: i64,
    owner: i64,
) -> rusqlite::Result<bool> {
    let mut removed = false;
    // Drop payloads individually: one frame can occupy most of the chunk.
    let mut query = conn.prepare_cached(
        "SELECT seq,length(bytes) FROM session_generation_wal_records
        WHERE generation_id=?1 AND stage_owner=?2 ORDER BY seq LIMIT 256",
    )?;
    let mut rows = query.query(params![generation, owner])?;
    let mut keys = Vec::new();
    let mut bytes = 0usize;
    while let Some(row) = rows.next()? {
        let size = get_unsigned::<usize>(row, 1)?;
        if !keys.is_empty() && bytes.saturating_add(size) > import::CHUNK_PAYLOAD {
            break;
        }
        keys.push(row.get::<_, i64>(0)?);
        bytes = bytes.saturating_add(size);
    }
    for seq in keys {
        conn.execute("DELETE FROM session_generation_wal_records WHERE generation_id=?1 AND seq=?2 AND stage_owner=?3", params![generation, seq, owner])?;
        removed = true;
    }
    removed |= conn.execute("DELETE FROM session_generation_record_index WHERE generation_id=?1 AND seq IN (
            SELECT seq FROM session_generation_record_index WHERE generation_id=?1 AND stage_owner=?2 ORDER BY seq LIMIT 256)",
        params![generation, owner],
    )? != 0;
    Ok(removed)
}

enum StagedRecord {
    Missing,
    Equal,
    Damaged,
    Collision,
}

fn staged_record(
    conn: &rusqlite::Connection,
    generation: i64,
    item: &HubImportItem<'_>,
    record: &Record,
) -> rusqlite::Result<StagedRecord> {
    let owner = sql_u64(item.index)?;
    let seq = sql_u64(record.seq)?;
    let wal = conn.query_row(
        "SELECT stage_owner IS ?3,bytes=?4 FROM session_generation_wal_records WHERE generation_id=?1 AND seq=?2",
        params![generation, seq, owner, record.raw], |r| Ok((r.get::<_, bool>(0)?, r.get::<_, bool>(1)?)),
    ).optional()?;
    let index = conn.query_row(
        "SELECT stage_owner IS ?3,stream=?4 AND start_offset=?5 AND end_offset=?6 AND sha_chaining=?7 AND sha_tail=?8
         FROM session_generation_record_index WHERE generation_id=?1 AND seq=?2",
        params![generation, seq, owner, item.stream, sql_u64(record.start)?, sql_u64(record.end)?, record.chaining, record.tail],
        |r| Ok((r.get::<_, bool>(0)?, r.get::<_, bool>(1)?)),
    ).optional()?;
    Ok(match (wal, index) {
        (None, None) => StagedRecord::Missing,
        (Some((false, _)), _) | (_, Some((false, _))) => StagedRecord::Collision,
        (Some((true, true)), Some((true, true))) => StagedRecord::Equal,
        _ => StagedRecord::Damaged,
    })
}

fn insert_record(
    conn: &rusqlite::Connection,
    generation: i64,
    item: &HubImportItem<'_>,
    record: &Record,
) -> rusqlite::Result<()> {
    let owner = sql_u64(item.index)?;
    let seq = sql_u64(record.seq)?;
    conn.execute("INSERT INTO session_generation_wal_records(generation_id,session_ref,seq,bytes,stage_owner) VALUES(?1,?2,?3,?4,?5)",
        params![generation, item.session_ref, seq, record.raw, owner])?;
    conn.execute("INSERT INTO session_generation_record_index(generation_id,session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail,stage_owner)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![generation, item.session_ref, seq, item.stream, sql_u64(record.start)?, sql_u64(record.end)?, record.chaining, record.tail, owner])?;
    Ok(())
}

fn staged_counts(
    conn: &rusqlite::Connection,
    generation: i64,
    owner: i64,
) -> rusqlite::Result<(usize, usize)> {
    conn.query_row("SELECT
        (SELECT COUNT(*) FROM session_generation_wal_records WHERE generation_id=?1 AND stage_owner=?2),
        (SELECT COUNT(*) FROM session_generation_record_index WHERE generation_id=?1 AND stage_owner=?2)",
        params![generation, owner], |r| Ok((get_unsigned(r, 0)?, get_unsigned(r, 1)?)))
}

fn publish(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    generation: i64,
    item: &HubImportItem<'_>,
    plan: &StreamPlan,
    name: Option<&str>,
) -> rusqlite::Result<()> {
    let owner = sql_u64(item.index)?;
    if staged_counts(conn, generation, owner)? != (item.records.len(), item.records.len()) {
        return Err(index_error("staged stream changed during copy"));
    }
    conn.execute("INSERT INTO session_generation_stream_floors(generation_id,session_ref,stream,floor,sha_chaining,sha_tail) VALUES(?1,?2,?3,?4,?5,?6)",
        params![generation, item.session_ref, item.stream, sql_u64(plan.floor)?, item.chaining, item.tail])?;
    conn.execute("INSERT INTO session_generation_stream_offsets(generation_id,session_ref,stream,end_offset) VALUES(?1,?2,?3,?4)",
        params![generation, item.session_ref, item.stream, sql_u64(item.end_offset)?])?;
    if let Some(name) = name {
        record_receipt(conn, cut, name)?;
    }
    conn.execute("UPDATE session_staged_takeover_streams SET state='imported' WHERE cut_id=?1 AND object_index=?2", params![cut, owner])?;
    if let Some((seq, _)) = item.records.first() {
        conn.execute("UPDATE session_cut_parts SET lowest_new_seq=min(COALESCE(lowest_new_seq,?3),?3) WHERE cut_id=?1 AND session_ref=?2",
            params![cut, item.session_ref, sql_u64(*seq)?])?;
    }
    maybe_taken(conn, cut)
}

fn maybe_taken(conn: &rusqlite::Connection, cut: [u8; 16]) -> rusqlite::Result<()> {
    conn.execute("UPDATE session_staged_takeover_jobs SET phase='taken'
        WHERE cut_id=?1 AND phase='importing' AND manifest_verified=1
        AND NOT EXISTS (SELECT 1 FROM session_staged_takeover_streams WHERE cut_id=?1 AND state='pending')
        AND NOT EXISTS (SELECT 1 FROM session_cut_parts WHERE cut_id=?1 AND state='pending')", [cut])?;
    Ok(())
}

impl EngramStore {
    fn read_staging<T>(
        &self,
        read: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T>,
    ) -> Result<T, EngramStoreError> {
        Ok(self.inner.with_read_snapshot(|conn| Ok(read(conn)))??)
    }

    pub(super) fn import_staged_stream<'a, 'b, R: Read>(
        &self,
        cut: [u8; 16],
        item: &'a HubImportItem<'b>,
        name: Option<&str>,
        mut open: impl FnMut() -> rusqlite::Result<SpoolRecords<'a, 'b, R>>,
        mut on_progress: impl FnMut(),
    ) -> Result<bool, EngramStoreError> {
        let Some(extent) = self.read_staging(|conn| {
            pending_stream(conn, cut, item)?
                .map(|_| LiveExtent::read(conn, item))
                .transpose()
        })?
        else {
            return Ok(false);
        };
        let owner = sql_u64(item.index)?;
        let mut spool = open()?;
        let (mut verified, mut missing, mut repair, mut collision) = (0, false, false, false);
        loop {
            let (records, last) = spool.staged_chunk()?;
            let active = self.read_staging(|conn| {
                let Some(generation) = pending_stream(conn, cut, item)? else {
                    return Ok(false);
                };
                for record in &records {
                    match staged_record(conn, generation, item, record)? {
                        StagedRecord::Equal => {
                            verified += 1;
                            repair |= missing;
                        }
                        StagedRecord::Missing => missing = true,
                        StagedRecord::Damaged => repair = true,
                        StagedRecord::Collision => collision = true,
                    }
                }
                if last {
                    repair |= staged_counts(conn, generation, owner)? != (verified, verified);
                }
                Ok(true)
            })?;
            if !active {
                return Ok(false);
            }
            if last {
                break;
            }
        }
        if collision {
            return Err(store_conflict("cut_import_conflict").into());
        }
        let plan = plan_stream(&extent, item)?;
        while repair {
            let removed = self.with_conn_fenced(|conn| {
                pending_stream(conn, cut, item)?
                    .map(|generation| delete_owned_batch(conn, generation, owner))
                    .transpose()
            })?;
            let Some(removed) = removed else {
                return Ok(false);
            };
            repair = removed;
        }

        let mut spool = open()?;
        let mut first = true;
        loop {
            let (records, last) = spool.staged_chunk()?;
            let committed = self.with_conn_fenced(|conn| {
                let Some(generation) = pending_stream(conn, cut, item)? else { return Ok(None); };
                extent.check_coordinates(conn, item)?;
                if first {
                    extent.store(conn, cut, item)?;
                }
                let mut high = None;
                for record in &records {
                    match staged_record(conn, generation, item, record)? {
                        StagedRecord::Equal => {}
                        StagedRecord::Missing => {
                            insert_record(conn, generation, item, record)?;
                            high = Some(sql_u64(record.seq)?);
                        }
                        StagedRecord::Collision => return Err(store_conflict("cut_import_conflict")),
                        StagedRecord::Damaged => return Err(index_error("staged stream changed during copy")),
                    }
                }
                let advanced = if let Some(high) = high {
                    conn.execute("UPDATE session_staged_takeover_streams SET progress_seq=?3 WHERE cut_id=?1 AND object_index=?2 AND (progress_seq IS NULL OR progress_seq<?3)", params![cut, owner, high])? != 0
                } else { false };
                if last { publish(conn, cut, generation, item, &plan, name)?; }
                Ok(Some(advanced || last))
            })?;
            let Some(progressed) = committed else {
                return Ok(false);
            };
            if progressed {
                on_progress();
            }
            if last {
                return Ok(true);
            }
            first = false;
        }
    }
}
