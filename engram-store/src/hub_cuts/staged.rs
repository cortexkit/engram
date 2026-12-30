use std::io::Read;

use super::{
    import::{Record, SpoolRecords},
    *,
};

mod accept;
mod baseline;
mod join;
mod part;
mod space;
pub(super) use accept::switch_live_generations;
pub(super) use baseline::{note_clear_floor, receiver_floor};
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
    conn.execute(
        "INSERT INTO session_staged_live_revisions(session_ref,cut_id,live_generation)
         VALUES(?1,?2,(SELECT generation_id FROM session_live_generations WHERE session_ref=?1))",
        params![session, cut],
    )?;
    Ok(())
}

fn candidate(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    session: [u8; 16],
) -> rusqlite::Result<i64> {
    baseline::saved_latch(conn, cut, session)?;
    let generation: i64 = conn.query_row(
        "SELECT generation_id FROM session_cut_generations WHERE cut_id=?1 AND session_ref=?2",
        params![cut, session],
        |r| r.get(0),
    )?;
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
    attempt: Option<baseline::AttemptStamp>,
    floor: Option<(u64, Vec<u8>, Vec<u8>)>,
    stored_end: Option<u64>,
    arrived_end: u64,
    highest_seq: u64,
}

impl LiveExtent {
    fn read(
        conn: &rusqlite::Connection,
        item: &HubImportItem<'_>,
        attempt: Option<baseline::AttemptStamp>,
    ) -> rusqlite::Result<Self> {
        let session = item.session_ref;
        let history = resolve_history(conn, HistoryScope::Live(session))?;
        let floor = retention::floor_state_in(conn, &history, session, item.stream)?;
        let stored_end = baseline::live_end(conn, &history, session, item.stream)?;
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
            attempt,
            floor,
            stored_end,
            arrived_end,
            highest_seq,
        })
    }

    fn floor_offset(&self) -> u64 {
        self.floor.as_ref().map_or(0, |f| f.0)
    }

    fn floor_state(&self) -> rusqlite::Result<RunningSha256> {
        match &self.floor {
            None => Ok(RunningSha256::new()),
            Some((end, chaining, tail)) => join::state_at(*end, chaining, tail),
        }
    }

    fn retains_prefix(&self, item: &HubImportItem<'_>) -> bool {
        self.arrived_end != 0 && self.arrived_end >= item.floor && self.floor_offset() <= item.floor
    }

    fn check_coordinates(
        &self,
        conn: &rusqlite::Connection,
        item: &HubImportItem<'_>,
    ) -> rusqlite::Result<()> {
        let session = item.session_ref;
        let history = resolve_history(conn, HistoryScope::Live(session))?;
        let end = baseline::live_end(conn, &history, session, item.stream)?;
        if self.generation != history.generation()
            || !self.attempt()?.matches(conn, session)?
            || self.stored_end != end
            || self.floor != retention::floor_state_in(conn, &history, session, item.stream)?
        {
            return Err(index_error("live stream changed during staging"));
        }
        Ok(())
    }

    fn attempt(&self) -> rusqlite::Result<&baseline::AttemptStamp> {
        self.attempt
            .as_ref()
            .ok_or_else(|| index_error("missing live stream attempt stamp"))
    }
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

struct StageRow<'a> {
    seq: u64,
    raw: Option<&'a [u8]>,
    index: Option<(u64, u64, [u8; 32], &'a [u8])>,
}

impl<'a> From<&'a Record> for StageRow<'a> {
    fn from(record: &'a Record) -> Self {
        Self {
            seq: record.seq,
            raw: Some(&record.raw),
            index: Some((record.start, record.end, record.chaining, &record.tail)),
        }
    }
}

fn staged_record(
    conn: &rusqlite::Connection,
    generation: i64,
    item: &HubImportItem<'_>,
    record: &StageRow<'_>,
) -> rusqlite::Result<StagedRecord> {
    let owner = sql_u64(item.index)?;
    let seq = sql_u64(record.seq)?;
    let wal = conn.query_row(
        "SELECT stage_owner IS ?3,bytes IS ?4 FROM session_generation_wal_records WHERE generation_id=?1 AND seq=?2",
        params![generation, seq, owner, record.raw], |r| Ok((r.get::<_, bool>(0)?, r.get::<_, bool>(1)?)),
    ).optional()?;
    let (start, end, chaining, tail) = match record.index {
        Some((start, end, chaining, tail)) => (
            Some(sql_u64(start)?),
            Some(sql_u64(end)?),
            Some(chaining),
            Some(tail),
        ),
        None => (None, None, None, None),
    };
    let index = conn.query_row(
        "SELECT stage_owner IS ?3,stream=?4 AND start_offset IS ?5 AND end_offset IS ?6 AND sha_chaining IS ?7 AND sha_tail IS ?8
         FROM session_generation_record_index WHERE generation_id=?1 AND seq=?2",
        params![generation, seq, owner, item.stream, start, end, chaining, tail],
        |r| Ok((r.get::<_, bool>(0)?, r.get::<_, bool>(1)?)),
    ).optional()?;
    Ok(match (wal, index) {
        (None, None) => StagedRecord::Missing,
        (Some((false, _)), _) | (_, Some((false, _))) => StagedRecord::Collision,
        _ if wal == record.raw.map(|_| (true, true))
            && index == record.index.map(|_| (true, true)) =>
        {
            StagedRecord::Equal
        }
        _ => StagedRecord::Damaged,
    })
}

fn insert_record(
    conn: &rusqlite::Connection,
    generation: i64,
    item: &HubImportItem<'_>,
    record: &StageRow<'_>,
) -> rusqlite::Result<()> {
    let owner = sql_u64(item.index)?;
    let seq = sql_u64(record.seq)?;
    if let Some(raw) = record.raw {
        conn.execute("INSERT INTO session_generation_wal_records(generation_id,session_ref,seq,bytes,stage_owner) VALUES(?1,?2,?3,?4,?5)",
            params![generation, item.session_ref, seq, raw, owner])?;
    }
    if let Some((start, end, chaining, tail)) = record.index {
        conn.execute("INSERT INTO session_generation_record_index(generation_id,session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail,stage_owner)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![generation, item.session_ref, seq, item.stream, sql_u64(start)?, sql_u64(end)?, chaining, tail, owner])?;
    }
    Ok(())
}

#[derive(Default)]
struct StageCheck {
    matched: (usize, usize),
    expected: (usize, usize),
    missing: bool,
    repair: bool,
    collision: bool,
}

impl StageCheck {
    fn observe(&mut self, found: StagedRecord, row: &StageRow<'_>) {
        let wal = usize::from(row.raw.is_some());
        let index = usize::from(row.index.is_some());
        self.expected.0 += wal;
        self.expected.1 += index;
        match found {
            StagedRecord::Equal => {
                self.matched.0 += wal;
                self.matched.1 += index;
                self.repair |= self.missing;
            }
            StagedRecord::Missing => self.missing = true,
            StagedRecord::Damaged => self.repair = true,
            StagedRecord::Collision => self.collision = true,
        }
    }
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
    plan: &join::JoinPlan,
    expected: (usize, usize),
    name: Option<&str>,
) -> rusqlite::Result<()> {
    let owner = sql_u64(item.index)?;
    if staged_counts(conn, generation, owner)? != expected {
        return Err(index_error("staged stream changed during copy"));
    }
    conn.execute("INSERT INTO session_generation_stream_floors(generation_id,session_ref,stream,floor,sha_chaining,sha_tail) VALUES(?1,?2,?3,?4,?5,?6)
        ON CONFLICT(generation_id,stream) DO UPDATE SET floor=excluded.floor,sha_chaining=excluded.sha_chaining,sha_tail=excluded.sha_tail",
        params![generation, item.session_ref, item.stream, sql_u64(plan.floor.len())?, plan.floor.chaining_value(), plan.floor.tail()])?;
    conn.execute("INSERT INTO session_generation_stream_offsets(generation_id,session_ref,stream,end_offset) VALUES(?1,?2,?3,?4)
        ON CONFLICT(generation_id,stream) DO UPDATE SET end_offset=excluded.end_offset",
        params![generation, item.session_ref, item.stream, sql_u64(item.end_offset)?])?;
    if let Some(name) = name {
        record_receipt(conn, cut, name)?;
    }
    conn.execute("UPDATE session_staged_takeover_streams SET state='imported' WHERE cut_id=?1 AND object_index=?2", params![cut, owner])?;
    if let Some(seq) = plan.lowest_new_seq {
        conn.execute(
            "UPDATE session_cut_parts SET lowest_new_seq=min(COALESCE(lowest_new_seq,?3),?3)
            WHERE cut_id=?1 AND session_ref=?2",
            params![cut, item.session_ref, sql_u64(seq)?],
        )?;
    }
    maybe_taken(conn, cut)
}

fn write_stage_row(
    conn: &rusqlite::Connection,
    generation: i64,
    item: &HubImportItem<'_>,
    row: &StageRow<'_>,
) -> rusqlite::Result<bool> {
    match staged_record(conn, generation, item, row)? {
        StagedRecord::Equal => Ok(false),
        StagedRecord::Missing => {
            insert_record(conn, generation, item, row)?;
            Ok(true)
        }
        StagedRecord::Collision => Err(store_conflict("cut_import_conflict")),
        StagedRecord::Damaged => Err(index_error("staged stream changed during copy")),
    }
}

fn advance_stage(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    owner: i64,
    high: Option<u64>,
    local: bool,
) -> rusqlite::Result<bool> {
    let Some(high) = high else {
        return Ok(false);
    };
    let column = if local {
        "local_progress_seq"
    } else {
        "progress_seq"
    };
    Ok(conn.execute(
        &format!(
            "UPDATE session_staged_takeover_streams SET {column}=?3
        WHERE cut_id=?1 AND object_index=?2 AND ({column} IS NULL OR {column}<?3)"
        ),
        params![cut, owner, sql_u64(high)?],
    )? != 0)
}

fn maybe_taken(conn: &rusqlite::Connection, cut: [u8; 16]) -> rusqlite::Result<()> {
    let ready: bool = conn.query_row("SELECT EXISTS (SELECT 1 FROM session_staged_takeover_jobs
        WHERE cut_id=?1 AND phase='importing' AND manifest_verified=1
        AND NOT EXISTS (SELECT 1 FROM session_staged_takeover_streams WHERE cut_id=?1 AND state='pending')
        AND NOT EXISTS (SELECT 1 FROM session_cut_parts WHERE cut_id=?1 AND state='pending'))", [cut], |r| r.get(0))?;
    if ready && baseline::requeue_changed(conn, cut)? {
        conn.execute("UPDATE session_cut_parts AS p SET lowest_new_seq=(
            SELECT MIN(b.lowest_new_seq) FROM session_cut_stream_baselines b WHERE b.cut_id=p.cut_id AND b.session_ref=p.session_ref)
            WHERE cut_id=?1", [cut])?;
        conn.execute(
            "UPDATE session_staged_takeover_jobs SET phase='taken' WHERE cut_id=?1",
            [cut],
        )?;
    }
    Ok(())
}

impl EngramStore {
    pub(super) fn read_staging<T>(
        &self,
        read: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T>,
    ) -> Result<T, EngramStoreError> {
        Ok(self.inner.with_read_snapshot(|conn| Ok(read(conn)))??)
    }

    fn repair_invalidated(&self, cut: [u8; 16], session: [u8; 16]) -> Result<(), EngramStoreError> {
        // Clear invalidated owners before checking collisions, so a stale
        // local row in one stream cannot block the replay of a sibling.
        while self.with_conn_fenced(|conn| {
            if !takeover_live(conn, cut)? || receiver_fence(conn, session)? != Some(cut) {
                return Ok(false);
            }
            let generation = candidate(conn, cut, session)?;
            let row = cut_load(conn, cut)?.ok_or_else(|| index_error("missing takeover cut"))?;
            for item in cut_items(&row)?.iter().filter(|item| item.session_ref == session) {
                let owner = *row.hub_stream_indexes.get(&hub_floor_key(item))
                    .ok_or_else(|| index_error("missing staged object index"))?;
                let owner = sql_u64(owner)?;
                let rebuild: bool = conn.query_row("SELECT rebuild FROM session_staged_takeover_streams
                    WHERE cut_id=?1 AND object_index=?2 AND state='pending'", params![cut, owner], |r| r.get(0))
                    .optional()?.unwrap_or(false);
                if rebuild {
                    if !delete_owned_batch(conn, generation, owner)? {
                        conn.execute("UPDATE session_staged_takeover_streams SET rebuild=0 WHERE cut_id=?1 AND object_index=?2", params![cut, owner])?;
                    }
                    return Ok(true);
                }
            }
            let rebuild: bool = conn.query_row("SELECT rebuild FROM session_cut_parts
                WHERE cut_id=?1 AND session_ref=?2 AND state='pending'", params![cut, session], |r| r.get(0))
                .optional()?.unwrap_or(false);
            if rebuild && !delete_owned_batch(conn, generation, PART_OWNER)? {
                conn.execute("UPDATE session_cut_parts SET rebuild=0 WHERE cut_id=?1 AND session_ref=?2", params![cut, session])?;
            }
            Ok(rebuild)
        })? {}
        Ok(())
    }

    fn check_local_join(
        &self,
        cut: [u8; 16],
        item: &HubImportItem<'_>,
        live: &LiveExtent,
        check: &mut StageCheck,
    ) -> Result<Option<join::JoinPlan>, EngramStoreError> {
        let mut plan = join::JoinPlan::new(live, item)?;
        let mut prefix = join::Prefix::new(live)?;
        let mut cursor = Some(0);
        while let Some(after) = cursor {
            let page = self.read_staging(|conn| {
                let Some(generation) = pending_stream(conn, cut, item)? else {
                    return Ok(None);
                };
                live.check_coordinates(conn, item)?;
                let (rows, next) =
                    join::local_page(conn, item.session_ref, item.stream, after, None)?;
                for mut row in rows {
                    plan.observe(live, item, &row)?;
                    if plan.retain_prefix && row.end <= item.floor {
                        prefix.prove(live, item, &mut row)?;
                        let record = row.staged();
                        check.observe(staged_record(conn, generation, item, &record)?, &record);
                    }
                }
                Ok(Some(next))
            })?;
            let Some(next) = page else {
                return Ok(None);
            };
            cursor = next;
        }
        if plan.retain_prefix {
            prefix.finish(item)?;
        }
        Ok(Some(plan))
    }

    fn copy_join_prefix(
        &self,
        cut: [u8; 16],
        item: &HubImportItem<'_>,
        live: &LiveExtent,
        on_progress: &mut impl FnMut(),
    ) -> Result<bool, EngramStoreError> {
        let mut prefix = join::Prefix::new(live)?;
        let owner = sql_u64(item.index)?;
        let mut cursor = Some(0);
        while let Some(after) = cursor {
            let page = self.with_conn_fenced(|conn| {
                let Some(generation) = pending_stream(conn, cut, item)? else {
                    return Ok(None);
                };
                live.check_coordinates(conn, item)?;
                let (rows, next) =
                    join::local_page(conn, item.session_ref, item.stream, after, Some(item.floor))?;
                let mut high = None;
                for mut row in rows {
                    prefix.prove(live, item, &mut row)?;
                    if write_stage_row(conn, generation, item, &row.staged())? {
                        high = Some(row.seq);
                    }
                }
                Ok(Some((next, advance_stage(conn, cut, owner, high, true)?)))
            })?;
            let Some((next, advanced)) = page else {
                return Ok(false);
            };
            if advanced {
                on_progress();
            }
            cursor = next;
        }
        prefix.finish(item)?;
        Ok(true)
    }

    pub(super) fn import_staged_stream<'a, 'b, R: Read>(
        &self,
        cut: [u8; 16],
        item: &'a HubImportItem<'b>,
        name: Option<&str>,
        mut open: impl FnMut() -> rusqlite::Result<SpoolRecords<'a, 'b, R>>,
        mut on_progress: impl FnMut(),
    ) -> Result<bool, EngramStoreError> {
        self.repair_invalidated(cut, item.session_ref)?;
        let Some(extent) = self.read_staging(|conn| {
            pending_stream(conn, cut, item)?
                .map(|_| {
                    LiveExtent::read(
                        conn,
                        item,
                        Some(baseline::AttemptStamp::read(conn, item.session_ref)?),
                    )
                })
                .transpose()
        })?
        else {
            return Ok(false);
        };
        let owner = sql_u64(item.index)?;
        let mut check = StageCheck::default();
        let mut plan = self.check_local_join(cut, item, &extent, &mut check);
        let mut spool = open()?;
        let mut matched = 0;
        let mut found_floor = false;
        loop {
            let (records, last) = spool.staged_chunk()?;
            // Finish authenticating even when the local copy disagrees with
            // the manifest. An unauthentic stream is not a history conflict.
            if let Ok(Some(ref mut join)) = plan {
                match self.read_staging(|conn| {
                    let Some(generation) = pending_stream(conn, cut, item)? else {
                        return Ok(false);
                    };
                    extent.check_coordinates(conn, item)?;
                    for record in &records {
                        if join::live_match(conn, item, record)? {
                            matched += usize::from(record.end > item.floor);
                        } else if join.lowest_new_seq.is_none() {
                            join.lowest_new_seq = Some(record.seq);
                        }
                        if join.reopen && record.end == extent.floor_offset() {
                            let floor = extent.floor_state()?;
                            found_floor |= record.chaining == floor.chaining_value()
                                && record.tail == floor.tail();
                        }
                        let row = StageRow::from(record);
                        check.observe(staged_record(conn, generation, item, &row)?, &row);
                    }
                    if last {
                        check.repair |= staged_counts(conn, generation, owner)? != check.matched;
                    }
                    Ok(true)
                }) {
                    Ok(true) => {}
                    Ok(false) => return Ok(false),
                    Err(error) => plan = Err(error),
                }
            }
            if last {
                break;
            }
        }
        let Some(plan) = plan? else {
            return Ok(false);
        };
        if check.collision || matched != plan.overlap_rows || (plan.reopen && !found_floor) {
            return Err(store_conflict("cut_import_conflict").into());
        }
        let active = self.with_conn_fenced(|conn| {
            if pending_stream(conn, cut, item)?.is_none() {
                return Ok(false);
            }
            extent.check_coordinates(conn, item)?;
            plan.store(conn, cut, &extent, item)?;
            Ok(true)
        })?;
        if !active {
            return Ok(false);
        }
        while check.repair {
            let removed = self.with_conn_fenced(|conn| {
                let Some(generation) = pending_stream(conn, cut, item)? else {
                    return Ok(None);
                };
                extent.check_coordinates(conn, item)?;
                delete_owned_batch(conn, generation, owner).map(Some)
            })?;
            let Some(removed) = removed else {
                return Ok(false);
            };
            check.repair = removed;
        }
        if plan.retain_prefix && !self.copy_join_prefix(cut, item, &extent, &mut on_progress)? {
            return Ok(false);
        }

        let mut spool = open()?;
        loop {
            let (records, last) = spool.staged_chunk()?;
            let committed = self.with_conn_fenced(|conn| {
                let Some(generation) = pending_stream(conn, cut, item)? else {
                    return Ok(None);
                };
                extent.check_coordinates(conn, item)?;
                let mut high = None;
                for record in &records {
                    let row = StageRow::from(record);
                    if write_stage_row(conn, generation, item, &row)? {
                        high = Some(row.seq);
                    }
                }
                let advanced = advance_stage(conn, cut, owner, high, false)?;
                if last {
                    publish(conn, cut, generation, item, &plan, check.expected, name)?;
                }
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
        }
    }
}
