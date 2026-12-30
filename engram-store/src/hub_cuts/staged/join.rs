use super::*;

fn conflict() -> rusqlite::Error {
    store_conflict("cut_import_conflict")
}

pub(super) fn state_at(end: u64, chaining: &[u8], tail: &[u8]) -> rusqlite::Result<RunningSha256> {
    RunningSha256::from_parts(chaining.try_into().map_err(|_| conflict())?, tail, end)
        .ok_or_else(conflict)
}

pub(super) struct LocalRow {
    pub(super) seq: u64,
    pub(super) start: u64,
    pub(super) end: u64,
    pub(super) raw: Option<Vec<u8>>,
    state: Option<RunningSha256>,
}

impl LocalRow {
    fn payload(&self, stream: &str) -> rusqlite::Result<Option<&[u8]>> {
        self.raw
            .as_deref()
            .map(|bytes| {
                let frame = parse_unindexed_wal_frame(bytes)?.ok_or_else(conflict)?;
                if frame.stream != stream
                    || frame.offset != self.start
                    || self.start.checked_add(frame.payload.len() as u64) != Some(self.end)
                {
                    return Err(conflict());
                }
                Ok(frame.payload)
            })
            .transpose()
    }

    pub(super) fn staged(&self) -> StageRow<'_> {
        StageRow {
            seq: self.seq,
            raw: self.raw.as_deref(),
            index: self
                .state
                .as_ref()
                .map(|state| (self.start, self.end, state.chaining_value(), state.tail())),
        }
    }
}

/// Page indexed rows and legacy frames together in sequence order. Read the
/// sizes before the payloads so a page holds at most one chunk of local data.
pub(super) fn local_page(
    conn: &rusqlite::Connection,
    item: &HubImportItem<'_>,
    after: u64,
    through: Option<u64>,
) -> rusqlite::Result<(Vec<LocalRow>, Option<u64>)> {
    let HistoryTables { records, index, .. } =
        resolve_history(conn, HistoryScope::Live(item.session_ref))?;
    let mut keys = conn.prepare_cached(&format!(
        "SELECT i.seq,length(w.bytes),i.start_offset,i.end_offset,i.sha_chaining,i.sha_tail
         FROM {index} i LEFT JOIN {records} w ON w.session_ref=?1 AND w.seq=i.seq
         WHERE i.session_ref=?1 AND i.stream=?2 AND i.seq>?3 AND i.end_offset<=?5
         UNION ALL
         SELECT w.seq,length(w.bytes),NULL,NULL,NULL,NULL FROM {records} w
         WHERE w.session_ref=?1 AND w.seq>?3 AND substr(w.bytes,1,4)=?4
           AND NOT EXISTS (SELECT 1 FROM {index} i WHERE i.session_ref=?1 AND i.seq=w.seq)
         ORDER BY 1 LIMIT 256"
    ))?;
    let through = through.map(sql_u64).transpose()?.unwrap_or(i64::MAX);
    let mut rows = keys.query(params![
        item.session_ref,
        item.stream,
        sql_u64(after)?,
        engram_core::session_index::RECORD_MAGIC,
        through
    ])?;
    let mut wal = conn.prepare_cached(&format!(
        "SELECT bytes FROM {records} WHERE session_ref=?1 AND seq=?2"
    ))?;
    let (mut cursor, mut bytes, mut count) = (after, 0usize, 0);
    let mut page = Vec::new();
    while let Some(row) = rows.next()? {
        let length = get_optional_unsigned::<usize>(row, 1)?;
        let size = length
            .unwrap_or_default()
            .saturating_add(RECORD_ROW_OVERHEAD);
        if count != 0 && bytes.saturating_add(size) > import::CHUNK_PAYLOAD {
            return Ok((page, Some(cursor)));
        }
        let seq = get_unsigned(row, 0)?;
        let raw: Option<Vec<u8>> = length
            .map(|_| wal.query_row(params![item.session_ref, sql_u64(seq)?], |r| r.get(0)))
            .transpose()?;
        cursor = seq;
        count += 1;
        bytes = bytes.saturating_add(size);
        if let Some(end) = get_optional_unsigned(row, 3)? {
            let chaining: Vec<u8> = row.get(4)?;
            let tail: Vec<u8> = row.get(5)?;
            page.push(LocalRow {
                seq,
                start: get_unsigned(row, 2)?,
                end,
                raw,
                state: Some(state_at(end, &chaining, &tail)?),
            });
        } else if let Some(frame) = raw
            .as_deref()
            .map(parse_unindexed_wal_frame)
            .transpose()?
            .flatten()
        {
            if frame.stream == item.stream {
                let start = frame.offset;
                let end = start
                    .checked_add(frame.payload.len() as u64)
                    .ok_or_else(conflict)?;
                if end <= through as u64 {
                    page.push(LocalRow {
                        seq,
                        start,
                        end,
                        raw,
                        state: None,
                    });
                }
            }
        }
    }
    Ok((page, (count == 256).then_some(cursor)))
}

pub(super) struct Prefix {
    running: RunningSha256,
}

impl Prefix {
    pub(super) fn new(live: &LiveExtent) -> rusqlite::Result<Self> {
        Ok(Self {
            running: live.floor_state()?,
        })
    }

    pub(super) fn prove(
        &mut self,
        live: &LiveExtent,
        item: &HubImportItem<'_>,
        row: &mut LocalRow,
    ) -> rusqlite::Result<()> {
        if item.records.binary_search_by_key(&row.seq, |r| r.0).is_ok() {
            return Err(conflict());
        }
        // These are leftovers of a pending deletion, not part of the proof.
        if row.end <= live.floor_offset() {
            return Ok(());
        }
        if row.start != self.running.len()
            || row.start >= row.end
            || row.seq > item.seq_head
            || item
                .records
                .first()
                .is_some_and(|(first, _)| row.seq >= *first)
        {
            return Err(conflict());
        }
        if let Some(payload) = row.payload(item.stream)? {
            self.running.update(payload);
            if let Some(ref state) = row.state {
                if *state != self.running {
                    return Err(conflict());
                }
            } else {
                row.state = Some(self.running.clone());
            }
        } else {
            self.running = row.state.clone().ok_or_else(conflict)?;
        }
        Ok(())
    }

    pub(super) fn finish(&self, item: &HubImportItem<'_>) -> rusqlite::Result<()> {
        if item.floor > 0 && self.running != state_at(item.floor, &item.chaining, item.tail)? {
            return Err(conflict());
        }
        Ok(())
    }
}

pub(super) struct JoinPlan {
    pub(super) floor: RunningSha256,
    pub(super) retain_prefix: bool,
    pub(super) reopen: bool,
    pub(super) overlap_rows: usize,
    pub(super) lowest_new_seq: Option<u64>,
    arrived: Option<RunningSha256>,
    present_from: u64,
    measured_end: u64,
    present_count: u64,
    present_bytes: u64,
    present_ordered: bool,
}

impl JoinPlan {
    pub(super) fn new(live: &LiveExtent, item: &HubImportItem<'_>) -> rusqlite::Result<Self> {
        if live.arrived_end > item.end_offset
            || live.stored_end.is_some_and(|end| end > item.end_offset)
        {
            return Err(conflict());
        }
        let floor = live.floor_state()?;
        let retain_prefix = live.retains_prefix(item);
        Ok(Self {
            floor: if retain_prefix {
                floor.clone()
            } else {
                state_at(item.floor, &item.chaining, item.tail)?
            },
            retain_prefix,
            reopen: floor.len() > item.floor,
            overlap_rows: 0,
            lowest_new_seq: None,
            arrived: Some(floor.clone()),
            present_from: floor.len(),
            measured_end: floor.len(),
            present_count: 0,
            present_bytes: 0,
            present_ordered: true,
        })
    }

    pub(super) fn observe(
        &mut self,
        live: &LiveExtent,
        item: &HubImportItem<'_>,
        row: &LocalRow,
    ) -> rusqlite::Result<()> {
        if row.end > item.floor {
            let i = item
                .records
                .binary_search_by_key(&row.seq, |r| r.0)
                .map_err(|_| conflict())?;
            let start = if i == 0 {
                item.floor
            } else {
                item.records[i - 1].1
            };
            if (row.start, row.end) != (start, item.records[i].1) {
                return Err(conflict());
            }
            self.overlap_rows += 1;
        }
        if row.end <= live.floor_offset() {
            return Ok(());
        }
        let payload = row.payload(item.stream).ok().flatten();
        if let Some(payload) = payload {
            self.present_count += 1;
            self.present_bytes += payload.len() as u64;
        }
        if row.end < self.measured_end || row.start < self.measured_end {
            self.present_ordered = false;
        }
        if row.end >= self.measured_end {
            self.present_from = if payload.is_none() {
                row.end
            } else if row.start == self.measured_end {
                self.present_from
            } else {
                row.start.max(live.floor_offset())
            };
            self.arrived = row.state.clone().or_else(|| {
                let mut running = self.arrived.take()?;
                if running.len() != row.start {
                    return None;
                }
                running.update(payload?);
                Some(running)
            });
            self.measured_end = row.end;
        }
        Ok(())
    }

    pub(super) fn store(
        &self,
        conn: &rusqlite::Connection,
        cut: [u8; 16],
        live: &LiveExtent,
        item: &HubImportItem<'_>,
    ) -> rusqlite::Result<()> {
        if self.measured_end != live.arrived_end {
            return Err(index_error("live stream changed during staging"));
        }
        let floor = live.floor_state()?;
        let (proof, proving_cut) =
            if live.floor_offset() < live.arrived_end && live.arrived_end < item.floor {
                retirement_proof(conn, cut, item, live, self.arrived.as_ref())?
                    .map_or((None, None), |(proof, id)| (Some(proof), Some(id)))
            } else {
                (None, None)
            };
        let present_from = if self.present_ordered {
            self.present_from
        } else {
            live.arrived_end
        };
        conn.execute(
            "INSERT INTO session_cut_stream_baselines(cut_id,session_ref,stream,live_floor,floor_sha_chaining,floor_sha_tail,stored_end,
                arrived_end,arrived_sha_chaining,arrived_sha_tail,highest_local_seq,payload_present_from,payload_present_count,payload_present_bytes,
                 retirement_proof,retirement_cut_id,history_revision,floor_present,lowest_new_seq)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)
             ON CONFLICT(cut_id,session_ref,stream) DO UPDATE SET live_floor=excluded.live_floor,
                floor_sha_chaining=excluded.floor_sha_chaining,floor_sha_tail=excluded.floor_sha_tail,stored_end=excluded.stored_end,
                arrived_end=excluded.arrived_end,arrived_sha_chaining=excluded.arrived_sha_chaining,arrived_sha_tail=excluded.arrived_sha_tail,
                highest_local_seq=excluded.highest_local_seq,payload_present_from=excluded.payload_present_from,
                payload_present_count=excluded.payload_present_count,payload_present_bytes=excluded.payload_present_bytes,
                 retirement_proof=excluded.retirement_proof,retirement_cut_id=excluded.retirement_cut_id,
                 history_revision=excluded.history_revision,floor_present=excluded.floor_present,
                 lowest_new_seq=excluded.lowest_new_seq,clear_floor=NULL,clear_chaining=NULL,clear_tail=NULL",
            params![cut, item.session_ref, item.stream, sql_u64(floor.len())?, floor.chaining_value(), floor.tail(),
                live.stored_end.map(sql_u64).transpose()?, sql_u64(live.arrived_end)?,
                self.arrived.as_ref().map(RunningSha256::chaining_value), self.arrived.as_ref().map(RunningSha256::tail),
                sql_u64(live.highest_seq)?, sql_u64(present_from)?, sql_u64(self.present_count)?, sql_u64(self.present_bytes)?, proof, proving_cut,
                live.attempt()?.revision, live.floor.is_some(), self.lowest_new_seq.map(sql_u64).transpose()?],
        )?;
        Ok(())
    }
}

/// A pruned index row is still a match. If it has bytes, they must agree too.
pub(super) fn live_match(
    conn: &rusqlite::Connection,
    item: &HubImportItem<'_>,
    record: &Record,
) -> rusqlite::Result<bool> {
    let HistoryTables { records, index, .. } =
        resolve_history(conn, HistoryScope::Live(item.session_ref))?;
    let indexed: Option<bool> = conn
        .query_row(
            &format!(
        "SELECT stream=?3 AND start_offset=?4 AND end_offset=?5 AND sha_chaining=?6 AND sha_tail=?7
         FROM {index} WHERE session_ref=?1 AND seq=?2"),
            params![
                item.session_ref,
                sql_u64(record.seq)?,
                item.stream,
                sql_u64(record.start)?,
                sql_u64(record.end)?,
                record.chaining,
                record.tail
            ],
            |r| r.get(0),
        )
        .optional()?;
    if indexed == Some(false) {
        return Ok(false);
    }
    let bytes: Option<bool> = conn
        .query_row(
            &format!("SELECT bytes=?3 FROM {records} WHERE session_ref=?1 AND seq=?2"),
            params![item.session_ref, sql_u64(record.seq)?, record.raw],
            |r| r.get(0),
        )
        .optional()?;
    Ok(bytes.unwrap_or(indexed == Some(true)))
}

type RetirementProof = (&'static str, [u8; 16]);

fn retirement_proof(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    item: &HubImportItem<'_>,
    live: &LiveExtent,
    arrived: Option<&RunningSha256>,
) -> rusqlite::Result<Option<RetirementProof>> {
    let latch = baseline::saved_latch(conn, cut, item.session_ref)?;
    if let Some(id) = latch {
        if let Some(row) = cut_load(conn, id)? {
            if row.local
                && (row.handoff_started || !row.handoff.is_empty())
                && snapshot_matches(
                    &row,
                    item.session_ref,
                    item.stream,
                    live.floor_offset(),
                    arrived,
                )?
            {
                return Ok(Some(("superseded_transfer", id)));
            }
            if live.generation.sql_id().is_none()
                && aborted_empty_import(conn, &row, item.session_ref, item.stream)?
            {
                return Ok(Some(("aborted_empty_import", id)));
            }
        }
    }
    if arrived.is_none() {
        return Ok(None);
    }
    // The latest accepted-import row can be replaced by another accept or
    // cleared by handoff. The receiver job still records the earlier accept.
    let mut accepted = conn.prepare_cached(
        "SELECT c.cut_id FROM session_cuts c JOIN (
            SELECT cut_id FROM session_hub_takeover_jobs WHERE phase IN ('accepted','released')
            UNION ALL
            SELECT cut_id FROM session_staged_takeover_jobs WHERE phase IN ('accepted','released')
         ) a USING(cut_id) WHERE json_type(CAST(c.data AS TEXT),?1) IS NOT NULL",
    )?;
    let path = format!("$.hub_seq_heads.{}", cut_hex(&item.session_ref));
    let mut ids = accepted.query([path])?;
    while let Some(id) = ids.next()? {
        let id = fixed_bytes(id.get(0)?, "invalid accepted cut id")?;
        if let Some(row) = cut_load(conn, id)? {
            if snapshot_matches(
                &row,
                item.session_ref,
                item.stream,
                live.floor_offset(),
                arrived,
            )? {
                return Ok(Some(("superseded_transfer", id)));
            }
        }
    }
    Ok(None)
}

fn snapshot_matches(
    row: &CutRow,
    session: [u8; 16],
    stream: &str,
    floor: u64,
    arrived: Option<&RunningSha256>,
) -> rusqlite::Result<bool> {
    let Some(state) = arrived else {
        return Ok(false);
    };
    let digest = state.finish();
    Ok(cut_items(row)?.iter().any(|old| {
        old.session_ref == session
            && old.stream == stream
            && old.end_offset == state.len()
            && old.digest == digest
            && row
                .hub_manifest_floor(old)
                .is_ok_and(|start| start <= floor)
    }))
}

fn aborted_empty_import(
    conn: &rusqlite::Connection,
    row: &CutRow,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<bool> {
    let Some(old) = cut_items(row)?
        .into_iter()
        .find(|old| old.session_ref == session && old.stream == stream)
    else {
        return Ok(false);
    };
    let Some(index) = row.hub_stream_indexes.get(&hub_floor_key(&old)) else {
        return Ok(false);
    };
    // Accept removes a receiver's abort latch. A matching latch, together
    // with the first-chunk marker, identifies the still-unaccepted remains.
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_hub_takeover_streams s
         JOIN session_in_place_takeovers m USING(cut_id) JOIN session_hub_takeover_jobs j USING(cut_id)
         WHERE s.cut_id=?1 AND s.object_index=?2 AND s.empty_at_start=1 AND j.phase='aborted')",
        params![row.cut_id, sql_u64(*index)?], |r| r.get(0),
    )
}

pub(super) fn recheck_retirement(
    conn: &rusqlite::Connection,
    item: &CutItem,
    latch: Option<[u8; 16]>,
    proof: (&str, [u8; 16]),
    floor: u64,
    arrived: Option<&RunningSha256>,
) -> rusqlite::Result<bool> {
    let (kind, id) = proof;
    let Some(row) = cut_load(conn, id)? else {
        return Ok(false);
    };
    if kind == "aborted_empty_import" {
        return Ok(
            latch == Some(id) && aborted_empty_import(conn, &row, item.session_ref, &item.stream)?
        );
    }
    if row.local {
        if latch != Some(id) || (!row.handoff_started && row.handoff.is_empty()) {
            return Ok(false);
        }
    } else {
        let jobs = ReceiverMode::for_cut(conn, id)?.jobs();
        let accepted: bool = conn.query_row(&format!("SELECT EXISTS(SELECT 1 FROM {jobs} WHERE cut_id=?1 AND phase IN ('accepted','released'))"), [id], |r| r.get(0))?;
        if !accepted {
            return Ok(false);
        }
    }
    snapshot_matches(&row, item.session_ref, &item.stream, floor, arrived)
}
