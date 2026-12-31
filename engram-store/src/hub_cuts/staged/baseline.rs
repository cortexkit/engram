use super::*;

type Floor = (u64, Vec<u8>, Vec<u8>);

#[derive(PartialEq, Eq)]
pub(super) struct AttemptStamp {
    pub(super) revision: i64,
    sequence_floor: Option<i64>,
    signed: Option<Vec<u8>>,
}

impl AttemptStamp {
    pub(super) fn read(conn: &rusqlite::Connection, session: [u8; 16]) -> rusqlite::Result<Self> {
        conn.query_row(
            "SELECT revision,(SELECT floor FROM session_sequence_floors WHERE session_ref=?1),
                    (SELECT data FROM session_confirmed_state WHERE session_ref=?1)
             FROM session_staged_live_revisions WHERE session_ref=?1",
            [session],
            |r| {
                Ok(Self {
                    revision: r.get(0)?,
                    sequence_floor: r.get(1)?,
                    signed: r.get(2)?,
                })
            },
        )
    }

    pub(super) fn matches(
        &self,
        conn: &rusqlite::Connection,
        session: [u8; 16],
    ) -> rusqlite::Result<bool> {
        conn.query_row(
            "SELECT revision=?2 AND (SELECT floor FROM session_sequence_floors WHERE session_ref=?1) IS ?3
                    AND (SELECT data FROM session_confirmed_state WHERE session_ref=?1) IS ?4
             FROM session_staged_live_revisions WHERE session_ref=?1",
            params![session, self.revision, self.sequence_floor, self.signed], |r| r.get(0),
        )
    }
}

pub(super) fn saved_latch(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    session: [u8; 16],
) -> rusqlite::Result<Option<[u8; 16]>> {
    let (saved, same): (Option<Vec<u8>>, bool) = conn.query_row(
        "SELECT b.hub_latch_cut_id, r.latch_changed=0 AND
             b.hub_latch_cut_id IS (SELECT cut_id FROM session_hub_latches WHERE session_ref=?2)
         FROM session_cut_generations b JOIN session_staged_live_revisions r USING(cut_id,session_ref)
         WHERE b.cut_id=?1 AND b.session_ref=?2",
        params![cut, session], |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if !same {
        return Err(store_conflict("cut_import_conflict"));
    }
    saved
        .map(|id| fixed_bytes(id, "invalid saved hub latch"))
        .transpose()
}

pub(super) fn live_end(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<Option<u64>> {
    conn.query_row(
        &format!(
            "SELECT end_offset FROM {} WHERE session_ref=?1 AND stream=?2",
            history.offsets
        ),
        params![session, stream],
        |r| get_unsigned(r, 0),
    )
    .optional()
}

struct StreamBaseline {
    floor: Option<Floor>,
    clear: Option<Floor>,
    clear_lost: bool,
    stored_end: Option<u64>,
    arrived_end: u64,
    revision: i64,
    retirement: Option<(String, [u8; 16])>,
    arrived: Option<RunningSha256>,
}

impl StreamBaseline {
    fn load(conn: &rusqlite::Connection, cut: [u8; 16], item: &CutItem) -> rusqlite::Result<Self> {
        conn.query_row(
            "SELECT floor_present,live_floor,floor_sha_chaining,floor_sha_tail,clear_floor,clear_chaining,clear_tail,
                    stored_end,arrived_end,history_revision,retirement_proof,retirement_cut_id,arrived_sha_chaining,arrived_sha_tail,clear_lost
             FROM session_cut_stream_baselines WHERE cut_id=?1 AND session_ref=?2 AND stream=?3",
            params![cut, item.session_ref, item.stream], |r| {
                let floor = if r.get(0)? { Some((get_unsigned(r, 1)?, r.get(2)?, r.get(3)?)) } else { None };
                let clear = get_optional_unsigned(r, 4)?
                    .map(|p| Ok::<_, rusqlite::Error>((p, r.get(5)?, r.get(6)?))).transpose()?;
                let arrived_end = get_unsigned(r, 8)?;
                let retirement = r.get::<_, Option<String>>(10)?
                    .map(|kind| Ok::<_, rusqlite::Error>((kind, fixed_bytes(r.get(11)?, "invalid retirement proof cut")?))).transpose()?;
                let arrived = r.get::<_, Option<Vec<u8>>>(12)?
                    .map(|state| join::state_at(arrived_end, &state, &r.get::<_, Vec<u8>>(13)?)).transpose()?;
                Ok(Self { floor, clear, stored_end: get_optional_unsigned(r, 7)?, arrived_end, revision: r.get(9)?, retirement, arrived, clear_lost: r.get(14)? })
            },
        )
    }

    fn cleared_to(&self, current: &Option<Floor>) -> Option<u64> {
        self.clear
            .as_ref()
            .filter(|floor| current.as_ref() == Some(*floor))
            .map(|floor| floor.0)
    }

    fn matches(
        &self,
        conn: &rusqlite::Connection,
        item: &CutItem,
        latch: Option<[u8; 16]>,
    ) -> rusqlite::Result<bool> {
        let session = item.session_ref;
        let (generation, revision): (Option<i64>, i64) = conn.query_row(
            "SELECT live_generation,revision FROM session_staged_live_revisions WHERE session_ref=?1",
            [session], |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let history = resolve_history(conn, HistoryScope::Live(session))?;
        if revision != self.revision || generation != history.generation().sql_id() {
            return Ok(false);
        }
        let end = live_end(conn, &history, session, &item.stream)?;
        let floor = retention::floor_state_in(conn, &history, session, &item.stream)?;
        let empty_removed =
            self.arrived_end == 0 && end.is_none() && floor.is_none() && self.stored_end.is_some();
        let end_ok = end == self.stored_end
            || empty_removed
            || (end == Some(self.arrived_end)
                && self.stored_end.is_some_and(|old| old > self.arrived_end));
        // A signed state can materialize the implicit floor at zero without
        // moving it. Its state must still be the initial running state.
        let is_zero = |f: &Option<Floor>| {
            f.as_ref().is_none_or(|(offset, chaining, tail)| {
                *offset == 0
                    && *chaining == RunningSha256::new().chaining_value()
                    && tail.is_empty()
            })
        };
        let same_floor = floor == self.floor || (is_zero(&floor) && is_zero(&self.floor));
        if !end_ok || !(same_floor || empty_removed || self.cleared_to(&floor).is_some()) {
            return Ok(false);
        }
        if let Some((kind, proving_cut)) = &self.retirement {
            return join::recheck_retirement(
                conn,
                item,
                latch,
                (kind, *proving_cut),
                floor.as_ref().map_or(0, |f| f.0),
                self.arrived.as_ref(),
            );
        }
        Ok(true)
    }
}

pub(in crate::hub_cuts) fn note_clear_floor(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    end: u64,
    chaining: &[u8],
    tail: &[u8],
    recorded_loss: bool,
) -> rusqlite::Result<()> {
    if !session_history::generations_ready(conn)? {
        return Ok(());
    }
    let Some(cut) = conn
        .query_row(
            "SELECT cut_id FROM session_staged_live_revisions WHERE session_ref=?1",
            [session],
            |r| fixed_bytes::<16>(r.get(0)?, "invalid staging cut"),
        )
        .optional()?
    else {
        return Ok(());
    };
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    let floor = retention::floor_state_in(conn, &history, session, stream)?;
    let (p, state, old_tail) = floor
        .as_ref()
        .map_or((None, None, None), |(p, state, tail)| {
            (Some(*p), Some(state), Some(tail))
        });
    // A clear may extend an earlier clear, but cannot bless a floor that was
    // already changed by a different writer.
    let updated = conn.execute(
        "UPDATE session_cut_stream_baselines SET clear_floor=?4,clear_chaining=?5,clear_tail=?6,
                clear_lost=(clear_lost OR ?10)
         WHERE cut_id=?1 AND session_ref=?2 AND stream=?3 AND ?4>live_floor
         AND history_revision=(SELECT revision FROM session_staged_live_revisions WHERE session_ref=?2)
         AND ((?7 IS NULL AND floor_present=0)
             OR (live_floor=?7 AND floor_present=1 AND floor_sha_chaining=?8 AND floor_sha_tail=?9)
             OR (clear_floor=?7 AND clear_chaining=?8 AND clear_tail=?9))",
        params![cut, session, stream, sql_u64(end)?, chaining, tail, p.map(sql_u64).transpose()?, state, old_tail, recorded_loss],
    )?;
    if updated != 0 {
        refresh_held_presence(conn, cut, session, stream, end)?;
    }
    Ok(())
}

// Promotion can cross present records as well as missing ones. Update the
// held-range receipt at the clear, not at accept, which never reads payloads.
fn refresh_held_presence(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    session: [u8; 16],
    stream: &str,
    floor: u64,
) -> rusqlite::Result<()> {
    let row = cut_load(conn, cut)?.ok_or_else(|| index_error("missing takeover cut"))?;
    let item = cut_items(&row)?
        .into_iter()
        .find(|i| i.session_ref == session && i.stream == stream)
        .ok_or_else(|| index_error("missing takeover stream"))?;
    let manifest = row
        .hub_manifest_floor(&item)
        .map_err(|e| index_error(&e.to_string()))?;
    let saved = StreamBaseline::load(conn, cut, &item)?;
    if saved.retirement.is_some() || !(floor < saved.arrived_end && saved.arrived_end < manifest) {
        return Ok(());
    }
    let (mut cursor, mut end, mut from, mut count, mut bytes) = (0, floor, floor, 0, 0);
    let mut ordered = true;
    loop {
        let (rows, next) = join::local_page(conn, session, stream, cursor, None)?;
        for r in rows.into_iter().filter(|r| r.end > floor) {
            let payload = r.payload(stream).ok().flatten();
            if let Some(payload) = payload {
                count += 1;
                bytes += payload.len() as u64;
            }
            ordered &= r.end >= end && r.start >= end;
            if r.end >= end {
                if payload.is_none() {
                    from = r.end;
                } else if r.start != end {
                    from = r.start.max(floor);
                }
                end = r.end;
            }
        }
        let Some(next) = next else { break };
        cursor = next;
    }
    conn.execute(
        "UPDATE session_cut_stream_baselines SET payload_present_from=?4,payload_present_count=?5,payload_present_bytes=?6
         WHERE cut_id=?1 AND session_ref=?2 AND stream=?3",
        params![cut, session, stream, sql_u64(if ordered { from } else { saved.arrived_end })?, count, sql_u64(bytes)?],
    )?;
    Ok(())
}

pub(super) fn commit_held_range(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    item: &CutItem,
    live: &ResolvedHistory<'_>,
    manifest_floor: u64,
    held_since: i64,
) -> rusqlite::Result<(u64, bool)> {
    let saved = StreamBaseline::load(conn, cut, item)?;
    let current = retention::floor_state_in(conn, live, item.session_ref, &item.stream)?;
    let live_floor = current.as_ref().map_or(0, |f| f.0);
    if saved.retirement.is_none()
        && live_floor < saved.arrived_end
        && saved.arrived_end < manifest_floor
    {
        conn.execute(
            "INSERT INTO session_held_ranges(generation_id,session_ref,stream,live_floor,arrived_end,arrived_digest,
                 missing_end,cut_id,reason,payload_present_from,payload_present_count,payload_present_bytes,held_since_ms)
             SELECT ?4,session_ref,stream,?5,arrived_end,?6,?7,cut_id,'unproven_gap',
                 payload_present_from,payload_present_count,payload_present_bytes,?8
             FROM session_cut_stream_baselines WHERE cut_id=?1 AND session_ref=?2 AND stream=?3",
            params![cut, item.session_ref, item.stream, live.generation().sql_id().unwrap_or(0), sql_u64(live_floor)?,
                saved.arrived.as_ref().map(RunningSha256::finish), sql_u64(manifest_floor)?, held_since],
        )?;
    }
    Ok((
        saved.floor.as_ref().map_or(0, |f| f.0),
        saved.clear_lost && saved.cleared_to(&current).is_some(),
    ))
}

// Used both for the bound view and for the pointer switch at acceptance.
pub(in crate::hub_cuts) fn receiver_floor(
    conn: &rusqlite::Connection,
    row: &CutRow,
    item: &CutItem,
    staged: u64,
) -> rusqlite::Result<u64> {
    let baseline = StreamBaseline::load(conn, row.cut_id, item)?;
    let history = resolve_history(conn, HistoryScope::Live(item.session_ref))?;
    let floor = retention::floor_state_in(conn, &history, item.session_ref, &item.stream)?;
    let manifest = row
        .hub_manifest_floor(item)
        .map_err(|e| index_error(&e.to_string()))?;
    Ok(staged.max(baseline.cleared_to(&floor).unwrap_or(0).min(manifest)))
}

struct Changed {
    streams: Vec<usize>,
    sessions: Vec<[u8; 16]>,
}

fn changed(conn: &rusqlite::Connection, cut: [u8; 16]) -> rusqlite::Result<Changed> {
    let row = cut_load(conn, cut)?.ok_or_else(|| index_error("missing takeover cut"))?;
    let items = cut_items(&row)?;
    let mut by_session = BTreeMap::<_, BTreeSet<_>>::new();
    for item in &items {
        by_session
            .entry(item.session_ref)
            .or_default()
            .insert(item.stream.clone());
    }
    let mut result = Changed {
        streams: Vec::new(),
        sessions: Vec::new(),
    };
    let mut latches = BTreeMap::new();
    for (session, streams) in by_session {
        latches.insert(session, saved_latch(conn, cut, session)?);
        if receiver_fence(conn, session)? != Some(cut) {
            return Err(store_conflict("cut_import_conflict"));
        }
        if !part::baseline_matches(conn, cut, session, &streams)? {
            result.sessions.push(session);
        }
    }
    for item in &items {
        if !StreamBaseline::load(conn, cut, item)?.matches(
            conn,
            item,
            latches[&item.session_ref],
        )? {
            let index = row
                .hub_stream_indexes
                .get(&hub_floor_key(item))
                .ok_or_else(|| index_error("missing staged object index"))?;
            result.streams.push(*index);
        }
    }
    Ok(result)
}

pub(super) fn requeue_changed(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
) -> rusqlite::Result<bool> {
    let Changed { streams, sessions } = changed(conn, cut)?;
    let ready = streams.is_empty() && sessions.is_empty();
    for index in streams {
        conn.execute("UPDATE session_staged_takeover_streams SET state='pending',rebuild=1 WHERE cut_id=?1 AND object_index=?2",
            params![cut, sql_u64(index)?])?;
    }
    for session in sessions {
        conn.execute("UPDATE session_cut_parts SET state='pending',rebuild=1 WHERE cut_id=?1 AND session_ref=?2",
            params![cut, session])?;
    }
    Ok(ready)
}

pub(super) fn check_accept_baselines(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
) -> rusqlite::Result<()> {
    let Changed { streams, sessions } = changed(conn, cut)?;
    if !streams.is_empty() || !sessions.is_empty() {
        return Err(store_conflict("cut_import_conflict"));
    }
    Ok(())
}
