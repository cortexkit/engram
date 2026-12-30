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
                    stored_end,arrived_end,history_revision,retirement_proof,retirement_cut_id,arrived_sha_chaining,arrived_sha_tail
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
                Ok(Self { floor, clear, stored_end: get_optional_unsigned(r, 7)?, arrived_end, revision: r.get(9)?, retirement, arrived })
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
        if !end_ok || !(floor == self.floor || empty_removed || self.cleared_to(&floor).is_some()) {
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
    conn.execute(
        "UPDATE session_cut_stream_baselines SET clear_floor=?4,clear_chaining=?5,clear_tail=?6
         WHERE cut_id=?1 AND session_ref=?2 AND stream=?3 AND ?4>live_floor
         AND history_revision=(SELECT revision FROM session_staged_live_revisions WHERE session_ref=?2)
         AND ((?7 IS NULL AND floor_present=0)
             OR (live_floor=?7 AND floor_present=1 AND floor_sha_chaining=?8 AND floor_sha_tail=?9)
             OR (clear_floor=?7 AND clear_chaining=?8 AND clear_tail=?9))",
        params![cut, session, stream, sql_u64(end)?, chaining, tail, p.map(sql_u64).transpose()?, state, old_tail],
    )?;
    Ok(())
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

pub(in crate::hub_cuts) fn check_accept_baselines(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
) -> rusqlite::Result<()> {
    let Changed { streams, sessions } = changed(conn, cut)?;
    if !streams.is_empty() || !sessions.is_empty() {
        return Err(store_conflict("cut_import_conflict"));
    }
    Ok(())
}
