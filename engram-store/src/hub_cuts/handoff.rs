use super::*;

type SourceItems<'a> = BTreeMap<[u8; 16], BTreeMap<&'a str, &'a CutItem>>;

fn by_session(items: &[CutItem]) -> SourceItems<'_> {
    let mut sessions = SourceItems::new();
    for item in items {
        sessions
            .entry(item.session_ref)
            .or_default()
            .insert(item.stream.as_str(), item);
    }
    sessions
}

pub(super) fn check_live_seal(
    conn: &rusqlite::Connection,
    items: &[CutItem],
) -> rusqlite::Result<Option<CutOutcome>> {
    check_live_cut(conn, &by_session(items), true)
}

pub(crate) fn latch_source(
    conn: &rusqlite::Connection,
    row: &mut CutRow,
    check_lease: bool,
) -> rusqlite::Result<Option<CutOutcome>> {
    if row.handoff_started {
        return Ok(None);
    }
    let items = cut_items(row)?;
    let sessions = by_session(&items);
    let generations_ready = session_history::generations_ready(conn)?;

    // Check the whole cut before writing even the first latch or binding.
    if generations_ready {
        for session in sessions.keys() {
            let blocked: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM session_hub_receiver_fences f
                    JOIN session_staged_takeover_jobs j USING(cut_id)
                    WHERE f.session_ref=?1 AND j.phase IN ('importing','taken'))",
                [session],
                |r| r.get(0),
            )?;
            if blocked {
                tracing::warn!(cut_id = %cut_hex(&row.cut_id), session = %cut_hex(session),
                    code = "cut_pending_handoff", "Local cut handoff refused");
                return Ok(Some(CutOutcome::Refused {
                    code: "cut_pending_handoff".into(),
                    session_ref: Some(*session),
                    stream: None,
                    end: None,
                }));
            }
        }
    }
    if let Some(refusal) = check_live_cut(conn, &sessions, false)? {
        if let CutOutcome::Refused {
            code,
            session_ref: Some(session),
            ..
        } = &refusal
        {
            tracing::warn!(cut_id = %cut_hex(&row.cut_id), session = %cut_hex(session),
                code, "Local cut handoff refused");
        }
        return Ok(Some(refusal));
    }

    // A cut sealed before generation bindings always reads the original
    // history tables. Mark the successful check without rebinding that cut
    // to the current live generation.
    if generations_ready {
        for session in sessions.keys() {
            conn.execute(
                "INSERT INTO session_cut_generations(cut_id,session_ref,handoff_checked) VALUES(?1,?2,1)
                 ON CONFLICT(cut_id,session_ref) DO UPDATE SET handoff_checked=1",
                params![row.cut_id, session],
            )?;
        }
    }
    for &session in sessions.keys() {
        let check_lease = check_lease && !old_container::exists(conn, session)?;
        conn.execute(
            "INSERT INTO session_handed_off(session_ref,cut_id) VALUES(?1,?2)
             ON CONFLICT(session_ref) DO UPDATE SET cut_id=excluded.cut_id",
            params![session, row.cut_id],
        )?;
        conn.execute(
            "INSERT INTO session_hub_latches(session_ref,cut_id) VALUES(?1,?2)
             ON CONFLICT(session_ref) DO UPDATE SET cut_id=excluded.cut_id",
            params![session, row.cut_id],
        )?;
        conn.execute(
            "DELETE FROM session_accepted_hub_imports WHERE session_ref=?1",
            [session],
        )?;
        crate::container_replacement::archive_restore::consume(conn, session)?;
        conn.execute(
            "INSERT INTO session_hub_handoff_progress(cut_id,session_ref,state,lease_term)
             VALUES(?1,?2,?3,CASE WHEN ?4 THEN
                (SELECT classification_term FROM lease_state WHERE session_ref=?2) END)",
            params![
                row.cut_id,
                session,
                if check_lease {
                    "in_progress"
                } else {
                    "released"
                },
                check_lease
            ],
        )?;
    }
    row.handoff_started = true;
    row.fenced = false;
    cut_save(conn, row)?;
    Ok(None)
}

fn check_live_cut(
    conn: &rusqlite::Connection,
    sessions: &SourceItems<'_>,
    sealing: bool,
) -> rusqlite::Result<Option<CutOutcome>> {
    for (&session, items) in sessions {
        let history = resolve_history(conn, HistoryScope::Live(session))?;
        if let Some(refusal) = check_live_items(conn, &history, session, items, sealing)? {
            return Ok(Some(refusal));
        }
    }
    Ok(None)
}

fn check_live_items(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session: [u8; 16],
    items: &BTreeMap<&str, &CutItem>,
    sealing: bool,
) -> rusqlite::Result<Option<CutOutcome>> {
    let unnamed_code = if sealing {
        "cut_container_incomplete"
    } else {
        "cut_end_mismatch"
    };
    let mismatch = |code: &str, stream: &str, end| CutOutcome::Refused {
        code: code.into(),
        session_ref: Some(session),
        stream: Some(stream.into()),
        end: Some(end),
    };
    let HistoryTables {
        index,
        floors,
        offsets,
        records,
    } = *history;
    let mut ends = BTreeMap::<String, u64>::new();
    let mut query = conn.prepare_cached(&format!(
        "SELECT stream,MAX(end_offset) FROM (
            SELECT stream,MAX(end_offset) AS end_offset FROM {index} WHERE session_ref=?1 GROUP BY stream
            UNION ALL SELECT stream,floor FROM {floors} WHERE session_ref=?1 AND floor>0
            UNION ALL SELECT stream,end_offset FROM {offsets} WHERE session_ref=?1 AND end_offset>0
         ) GROUP BY stream",
    ))?;
    let mut rows = query.query([session])?;
    while let Some(row) = rows.next()? {
        let stream: String = row.get(0)?;
        let end = get_unsigned(row, 1)?;
        if !items.contains_key(stream.as_str()) {
            return Ok(Some(mismatch(unnamed_code, &stream, end)));
        }
        ends.insert(stream, end);
    }

    // Keep an indexed cut entirely off the WAL payload column, including on
    // the seal's writer connection. Only legacy rows need frame inspection.
    let has_unindexed: bool = conn.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM {records} w WHERE w.session_ref=?1
          AND NOT EXISTS(SELECT 1 FROM {index} i WHERE i.session_ref=w.session_ref AND i.seq=w.seq))"),
        [session],
        |r| r.get(0),
    )?;
    let mut framed = BTreeSet::new();
    if has_unindexed {
        visit_unindexed_wal(conn, session, |_, frame| {
            let end = frame
                .offset
                .checked_add(frame.payload.len() as u64)
                .ok_or_else(|| index_error("session stream offset overflow"))?;
            let seen = ends.entry(frame.stream.into()).or_default();
            *seen = (*seen).max(end);
            framed.insert(frame.stream.to_owned());
            Ok(())
        })?;
    }
    for (stream, &end) in &ends {
        if !items.contains_key(stream.as_str()) {
            return Ok(Some(mismatch(unnamed_code, stream, end)));
        }
    }
    for (&stream, item) in items {
        let end = ends.get(stream).copied().unwrap_or(0);
        if item.end_offset != end {
            return Ok(Some(
                if sealing && stream_end(conn, history, item)?.is_none() {
                    CutOutcome::Refused {
                        code: "cut_item_unknown".into(),
                        session_ref: Some(session),
                        stream: Some(stream.into()),
                        end: None,
                    }
                } else {
                    mismatch("cut_end_mismatch", stream, end)
                },
            ));
        }
        let digest = live_digest(conn, history, session, stream, end, framed.contains(stream))?;
        if digest != Some(item.digest) {
            return Ok(Some(mismatch("cut_digest_mismatch", stream, end)));
        }
    }
    Ok(None)
}

fn live_digest(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session: [u8; 16],
    stream: &str,
    end: u64,
    has_frames: bool,
) -> rusqlite::Result<Option<[u8; 32]>> {
    let floor = retention::floor_state_in(conn, history, session, stream)?.map_or(0, |f| f.0);
    let state_at = |offset| -> rusqlite::Result<Option<RunningSha256>> {
        if let Some((_, chaining, tail)) =
            retention::indexed_state_in(conn, history, session, stream, offset)?
        {
            return RunningSha256::from_parts(
                fixed_bytes(chaining, "bad chaining")?,
                &tail,
                offset,
            )
            .map(Some)
            .ok_or_else(|| index_error("bad running hash"));
        }
        Ok((offset == 0 && floor == 0).then(RunningSha256::new))
    };
    if let Some(state) = state_at(end)? {
        return Ok(Some(state.finish()));
    }
    if !has_frames {
        return Ok(None);
    }

    // A legacy frame can extend the digest only from a known boundary. A gap
    // leaves the end unproved, even when the frame reaches the sealed offset.
    let mut tip: Option<(u64, RunningSha256)> = None;
    visit_unindexed_wal(conn, session, |_, frame| {
        if frame.stream != stream || frame.offset < floor || frame.offset >= end {
            return Ok(());
        }
        let prior = tip.take();
        let state = match prior {
            Some((offset, state)) if offset == frame.offset => Some(state),
            _ => state_at(frame.offset)?,
        };
        if let Some(mut state) = state {
            state.update(frame.payload);
            tip = Some((frame.offset + frame.payload.len() as u64, state));
        }
        Ok(())
    })?;
    Ok(tip
        .filter(|(offset, _)| *offset == end)
        .map(|(_, state)| state.finish()))
}
