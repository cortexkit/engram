use super::*;

/// Only metadata is changed here. The candidate's WAL and index are already
/// complete; keeping their generation id also keeps every cut binding valid.
pub(in crate::hub_cuts) fn switch_live_generations(
    conn: &rusqlite::Connection,
    row: &CutRow,
    items: &[CutItem],
    sessions: &BTreeSet<[u8; 16]>,
) -> rusqlite::Result<()> {
    let cut = row.cut_id;
    baseline::check_accept_baselines(conn, cut)?;
    retention::cancel_unplanned_floors(conn, items)?;

    for item in items {
        commit_stream(conn, row, item)?;
    }
    for &session in sessions {
        let generation = candidate(conn, cut, session)?;
        let history = resolve_history(conn, HistoryScope::Live(session))?;
        // The WAL doesn't include pruned records. Seek both sequence keys so
        // even an index-only or unstreamed record keeps its allocated number.
        let local = conn.query_row(
            &format!(
                "SELECT MAX(COALESCE((SELECT seq FROM {} WHERE session_ref=?1 ORDER BY seq DESC LIMIT 1),0),
                            COALESCE((SELECT seq FROM {} WHERE session_ref=?1 ORDER BY seq DESC LIMIT 1),0))",
                history.records, history.index
            ),
            [session],
            |r| get_unsigned::<u64>(r, 0),
        )?;
        // The shared accept path also covers the source head and the logical
        // floor already stored here. Neither value can rewind the allocator.
        raise_sequence_floor(conn, session, local)?;
        conn.execute(
            "INSERT INTO session_live_generations(session_ref,generation_id) VALUES(?1,?2)
             ON CONFLICT(session_ref) DO UPDATE SET generation_id=excluded.generation_id",
            params![session, generation],
        )?;
        reset_container_record(conn, cut, session)?;
    }
    Ok(())
}

pub(in crate::hub_cuts) fn reset_container_record(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    session: [u8; 16],
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO session_container_records(session_ref,state,cut_id) VALUES(?1,'not_compared',?2)
         ON CONFLICT(session_ref) DO UPDATE SET state='not_compared',cut_id=excluded.cut_id,
             deletion_note_number=NULL,deletion_note_account=NULL",
        params![session, cut],
    )?;
    Ok(())
}

fn commit_stream(
    conn: &rusqlite::Connection,
    row: &CutRow,
    item: &CutItem,
) -> rusqlite::Result<()> {
    let session = item.session_ref;
    let cut = row.cut_id;
    let stream = &item.stream;
    let manifest_floor = row
        .hub_manifest_floor(item)
        .map_err(|e| index_error(&e.to_string()))?;
    let seq_head = row
        .hub_seq_heads
        .get(&cut_hex(&session))
        .copied()
        .ok_or_else(|| index_error("missing takeover sequence head"))?;
    let current = resolve_history(conn, HistoryScope::Live(session))?;
    let bound = resolve_history(conn, HistoryScope::Cut(session, cut))?;
    let (staged, _, _) = retention::floor_state_in(conn, &bound, session, stream)?
        .ok_or_else(|| index_error("missing staged stream floor"))?;
    let joined = baseline::receiver_floor(conn, row, item, staged)?;
    let (old_floor, cleared_loss) =
        baseline::commit_held_range(conn, cut, item, &current, manifest_floor)?;

    if joined > staged {
        let point = floor_start(conn, &bound, item, seq_head, Some(joined))?
            .ok_or_else(|| index_error("missing adjusted staged floor checkpoint"))?;
        conn.execute(
            "UPDATE session_generation_stream_floors SET floor=?4,sha_chaining=?5,sha_tail=?6
             WHERE generation_id=?1 AND session_ref=?2 AND stream=?3",
            params![
                bound.generation().sql_id(),
                session,
                stream,
                sql_u64(joined)?,
                point.chaining,
                point.tail
            ],
        )?;
    }
    if cleared_loss && joined > staged {
        lost::record_adopted_floor(conn, session, stream, joined)?;
    } else {
        lost::forget(conn, session, stream)?;
    }
    if old_floor > manifest_floor {
        // The proof covered the old floor and any remaining deletion rows.
        retention::forget_module_trim(conn, session, stream, manifest_floor)?;
        retention::forget_discard(conn, session, stream, manifest_floor)?;
    }
    let live_floor = retention::floor_state_in(conn, &current, session, stream)?.map_or(0, |f| f.0);
    if live_floor != joined {
        let signed_matches = retention::confirmed_state(conn, session)?.is_some_and(|state| {
            state
                .streams
                .iter()
                .any(|s| s.label == *stream && s.floor == joined)
        });
        conn.execute(
            if joined == 0 || signed_matches {
                "DELETE FROM session_local_only_floors WHERE session_ref=?1 AND stream=?2"
            } else {
                "INSERT OR IGNORE INTO session_local_only_floors(session_ref,stream) VALUES(?1,?2)"
            },
            params![session, stream],
        )?;
    }
    Ok(())
}
