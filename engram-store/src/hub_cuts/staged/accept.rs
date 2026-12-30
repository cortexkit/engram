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
        // The pointer switch invalidates the verified-head receipt, so read
        // its coverage along with the other old upload state first.
        let covered = upload_coverage(conn, session)?;
        conn.execute(
            "INSERT INTO session_live_generations(session_ref,generation_id) VALUES(?1,?2)
             ON CONFLICT(session_ref) DO UPDATE SET generation_id=excluded.generation_id",
            params![session, generation],
        )?;
        if needs_cloud_clear(conn, cut, session, covered)? {
            clear_cloud_after_switch(conn, session, covered)?;
        }
        reset_container_record(conn, cut, session)?;
    }
    Ok(())
}

fn upload_coverage(conn: &rusqlite::Connection, session: [u8; 16]) -> rusqlite::Result<u64> {
    // Claim counters and token numbers are not record sequences. Compare
    // only the coverage they attest, including work not yet committed.
    conn.query_row(
        "SELECT COALESCE(MAX(seq),0) FROM (
           SELECT uploaded_through AS seq FROM writer_upload_watermarks WHERE session_ref=?1
           UNION ALL SELECT covered_through FROM writer_fold_watermarks WHERE session_ref=?1
           UNION ALL SELECT ack_through_seq FROM lease_state WHERE session_ref=?1
           UNION ALL SELECT last_seq FROM pending_tail_claims WHERE session_ref=?1
           UNION ALL SELECT (SELECT json_extract(CAST(binding AS TEXT),'$.claim.last_seq')
               FROM completed_tail_uploads INDEXED BY completed_tail_uploads_coverage WHERE session_ref=?1
               ORDER BY json_extract(CAST(binding AS TEXT),'$.claim.last_seq') DESC LIMIT 1)
           UNION ALL SELECT json_extract(CAST(data AS TEXT),'$.last_seq') FROM session_confirmed_state WHERE session_ref=?1
           UNION ALL SELECT json_extract(CAST(receipt AS TEXT),'$.covered_seq') FROM session_verified_heads WHERE session_ref=?1
           UNION ALL SELECT json_extract(NULLIF(CAST(fold_recovery_journal AS TEXT),''),'$.confirmed_last_seq') FROM writer_fold_state WHERE session_ref=?1
           UNION ALL SELECT json_extract(CAST(pending_fold AS TEXT),'$.Plan.last_seq') FROM writer_fold_state WHERE session_ref=?1
         )",
        [session],
        |r| get_unsigned(r, 0),
    )
}

fn needs_cloud_clear(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    session: [u8; 16],
    covered: u64,
) -> rusqlite::Result<bool> {
    if import::floors_below_cloud(conn, session)? {
        return Ok(true);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_active_held_ranges WHERE session_ref=?1 AND cut_id=?2)
             OR EXISTS(SELECT 1 FROM session_cut_parts WHERE session_ref=?1 AND cut_id=?2 AND lowest_new_seq<=?3)",
        params![session, cut, sql_u64(covered)?],
        |r| r.get(0),
    )
}

fn clear_cloud_after_switch(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    covered: u64,
) -> rusqlite::Result<()> {
    sealed_cloud::save_fold_floor(conn, session)?;
    raise_sequence_floor(conn, session, covered)?;
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    conn.execute(
        &format!(
            "INSERT OR IGNORE INTO session_local_only_floors(session_ref,stream)
                  SELECT session_ref,stream FROM {} WHERE session_ref=?1 AND floor>0",
            history.floors
        ),
        [session],
    )?;
    // The incoming generation proved these floors. A sibling may still have
    // an index-only prefix in the old container; clearing local confirmation
    // neither promotes its floor nor claims that the prefix has been lost.
    forget_cloud_records_of(conn, session)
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
