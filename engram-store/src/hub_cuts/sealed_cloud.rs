use super::*;

// Requeued hub uploads keep the local cut open. An archive needs its frozen records
// only while the file is being written.
const OPEN_LOCAL_CUT: &str = "(json_extract(CAST(c.data AS TEXT),'$.local')
    AND NOT json_extract(CAST(c.data AS TEXT),'$.abort_requested')
    AND (EXISTS(SELECT 1 FROM session_hub_upload_jobs j
        WHERE j.cut_id=c.cut_id AND j.release_outcome IS NULL AND j.state<>'failed')
    OR EXISTS(SELECT 1 FROM session_archive_jobs a WHERE a.cut_id=c.cut_id AND a.state='writing')))";

fn fold_floor(conn: &rusqlite::Connection, session: [u8; 16]) -> rusqlite::Result<Option<u64>> {
    conn.query_row(
        "SELECT retention_floor FROM writer_fold_watermarks WHERE session_ref=?1",
        [session],
        |r| get_unsigned(r, 0),
    )
    .optional()
}

pub(super) fn uses_index_at_seal(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<bool> {
    Ok(session_history::generations_ready(conn)?
        && (fold_floor(conn, session)?.is_none()
            || conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM session_container_records WHERE session_ref=?1)",
                [session],
                |r| r.get::<_, bool>(0),
            )?))
}

pub(super) fn mark_index(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    session: [u8; 16],
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE session_cut_generations SET cloud_read_mode='index' WHERE cut_id=?1 AND session_ref=?2",
        params![cut, session],
    )?;
    Ok(())
}

pub(super) fn save_fold_floor(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<()> {
    let floor = fold_floor(conn, session)?.map(sql_u64).transpose()?;
    // A cut sealed before generation tracking reads the original history
    // tables even though it has no row binding it to those tables.
    // Handoff progress can still name such a cut after its reservation is dropped.
    conn.execute(
        &format!("INSERT INTO session_cut_generations(cut_id,session_ref,cloud_read_mode,saved_fold_floor)
            SELECT c.cut_id,?1,'saved_floor',?2 FROM (
                SELECT cut_id FROM session_cut_generations WHERE session_ref=?1
                UNION SELECT cut_id FROM session_cut_containers WHERE session_ref=?1
                UNION SELECT cut_id FROM session_hub_handoff_progress WHERE session_ref=?1
            ) named JOIN session_cuts c USING(cut_id) WHERE {OPEN_LOCAL_CUT}
            ON CONFLICT(cut_id,session_ref) DO UPDATE SET cloud_read_mode='saved_floor',saved_fold_floor=excluded.saved_fold_floor
            WHERE cloud_read_mode='live_floor'"),
        params![session, floor],
    )?;
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum FetchPolicy {
    LiveFloor(Option<u64>),
    SavedFloor(Option<u64>),
    Index,
}

impl FetchPolicy {
    pub(super) fn permits(self, seq: u64) -> bool {
        match self {
            Self::LiveFloor(floor) | Self::SavedFloor(floor) => {
                floor.is_some_and(|floor| seq < floor)
            }
            Self::Index => true,
        }
    }

    pub(super) fn mode(self) -> HubSourceCloudMode {
        match self {
            Self::LiveFloor(_) => HubSourceCloudMode::LiveFloor,
            Self::SavedFloor(_) => HubSourceCloudMode::SavedFloor,
            Self::Index => HubSourceCloudMode::Index,
        }
    }
}

pub(super) fn fetch_policy(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    session: [u8; 16],
) -> rusqlite::Result<FetchPolicy> {
    let saved = conn.query_row(
        "SELECT cloud_read_mode,saved_fold_floor FROM session_cut_generations WHERE cut_id=?1 AND session_ref=?2",
        params![cut, session],
        |r| Ok((r.get::<_, String>(0)?, get_optional_unsigned(r, 1)?)),
    ).optional()?;
    match saved.as_ref().map(|(mode, floor)| (mode.as_str(), *floor)) {
        Some(("index", _)) => Ok(FetchPolicy::Index),
        Some(("saved_floor", floor)) => Ok(FetchPolicy::SavedFloor(floor)),
        _ => Ok(FetchPolicy::LiveFloor(fold_floor(conn, session)?)),
    }
}

/// A retired or held stream is visible only to a still-open local cut that
/// froze it. Read the current cut here, not the uploader's cached job.
pub(super) fn check_held_source(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    cut: [u8; 16],
    session: [u8; 16],
    stream: &str,
    floor: u64,
    end: u64,
) -> rusqlite::Result<bool> {
    if held::frozen_floor(conn, history, session, stream)?.is_none() {
        return Ok(true);
    }
    let open = conn
        .query_row(
            &format!("SELECT {OPEN_LOCAL_CUT} FROM session_cuts c WHERE c.cut_id=?1"),
            [cut],
            |r| r.get::<_, bool>(0),
        )
        .optional()?
        .unwrap_or(false);
    let Some(row) = cut_load(conn, cut)?.filter(|row| open && row.local && !row.abort_requested)
    else {
        return Ok(false);
    };
    for item in cut_items(&row)? {
        if item.session_ref == session && item.stream == stream && item.end_offset == end {
            return Ok(row.hub_floors.get(&hub_floor_key(&item)) == Some(&floor));
        }
    }
    Ok(false)
}
