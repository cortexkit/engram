use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReceiverMode {
    InPlace,
    Staged,
}

impl ReceiverMode {
    pub(crate) fn for_cut(conn: &rusqlite::Connection, id: [u8; 16]) -> rusqlite::Result<Self> {
        if session_history::generations_ready(conn)?
            && conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM session_staged_takeover_jobs WHERE cut_id=?1)",
                [id],
                |r| r.get(0),
            )?
        {
            Ok(Self::Staged)
        } else {
            Ok(Self::InPlace)
        }
    }

    pub(crate) fn jobs(self) -> &'static str {
        match self {
            Self::InPlace => "session_hub_takeover_jobs",
            Self::Staged => "session_staged_takeover_jobs",
        }
    }

    pub(crate) fn streams(self) -> &'static str {
        match self {
            Self::InPlace => "session_hub_takeover_streams",
            Self::Staged => "session_staged_takeover_streams",
        }
    }

    pub(crate) fn restore_links(self) -> &'static str {
        match self {
            Self::InPlace => "session_archive_restore_links",
            Self::Staged => "session_staged_archive_restore_links",
        }
    }
}

pub(super) fn receiver_jobs(conn: &rusqlite::Connection) -> rusqlite::Result<&'static str> {
    // Lifecycle clears can check whether an incoming cut fences a session
    // even on stores that do not yet have the staged receiver tables.
    Ok(if session_history::generations_ready(conn)? {
        "(SELECT * FROM session_hub_takeover_jobs UNION ALL SELECT * FROM session_staged_takeover_jobs)"
    } else {
        ReceiverMode::InPlace.jobs()
    })
}

/// Old programs can queue a receiver but cannot install a nonempty manifest:
/// the original history tables they query no longer exist. Move that queue
/// entry and its archive link, never its cut identifier, before installing.
pub(super) fn mode_for_install(
    conn: &rusqlite::Connection,
    id: [u8; 16],
) -> rusqlite::Result<ReceiverMode> {
    let mode = ReceiverMode::for_cut(conn, id)?;
    if mode == ReceiverMode::Staged
        || conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM session_in_place_takeovers WHERE cut_id=?1)",
            [id],
            |r| r.get(0),
        )?
    {
        return Ok(mode);
    }
    let dirty: bool = conn.query_row(
        "SELECT manifest_verified OR EXISTS(SELECT 1 FROM session_hub_takeover_streams WHERE cut_id=?1)
         FROM session_hub_takeover_jobs WHERE cut_id=?1",
        [id], |r| r.get(0),
    )?;
    if dirty {
        return Err(index_error("unmarked takeover already has a manifest"));
    }
    let job_columns = "cut_id,author,manifest_sha256,sealed_key,phase,job_state,manifest_verified,failure_index,failure_code,failure_detail,accept_outcome,release_outcome";
    conn.execute(&format!(
        "INSERT INTO session_staged_takeover_jobs({job_columns}) SELECT {job_columns} FROM session_hub_takeover_jobs WHERE cut_id=?1"
    ), [id])?;
    let link_columns = "cut_id,archive_id,protection,ticket_fingerprint,agent_id,participants_json";
    conn.execute(&format!(
        "INSERT INTO session_staged_archive_restore_links({link_columns}) SELECT {link_columns} FROM session_archive_restore_links WHERE cut_id=?1"
    ), [id])?;
    conn.execute(
        "DELETE FROM session_archive_restore_links WHERE cut_id=?1",
        [id],
    )?;
    conn.execute(
        "DELETE FROM session_hub_takeover_jobs WHERE cut_id=?1",
        [id],
    )?;
    Ok(ReceiverMode::Staged)
}
