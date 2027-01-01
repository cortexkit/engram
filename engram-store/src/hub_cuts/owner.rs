use super::*;

pub(crate) const MIGRATION: Migration = Migration {
    version: 98,
    // Older programs will wipe an unknown table if it has a session_ref
    // column, but refuse the wipe otherwise. Leave that column unset: an
    // owner belongs to the whole cut, and losing it keeps the marks closed.
    statements: "CREATE TABLE session_cut_owners (
        cut_id BLOB PRIMARY KEY NOT NULL,
        agent_id TEXT NOT NULL,
        claim_epoch BLOB NOT NULL CHECK(length(claim_epoch)=8),
        session_ref BLOB
    ) WITHOUT ROWID;",
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CutOwner {
    pub agent_id: String,
    pub claim_epoch: u64,
}

pub(super) fn save(
    conn: &rusqlite::Connection,
    cut: [u8; 16],
    owner: &CutOwner,
) -> rusqlite::Result<()> {
    // Encoding all eight bytes preserves epochs above SQLite's signed range.
    conn.execute(
        "INSERT INTO session_cut_owners(cut_id,agent_id,claim_epoch) VALUES(?1,?2,?3)",
        params![cut, owner.agent_id, owner.claim_epoch.to_be_bytes()],
    )?;
    Ok(())
}

fn load(conn: &rusqlite::Connection, cut: [u8; 16]) -> rusqlite::Result<Option<CutOwner>> {
    conn.query_row(
        "SELECT agent_id,claim_epoch FROM session_cut_owners WHERE cut_id=?1",
        [cut],
        |r| {
            Ok(CutOwner {
                agent_id: r.get(0)?,
                claim_epoch: u64::from_be_bytes(fixed_bytes(r.get(1)?, "invalid claim epoch")?),
            })
        },
    )
    .optional()
}

fn marked_sessions(conn: &rusqlite::Connection, cut: [u8; 16]) -> rusqlite::Result<Vec<[u8; 16]>> {
    let mut statement = conn.prepare_cached(
        "SELECT session_ref FROM session_handed_off WHERE cut_id=?1 ORDER BY session_ref",
    )?;
    let rows = statement.query_map([cut], |r| fixed_bytes(r.get(0)?, "invalid marked session"))?;
    rows.collect()
}

fn has_cloud_records(
    conn: &rusqlite::Connection,
    tables: &[String],
    session: [u8; 16],
) -> rusqlite::Result<bool> {
    for table in tables {
        // Every local append records activity, even without cloud backup.
        if table == "session_activity_v3" {
            continue;
        }
        if conn.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM \"{table}\" WHERE session_ref=?1)"),
            [session],
            |r| r.get(0),
        )? {
            return Ok(true);
        }
    }
    Ok(false)
}

impl EngramStore {
    pub fn session_cut_owner(&self, cut: [u8; 16]) -> Result<Option<CutOwner>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| load(conn, cut))?)
    }

    pub fn sessions_marked_by_cut(&self, cut: [u8; 16]) -> Result<Vec<[u8; 16]>, EngramStoreError> {
        Ok(self.inner.with_conn(|conn| marked_sessions(conn, cut))?)
    }

    /// The caller holds the writer lanes for every session it found marked.
    /// Recheck the triggering mark and the sealed owner in the cleanup
    /// transaction so a later import or handoff cannot act on a stale answer.
    pub fn lift_returned_cut(
        &self,
        session: [u8; 16],
        cut: [u8; 16],
        owner: &CutOwner,
        locked: &[[u8; 16]],
    ) -> Result<usize, EngramStoreError> {
        self.with_cleanup_change(None, |conn| {
            if handed_off_cut(conn, session)? != Some(cut)
                || load(conn, cut)?.as_ref() != Some(owner)
            {
                return Ok(0);
            }
            let sessions = marked_sessions(conn, cut)?;
            if sessions.iter().any(|session| !locked.contains(session)) {
                return Ok(0);
            }
            let cloud = cloud_session_tables(conn)?;
            for &session in &sessions {
                let key = params![cut, session];
                conn.execute(
                    "UPDATE session_hub_handoff_progress SET state='released',failure_code=NULL
                     WHERE cut_id=?1 AND session_ref=?2",
                    key,
                )?;
                for table in [
                    "session_handed_off",
                    "session_hub_latches",
                    "session_cut_containers",
                ] {
                    conn.execute(
                        &format!("DELETE FROM {table} WHERE cut_id=?1 AND session_ref=?2"),
                        key,
                    )?;
                }
                if has_cloud_records(conn, &cloud, session)? {
                    conn.execute(
                        "DELETE FROM session_local_authority WHERE session_ref=?1",
                        [session],
                    )?;
                    clear_cloud_records_of(conn, session, false)?;
                } else {
                    mark_local_authority(conn, session)?;
                }
            }
            Ok(sessions.len())
        })
    }
}
