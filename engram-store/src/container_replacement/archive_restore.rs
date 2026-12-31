use super::*;
use crate::{cut_items, cut_load, index_error};
use std::ops::Range;

pub(crate) const TABLE: &str = "session_archive_restore_proofs";

fn ready(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [TABLE],
        |r| r.get(0),
    )
}

pub(crate) fn accept(
    conn: &Connection,
    session: [u8; 16],
    cut: [u8; 16],
    restore: bool,
) -> rusqlite::Result<()> {
    if ready(conn)? {
        // A later import supersedes an earlier restore, even when it is a move.
        delete(conn, session)?;
        if restore {
            conn.execute(
                "INSERT INTO session_archive_restore_proofs(session_ref,cut_id) VALUES(?1,?2)",
                params![session, cut],
            )?;
        }
    }
    Ok(())
}

type ObservedFloors = BTreeMap<String, u64>;

struct RestoreProof {
    cut: [u8; 16],
    floors: Option<ObservedFloors>,
}

fn restore_proof(conn: &Connection, session: [u8; 16]) -> rusqlite::Result<Option<RestoreProof>> {
    conn.query_row(
        "SELECT cut_id,observed_floors FROM session_archive_restore_proofs WHERE session_ref=?1",
        [session],
        |r| {
            Ok(RestoreProof {
                cut: crate::fixed_bytes(r.get(0)?, "invalid restore cut")?,
                floors: r
                    .get::<_, Option<String>>(1)?
                    .map(|json| {
                        serde_json::from_str(&json).map_err(|e| index_error(&e.to_string()))
                    })
                    .transpose()?,
            })
        },
    )
    .optional()
}

fn starts_later(state: &SessionConfirmedState, observed: &BTreeMap<String, u64>) -> bool {
    state
        .streams
        .iter()
        .any(|stream| stream.floor > observed.get(&stream.label).copied().unwrap_or(0))
}

/// Acceptance points to the authenticated manifest. The grant only covers the
/// bytes that file contained, not any other prefix that happens to be local.
pub(super) fn ranges(
    conn: &Connection,
    session: [u8; 16],
    state: &SessionConfirmedState,
) -> rusqlite::Result<BTreeMap<String, Range<u64>>> {
    let Some(proof) = restore_proof(conn, session)? else {
        return Ok(BTreeMap::new());
    };
    if proof
        .floors
        .as_ref()
        .is_some_and(|floors| starts_later(state, floors))
    {
        return Ok(BTreeMap::new());
    }
    let row = cut_load(conn, proof.cut)?.ok_or_else(|| index_error("missing restore cut"))?;
    cut_items(&row)?
        .into_iter()
        .filter(|item| item.session_ref == session)
        .map(|item| {
            let start = row
                .hub_manifest_floor(&item)
                .map_err(|e| index_error(&e.to_string()))?;
            Ok((item.stream, start..item.end_offset))
        })
        .collect()
}

/// Remember the first comparison while it waits for replacement. A successor
/// can append without revoking the restore, but cannot advance a signed start.
pub(crate) fn observe(
    conn: &Connection,
    session: [u8; 16],
    state: &SessionConfirmedState,
) -> rusqlite::Result<()> {
    let Some(proof) = restore_proof(conn, session)? else {
        return Ok(());
    };
    if let Some(floors) = proof.floors {
        if starts_later(state, &floors) {
            delete(conn, session)?;
        }
    } else {
        let floors: BTreeMap<_, _> = state.streams.iter().map(|s| (&s.label, s.floor)).collect();
        let json = serde_json::to_string(&floors).map_err(|e| index_error(&e.to_string()))?;
        conn.execute(
            "UPDATE session_archive_restore_proofs SET observed_floors=?2 WHERE session_ref=?1",
            params![session, json],
        )?;
    }
    Ok(())
}

pub(crate) fn consume(conn: &Connection, session: [u8; 16]) -> rusqlite::Result<()> {
    if ready(conn)? {
        delete(conn, session)?;
    }
    Ok(())
}

pub(crate) fn consume_observed(
    conn: &Connection,
    session: Option<[u8; 16]>,
) -> rusqlite::Result<()> {
    if ready(conn)? {
        conn.execute(
            "DELETE FROM session_archive_restore_proofs
              WHERE observed_floors IS NOT NULL AND (?1 IS NULL OR session_ref=?1)",
            params![session],
        )?;
    }
    Ok(())
}

fn delete(conn: &Connection, session: [u8; 16]) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM session_archive_restore_proofs WHERE session_ref=?1",
        params![session],
    )?;
    Ok(())
}

pub(crate) fn has_proof(conn: &Connection, session: [u8; 16]) -> rusqlite::Result<bool> {
    if !ready(conn)? {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_archive_restore_proofs WHERE session_ref=?1)",
        [session],
        |r| r.get(0),
    )
}

pub(crate) fn waiting_on(
    conn: &Connection,
    session: [u8; 16],
    token: [u8; 16],
) -> rusqlite::Result<bool> {
    if !has_proof(conn, session)? {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_deferred_receiver_replacements WHERE session_ref=?1 AND token_id=?2)",
        params![session, token],
        |r| r.get(0),
    )
}

impl EngramStore {
    pub fn has_archive_restore_proof(&self, session: [u8; 16]) -> Result<bool, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| has_proof(conn, session))
            .map_err(Into::into)
    }

    pub fn observe_archive_restore_head(
        &self,
        session: [u8; 16],
        state: &SessionConfirmedState,
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session), |conn| observe(conn, session, state))
    }
}
