use super::super::{
    get_unsigned, index_error, resolve_history, EngramStore, EngramStoreError, HistoryScope,
    Migration,
};
use super::{hub_cuts, retention};
use engram_core::cloud::v3::session::Head;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

pub(crate) const TABLE: &str = "session_container_replacements";

pub(crate) const MIGRATION: Migration = Migration {
    version: 94,
    statements: "
        CREATE TABLE session_container_replacements (
            session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
            data BLOB NOT NULL,
            deferred_wal_floor INTEGER NOT NULL DEFAULT 0 CHECK(deferred_wal_floor>=0)
        ) STRICT;
        -- The old writer used an empty floor map only for replacements. It
        -- already cleared their cloud records, so the next bind compares again.
        DELETE FROM session_container_removals WHERE floors='{}';
    ",
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplacementFence {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_tail: Option<[u8; 16]>,
    pub head: Head,
    pub bind_gen: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplacementIntent {
    pub attempt: [u8; 16],
    pub start: ReplacementFence,
    pub local_seq: u64,
    pub previous_attempt: Option<[u8; 16]>,
    pub started: bool,
    /// The head that matched the disk. If confirmation's reply is lost, the
    /// writer can ask the cloud to confirm the same verified head again.
    pub finish: Option<ReplacementFence>,
    pub discard: Option<ReplacementFence>,
    pub failures: u32,
    pub retry_at_ms: u64,
    pub failure: Option<String>,
}

pub struct ReplacementWork {
    pub session: [u8; 16],
    pub intent: ReplacementIntent,
    pub uploaded: Option<u64>,
    pub discard_requested: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReplacementOutcome {
    Confirmed,
    Abandoned,
    Discarded,
}

/// A provisional writer receipt is useful to the writer, but it does not
/// protect a single byte for pruning, handoff, or participant coverage.
pub(crate) fn finished_cloud_copy(conn: &Connection, session: [u8; 16]) -> rusqlite::Result<bool> {
    // Historical stores are opened with the migration chain of their format.
    match conn.prepare_cached(
        "SELECT NOT EXISTS(SELECT 1 FROM session_container_replacements WHERE session_ref=?1)",
    ) {
        Ok(mut query) => query.query_row([session], |row| row.get(0)),
        Err(rusqlite::Error::SqliteFailure(_, Some(message)))
            if message == "no such table: session_container_replacements" =>
        {
            Ok(true)
        }
        Err(error) => Err(error),
    }
}

fn table_exists(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [TABLE],
        |row| row.get(0),
    )
}

pub(crate) fn replacement_data(
    conn: &Connection,
    session: [u8; 16],
) -> rusqlite::Result<Option<Vec<u8>>> {
    if !table_exists(conn)? {
        return Ok(None);
    }
    conn.query_row(
        "SELECT data FROM session_container_replacements WHERE session_ref=?1",
        [session],
        |row| row.get(0),
    )
    .optional()
}

/// A clear of the account or a verified wipe abandons these attempts, not the
/// records they protected. Grant authority only where normal local ownership
/// permits it, and never apply the unfinished copy's deferred pruning.
pub(crate) fn clear_replacements(
    conn: &Connection,
    only: Option<[u8; 16]>,
    held_here: bool,
) -> rusqlite::Result<()> {
    if !table_exists(conn)? {
        return Ok(());
    }
    if held_here {
        hub_cuts::grant_or_defer_local_authority(conn,
            "SELECT session_ref FROM session_container_replacements WHERE ?1 IS NULL OR session_ref=?1", [only])?;
    }
    conn.execute(
        "DELETE FROM session_container_replacements WHERE ?1 IS NULL OR session_ref=?1",
        [only],
    )?;
    Ok(())
}

fn encode(intent: &ReplacementIntent) -> rusqlite::Result<Vec<u8>> {
    serde_json::to_vec(intent).map_err(|error| index_error(&error.to_string()))
}

pub(crate) fn defer_fold_pruning(
    conn: &Connection,
    session: [u8; 16],
    floor: u64,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE session_container_replacements SET deferred_wal_floor=MAX(deferred_wal_floor,?2) WHERE session_ref=?1",
        params![session, super::sql_u64(floor)?],
    )?;
    Ok(())
}

pub(super) fn insert(
    conn: &Connection,
    session: [u8; 16],
    fence: &ReplacementFence,
    local_seq: u64,
    attempt: [u8; 16],
) -> rusqlite::Result<()> {
    let intent = ReplacementIntent {
        attempt,
        start: fence.clone(),
        local_seq,
        previous_attempt: None,
        started: false,
        finish: None,
        discard: None,
        failures: 0,
        retry_at_ms: 0,
        failure: None,
    };
    conn.execute(
        "INSERT INTO session_container_replacements(session_ref,data) VALUES(?1,?2)",
        params![session, encode(&intent)?],
    )?;
    Ok(())
}

fn chat_is_emptied(conn: &Connection, session: [u8; 16]) -> rusqlite::Result<bool> {
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    conn.query_row(&format!(
        "SELECT EXISTS(SELECT 1 FROM session_discard_requests WHERE session_ref=?1)
         AND NOT EXISTS(SELECT 1 FROM {offsets} o LEFT JOIN session_discard_requests d
            USING(session_ref,stream) WHERE o.session_ref=?1 AND o.end_offset>COALESCE(d.target,0))",
        offsets = history.offsets,
    ), [session], |row| row.get(0))
}

impl EngramStore {
    pub fn session_replacement_bytes(&self, session: [u8; 16]) -> Result<u64, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| {
                let history = resolve_history(conn, HistoryScope::Live(session))?;
                conn.query_row(
                    &format!(
                        "SELECT COALESCE(SUM(length(bytes)),0) FROM {} WHERE session_ref=?1",
                        history.records,
                    ),
                    [session],
                    |row| get_unsigned(row, 0),
                )
            })
            .map_err(Into::into)
    }

    /// Only open intents are visited; record history is not part of scheduling.
    pub fn session_replacements(&self) -> Result<Vec<ReplacementWork>, EngramStoreError> {
        self.inner.with_conn_snapshot(|conn| {
            let mut query = conn.prepare_cached(
                "SELECT r.session_ref,r.data,w.uploaded_through,
                     EXISTS(SELECT 1 FROM session_discard_requests d WHERE d.session_ref=r.session_ref)
                 FROM session_container_replacements r
                 LEFT JOIN writer_upload_watermarks w USING(session_ref) ORDER BY r.session_ref"
            )?;
            let rows = query.query_map([], |row| {
                let session = super::super::fixed_bytes(row.get(0)?, "invalid replacement session")?;
                let bytes: Vec<u8> = row.get(1)?;
                let intent = serde_json::from_slice(&bytes).map_err(|error| index_error(&error.to_string()))?;
                let some_stream_discarded = row.get::<_, bool>(3)?;
                Ok(ReplacementWork {
                    session, intent, uploaded: super::super::get_optional_unsigned(row, 2)?,
                    discard_requested: some_stream_discarded && chat_is_emptied(conn, session)?,
                })
            })?;
            rows.collect()
        }).map_err(Into::into)
    }

    /// A discarded chat may have no committed head in the new copy. Check
    /// intent against local stream ends, not the provisional cloud watermark.
    pub fn claim_replacement_discard(
        &self,
        session: [u8; 16],
        expected: &ReplacementIntent,
        fence: &ReplacementFence,
    ) -> Result<Option<ReplacementIntent>, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            if !chat_is_emptied(conn, session)? {
                return Ok(None);
            }
            let mut next = expected.clone();
            next.discard = Some(fence.clone());
            if conn.execute(
                "UPDATE session_container_replacements SET data=?3 WHERE session_ref=?1 AND data=?2",
                params![session, encode(expected)?, encode(&next)?],
            )? == 0 {
                return Ok(None);
            }
            // End admission before sending discard so the fenced head still
            // describes an intentionally emptied chat after a lost reply.
            conn.execute("DELETE FROM lease_state WHERE session_ref=?1", [session])?;
            Ok(Some(next))
        })
    }

    pub fn session_has_finished_cloud_copy(
        &self,
        session: [u8; 16],
    ) -> Result<bool, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| finished_cloud_copy(conn, session))
            .map_err(Into::into)
    }

    pub fn session_replacement_intent(
        &self,
        session: [u8; 16],
    ) -> Result<Option<ReplacementIntent>, EngramStoreError> {
        self.require_session_scope(session)?;
        let row: Option<Vec<u8>> = self.inner.with_conn(|conn| {
            conn.query_row(
                "SELECT data FROM session_container_replacements WHERE session_ref=?1",
                [session],
                |row| row.get(0),
            )
            .optional()
        })?;
        row.map(|bytes| {
            serde_json::from_slice(&bytes)
                .map_err(|error| EngramStoreError::InvalidData(error.to_string()))
        })
        .transpose()
    }

    pub fn update_session_replacement(
        &self,
        session: [u8; 16],
        expected: &ReplacementIntent,
        next: &ReplacementIntent,
        reset_writer: bool,
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            let changed = conn.execute(
                "UPDATE session_container_replacements SET data=?3, deferred_wal_floor=CASE WHEN ?4 THEN 0 ELSE deferred_wal_floor END
                 WHERE session_ref=?1 AND data=?2",
                params![session, encode(expected)?, encode(next)?, reset_writer],
            )? != 0;
            if changed && reset_writer {
                forget_writer(conn, session)?;
            }
            Ok(changed)
        })
    }

    /// Drop the intent without letting the provisional writer records authorize
    /// pruning, or finish a read-back and apply the deferred fold pruning.
    pub fn close_session_replacement(
        &self,
        session: [u8; 16],
        expected: &ReplacementIntent,
        outcome: ReplacementOutcome,
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            if outcome == ReplacementOutcome::Confirmed && expected.finish.is_none() {
                return Err(super::super::store_conflict(
                    "replacement has no read-back proof",
                ));
            }
            let deferred = conn.query_row(
                "DELETE FROM session_container_replacements WHERE session_ref=?1 AND data=?2 RETURNING deferred_wal_floor",
                params![session, encode(expected)?],
                |row| get_unsigned::<u64>(row, 0),
            ).optional()?;
            if let Some(deferred) = deferred {
                match outcome {
                    ReplacementOutcome::Confirmed => {
                        if let Some(state) = retention::confirmed_state(conn, session)? {
                            retention::write_confirmed_state(conn, session, &state)?;
                        }
                        if deferred > 0 {
                            prune_completed_fold(conn, session, deferred)?;
                        }
                    }
                    ReplacementOutcome::Abandoned => forget_writer(conn, session)?,
                    ReplacementOutcome::Discarded => record_discard(conn, session, expected)?,
                }
            }
            Ok(deferred.is_some())
        })
    }
}

fn record_discard(
    conn: &Connection,
    session: [u8; 16],
    intent: &ReplacementIntent,
) -> rusqlite::Result<()> {
    let fence = intent
        .discard
        .as_ref()
        .ok_or_else(|| super::super::store_conflict("replacement has no discard intent"))?;
    hub_cuts::clear_cloud_records_of(conn, session, false)?;
    conn.execute(
        "DELETE FROM session_local_authority WHERE session_ref=?1",
        [session],
    )?;
    let mut query =
        conn.prepare("SELECT stream,target FROM session_discard_requests WHERE session_ref=?1")?;
    let floors = query
        .query_map([session], |row| {
            Ok((row.get::<_, String>(0)?, get_unsigned::<u64>(row, 1)?))
        })?
        .collect::<rusqlite::Result<std::collections::BTreeMap<_, _>>>()?;
    let floors = serde_json::to_string(&floors).map_err(|error| index_error(&error.to_string()))?;
    // The marker is already confirmed; for an empty replacement there is no
    // token to record and its identifier will never be sent as a deletion.
    let marker = fence.head.token_object_id.map_or(intent.attempt, |id| id.0);
    conn.execute(
        "INSERT INTO session_container_removals(session_ref,pending,token_object_id,floors) VALUES(?1,0,?2,?3)
         ON CONFLICT(session_ref) DO UPDATE SET pending=0,token_object_id=excluded.token_object_id,floors=excluded.floors",
        params![session, marker, floors],
    )?;
    Ok(())
}

fn forget_writer(conn: &Connection, session: [u8; 16]) -> rusqlite::Result<()> {
    hub_cuts::clear_cloud_records_of(conn, session, false)?;
    hub_cuts::grant_or_defer_local_authority(conn, "SELECT ?1 AS session_ref", [session])
}

fn prune_completed_fold(conn: &Connection, session: [u8; 16], floor: u64) -> rusqlite::Result<()> {
    let mut prefixes = Vec::new();
    if let Some(state) = retention::confirmed_state(conn, session)? {
        for stream in state.streams {
            let local = retention::floor_state(conn, session, &stream.label)?;
            let from = local.map_or(0, |row| row.0);
            if from < stream.floor {
                prefixes.push(retention::LocalWalPrefix {
                    stream: stream.label,
                    from,
                    through: stream.floor,
                });
            }
        }
    }
    hub_cuts::prune_uploaded_wal(conn, session, floor, &prefixes)?;
    Ok(())
}
