//! Conversations whose cloud container this computer deletes because every
//! stream in it was discarded.
//!
//! The row is written in the transaction that also forgets what this computer
//! recorded about the cloud copy, before the cloud is asked to delete it. From
//! then on the conversation has no lease and no cloud records, like one after a
//! backup wipe or a new enrollment. Whether the request arrived, was lost, or
//! was never sent, the next bind therefore starts from what the cloud has: no
//! container, or the old head, which it verifies like any other. No state in
//! between can look like a cloud that lost history. A program that doesn't know
//! this table sees the same ordinary state, only without a retry.
//!
//! `floors` answers for the stream offsets that the cloud had confirmed. The
//! row stays until the cloud confirms a new head, because the forgotten records
//! can no longer say so.

use super::{
    cut_fence, fixed_bytes, get_unsigned, hub_cuts, index_error, resolve_history, retention,
    session_history, sql_u64, EngramStore, EngramStoreError, HistoryScope, HistoryTables,
    LeaseState, Migration,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;

pub(crate) const TABLE: &str = "session_container_removals";

pub(crate) const MIGRATION: Migration = Migration {
    version: 85,
    statements: "
        CREATE TABLE session_container_removals (
            session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
            -- 1 until the cloud has confirmed that the container is gone.
            pending INTEGER NOT NULL CHECK(pending IN (0,1)),
            token_object_id BLOB NOT NULL CHECK(length(token_object_id)=16),
            floors TEXT NOT NULL,
            failures INTEGER NOT NULL DEFAULT 0 CHECK(failures>=0),
            retry_at_ms INTEGER NOT NULL DEFAULT 0 CHECK(retry_at_ms>=0)
        ) STRICT;
        CREATE INDEX session_container_removals_pending
            ON session_container_removals(retry_at_ms) WHERE pending=1;
        CREATE INDEX lease_state_inactive ON lease_state(session_ref) WHERE state='inactive';
    ",
};

/// A container that the cloud still has to delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingContainerRemoval {
    pub session: [u8; 16],
    /// The token of the head that was found to hold nothing. A container with
    /// another head must not be deleted.
    pub token_object_id: [u8; 16],
    /// How often the request has failed.
    pub failures: u32,
}

fn discarded_inactive_sql(conn: &Connection) -> rusqlite::Result<String> {
    let HistoryTables {
        floors, offsets, ..
    } = resolve_history(conn, HistoryScope::AllLive)?;
    Ok(format!(
        "SELECT l.session_ref FROM lease_state l
     WHERE l.state='inactive' AND l.session_ref>?1
       AND EXISTS(SELECT 1 FROM {floors} f
           WHERE f.session_ref=l.session_ref AND f.floor>0)
       AND NOT EXISTS(SELECT 1 FROM {offsets} o
           LEFT JOIN {floors} f USING(session_ref,stream)
           WHERE o.session_ref=l.session_ref AND o.end_offset>COALESCE(f.floor,0))
     ORDER BY l.session_ref LIMIT ?2"
    ))
}

/// Clears also run on a store that an earlier program left at an older schema.
fn ready(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [TABLE],
        |row| row.get(0),
    )
}

/// A head's token, and by stream the offset up to which it was discarded.
type EmptiedHead = ([u8; 16], BTreeMap<String, u64>);

/// The head whose container can go, with the stream offsets it covers: every
/// stream was discarded to its end in a head that the cloud confirmed, this
/// computer holds nothing beyond that, and no upload, move or cut needs it.
///
/// `lease` is the state that the caller found the lease in, active or inactive.
/// Inactive has several reasons, and only the caller can read whether this one
/// is an idle release.
fn removable(
    conn: &Connection,
    session: [u8; 16],
    lease: LeaseState,
    term: u64,
) -> rusqlite::Result<Option<EmptiedHead>> {
    if hub_cuts::old_container::exists(conn, session)? {
        return Ok(None);
    }
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    let HistoryTables { offsets, .. } = history;
    if !matches!(lease, LeaseState::Active | LeaseState::Inactive) {
        return Ok(None);
    }
    let settled: bool = conn.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM lease_state WHERE session_ref=?1 AND state=?3
                AND classification_term=?2 AND acquire_id IS NULL AND pub_ok='ok')
            AND NOT EXISTS(SELECT 1 FROM session_cas_intents_v3 WHERE session_ref=?1)
            AND NOT EXISTS(SELECT 1 FROM pending_tail_claims WHERE session_ref=?1)
            AND NOT EXISTS(SELECT 1 FROM completed_tail_uploads WHERE session_ref=?1)
            AND NOT EXISTS(SELECT 1 FROM writer_fold_state WHERE session_ref=?1
                AND (pending_fold IS NOT NULL OR compaction_cursor IS NOT NULL))
            AND NOT EXISTS(SELECT 1 FROM session_handed_off WHERE session_ref=?1)
            AND NOT EXISTS(SELECT 1 FROM session_hub_latches WHERE session_ref=?1)
            AND NOT EXISTS(SELECT 1 FROM session_hub_receiver_fences WHERE session_ref=?1)
            AND NOT EXISTS(SELECT 1 FROM session_accepted_hub_imports WHERE session_ref=?1)
            AND NOT EXISTS(SELECT 1 FROM session_local_only_floors WHERE session_ref=?1)
            AND NOT EXISTS(SELECT 1 FROM session_trim_requests t
                JOIN {offsets} o USING(session_ref,stream)
                WHERE t.session_ref=?1 AND t.requested_floor>o.end_offset)"
        ),
        params![session, sql_u64(term)?, lease.as_str()],
        |row| row.get(0),
    )?;
    if !settled
        || cut_fence(conn, session)?.is_some()
        || hub_cuts::hub_writer_refusal(conn, session)?.is_some()
        || !retention::reserving_cuts(conn, session)?.is_empty()
    {
        return Ok(None);
    }
    let head: u64 = conn.query_row(&history.wal_head_sql(), [session], |row| {
        get_unsigned(row, 0)
    })?;
    let uploaded: Option<u64> = conn
        .query_row(
            "SELECT uploaded_through FROM writer_upload_watermarks WHERE session_ref=?1",
            [session],
            |row| get_unsigned(row, 0),
        )
        .optional()?;
    let token: Option<Vec<u8>> = conn
        .query_row(
            "SELECT token_object_id FROM session_protected_unions WHERE session_ref=?1",
            [session],
            |row| row.get(0),
        )
        .optional()?;
    let (Some(token), Some(signed)) = (token, retention::confirmed_state(conn, session)?) else {
        return Ok(None);
    };
    if uploaded != Some(head) || !signed.reservations.is_empty() {
        return Ok(None);
    }
    let ends = conn
        .prepare(&format!(
            "SELECT stream,end_offset FROM {offsets} WHERE session_ref=?1"
        ))?
        .query_map([session], |row| Ok((row.get(0)?, get_unsigned(row, 1)?)))?
        .collect::<rusqlite::Result<BTreeMap<String, u64>>>()?;
    let floors: BTreeMap<_, _> = signed
        .streams
        .iter()
        .filter(|stream| stream.floor == stream.end)
        .map(|stream| (stream.label.clone(), stream.floor))
        .collect();
    // The signed list and the local one must name the same streams with the
    // same ends, or one side has bytes that the other doesn't know.
    if floors.len() != signed.streams.len()
        || floors != ends
        || floors.values().all(|end| *end == 0)
    {
        return Ok(None);
    }
    for (stream, end) in &floors {
        if retention::floor_state(conn, session, stream)?.map_or(0, |state| state.0) != *end {
            return Ok(None);
        }
    }
    Ok(Some((
        fixed_bytes(token, "invalid confirmed session token")?,
        floors,
    )))
}

/// The offset that the cloud had confirmed for a stream when its container was
/// given up. Its bytes were discarded, so none of them is missing in the cloud.
pub(crate) fn covered_floor(
    conn: &Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<Option<u64>> {
    if !ready(conn)? {
        return Ok(None);
    }
    let floors: Option<String> = conn
        .query_row(
            "SELECT floors FROM session_container_removals WHERE session_ref=?1",
            [session],
            |row| row.get(0),
        )
        .optional()?;
    let Some(floors) = floors else {
        return Ok(None);
    };
    let floors: BTreeMap<String, u64> =
        serde_json::from_str(&floors).map_err(|error| index_error(&error.to_string()))?;
    Ok(floors.get(stream).copied())
}

/// The cloud confirmed a head for this conversation again. Its records answer
/// from here on, and an unfinished removal must not touch that head.
pub(crate) fn forget(conn: &Connection, session: [u8; 16]) -> rusqlite::Result<()> {
    if ready(conn)? {
        conn.execute(
            "DELETE FROM session_container_removals WHERE session_ref=?1",
            [session],
        )?;
    }
    Ok(())
}

/// An enrollment ends or its cloud data is wiped while a container still waits
/// for its removal. Hold the conversation like every other one whose lease is
/// dropped: if the account comes back with the container still in it, the next
/// bind finds it and it can be removed then.
pub(crate) fn hold_unfinished(conn: &Connection) -> rusqlite::Result<()> {
    if !ready(conn)? {
        return Ok(());
    }
    hub_cuts::grant_or_defer_local_authority(
        conn,
        "SELECT session_ref FROM session_container_removals WHERE pending=1",
        [],
    )?;
    conn.execute(
        "UPDATE session_container_removals SET pending=0 WHERE pending=1",
        [],
    )?;
    Ok(())
}

pub const CONTAINER_REMOVAL_MAX_WAIT_MS: u64 = 6 * 60 * 60 * 1000;
pub const CONTAINER_REPLACEMENT_MAX_WAIT_MS: u64 = 60 * 1000;

impl EngramStore {
    /// Whether `begin_container_removal` would accept this conversation now.
    pub fn container_removable(
        &self,
        session: [u8; 16],
        lease: LeaseState,
        term: u64,
    ) -> Result<bool, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| Ok(removable(conn, session, lease, term)?.is_some()))
            .map_err(Into::into)
    }

    /// Give up a conversation's cloud copy in favour of its removal: record the
    /// intent and forget the lease and every cloud record in one transaction.
    /// Everything that could still need the container is checked in it, so a cut
    /// or an append that commits first keeps the container, and one that commits
    /// later finds a conversation that has to bind again. Returns false, with
    /// nothing changed, if the container has to stay.
    pub fn begin_container_removal(
        &self,
        session: [u8; 16],
        lease: LeaseState,
        term: u64,
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            let history = resolve_history(conn, HistoryScope::Live(session))?;
            let floor_table = history.floors;
            let Some((token, floors)) = removable(conn, session, lease, term)? else {
                return Ok(false);
            };
            let head: u64 = conn.query_row(&history.wal_head_sql(), [session], |row| {
                get_unsigned(row, 0)
            })?;
            // The upload watermark deleted below can be the only record of how
            // far the container's sequence numbers went: a session taken over
            // after its discard has no local records. If they started again and
            // the container then turned out to be still there, its head would
            // cover new records that were never uploaded.
            hub_cuts::raise_sequence_floor(conn, session, head)?;
            conn.execute(
                &format!(
                    "INSERT OR IGNORE INTO session_local_only_floors(session_ref,stream)
                 SELECT session_ref,stream FROM {floor_table}
                 WHERE session_ref=?1 AND floor>0"
                ),
                [session],
            )?;
            for table in hub_cuts::cloud_session_tables(conn)? {
                conn.execute(
                    &format!("DELETE FROM \"{table}\" WHERE session_ref=?1"),
                    [session],
                )?;
            }
            let floors =
                serde_json::to_string(&floors).map_err(|error| index_error(&error.to_string()))?;
            conn.execute(
                "INSERT INTO session_container_removals(session_ref,pending,token_object_id,floors)
                 VALUES(?1,1,?2,?3)
                 ON CONFLICT(session_ref) DO UPDATE SET pending=1,
                     token_object_id=excluded.token_object_id,floors=excluded.floors,
                     failures=0,retry_at_ms=0",
                params![session, token, floors],
            )?;
            Ok(true)
        })
    }

    /// Conversations after `after` without an active lease in which every stream
    /// was discarded to its end. Their containers may have been released before
    /// this computer or the Worker could remove them. `removable` has the last
    /// word, this only keeps every other conversation out of the caller's way.
    pub fn discarded_inactive_containers(
        &self,
        after: Option<[u8; 16]>,
        limit: u32,
    ) -> Result<Vec<[u8; 16]>, EngramStoreError> {
        self.inner
            .with_conn_snapshot(|conn| {
                conn.prepare_cached(&discarded_inactive_sql(conn)?)?
                    .query_map(
                        params![after.as_ref().map_or(&[][..], |id| &id[..]), limit],
                        |row| fixed_bytes(row.get(0)?, "invalid lease session"),
                    )?
                    .collect()
            })
            .map_err(Into::into)
    }

    /// Removals to ask the cloud for at `now`, longest due first. A deadline
    /// beyond the longest wait we save cannot still be running.
    pub fn due_container_removals(
        &self,
        now: u64,
        limit: u32,
    ) -> Result<Vec<PendingContainerRemoval>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.prepare_cached(
                    "SELECT session_ref,token_object_id,failures FROM session_container_removals r
                     WHERE pending=1 AND (retry_at_ms<=?1 OR retry_at_ms>?3 OR
                        (retry_at_ms>?4
                         AND EXISTS(SELECT 1 FROM session_local_authority a WHERE a.session_ref=r.session_ref)
                         AND NOT EXISTS(SELECT 1 FROM lease_state l WHERE l.session_ref=r.session_ref)))
                     ORDER BY retry_at_ms,session_ref LIMIT ?2",
                )?
                .query_map(params![
                    sql_u64(now)?,
                    limit,
                    sql_u64(now)?.saturating_add(CONTAINER_REMOVAL_MAX_WAIT_MS as i64),
                    sql_u64(now)?.saturating_add(CONTAINER_REPLACEMENT_MAX_WAIT_MS as i64),
                ], |row| {
                    Ok(PendingContainerRemoval {
                        session: fixed_bytes(row.get(0)?, "invalid removal session")?,
                        token_object_id: fixed_bytes(row.get(1)?, "invalid removal token")?,
                        failures: get_unsigned(row, 2)?,
                    })
                })?
                .collect()
            })
            .map_err(Into::into)
    }

    /// The removal that still has to be sent for this conversation. None once
    /// it has a lease again: whoever took it needs the container, so the
    /// removal is called off for good.
    pub fn claim_container_removal(
        &self,
        session: [u8; 16],
    ) -> Result<Option<PendingContainerRemoval>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| {
            if hub_cuts::old_container::exists(conn, session)? {
                return Ok(None);
            }
            conn.execute(
                "UPDATE session_container_removals SET pending=0 WHERE session_ref=?1 AND pending=1
                 AND EXISTS(SELECT 1 FROM lease_state l WHERE l.session_ref=?1)",
                [session],
            )?;
            conn.query_row(
                "SELECT token_object_id,failures FROM session_container_removals
                 WHERE session_ref=?1 AND pending=1",
                [session],
                |row| {
                    Ok(PendingContainerRemoval {
                        session,
                        token_object_id: fixed_bytes(row.get(0)?, "invalid removal token")?,
                        failures: get_unsigned(row, 1)?,
                    })
                },
            )
            .optional()
        })
    }

    /// The cloud no longer has the container, or it isn't this computer's to
    /// remove any more.
    pub fn finish_container_removal(&self, session: [u8; 16]) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE session_container_removals SET pending=0 WHERE session_ref=?1",
                [session],
            )?;
            Ok(())
        })
    }

    /// Only confirmed removal of the requested container retires held ranges.
    /// A refusal or a reply for work that was called off is not a deletion.
    pub fn confirm_container_removal(
        &self,
        session: [u8; 16],
        token: [u8; 16],
    ) -> Result<(), EngramStoreError> {
        self.with_cleanup_change(Some(session), |conn| {
            let generations = session_history::generations_ready(conn)?;
            let changed = conn.execute(
                "UPDATE session_container_removals SET pending=0
                 WHERE session_ref=?1 AND token_object_id=?2 AND pending=1",
                params![session, token],
            )?;
            if changed == 1
                && generations
                && !conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM session_container_records WHERE session_ref=?1)",
                    [session],
                    |r| r.get::<_, bool>(0),
                )?
            {
                hub_cuts::held::retire(conn, session, None)?;
            }
            Ok(())
        })
    }

    pub fn retry_container_removal(
        &self,
        session: [u8; 16],
        retry_at_ms: u64,
    ) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE session_container_removals SET failures=failures+1,retry_at_ms=?2
                 WHERE session_ref=?1 AND pending=1",
                params![session, sql_u64(retry_at_ms)?],
            )?;
            Ok(())
        })
    }

    /// Whether the conversation has neither a lease nor a cloud copy because
    /// this computer gave its container up. Every byte it ever had there was
    /// discarded, so nothing is left to upload.
    pub fn container_given_up(&self, session: [u8; 16]) -> Result<bool, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM session_container_removals WHERE session_ref=?1)
                     AND NOT EXISTS(SELECT 1 FROM lease_state WHERE session_ref=?1)
                     AND NOT EXISTS(SELECT 1 FROM session_local_authority WHERE session_ref=?1)",
                    [session],
                    |row| row.get(0),
                )
            })
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests;
