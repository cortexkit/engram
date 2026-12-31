use super::session_history::{generations_ready, GENERATED, ORIGINAL, PRE_GENERATIONS};
use super::{
    cut_fence, decode_lease_row, get_unsigned, resolve_history, sql_u64, EngramStore,
    EngramStoreError, HistoryScope, HistoryTables, LeaseRow, LEASE_SELECT,
};
use rusqlite::OptionalExtension;
use std::{
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

const RENEWABLE_LEASE_RECHECK: Duration = Duration::from_secs(30);

/// A shortcut for a store with no renewable leases, never an authority on
/// whether a particular lease is valid or has work to do.
#[derive(Default)]
pub(super) struct RenewableLeaseHint(Mutex<Option<Instant>>);

impl RenewableLeaseHint {
    fn known_empty(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some_and(|until| Instant::now() < until)
    }

    fn record_empty(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) =
            Some(Instant::now() + RENEWABLE_LEASE_RECHECK);
    }

    pub(super) fn invalidate(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

pub struct SessionWatchFence {
    pub handed_off: bool,
    pub inactive_lease: Option<(u64, Vec<u8>)>,
}

impl EngramStore {
    /// Cross the same writer fence as a door append after closing admission.
    /// A caller releasing cloud authority must wait for already-authorized
    /// transactions to finish first.
    pub fn drain_session_appends(&self) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|_| Ok(()))
    }

    /// Omit settled idle releases and expired leases with nothing to upload.
    /// Idle expiry has its own paced scan; it does not need per-session work on
    /// every writer wake.
    pub fn session_writer_candidates(&self) -> Result<Vec<LeaseRow>, EngramStoreError> {
        self.inner
            .with_conn_snapshot(|conn| {
                let mut query = conn.prepare(&session_writer_candidates_sql(conn)?)?;
                let rows = query.query_map([], decode_lease_row)?;
                rows.collect()
            })
            .map_err(Into::into)
    }
}

fn session_writer_candidates_sql(conn: &rusqlite::Connection) -> rusqlite::Result<String> {
    let (tables, generated) = history_probe_tables(conn)?;
    let wal_head = live_history_value(
        tables.records,
        generated.map(|g| g.records),
        "MAX(h.seq)",
        "lease_state.session_ref",
        "",
    );
    let cloud = cloud_lease_rows(conn, "lease_state")?;
    Ok(format!("{LEASE_SELECT}
                WHERE {cloud} AND ((state <> 'inactive' AND NOT (state='local_only' AND loss_cause IS 'expired'))
                    OR acquire_id IS NOT NULL
                    OR (state='inactive' AND NOT EXISTS (
                        SELECT 1 FROM writer_fold_state f WHERE f.session_ref=lease_state.session_ref
                        AND f.pending_fold IS NULL AND f.compaction_cursor IS NULL
                        AND CASE WHEN json_valid(CAST(f.fold_recovery_journal AS TEXT)) THEN
                            json_extract(CAST(f.fold_recovery_journal AS TEXT), '$.idle_release_term')=lease_state.classification_term
                            AND json_extract(CAST(f.fold_recovery_journal AS TEXT), '$.history_unrepairable') IS NULL
                        ELSE 0 END
                    ))
                    OR (state='local_only' AND EXISTS (
                        SELECT 1 FROM writer_fold_state f WHERE f.session_ref=lease_state.session_ref
                        AND (f.pending_fold IS NOT NULL OR f.compaction_cursor IS NOT NULL)
                    ))
                    OR EXISTS (SELECT 1 FROM session_discard_requests d WHERE d.session_ref=lease_state.session_ref)
                    OR EXISTS (SELECT 1 FROM session_cas_intents_v3 i WHERE i.session_ref=lease_state.session_ref)
                    OR EXISTS (SELECT 1 FROM pending_tail_claims p WHERE p.session_ref=lease_state.session_ref)
                    OR EXISTS (SELECT 1 FROM session_handed_off h WHERE h.session_ref=lease_state.session_ref)
                    OR EXISTS (SELECT 1 FROM session_hub_latches h WHERE h.session_ref=lease_state.session_ref)
                    OR EXISTS (SELECT 1 FROM session_hub_receiver_fences h WHERE h.session_ref=lease_state.session_ref)
                    OR MAX(
                        {wal_head},
                        COALESCE((SELECT f.floor FROM session_sequence_floors f WHERE f.session_ref=lease_state.session_ref),0)
                    ) > COALESCE((SELECT u.uploaded_through FROM writer_upload_watermarks u WHERE u.session_ref=lease_state.session_ref),0))
                ORDER BY session_ref"))
}

impl EngramStore {
    /// Find one expired lease whose chat has been quiet, most recently written
    /// first. Advance past a failed candidate without loading the idle set.
    pub fn next_idle_lapsed_session(
        &self,
        idle_before: u64,
        after: Option<(u64, [u8; 16])>,
    ) -> Result<Option<(u64, [u8; 16])>, EngramStoreError> {
        let (after_ms, after_id) = after.unzip();
        self.inner
            .with_conn_snapshot(|conn| {
                conn.query_row(
                    &next_idle_lapsed_session_sql(conn)?,
                    rusqlite::params![
                        sql_u64(idle_before)?,
                        after_ms.map(sql_u64).transpose()?,
                        after_id
                    ],
                    |row| {
                        Ok((
                            get_unsigned(row, 0)?,
                            super::fixed_bytes(row.get(1)?, "bad lease session")?,
                        ))
                    },
                )
                .optional()
            })
            .map_err(Into::into)
    }

    pub fn session_last_write_ms(&self, session: [u8; 16]) -> Result<u64, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT written_at_ms FROM session_activity_v3 WHERE session_ref=?1",
                    [session],
                    |row| get_unsigned(row, 0),
                )
                .optional()
                .map(|written| written.unwrap_or(0))
            })
            .map_err(Into::into)
    }

    /// A cheap probe before loading any renewal rows. A local-only read floor
    /// (a discard or trim not yet written to the cloud) may be ahead of the
    /// floor the last signed cloud commit records; let the caller check those
    /// requests.
    pub fn session_renewal_maybe_busy(
        &self,
        now: u64,
        recent_ms: u64,
    ) -> Result<bool, EngramStoreError> {
        if self.renewable_lease_hint.known_empty() {
            return Ok(false);
        }
        self.inner
            .with_conn_snapshot(|conn| {
                let busy: bool = conn.query_row(
                    &session_renewal_maybe_busy_sql(conn)?,
                    [sql_u64(now)? - sql_u64(recent_ms)?],
                    |row| row.get(0),
                )?;
                if !busy {
                    let renewable: bool = conn.query_row(
                        &format!(
                            "SELECT EXISTS (SELECT 1 FROM lease_state WHERE {RENEWABLE_STATES})"
                        ),
                        [],
                        |row| row.get(0),
                    )?;
                    if !renewable {
                        // Publish the hint under the connection lock, so a lease write
                        // cannot commit between this check and the hint becoming visible.
                        self.renewable_lease_hint.record_empty();
                    }
                }
                Ok(busy)
            })
            .map_err(Into::into)
    }
}

fn next_idle_lapsed_session_sql(conn: &rusqlite::Connection) -> rusqlite::Result<String> {
    let (tables, generated) = history_probe_tables(conn)?;
    let wal_head = live_history_value(
        tables.records,
        generated.map(|g| g.records),
        "MAX(h.seq)",
        "l.session_ref",
        "",
    );
    let cloud = cloud_lease_rows(conn, "l")?;
    Ok(format!("SELECT COALESCE(a.written_at_ms,0),l.session_ref FROM lease_state l
                 LEFT JOIN session_activity_v3 a USING(session_ref)
                 WHERE l.state='local_only' AND l.loss_cause='expired' AND l.acquire_id IS NULL
                   AND {cloud} AND COALESCE(a.written_at_ms,0)<=?1
                   AND (?2 IS NULL OR COALESCE(a.written_at_ms,0)<?2
                      OR (COALESCE(a.written_at_ms,0)=?2 AND l.session_ref>?3))
                   AND MAX(
                      {wal_head},
                      COALESCE((SELECT f.floor FROM session_sequence_floors f WHERE f.session_ref=l.session_ref),0)
                   ) <= COALESCE((SELECT u.uploaded_through FROM writer_upload_watermarks u WHERE u.session_ref=l.session_ref),0)
                 ORDER BY 1 DESC,l.session_ref LIMIT 1"))
}

fn session_renewal_maybe_busy_sql(conn: &rusqlite::Connection) -> rusqlite::Result<String> {
    let (tables, generated) = history_probe_tables(conn)?;
    let wal_head = live_history_value(
        tables.records,
        generated.map(|g| g.records),
        "MAX(h.seq)",
        "l.session_ref",
        "",
    );
    let trim_floor = live_history_value(
        tables.floors,
        generated.map(|g| g.floors),
        "h.floor",
        "t.session_ref",
        "AND h.stream=t.stream",
    );
    let cloud = cloud_lease_rows(conn, "l")?;
    Ok(format!("SELECT EXISTS (SELECT 1 FROM lease_state l
                WHERE {RENEWABLE_STATES} AND {cloud} AND (
                    EXISTS (SELECT 1 FROM session_activity_v3 a WHERE a.session_ref=l.session_ref AND a.written_at_ms > ?1)
                    OR EXISTS (SELECT 1 FROM writer_fold_state f WHERE f.session_ref=l.session_ref AND f.compaction_cursor IS NOT NULL)
                    OR EXISTS (SELECT 1 FROM session_hub_receiver_fences h WHERE h.session_ref=l.session_ref)
                    OR EXISTS (
                        SELECT 1 FROM session_trim_requests t
                        WHERE t.session_ref=l.session_ref AND (
                            t.requested_floor > {trim_floor}
                            OR EXISTS (SELECT 1 FROM session_local_only_floors o WHERE o.session_ref=t.session_ref AND o.stream=t.stream)
                        )
                    )
                    OR EXISTS (
                        SELECT 1 FROM session_discard_requests d JOIN session_trim_requests t USING(session_ref,stream)
                        WHERE d.session_ref=l.session_ref AND t.requested_floor >= d.target
                    )
                    OR MAX(
                        {wal_head},
                        COALESCE((SELECT f.floor FROM session_sequence_floors f WHERE f.session_ref=l.session_ref),0),
                        COALESCE((SELECT u.uploaded_through FROM writer_upload_watermarks u WHERE u.session_ref=l.session_ref),0)
                    ) > l.ack_through_seq
                ))"))
}

fn history_probe_tables(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<(HistoryTables, Option<HistoryTables>)> {
    Ok(if generations_ready(conn)? {
        (ORIGINAL, Some(GENERATED))
    } else {
        (PRE_GENERATIONS, None)
    })
}

fn live_history_value(
    original: &str,
    generated: Option<&str>,
    value: &str,
    session: &str,
    constraint: &str,
) -> String {
    // Resolve the pointer inside the lease's subquery so SQLite can seek in
    // each layout. A switched chat with no matching row must return zero, not
    // fall back to the original, now retired history.
    let original =
        format!("(SELECT {value} FROM {original} h WHERE h.session_ref={session} {constraint})");
    match generated {
        Some(generated) => format!(
            "COALESCE((SELECT COALESCE((SELECT {value} FROM {generated} h
                         WHERE h.generation_id=g.generation_id AND h.session_ref={session} {constraint}),0)
                       FROM session_live_generations g WHERE g.session_ref={session}),
                      {original},0)"
        ),
        None => format!("COALESCE({original},0)"),
    }
}

impl EngramStore {
    pub fn session_renewable_leases(&self) -> Result<Vec<LeaseRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let cloud = cloud_lease_rows(conn, "lease_state")?;
                let mut query = conn.prepare(&format!(
                    "{LEASE_SELECT} WHERE {RENEWABLE_STATES} AND {cloud} ORDER BY session_ref"
                ))?;
                let rows = query.query_map([], decode_lease_row)?;
                rows.collect()
            })
            .map_err(Into::into)
    }

    #[cfg(feature = "test-sql-trace")]
    #[doc(hidden)]
    pub fn test_sql_total_changes(&self) -> Result<u64, EngramStoreError> {
        self.inner
            .with_conn(|conn| Ok(conn.total_changes()))
            .map_err(Into::into)
    }

    #[cfg(feature = "test-sql-trace")]
    #[doc(hidden)]
    pub fn with_test_sql_trace<T>(
        &self,
        trace: impl FnMut(rusqlite::trace::TraceEvent<'_>) + Send + 'static,
        run: impl FnOnce() -> T,
    ) -> Result<T, EngramStoreError> {
        use rusqlite::trace::{TraceEvent, TraceEventCodes as Events};
        struct ClearTrace<'a>(&'a EngramStore);
        impl Drop for ClearTrace<'_> {
            fn drop(&mut self) {
                let _ = self.0.inner.with_conn_mut(|conn| {
                    conn.trace_v2(Events::empty(), None::<fn(TraceEvent<'_>)>)
                });
            }
        }
        self.inner.with_conn_mut(|conn| {
            conn.trace_v2(
                Events::SQLITE_TRACE_STMT | Events::SQLITE_TRACE_ROW,
                Some(trace),
            )
        })?;
        let _clear = ClearTrace(self);
        Ok(run())
    }

    /// Read the move fence, the inactive lease's term and its fold journal
    /// from one snapshot. A rebind changes both the lease and the journal.
    pub fn session_watch_fence(
        &self,
        session_ref: [u8; 16],
        cloud_backup: bool,
        after_lease_read: impl FnOnce(),
    ) -> Result<SessionWatchFence, EngramStoreError> {
        self.require_session_scope(session_ref)?;
        self.inner
            .with_conn_snapshot(|conn| {
                let handed_off = cut_fence(conn, session_ref)?.is_some_and(|(_, moved)| moved);
                let inactive_lease = if cloud_backup {
                    let term = conn
                        .query_row(
                            "SELECT classification_term FROM lease_state
                     WHERE session_ref=?1 AND state='inactive' AND classification_term IS NOT NULL",
                            [session_ref],
                            |row| get_unsigned(row, 0),
                        )
                        .optional()?;
                    after_lease_read();
                    term.map(|term| {
                        let journal = conn.query_row(
                        "SELECT fold_recovery_journal FROM writer_fold_state WHERE session_ref=?1",
                        [session_ref],
                        |row| row.get::<_, Vec<u8>>(0),
                    ).optional()?.unwrap_or_default();
                        Ok::<_, rusqlite::Error>((term, journal))
                    })
                    .transpose()?
                } else {
                    None
                };
                Ok(SessionWatchFence {
                    handed_off,
                    inactive_lease,
                })
            })
            .map_err(Into::into)
    }

    /// Whether a conversation was written or received here. A lease or a cloud
    /// record alone doesn't count, because this computer can have them without
    /// ever having held a byte of it.
    pub fn session_has_history(&self, session_ref: [u8; 16]) -> Result<bool, EngramStoreError> {
        self.require_session_scope(session_ref)?;
        self.inner
            .with_conn_snapshot(|conn| {
                let HistoryTables { offsets, .. } =
                    resolve_history(conn, HistoryScope::Live(session_ref))?;
                conn.query_row(
                    &format!(
                        "SELECT EXISTS(SELECT 1 FROM {offsets}
                             WHERE session_ref=?1 AND end_offset>0)
                         OR EXISTS(SELECT 1 FROM session_accepted_hub_imports
                             WHERE session_ref=?1)"
                    ),
                    [session_ref],
                    |row| row.get(0),
                )
            })
            .map_err(Into::into)
    }

    /// An operator's force request or an accepted incoming move can still be
    /// waiting to take the lease from its current holder.
    pub fn session_takeover_is_requested(
        &self,
        session_ref: [u8; 16],
    ) -> Result<bool, EngramStoreError> {
        self.require_session_scope(session_ref)?;
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM lease_state WHERE session_ref=?1 AND forced=1)
                         OR EXISTS(SELECT 1 FROM session_accepted_hub_imports WHERE session_ref=?1)",
                    [session_ref],
                    |row| row.get(0),
                )
            })
            .map_err(Into::into)
    }

    /// Whether this device has lease, record, stream-offset, or root/fold state
    /// for a session. Pruned WAL payloads alone do not make a session unknown.
    pub fn session_has_local_state(&self, session_ref: [u8; 16]) -> Result<bool, EngramStoreError> {
        self.with_visible_hub_history(session_ref, |conn| {
            let HistoryTables {
                records,
                index,
                offsets,
                ..
            } = resolve_history(conn, HistoryScope::Live(session_ref))?;
            conn.query_row(
                &format!(
                    "SELECT EXISTS(SELECT 1 FROM lease_state WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM {records} WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM {index} WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM {offsets} WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM session_roots WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM session_protected_unions WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM session_confirmed_state WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM session_watermarks WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM writer_upload_watermarks WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM writer_fold_state WHERE session_ref=?1)
                         OR EXISTS(SELECT 1 FROM writer_fold_watermarks WHERE session_ref=?1)"
                ),
                [session_ref],
                |row| row.get(0),
            )
        })
    }
}

const RENEWABLE_STATES: &str = "state IN ('active', 'uncertain', 'takeover_verify')";

fn cloud_lease_rows(conn: &rusqlite::Connection, lease: &str) -> rusqlite::Result<String> {
    Ok(if crate::session_history::generations_ready(conn)? {
        format!("NOT EXISTS (SELECT 1 FROM session_container_records c WHERE c.session_ref={lease}.session_ref)")
    } else {
        "true".into()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_switched_chat_without_records_does_not_count_its_retired_ones() {
        let (dir, store) = crate::tests::store();
        store.with_conn_fenced(|conn| conn.execute_batch(
            "INSERT INTO session_history_generations(generation_id,session_ref) VALUES(1,X'01010101010101010101010101010101');
             INSERT INTO session_live_generations(session_ref,generation_id) VALUES(X'01010101010101010101010101010101',1);
             INSERT INTO session_original_wal_records(session_ref,seq,bytes) VALUES(X'01010101010101010101010101010101',5,X'01');
             INSERT INTO lease_state(session_ref,state,classification_term,updated_at,loss_cause)
                 VALUES(X'01010101010101010101010101010101','local_only',1,0,'expired');",
        )).unwrap();
        assert_eq!(
            store.next_idle_lapsed_session(100, None).unwrap(),
            Some((0, [1; 16])),
            "nothing of the live history waits for an upload"
        );
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn scheduler_history_probes_seek_when_the_store_has_both_layouts() {
        let (dir, store) = crate::tests::store();
        store.with_conn_fenced(|conn| {
            conn.execute_batch(
                "INSERT INTO session_history_generations(generation_id,session_ref) VALUES(1,X'01010101010101010101010101010101');
                 INSERT INTO session_live_generations(session_ref,generation_id) VALUES(X'01010101010101010101010101010101',1);
                 INSERT INTO session_generation_wal_records(generation_id,session_ref,seq,bytes) VALUES(1,X'01010101010101010101010101010101',1,X'01');
                 INSERT INTO session_original_wal_records(session_ref,seq,bytes) VALUES(X'02020202020202020202020202020202',1,X'02');",
            )?;
            for (name, sql, args) in [
                ("writer candidates", session_writer_candidates_sql(conn)?, &[][..]),
                ("renewal probe", session_renewal_maybe_busy_sql(conn)?, &[0i64][..]),
                ("idle scan", next_idle_lapsed_session_sql(conn)?, &[0i64, 0, 0][..]),
            ] {
                let plan = conn
                    .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?
                    .query_map(rusqlite::params_from_iter(args), |row| row.get::<_, String>(3))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                assert!(
                    !plan.iter().any(|row| row.starts_with("SCAN o") || row.starts_with("SCAN g") || row.starts_with("SCAN h") || row.contains("AUTOMATIC")),
                    "{name} builds an all-history index: {plan:?}"
                );
            }
            Ok(())
        }).unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
