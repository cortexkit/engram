use super::*;

pub(crate) const DISCARDS_TABLE: &str = "session_discard_requests";
pub(crate) const DISCARD_MIGRATION: Migration = Migration {
    version: 73,
    statements: "CREATE TABLE session_discard_requests (
        session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
        stream TEXT NOT NULL,
        target INTEGER NOT NULL CHECK(target>0),
        prune_cursor INTEGER CHECK(prune_cursor>0),
        PRIMARY KEY(session_ref,stream)
    ) STRICT;",
};

const PRUNE_BATCH: u32 = 64;
const DISCARD_REQUEUE_BATCH: u32 = 32;
const QUEUED_DISCARDS_SQL: &str = "SELECT stream,target FROM session_discard_requests d
    JOIN session_trim_requests t USING(session_ref,stream)
    WHERE d.session_ref=?1 AND t.requested_floor>=d.target";

/// Let the clean-up of a deleted stream, if there is one, start over.
pub(crate) fn restart_discard(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE session_discard_requests SET prune_cursor=1 WHERE session_ref=?1 AND stream=?2",
        params![session, stream],
    )?;
    Ok(())
}

/// Take back a stream's deletion and its trims above `floor`.
pub(crate) fn forget_discard(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    floor: u64,
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM session_discard_requests WHERE session_ref=?1 AND stream=?2",
        params![session, stream],
    )?;
    conn.execute(
        "UPDATE session_trim_requests SET requested_floor=MIN(requested_floor,?3)
         WHERE session_ref=?1 AND stream=?2",
        params![session, stream, sql_u64(floor)?],
    )?;
    Ok(())
}

pub(super) fn cloud_target(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<Option<u64>> {
    conn.query_row(
        "SELECT d.target FROM session_discard_requests d
         JOIN session_trim_requests t USING(session_ref,stream)
         WHERE d.session_ref=?1 AND d.stream=?2 AND t.requested_floor>=d.target",
        params![session, stream],
        |r| get_unsigned(r, 0),
    )
    .optional()
}

/// Where a stream was deleted here, if the cloud hasn't confirmed that yet and
/// its copy, which goes from `cloud_floor` to `cloud_end`, has records that this
/// computer doesn't have.
///
/// The cloud takes a deletion only from the computer that has the lease, which
/// can be days later. Newer records in the cloud then mean that another computer
/// went on with the conversation. It may have dropped its own copy of the older
/// ones because the cloud has them, so signing the deletion now would take away
/// the last copy of a conversation that is in use. Records that were written
/// here after the deletion are no such sign: they are below the end of what is
/// here.
///
/// Only a deletion that is queued for the cloud counts. Forgetting the cloud's
/// copy also removes the queued floor, so one that an earlier container had
/// confirmed never comes back.
pub(crate) fn outrun_discard(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    cloud_floor: u64,
    cloud_end: u64,
) -> rusqlite::Result<Option<u64>> {
    let Some(target) = cloud_target(conn, session, stream)?.filter(|target| cloud_floor < *target)
    else {
        return Ok(None);
    };
    Ok((cloud_end > arrived_end(conn, session, stream)?).then_some(target))
}

/// Before a takeover takes in a verified cloud history, forget the deletions
/// that lose against it (see `outrun_discard`), and let those streams start
/// where the signed history does. `state` has the signed floors, and `ends` the
/// end of every stream in that history. Returns whether there was one.
pub(crate) fn forget_outrun_discards(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    state: Option<&SessionConfirmedState>,
    ends: &std::collections::BTreeMap<String, u64>,
) -> rusqlite::Result<bool> {
    let HistoryTables { floors, .. } = resolve_history(conn, HistoryScope::Live(session))?;
    let mut forgotten = false;
    for (stream, end) in ends {
        let signed = state
            .and_then(|state| state.streams.iter().find(|s| s.label == *stream))
            .filter(|s| s.floor > 0);
        let floor = signed.map_or(0, |s| s.floor);
        let Some(target) = outrun_discard(conn, session, stream, floor, *end)? else {
            continue;
        };
        if let Some(signed) = signed {
            conn.execute(
                &format!("INSERT INTO {insertion} ON CONFLICT({key}) DO UPDATE SET
                 floor=excluded.floor,sha_chaining=excluded.sha_chaining,sha_tail=excluded.sha_tail", insertion = floors.write()?.insert("session_ref,stream,floor,sha_chaining,sha_tail", "?1,?2,?3,?4,?5"), key = floors.write()?.key("stream")),
                params![session, stream, sql_u64(floor)?, signed.sha_chaining, signed.sha_tail],
            )?;
        } else {
            conn.execute(
                &format!(
                    "DELETE FROM {target} WHERE {generation}session_ref=?1 AND stream=?2",
                    target = floors.write()?.table,
                    generation = floors.write()?.filter(floors.write()?.table)
                ),
                params![session, stream],
            )?;
        }
        conn.execute(
            "DELETE FROM session_local_only_floors WHERE session_ref=?1 AND stream=?2",
            params![session, stream],
        )?;
        forget_module_trim(conn, session, stream, floor)?;
        let requested = trim_status(conn, session, stream)?.requested_floor;
        forget_discard(conn, session, stream, floor)?;
        // A request above the deletion is a trim of records that were written
        // here afterwards. Its module has a checkpoint for it.
        if requested > target {
            request_floor(conn, session, stream, requested)?;
        }
        forgotten = true;
    }
    Ok(forgotten)
}

/// A closed source's signed mirror can still list cuts only the holder can
/// release. Local hub reservations, unlike the mirror, still protect its WAL.
fn check_cuts(conn: &rusqlite::Connection, session: [u8; 16]) -> rusqlite::Result<bool> {
    let fence = cut_fence(conn, session)?;
    let reserved = if let Some((cut, true)) = fence {
        // The source is latched before its final fold and lease release. Do
        // not treat that in-progress move as a closed local copy.
        let moving = if hub_cuts::is_hub_cut(conn, cut)? {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM session_hub_handoff_progress
                 WHERE cut_id=?1 AND session_ref=?2 AND state IN ('in_progress','failed'))",
                params![cut, session],
                |r| r.get(0),
            )?
        } else {
            cut_load(conn, cut)?.is_some_and(|row| {
                row.handoff
                    .get(&cut_hex(&session))
                    .is_some_and(|step| !matches!(step.as_str(), "released" | "taken_over"))
            })
        };
        moving || !hub_cuts::local_hub_reservations(conn, session)?.is_empty()
    } else {
        fence.is_some() || !reserving_cuts(conn, session)?.is_empty()
    };
    if reserved {
        return Err(store_conflict("trim_cut_reserved"));
    }
    Ok(fence.is_some_and(|(_, handed_off)| handed_off))
}

impl EngramStore {
    /// Hide the stream prefix immediately, keeping the indexed hash at the
    /// durable end as the new floor. Queue a cloud discard even if the writer
    /// must regain its lease. The signed floor lets the writer stop protecting
    /// discarded log records that would otherwise be needed to rebuild uploads.
    pub fn discard_session_stream(
        &self,
        session: [u8; 16],
        stream: &str,
        cloud_backup: bool,
        verification_pending: bool,
    ) -> Result<u64, EngramStoreError> {
        self.discard_session_stream_with_account(
            session,
            stream,
            cloud_backup,
            verification_pending,
            None,
        )
    }

    /// Keep a deletion note for the old backup account when the last stream
    /// is discarded. The caller holds its enrollment steady for this write.
    pub fn discard_session_stream_with_account(
        &self,
        session: [u8; 16],
        stream: &str,
        cloud_backup: bool,
        verification_pending: bool,
        enrolled_account: Option<[u8; 16]>,
    ) -> Result<u64, EngramStoreError> {
        self.discard_session_stream_inner(
            session,
            stream,
            cloud_backup,
            verification_pending,
            false,
            enrolled_account,
        )
    }

    /// Like ordinary discard, but only for an unchanged receiver import or a
    /// stream that already has no retained bytes.
    pub fn discard_waiting_session_stream(
        &self,
        session: [u8; 16],
        stream: &str,
        cloud_backup: bool,
        verification_pending: bool,
    ) -> Result<u64, EngramStoreError> {
        self.discard_session_stream_inner(
            session,
            stream,
            cloud_backup,
            verification_pending,
            true,
            None,
        )
    }

    fn discard_session_stream_inner(
        &self,
        session: [u8; 16],
        stream: &str,
        cloud_backup: bool,
        verification_pending: bool,
        waiting_only: bool,
        enrolled_account: Option<[u8; 16]>,
    ) -> Result<u64, EngramStoreError> {
        let mut may_reclaim = false;
        let end = self.with_session_change(Some(session), |conn| {
            let isolated = hub_cuts::old_container::exists(conn, session)?;
            let cloud_backup = cloud_backup && !isolated;
            let verification_pending = verification_pending && !isolated;
            let history = resolve_history(conn, HistoryScope::Live(session))?;
            let HistoryTables { offsets, floors, .. } = history;
            let end = conn.query_row(
                &format!("SELECT end_offset FROM {offsets} WHERE session_ref=?1 AND stream=?2"),
                params![session, stream],
                |r| get_unsigned(r, 0),
            ).optional()?.unwrap_or(0);
            let same_floor = end != 0 && floor_state(conn, session, stream)?.is_some_and(|(floor, _, _)| floor == end);
            // Check eligibility in the transaction that sets the floor: an
            // import or append could otherwise advance the end after the check.
            if waiting_only && !same_floor
                && hub_cuts::latest_receiver_stream_end(conn, session, stream)? != Some(end)
            {
                return Err(store_conflict("not_waiting"));
            }
            if end == 0 {
                return Ok(end);
            }
            let prechecked = if !waiting_only && (hub_cuts::held::needs_discard_check(conn, session)?
                || crate::container_replacement::archive_restore::has_proof(conn, session)?) {
                let handed_off = check_cuts(conn, session)?;
                hub_cuts::held::retire(conn, session, Some(stream))?;
                may_reclaim = true;
                Some(handed_off)
            } else {
                None
            };
            let note_if_empty = || {
                if let Some(handed_off) = prechecked {
                    hub_cuts::old_container::deletion::note_if_empty(conn, &history, session, enrolled_account, handed_off)?;
                }
                Ok::<_, rusqlite::Error>(())
            };
            hub_cuts::lost::forget(conn, session, stream)?;
            if same_floor && module_trims::record_request(conn, session, stream, end)? {
                crate::container_replacement::refresh_note(conn, session)?;
            }
            // Only repair a missing cloud request for a prior discard. A floor
            // can also come from a cloud commit or an imported move or archive.
            if same_floor && (!cloud_backup
                || verification_pending
                || cut_fence(conn, session)?.is_some_and(|(_, handed_off)| handed_off)
                || cloud_target(conn, session, stream)?.is_some_and(|target| target >= end)
                || !conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM session_discard_requests
                     WHERE session_ref=?1 AND stream=?2 AND target=?3)",
                    params![session, stream, sql_u64(end)?],
                    |r| r.get::<_, bool>(0),
                )?)
            {
                note_if_empty()?;
                return Ok(end);
            }
            if verification_pending {
                return Err(store_conflict("lease_acquiring"));
            }
            let handed_off = match prechecked {
                Some(handed_off) => handed_off,
                None => check_cuts(conn, session)?,
            };
            let lease = conn.query_row(
                "SELECT state FROM lease_state WHERE session_ref=?1",
                params![session],
                |r| r.get::<_, String>(0),
            ).optional()?;
            let queue_cloud = if cloud_backup && !handed_off {
                match lease.as_deref() {
                    Some("takeover_verify" | "acquire_ambiguous" | "ambiguous" | "uncertain") if !same_floor => {
                        return Err(store_conflict("lease_acquiring"));
                    }
                    Some("active" | "inactive" | "parked" | "local_only") => true,
                    _ => false,
                }
            } else {
                false
            };
            if same_floor {
                if queue_cloud {
                    request_floor(conn, session, stream, end)?;
                }
                note_if_empty()?;
                return Ok(end);
            }
            let (_, chaining, tail) = indexed_state(conn, session, stream, end)?
                .ok_or_else(|| index_error("discard end has no indexed SHA-256 state"))?;
            let seq = conn.query_row(&history.wal_head_sql(), params![session], |r| get_unsigned(r, 0))?;
            // Removing the highest WAL row must not let an append reuse its sequence.
            hub_cuts::raise_sequence_floor(conn, session, seq)?;
            conn.execute(
                &format!("INSERT INTO {insertion} ON CONFLICT({key}) DO UPDATE SET
                 floor=excluded.floor,sha_chaining=excluded.sha_chaining,sha_tail=excluded.sha_tail", insertion = floors.write()?.insert("session_ref,stream,floor,sha_chaining,sha_tail", "?1,?2,?3,?4,?5"), key = floors.write()?.key("stream")),
                params![session, stream, sql_u64(end)?, chaining, tail],
            )?;
            conn.execute(
                "INSERT OR IGNORE INTO session_local_only_floors(session_ref,stream) VALUES(?1,?2)",
                params![session, stream],
            )?;
            record_module_trim(conn, session, stream)?;
            conn.execute("DELETE FROM session_cloud_tails WHERE session_ref=?1", [session])?;
            conn.execute(
                "INSERT INTO session_discard_requests(session_ref,stream,target,prune_cursor)
                 VALUES(?1,?2,?3,1) ON CONFLICT(session_ref,stream) DO UPDATE SET
                 target=excluded.target,prune_cursor=1",
                params![session, stream, sql_u64(end)?],
            )?;
            if queue_cloud {
                request_floor(conn, session, stream, end)?;
            }
            note_if_empty()?;
            Ok(end)
        })?;
        if may_reclaim {
            self.wake_history_cleanup();
        }
        Ok(end)
    }

    pub fn session_cloud_discard_target(
        &self,
        session: [u8; 16],
        stream: &str,
    ) -> Result<Option<u64>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| cloud_target(conn, session, stream))
            .map_err(Into::into)
    }

    /// Requeue an older discard that hid bytes locally in a backed-up session
    /// without recording a cloud request. Continue from the returned key.
    pub fn requeue_unqueued_session_discards(
        &self,
        after: Option<([u8; 16], &str)>,
    ) -> Result<Option<([u8; 16], String)>, EngramStoreError> {
        // An empty blob sorts before any valid session reference, including zero.
        let (after_session, after_stream) = after
            .as_ref()
            .map_or((&[][..], ""), |(id, stream)| (id.as_slice(), *stream));
        self.with_conn_fenced(|conn| {
            let HistoryTables { floors, .. } = resolve_history(conn, HistoryScope::AllLive)?;
            let mut query = conn.prepare(&format!(
                "SELECT d.session_ref,d.stream,d.target FROM session_discard_requests d
                 JOIN session_local_only_floors o USING(session_ref,stream)
                 JOIN {floors} f USING(session_ref,stream)
                 JOIN writer_upload_watermarks w USING(session_ref)
                 WHERE (d.session_ref,d.stream)>(?1,?2) AND f.floor=d.target
                   AND w.uploaded_through>0 AND NOT EXISTS (
                     SELECT 1 FROM session_trim_requests t WHERE t.session_ref=d.session_ref
                     AND t.stream=d.stream AND t.requested_floor>=d.target)
                 ORDER BY d.session_ref,d.stream LIMIT ?3",
            ))?;
            let rows = query
                .query_map(
                    params![after_session, after_stream, DISCARD_REQUEUE_BATCH],
                    |r| {
                        Ok((
                            fixed_bytes(r.get(0)?, "bad discard session")?,
                            r.get::<_, String>(1)?,
                            get_unsigned(r, 2)?,
                        ))
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (session, stream, target) in &rows {
                // As with a new discard, one in a chat that still lives in its
                // older container stays local.
                if hub_cuts::old_container::exists(conn, *session)? {
                    continue;
                }
                if !cut_fence(conn, *session)?.is_some_and(|(_, handed_off)| handed_off) {
                    request_floor(conn, *session, stream, *target)?;
                }
            }
            if rows.len() < DISCARD_REQUEUE_BATCH as usize {
                return Ok(None);
            }
            Ok(rows
                .into_iter()
                .last()
                .map(|(session, stream, _)| (session, stream)))
        })
    }

    /// Proof for taking over a discard whose local floor is past the cloud
    /// end. Ordinary reads must still hide index entries below that floor.
    pub fn session_discard_cloud_prefix(
        &self,
        session: [u8; 16],
        stream: &str,
        floor: u64,
        cloud_end: u64,
        cloud_last_seq: u64,
    ) -> Result<Option<SessionStreamMidstate>, EngramStoreError> {
        self.with_visible_hub_history(session, |conn| {
            if cloud_target(conn, session, stream)? != Some(floor) {
                return Ok(None);
            }
            if cloud_end == 0 {
                return Ok(Some(SessionStreamMidstate {
                    sha_chaining: engram_core::session_index::RunningSha256::new().chaining_value(),
                    sha_tail: Vec::new(),
                }));
            }
            let HistoryTables { index, .. } = resolve_history(conn, HistoryScope::Live(session))?;
            conn.query_row(
                &format!(
                    "SELECT sha_chaining,sha_tail FROM {index}
                 WHERE session_ref=?1 AND stream=?2 AND end_offset=?3 AND seq<=?4"
                ),
                params![
                    session,
                    stream,
                    sql_u64(cloud_end)?,
                    sql_u64(cloud_last_seq)?
                ],
                |row| {
                    Ok(SessionStreamMidstate {
                        sha_chaining: fixed_bytes(row.get(0)?, "bad chaining")?,
                        sha_tail: row.get(1)?,
                    })
                },
            )
            .optional()
        })
    }

    /// A discard can leave a local sequence floor past the last retained WAL
    /// row. Do not promise to upload such a suffix if an old prune removed it.
    pub fn session_discard_suffix_is_contiguous(
        &self,
        session: [u8; 16],
        after: u64,
    ) -> Result<bool, EngramStoreError> {
        self.with_visible_hub_history(session, |conn| {
            let history = resolve_history(conn, HistoryScope::Live(session))?;
            let records = history.records;
            let end: u64 = conn.query_row(&history.wal_head_sql(), [session], |row| {
                get_unsigned(row, 0)
            })?;
            let count: u64 = conn.query_row(
                &format!("SELECT COUNT(*) FROM {records} WHERE session_ref=?1 AND seq>?2"),
                params![session, sql_u64(after)?],
                |row| get_unsigned(row, 0),
            )?;
            Ok(end > after && count == end - after)
        })
    }

    pub fn session_discard_upload_pending(
        &self,
        session: [u8; 16],
    ) -> Result<bool, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| {
                let mut q = conn.prepare(QUEUED_DISCARDS_SQL)?;
                let mut targets = q.query_map(params![session], |r| {
                    Ok((r.get::<_, String>(0)?, get_unsigned(r, 1)?))
                })?;
                let Some(first) = targets.next() else {
                    return Ok(false);
                };
                let Some(state) = confirmed_state(conn, session)? else {
                    return Ok(true);
                };
                for row in std::iter::once(first).chain(targets) {
                    let (stream, target) = row?;
                    if !state
                        .streams
                        .iter()
                        .any(|s| s.label == stream && s.floor >= target)
                    {
                        return Ok(true);
                    }
                }
                // A restart after signing the floor can still leave unopened
                // parts of the sweep, even with no WAL bytes left to upload.
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM writer_fold_state WHERE session_ref=?1 AND compaction_cursor IS NOT NULL)",
                    [session], |r| r.get(0),
                )
            })
            .map_err(Into::into)
    }

    /// Compaction can sign a discard only once a fold covers the stream end
    /// it names. Check whether the uploaded suffix can provide that coverage.
    pub fn session_discard_needs_covering_fold(
        &self,
        session: [u8; 16],
        uploaded_through: u64,
    ) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn_snapshot(|conn| {
                let mut query = conn.prepare_cached(QUEUED_DISCARDS_SQL)?;
                let mut rows = query.query(params![session])?;
                let Some(mut row) = rows.next()? else {
                    return Ok(false);
                };
                let confirmed = confirmed_state(conn, session)?;
                let wal_head = resolve_history(conn, HistoryScope::Live(session))?.wal_head_sql();
                let wal_end: u64 =
                    conn.query_row(&wal_head, [session], |row| get_unsigned(row, 0))?;
                loop {
                    let stream: String = row.get(0)?;
                    let target: u64 = get_unsigned(row, 1)?;
                    let folded = confirmed
                        .as_ref()
                        .and_then(|state| state.streams.iter().find(|s| s.label == stream))
                        .map_or(0, |s| s.end);
                    if folded < target
                        && (uploaded_through >= wal_end
                            || covered_offset(conn, session, &stream, uploaded_through)?
                                .unwrap_or(0)
                                >= target)
                    {
                        return Ok(true);
                    }
                    let Some(next) = rows.next()? else {
                        return Ok(false);
                    };
                    row = next;
                }
            })
            .map_err(Into::into)
    }

    pub fn pending_session_discard_prunes(
        &self,
    ) -> Result<Vec<([u8; 16], String)>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            let mut q = conn.prepare("SELECT session_ref,stream FROM session_discard_requests WHERE prune_cursor IS NOT NULL")?;
            let rows = q.query_map([], |r| Ok((fixed_bytes(r.get(0)?, "bad discard session")?, r.get(1)?)))?;
            rows.collect()
        }).map_err(Into::into)
    }

    /// Delete one bounded batch. The cursor and deletions commit together, so
    /// a restart resumes at the next WAL row rather than scanning from zero.
    /// Returns true only if another batch can run without waiting for a fold.
    pub fn prune_session_discard_batch(
        &self,
        session: [u8; 16],
        stream: &str,
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            if !container_replacement::finished_cloud_copy(conn, session)? {
                return Ok(false);
            }
            let HistoryTables { index, records, .. } = resolve_history(conn, HistoryScope::Live(session))?;
            let Some((target, cursor)) = conn.query_row(
                "SELECT target,prune_cursor FROM session_discard_requests
                 WHERE session_ref=?1 AND stream=?2 AND prune_cursor IS NOT NULL",
                params![session, stream], |r| Ok((get_unsigned(r, 0)?, get_unsigned(r, 1)?)),
            ).optional()? else {
                return Ok(false);
            };
            let handed_off = match check_cuts(conn, session) {
                Ok(value) => value,
                Err(error) if find_conflict(&error).is_some_and(|c| c.reason == "trim_cut_reserved") => return Ok(false),
                Err(error) => return Err(error),
            };
            let cloud = !handed_off && cloud_target(conn, session, stream)?.is_some();
            let max_seq = if cloud {
                if committed_floor(conn, session, stream)?.unwrap_or(0) < target {
                    return Ok(false);
                }
                let Some(floor) = settled_prune_floor(conn, session, u64::MAX)? else {
                    return Ok(false);
                };
                floor - 1
            } else {
                i64::MAX as u64
            };
            let indexed = conn.execute(
                &format!("DELETE FROM {target} WHERE {generation}session_ref=?1 AND seq IN (
                     SELECT seq FROM {index} WHERE session_ref=?1 AND stream=?2
                     AND end_offset<=?3 ORDER BY seq LIMIT ?4)", target = index.write()?.table, generation = index.write()?.filter(index.write()?.table)),
                params![session, stream, sql_u64(target)?, PRUNE_BATCH],
            )?;
            let page = {
                let mut q = conn.prepare_cached(&format!("SELECT seq,bytes FROM {records}
                    WHERE session_ref=?1 AND seq BETWEEN ?2 AND ?3 ORDER BY seq LIMIT ?4"))?;
                let rows = q.query_map(params![session, sql_u64(cursor)?, sql_u64(max_seq)?, PRUNE_BATCH],
                    |r| Ok((get_unsigned::<u64>(r, 0)?, r.get::<_, Vec<u8>>(1)?)))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            for (seq, bytes) in &page {
                if engram_core::session_index::parse_record_frame(bytes).is_ok_and(|record| {
                    record.stream == stream && record.offset.checked_add(record.payload.len() as u64).is_some_and(|end| end <= target)
                }) {
                    conn.execute(&format!("DELETE FROM {target} WHERE {generation}session_ref=?1 AND seq=?2", target = records.write()?.table, generation = records.write()?.filter(records.write()?.table)),
                        params![session, sql_u64(*seq)?])?;
                }
            }
            let next = page.last().map_or(cursor, |(seq, _)| seq.saturating_add(1).min(i64::MAX as u64));
            let more = indexed == PRUNE_BATCH as usize || page.len() == PRUNE_BATCH as usize;
            let protected_suffix = cloud && conn.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {records} WHERE session_ref=?1 AND seq>=?2 AND seq>?3)"),
                params![session, sql_u64(next)?, sql_u64(max_seq)?], |r| r.get::<_, bool>(0),
            )?;
            conn.execute("UPDATE session_discard_requests SET prune_cursor=?3 WHERE session_ref=?1 AND stream=?2",
                params![session, stream, (more || protected_suffix).then(|| sql_u64(next)).transpose()?])?;
            Ok(more)
        })
    }
}
