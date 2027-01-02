use super::*;

pub(super) fn known_cloud_offset(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    confirmed_seq: impl FnOnce(Option<&[u8]>) -> Result<u64, String>,
) -> rusqlite::Result<u64> {
    if !crate::container_replacement::finished_cloud_copy(conn, session)? {
        return Ok(0);
    }
    let journal: Option<Vec<u8>> = conn
        .query_row(
            "SELECT fold_recovery_journal FROM writer_fold_state WHERE session_ref=?1",
            [session],
            |row| row.get(0),
        )
        .optional()?
        .flatten();
    let seq = confirmed_seq(journal.as_deref()).map_err(|error| index_error(&error))?;
    Ok(retention::covered_offset(conn, session, stream, seq)?
        .max(container_removal::covered_floor(conn, session, stream)?)
        .unwrap_or(0))
}

impl EngramStore {
    pub(crate) fn with_visible_hub_history<T>(
        &self,
        session: [u8; 16],
        read: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T>,
    ) -> Result<T, EngramStoreError> {
        self.with_visible_history_at(session, None, read)
    }

    pub(super) fn with_visible_history_at<T>(
        &self,
        session: [u8; 16],
        generation: Option<SessionHistoryGeneration>,
        read: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T>,
    ) -> Result<T, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner.with_conn_snapshot_typed(|conn| {
            // Check under the same connection lock as the read. A separate
            // check could race the first import chunk and expose its rows.
            session_history::check_live_generation(conn, session, generation)?;
            if let Some(id) = receiver_fence(conn, session)? {
                let partial: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM session_hub_takeover_streams WHERE cut_id=?1 AND state='pending' AND started=1)",
                    params![id], |r| r.get(0),
                )?;
                if partial {
                    return Err(store_conflict("cut_pending_handoff"));
                }
            }
            read(conn)
        })
    }

    pub fn session_history_generation(
        &self,
        session: [u8; 16],
    ) -> Result<SessionHistoryGeneration, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| {
                Ok(resolve_history(conn, HistoryScope::Live(session))?.generation())
            })
            .map_err(Into::into)
    }

    pub fn session_read_position(
        &self,
        session: [u8; 16],
        stream: &str,
    ) -> Result<SessionReadPosition, EngramStoreError> {
        self.with_visible_hub_history(session, |conn| {
            let history = resolve_history(conn, HistoryScope::Live(session))?;
            let floor = retention::floor_state_in(conn, &history, session, stream)?
                .map(|(floor, chaining, tail)| {
                    Ok::<_, rusqlite::Error>((
                        floor,
                        SessionStreamMidstate {
                            sha_chaining: fixed_bytes(chaining, "bad chaining")?,
                            sha_tail: tail,
                        },
                    ))
                })
                .transpose()?;
            let end = conn
                .query_row(
                    &format!(
                        "SELECT end_offset FROM {} WHERE session_ref=?1 AND stream=?2",
                        history.offsets
                    ),
                    params![session, stream],
                    |r| get_unsigned(r, 0),
                )
                .optional()?
                .unwrap_or(0);
            let through =
                conn.query_row(&history.wal_head_sql(), [session], |r| get_unsigned(r, 0))?;
            Ok(SessionReadPosition {
                generation: history.generation(),
                old_container: old_container::exists(conn, session)?,
                floor,
                end,
                through,
            })
        })
    }

    /// SHA-256 over `stream`'s bytes `[0, end_offset)`, finished from the
    /// running state stored with the first record that ends at `end_offset`.
    /// Reads no WAL payload, so it answers after payloads are pruned. `None`
    /// means there is no indexed boundary there, or it is below the signed floor.
    pub fn session_stream_digest(
        &self,
        session_ref: [u8; 16],
        stream: &str,
        end_offset: u64,
    ) -> Result<Option<SessionStreamDigest>, EngramStoreError> {
        let row = self.with_visible_hub_history(session_ref, |conn| {
            retention::indexed_state(conn, session_ref, stream, end_offset)
        })?;
        let Some((seq, chaining, tail)) = row else {
            return Ok(None);
        };
        let chaining: [u8; 32] = chaining.try_into().map_err(|_| {
            EngramStoreError::InvalidData("session index chaining value is malformed".into())
        })?;
        let running =
            engram_core::session_index::RunningSha256::from_parts(chaining, &tail, end_offset)
                .ok_or_else(|| {
                    EngramStoreError::InvalidData("session index running state is malformed".into())
                })?;
        Ok(Some(SessionStreamDigest {
            seq,
            digest: running.finish(),
        }))
    }

    /// Last indexed stream end covered by the confirmed token's WAL sequence.
    /// Records written before per-record indexing may leave gaps in the chain.
    /// A missing or broken chain yields `None` or the last indexed end,
    /// possibly below true coverage.
    /// This never infers coverage from pruned payloads or another stream.
    pub fn session_stream_covered_offset(
        &self,
        session_ref: [u8; 16],
        stream: &str,
        last_seq: u64,
    ) -> Result<Option<u64>, EngramStoreError> {
        self.with_visible_hub_history(session_ref, |conn| {
            if !crate::container_replacement::finished_cloud_copy(conn, session_ref)? {
                return Ok(None);
            }
            retention::covered_offset(conn, session_ref, stream, last_seq)
        })
    }

    /// Internal history bounds for constructing or comparing a candidate head.
    /// This does not establish that the candidate is a finished backup.
    pub fn session_stream_indexed_offset(
        &self,
        session_ref: [u8; 16],
        stream: &str,
        last_seq: u64,
    ) -> Result<Option<u64>, EngramStoreError> {
        self.with_visible_hub_history(session_ref, |conn| {
            retention::covered_offset(conn, session_ref, stream, last_seq)
        })
    }

    pub fn session_stream_offsets(
        &self,
        session_ref: [u8; 16],
    ) -> Result<std::collections::BTreeMap<String, u64>, EngramStoreError> {
        self.with_visible_hub_history(session_ref, |conn| {
            let HistoryTables { offsets, .. } =
                resolve_history(conn, HistoryScope::Live(session_ref))?;
            let mut statement = conn.prepare(&format!(
                "SELECT stream,end_offset FROM {offsets} WHERE session_ref=?1 ORDER BY stream"
            ))?;
            let offsets = statement
                .query_map(params![session_ref], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
                })?
                .collect::<Result<_, _>>()?;
            Ok(offsets)
        })
    }

    /// Read a consistent pair while the module decodes its opaque confirmation
    /// journal. Keeping all three reads on one connection prevents a concurrent
    /// admission and confirmation from producing cloud coverage past the end.
    pub fn session_stream_offset_snapshot(
        &self,
        session: [u8; 16],
        stream: &str,
        confirmed_seq: impl FnOnce(Option<&[u8]>) -> Result<u64, String>,
    ) -> Result<(u64, u64), EngramStoreError> {
        self.session_stream_offset_view(session, stream, true, confirmed_seq)
            .map(|(end, cloud, _)| (end, cloud))
    }

    /// Return the live end, cloud coverage, and whether the two copies are
    /// isolated, all from one snapshot even if a cut is about to be accepted.
    pub fn session_stream_offset_view(
        &self,
        session: [u8; 16],
        stream: &str,
        check_cloud: bool,
        confirmed_seq: impl FnOnce(Option<&[u8]>) -> Result<u64, String>,
    ) -> Result<(u64, u64, bool), EngramStoreError> {
        self.stream_offset_view(session, stream, check_cloud, confirmed_seq, None)
    }

    /// External backup progress includes a journal acknowledged in this
    /// process. Cut, trim and handoff decisions use the container-only view.
    pub fn session_stream_backup_view(
        &self,
        session: [u8; 16],
        stream: &str,
        check_cloud: bool,
        confirmed_seq: impl FnOnce(Option<&[u8]>) -> Result<u64, String>,
        instance: [u8; 16],
    ) -> Result<(u64, u64, bool), EngramStoreError> {
        self.stream_offset_view(session, stream, check_cloud, confirmed_seq, Some(instance))
    }

    fn stream_offset_view(
        &self,
        session: [u8; 16],
        stream: &str,
        check_cloud: bool,
        confirmed_seq: impl FnOnce(Option<&[u8]>) -> Result<u64, String>,
        journal_instance: Option<[u8; 16]>,
    ) -> Result<(u64, u64, bool), EngramStoreError> {
        self.with_visible_hub_history(session, |conn| {
            let HistoryTables { offsets, .. } = resolve_history(conn, HistoryScope::Live(session))?;
            let end = conn
                .query_row(
                    &format!("SELECT end_offset FROM {offsets} WHERE session_ref=?1 AND stream=?2"),
                    params![session, stream],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?
                .unwrap_or(0) as u64;
            let isolated = old_container::exists(conn, session)?;
            let cloud = if check_cloud && !isolated {
                let container = known_cloud_offset(conn, session, stream, confirmed_seq)?;
                let mut tail = 0;
                if let Some(instance) = journal_instance {
                    if crate::container_replacement::finished_cloud_copy(conn, session)? {
                        if let Some((_, ends)) =
                            crate::session_journal::cloud_tails::confirmed(conn, session, instance)?
                        {
                            let ends: BTreeMap<String, u64> = serde_json::from_slice(&ends)
                                .map_err(|error| index_error(&error.to_string()))?;
                            tail = ends.get(stream).copied().unwrap_or(0).min(end);
                        }
                    }
                }
                container.max(tail)
            } else {
                0
            };
            Ok((end, cloud, isolated))
        })
    }

    /// Merge verified cloud stream ends during takeover; local admission can
    /// already extend that prefix, so importing it must never rewind a cursor.
    pub fn import_session_stream_offsets(
        &self,
        session_ref: [u8; 16],
        offsets: &std::collections::BTreeMap<String, u64>,
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session_ref), |conn| {
            let offset_table = resolve_history(conn, HistoryScope::Live(session_ref))?.offsets;
            check_hub_writer(conn, session_ref)?;
            let mut insert = conn.prepare(&format!("INSERT INTO {insertion} ON CONFLICT({key}) DO UPDATE SET end_offset=excluded.end_offset WHERE end_offset<excluded.end_offset", insertion = offset_table.write()?.insert("session_ref,stream,end_offset", "?1,?2,?3"), key = offset_table.write()?.key("stream")))?;
            for (stream, offset) in offsets {
                let end = i64::try_from(*offset).map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
                insert.execute(params![session_ref, stream, end])?;
            }
            Ok(())
        })
    }

    pub fn session_wal_watermark(&self, session_ref: [u8; 16]) -> Result<u64, EngramStoreError> {
        self.with_visible_hub_history(session_ref, |conn| {
            let history = resolve_history(conn, HistoryScope::Live(session_ref))?;
            conn.query_row(&history.wal_head_sql(), params![session_ref], |row| {
                row.get::<_, i64>(0)
            })
            .map(|value| value as u64)
        })
    }

    /// Stream one bounded tail from one SQLite cursor, without fetching the
    /// whole backlog or issuing a query for every producer record.
    pub fn read_session_wal_packed(
        &self,
        session_ref: [u8; 16],
        from: u64,
        through: u64,
        budget: usize,
    ) -> Result<(u64, Vec<u8>), EngramStoreError> {
        self.with_visible_hub_history(session_ref, |conn| {
            let HistoryTables { records, .. } = resolve_history(conn, HistoryScope::Live(session_ref))?;
            let mut statement=conn.prepare(&format!("SELECT seq,bytes FROM {records} WHERE session_ref=?1 AND seq>=?2 AND seq<=?3 ORDER BY seq"))?;
            let mut rows=statement.query(params![session_ref,sql_u64(from)?,sql_u64(through)?])?;
            let mut bytes=Vec::new();
            let mut next=from;
            while let Some(row)=rows.next()? {
                let seq=row.get::<_,i64>(0)? as u64;
                if seq!=next { return Err(rusqlite::Error::QueryReturnedNoRows); }
                let record=row.get::<_,Vec<u8>>(1)?;
                if !bytes.is_empty() && bytes.len().saturating_add(record.len())>budget { break; }
                bytes.extend(record);
                next=seq.checked_add(1).ok_or(rusqlite::Error::InvalidQuery)?;
            }
            if next==from { return Err(rusqlite::Error::QueryReturnedNoRows); }
            Ok((next-1,bytes))
        })
    }

    pub fn read_session_wal(
        &self,
        session_ref: [u8; 16],
        from_seq: u64,
        through_seq: u64,
    ) -> Result<Vec<u8>, EngramStoreError> {
        if from_seq == 0 || from_seq > through_seq {
            return Err(EngramStoreError::InvalidData(
                "invalid session WAL range".into(),
            ));
        }
        self.with_visible_hub_history(session_ref, |conn| {
            let HistoryTables { records, .. } =
                resolve_history(conn, HistoryScope::Live(session_ref))?;
            let mut statement = conn.prepare(&format!(
                "SELECT seq,bytes FROM {records}
                 WHERE session_ref=?1 AND seq>=?2 AND seq<=?3 ORDER BY seq"
            ))?;
            let rows = statement
                .query_map(
                    params![session_ref, sql_u64(from_seq)?, sql_u64(through_seq)?],
                    |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, Vec<u8>>(1)?)),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            let mut expected = from_seq;
            let mut bytes = Vec::new();
            for (seq, record) in rows {
                if seq != expected {
                    return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
                        std::io::Error::other("session WAL range has a gap"),
                    )));
                }
                expected = expected.saturating_add(1);
                bytes.extend_from_slice(&record);
            }
            if expected != through_seq.saturating_add(1) {
                return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
                    std::io::Error::other("session WAL range is incomplete"),
                )));
            }
            Ok(bytes)
        })
    }

    /// The lowest and highest WAL seqs this store still holds for the session,
    /// or `None` when it holds none. A completed fold deletes the seqs below
    /// its retention floor, and `session_wal_watermark` also counts seqs that
    /// were uploaded but are not stored here, so `1..=watermark` can name seqs
    /// with no row. A reader of local bytes walks this range instead.
    pub fn session_wal_held_range(
        &self,
        session_ref: [u8; 16],
    ) -> Result<Option<(u64, u64)>, EngramStoreError> {
        self.session_wal_held_range_at(session_ref, None)
    }

    pub fn session_wal_held_range_at(
        &self,
        session_ref: [u8; 16],
        generation: Option<SessionHistoryGeneration>,
    ) -> Result<Option<(u64, u64)>, EngramStoreError> {
        self.with_visible_history_at(session_ref, generation, |conn| {
            let HistoryTables { records, .. } =
                resolve_history(conn, HistoryScope::Live(session_ref))?;
            conn.query_row(
                &format!("SELECT MIN(seq),MAX(seq) FROM {records} WHERE session_ref=?1"),
                params![session_ref],
                |row| Ok((row.get::<_, Option<i64>>(0)?, row.get::<_, Option<i64>>(1)?)),
            )
        })
        .map(|range| match range {
            (Some(first), Some(last)) => Some((first as u64, last as u64)),
            _ => None,
        })
    }

    /// One WAL seq's bytes, or `None` when this store does not hold that seq
    /// (a fold pruned it, or it was never stored on this device). Unlike
    /// `read_session_wal`, a missing seq is an answer, not an error.
    pub fn read_held_session_wal(
        &self,
        session_ref: [u8; 16],
        seq: u64,
    ) -> Result<Option<Vec<u8>>, EngramStoreError> {
        self.read_held_session_wal_at(session_ref, None, seq)
    }

    pub fn read_held_session_wal_at(
        &self,
        session_ref: [u8; 16],
        generation: Option<SessionHistoryGeneration>,
        seq: u64,
    ) -> Result<Option<Vec<u8>>, EngramStoreError> {
        self.with_visible_history_at(session_ref, generation, |conn| {
            let HistoryTables { records, .. } =
                resolve_history(conn, HistoryScope::Live(session_ref))?;
            conn.query_row(
                &format!("SELECT bytes FROM {records} WHERE session_ref=?1 AND seq=?2"),
                params![session_ref, sql_u64(seq)?],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
        })
    }

    /// Visit held payloads overlapping a stream page, returning false if the
    /// stream predates a complete index and the caller must use the legacy read.
    /// A callback returning false stops the cursor without reading more rows.
    pub fn visit_indexed_session_wal_page(
        &self,
        session_ref: [u8; 16],
        through: u64,
        stream: &str,
        offsets: std::ops::Range<u64>,
        visit: impl FnMut(Vec<u8>) -> bool,
    ) -> Result<bool, EngramStoreError> {
        self.visit_indexed_session_wal_page_at(session_ref, None, through, stream, offsets, visit)
    }

    pub fn visit_indexed_session_wal_page_at(
        &self,
        session_ref: [u8; 16],
        generation: Option<SessionHistoryGeneration>,
        through: u64,
        stream: &str,
        offsets: std::ops::Range<u64>,
        mut visit: impl FnMut(Vec<u8>) -> bool,
    ) -> Result<bool, EngramStoreError> {
        self.with_visible_history_at(session_ref, generation, |conn| {
            if offsets.is_empty() || through == 0 {
                return Ok(true);
            }
            let HistoryTables { index, floors, offsets: offset_table, records, .. } = resolve_history(conn, HistoryScope::Live(session_ref))?;
            let complete: bool = conn.query_row(
                &format!("SELECT MAX(
                    COALESCE((SELECT MAX(end_offset) FROM {index} WHERE session_ref=?1 AND stream=?2),0),
                    COALESCE((SELECT floor FROM {floors} WHERE session_ref=?1 AND stream=?2),0)
                 ) >= COALESCE((SELECT end_offset FROM {offset_table} WHERE session_ref=?1 AND stream=?2),0)"),
                params![session_ref, stream], |row| row.get(0),
            )?;
            if !complete {
                return Ok(false);
            }
            let seek = |offset: u64| offset.min(i64::MAX as u64) as i64;
            // Bound the end-offset index scan at the first record ending at
            // or past the requested end. The keyed join loads only held bytes.
            let mut query = conn.prepare(
                &format!("SELECT w.bytes FROM {index} i
                 CROSS JOIN {records} w ON w.session_ref=i.session_ref AND w.seq=i.seq
                 WHERE i.session_ref=?1 AND i.stream=?2 AND i.seq<=?3
                   AND i.end_offset>?4 AND i.start_offset<?5 AND i.start_offset<i.end_offset
                   AND i.end_offset <= COALESCE((
                       SELECT end_offset FROM {index}
                       WHERE session_ref=?1 AND stream=?2 AND end_offset>=?5
                       ORDER BY end_offset LIMIT 1
                   ), ?5)
                 ORDER BY i.end_offset, i.seq"),
            )?;
            let mut rows = query.query(params![session_ref, stream, sql_u64(through)?, seek(offsets.start), seek(offsets.end)])?;
            while let Some(row) = rows.next()? {
                if !visit(row.get(0)?) {
                    break;
                }
            }
            Ok(true)
        })
    }

    /// Persist the complete plan before network I/O. Downloaded records keep
    /// their remote sequences; conflicting local bytes abort the entire write.
    /// An identical retry is allowed, but replacing a pending plan is not.
    pub fn put_writer_fold_plan(
        &self,
        session_ref: [u8; 16],
        plan: &WriterFoldPlan,
        fallback_records: &[(u64, Vec<u8>)],
    ) -> Result<(), EngramStoreError> {
        self.require_session_scope(session_ref)?;
        retention::validate_plan(plan)?;
        if plan.kind == WriterFoldKind::Compaction {
            return Err(EngramStoreError::Conflict(StoreConflict {
                reason: "compaction_requires_atomic_publication",
            }));
        }
        if plan.covered_through > plan.last_seq
            || plan.last_seq >= i64::MAX as u64
            || plan.retention_floor == 0
            || plan.retention_floor > plan.last_seq + 1
            || plan.token_seq > i64::MAX as u64
        {
            return Err(EngramStoreError::InvalidData(
                "invalid fold range or retention boundary".into(),
            ));
        }
        let bytes = serde_json::to_vec(&StoredWriterFold::Plan(plan.clone()))
            .map_err(|e| EngramStoreError::InvalidData(e.to_string()))?;
        self.with_conn_fenced(|conn| {
            let HistoryTables { records, .. } =
                resolve_history(conn, HistoryScope::Live(session_ref))?;
            check_hub_writer(conn, session_ref)?;
            retention::check_plan_mirror(conn, session_ref, plan)?;
            put_fold_bytes(conn, session_ref, &bytes)?;
            let mut insert = conn.prepare(&format!(
                "INSERT INTO {insertion}
                ON CONFLICT({key}) DO UPDATE SET bytes=excluded.bytes WHERE bytes=excluded.bytes",
                insertion = records.write()?.insert("session_ref,seq,bytes", "?1,?2,?3"),
                key = records.write()?.key("seq")
            ))?;
            for (seq, record) in fallback_records {
                if *seq == 0 || *seq > plan.last_seq {
                    return Err(invalid_fold_data("fallback sequence outside plan"));
                }
                let changed = insert.execute(params![session_ref, sql_u64(*seq)?, record])?;
                if changed != 1 {
                    return Err(store_conflict("fallback WAL bytes conflict"));
                }
            }
            Ok(())
        })?;
        Ok(())
    }
}

impl EngramStore {
    /// Append one already-fsynced WAL record for a session. The SQLite
    /// writer lease serializes sequence allocation, so each accepted record
    /// receives the next contiguous sequence number.
    ///
    /// Bytes that start with the session record magic must be exactly one
    /// record frame, and that record's index row is written in the same
    /// transaction. Takeover verification appends records decoded from the
    /// cloud through this method, so imported records are indexed too. Bytes
    /// without the magic are not stream records and get no index row.
    pub fn append_session_wal(
        &self,
        session_ref: [u8; 16],
        bytes: &[u8],
    ) -> Result<u64, EngramStoreError> {
        let frame = if bytes.starts_with(engram_core::session_index::RECORD_MAGIC) {
            Some(
                engram_core::session_index::parse_record_frame(bytes)
                    .map_err(|error| EngramStoreError::InvalidData(error.to_string()))?,
            )
        } else {
            None
        };
        self.with_session_change(Some(session_ref), |conn| {
            let history = resolve_history(conn, HistoryScope::Live(session_ref))?;
            let HistoryTables { records, .. } = history;
            check_hub_writer(conn, session_ref)?;
            let previous = conn.query_row(&history.wal_head_sql(), params![session_ref], |row| {
                row.get::<_, i64>(0)
            })? as u64;
            let seq = previous.checked_add(1).ok_or_else(|| {
                rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(
                    "session WAL sequence exhausted",
                )))
            })?;
            conn.execute(
                &format!(
                    "INSERT INTO {insertion}",
                    insertion = records.write()?.insert("session_ref,seq,bytes", "?1,?2,?3")
                ),
                params![session_ref, sql_u64(seq)?, bytes],
            )?;
            if let Some(frame) = &frame {
                index_session_record(conn, &history, session_ref, seq, frame)?;
            }
            record_session_activity_v3(conn, session_ref)?;
            old_container::deletion::cancel_note(conn, session_ref)?;
            Ok(seq)
        })
    }

    /// Atomically check that `from_offset` equals the stream's current end
    /// (when given), append one framed record,
    /// write its index row, and advance its stream end. The callback frames
    /// the assigned offset; the frame must name this stream, that offset and
    /// `payload_len` bytes. Pruning uploaded WAL payloads never changes these
    /// durable stream ends or index rows.
    pub fn append_session_record(
        &self,
        session_ref: [u8; 16],
        stream: &str,
        from_offset: Option<u64>,
        payload_len: u64,
        frame: impl Fn(u64) -> Result<Vec<u8>, String>,
    ) -> Result<SessionRecordAppend, EngramStoreError> {
        if stream.is_empty() || stream.len() > 64 {
            return Err(EngramStoreError::InvalidData(
                "invalid session stream label".into(),
            ));
        }
        self.with_session_change(Some(session_ref), |conn| {
            check_hub_writer(conn, session_ref)?;
            append_record_conn(conn, session_ref, stream, from_offset, payload_len, &frame)
        })
    }
}
