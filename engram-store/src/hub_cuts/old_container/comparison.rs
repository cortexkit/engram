use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
struct StreamComparison {
    floor: Option<(u64, SessionStreamMidstate)>,
    trim: Option<i64>,
    discard: Option<(i64, Option<i64>)>,
}

/// A read-only attempt, tied to the accepted cut and the enrollment that started it.
#[derive(Clone)]
pub struct ContainerComparison {
    session: [u8; 16],
    cut: [u8; 16],
    account: [u8; 16],
    enrollment: i64,
    set_aside: bool,
    saved_head: Option<Vec<u8>>,
    saved_account: Option<Vec<u8>>,
    generation: crate::SessionHistoryGeneration,
    receiver_cuts: u64,
    wipe: Option<Vec<u8>>,
    credit_wipe_at: Option<i64>,
    streams: BTreeMap<String, StreamComparison>,
    last_local_seq: u64,
}

impl ContainerComparison {
    pub fn cut(&self) -> [u8; 16] {
        self.cut
    }

    pub fn enrollment_generation(&self) -> i64 {
        self.enrollment
    }

    pub fn set_aside(&self) -> bool {
        self.set_aside
    }

    pub fn floors(&self) -> impl Iterator<Item = (&str, u64, Option<&SessionStreamMidstate>)> {
        self.streams.iter().map(|(label, stream)| {
            let (floor, state) = stream
                .floor
                .as_ref()
                .map_or((0, None), |(n, s)| (*n, Some(s)));
            (label.as_str(), floor, state)
        })
    }
}

pub struct ContainerComparisonRecord {
    pub seq: u64,
    pub index: Option<(String, u64, u64, SessionStreamMidstate)>,
    pub bytes: Option<Vec<u8>>,
}

pub struct ComparedContainerBinding {
    pub token_id: [u8; 16],
    pub token_seq: u64,
    pub last_seq: u64,
    pub roots: Vec<[u8; 16]>,
}

pub(super) fn enrollment(conn: &rusqlite::Connection) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT enrollment_generation FROM generation_seq_watermark WHERE id=1",
        [],
        |r| r.get(0),
    )
}

fn comparison(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    account: [u8; 16],
) -> rusqlite::Result<Option<ContainerComparison>> {
    if !session_history::generations_ready(conn)? || hub_writer_refusal(conn, session)?.is_some() {
        return Ok(None);
    }
    let row = conn
        .query_row(
            "SELECT cut_id,state='set_aside',saved_head,saved_head_account
         FROM session_container_records WHERE session_ref=?1 AND deletion_note_number IS NULL
         AND NOT EXISTS(SELECT 1 FROM session_handed_off WHERE session_ref=?1)
         AND NOT EXISTS(SELECT 1 FROM backup_wipe_journal WHERE phase<>'complete')
         AND NOT EXISTS(SELECT 1 FROM pending_purge WHERE id=1 AND state='DISPATCHED')
         AND NOT EXISTS(SELECT 1 FROM cloud_state WHERE id=1 AND purged=1)",
            [session],
            |r| {
                Ok((
                    fixed_bytes(r.get(0)?, "invalid container cut")?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                ))
            },
        )
        .optional()?;
    let Some((cut, set_aside, saved_head, saved_account)) = row else {
        return Ok(None);
    };
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    let mut statement = conn.prepare(&format!(
        "SELECT l.stream,f.floor,f.sha_chaining,f.sha_tail,t.requested_floor,d.target,d.prune_cursor
         FROM (
           SELECT stream FROM {offsets} WHERE session_ref=?1
           UNION SELECT stream FROM {floors} WHERE session_ref=?1
           UNION SELECT stream FROM session_trim_requests WHERE session_ref=?1
           UNION SELECT stream FROM session_discard_requests WHERE session_ref=?1
         ) l LEFT JOIN {floors} f ON f.session_ref=?1 AND f.stream=l.stream
         LEFT JOIN session_trim_requests t ON t.session_ref=?1 AND t.stream=l.stream
         LEFT JOIN session_discard_requests d ON d.session_ref=?1 AND d.stream=l.stream",
        offsets=history.offsets, floors=history.floors,
    ))?;
    let streams = statement
        .query_map([session], |r| {
            let floor = r
                .get::<_, Option<i64>>(1)?
                .map(|_| -> rusqlite::Result<_> {
                    Ok((
                        get_unsigned(r, 1)?,
                        SessionStreamMidstate {
                            sha_chaining: fixed_bytes(r.get(2)?, "invalid floor state")?,
                            sha_tail: r.get(3)?,
                        },
                    ))
                })
                .transpose()?;
            let discard = r
                .get::<_, Option<i64>>(5)?
                .map(|target| -> rusqlite::Result<_> { Ok((target, r.get(6)?)) })
                .transpose()?;
            Ok((
                r.get(0)?,
                StreamComparison {
                    floor,
                    trim: r.get(4)?,
                    discard,
                },
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let last_local_seq = conn.query_row(
        &format!(
            "SELECT MAX(COALESCE((SELECT MAX(seq) FROM {0} WHERE session_ref=?1),0),
                              COALESCE((SELECT MAX(seq) FROM {1} WHERE session_ref=?1),0))",
            history.records, history.index
        ),
        [session],
        |r| get_unsigned(r, 0),
    )?;
    let jobs = receiver_jobs(conn)?;
    // Installing an incoming manifest fences the session against writers and
    // gives the cut a generation binding. Count those bindings so an import
    // that aborted between requests still invalidates the comparison.
    let receiver_cuts = conn.query_row(
        &format!("SELECT COUNT(*) FROM session_cut_generations g JOIN {jobs} j USING(cut_id) WHERE g.session_ref=?1"),
        [session], |r| get_unsigned(r, 0),
    )?;
    let wipe = conn
        .query_row(
            "SELECT record_wire FROM backup_wipe_journal WHERE id=1 AND account_id=?1",
            [account],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let credit_wipe_at = conn.query_row(
        "SELECT adopted_credit_wipe_at_ms FROM generation_seq_watermark WHERE id=1 AND adopted_credit_wipe_account=?1",
        [account], |r| r.get(0),
    ).optional()?.flatten();
    Ok(Some(ContainerComparison {
        session,
        cut,
        account,
        enrollment: enrollment(conn)?,
        set_aside,
        saved_head,
        saved_account,
        generation: history.generation(),
        receiver_cuts,
        wipe,
        credit_wipe_at,
        streams,
        last_local_seq,
    }))
}

fn matches(
    conn: &rusqlite::Connection,
    expected: &ContainerComparison,
    through: Option<u64>,
) -> rusqlite::Result<bool> {
    let Some(current) = comparison(conn, expected.session, expected.account)? else {
        return Ok(false);
    };
    if current.cut != expected.cut
        || current.enrollment != expected.enrollment
        || current.set_aside != expected.set_aside
        || current.saved_head != expected.saved_head
        || current.saved_account != expected.saved_account
        || current.generation != expected.generation
        || current.receiver_cuts != expected.receiver_cuts
        || current.wipe != expected.wipe
        || current.credit_wipe_at != expected.credit_wipe_at
        || current.streams != expected.streams
    {
        return Ok(false);
    }
    if let Some(through) = through.filter(|&through| {
        through > expected.last_local_seq && current.last_local_seq > expected.last_local_seq
    }) {
        // Appends allocate increasing sequences. A new record above the
        // compared head is allowed, but one inside it was not compared.
        let history = resolve_history(conn, HistoryScope::Live(expected.session))?;
        return conn.query_row(
            &format!(
                "SELECT NOT EXISTS(SELECT 1 FROM {0} WHERE session_ref=?1 AND seq>?2 AND seq<=?3)
              AND NOT EXISTS(SELECT 1 FROM {1} WHERE session_ref=?1 AND seq>?2 AND seq<=?3)",
                history.records, history.index
            ),
            params![
                expected.session,
                sql_u64(expected.last_local_seq)?,
                sql_u64(through)?
            ],
            |r| r.get(0),
        );
    }
    Ok(true)
}

impl EngramStore {
    pub fn container_comparison(
        &self,
        session: [u8; 16],
        account: [u8; 16],
    ) -> Result<Option<ContainerComparison>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| comparison(conn, session, account))
            .map_err(Into::into)
    }

    pub fn container_comparison_current(
        &self,
        attempt: &ContainerComparison,
        through: Option<u64>,
    ) -> Result<bool, EngramStoreError> {
        self.require_session_scope(attempt.session)?;
        self.inner
            .with_conn_snapshot(|conn| matches(conn, attempt, through))
            .map_err(Into::into)
    }

    pub fn next_container_comparison_record(
        &self,
        attempt: &ContainerComparison,
        after: u64,
        through: u64,
    ) -> Result<Option<ContainerComparisonRecord>, EngramStoreError> {
        self.require_session_scope(attempt.session)?;
        self.inner.with_conn_snapshot(|conn| {
            let history = resolve_history(conn, HistoryScope::Live(attempt.session))?;
            if history.generation() != attempt.generation {
                return Err(store_conflict(crate::session_history::SESSION_HISTORY_CHANGED));
            }
            conn.query_row(&format!(
                "SELECT next.seq,i.stream,i.start_offset,i.end_offset,i.sha_chaining,i.sha_tail,w.bytes
                 FROM (SELECT MIN(seq) AS seq FROM (
                   SELECT MIN(seq) AS seq FROM {wal} WHERE session_ref=?1 AND seq>?2 AND seq<=?3
                   UNION ALL SELECT MIN(seq) FROM {idx} WHERE session_ref=?1 AND seq>?2 AND seq<=?3
                 )) next LEFT JOIN {idx} i ON i.session_ref=?1 AND i.seq=next.seq
                 LEFT JOIN {wal} w ON w.session_ref=?1 AND w.seq=next.seq WHERE next.seq IS NOT NULL",
                wal=history.records,idx=history.index,
            ), params![attempt.session, sql_u64(after)?, sql_u64(through)?], |r| {
                let index = r.get::<_, Option<String>>(1)?.map(|label| -> rusqlite::Result<_> {
                    Ok((label, get_unsigned(r, 2)?, get_unsigned(r, 3)?, SessionStreamMidstate {
                        sha_chaining: fixed_bytes(r.get(4)?, "invalid index state")?, sha_tail: r.get(5)?,
                    }))
                }).transpose()?;
                Ok(ContainerComparisonRecord { seq: get_unsigned(r, 0)?, index, bytes: r.get(6)? })
            }).optional()
        }).map_err(Into::into)
    }

    pub fn set_old_container_aside(
        &self,
        attempt: &ContainerComparison,
        through: u64,
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(attempt.session), |conn| {
            if attempt.set_aside || !matches(conn, attempt, Some(through))? { return Ok(false); }
            let changed = conn.execute("UPDATE session_container_records SET state='set_aside' WHERE session_ref=?1 AND cut_id=?2", params![attempt.session, attempt.cut])? == 1;
            if changed {
                crate::container_replacement::archive_restore::consume(conn, attempt.session)?;
            }
            Ok(changed)
        })
    }

    pub fn isolated_container_has_live_records(
        &self,
        attempt: &ContainerComparison,
    ) -> Result<bool, EngramStoreError> {
        self.require_session_scope(attempt.session)?;
        self.inner
            .with_conn_snapshot(|conn| {
                let history = resolve_history(conn, HistoryScope::Live(attempt.session))?;
                deletion::has_live_records(conn, &history, attempt.session)
            })
            .map_err(Into::into)
    }

    /// Only call after a successful authenticated status read naming no head.
    pub fn forget_gone_old_container(
        &self,
        attempt: &ContainerComparison,
    ) -> Result<Option<ContainerComparison>, EngramStoreError> {
        self.with_session_change(Some(attempt.session), |conn| {
            if !matches(conn, attempt, None)? {
                return Ok(None);
            }
            crate::container_replacement::archive_restore::consume(conn, attempt.session)?;
            sealed_cloud::save_fold_floor(conn, attempt.session)?;
            clear_cloud_records_of(conn, attempt.session, true)?;
            reset_gone(conn, attempt.account, Some(attempt.session))?;
            comparison(conn, attempt.session, attempt.account)
        })
    }

    pub fn drop_old_container_comparison_lease(
        &self,
        attempt: &ContainerComparison,
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(attempt.session), |conn| {
            if enrollment(conn)? == attempt.enrollment {
                conn.execute("DELETE FROM lease_state WHERE session_ref=?1 AND EXISTS (
                    SELECT 1 FROM session_container_records WHERE session_ref=?1 AND cut_id=?2 AND state='not_compared')",
                    params![attempt.session, attempt.cut])?;
            }
            Ok(())
        })
    }

    /// Once the read-only comparison is over, delete the old lease row. The
    /// container record overrides that row even if it says active. If the
    /// process stops before committing a new lease, no row is left over.
    pub fn prepare_compared_container_bind(
        &self,
        attempt: &ContainerComparison,
        through: u64,
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(attempt.session), |conn| {
            if attempt.set_aside || !matches(conn, attempt, Some(through))? {
                return Ok(false);
            }
            conn.execute(
                "DELETE FROM lease_state WHERE session_ref=?1",
                [attempt.session],
            )?;
            Ok(true)
        })
    }

    /// The caller checks that the process can still use the cloud grant while
    /// holding the session mutex that orders activation with handoff and discard.
    /// No records are adopted, no local read floor is lowered, and no payload
    /// becomes eligible for pruning here.
    pub fn activate_compared_container(
        &self,
        attempt: &ContainerComparison,
        lease: &crate::LeaseRow,
        binding: Option<&ComparedContainerBinding>,
        state: Option<&crate::SessionConfirmedState>,
    ) -> Result<bool, EngramStoreError> {
        self.activate_compared_container_with_note(attempt, lease, binding, state, None, None)
    }

    pub fn activate_compared_container_with_note(
        &self,
        attempt: &ContainerComparison,
        lease: &crate::LeaseRow,
        binding: Option<&ComparedContainerBinding>,
        state: Option<&crate::SessionConfirmedState>,
        note: Option<&[u8]>,
        replacement: Option<(
            &crate::ComparedCloudCopy<'_>,
            &crate::ReplacementFence,
            Option<[u8; 16]>,
        )>,
    ) -> Result<bool, EngramStoreError> {
        self.activate_compared_container_with_tail(
            attempt,
            lease,
            binding,
            state,
            note,
            &[],
            replacement,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn activate_compared_container_with_tail(
        &self,
        attempt: &ContainerComparison,
        lease: &crate::LeaseRow,
        binding: Option<&ComparedContainerBinding>,
        state: Option<&crate::SessionConfirmedState>,
        note: Option<&[u8]>,
        tail_records: &[(u64, Vec<u8>)],
        replacement: Option<(
            &crate::ComparedCloudCopy<'_>,
            &crate::ReplacementFence,
            Option<[u8; 16]>,
        )>,
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(attempt.session), |conn| {
            let through = binding.map_or(0, |binding| binding.last_seq);
            // A deletion note blocks activation even if the discard moved no
            // floor. Once an append cancels the note, the old proof is still
            // valid if the floors and the records through the compared head
            // are unchanged; the cloud grant must still match that exact head.
            let compared_through = tail_records.last().map_or(through, |(seq, _)| *seq);
            if attempt.set_aside || !matches(conn, attempt, Some(compared_through))? { return Ok(false); }
            sealed_cloud::save_fold_floor(conn, attempt.session)?;
            forget_cloud_records_of(conn, attempt.session)?;
            if let Some(binding) = binding {
                let mut roots = binding.roots.clone();
                roots.sort_unstable();
                roots.dedup();
                let roots: Vec<u8> = roots.into_iter().flatten().collect();
                conn.execute("INSERT INTO session_protected_unions(session_ref,token_object_id,token_seq,roots) VALUES(?1,?2,?3,?4)",
                    params![attempt.session, binding.token_id, sql_u64(binding.token_seq)?, roots])?;
                conn.execute("INSERT INTO session_watermarks(session_ref,durable_watermark,updated_at) VALUES(?1,?2,unixepoch())", params![attempt.session, sql_u64(through)?])?;
                conn.execute("INSERT INTO writer_upload_watermarks(session_ref,uploaded_through) VALUES(?1,?2)", params![attempt.session, sql_u64(through)?])?;
                raise_sequence_floor(conn, attempt.session, through)?;
            }
            if let Some(state) = state {
                let bytes = serde_json::to_vec(state).map_err(|error| index_error(&error.to_string()))?;
                conn.execute("INSERT INTO session_confirmed_state(session_ref,data) VALUES(?1,?2)", params![attempt.session, bytes])?;
            }
            conn.execute("INSERT INTO lease_state(session_ref,state,classification_term,classification_token_hash,
                    classification_cloud_durable,last_token_hash,ack_through_seq,pub_ok,renewal_deadline_unix_ms,updated_at)
                VALUES(?1,'active',?2,?3,?4,?3,?5,?6,?7,unixepoch())",
                params![attempt.session, lease.classification_term.map(sql_u64).transpose()?, lease.classification_token_hash,
                    binding.is_some(), sql_u64(through)?, lease.pub_ok.as_str(), lease.renewal_deadline_unix_ms.map(sql_u64).transpose()?])?;
            conn.execute("DELETE FROM session_container_records WHERE session_ref=?1 AND cut_id=?2", params![attempt.session, attempt.cut])?;
            conn.execute("DELETE FROM session_accepted_hub_imports WHERE session_ref=?1", [attempt.session])?;
            Self::import_verified_tail_records(conn, attempt.session, through, tail_records)?;
            let mut deferred = false;
            if let Some((cloud, fence, start)) = replacement {
                if let Some(id) = start {
                    if crate::container_replacement::begin_compared_replacement(conn, attempt.session, cloud, fence, id, true)? {
                        return Ok(true);
                    }
                } else if crate::container_replacement::can_replace_compared_copy(conn, attempt.session, cloud, true)? {
                    crate::container_replacement::archive_restore::observe(conn, attempt.session, cloud.state)?;
                    conn.execute(
                        "INSERT INTO session_deferred_receiver_replacements(session_ref,token_id) VALUES(?1,?2)",
                        params![attempt.session, cloud.token_object_id],
                    )?;
                    deferred = true;
                }
            }
            if !deferred {
                crate::container_replacement::archive_restore::consume(conn, attempt.session)?;
            }
            if let Some(binding) = binding {
                crate::container_replacement::save_note(conn, attempt.session, binding.token_id, note)?;
            }
            Ok(true)
        })
    }
}
