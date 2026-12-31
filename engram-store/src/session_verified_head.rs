use super::*;

pub(crate) const IDLE_RELEASE_MIGRATION: Migration = Migration {
    version: 64,
    statements: include_str!("session_verified_head_idle_release.sql"),
};

pub(crate) const LEASE_TRANSITION_MIGRATION: Migration = Migration {
    version: 65,
    statements: include_str!("session_verified_head_lease_transition.sql"),
};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionHistoryStream {
    pub label: String,
    pub end: u64,
    pub digest: [u8; 32],
    pub floor: Option<(u64, SessionStreamMidstate)>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionHistoryReceipt {
    pub token_id: [u8; 16],
    pub token_seq: u64,
    pub token_hash: [u8; 32],
    pub header_hash: [u8; 32],
    pub closure_digest: [u8; 16],
    pub device: [u8; 16],
    pub covered_seq: u64,
    pub streams: Vec<SessionHistoryStream>,
}

#[derive(Clone, Copy)]
pub enum TakeoverHistory<'a> {
    Replayed(&'a SessionHistoryReceipt),
    Exact(&'a SessionHistoryReceipt),
}

pub(crate) fn eligible(conn: &rusqlite::Connection, session: [u8; 16]) -> rusqlite::Result<bool> {
    let HistoryTables { floors, .. } = resolve_history(conn, HistoryScope::Live(session))?;
    // The migration invalidates receipts on handoff, forced take, loss to a
    // peer, import, trim/prune, lifecycle clear/wipe, and another confirmed
    // head. Lease expiry and ordinary non-forced renewal/recovery keep them.
    let eligible: bool = conn.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM lease_state WHERE session_ref=?1 AND forced=0
         AND loss_cause IS NOT 'foreign_holder' AND state IN ('active','uncertain','takeover_verify'))
         AND NOT EXISTS(SELECT 1 FROM session_accepted_hub_imports WHERE session_ref=?1)
         AND NOT EXISTS(SELECT 1 FROM session_trim_requests r LEFT JOIN {floors} f
           USING(session_ref, stream) WHERE r.session_ref=?1 AND r.requested_floor>COALESCE(f.floor,0))"),
        params![session],
        |r| r.get(0),
    )?;
    Ok(eligible
        && hub_cuts::cut_fence(conn, session)?.is_none()
        && hub_cuts::check_hub_writer(conn, session).is_ok()
        && retention::reserving_cuts(conn, session)?.is_empty())
}

pub(crate) fn read(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<Option<SessionHistoryReceipt>> {
    let raw: Option<Vec<u8>> = conn
        .query_row(
            "SELECT receipt FROM session_verified_heads WHERE session_ref=?1",
            params![session],
            |r| r.get(0),
        )
        .optional()?;
    raw.map(|raw| serde_json::from_slice(&raw).map_err(|error| index_error(&error.to_string())))
        .transpose()
}

fn index_streams(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    seq: u64,
) -> rusqlite::Result<Option<Vec<SessionHistoryStream>>> {
    let HistoryTables { offsets, .. } = resolve_history(conn, HistoryScope::Live(session))?;
    use engram_core::session_index::RunningSha256;
    let mut query = conn.prepare(&format!(
        "SELECT stream FROM {offsets} WHERE session_ref=?1 ORDER BY stream"
    ))?;
    let mut streams = Vec::new();
    for label in query.query_map(params![session], |r| r.get::<_, String>(0))? {
        let label = label?;
        let Some(end) = retention::covered_offset(conn, session, &label, seq)? else {
            continue;
        };
        let Some((record, chaining, tail)) = retention::indexed_state(conn, session, &label, end)?
        else {
            return Ok(None);
        };
        let Some(sha) =
            RunningSha256::from_parts(fixed_bytes(chaining, "invalid history SHA")?, &tail, end)
                .filter(|_| record <= seq)
        else {
            return Ok(None);
        };
        let floor = retention::floor_state(conn, session, &label)?
            .map(|(offset, chaining, sha_tail)| -> rusqlite::Result<_> {
                Ok((
                    offset,
                    SessionStreamMidstate {
                        sha_chaining: fixed_bytes(chaining, "invalid floor SHA")?,
                        sha_tail,
                    },
                ))
            })
            .transpose()?;
        streams.push(SessionHistoryStream {
            label,
            end,
            digest: sha.finish(),
            floor,
        });
    }
    Ok(Some(streams))
}

pub(crate) fn matches_head_and_index(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    receipt: &SessionHistoryReceipt,
) -> rusqlite::Result<bool> {
    let union_matches: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_protected_unions WHERE session_ref=?1 AND token_seq=?2 AND token_object_id=?3)",
        params![session, sql_u64(receipt.token_seq)?, receipt.token_id], |r| r.get(0),
    )?;
    if !union_matches {
        return Ok(false);
    }
    let Some(local) = index_streams(conn, session, receipt.covered_seq)? else {
        return Ok(false);
    };
    if local == receipt.streams {
        return Ok(true);
    }
    if local.len() != receipt.streams.len() {
        return Ok(false);
    }
    let mut confirmed = None;
    for (local, proof) in local.iter().zip(&receipt.streams) {
        if local.label != proof.label || local.end != proof.end || local.digest != proof.digest {
            return Ok(false);
        }
        if local.floor == proof.floor {
            continue;
        }
        let Some((floor, state)) = &proof.floor else {
            return Ok(false);
        };
        let local_floor = local.floor.as_ref().map_or(0, |(floor, _)| *floor);
        if local_floor >= *floor {
            return Ok(false);
        }
        if confirmed.is_none() {
            confirmed = Some(retention::confirmed_state(conn, session)?);
        }
        if retention::confirmed_split_start(
            confirmed.as_ref().and_then(Option::as_ref),
            &local.label,
            local_floor,
            None,
        )
        .is_none_or(|signed| {
            signed.floor != *floor
                || signed.sha_chaining != state.sha_chaining
                || signed.sha_tail != state.sha_tail
        }) {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn install(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    receipt: &SessionHistoryReceipt,
) -> rusqlite::Result<()> {
    if !eligible(conn, session).unwrap_or(false)
        || !matches_head_and_index(conn, session, receipt).unwrap_or(false)
    {
        return Ok(());
    }
    let raw = serde_json::to_vec(receipt).map_err(|error| index_error(&error.to_string()))?;
    conn.execute(
        "INSERT INTO session_verified_heads(session_ref,receipt) VALUES(?1,?2)
                  ON CONFLICT(session_ref) DO UPDATE SET receipt=excluded.receipt",
        params![session, raw],
    )?;
    Ok(())
}

pub(crate) fn settle_fold(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    mut receipt: SessionHistoryReceipt,
) -> rusqlite::Result<()> {
    let Some(streams) = index_streams(conn, session, receipt.covered_seq)? else {
        return Ok(());
    };
    if streams
        .iter()
        .map(|s| (&s.label, s.end, s.digest))
        .eq(receipt.streams.iter().map(|s| (&s.label, s.end, s.digest)))
    {
        // The confirmed fold itself may have discarded write-ahead log bytes and
        // written floor rows. Keep the proof only across that planned prune
        // and only if the covered index still matches the CAS receipt.
        receipt.streams = streams;
        install(conn, session, &receipt)?;
    }
    Ok(())
}

impl EngramStore {
    /// Move unclaimed tail bindings out of the legacy writer's view before
    /// a combined claim can leave the daemon. The retained WAL stays visible
    /// to old writers, which can publish it with fresh object IDs.
    pub fn freeze_checkpoint_batch(
        &self,
        session: [u8; 16],
        tails: &[CompletedTailUploadRow],
        journal: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            hub_cuts::check_hub_writer(conn, session)?;
            hub_cuts::old_container::check_cloud_writer(conn, session)?;
            for tail in tails {
                let bytes = serde_json::to_vec(tail).map_err(|e| index_error(&e.to_string()))?;
                let changed = conn.execute(
                    "DELETE FROM completed_tail_uploads WHERE session_ref=?1 AND object_id=?2 AND binding=?3
                        AND NOT EXISTS(SELECT 1 FROM session_upload_receipts_v3 WHERE session_ref=?1 AND object_id=?2)",
                    params![session, tail.claim.object_id, bytes],
                )?;
                if changed != 1 {
                    return Err(store_conflict("unclaimed checkpoint tail changed"));
                }
            }
            conn.execute("INSERT INTO writer_fold_state(session_ref,fold_recovery_journal) VALUES(?1,?2) ON CONFLICT(session_ref) DO UPDATE SET fold_recovery_journal=excluded.fold_recovery_journal", params![session, journal])?;
            Ok(())
        })
    }

    /// Expose the regular CAS intent only with every receipt it needs. Older
    /// binaries can then send it or finish it by reading the committed head.
    pub fn promote_checkpoint_batch(
        &self,
        session: [u8; 16],
        request: Option<&[u8]>,
        tails: &[CompletedTailUploadRow],
        proofs: &[engram_core::cloud::v3::session::Uploaded],
        journal: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            hub_cuts::check_hub_writer(conn, session)?;
            hub_cuts::old_container::check_cloud_writer(conn, session)?;
            if let Some(request) = request {
                session_history::save_cas_intent(conn, session, request)?;
            }
            for proof in proofs {
                insert_session_receipt_v3(conn, session, proof)?;
            }
            for tail in tails {
                let bytes = serde_json::to_vec(tail).map_err(|e| index_error(&e.to_string()))?;
                conn.execute("INSERT INTO completed_tail_uploads(session_ref,object_id,binding) VALUES(?1,?2,?3)", params![session,tail.claim.object_id,bytes])?;
            }
            conn.execute("UPDATE writer_fold_state SET fold_recovery_journal=?2 WHERE session_ref=?1", params![session, journal])?;
            if conn.changes() != 1 {
                return Err(store_conflict("checkpoint journal missing"));
            }
            Ok(())
        })
    }

    /// What the local index says about each stream up to `covered_seq`: the
    /// streams of a receipt for a head that ends there. `None` if the index
    /// doesn't cover it.
    pub fn session_history_streams(
        &self,
        session: [u8; 16],
        covered_seq: u64,
    ) -> Result<Option<Vec<SessionHistoryStream>>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| index_streams(conn, session, covered_seq))
            .map_err(Into::into)
    }

    pub fn invalidate_session_history(&self, session: [u8; 16]) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM session_verified_heads WHERE session_ref=?1",
                params![session],
            )?;
            Ok(())
        })
    }

    pub fn session_history_receipt(
        &self,
        session: [u8; 16],
    ) -> Result<Option<SessionHistoryReceipt>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| {
                let Some(receipt) = read(conn, session)? else {
                    return Ok(None);
                };
                Ok(
                    (eligible(conn, session)? && matches_head_and_index(conn, session, &receipt)?)
                        .then_some(receipt),
                )
            })
            .map_err(Into::into)
    }

    pub fn settled_writer_history_streams(
        &self,
        session: [u8; 16],
        from: u64,
        through: u64,
    ) -> Result<Option<Vec<SessionHistoryStream>>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| {
                let HistoryTables { index, .. } =
                    resolve_history(conn, HistoryScope::Live(session))?;
                let Some(added) = through.checked_sub(from) else {
                    return Ok(None);
                };
                let indexed: u64 = conn.query_row(
                    &format!(
                        "SELECT COUNT(*) FROM {index} WHERE session_ref=?1 AND seq>?2 AND seq<=?3"
                    ),
                    params![session, sql_u64(from)?, sql_u64(through)?],
                    |r| get_unsigned(r, 0),
                )?;
                if indexed != added || !eligible(conn, session)? {
                    return Ok(None);
                }
                index_streams(conn, session, through)
            })
            .map_err(Into::into)
    }

    /// Commit the exact cloud-confirmed checkpoint and retire its send intent
    /// together. A crash can see the pending send or the confirmed checkpoint,
    /// never a cleared intent with no record of what the cloud accepted.
    pub fn complete_session_cas_v3(
        &self,
        session: [u8; 16],
        request: &[u8],
        token: [u8; 16],
        seq: u64,
        roots: &[[u8; 16]],
        journal: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.complete_session_cas_with_history(session, request, token, seq, roots, journal, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn complete_session_cas_with_history(
        &self,
        session: [u8; 16],
        request: &[u8],
        token: [u8; 16],
        seq: u64,
        roots: &[[u8; 16]],
        journal: &[u8],
        history: Option<&SessionHistoryReceipt>,
    ) -> Result<(), EngramStoreError> {
        let mut roots = roots.to_vec();
        roots.sort_unstable();
        roots.dedup();
        let roots: Vec<u8> = roots.into_iter().flatten().collect();
        self.with_session_change(Some(session), |conn| {
            hub_cuts::old_container::check_cloud_writer(conn, session)?;
            hub_cuts::check_hub_writer(conn, session)?;
            // A saved request from replaced history is evidence about the
            // previous cloud copy. The code deciding whether to reuse the
            // previous cloud copy must reconcile it, not the live copy's writer.
            let current = super::session_history::cas_intent(conn, session)?;
            if current.as_deref().is_some_and(|bytes| bytes != request) { return Err(store_conflict("session CAS intent changed")); }
            let changed = conn.execute("INSERT INTO session_protected_unions(session_ref,token_object_id,token_seq,roots) VALUES(?1,?2,?3,?4) ON CONFLICT(session_ref) DO UPDATE SET token_object_id=excluded.token_object_id,token_seq=excluded.token_seq,roots=excluded.roots WHERE excluded.token_seq>token_seq OR (excluded.token_seq=token_seq AND excluded.token_object_id=token_object_id AND excluded.roots=roots)", params![session,token,sql_u64(seq)?,roots])?;
            if changed != 1 { return Err(store_conflict("session protected union changed")); }
            crate::container_replacement::confirm_note(conn, session, token)?;
            conn.execute("INSERT INTO writer_fold_state(session_ref,fold_recovery_journal) VALUES(?1,?2) ON CONFLICT(session_ref) DO UPDATE SET fold_recovery_journal=excluded.fold_recovery_journal", params![session,journal])?;
            conn.execute("DELETE FROM session_cas_intents_v3 WHERE session_ref=?1 AND request=?2", params![session,request])?;
            if let Some(history) = history {
                install(conn, session, history)?;
            }
            Ok(())
        })
    }
}
