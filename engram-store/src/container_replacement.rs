//! A conversation's cloud copy that starts later than the one on this computer.
//!
//! A floor in the cloud says where that copy begins, not why. Somebody may have
//! trimmed the conversation, or a computer that had dropped the older part after
//! its upload made the first copy of a new container. A takeover that adopted
//! the floor would delete the older records here, and they can be the last ones.
//!
//! The floors of a container never go down, because other computers check that.
//! So a more complete history here doesn't go into that container, it gets a new
//! one. The old copy stays readable in the cloud until the first copy has been
//! read back. The open intent prevents the writer's provisional receipts from
//! authorizing local pruning or counting as a finished backup.

use super::{
    cut_fence, get_optional_unsigned, get_unsigned, hub_cuts, resolve_history, retention, sql_u64,
    store_conflict, EngramStore, EngramStoreError, HistoryScope, HistoryTables,
    SessionConfirmedState,
};
use engram_core::session_prefix_note::PrefixProofs;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) mod archive_restore;
mod intent;
mod prefix;
pub(crate) use intent::{
    clear_replacements, defer_fold_pruning, finished_cloud_copy, replacement_data, MIGRATION, TABLE,
};
pub use intent::{ReplacementFence, ReplacementIntent, ReplacementOutcome, ReplacementWork};
pub(crate) use prefix::{confirm_note, refresh_note, save_note, PREFIX_MIGRATION};

/// A cloud head whose records agree with the ones held here.
pub struct ComparedCloudCopy<'a> {
    pub token_object_id: [u8; 16],
    pub last_seq: u64,
    /// The signed streams with their floors, and the cuts that the head reserves.
    pub state: &'a SessionConfirmedState,
    /// Every stream's end, together with the records that no fold has covered.
    pub ends: &'a BTreeMap<String, u64>,
    /// Proofs authenticated for this exact head, or an empty map if unknown.
    pub proofs: &'a PrefixProofs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyComparison {
    /// Nothing is held here below the floors of the cloud's copy, or only what
    /// this computer's modules asked to trim.
    Cloud,
    /// The copy here starts earlier and lacks nothing that the cloud has.
    Here,
    /// Like `Here`, but a cut that was sealed here still needs the session.
    CutPending,
    /// Records are held here below the cloud's floors, but the two copies can't
    /// be joined, or each one lacks something. The cloud's copy stays; the
    /// earlier records here are held apart from live history.
    Kept { held_bytes: u64 },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Records that only the cloud has can still be added here.
    BeforeImport,
    Complete,
}

struct LocalStream {
    /// False if this computer never had a byte of the stream.
    known: bool,
    floor: u64,
    end: u64,
    /// How far a module on this computer asked to trim, if that is above the floor.
    trim: Option<u64>,
}

fn local_stream(
    conn: &Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<LocalStream> {
    let HistoryTables { offsets, .. } = resolve_history(conn, HistoryScope::Live(session))?;
    let floor = retention::floor_state(conn, session, stream)?.map(|state| state.0);
    let end: Option<u64> = conn
        .query_row(
            &format!("SELECT end_offset FROM {offsets} WHERE session_ref=?1 AND stream=?2"),
            params![session, stream],
            |row| get_unsigned(row, 0),
        )
        .optional()?;
    let requested = conn
        .query_row(
            "SELECT requested_floor FROM session_trim_requests WHERE session_ref=?1 AND stream=?2",
            params![session, stream],
            |row| get_unsigned(row, 0),
        )
        .optional()?;
    let confirmed = retention::confirmed_state(conn, session)?;
    let confirmed_floor = confirmed
        .as_ref()
        .and_then(|state| state.streams.iter().find(|signed| signed.label == stream))
        .map_or(0, |signed| signed.floor);
    let trim = retention::module_trim_state(conn, session, stream)?
        .map(|state| state.len())
        .max(requested.filter(|requested| *requested > confirmed_floor))
        .filter(|trim| *trim > floor.unwrap_or(0));
    Ok(LocalStream {
        known: floor.is_some() || end.is_some_and(|end| end > 0),
        floor: floor.unwrap_or(0),
        end: end.unwrap_or(0),
        trim,
    })
}

/// The bytes of a stream's records between `from` and `through` whose payload is
/// held here. A record's index row outlives its payload.
fn held_bytes(
    conn: &Connection,
    session: [u8; 16],
    stream: &str,
    from: u64,
    through: u64,
) -> rusqlite::Result<u64> {
    let HistoryTables { index, records, .. } = resolve_history(conn, HistoryScope::Live(session))?;
    conn.query_row(
        &format!(
            "SELECT COALESCE(SUM(i.end_offset-i.start_offset),0) FROM {index} i
         WHERE i.session_ref=?1 AND i.stream=?2 AND i.end_offset>?3 AND i.end_offset<=?4
           AND EXISTS(SELECT 1 FROM {records} w
               WHERE w.session_ref=i.session_ref AND w.seq=i.seq)"
        ),
        params![session, stream, sql_u64(from)?, sql_u64(through)?],
        |row| get_unsigned(row, 0),
    )
}

/// Whether the payload of every byte from `from` up to `through` is held here.
fn holds_all(
    conn: &Connection,
    session: [u8; 16],
    stream: &str,
    from: u64,
    through: u64,
) -> rusqlite::Result<bool> {
    let HistoryTables { records, index, .. } = resolve_history(conn, HistoryScope::Live(session))?;
    let mut query = conn.prepare_cached(&format!(
        "SELECT i.start_offset,i.end_offset,EXISTS(SELECT 1 FROM {records} w
             WHERE w.session_ref=i.session_ref AND w.seq=i.seq)
         FROM {indexed}
         WHERE i.session_ref=?1 AND i.stream=?2 AND i.end_offset>?3 AND i.end_offset<=?4
         ORDER BY i.end_offset,i.seq",
        indexed = index.indexed(" i")
    ))?;
    let mut rows = query.query(params![session, stream, sql_u64(from)?, sql_u64(through)?])?;
    let mut at = from;
    while let Some(row) = rows.next()? {
        let (start, end): (u64, u64) = (get_unsigned(row, 0)?, get_unsigned(row, 1)?);
        if start != at || !row.get::<_, bool>(2)? {
            return Ok(false);
        }
        at = end;
    }
    Ok(at == through)
}

/// The streams of `state` whose floor is above records that are held here, and
/// that no module here asked to trim that far, with the bytes below that floor.
pub(crate) fn held_below(
    conn: &Connection,
    session: [u8; 16],
    state: &SessionConfirmedState,
    include_split: bool,
) -> rusqlite::Result<Vec<(String, u64, u64, u64)>> {
    let mut below = Vec::new();
    let mut confirmed = None;
    for stream in state.streams.iter().filter(|stream| stream.floor > 0) {
        let local = local_stream(conn, session, &stream.label)?;
        if local.floor >= stream.floor || local.trim.is_some_and(|trim| trim >= stream.floor) {
            continue;
        }
        let from = local.floor.max(local.trim.unwrap_or(0));
        let bytes = held_bytes(conn, session, &stream.label, from, stream.floor)?;
        if bytes > 0 {
            if confirmed.is_none() {
                confirmed = Some(retention::confirmed_state(conn, session)?);
            }
            if !include_split
                && retention::confirmed_split_start(
                    confirmed.as_ref().and_then(Option::as_ref),
                    &stream.label,
                    local.floor,
                    Some(stream),
                )
                .is_some()
            {
                continue;
            }
            below.push((stream.label.clone(), from, stream.floor, bytes));
        }
    }
    Ok(below)
}

fn compare(
    conn: &Connection,
    session: [u8; 16],
    cloud: &ComparedCloudCopy<'_>,
    stage: Stage,
    include_split: bool,
) -> rusqlite::Result<CopyComparison> {
    let HistoryTables { offsets, .. } = resolve_history(conn, HistoryScope::Live(session))?;
    let restored = archive_restore::ranges(conn, session, cloud.state)?;
    let include_split = include_split || !restored.is_empty();
    let below = held_below(conn, session, cloud.state, include_split)?;
    if below.is_empty() {
        return Ok(CopyComparison::Cloud);
    }
    let kept = CopyComparison::Kept {
        held_bytes: below.iter().map(|(_, _, _, bytes)| bytes).sum(),
    };
    if !cloud.state.reservations.is_empty() {
        return Ok(kept);
    }
    // A familiar split start alone doesn't trigger a replacement. If another
    // stream does, its first copy would also carry these local records, so the
    // split streams must have proof too.
    let below = if include_split {
        below
    } else {
        held_below(conn, session, cloud.state, true)?
    };
    let mut deliberate_floors = BTreeMap::new();
    for (label, from, floor, _) in &below {
        if restored
            .get(label)
            .is_some_and(|range| range.start <= *from && *floor <= range.end)
        {
            continue;
        }
        let Some(proof) = cloud.proofs.get(label) else {
            return Ok(kept);
        };
        if *floor > proof.readable_from
            || *floor < proof.deliberate.len()
            || prefix::running_state(conn, session, label, proof.deliberate.len())?.as_ref()
                != Some(&proof.deliberate)
        {
            return Ok(kept);
        }
        deliberate_floors.insert(label.as_str(), proof.deliberate.len());
    }
    let floors: BTreeMap<&str, u64> = cloud
        .state
        .streams
        .iter()
        .map(|stream| (stream.label.as_str(), stream.floor))
        .collect();
    let mut labels: BTreeSet<String> = conn
        .prepare(&format!(
            "SELECT stream FROM {offsets} WHERE session_ref=?1"
        ))?
        .query_map([session], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    labels.extend(floors.keys().map(|label| (*label).to_owned()));
    labels.extend(cloud.ends.keys().cloned());
    for label in &labels {
        let mut local = local_stream(conn, session, label)?;
        let cloud_floor = floors.get(label.as_str()).copied();
        let cloud_end = cloud.ends.get(label).copied();
        let in_cloud = cloud_floor.is_some() || cloud_end.is_some();
        let cloud_floor = cloud_floor.unwrap_or(0);
        if let Some(cloud_end) = cloud_end {
            // The import forgets such a deletion and adds everything that the
            // cloud has of the stream, so it hides nothing.
            if retention::outrun_discard(conn, session, label, cloud_floor, cloud_end)?.is_some() {
                local.floor = cloud_floor;
            }
        }
        if stage == Stage::BeforeImport && (!local.known || !in_cloud) {
            // The import brings the whole stream, or the cloud has none of it.
            continue;
        }
        // What the module gives up anyway doesn't have to be here.
        let start = local
            .trim
            .unwrap_or(0)
            .max(local.floor)
            .max(deliberate_floors.get(label.as_str()).copied().unwrap_or(0))
            .min(local.end);
        let needed = match stage {
            Stage::BeforeImport => cloud_floor,
            Stage::Complete => cloud_end.unwrap_or(0).max(cloud_floor),
        };
        let through = match stage {
            Stage::BeforeImport => cloud_floor.max(start),
            Stage::Complete => local.end,
        };
        if (in_cloud && local.floor > cloud_floor)
            || local.end < needed
            || !holds_all(conn, session, label, start, through)?
        {
            return Ok(kept);
        }
    }
    Ok(if cut_fence(conn, session)?.is_some() {
        CopyComparison::CutPending
    } else {
        CopyComparison::Here
    })
}

fn holds_verifying_lease(
    conn: &Connection,
    session: [u8; 16],
    term: Option<u64>,
) -> rusqlite::Result<bool> {
    if hub_cuts::old_container::exists(conn, session)? {
        return Ok(false);
    }
    let held: Option<Option<u64>> = conn
        .query_row(
            "SELECT classification_term FROM lease_state
             WHERE session_ref=?1 AND state='takeover_verify' AND acquire_id IS NULL",
            [session],
            |row| get_optional_unsigned(row, 0),
        )
        .optional()?;
    Ok(held.is_some_and(|held| term.is_none() || held == term))
}

/// Trims that a module asked for don't wait for a cloud commit any more. A new
/// container starts at them, so that no trimmed record comes back.
fn apply_trims(
    conn: &Connection,
    session: [u8; 16],
    cloud: &ComparedCloudCopy<'_>,
) -> rusqlite::Result<()> {
    let HistoryTables {
        offsets, floors, ..
    } = resolve_history(conn, HistoryScope::Live(session))?;
    let floors = floors.write()?;
    let streams: Vec<String> = conn
        .prepare(&format!(
            "SELECT stream FROM {offsets} WHERE session_ref=?1"
        ))?
        .query_map([session], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let below = held_below(conn, session, cloud.state, true)?;
    let restored = archive_restore::ranges(conn, session, cloud.state)?;
    for stream in streams {
        let local = local_stream(conn, session, &stream)?;
        let deliberate = below
            .iter()
            .find(|(label, ..)| label == &stream)
            .filter(|(_, from, floor, _)| {
                !restored
                    .get(&stream)
                    .is_some_and(|range| range.start <= *from && *floor <= range.end)
            })
            .and_then(|_| cloud.proofs.get(&stream))
            .map_or(0, |proof| proof.deliberate.len());
        let trim = local.trim.unwrap_or(0).max(deliberate);
        if trim <= local.floor {
            continue;
        }
        let hash = prefix::running_state(conn, session, &stream, trim)?
            .ok_or_else(|| store_conflict("checkpoint_unindexed"))?;
        conn.execute(
            &format!(
                "INSERT INTO {} ON CONFLICT({}) DO UPDATE SET
             floor=excluded.floor,sha_chaining=excluded.sha_chaining,sha_tail=excluded.sha_tail",
                floors.insert(
                    "session_ref,stream,floor,sha_chaining,sha_tail",
                    "?1,?2,?3,?4,?5"
                ),
                floors.key("stream")
            ),
            params![
                session,
                stream,
                sql_u64(trim)?,
                hash.chaining_value(),
                hash.tail()
            ],
        )?;
        if local.trim == Some(trim) {
            retention::record_module_trim(conn, session, &stream)?;
        }
        if hub_cuts::lost::lost_through(conn, session, &stream)?.is_some_and(|lost| lost <= trim) {
            hub_cuts::lost::forget(conn, session, &stream)?;
        }
    }
    Ok(())
}

/// A staged receiver has verified its common history and bound the exact
/// head. Its one comparison may replace a cloud copy that starts later than
/// the records received over the hub. Ordinary rebinds leave that gap alone.
pub(crate) fn begin_compared_replacement(
    conn: &Connection,
    session: [u8; 16],
    cloud: &ComparedCloudCopy<'_>,
    fence: &ReplacementFence,
    attempt: [u8; 16],
    include_split: bool,
) -> rusqlite::Result<bool> {
    if fence.head.token_object_id.map(|id| id.0) != Some(cloud.token_object_id)
        || !finished_cloud_copy(conn, session)?
        || !can_replace_compared_copy(conn, session, cloud, include_split)?
    {
        return Ok(false);
    }
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    let head: u64 = conn.query_row(&history.wal_head_sql(), [session], |row| {
        get_unsigned(row, 0)
    })?;
    hub_cuts::raise_sequence_floor(conn, session, head.max(cloud.last_seq))?;
    apply_trims(conn, session, cloud)?;
    archive_restore::consume(conn, session)?;
    hub_cuts::clear_cloud_records_of(conn, session, false)?;
    conn.execute(
        "INSERT OR IGNORE INTO session_local_authority(session_ref) VALUES(?1)",
        [session],
    )?;
    intent::insert(conn, session, fence, head, attempt)?;
    Ok(true)
}

pub(crate) fn can_replace_compared_copy(
    conn: &Connection,
    session: [u8; 16],
    cloud: &ComparedCloudCopy<'_>,
    include_split: bool,
) -> rusqlite::Result<bool> {
    Ok(compare(conn, session, cloud, Stage::Complete, include_split)? == CopyComparison::Here)
}

fn local_copy_bytes(conn: &Connection, session: [u8; 16]) -> rusqlite::Result<u64> {
    let HistoryTables { records, .. } = resolve_history(conn, HistoryScope::Live(session))?;
    conn.query_row(
        &format!("SELECT COALESCE(SUM(length(bytes)),0) FROM {records} WHERE session_ref=?1"),
        [session],
        |row| get_unsigned(row, 0),
    )
}

impl EngramStore {
    pub fn deferred_receiver_replacement(
        &self,
        session: [u8; 16],
    ) -> Result<Option<[u8; 16]>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| {
                conn.query_row(
            "SELECT token_id FROM session_deferred_receiver_replacements WHERE session_ref=?1",
            [session], |r| crate::fixed_bytes(r.get(0)?, "invalid deferred receiver head"),
        ).optional()
            })
            .map_err(Into::into)
    }

    /// Consume the receiver's one deferred comparison, or leave it untouched
    /// if the local active lease has changed. A different authenticated head
    /// cannot authorize reuse of the comparison made during the move.
    pub fn finish_deferred_receiver_replacement(
        &self,
        session: [u8; 16],
        token: [u8; 16],
        term: u64,
        same_head: bool,
        replacement: Option<(&ComparedCloudCopy<'_>, &ReplacementFence, [u8; 16])>,
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            hub_cuts::old_container::check_cloud_writer(conn, session)?;
            hub_cuts::check_hub_writer(conn, session)?;
            let active = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM lease_state
                 WHERE session_ref=?1 AND state='active' AND classification_term=?2)",
                params![session, sql_u64(term)?], |r| r.get::<_, bool>(0),
            )?;
            if !active || conn.execute(
                "DELETE FROM session_deferred_receiver_replacements WHERE session_ref=?1 AND token_id=?2",
                params![session, token],
            )? == 0 {
                return Ok(false);
            }
            if let Some((cloud, fence, id)) = replacement {
                if begin_compared_replacement(conn, session, cloud, fence, id, true)? {
                    return Ok(true);
                }
            }
            if same_head {
                archive_restore::consume(conn, session)?;
            }
            Ok(false)
        })
    }

    pub fn local_copy_bytes(&self, session: [u8; 16]) -> Result<u64, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| local_copy_bytes(conn, session))
            .map_err(Into::into)
    }

    /// Compare a cloud head with the history here, whose common records agree.
    /// `behind` is whether the head has records that are still missing here.
    pub fn compare_session_copies(
        &self,
        session: [u8; 16],
        cloud: &ComparedCloudCopy<'_>,
        behind: bool,
    ) -> Result<CopyComparison, EngramStoreError> {
        self.require_session_scope(session)?;
        let stage = if behind {
            Stage::BeforeImport
        } else {
            Stage::Complete
        };
        self.inner
            .with_conn_snapshot(|conn| compare(conn, session, cloud, stage, false))
            .map_err(Into::into)
    }

    /// The bytes of the first copy that would replace `cloud`: every record held
    /// here, and what an import would add from the cloud before that.
    pub fn first_copy_bytes(
        &self,
        session: [u8; 16],
        cloud: &ComparedCloudCopy<'_>,
    ) -> Result<u64, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| {
                let mut bytes = local_copy_bytes(conn, session)?;
                for (label, end) in cloud.ends {
                    let floor = cloud
                        .state
                        .streams
                        .iter()
                        .find(|stream| &stream.label == label)
                        .map_or(0, |stream| stream.floor);
                    let here = local_stream(conn, session, label)?.end.max(floor);
                    bytes = bytes.saturating_add(end.saturating_sub(here));
                }
                Ok(bytes)
            })
            .map_err(Into::into)
    }

    /// Prepare the import of the records that only the cloud has, without
    /// adopting its floors: the history here starts earlier and is going to
    /// replace the cloud's. A stream that this computer never had starts at the
    /// cloud's floor, and so does one whose deletion here loses against newer
    /// records in the cloud. Returns false, changing nothing, if the history here
    /// can't replace the cloud's any more.
    pub fn begin_import_below_cloud_floors(
        &self,
        session: [u8; 16],
        cloud: &ComparedCloudCopy<'_>,
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            let HistoryTables { floors, offsets, .. } = resolve_history(conn, HistoryScope::Live(session))?;
            if !holds_verifying_lease(conn, session, None)?
                || compare(conn, session, cloud, Stage::BeforeImport, false)? != CopyComparison::Here
            {
                return Ok(false);
            }
            conn.execute(
                "DELETE FROM session_verified_heads WHERE session_ref=?1",
                [session],
            )?;
            retention::forget_outrun_discards(conn, session, Some(cloud.state), cloud.ends)?;
            let floors = floors.write()?;
            let offsets = offsets.write()?;
            for stream in cloud.state.streams.iter().filter(|stream| stream.floor > 0) {
                if local_stream(conn, session, &stream.label)?.known {
                    continue;
                }
                conn.execute(
                    &format!("INSERT INTO {}", floors.insert("session_ref,stream,floor,sha_chaining,sha_tail", "?1,?2,?3,?4,?5")),
                    params![
                        session,
                        stream.label,
                        sql_u64(stream.floor)?,
                        stream.sha_chaining,
                        stream.sha_tail
                    ],
                )?;
                conn.execute(
                    "INSERT OR IGNORE INTO session_local_only_floors(session_ref,stream) VALUES(?1,?2)",
                    params![session, stream.label],
                )?;
                conn.execute(
                    &format!("INSERT INTO {} ON CONFLICT({}) DO UPDATE SET end_offset=MAX(end_offset,excluded.end_offset)",
                        offsets.insert("session_ref,stream,end_offset", "?1,?2,?3"), offsets.key("stream")),
                    params![session, stream.label, sql_u64(stream.floor)?],
                )?;
            }
            Ok(true)
        })
    }

    /// Record the replacement before asking the cloud to set aside its copy.
    /// Forget the old cloud bookkeeping in the same transaction so the writer
    /// can upload a first copy into the new container.
    /// Returns false, changing nothing, unless the lease is still the one of
    /// `term` and everything that the comparison requires still holds.
    pub fn begin_container_replacement(
        &self,
        session: [u8; 16],
        term: u64,
        cloud: &ComparedCloudCopy<'_>,
        fence: &ReplacementFence,
        attempt: [u8; 16],
    ) -> Result<bool, EngramStoreError> {
        self.begin_container_replacement_with_tail(session, term, cloud, fence, attempt, &[])
    }

    pub fn begin_container_replacement_with_tail(
        &self,
        session: [u8; 16],
        term: u64,
        cloud: &ComparedCloudCopy<'_>,
        fence: &ReplacementFence,
        attempt: [u8; 16],
        tail_records: &[(u64, Vec<u8>)],
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            if !holds_verifying_lease(conn, session, Some(term))? {
                return Ok(false);
            }
            Self::import_verified_tail_records(conn, session, cloud.last_seq, tail_records)?;
            let started = begin_compared_replacement(conn, session, cloud, fence, attempt, false)?;
            if !started && !tail_records.is_empty() {
                return Err(store_conflict(
                    "comparison changed before importing the cloud tail",
                ));
            }
            Ok(started)
        })
    }

    /// Whether a replacement has to establish a binding before admission can
    /// continue. Uploading to a confirmed replacement binding needs no pause.
    pub fn container_replacement_pending(
        &self,
        session: [u8; 16],
    ) -> Result<bool, EngramStoreError> {
        Ok(self
            .session_replacement_intent(session)?
            .is_some_and(|intent| !intent.started || intent.discard.is_some()))
    }
}

#[cfg(test)]
mod tests;
