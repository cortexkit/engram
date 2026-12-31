//! A conversation's cloud copy that starts later than the one on this computer.
//!
//! A floor in the cloud says where that copy begins, not why. Somebody may have
//! trimmed the conversation, or a computer that had dropped the older part after
//! its upload made the first copy of a new container. A takeover that adopted
//! the floor would delete the older records here, and they can be the last ones.
//!
//! The floors of a container never go down, because other computers check that.
//! So a more complete history here doesn't go into that container, it gets a new
//! one: `begin_container_replacement` drops the cloud records of the session in
//! the transaction that records the old container's removal, exactly as for an
//! emptied one (see `container_removal`), and the next bind makes the first copy
//! of everything that is here. The session stays in `session_local_authority`
//! meanwhile. That is also what tells this removal from the one of an emptied
//! container, which leaves nothing to upload.

use super::{
    cut_fence, get_optional_unsigned, get_unsigned, hub_cuts, resolve_history, retention, sql_u64,
    store_conflict, EngramStore, EngramStoreError, HistoryScope, HistoryTables,
    SessionConfirmedState,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};

/// A cloud head whose records agree with the ones held here.
pub struct ComparedCloudCopy<'a> {
    pub token_object_id: [u8; 16],
    pub last_seq: u64,
    /// The signed streams with their floors, and the cuts that the head reserves.
    pub state: &'a SessionConfirmedState,
    /// Every stream's end, together with the records that no fold has covered.
    pub ends: &'a BTreeMap<String, u64>,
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
    /// be joined, or each one lacks something. The cloud's copy stays, and these
    /// bytes are lost here.
    Kept { lost_bytes: u64 },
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
    let trim = conn
        .query_row(
            "SELECT requested_floor FROM session_trim_requests WHERE session_ref=?1 AND stream=?2",
            params![session, stream],
            |row| get_unsigned(row, 0),
        )
        .optional()?
        .filter(|requested| *requested > floor.unwrap_or(0));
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
) -> rusqlite::Result<Vec<(String, u64, u64)>> {
    let mut below = Vec::new();
    let mut confirmed = None;
    for stream in state.streams.iter().filter(|stream| stream.floor > 0) {
        let local = local_stream(conn, session, &stream.label)?;
        if local.floor >= stream.floor || local.trim.is_some_and(|trim| trim >= stream.floor) {
            continue;
        }
        let bytes = held_bytes(conn, session, &stream.label, local.floor, stream.floor)?;
        if bytes > 0 {
            if confirmed.is_none() {
                confirmed = Some(retention::confirmed_state(conn, session)?);
            }
            if retention::confirmed_split_start(
                confirmed.as_ref().and_then(Option::as_ref),
                &stream.label,
                local.floor,
                Some(stream),
            )
            .is_some()
            {
                continue;
            }
            below.push((stream.label.clone(), stream.floor, bytes));
        }
    }
    Ok(below)
}

fn compare(
    conn: &Connection,
    session: [u8; 16],
    cloud: &ComparedCloudCopy<'_>,
    stage: Stage,
) -> rusqlite::Result<CopyComparison> {
    let HistoryTables { offsets, .. } = resolve_history(conn, HistoryScope::Live(session))?;
    let below = held_below(conn, session, cloud.state)?;
    if below.is_empty() {
        return Ok(CopyComparison::Cloud);
    }
    let kept = CopyComparison::Kept {
        lost_bytes: below.iter().map(|(_, _, bytes)| bytes).sum(),
    };
    if !cloud.state.reservations.is_empty() {
        return Ok(kept);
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
        let start = local.trim.unwrap_or(0).max(local.floor).min(local.end);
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
fn apply_trims(conn: &Connection, session: [u8; 16]) -> rusqlite::Result<()> {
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
    for stream in streams {
        let Some(trim) = local_stream(conn, session, &stream)?.trim else {
            continue;
        };
        let (_, chaining, tail) = retention::indexed_state(conn, session, &stream, trim)?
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
            params![session, stream, sql_u64(trim)?, chaining, tail],
        )?;
        retention::record_module_trim(conn, session, &stream)?;
        if hub_cuts::lost::lost_through(conn, session, &stream)?.is_some_and(|lost| lost <= trim) {
            hub_cuts::lost::forget(conn, session, &stream)?;
        }
    }
    Ok(())
}

impl EngramStore {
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
            .with_conn_snapshot(|conn| compare(conn, session, cloud, stage))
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
                let HistoryTables { records, .. } =
                    resolve_history(conn, HistoryScope::Live(session))?;
                let mut bytes: u64 = conn.query_row(
                    &format!(
                        "SELECT COALESCE(SUM(length(bytes)),0) FROM {records}
                     WHERE session_ref=?1"
                    ),
                    [session],
                    |row| get_unsigned(row, 0),
                )?;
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
                || compare(conn, session, cloud, Stage::BeforeImport)? != CopyComparison::Here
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

    /// Give up the container of `cloud` in favour of a new one: record its
    /// removal and forget every cloud record of the session in one transaction.
    /// From then on this computer holds the session without a cloud copy, as
    /// after a backup wipe, so nothing depends on whether the removal arrives.
    /// Returns false, changing nothing, unless the lease is still the one of
    /// `term` and everything that the comparison requires still holds.
    pub fn begin_container_replacement(
        &self,
        session: [u8; 16],
        term: u64,
        cloud: &ComparedCloudCopy<'_>,
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            let history = resolve_history(conn, HistoryScope::Live(session))?;
            if !holds_verifying_lease(conn, session, Some(term))?
                || compare(conn, session, cloud, Stage::Complete)? != CopyComparison::Here
            {
                return Ok(false);
            }
            let head: u64 = conn.query_row(&history.wal_head_sql(), [session], |row| {
                get_unsigned(row, 0)
            })?;
            hub_cuts::raise_sequence_floor(conn, session, head.max(cloud.last_seq))?;
            apply_trims(conn, session)?;
            hub_cuts::clear_cloud_records_of(conn, session, false)?;
            conn.execute(
                "INSERT OR IGNORE INTO session_local_authority(session_ref) VALUES(?1)",
                [session],
            )?;
            // No stream is covered in the cloud until the new first copy is.
            conn.execute(
                "INSERT INTO session_container_removals(session_ref,pending,token_object_id,floors)
                 VALUES(?1,1,?2,'{}')
                 ON CONFLICT(session_ref) DO UPDATE SET pending=1,
                     token_object_id=excluded.token_object_id,floors=excluded.floors,
                     failures=0,retry_at_ms=0",
                params![session, cloud.token_object_id],
            )?;
            Ok(true)
        })
    }

    /// Whether the cloud still has to delete a container that this computer
    /// replaces. Binding the session before that would only find the old copy.
    pub fn container_replacement_pending(
        &self,
        session: [u8; 16],
    ) -> Result<bool, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM session_container_removals r
                         JOIN session_local_authority a USING(session_ref)
                         WHERE r.session_ref=?1 AND r.pending=1)
                     AND NOT EXISTS(SELECT 1 FROM lease_state WHERE session_ref=?1)",
                    [session],
                    |row| row.get(0),
                )
            })
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests;
