//! Local, fenced retention decisions. Callers authenticate cloud commits before
//! supplying their stream tables; no decision here needs a cloud round trip.

use super::*;

mod discard;
mod module_trims;
pub(crate) use discard::{
    forget_discard, forget_outrun_discards, outrun_discard, restart_discard, DISCARDS_TABLE,
    DISCARD_MIGRATION,
};
pub(crate) use module_trims::{
    forget_module_trim, module_trim_state, record_module_trim, reopen_at_module_trim,
    MODULE_TRIMS_MIGRATION, MODULE_TRIMS_TABLE,
};

pub(crate) const RETENTION_MIGRATION: Migration = Migration {
    version: 54,
    statements: r#"
        CREATE TABLE session_confirmed_state (
            session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16), data BLOB NOT NULL
        ) STRICT;
        CREATE TABLE session_stream_floors (
            session_ref BLOB NOT NULL CHECK(length(session_ref)=16), stream TEXT NOT NULL,
            floor INTEGER NOT NULL CHECK(floor>=0),
            sha_chaining BLOB NOT NULL CHECK(length(sha_chaining)=32),
            sha_tail BLOB NOT NULL CHECK(length(sha_tail)=floor%64),
            PRIMARY KEY(session_ref,stream)
        ) STRICT;
        CREATE TABLE session_checkpoints (
            session_ref BLOB NOT NULL CHECK(length(session_ref)=16), stream TEXT NOT NULL,
            start_offset INTEGER NOT NULL CHECK(start_offset>=0),
            end_offset INTEGER NOT NULL CHECK(end_offset>start_offset),
            PRIMARY KEY(session_ref,stream,start_offset)
        ) STRICT;
        CREATE TABLE session_trim_requests (
            session_ref BLOB NOT NULL CHECK(length(session_ref)=16), stream TEXT NOT NULL,
            requested_floor INTEGER NOT NULL CHECK(requested_floor>=0),
            PRIMARY KEY(session_ref,stream)
        ) STRICT;
        CREATE TABLE session_released_cuts (
            cut_id BLOB PRIMARY KEY CHECK(length(cut_id)=16),
            outcome TEXT NOT NULL CHECK(outcome IN ('aborted','published'))
        ) STRICT;
        CREATE TABLE session_cut_cancelled_floors (
            cut_id BLOB PRIMARY KEY REFERENCES session_cuts(cut_id), data BLOB NOT NULL
        ) STRICT;
        ALTER TABLE writer_fold_state ADD COLUMN cas_sent INTEGER NOT NULL DEFAULT 0 CHECK(cas_sent IN (0,1));
        ALTER TABLE writer_fold_state ADD COLUMN compaction_cursor INTEGER CHECK(compaction_cursor>0);
        "#,
};
use engram_core::commit::{SessionStream, SESSION_CUT_RESERVATIONS, SESSION_STREAM_SLOTS};
use engram_core::session_index::RunningSha256;
use std::collections::BTreeSet;

pub(crate) fn legacy_plane_version() -> u64 {
    2
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriterFoldKind {
    #[default]
    Fold,
    Compaction,
}

/// The authenticated commit's stable stream slots and reservations, together
/// with the confirmed token's coverage (which can include unfolded tails).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionConfirmedState {
    pub last_seq: u64,
    pub streams: Vec<SessionStream>,
    pub reservations: Vec<[u8; 16]>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CancelledSessionFloor {
    pub session_ref: [u8; 16],
    pub stream: String,
    pub requested_floor: u64,
    pub committed_floor: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealSessionCut {
    pub outcome: CutOutcome,
    pub cancelled_floors: Vec<CancelledSessionFloor>,
}

/// What `begin_takeover_import` changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TakeoverImport {
    /// Bytes held here that the cloud's floors hide, see `adopt_confirmed_state`.
    pub held_bytes: u64,
    /// A stream that was deleted here goes on, because another computer did.
    pub reopened: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTrimStatus {
    pub requested_floor: u64,
    pub committed_floor: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SessionStreamMidstate {
    pub sha_chaining: [u8; 32],
    pub sha_tail: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleasedCutOutcome {
    Aborted,
    Published,
}

impl ReleasedCutOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Aborted => "aborted",
            Self::Published => "published",
        }
    }
}

fn plane(version: u64) -> rusqlite::Result<()> {
    engram_core::session_plane::require_session_retention_plane(version).map_err(store_conflict)
}

pub(crate) fn confirmed_state(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<Option<SessionConfirmedState>> {
    let bytes: Option<Vec<u8>> = conn
        .query_row(
            "SELECT data FROM session_confirmed_state WHERE session_ref=?1",
            params![session],
            |r| r.get(0),
        )
        .optional()?;
    bytes
        .map(|bytes| serde_json::from_slice(&bytes).map_err(|e| index_error(&e.to_string())))
        .transpose()
}

type FloorState = (u64, Vec<u8>, Vec<u8>);
type IndexedState = (u64, Vec<u8>, Vec<u8>);

pub(crate) fn floor_state(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<Option<FloorState>> {
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    floor_state_in(conn, &history, session, stream)
}

pub(crate) fn floor_state_in(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<Option<FloorState>> {
    let floors = history.floors;
    conn.query_row(
        &format!(
            "SELECT floor,sha_chaining,sha_tail FROM {floors} WHERE session_ref=?1 AND stream=?2"
        ),
        params![session, stream],
        |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?, r.get(2)?)),
    )
    .optional()
}

fn committed_floor(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<Option<u64>> {
    Ok(committed_and_read_floor(conn, session, stream)?.0)
}

pub(crate) fn session_has_unconfirmed_trim(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<bool> {
    let mut statement = conn.prepare_cached(
        "SELECT stream,requested_floor FROM session_trim_requests WHERE session_ref=?1",
    )?;
    let mut requests = statement.query([session])?;
    while let Some(row) = requests.next()? {
        let stream: String = row.get(0)?;
        let requested = get_unsigned::<u64>(row, 1)?;
        if requested > committed_floor(conn, session, &stream)?.unwrap_or(0) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn committed_and_read_floor(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<(Option<u64>, Option<u64>)> {
    let floor = floor_state(conn, session, stream)?.map(|state| state.0);
    if floor.is_some() && super::hub_cuts::floor_is_local_only(conn, session, stream)? {
        // A signed floor may lag the local read floor. Only the signed one
        // counts as coverage when the records themselves are not indexed.
        return Ok((
            confirmed_state(conn, session)?
                .and_then(|state| state.streams.into_iter().find(|s| s.label == stream))
                .map(|s| s.floor),
            floor,
        ));
    }
    Ok((floor, floor))
}

/// The stream's floor in the last signed cloud commit, with its running hash.
pub(crate) fn signed_floor_state(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<Option<IndexedState>> {
    Ok(confirmed_state(conn, session)?
        .and_then(|state| state.streams.into_iter().find(|s| s.label == stream))
        .map(|s| (s.floor, s.sha_chaining.to_vec(), s.sha_tail)))
}

/// Accepting a later signed start does not add the older local records to
/// the cloud copy. Each copy keeps its own authoritative floor.
pub(crate) fn confirmed_split_start<'a>(
    state: Option<&'a SessionConfirmedState>,
    stream: &str,
    local_floor: u64,
    signed: Option<&SessionStream>,
) -> Option<&'a SessionStream> {
    state?.streams.iter().find(|confirmed| {
        confirmed.label == stream
            && confirmed.floor > local_floor
            && signed.is_none_or(|signed| {
                confirmed.floor == signed.floor
                    && confirmed.sha_chaining == signed.sha_chaining
                    && confirmed.sha_tail == signed.sha_tail
            })
    })
}

pub(crate) fn indexed_state(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    end: u64,
) -> rusqlite::Result<Option<IndexedState>> {
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    indexed_state_in(conn, &history, session, stream, end)
}

pub(crate) fn indexed_state_in(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session: [u8; 16],
    stream: &str,
    end: u64,
) -> rusqlite::Result<Option<IndexedState>> {
    let floor = floor_state_in(conn, history, session, stream)?;
    if let Some((offset, chaining, tail)) = floor {
        if end < offset {
            return Ok(None);
        }
        // A signed floor is not a WAL record. Sequence zero makes it covered
        // without colliding with an imported record's original sequence.
        if end == offset {
            return Ok(Some((0, chaining, tail)));
        }
    }
    record_checkpoint_state(conn, history, session, stream, end)
}

fn record_checkpoint_state(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session: [u8; 16],
    stream: &str,
    end: u64,
) -> rusqlite::Result<Option<IndexedState>> {
    let index = history.index;
    conn.query_row(&format!("SELECT seq,sha_chaining,sha_tail FROM {index} WHERE session_ref=?1 AND stream=?2 AND end_offset=?3 ORDER BY seq LIMIT 1"),params![session,stream,sql_u64(end)?],|r| Ok((r.get::<_,i64>(0)? as u64,r.get(1)?,r.get(2)?))).optional()
}

fn trim_checkpoint_state(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session: [u8; 16],
    stream: &str,
    offset: u64,
) -> rusqlite::Result<Option<IndexedState>> {
    let live_floor = floor_state_in(conn, history, session, stream)?.map_or(0, |row| row.0);
    if offset < live_floor
        && hub_cuts::lost::lost_through(conn, session, stream)? == Some(live_floor)
    {
        // Only a trim can use a checkpoint inside a missing prefix. This does
        // not make the records below the read floor visible to other callers.
        return record_checkpoint_state(conn, history, session, stream, offset);
    }
    indexed_state_in(conn, history, session, stream, offset)
}

pub(crate) fn covered_offset(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    seq: u64,
) -> rusqlite::Result<Option<u64>> {
    let HistoryTables { index, .. } = resolve_history(conn, HistoryScope::Live(session))?;
    let floor = committed_floor(conn, session, stream)?;
    let end: Option<i64> = conn.query_row(&format!("SELECT MAX(end_offset) FROM {index_seek} WHERE session_ref=?1 AND stream=?2 AND seq<=?3 AND end_offset>?4", index_seek = index.indexed("")),params![session,stream,sql_u64(seq)?,floor.map(sql_u64).transpose()?.unwrap_or(-1)],|r| r.get(0))?;
    Ok(end.map(|v| v as u64).into_iter().chain(floor).max())
}

/// How far the records of a stream have arrived here.
///
/// That is its durable end, unless the program stopped while a takeover brought
/// in records from the cloud. The import first adopts the signed state, which
/// raises the end to the signed one, and adds the records after that. The end
/// then counts records that aren't here yet. It is such an end if it is exactly
/// the signed one and nothing here says what the stream looks like there.
pub(crate) fn arrived_end(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<u64> {
    let HistoryTables {
        offsets,
        index,
        records,
        ..
    } = resolve_history(conn, HistoryScope::Live(session))?;
    let end: u64 = conn
        .query_row(
            &format!("SELECT end_offset FROM {offsets} WHERE session_ref=?1 AND stream=?2"),
            params![session, stream],
            |r| get_unsigned(r, 0),
        )
        .optional()?
        .unwrap_or(0);
    let adopted = confirmed_state(conn, session)?.is_some_and(|state| {
        state
            .streams
            .iter()
            .any(|s| s.label == stream && s.end == end)
    });
    if !adopted || indexed_state(conn, session, stream, end)?.is_some() {
        return Ok(end);
    }
    let floor = floor_state(conn, session, stream)?.map_or(0, |state| state.0);
    let indexed: Option<u64> = conn.query_row(
        &format!(
            "SELECT MAX(end_offset) FROM {index_seek}
         WHERE session_ref=?1 AND stream=?2",
            index_seek = index.indexed("")
        ),
        params![session, stream],
        |r| get_optional_unsigned(r, 0),
    )?;
    let mut arrived = indexed.unwrap_or(0).max(floor);
    // Records from before the index existed have no index row until an import
    // reaches them. They are here all the same.
    let mut unindexed = conn.prepare(&format!(
        "SELECT w.bytes FROM {records} w WHERE w.session_ref=?1
           AND NOT EXISTS(SELECT 1 FROM {index} i
               WHERE i.session_ref=w.session_ref AND i.seq=w.seq)"
    ))?;
    for bytes in unindexed.query_map([session], |row| row.get::<_, Vec<u8>>(0))? {
        let bytes = bytes?;
        if let Ok(frame) = engram_core::session_index::parse_record_frame(&bytes) {
            if frame.stream == stream {
                arrived = arrived.max(frame.offset.saturating_add(frame.payload.len() as u64));
            }
        }
    }
    Ok(arrived.min(end))
}

/// Before the signed states are deleted, take back the ends that a stopped
/// import raised. Only the signed state tells such an end from a real one (see
/// `arrived_end`). Without it, the missing records would look like different
/// ones to every later takeover, and a new record would be added behind a gap.
///
/// The new end is a floor or the end of a record that is here, so the next
/// record goes on from the SHA-256 state that is stored for it. A stream of
/// which nothing arrived is forgotten, because this computer never had it.
/// `only` limits this to one conversation; `None` means all of them.
pub(crate) fn lower_ends_to_arrived(
    conn: &rusqlite::Connection,
    only: Option<[u8; 16]>,
) -> rusqlite::Result<()> {
    let HistoryTables {
        offsets,
        floors,
        index,
        ..
    } = resolve_history(conn, only.map_or(HistoryScope::AllLive, HistoryScope::Live))?;
    let unindexed = conn
        .prepare(&format!(
            "SELECT o.session_ref,o.stream FROM {offsets} o
             JOIN session_confirmed_state c ON c.session_ref=o.session_ref
             LEFT JOIN {floors} f
               ON f.session_ref=o.session_ref AND f.stream=o.stream
             WHERE (?1 IS NULL OR o.session_ref=?1) AND o.end_offset>COALESCE(f.floor,0)
               AND NOT EXISTS(
                   SELECT 1 FROM {index_seek_i}
                   WHERE i.session_ref=o.session_ref AND i.stream=o.stream
                     AND i.end_offset=o.end_offset)",
            index_seek_i = index.indexed(" i")
        ))?
        .query_map([only], |row| {
            Ok((
                fixed_bytes::<16>(row.get(0)?, "invalid stream-offset session")?,
                row.get::<_, String>(1)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (session, stream) in unindexed {
        let uploaded: u64 = conn
            .query_row(
                "SELECT uploaded_through FROM writer_upload_watermarks WHERE session_ref=?1",
                [session],
                |row| get_unsigned(row, 0),
            )
            .optional()?
            .unwrap_or(0);
        // An import moves this mark only once every record is here, and an upload
        // from here moves it together with the signed state. Then the end is
        // real, although the records may be gone from here since.
        if confirmed_state(conn, session)?.is_none_or(|state| uploaded >= state.last_seq) {
            continue;
        }
        let arrived = arrived_end(conn, session, &stream)?;
        let HistoryTables {
            offsets, floors, ..
        } = resolve_history(conn, HistoryScope::Live(session))?;
        if arrived > 0 {
            conn.execute(
                &format!(
                    "UPDATE {target} SET end_offset=?3
                 WHERE {generation}session_ref=?1 AND stream=?2",
                    target = offsets.write()?.table,
                    generation = offsets.write()?.filter(offsets.write()?.table)
                ),
                params![session, stream, sql_u64(arrived)?],
            )?;
            continue;
        }
        for table in [offsets, floors] {
            conn.execute(
                &format!(
                    "DELETE FROM {target} WHERE {generation}session_ref=?1 AND stream=?2",
                    target = table.write()?.table,
                    generation = table.write()?.filter(table.write()?.table)
                ),
                params![session, stream],
            )?;
        }
    }
    Ok(())
}

fn validate_state(state: &SessionConfirmedState) -> rusqlite::Result<()> {
    sql_u64(state.last_seq)?;
    if state.streams.len() > SESSION_STREAM_SLOTS {
        return Err(store_conflict("stream_table_full"));
    }
    if state.reservations.len() > SESSION_CUT_RESERVATIONS {
        return Err(store_conflict("cut_reservations_full"));
    }
    let mut labels = BTreeSet::new();
    for s in &state.streams {
        if s.label.is_empty()
            || s.label.len() > 64
            || !labels.insert(&s.label)
            || s.floor > s.end
            || RunningSha256::from_parts(s.sha_chaining, &s.sha_tail, s.floor).is_none()
            || (s.floor == 0 && s.sha_chaining != RunningSha256::new().chaining_value())
        {
            return Err(store_conflict("session_stream_state_invalid"));
        }
        sql_u64(s.end)?;
    }
    if state.reservations.iter().collect::<BTreeSet<_>>().len() != state.reservations.len() {
        return Err(store_conflict("session_cut_reservation_duplicate"));
    }
    Ok(())
}

fn validate_successor(
    new: &SessionConfirmedState,
    old: &SessionConfirmedState,
) -> rusqlite::Result<()> {
    if new.last_seq < old.last_seq || new.streams.len() < old.streams.len() {
        return Err(store_conflict("confirmed_state_regressed"));
    }
    for (a, b) in old.streams.iter().zip(&new.streams) {
        if a.label != b.label
            || b.floor < a.floor
            || b.end < a.end
            || (a.floor == b.floor
                && (a.sha_chaining != b.sha_chaining || a.sha_tail != b.sha_tail))
        {
            return Err(store_conflict("confirmed_state_regressed"));
        }
    }
    Ok(())
}

pub(crate) fn save_released_cut(
    conn: &rusqlite::Connection,
    id: [u8; 16],
    outcome: ReleasedCutOutcome,
) -> rusqlite::Result<()> {
    let changed = conn.execute("INSERT INTO session_released_cuts(cut_id,outcome) VALUES(?1,?2) ON CONFLICT(cut_id) DO UPDATE SET outcome=excluded.outcome WHERE outcome=excluded.outcome",params![id,outcome.as_str()])?;
    if changed != 1 {
        return Err(store_conflict("cut_release_outcome_conflict"));
    }
    Ok(())
}

#[derive(serde::Serialize)]
pub(crate) struct LocalWalPrefix {
    pub(crate) stream: String,
    pub(crate) from: u64,
    pub(crate) through: u64,
}

pub(crate) fn write_confirmed_state(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    state: &SessionConfirmedState,
) -> rusqlite::Result<Vec<LocalWalPrefix>> {
    write_confirmed_state_inner(conn, session, state, false)
}

fn write_confirmed_state_inner(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    state: &SessionConfirmedState,
    preserve_floors: bool,
) -> rusqlite::Result<Vec<LocalWalPrefix>> {
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    let HistoryTables {
        offsets, floors, ..
    } = history;
    validate_state(state)?;
    let old = confirmed_state(conn, session)?;
    if !container_replacement::finished_cloud_copy(conn, session)? {
        if let Some(old) = &old {
            validate_successor(state, old)?;
        }
        // The writer needs the signed state to continue the head, not to
        // change the local floors against which read-back will compare it.
        save_confirmed_state(conn, session, state)?;
        return Ok(Vec::new());
    }
    if let Some(old) = &old {
        validate_successor(state, old)?;
        for id in old
            .reservations
            .iter()
            .filter(|id| !state.reservations.contains(id))
        {
            if let Some(mut row) = cut_load(conn, *id)? {
                save_released_cut(
                    conn,
                    *id,
                    if row.state == CutState::Published {
                        ReleasedCutOutcome::Published
                    } else {
                        ReleasedCutOutcome::Aborted
                    },
                )?;
                if row.state == CutState::Pending {
                    row.state = CutState::Aborted;
                    row.fenced = false;
                    cut_save(conn, &row)?;
                }
            }
        }
    }
    let mut retained = Vec::new();
    for s in &state.streams {
        let local_only = super::hub_cuts::floor_is_local_only(conn, session, &s.label)?;
        let local_floor = floor_state(conn, session, &s.label)?.map_or(0, |state| state.0);
        let lost = super::hub_cuts::lost::lost_through(conn, session, &s.label)?;
        // This computer is back in the account that has the older part, and the
        // caller has compared the histories: the part is readable from the
        // cloud again.
        let found = local_only && lost == Some(local_floor);
        if found && reopen_at_module_trim(conn, session, &s.label, s.floor)? {
            super::hub_cuts::lost::forget(conn, session, &s.label)?;
            conn.execute(&format!("UPDATE {target} SET end_offset=MAX(end_offset,?3) WHERE {generation}session_ref=?1 AND stream=?2", target = offsets.write()?.table, generation = offsets.write()?.filter(offsets.write()?.table)),params![session,s.label,sql_u64(s.end)?])?;
            request_floor(conn, session, &s.label, s.floor)?;
            continue;
        }
        let keep_local = (local_only || preserve_floors) && local_floor > s.floor && !found;
        let mut keep_prefix = false;
        if !keep_local {
            let requested: Option<u64> = conn
                .query_row(
                    "SELECT requested_floor FROM session_trim_requests WHERE session_ref=?1 AND stream=?2",
                    params![session, s.label],
                    |row| get_unsigned(row, 0),
                )
                .optional()?;
            // A fold can continue an existing cloud copy whose signed start
            // is later than the local read start. Retain the local bytes until
            // a module here actually asks to trim them.
            let familiar = confirmed_split_start(old.as_ref(), &s.label, local_floor, Some(s));
            let previously_split = confirmed_split_start(old.as_ref(), &s.label, local_floor, None);
            keep_prefix = s.floor > local_floor
                && requested.is_none_or(|floor| floor < s.floor)
                && (familiar.is_some()
                    || (previously_split.is_some()
                        && has_local_wal_prefix(
                            conn,
                            &history,
                            session,
                            &s.label,
                            local_floor,
                            s.floor,
                        )?));
            if keep_prefix {
                retained.push(LocalWalPrefix {
                    stream: s.label.clone(),
                    from: local_floor,
                    through: s.floor,
                });
            } else {
                // The first cloud copy in another account starts where the lost part ends.
                if lost.is_some_and(|lost| lost != s.floor) {
                    super::hub_cuts::lost::forget(conn, session, &s.label)?;
                }
                conn.execute(&format!("INSERT INTO {insertion} ON CONFLICT({key}) DO UPDATE SET floor=excluded.floor,sha_chaining=excluded.sha_chaining,sha_tail=excluded.sha_tail", insertion = floors.write()?.insert("session_ref,stream,floor,sha_chaining,sha_tail", "?1,?2,?3,?4,?5"), key = floors.write()?.key("stream")), params![session,s.label,sql_u64(s.floor)?,s.sha_chaining,s.sha_tail])?;
                if s.floor > local_floor && requested.is_some_and(|requested| requested >= s.floor)
                {
                    record_module_trim(conn, session, &s.label)?;
                }
            }
            if local_only {
                conn.execute(
                    "DELETE FROM session_local_only_floors WHERE session_ref=?1 AND stream=?2",
                    params![session, s.label],
                )?;
            }
        }
        conn.execute(&format!("INSERT INTO {insertion} ON CONFLICT({key}) DO UPDATE SET end_offset=MAX(end_offset,excluded.end_offset)", insertion = offsets.write()?.insert("session_ref,stream,end_offset", "?1,?2,?3"), key = offsets.write()?.key("stream")),params![session,s.label,sql_u64(s.end)?])?;
        if !keep_prefix {
            request_floor(conn, session, &s.label, s.floor)?;
        }
    }
    container_removal::forget(conn, session)?;
    save_confirmed_state(conn, session, state)?;
    Ok(retained)
}

fn save_confirmed_state(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    state: &SessionConfirmedState,
) -> rusqlite::Result<()> {
    let bytes = serde_json::to_vec(state).map_err(|e| index_error(&e.to_string()))?;
    conn.execute("INSERT INTO session_confirmed_state(session_ref,data) VALUES(?1,?2) ON CONFLICT(session_ref) DO UPDATE SET data=excluded.data",params![session,bytes])?;
    Ok(())
}

fn has_local_wal_prefix(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session: [u8; 16],
    stream: &str,
    from: u64,
    through: u64,
) -> rusqlite::Result<bool> {
    conn.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM {index} JOIN {records} w USING(session_ref,seq)
         WHERE i.session_ref=?1 AND i.stream=?2 AND i.end_offset>?3 AND i.end_offset<=?4)",
            index = history.index.indexed(" i"),
            records = history.records,
        ),
        params![session, stream, sql_u64(from)?, sql_u64(through)?],
        |row| row.get(0),
    )
}

/// A takeover keeps the payload the adopted floors would hide, outside live
/// history and in the same transaction. The lost-prefix row records the
/// resulting live gap, not evidence that these bytes were lost to pruning.
fn adopt_confirmed_state(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    state: &SessionConfirmedState,
    preserve_floors: bool,
) -> rusqlite::Result<u64> {
    // Read this first: the trim requests are raised to the cloud's floors.
    let mut below = container_replacement::held_below(conn, session, state, false)?;
    let kept = write_confirmed_state_inner(conn, session, state, preserve_floors)?;
    below.retain(|(stream, ..)| !kept.iter().any(|prefix| prefix.stream == *stream));
    hub_cuts::held::hold_unexplained(conn, session, &below)?;
    let mut held = 0;
    for (stream, _, floor, bytes) in below {
        hub_cuts::lost::record_adopted_floor(conn, session, &stream, floor)?;
        held += bytes;
    }
    Ok(held)
}

/// Local trim protection for trim admission, compaction and local pruning.
/// Hub reservations outlive the upload and never go into a cloud commit.
pub(crate) fn reserving_cuts(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<BTreeSet<[u8; 16]>> {
    let mut ids = cloud_commit_reservations(conn, session)?;
    ids.extend(super::hub_cuts::local_hub_reservations(conn, session)?);
    Ok(ids)
}

/// Reservations the cloud fold signer may publish: pending cloud cuts and
/// confirmed reservations, minus releases. A hub cut protects only local data.
pub(crate) fn cloud_commit_reservations(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<BTreeSet<[u8; 16]>> {
    let mut ids: BTreeSet<_> = confirmed_state(conn, session)?
        .map(|v| v.reservations.into_iter().collect())
        .unwrap_or_default();
    let mut q = conn.prepare("SELECT c.data FROM session_cuts c JOIN session_cut_containers i ON c.cut_id=i.cut_id WHERE i.session_ref=?1 AND c.route='cloud'")?;
    for bytes in q.query_map(params![session], |r| r.get::<_, Vec<u8>>(0))? {
        let row: CutRow =
            serde_json::from_slice(&bytes?).map_err(|e| index_error(&e.to_string()))?;
        if row.state == CutState::Pending {
            ids.insert(row.cut_id);
        }
    }
    let mut released = conn.prepare("SELECT cut_id FROM session_released_cuts")?;
    for id in released.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        ids.remove(&fixed_bytes::<16>(id?, "bad released cut id")?);
    }
    for id in super::hub_cuts::local_hub_reservations(conn, session)? {
        ids.remove(&id);
    }
    Ok(ids)
}

pub(crate) fn check_stream_capacity(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<()> {
    let offsets = history.offsets;
    if let Some(state) = confirmed_state(conn, session)? {
        let mut labels: BTreeSet<String> = state.streams.into_iter().map(|v| v.label).collect();
        let mut q = conn.prepare(&format!(
            "SELECT stream FROM {offsets} WHERE session_ref=?1"
        ))?;
        labels.extend(
            q.query_map(params![session], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?,
        );
        if !labels.contains(stream) && labels.len() >= SESSION_STREAM_SLOTS {
            return Err(store_conflict("stream_table_full"));
        }
    }
    Ok(())
}

fn active_unfenced(conn: &rusqlite::Connection, session: [u8; 16]) -> rusqlite::Result<()> {
    if let Some((_, handed_off)) = cut_fence(conn, session)? {
        return Err(store_conflict(if handed_off {
            "container_handed_off"
        } else {
            "cut_pending_handoff"
        }));
    }
    let state: Option<String> = conn
        .query_row(
            "SELECT state FROM lease_state WHERE session_ref=?1",
            params![session],
            |r| r.get(0),
        )
        .optional()?;
    if state.as_deref() != Some("active") {
        return Err(store_conflict("lease_not_active"));
    }
    Ok(())
}

fn trim_status(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<SessionTrimStatus> {
    Ok(trim_status_with_read_floor(conn, session, stream)?.0)
}

fn trim_status_with_read_floor(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<(SessionTrimStatus, u64)> {
    let (committed, local) = committed_and_read_floor(conn, session, stream)?;
    let committed_floor = if container_replacement::finished_cloud_copy(conn, session)? {
        committed.unwrap_or(0)
    } else {
        0
    };
    let requested: Option<i64> = conn
        .query_row(
            "SELECT requested_floor FROM session_trim_requests WHERE session_ref=?1 AND stream=?2",
            params![session, stream],
            |r| r.get(0),
        )
        .optional()?;
    Ok((
        SessionTrimStatus {
            committed_floor,
            requested_floor: requested.map_or(committed_floor, |v| v as u64),
        },
        local.unwrap_or(0),
    ))
}

pub(crate) fn request_floor(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    floor: u64,
) -> rusqlite::Result<()> {
    conn.execute("INSERT INTO session_trim_requests(session_ref,stream,requested_floor) VALUES(?1,?2,?3) ON CONFLICT(session_ref,stream) DO UPDATE SET requested_floor=MAX(requested_floor,excluded.requested_floor)",params![session,stream,sql_u64(floor)?])?;
    Ok(())
}

fn checkpoint_end(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    floor: u64,
) -> rusqlite::Result<u64> {
    conn.query_row("SELECT end_offset FROM session_checkpoints WHERE session_ref=?1 AND stream=?2 AND start_offset=?3",params![session,stream,sql_u64(floor)?],|r| r.get::<_,i64>(0)).optional()?.map(|v| v as u64).ok_or_else(|| store_conflict("trim_checkpoint_unknown"))
}

fn check_trim(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    floor: u64,
) -> rusqlite::Result<(u64, SessionConfirmedState)> {
    let end = checkpoint_end(conn, session, stream, floor)?;
    // A handed-off source must stop, not retry a stale cut reservation that
    // only the receiving holder can remove from its next signed commit.
    if cut_fence(conn, session)?.is_some_and(|(_, handed_off)| handed_off) {
        return Err(store_conflict("container_handed_off"));
    }
    if !reserving_cuts(conn, session)?.is_empty() {
        return Err(store_conflict("trim_cut_reserved"));
    }
    active_unfenced(conn, session)?;
    if !container_replacement::finished_cloud_copy(conn, session)? {
        return Err(store_conflict("trim_checkpoint_uncovered"));
    }
    let mirror =
        confirmed_state(conn, session)?.ok_or_else(|| store_conflict("trim_unavailable_legacy"))?;
    if !mirror.streams.iter().any(|s| s.label == stream) {
        return Err(store_conflict("trim_unavailable_legacy"));
    }
    if end > covered_offset(conn, session, stream, mirror.last_seq)?.unwrap_or(0) {
        return Err(store_conflict("trim_checkpoint_uncovered"));
    }
    Ok((end, mirror))
}

fn trim_local_prefix(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
    floor: u64,
) -> rusqlite::Result<()> {
    if !container_replacement::finished_cloud_copy(conn, session)? {
        return Err(store_conflict("trim_checkpoint_uncovered"));
    }
    let history = resolve_history(conn, HistoryScope::Live(session))?;
    let HistoryTables {
        floors,
        index,
        records,
        ..
    } = history;
    let (_, chaining, tail) = indexed_state_in(conn, &history, session, stream, floor)?
        .ok_or_else(|| store_conflict("trim_checkpoint_unknown"))?;
    let floor = sql_u64(floor)?;
    let floors = floors.write()?;
    conn.execute(
        &format!(
            "INSERT INTO {values} ON CONFLICT({key}) DO UPDATE
         SET floor=excluded.floor,sha_chaining=excluded.sha_chaining,sha_tail=excluded.sha_tail",
            values = floors.insert(
                "session_ref,stream,floor,sha_chaining,sha_tail",
                "?1,?2,?3,?4,?5"
            ),
            key = floors.key("stream"),
        ),
        params![session, stream, floor, chaining, tail],
    )?;
    record_module_trim(conn, session, stream)?;
    conn.execute(
        "DELETE FROM session_local_only_floors WHERE session_ref=?1 AND stream=?2",
        params![session, stream],
    )?;
    // The cloud already starts after this range. Deleting it here does not
    // send another trim or delete any records past the module's checkpoint.
    let wal = records.write()?;
    conn.execute(
        &format!(
            "DELETE FROM {target} WHERE {generation}session_ref=?1 AND seq IN (
            SELECT seq FROM {index} WHERE session_ref=?1 AND stream=?2 AND end_offset<=?3)",
            target = wal.table,
            generation = wal.filter(wal.table),
        ),
        params![session, stream, floor],
    )?;
    let index = index.write()?;
    conn.execute(
        &format!(
        "DELETE FROM {target} WHERE {generation}session_ref=?1 AND stream=?2 AND end_offset<=?3",
        target = index.table, generation = index.filter(index.table),
    ),
        params![session, stream, floor],
    )?;
    Ok(())
}

pub(crate) fn has_compaction_plan(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<bool> {
    Ok(load_plan(conn, session)?.is_some_and(|p| p.kind == WriterFoldKind::Compaction))
}

fn load_plan(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<Option<WriterFoldPlan>> {
    let bytes: Option<Vec<u8>> = conn
        .query_row(
            "SELECT pending_fold FROM writer_fold_state WHERE session_ref=?1",
            params![session],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    bytes
        .map(|bytes| {
            let StoredWriterFold::Plan(plan) =
                serde_json::from_slice(&bytes).map_err(|e| index_error(&e.to_string()))?;
            Ok(plan)
        })
        .transpose()
}

pub(crate) fn cancel_unplanned_floors(
    conn: &rusqlite::Connection,
    items: &[engram_core::cut::CutItem],
) -> rusqlite::Result<Vec<CancelledSessionFloor>> {
    let mut cancelled = Vec::new();
    for session in items.iter().map(|v| v.session_ref).collect::<BTreeSet<_>>() {
        let mut q = conn.prepare("SELECT stream,requested_floor FROM session_trim_requests WHERE session_ref=?1 ORDER BY stream")?;
        let requests = q
            .query_map(params![session], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (stream, requested_floor) in requests {
            let committed_floor = committed_floor(conn, session, &stream)?.unwrap_or(0);
            // Sealing a cut can cancel a trim that the cloud has not confirmed,
            // but a discard has already hidden the prefix from local readers.
            let keep = discard::cloud_target(conn, session, &stream)?
                .unwrap_or(0)
                .max(committed_floor);
            if requested_floor > keep {
                cancelled.push(CancelledSessionFloor {
                    session_ref: session,
                    stream: stream.clone(),
                    requested_floor,
                    committed_floor,
                });
                conn.execute("UPDATE session_trim_requests SET requested_floor=?3 WHERE session_ref=?1 AND stream=?2",params![session,stream,sql_u64(keep)?])?;
            }
        }
    }
    Ok(cancelled)
}

pub(crate) fn validate_plan(plan: &WriterFoldPlan) -> Result<(), EngramStoreError> {
    if plan.confirmed_state.is_some() || plan.kind == WriterFoldKind::Compaction {
        plane(plan.plane_version)?;
    }
    if let Some(state) = &plan.confirmed_state {
        validate_state(state)?;
        if state.last_seq < plan.last_seq {
            return Err(store_conflict("fold_coverage_mismatch").into());
        }
    }
    if plan.kind == WriterFoldKind::Compaction
        && (plan.confirmed_state.is_none() || plan.covered_through != plan.last_seq)
    {
        return Err(store_conflict("invalid_compaction_plan").into());
    }
    if plan.retention_floor == 0
        || plan.last_seq >= i64::MAX as u64
        || plan.retention_floor > plan.last_seq + 1
        || plan.covered_through > plan.last_seq
        || plan.next_compaction_seq == Some(0)
    {
        return Err(store_conflict("invalid_fold_range").into());
    }
    Ok(())
}

pub(crate) fn check_plan_mirror(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    plan: &WriterFoldPlan,
) -> rusqlite::Result<()> {
    if let Some(old) = confirmed_state(conn, session)? {
        let new = plan
            .confirmed_state
            .as_ref()
            .ok_or_else(|| store_conflict("confirmed_state_missing"))?;
        validate_successor(new, &old)?;
    }
    Ok(())
}

fn recheck_compaction(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    plan: &WriterFoldPlan,
) -> rusqlite::Result<()> {
    if !reserving_cuts(conn, session)?.is_empty() {
        return Err(store_conflict("trim_cut_reserved"));
    }
    active_unfenced(conn, session)?;
    check_plan_mirror(conn, session, plan)?;
    let old =
        confirmed_state(conn, session)?.ok_or_else(|| store_conflict("trim_unavailable_legacy"))?;
    let new = plan
        .confirmed_state
        .as_ref()
        .ok_or_else(|| store_conflict("confirmed_state_missing"))?;
    if new.last_seq != old.last_seq
        || new.streams.len() != old.streams.len()
        || !new.reservations.is_empty()
    {
        return Err(store_conflict("compaction_changes_coverage"));
    }
    for (before, after) in old.streams.iter().zip(&new.streams) {
        if before.end != after.end {
            return Err(store_conflict("compaction_changes_coverage"));
        }
        if after.floor > before.floor {
            let discard = discard::cloud_target(conn, session, &after.label)? == Some(after.floor);
            let end = if discard {
                after.floor
            } else {
                check_trim(conn, session, &after.label, after.floor)?.0
            };
            if after.floor > trim_status(conn, session, &after.label)?.requested_floor {
                return Err(store_conflict("trim_floor_not_requested"));
            }
            // A checkpoint covered only by tails is not yet part of the signed
            // folded stream. An ordinary fold must authenticate its end first.
            if end > before.end {
                return Err(store_conflict("trim_checkpoint_unfolded"));
            }
            let (_, chaining, tail) = indexed_state(conn, session, &after.label, after.floor)?
                .ok_or_else(|| store_conflict("checkpoint_unindexed"))?;
            if chaining.as_slice() != after.sha_chaining || tail != after.sha_tail {
                return Err(store_conflict("trim_midstate_mismatch"));
            }
        }
    }
    Ok(())
}

fn settled_prune_floor(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    settled_token_seq: u64,
) -> rusqlite::Result<Option<u64>> {
    let (completed, retention_floor) = conn
        .query_row("SELECT completed_token_seq,retention_floor FROM writer_fold_watermarks WHERE session_ref=?1",params![session],|r| Ok((get_unsigned(r,0)?, get_unsigned(r,1)?)))
        .optional()?
        .ok_or_else(|| store_conflict("prune_head_unsettled"))?;
    if settled_token_seq < completed {
        return Err(store_conflict("prune_head_unsettled"));
    }
    let attested = conn
        .query_row(
            "SELECT token_seq FROM session_roots WHERE session_ref=?1",
            params![session],
            |r| get_unsigned::<u64>(r, 0),
        )
        .optional()?;
    Ok(attested
        .filter(|seq| *seq >= completed)
        .map(|_| retention_floor))
}

pub(crate) fn compaction_watermarks(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    plan: &WriterFoldPlan,
) -> rusqlite::Result<(u64, u64)> {
    let Some((covered, previous_floor)) = conn
        .query_row(
            "SELECT covered_through,retention_floor FROM writer_fold_watermarks WHERE session_ref=?1",
            params![session], |r| Ok((get_unsigned::<u64>(r, 0)?, get_unsigned::<u64>(r, 1)?)),
        ).optional()?
    else {
        return Ok((plan.covered_through, plan.retention_floor));
    };
    // Keep the WAL records that can recreate the most recent cloud data slab.
    // Move past them only when the confirmed plan drops that entire slab.
    let released_open = plan.retention_floor == plan.last_seq + 1
        && plan.dropped_entries.iter().any(|entry| {
            entry.summary.as_ref().is_some_and(|summary| {
                summary.first_seq == previous_floor && summary.last_seq == plan.last_seq
            })
        });
    Ok((
        covered,
        if released_open {
            plan.retention_floor
        } else {
            previous_floor
        },
    ))
}

#[cfg(test)]
thread_local! { static COMPACTION_PLAN_INTERLEAVE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None); }
#[cfg(test)]
thread_local! { static COMPACTION_CHECKED_INTERLEAVE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None); }

#[derive(PartialEq, Eq)]
enum LeaseWrite {
    Ordinary,
    ForcedAcquisition,
    IdleRelease,
}

impl EngramStore {
    pub fn session_has_confirmed_split_start(
        &self,
        session: [u8; 16],
        local_floor: u64,
        signed: &SessionStream,
    ) -> Result<bool, EngramStoreError> {
        Ok(confirmed_split_start(
            self.session_confirmed_state(session)?.as_ref(),
            &signed.label,
            local_floor,
            Some(signed),
        )
        .is_some())
    }

    pub fn clear_session_authority_v3(&self, session: [u8; 16]) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| clear_session_authority_v3_rows(conn, Some(session)))
    }

    /// Replace only the lease snapshot the driver loaded. Renewal does not hold
    /// the upload lane, so a concurrent release or publication must win over a
    /// stale network reply. The acknowledgement cursor is owned separately.
    pub fn compare_lease_state(
        &self,
        expected: &LeaseRow,
        row: &LeaseRow,
    ) -> Result<bool, EngramStoreError> {
        self.compare_lease_state_inner(expected, row, LeaseWrite::Ordinary)
    }

    /// The lease driver uses this for an operator's forced take or retry of
    /// a parked lease. The intent and the fact that it is forced commit together.
    pub fn compare_forced_lease_acquisition(
        &self,
        expected: &LeaseRow,
        row: &LeaseRow,
    ) -> Result<bool, EngramStoreError> {
        self.compare_lease_state_inner(expected, row, LeaseWrite::ForcedAcquisition)
    }

    /// Write an idle release (Active to Handoff, then to Inactive at the same
    /// term) without deleting the session's verified-head receipt: the stored
    /// record of the exact cloud head this computer last verified or wrote.
    /// That receipt lets the next acquire skip downloading the whole history
    /// when the cloud head is unchanged. Other transitions into Handoff or
    /// Inactive still delete it. The guard row that marks this write exists only
    /// inside this transaction.
    pub fn compare_idle_lease_release(
        &self,
        expected: &LeaseRow,
        row: &LeaseRow,
    ) -> Result<bool, EngramStoreError> {
        if expected.session_ref != row.session_ref
            || expected.classification_term.is_none()
            || expected.classification_term != row.classification_term
            || !matches!(
                (expected.state, row.state),
                (LeaseState::Active, LeaseState::Handoff)
                    | (
                        LeaseState::Handoff | LeaseState::Ambiguous,
                        LeaseState::Inactive
                    )
            )
        {
            return Err(EngramStoreError::InvalidData(
                "invalid idle lease release transition".into(),
            ));
        }
        self.compare_lease_state_inner(expected, row, LeaseWrite::IdleRelease)
    }

    fn compare_lease_state_inner(
        &self,
        expected: &LeaseRow,
        row: &LeaseRow,
        write: LeaseWrite,
    ) -> Result<bool, EngramStoreError> {
        // A lost reply can move a forced take between the two acquisition
        // states. Neither reconciliation nor renewal starts a new takeover.
        self.with_session_change(Some(row.session_ref), |conn| {
            if write == LeaseWrite::IdleRelease {
                conn.execute(
                    "INSERT INTO session_idle_release_guard(session_ref) VALUES(?1)",
                    params![row.session_ref],
                )?;
            }
            let changed = conn.execute(
                "UPDATE lease_state SET state=?2, classification_term=?3,
                 classification_token_hash=?4, classification_cloud_durable=?5,
                 last_token_hash=?6, acquire_id=?7, pub_ok=?8,
                  renewal_deadline_unix_ms=?9, updated_at=unixepoch(),
                  forced=CASE WHEN ?2 NOT IN ('takeover_verify','acquire_ambiguous') THEN 0
                              WHEN ?17 THEN 1
                              WHEN state IN ('takeover_verify','acquire_ambiguous') THEN forced
                              ELSE 0 END
                 WHERE session_ref=?1 AND state=?10 AND classification_term IS ?11
                 AND classification_token_hash IS ?12 AND pub_ok=?13
                 AND acquire_id IS ?14 AND renewal_deadline_unix_ms IS ?15
                 AND last_token_hash IS ?16",
                params![
                    row.session_ref,
                    row.state.as_str(),
                    row.classification_term.map(sql_u64).transpose()?,
                    row.classification_token_hash,
                    row.classification_cloud_durable.map(i64::from),
                    row.last_token_hash,
                    row.acquire_id,
                    row.pub_ok.as_str(),
                    row.renewal_deadline_unix_ms.map(sql_u64).transpose()?,
                    expected.state.as_str(),
                    expected.classification_term.map(sql_u64).transpose()?,
                    expected.classification_token_hash,
                    expected.pub_ok.as_str(),
                    expected.acquire_id,
                    expected.renewal_deadline_unix_ms.map(sql_u64).transpose()?,
                    expected.last_token_hash,
                    write == LeaseWrite::ForcedAcquisition,
                ],
            )?;
            if write == LeaseWrite::IdleRelease {
                conn.execute(
                    "DELETE FROM session_idle_release_guard WHERE session_ref=?1",
                    params![row.session_ref],
                )?;
            }
            Ok(changed == 1)
        })
    }

    pub fn session_confirmed_state(
        &self,
        session: [u8; 16],
    ) -> Result<Option<SessionConfirmedState>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| confirmed_state(conn, session))
            .map_err(Into::into)
    }

    /// Whether `state` can be a later head of the container whose head was
    /// confirmed here last. Floors and ends never go down in one container.
    pub fn continues_confirmed_state(
        &self,
        session: [u8; 16],
        state: Option<&SessionConfirmedState>,
    ) -> Result<bool, EngramStoreError> {
        Ok(match (self.session_confirmed_state(session)?, state) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(old), Some(new)) => validate_successor(new, &old).is_ok(),
        })
    }

    /// The streams of a session, each with the end that `arrived_end` finds.
    pub fn session_stream_arrived_ends(
        &self,
        session: [u8; 16],
    ) -> Result<std::collections::BTreeMap<String, u64>, EngramStoreError> {
        self.with_visible_hub_history(session, |conn| {
            let HistoryTables { offsets, .. } = resolve_history(conn, HistoryScope::Live(session))?;
            let streams = conn
                .prepare(&format!(
                    "SELECT stream FROM {offsets} WHERE session_ref=?1"
                ))?
                .query_map([session], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            streams
                .into_iter()
                .map(|stream| arrived_end(conn, session, &stream).map(|end| (stream, end)))
                .collect()
        })
    }

    /// Prepare the import of a verified cloud history that has records which are
    /// missing here, before the lease is activated. `state` has the signed floors
    /// of the head, or is None if it lists none, and `ends` the end of every
    /// stream together with the records that no fold has covered. Checkpoints are
    /// deliberately not imported.
    pub fn begin_takeover_import(
        &self,
        session: [u8; 16],
        state: Option<&SessionConfirmedState>,
        ends: &std::collections::BTreeMap<String, u64>,
    ) -> Result<TakeoverImport, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            let lease: Option<String> = conn.query_row("SELECT state FROM lease_state WHERE session_ref=?1",params![session],|r|r.get(0)).optional()?;
            if lease.as_deref()!=Some("takeover_verify") { return Err(store_conflict("lease_not_takeover_verify")); }
            // Read the durable ends first: adopting the state raises them.
            let reopened=forget_outrun_discards(conn,session,state,ends)?;
            let Some(state)=state else {
                hub_cuts::lost::reopen_from_start(conn,session)?;
                return Ok(TakeoverImport{held_bytes:0,reopened});
            };
            let held_bytes=adopt_confirmed_state(conn,session,state,false)?;
            conn.execute("INSERT INTO writer_fold_state(session_ref,compaction_cursor) VALUES(?1,?2) ON CONFLICT(session_ref) DO UPDATE SET compaction_cursor=excluded.compaction_cursor",params![session,if state.streams.iter().any(|s|s.floor>0) {Some(1i64)} else {None}])?;
            Ok(TakeoverImport{held_bytes,reopened})
        })
    }

    /// The module's takeover verifier activates the rechecked lease and
    /// retires its accepted import marker together, but never retires the
    /// marker for a forced acquisition. When the local history already holds
    /// everything in the cloud copy and more (checked record by record before
    /// this call), activation records the cloud's position as already
    /// uploaded and imports no records; only the local suffix past it is
    /// uploaded afterwards.
    pub fn finish_verified_takeover(
        &self,
        session: [u8; 16],
        term: u64,
        state: Option<&SessionConfirmedState>,
        last_seq: Option<u64>,
        publication: LeasePubOk,
    ) -> Result<(), EngramStoreError> {
        self.finish_verified_takeover_with_history(
            session,
            term,
            state,
            last_seq,
            publication,
            None,
        )
        .map(|_| ())
    }

    pub fn finish_verified_takeover_with_history(
        &self,
        session: [u8; 16],
        term: u64,
        state: Option<&SessionConfirmedState>,
        last_seq: Option<u64>,
        publication: LeasePubOk,
        history: Option<TakeoverHistory<'_>>,
    ) -> Result<bool, EngramStoreError> {
        self.finish_verified_takeover_with_tail(
            session,
            term,
            state,
            last_seq,
            publication,
            history,
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_verified_takeover_with_tail(
        &self,
        session: [u8; 16],
        term: u64,
        state: Option<&SessionConfirmedState>,
        last_seq: Option<u64>,
        publication: LeasePubOk,
        history: Option<TakeoverHistory<'_>>,
        tail_records: &[(u64, Vec<u8>)],
    ) -> Result<bool, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            hub_cuts::check_hub_writer(conn, session)?;
            if let Some(TakeoverHistory::Exact(receipt)) = history {
                // Trim or import can invalidate the proof while cloud checks
                // are in flight. Recheck when opening the lease to writes.
                let still_exact = (|| -> rusqlite::Result<bool> {
                    Ok(session_verified_head::eligible(conn, session)?
                        && session_verified_head::read(conn, session)?.as_ref() == Some(receipt)
                        && session_verified_head::matches_head_and_index(conn, session, receipt)?)
                })().unwrap_or(false);
                if !still_exact { return Ok(false); }
            }
            let replayed = if let Some(TakeoverHistory::Replayed(receipt)) = history {
                session_verified_head::eligible(conn, session).unwrap_or(false).then_some(receipt)
            } else { None };
            if let Some(state) = state {
                adopt_confirmed_state(conn, session, state, true)?;
                conn.execute(
                    "INSERT INTO writer_fold_state(session_ref,compaction_cursor) VALUES(?1,?2)
                     ON CONFLICT(session_ref) DO UPDATE SET compaction_cursor=excluded.compaction_cursor",
                    params![session, state.streams.iter().any(|s| s.floor > 0).then_some(1i64)],
                )?;
            }
            if state.is_none() && last_seq.is_some() {
                hub_cuts::lost::reopen_from_start(conn, session)?;
            }
            if let Some(last_seq) = last_seq {
                conn.execute(
                    "INSERT INTO writer_upload_watermarks(session_ref,uploaded_through) VALUES(?1,?2)
                     ON CONFLICT(session_ref) DO UPDATE SET uploaded_through=MAX(uploaded_through,excluded.uploaded_through)",
                    params![session, sql_u64(last_seq)?],
                )?;
            }
            conn.execute(
                "DELETE FROM session_accepted_hub_imports WHERE session_ref=?1 AND EXISTS (
                   SELECT 1 FROM lease_state WHERE session_ref=?1 AND forced=0
                     AND state='takeover_verify' AND acquire_id IS NULL AND classification_term=?2
                 )",
                params![session, sql_u64(term)?],
            )?;
            let changed = conn.execute(
                "UPDATE lease_state SET state='active',pub_ok=?3,loss_cause=NULL,forced=0
                 WHERE session_ref=?1 AND state='takeover_verify' AND acquire_id IS NULL AND classification_term=?2",
                params![session, sql_u64(term)?, publication.as_str()],
            )?;
            if changed != 1 {
                return Err(store_conflict("takeover_lease_changed"));
            }
            // An exact rebind can reopen the lease without resolving the
            // restore's deferred comparison, which still names this head.
            let deferred_restore = if let Some(TakeoverHistory::Exact(receipt)) = history {
                container_replacement::archive_restore::waiting_on(conn, session, receipt.token_id)?
            } else {
                false
            };
            if !deferred_restore {
                container_replacement::archive_restore::consume(conn, session)?;
            }
            if let Some(history) = replayed {
                session_verified_head::install(conn, session, history)?;
            }
            Self::import_verified_tail_records(conn, session, last_seq.unwrap_or(0), tail_records)?;
            Ok(true)
        })
    }

    pub(crate) fn import_verified_tail_records(
        conn: &rusqlite::Connection,
        session: [u8; 16],
        mut previous: u64,
        records: &[(u64, Vec<u8>)],
    ) -> rusqlite::Result<()> {
        let Some((tail_last, _)) = records.last() else {
            return Ok(());
        };
        for (seq, bytes) in records {
            if *seq <= previous {
                return Err(store_conflict("tail record does not extend the saved head"));
            }
            let frame = engram_core::session_index::parse_record_frame(bytes)
                .map_err(|error| index_error(&error.to_string()))?;
            let history = resolve_history(conn, HistoryScope::Live(session))?;
            if frame.offset < floor_state(conn, session, frame.stream)?.map_or(0, |row| row.0) {
                return Err(store_conflict("tail overlaps a newly advanced local floor"));
            }
            if session_record_running_state(conn, &history, session, *seq, &frame)?.is_none() {
                return Err(store_conflict("tail record does not extend the local log"));
            }
            Self::import_session_record_on(conn, session, *seq, bytes)?;
            previous = *seq;
        }
        session_journal::advance_durable_watermark(conn, session, *tail_last)
    }

    /// A pruned payload may still be compared by original seq, frame boundaries,
    /// and the running SHA state after that record.
    pub fn session_record_index_matches(
        &self,
        session: [u8; 16],
        seq: u64,
        stream: &str,
        start: u64,
        state: &RunningSha256,
    ) -> Result<bool, EngramStoreError> {
        self.with_visible_hub_history(session, |conn| {
            let HistoryTables { index, .. } = resolve_history(conn, HistoryScope::Live(session))?;
            conn.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {index} WHERE session_ref=?1 AND seq=?2
                  AND stream=?3 AND start_offset=?4 AND end_offset=?5 AND sha_chaining=?6 AND sha_tail=?7)"),
                params![session, sql_u64(seq)?, stream, sql_u64(start)?, sql_u64(state.len())?, state.chaining_value(), state.tail()],
                |row| row.get(0),
            )
        })
    }

    /// Page held records using the WAL's sequence key, not the size of a gap.
    pub fn session_wal_page(
        &self,
        session: [u8; 16],
        first: u64,
        limit: u32,
    ) -> Result<Vec<(u64, Vec<u8>)>, EngramStoreError> {
        self.with_visible_hub_history(session, |conn| {
            let HistoryTables { records, .. } = resolve_history(conn, HistoryScope::Live(session))?;
            let mut q = conn.prepare(
                &format!("SELECT seq,bytes FROM {records} WHERE session_ref=?1 AND seq>=?2 ORDER BY seq LIMIT ?3"),
            )?;
            let rows = q.query_map(params![session,sql_u64(first)?,limit.min(256)], |row| {
                Ok((get_unsigned(row, 0)?, row.get(1)?))
            })?;
            rows.collect()
        })
    }

    /// Import a visited cloud record at its original sequence, including gaps.
    /// Held bytes must agree. The index and durable stream end commit with it.
    pub fn import_session_record(
        &self,
        session: [u8; 16],
        seq: u64,
        bytes: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            Self::import_session_record_on(conn, session, seq, bytes)
        })
    }

    fn import_session_record_on(
        conn: &rusqlite::Connection,
        session: [u8; 16],
        seq: u64,
        bytes: &[u8],
    ) -> rusqlite::Result<()> {
        let frame = engram_core::session_index::parse_record_frame(bytes)
            .map_err(|error| index_error(&error.to_string()))?;
        let history = resolve_history(conn, HistoryScope::Live(session))?;
        let HistoryTables {
            index,
            records,
            offsets,
            ..
        } = history;
        hub_cuts::check_hub_writer(conn, session)?;
        if seq == 0 {
            return Err(store_conflict("invalid_import_sequence"));
        }
        conn.execute(
            "DELETE FROM session_verified_heads WHERE session_ref=?1",
            params![session],
        )?;
        let running = session_record_running_state(conn, &history, session, seq, &frame)?;
        // The index and write-ahead log are committed together. Matching the frame's
        // boundaries and running SHA state proves equality without loading
        // the held payload. Recompute from the authenticated stream floor or preceding
        // imported row so a stale local prefix still gets repaired.
        let indexed_matches = match &running {
            Some(running) => conn.query_row(
                &format!(
                    "SELECT EXISTS(SELECT 1 FROM {index} i
                     WHERE i.session_ref=?1 AND i.seq=?2 AND i.stream=?3
                     AND i.start_offset=?4 AND i.end_offset=?5
                     AND i.sha_chaining=?6 AND i.sha_tail=?7)"
                ),
                params![
                    session,
                    sql_u64(seq)?,
                    frame.stream,
                    sql_u64(frame.offset)?,
                    sql_u64(running.len())?,
                    running.chaining_value(),
                    running.tail()
                ],
                |r| r.get::<_, bool>(0),
            )?,
            None => false,
        };
        let held_len: Option<i64> = conn
            .query_row(
                &format!("SELECT length(bytes) FROM {records} WHERE session_ref=?1 AND seq=?2"),
                params![session, sql_u64(seq)?],
                |r| r.get(0),
            )
            .optional()?;
        if held_len.is_some() && (!indexed_matches || held_len != Some(sql_u64(bytes.len())?)) {
            let held: Option<Vec<u8>> = conn
                .query_row(
                    &format!("SELECT bytes FROM {records} WHERE session_ref=?1 AND seq=?2"),
                    params![session, sql_u64(seq)?],
                    |r| r.get(0),
                )
                .optional()?;
            if held.as_deref().is_some_and(|v| v != bytes) {
                return Err(store_conflict("import WAL bytes conflict"));
            }
        }
        if held_len.is_none() {
            conn.execute(
                &format!(
                    "INSERT INTO {insertion}",
                    insertion = records.write()?.insert("session_ref,seq,bytes", "?1,?2,?3")
                ),
                params![session, sql_u64(seq)?, bytes],
            )?;
        }
        if !indexed_matches {
            // The shortcut requires an index with the correct running digest.
            // Rebuild a missing or stale index entry from the verified chain.
            conn.execute(
                &format!(
                    "DELETE FROM {target} WHERE {generation}session_ref=?1 AND seq=?2",
                    target = index.write()?.table,
                    generation = index.write()?.filter(index.write()?.table)
                ),
                params![session, sql_u64(seq)?],
            )?;
            if let Some(running) = &running {
                insert_session_record_index(conn, &history, session, seq, &frame, running)?;
            }
        }
        let end = frame
            .offset
            .checked_add(frame.payload.len() as u64)
            .ok_or_else(|| index_error("session stream offset overflow"))?;
        if running.is_some()
            && end > floor_state(conn, session, frame.stream)?.map_or(0, |row| row.0)
        {
            hub_cuts::held::retire_restored_record(conn, session, frame.stream, end, bytes)?;
        }
        conn.execute(&format!("INSERT INTO {insertion} ON CONFLICT({key}) DO UPDATE SET end_offset=excluded.end_offset WHERE end_offset<excluded.end_offset", insertion = offsets.write()?.insert("session_ref,stream,end_offset", "?1,?2,?3"), key = offsets.write()?.key("stream")),params![session,frame.stream,sql_u64(end)?])?;
        Ok(())
    }

    pub fn session_reserving_cuts(
        &self,
        session: [u8; 16],
    ) -> Result<BTreeSet<[u8; 16]>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| reserving_cuts(conn, session))
            .map_err(Into::into)
    }

    pub fn declare_session_checkpoint(
        &self,
        session: [u8; 16],
        stream: &str,
        start: u64,
        end: u64,
        plane_version: u64,
    ) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| {
            let history = resolve_history(conn, HistoryScope::Live(session))?;
            let HistoryTables { offsets, index, records, .. } = history;
            plane(plane_version)?;
            hub_cuts::check_hub_writer(conn, session)?;
            let durable: Option<i64> = conn.query_row(&format!("SELECT end_offset FROM {offsets} WHERE session_ref=?1 AND stream=?2"),params![session,stream],|r|r.get(0)).optional()?;
            if start>=end || durable.is_none_or(|v|end>v as u64) { return Err(store_conflict("checkpoint_invalid_offsets")); }
            if start>0 && trim_checkpoint_state(conn,&history,session,stream,start)?.is_none() { return Err(store_conflict("checkpoint_unindexed")); }
            let floor = floor_state(conn,session,stream)?.map_or(0,|v|v.0);
            // A module may give up part of a live gap, even if its payload
            // is no longer readable. Both boundaries must still be indexed.
            if start<floor && hub_cuts::lost::lost_through(conn,session,stream)?!=Some(floor) {
                return Err(store_conflict("checkpoint_invalid_offsets"));
            }
            let mut start_boundary = false;
            let mut end_boundary = false;
            let mut q = conn.prepare(&format!("SELECT start_offset,end_offset FROM {index} WHERE session_ref=?1 AND stream=?2 AND end_offset>?3"))?;
            for row in q.query_map(params![session,stream,sql_u64(floor.min(start))?],|r|Ok((r.get::<_,i64>(0)? as u64,r.get::<_,i64>(1)? as u64)))? {
                let (a,b) = row?;
                start_boundary |= a==start;
                end_boundary |= b==end;
            }
            // Legacy records can have valid boundaries without an index. They
            // can declare start zero, but cannot provide the running SHA-256
            // state needed for a nonzero trim floor.
            if !start_boundary || !end_boundary {
                let mut wal = conn.prepare(&format!("SELECT bytes FROM {records} WHERE session_ref=?1"))?;
                for bytes in wal.query_map(params![session],|r|r.get::<_,Vec<u8>>(0))? {
                    let bytes = bytes?;
                    if let Ok(frame) = engram_core::session_index::parse_record_frame(&bytes) {
                        if frame.stream==stream {
                            start_boundary |= frame.offset==start;
                            end_boundary |= frame.offset.checked_add(frame.payload.len() as u64)==Some(end);
                        }
                    }
                }
            }
            if !start_boundary || !end_boundary { return Err(store_conflict("checkpoint_invalid_offsets")); }
            conn.execute("INSERT INTO session_checkpoints(session_ref,stream,start_offset,end_offset) VALUES(?1,?2,?3,?4) ON CONFLICT(session_ref,stream,start_offset) DO UPDATE SET end_offset=MAX(end_offset,excluded.end_offset)",params![session,stream,sql_u64(start)?,sql_u64(end)?])?;
            Ok(())
        })
    }

    /// The `end` of the checkpoint declared on this device at exactly `start`.
    /// The compaction planner defers a requested floor whose checkpoint end
    /// lies above the stream end signed by the head, so it needs the end
    /// before planning; the fenced plan insertion still rechecks it.
    pub fn session_checkpoint_end(
        &self,
        session: [u8; 16],
        stream: &str,
        start: u64,
    ) -> Result<Option<u64>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| {
                Ok(conn
                    .query_row("SELECT end_offset FROM session_checkpoints WHERE session_ref=?1 AND stream=?2 AND start_offset=?3",params![session,stream,sql_u64(start)?],|r| r.get::<_, i64>(0))
                    .optional()?
                    .map(|v| v as u64))
            })
            .map_err(Into::into)
    }

    /// Delete local copies of bytes below each stream's committed floor once
    /// the head that signed those floors is settled in the cloud and this
    /// device has re-attested its roots at or after it. Removed: index rows
    /// ending at or below the floor, and WAL records that end at or below
    /// their stream's floor and lie below the fold retention floor. The WAL
    /// at and above the retention floor is what a root rebuild re-uploads, so
    /// it is never touched; a record crossing the floor is also kept. Returns
    /// the number of rows removed.
    pub fn prune_session_below_floors(
        &self,
        session: [u8; 16],
        settled_token_seq: u64,
    ) -> Result<u64, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            if !container_replacement::finished_cloud_copy(conn, session)? {
                return Ok(0);
            }
            let HistoryTables {
                floors,
                index,
                records,
                ..
            } = resolve_history(conn, HistoryScope::Live(session))?;
            let floors = {
                let mut q = conn.prepare(&format!(
                    "SELECT f.stream,f.floor FROM {floors} f
                    WHERE f.session_ref=?1 AND f.floor>0 AND NOT EXISTS (
                        SELECT 1 FROM session_discard_requests d WHERE d.session_ref=f.session_ref
                        AND d.stream=f.stream AND d.target>=f.floor)"
                ))?;
                let rows = q
                    .query_map(params![session], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
                    })?
                    .collect::<rusqlite::Result<std::collections::BTreeMap<_, _>>>()?;
                rows
            };
            if floors.is_empty() {
                return Ok(0);
            }
            let retention_floor = settled_prune_floor(conn, session, settled_token_seq)?
                .ok_or_else(|| store_conflict("prune_head_unattested"))?;
            // Every cut names the stream prefix [0, end), so any unreleased
            // reservation still needs the bytes below the floor locally.
            if !reserving_cuts(conn, session)?.is_empty() {
                return Err(store_conflict("trim_cut_reserved"));
            }
            let mut removed = 0u64;
            for (stream, floor) in &floors {
                // A shortened copy may still need to publish a deliberate trim
                // inside its missing prefix. Keep those indexed checkpoints,
                // not the payload, until the module trims that far.
                let indexed_floor = if hub_cuts::lost::lost_through(conn, session, stream)? == Some(*floor) {
                    module_trim_state(conn, session, stream)?.map_or(0, |trim| trim.len()).min(*floor)
                } else {
                    *floor
                };
                removed += conn.execute(
                    &format!(
                        "DELETE FROM {target} WHERE {generation}session_ref=?1 AND stream=?2 AND end_offset<=?3", target = index.write()?.table, generation = index.write()?.filter(index.write()?.table)
                    ),
                    params![session, stream, sql_u64(indexed_floor)?],
                )? as u64;
            }
            let below = {
                let mut q = conn.prepare(&format!(
                    "SELECT seq,bytes FROM {records} WHERE session_ref=?1 AND seq<?2"
                ))?;
                let rows = q
                    .query_map(params![session, sql_u64(retention_floor)?], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                rows
            };
            for (seq, bytes) in below {
                let Ok(frame) = engram_core::session_index::parse_record_frame(&bytes) else {
                    continue;
                };
                let Some(floor) = floors.get(frame.stream) else {
                    continue;
                };
                let end = frame.offset.checked_add(frame.payload.len() as u64);
                if end.is_some_and(|end| end <= *floor) {
                    removed += conn.execute(
                        &format!("DELETE FROM {target} WHERE {generation}session_ref=?1 AND seq=?2", target = records.write()?.table, generation = records.write()?.filter(records.write()?.table)),
                        params![session, seq],
                    )? as u64;
                }
            }
            Ok(removed)
        })
    }

    pub fn session_trim_status(
        &self,
        session: [u8; 16],
        stream: &str,
    ) -> Result<SessionTrimStatus, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn_snapshot(|conn| trim_status(conn, session, stream))
            .map_err(Into::into)
    }

    pub fn request_session_trim(
        &self,
        session: [u8; 16],
        stream: &str,
        floor: u64,
        plane_version: u64,
    ) -> Result<SessionTrimStatus, EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            plane(plane_version)?;
            let (_, confirmed) = check_trim(conn, session, stream, floor)?;
            request_floor(conn, session, stream, floor)?;
            if module_trims::record_request(conn, session, stream, floor)?
                && confirmed
                    .streams
                    .iter()
                    .any(|signed| signed.label == stream && signed.floor >= floor)
            {
                container_replacement::refresh_note(conn, session)?;
            }
            hub_cuts::held::trim_unexplained(conn, session, stream, floor)?;
            if super::hub_cuts::lost::lost_through(conn, session, stream)?
                .is_some_and(|lost| lost <= floor)
            {
                super::hub_cuts::lost::forget(conn, session, stream)?;
            }
            let (mut status, local_floor) = trim_status_with_read_floor(conn, session, stream)?;
            if floor > local_floor
                && confirmed_split_start(Some(&confirmed), stream, local_floor, None)
                    .is_some_and(|signed| floor <= signed.floor)
            {
                trim_local_prefix(conn, session, stream, floor)?;
                status.committed_floor = floor;
            }
            Ok(status)
        })
    }

    /// Save a receipt's immutable result. Without an active lease for a listed
    /// reservation, changing a local row alone cannot drop the reservation.
    pub fn record_session_cut_release(
        &self,
        id: [u8; 16],
        outcome: ReleasedCutOutcome,
        plane_version: u64,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            plane(plane_version)?;
            if super::hub_cuts::is_hub_cut(conn,id)? { return Err(store_conflict("hub_cut_step_unavailable")); }
            if let Some(previous) = released_cut(conn,id)? {
                return if previous==outcome {Ok(())} else {Err(store_conflict("cut_release_outcome_conflict"))};
            }
            let mut row = cut_load(conn,id)?;
            let mut listed = false;
            let mut active = false;
            let mut q = conn.prepare("SELECT c.data,l.state FROM session_confirmed_state c LEFT JOIN lease_state l ON l.session_ref=c.session_ref")?;
            for pair in q.query_map([],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Option<String>>(1)?)))? {
                let (bytes,lease) = pair?;
                let mirror: SessionConfirmedState = serde_json::from_slice(&bytes).map_err(|e|index_error(&e.to_string()))?;
                if mirror.reservations.contains(&id) { listed=true; active |= lease.as_deref()==Some("active"); }
            }
            if row.is_none() && !active { return Err(store_conflict(if listed {"lease_not_active"} else {"cut_release_unknown"})); }
            if let Some(row) = &mut row {
                row.state = match outcome { ReleasedCutOutcome::Aborted=>CutState::Aborted, ReleasedCutOutcome::Published=>CutState::Published };
                if outcome==ReleasedCutOutcome::Aborted { row.fenced=false; }
                cut_save(conn,row)?;
            }
            if active { save_released_cut(conn,id,outcome)?; }
            Ok(())
        })
    }

    pub fn released_session_cut(
        &self,
        id: [u8; 16],
    ) -> Result<Option<ReleasedCutOutcome>, EngramStoreError> {
        self.inner
            .with_conn(|conn| released_cut(conn, id))
            .map_err(Into::into)
    }

    /// Recheck the serialized decision and write the module-owned journal and
    /// frozen plan together. Refusals leave no orphan publication to resume.
    pub fn put_writer_compaction_plan(
        &self,
        session: [u8; 16],
        plan: &WriterFoldPlan,
        journal: &[u8],
    ) -> Result<(), EngramStoreError> {
        validate_plan(plan)?;
        if plan.kind != WriterFoldKind::Compaction {
            return Err(store_conflict("not_compaction_plan").into());
        }
        #[cfg(test)]
        COMPACTION_PLAN_INTERLEAVE.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        self.with_session_change(Some(session), |conn| {
            recheck_compaction(conn,session,plan)?;
            #[cfg(test)]
            COMPACTION_CHECKED_INTERLEAVE.with(|hook| {if let Some(hook)=hook.borrow_mut().take() {hook();}});
            if let Some(saved) = load_plan(conn,session)? {
                let previous: Option<Vec<u8>> = conn.query_row("SELECT fold_recovery_journal FROM writer_fold_state WHERE session_ref=?1",params![session],|r|r.get(0))?;
                if saved!=*plan || previous.as_deref()!=Some(journal) { return Err(store_conflict("pending fold cannot be replaced")); }
                return Ok(());
            }
            let bytes = serde_json::to_vec(&StoredWriterFold::Plan(plan.clone())).map_err(|e|index_error(&e.to_string()))?;
            put_fold_bytes(conn,session,&bytes)?;
            conn.execute("UPDATE writer_fold_state SET fold_recovery_journal=?2,cas_sent=0 WHERE session_ref=?1",params![session,journal])?;
            Ok(())
        })
    }

    pub fn recheck_writer_compaction_plan(
        &self,
        session: [u8; 16],
    ) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| {
            let plan =
                load_plan(conn, session)?.ok_or_else(|| store_conflict("no matching fold plan"))?;
            if plan.kind != WriterFoldKind::Compaction {
                return Err(store_conflict("not_compaction_plan"));
            }
            recheck_compaction(conn, session, &plan)
        })
    }

    /// The caller has proved this frozen CAS cannot land. Remove its publication
    /// from the module-owned journal and its plan in the same transaction.
    pub fn discard_writer_compaction_plan(
        &self,
        session: [u8; 16],
        hash: [u8; 32],
        remaining_journal: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(session), |conn| {
            let plan=load_plan(conn,session)?.ok_or_else(||store_conflict("no matching fold plan"))?;
            if plan.kind!=WriterFoldKind::Compaction || plan.token_header_hash!=hash {return Err(store_conflict("fold header hash mismatch"));}
            conn.execute("UPDATE writer_fold_state SET pending_fold=NULL,cas_sent=0,fold_recovery_journal=?2 WHERE session_ref=?1",params![session,remaining_journal])?;
            Ok(())
        })
    }

    /// The local read floor and its running SHA-256 state, whether or not the
    /// cloud has signed it. Unlike trim status, this governs access to bytes.
    pub fn session_stream_read_floor(
        &self,
        session: [u8; 16],
        stream: &str,
    ) -> Result<Option<(u64, SessionStreamMidstate)>, EngramStoreError> {
        self.with_visible_hub_history(session, |conn| {
            floor_state(conn, session, stream)?
                .map(|(floor, chaining, tail)| {
                    Ok((
                        floor,
                        SessionStreamMidstate {
                            sha_chaining: fixed_bytes::<32>(chaining, "bad chaining")?,
                            sha_tail: tail,
                        },
                    ))
                })
                .transpose()
        })
    }

    /// Retrieve the prefix state at an indexed record boundary or local floor.
    /// It remains available after WAL payload pruning.
    pub fn session_stream_midstate(
        &self,
        session: [u8; 16],
        stream: &str,
        offset: u64,
    ) -> Result<Option<SessionStreamMidstate>, EngramStoreError> {
        self.with_visible_hub_history(session, |conn| {
            indexed_state(conn, session, stream, offset)?
                .map(|(_, chaining, tail)| {
                    Ok(SessionStreamMidstate {
                        sha_chaining: fixed_bytes::<32>(chaining, "bad chaining")?,
                        sha_tail: tail,
                    })
                })
                .transpose()
        })
    }

    pub fn mark_writer_fold_cas_sent(
        &self,
        session: [u8; 16],
        hash: [u8; 32],
    ) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| {
            let plan =
                load_plan(conn, session)?.ok_or_else(|| store_conflict("no matching fold plan"))?;
            if plan.token_header_hash != hash {
                return Err(store_conflict("fold header hash mismatch"));
            }
            if plan.kind == WriterFoldKind::Compaction {
                recheck_compaction(conn, session, &plan)?;
            }
            conn.execute(
                "UPDATE writer_fold_state SET cas_sent=1 WHERE session_ref=?1",
                params![session],
            )?;
            Ok(())
        })
    }

    pub fn writer_fold_cas_sent(&self, session: [u8; 16]) -> Result<bool, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner.with_conn(|conn|Ok(conn.query_row("SELECT cas_sent FROM writer_fold_state WHERE session_ref=?1 AND pending_fold IS NOT NULL",params![session],|r|r.get::<_,i64>(0)).optional()?.unwrap_or(0)!=0)).map_err(Into::into)
    }

    pub fn compaction_cursor(&self, session: [u8; 16]) -> Result<Option<u64>, EngramStoreError> {
        self.require_session_scope(session)?;
        self.inner
            .with_conn(|conn| {
                Ok(conn
                    .query_row(
                        "SELECT compaction_cursor FROM writer_fold_state WHERE session_ref=?1",
                        params![session],
                        |r| r.get::<_, Option<i64>>(0),
                    )
                    .optional()?
                    .flatten()
                    .map(|v| v as u64))
            })
            .map_err(Into::into)
    }

    /// Advance a no-CAS sweep step only if it still refers to the same cursor.
    /// A pending publication owns the cursor until completion or discard.
    pub fn advance_compaction_cursor(
        &self,
        session: [u8; 16],
        expected: Option<u64>,
        next: Option<u64>,
    ) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| {
            active_unfenced(conn,session)?;
            if !reserving_cuts(conn,session)?.is_empty() { return Err(store_conflict("trim_cut_reserved")); }
            if next==Some(0) { return Err(store_conflict("invalid_compaction_cursor")); }
            let changed = conn.execute("UPDATE writer_fold_state SET compaction_cursor=?3 WHERE session_ref=?1 AND compaction_cursor IS ?2 AND pending_fold IS NULL",params![session,expected.map(sql_u64).transpose()?,next.map(sql_u64).transpose()?])?;
            if changed!=1 { return Err(store_conflict("compaction_cursor_changed")); }
            Ok(())
        })
    }
}

fn released_cut(
    conn: &rusqlite::Connection,
    id: [u8; 16],
) -> rusqlite::Result<Option<ReleasedCutOutcome>> {
    let outcome: Option<String> = conn
        .query_row(
            "SELECT outcome FROM session_released_cuts WHERE cut_id=?1",
            params![id],
            |r| r.get(0),
        )
        .optional()?;
    outcome
        .map(|v| match v.as_str() {
            "aborted" => Ok(ReleasedCutOutcome::Aborted),
            "published" => Ok(ReleasedCutOutcome::Published),
            _ => Err(index_error("bad release outcome")),
        })
        .transpose()
}

#[cfg(test)]
mod tests;
