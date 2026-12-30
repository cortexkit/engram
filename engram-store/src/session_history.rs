//! Select the physical tables for all four parts of session history together.

use std::{fmt, marker::PhantomData};

use rusqlite::{Connection, OptionalExtension};

use super::{
    index_error, params, record_session_activity_v3, retention, sql_u64, store_conflict,
    EngramStore, EngramStoreError, Migration, SessionRecordAppend, StoreConflict,
};

pub(super) const GENERATIONS_MIGRATION: Migration = Migration {
    version: 93,
    statements: include_str!("session_generations.sql"),
};

#[cfg(test)]
pub(crate) mod tests;

pub(crate) enum HistoryScope {
    AllLive,
    Live([u8; 16]),
    Cut([u8; 16], [u8; 16]),
    Physical(SessionHistoryGeneration),
}

/// The four parts of one selection of session history.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct HistoryTables<T = &'static str> {
    pub records: T,
    pub index: T,
    pub offsets: T,
    pub floors: T,
}

pub(crate) const PRE_GENERATIONS: HistoryTables = HistoryTables {
    records: "session_wal_records",
    index: "session_record_index",
    offsets: "session_stream_offsets",
    floors: "session_stream_floors",
};

pub(crate) const ORIGINAL: HistoryTables = HistoryTables {
    records: "session_original_wal_records",
    index: "session_original_record_index",
    offsets: "session_original_stream_offsets",
    floors: "session_original_stream_floors",
};

pub(crate) const GENERATED: HistoryTables = HistoryTables {
    records: "session_generation_wal_records",
    index: "session_generation_record_index",
    offsets: "session_generation_stream_offsets",
    floors: "session_generation_stream_floors",
};

impl HistoryTables {
    pub(crate) fn names(&self) -> [&'static str; 4] {
        [self.records, self.index, self.offsets, self.floors]
    }
}

/// Identity to carry between calls. It contains no table handles, and must be
/// checked against the live pointer in the same transaction as the next operation.
/// The module keeps it in its own notes; without a value it names the history
/// that a session had before any was replaced.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct SessionHistoryGeneration(Option<i64>);

impl SessionHistoryGeneration {
    pub(crate) fn from_sql_id(id: Option<i64>) -> Self {
        Self(id)
    }

    pub(crate) fn sql_id(self) -> Option<i64> {
        self.0
    }
}

pub const SESSION_HISTORY_CHANGED: &str = "session_history_changed";

#[derive(Clone, Copy)]
pub(crate) struct HistoryFence {
    pub(crate) session: [u8; 16],
    pub(crate) generation: SessionHistoryGeneration,
}

pub struct SessionReadPosition {
    pub generation: SessionHistoryGeneration,
    pub old_container: bool,
    pub floor: Option<(u64, super::SessionStreamMidstate)>,
    pub end: u64,
    pub through: u64,
}

#[derive(Clone, Copy)]
enum Selection {
    Original,
    Generation(i64),
    AllLive,
}

pub(crate) type ResolvedHistory<'a> = HistoryTables<HistoryTable<'a>>;

#[derive(Clone, Copy)]
pub(crate) struct HistoryTable<'a> {
    original: &'static str,
    generated: &'static str,
    selection: Selection,
    snapshot: PhantomData<&'a Connection>,
}

impl ResolvedHistory<'_> {
    pub(crate) fn generation(&self) -> SessionHistoryGeneration {
        match self.records.selection {
            Selection::Original => SessionHistoryGeneration(None),
            Selection::Generation(id) => SessionHistoryGeneration(Some(id)),
            Selection::AllLive => unreachable!("all-live history has no single generation"),
        }
    }

    // Payload pruning must not rewind either the allocator or the admission head.
    pub(crate) fn wal_head_sql(&self) -> String {
        format!(
            "SELECT MAX(COALESCE((SELECT MAX(seq) FROM {records} WHERE session_ref=?1),0),COALESCE((SELECT uploaded_through FROM writer_upload_watermarks WHERE session_ref=?1),0),COALESCE((SELECT floor FROM session_sequence_floors WHERE session_ref=?1),0))",
            records = self.records,
        )
    }
}

impl fmt::Display for HistoryTable<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.source(f, "", false)
    }
}

impl<'a> HistoryTable<'a> {
    fn source(&self, f: &mut fmt::Formatter<'_>, alias: &str, indexed: bool) -> fmt::Result {
        let legacy_hint = if indexed {
            " INDEXED BY session_record_index_stream"
        } else {
            ""
        };
        let generation_hint = if indexed {
            " INDEXED BY session_generation_record_index_stream"
        } else {
            ""
        };
        match self.selection {
            Selection::Original => write!(f, "{}{alias}{legacy_hint}", self.original),
            Selection::Generation(id) => write!(
                f,
                "(SELECT * FROM {}{generation_hint} WHERE generation_id={id}){alias}",
                self.generated
            ),
            // Only aggregate and maintenance queries use this projection. It
            // excludes replaced originals, candidates, and retired generations.
            Selection::AllLive => {
                let columns = match self.generated {
                    "session_generation_wal_records" => "session_ref,seq,bytes",
                    "session_generation_record_index" => {
                        "session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail"
                    }
                    "session_generation_stream_offsets" => "session_ref,stream,end_offset",
                    _ => "session_ref,stream,floor,sha_chaining,sha_tail",
                };
                write!(f,
                    "(SELECT {columns} FROM {orig} AS o WHERE NOT EXISTS (
                         SELECT 1 FROM session_live_generations l WHERE l.session_ref=o.session_ref)
                     UNION ALL SELECT {columns} FROM {generated}{generation_hint}
                         WHERE generation_id IN (SELECT generation_id FROM session_live_generations)){alias}",
                    orig = self.original, generated = self.generated)
            }
        }
    }

    pub(crate) fn indexed(&self, alias: &'static str) -> impl fmt::Display + '_ {
        struct Indexed<'a>(HistoryTable<'a>, &'static str);
        impl fmt::Display for Indexed<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.source(f, self.1, true)
            }
        }
        Indexed(*self, alias)
    }

    pub(crate) fn write(self) -> rusqlite::Result<HistoryWrite<'a>> {
        let (table, generation) = match self.selection {
            Selection::Original => (self.original, None),
            Selection::Generation(id) => (self.generated, Some(id)),
            Selection::AllLive => return Err(rusqlite::Error::InvalidQuery),
        };
        Ok(HistoryWrite {
            table,
            generation,
            snapshot: self.snapshot,
        })
    }
}

pub(crate) struct HistoryWrite<'a> {
    pub(crate) table: &'static str,
    generation: Option<i64>,
    snapshot: PhantomData<&'a Connection>,
}

impl HistoryWrite<'_> {
    pub(crate) fn columns(&self, columns: &str) -> String {
        let prefix = if self.generation.is_some() {
            "generation_id,"
        } else {
            ""
        };
        format!("{}({prefix}{columns})", self.table)
    }

    pub(crate) fn values(&self, values: &str) -> String {
        match self.generation {
            Some(id) => format!("{id},{values}"),
            None => values.to_owned(),
        }
    }

    pub(crate) fn insert(&self, columns: &str, values: &str) -> String {
        format!("{} VALUES({})", self.columns(columns), self.values(values))
    }

    pub(crate) fn key(&self, inner_key: &str) -> String {
        match self.generation {
            Some(_) => format!("generation_id,{inner_key}"),
            None => format!("session_ref,{inner_key}"),
        }
    }

    /// A target constraint to put before the session and record predicates.
    pub(crate) fn filter(&self, alias: &str) -> String {
        match self.generation {
            Some(id) => format!("{alias}.generation_id={id} AND "),
            None => String::new(),
        }
    }
}

pub(crate) fn generations_ready(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1)",
        [ORIGINAL.records],
        |r| r.get(0),
    )
}

pub(crate) fn cas_intent(
    conn: &Connection,
    session: [u8; 16],
) -> rusqlite::Result<Option<Vec<u8>>> {
    if !generations_ready(conn)? {
        return conn
            .query_row(
                "SELECT request FROM session_cas_intents_v3 WHERE session_ref=?1",
                [session],
                |r| r.get(0),
            )
            .optional();
    }
    let intent = conn
        .query_row(
            "SELECT request,generation_id FROM session_cas_intents_v3 WHERE session_ref=?1",
            [session],
            |r| Ok((r.get(0)?, SessionHistoryGeneration(r.get(1)?))),
        )
        .optional()?;
    if let Some((bytes, generation)) = intent {
        check_live_generation(conn, session, Some(generation))?;
        return Ok(Some(bytes));
    }
    Ok(None)
}

/// Save the request together with the history that it was made from. Only the
/// computer's live history may send it, so one saved without its history would
/// be refused from then on, and the chat could never be uploaded again.
pub(crate) fn save_cas_intent(
    conn: &Connection,
    session: [u8; 16],
    request: &[u8],
) -> rusqlite::Result<()> {
    crate::hub_cuts::old_container::check_cloud_writer(conn, session)?;
    cas_intent(conn, session)?;
    let changed = if generations_ready(conn)? {
        let generation = resolve_history(conn, HistoryScope::Live(session))?.generation();
        conn.execute(
            "INSERT INTO session_cas_intents_v3(session_ref,request,generation_id) VALUES(?1,?2,?3)
             ON CONFLICT(session_ref) DO UPDATE SET request=excluded.request WHERE request=excluded.request",
            params![session, request, generation.0],
        )?
    } else {
        conn.execute(
            "INSERT INTO session_cas_intents_v3(session_ref,request) VALUES(?1,?2)
             ON CONFLICT(session_ref) DO UPDATE SET request=excluded.request WHERE request=excluded.request",
            params![session, request],
        )?
    };
    if changed != 1 {
        return Err(store_conflict("a different session CAS intent is live"));
    }
    Ok(())
}

impl EngramStore {
    pub fn put_session_cas_intent_v3(
        &self,
        session: [u8; 16],
        request: &[u8],
    ) -> Result<(), EngramStoreError> {
        self.require_session_scope(session)?;
        self.with_conn_fenced(|conn| save_cas_intent(conn, session, request))
    }

    pub fn session_cas_intent_v3(
        &self,
        session: [u8; 16],
    ) -> Result<Option<Vec<u8>>, EngramStoreError> {
        self.require_session_scope(session)?;
        Ok(self
            .inner
            .with_conn_snapshot(|conn| Ok(cas_intent(conn, session)))??)
    }
}

/// Resolve on the snapshot that executes the history statements. Clears can
/// still run on older schemas, where the original names have not been renamed.
pub(crate) fn resolve_history(
    conn: &Connection,
    scope: HistoryScope,
) -> rusqlite::Result<ResolvedHistory<'_>> {
    let renamed = generations_ready(conn)?;
    if renamed && conn.is_autocommit() {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let (tables, selection) = if renamed {
        let id = match scope {
            HistoryScope::Live(session) => conn.query_row(
                "SELECT generation_id FROM session_live_generations WHERE session_ref=?1",
                [session], |r| r.get(0)).optional()?,
            HistoryScope::Cut(session, cut) => conn.query_row(
                "SELECT generation_id FROM session_cut_generations WHERE cut_id=?1 AND session_ref=?2",
                params![cut, session], |r| r.get(0)).optional()?.flatten(),
            HistoryScope::Physical(generation) => generation.sql_id(),
            HistoryScope::AllLive => None,
        };
        let selection = if matches!(scope, HistoryScope::AllLive)
            && conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM session_live_generations)",
                [],
                |row| row.get::<_, bool>(0),
            )? {
            Selection::AllLive
        } else {
            id.map_or(Selection::Original, Selection::Generation)
        };
        (ORIGINAL, selection)
    } else {
        (PRE_GENERATIONS, Selection::Original)
    };
    Ok(select_history(conn, tables, selection))
}

fn select_history(
    _conn: &Connection,
    tables: HistoryTables,
    selection: Selection,
) -> ResolvedHistory<'_> {
    let select = |original, generated| HistoryTable {
        original,
        generated,
        selection,
        snapshot: PhantomData,
    };
    HistoryTables {
        records: select(tables.records, GENERATED.records),
        index: select(tables.index, GENERATED.index),
        offsets: select(tables.offsets, GENERATED.offsets),
        floors: select(tables.floors, GENERATED.floors),
    }
}

#[cfg(test)]
pub(crate) fn original_for_test(conn: &Connection) -> ResolvedHistory<'_> {
    select_history(conn, test_history_tables(), Selection::Original)
}

pub(crate) fn bind_live_history(
    conn: &Connection,
    cut: [u8; 16],
    session: [u8; 16],
) -> rusqlite::Result<()> {
    if generations_ready(conn)? {
        let generation = resolve_history(conn, HistoryScope::Live(session))?.generation();
        conn.execute(
            "INSERT INTO session_cut_generations(cut_id,session_ref,generation_id) VALUES(?1,?2,?3)",
            params![cut, session, generation.0],
        )?;
    }
    Ok(())
}

pub(crate) fn bind_original_history(
    conn: &Connection,
    cut: [u8; 16],
    session: [u8; 16],
) -> rusqlite::Result<()> {
    if resolve_history(conn, HistoryScope::Live(session))?
        .generation()
        .0
        .is_some()
    {
        return Err(store_conflict("cut_import_conflict"));
    }
    bind_live_history(conn, cut, session)
}

pub(crate) fn check_live_generation(
    conn: &Connection,
    session: [u8; 16],
    expected: Option<SessionHistoryGeneration>,
) -> rusqlite::Result<()> {
    if let Some(expected) = expected {
        let current = conn
            .query_row(
                "SELECT generation_id FROM session_live_generations WHERE session_ref=?1",
                [session],
                |r| r.get(0),
            )
            .optional()?;
        if SessionHistoryGeneration(current) != expected {
            return Err(store_conflict(SESSION_HISTORY_CHANGED));
        }
    }
    Ok(())
}

impl EngramStore {
    /// Pin a multi-call session pass to the generation it starts with, without
    /// retaining a SQLite read transaction during network I/O. Use a fresh
    /// handle to retry a pass whose generation changed.
    pub fn session_history_scope(&self, session: [u8; 16]) -> Result<Self, EngramStoreError> {
        self.require_session_scope(session)?;
        let generation = self.session_history_generation(session)?;
        let mut scoped = self.clone();
        scoped.inner = std::sync::Arc::new(self.inner.history_scope(HistoryFence {
            session,
            generation,
        }));
        Ok(scoped)
    }

    pub(crate) fn require_session_scope(&self, session: [u8; 16]) -> Result<(), EngramStoreError> {
        if self
            .inner
            .scoped_session()
            .is_some_and(|expected| expected != session)
        {
            return Err(EngramStoreError::Conflict(StoreConflict {
                reason: "session_history_scope_mismatch",
            }));
        }
        Ok(())
    }
}

/// Table names for raw SQL fixtures against the current store's original history.
#[doc(hidden)]
pub const fn test_history_tables() -> HistoryTables {
    ORIGINAL
}

pub(super) fn append_record_conn(
    conn: &rusqlite::Connection,
    session_ref: [u8; 16],
    stream: &str,
    from_offset: Option<u64>,
    payload_len: u64,
    frame: &impl Fn(u64) -> Result<Vec<u8>, String>,
) -> rusqlite::Result<SessionRecordAppend> {
    let history = resolve_history(conn, HistoryScope::Live(session_ref))?;
    let HistoryTables {
        offsets, records, ..
    } = history;
    retention::check_stream_capacity(conn, &history, session_ref, stream)?;
    let offset = conn
        .query_row(
            &format!("SELECT end_offset FROM {offsets} WHERE session_ref=?1 AND stream=?2"),
            params![session_ref, stream],
            |r| r.get::<_, i64>(0),
        )
        .optional()?
        .unwrap_or(0) as u64;
    if from_offset.is_some_and(|from| from != offset) {
        return Ok(SessionRecordAppend::OffsetMismatch {
            expected_offset: offset,
        });
    }
    let end = offset
        .checked_add(payload_len)
        .ok_or_else(|| index_error("session stream offset overflow"))?;
    let bytes = frame(offset).map_err(|e| index_error(&e))?;
    let record = engram_core::session_index::parse_record_frame(&bytes)
        .map_err(|e| index_error(&e.to_string()))?;
    if record.stream != stream
        || record.offset != offset
        || record.payload.len() as u64 != payload_len
    {
        return Err(index_error(
            "session record frame disagrees with its admission",
        ));
    }
    let previous: i64 =
        conn.query_row(&history.wal_head_sql(), params![session_ref], |r| r.get(0))?;
    let seq = previous
        .checked_add(1)
        .ok_or_else(|| index_error("session sequence overflow"))?;
    let insert = records.write()?.insert("session_ref,seq,bytes", "?1,?2,?3");
    conn.execute(
        &format!("INSERT INTO {insert}"),
        params![session_ref, seq, bytes],
    )?;
    record_session_activity_v3(conn, session_ref)?;
    index_session_record(conn, &history, session_ref, seq as u64, &record)?;
    let offsets = offsets.write()?;
    conn.execute(
        &format!(
            "INSERT INTO {} ON CONFLICT({}) DO UPDATE SET end_offset=excluded.end_offset",
            offsets.insert("session_ref,stream,end_offset", "?1,?2,?3"),
            offsets.key("stream")
        ),
        params![session_ref, stream, sql_u64(end)?],
    )?;
    crate::hub_cuts::old_container::deletion::cancel_note(conn, session_ref)?;
    Ok(SessionRecordAppend::Appended {
        seq: seq as u64,
        offset,
        end_offset: end,
    })
}

/// Write one WAL record's index row inside the caller's transaction, carrying
/// the stream's running SHA-256 state forward from its previous row.
///
/// A stream is indexed from offset 0 or its authenticated floor. A record that does not continue
/// the stream's last indexed end (a stream whose earlier records predate the
/// index, or whose earlier records were never stored here) gets no row, and
/// no later record of that stream can chain onto a stale state, because a
/// stream's offsets only grow. A digest lookup then finds no row and reports
/// the digest as unknown rather than wrong.
pub(super) fn index_session_record(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session_ref: [u8; 16],
    seq: u64,
    frame: &engram_core::session_index::RecordFrame<'_>,
) -> Result<(), rusqlite::Error> {
    let Some(running) = session_record_running_state(conn, history, session_ref, seq, frame)?
    else {
        return Ok(());
    };
    insert_session_record_index(conn, history, session_ref, seq, frame, &running)
}

pub(super) fn session_record_running_state(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session_ref: [u8; 16],
    seq: u64,
    frame: &engram_core::session_index::RecordFrame<'_>,
) -> rusqlite::Result<Option<engram_core::session_index::RunningSha256>> {
    let index = history.index;
    let floor = retention::floor_state_in(conn, history, session_ref, frame.stream)?;
    let floor_offset = floor.as_ref().map_or(0, |(offset, _, _)| *offset);
    let end = frame
        .offset
        .checked_add(frame.payload.len() as u64)
        .ok_or_else(|| index_error("session stream offset overflow"))?;
    if frame.offset < floor_offset && end > floor_offset {
        return Err(store_conflict("record_straddles_floor"));
    }
    if floor.is_some() && end <= floor_offset {
        return Ok(None);
    }
    let previous = if frame.offset == floor_offset && floor.is_some() {
        floor
    } else {
        conn
        .query_row(
            &format!("SELECT end_offset,sha_chaining,sha_tail FROM {index}
             WHERE session_ref=?1 AND stream=?2 AND end_offset>?3 AND seq<?4 ORDER BY seq DESC LIMIT 1"),
            params![session_ref, frame.stream, if floor.is_some() { sql_u64(floor_offset)? } else { -1 }, sql_u64(seq)?],
            |row| {
                Ok((
                    row.get::<_, i64>(0)? as u64,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()?
    };
    let mut running = match previous {
        None if frame.offset == 0 => engram_core::session_index::RunningSha256::new(),
        None => return Ok(None),
        Some((end, _, _)) if end != frame.offset => return Ok(None),
        Some((end, chaining, tail)) => {
            let chaining: [u8; 32] = chaining
                .try_into()
                .map_err(|_| index_error("session index chaining value is malformed"))?;
            engram_core::session_index::RunningSha256::from_parts(chaining, &tail, end)
                .ok_or_else(|| index_error("session index running state is malformed"))?
        }
    };
    running.update(frame.payload);
    Ok(Some(running))
}

pub(super) fn insert_session_record_index(
    conn: &rusqlite::Connection,
    history: &ResolvedHistory<'_>,
    session_ref: [u8; 16],
    seq: u64,
    frame: &engram_core::session_index::RecordFrame<'_>,
    running: &engram_core::session_index::RunningSha256,
) -> rusqlite::Result<()> {
    let insert = history.index.write()?.insert(
        "session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail",
        "?1,?2,?3,?4,?5,?6,?7",
    );
    let end_offset =
        i64::try_from(running.len()).map_err(|_| index_error("session stream offset overflow"))?;
    conn.execute(
        &format!("INSERT INTO {insert}"),
        params![
            session_ref,
            sql_u64(seq)?,
            frame.stream,
            sql_u64(frame.offset)?,
            end_offset,
            running.chaining_value(),
            running.tail()
        ],
    )?;
    Ok(())
}
