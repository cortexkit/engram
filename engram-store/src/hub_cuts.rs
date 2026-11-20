//! Local session ownership and hub-cut persistence.
//!
//! Cloud enrollment is optional for locally held sessions. The tables here keep
//! the local WAL usable when cloud bookkeeping is cleared, and keep hub moves
//! independent of that cloud lifecycle.

use std::collections::BTreeSet;

use super::*;

pub(crate) const MIGRATION_61: &str = r#"
    ALTER TABLE session_cuts ADD COLUMN route TEXT NOT NULL DEFAULT 'cloud'
        CHECK(route IN ('cloud','hub'));
    ALTER TABLE session_cuts ADD COLUMN receiver BLOB
        CHECK(receiver IS NULL OR length(receiver)=16);

    CREATE TABLE session_sequence_floors (
        session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
        floor INTEGER NOT NULL CHECK(floor>=0)
    ) STRICT;
    CREATE TABLE session_local_authority (
        session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16)
    ) STRICT;
    CREATE TABLE session_local_only_floors (
        session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
        stream TEXT NOT NULL,
        PRIMARY KEY(session_ref,stream)
    ) STRICT;
    CREATE TABLE session_hub_latches (
        session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
        cut_id BLOB NOT NULL CHECK(length(cut_id)=16)
    ) STRICT;

    CREATE TABLE session_hub_upload_jobs (
        cut_id BLOB PRIMARY KEY REFERENCES session_cuts(cut_id),
        state TEXT NOT NULL CHECK(state IN ('queued','uploading','failed')),
        objects INTEGER NOT NULL DEFAULT 0 CHECK(objects>=0),
        object_count INTEGER NOT NULL DEFAULT 0 CHECK(object_count>=0),
        bytes INTEGER NOT NULL DEFAULT 0 CHECK(bytes>=0),
        manifest_sha256 BLOB CHECK(manifest_sha256 IS NULL OR length(manifest_sha256)=32),
        sealed_key BLOB CHECK(sealed_key IS NULL OR length(sealed_key)=80),
        failure_code TEXT,
        failure_detail TEXT,
        release_outcome TEXT,
        CHECK((manifest_sha256 IS NULL)=(sealed_key IS NULL))
    ) STRICT;
    CREATE TABLE session_hub_object_tokens (
        cut_id BLOB NOT NULL REFERENCES session_cuts(cut_id),
        name TEXT NOT NULL,
        chunk_token TEXT NOT NULL CHECK(length(chunk_token)=22),
        bytes INTEGER NOT NULL DEFAULT 0 CHECK(bytes>=0),
        complete INTEGER NOT NULL DEFAULT 0 CHECK(complete IN (0,1)),
        PRIMARY KEY(cut_id,name)
    ) STRICT;
    CREATE TABLE session_hub_handoff_progress (
        cut_id BLOB NOT NULL REFERENCES session_cuts(cut_id),
        session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
        state TEXT NOT NULL,
        lease_term INTEGER CHECK(lease_term IS NULL OR lease_term>=0),
        failure_code TEXT,
        failure_detail TEXT,
        PRIMARY KEY(cut_id,session_ref)
    ) STRICT;

    CREATE TABLE session_hub_takeover_jobs (
        cut_id BLOB PRIMARY KEY REFERENCES session_cuts(cut_id),
        author BLOB NOT NULL CHECK(length(author)=16),
        manifest_sha256 BLOB NOT NULL CHECK(length(manifest_sha256)=32),
        sealed_key BLOB NOT NULL CHECK(length(sealed_key)=80),
        phase TEXT NOT NULL CHECK(phase IN ('importing','taken','accepted','released','aborted')),
        job_state TEXT NOT NULL CHECK(job_state IN ('running','failed')),
        manifest_verified INTEGER NOT NULL DEFAULT 0 CHECK(manifest_verified IN (0,1)),
        failure_index INTEGER CHECK(failure_index IS NULL OR failure_index>=0),
        failure_code TEXT,
        failure_detail TEXT,
        accept_outcome TEXT,
        release_outcome TEXT
    ) STRICT;
    CREATE TABLE session_hub_takeover_streams (
        cut_id BLOB NOT NULL REFERENCES session_cuts(cut_id),
        object_index INTEGER NOT NULL CHECK(object_index>=0),
        state TEXT NOT NULL CHECK(state IN ('pending','imported')),
        PRIMARY KEY(cut_id,object_index)
    ) STRICT;
    CREATE TABLE session_hub_object_receipts (
        cut_id BLOB NOT NULL REFERENCES session_cuts(cut_id),
        name TEXT NOT NULL,
        chunk_token TEXT NOT NULL CHECK(length(chunk_token)=22),
        PRIMARY KEY(cut_id,name)
    ) STRICT;
    CREATE TABLE session_hub_receiver_fences (
        cut_id BLOB NOT NULL REFERENCES session_cuts(cut_id),
        session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
        PRIMARY KEY(cut_id,session_ref)
    ) STRICT;
    CREATE INDEX session_hub_receiver_fence_lookup
        ON session_hub_receiver_fences(session_ref);
    CREATE TABLE session_hub_receiver_reservations (
        cut_id BLOB NOT NULL REFERENCES session_cuts(cut_id),
        session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
        PRIMARY KEY(cut_id,session_ref)
    ) STRICT;
    CREATE INDEX session_hub_receiver_reservation_lookup
        ON session_hub_receiver_reservations(session_ref);
    CREATE TABLE session_hub_payload_pins (
        cut_id BLOB NOT NULL REFERENCES session_cuts(cut_id),
        session_ref BLOB NOT NULL CHECK(length(session_ref)=16),
        PRIMARY KEY(cut_id,session_ref)
    ) STRICT;
    CREATE INDEX session_hub_payload_pin_lookup
        ON session_hub_payload_pins(session_ref);
    CREATE TABLE session_accepted_hub_imports (
        session_ref BLOB PRIMARY KEY CHECK(length(session_ref)=16),
        cut_id BLOB NOT NULL REFERENCES session_cuts(cut_id)
    ) STRICT;
    CREATE TABLE session_hub_outstanding_deletes (
        cut_id BLOB NOT NULL CHECK(length(cut_id)=16),
        name TEXT NOT NULL,
        chunk_token TEXT NOT NULL CHECK(length(chunk_token)=22),
        complete INTEGER NOT NULL CHECK(complete IN (0,1)),
        held INTEGER NOT NULL CHECK(held IN (0,1)),
        PRIMARY KEY(cut_id,name,chunk_token)
    ) STRICT;
"#;

/// Local participant data and hub coordination are not owned by an enrollment.
/// Every table created for those purposes must be named here so all lifecycle
/// clears preserve it. Shared cloud/hub cut tables are handled row-by-row by
/// `clear_cloud_cut_coordination` instead.
pub(crate) const KEPT_LOCAL_SESSION_TABLES: &[&str] = &[
    "session_wal_records",
    "session_stream_offsets",
    "session_stream_floors",
    "session_record_index",
    "session_sequence_floors",
    "session_local_authority",
    "session_local_only_floors",
    "session_hub_latches",
    "session_hub_upload_jobs",
    "session_hub_object_tokens",
    "session_hub_handoff_progress",
    "session_hub_takeover_jobs",
    "session_hub_takeover_streams",
    "session_hub_object_receipts",
    "session_hub_receiver_fences",
    "session_hub_receiver_reservations",
    "session_hub_payload_pins",
    "session_accepted_hub_imports",
    "session_hub_outstanding_deletes",
];

/// These tables contain both cloud and hub rows, so deleting the whole table
/// would destroy local hub coordination. Their cloud rows are cleared by route.
pub(crate) const ROUTE_CLEARED_CUT_TABLES: &[&str] = &[
    "session_cut_cancelled_floors",
    "session_released_cuts",
    "session_cut_containers",
    "session_handed_off",
    "session_cuts",
];

pub(crate) fn local_session_schema_ready(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='session_sequence_floors')",
        [],
        |row| row.get(0),
    )
}

pub(crate) fn is_kept_local_session_table(table: &str) -> bool {
    KEPT_LOCAL_SESSION_TABLES.contains(&table)
}

pub(crate) fn is_route_cleared_cut_table(table: &str) -> bool {
    ROUTE_CLEARED_CUT_TABLES.contains(&table)
}

/// Raise every durable sequence floor before any of its cloud sources is
/// deleted. The fold journal belongs to engram-module; only its sequence field
/// is decoded here, and the other fields remain opaque to the store.
fn raise_sequence_floors(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    let heads = {
        let mut statement = conn.prepare(
            "SELECT session_ref,MAX(head) FROM (
                 SELECT session_ref,MAX(seq) AS head FROM session_wal_records GROUP BY session_ref
                 UNION ALL
                 SELECT session_ref,uploaded_through AS head FROM writer_upload_watermarks
                 UNION ALL
                 SELECT session_ref,floor AS head FROM session_sequence_floors
             ) GROUP BY session_ref",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)? as u64))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    for (session, head) in heads {
        raise_sequence_floor(
            conn,
            fixed_bytes(session, "invalid sequence-floor session")?,
            head,
        )?;
    }

    #[derive(serde::Deserialize)]
    struct ConfirmedSequence {
        #[serde(default)]
        confirmed_last_seq: u64,
    }

    let journals = {
        let mut statement =
            conn.prepare("SELECT session_ref,fold_recovery_journal FROM writer_fold_state")?;
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    for (session, bytes) in journals {
        if bytes.is_empty() {
            continue;
        }
        let journal: ConfirmedSequence = serde_json::from_slice(&bytes)
            .map_err(|error| index_error(&format!("invalid fold recovery journal: {error}")))?;
        raise_sequence_floor(
            conn,
            fixed_bytes(session, "invalid fold-journal session")?,
            journal.confirmed_last_seq,
        )?;
    }
    Ok(())
}

pub(crate) fn raise_sequence_floor(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    floor: u64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO session_sequence_floors(session_ref,floor) VALUES(?1,?2)
         ON CONFLICT(session_ref) DO UPDATE SET floor=MAX(floor,excluded.floor)",
        params![session, sql_u64(floor)?],
    )?;
    Ok(())
}

/// A pruned index row proves the record boundary and running digest but no
/// longer has local payload. Move each stream's floor over its highest such
/// record; retained records above that floor remain locally readable.
fn promote_pruned_floors(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    let candidates = {
        let mut statement = conn.prepare(
            "SELECT i.session_ref,i.stream,i.end_offset,i.sha_chaining,i.sha_tail
             FROM session_record_index i
             LEFT JOIN session_stream_floors f
               ON f.session_ref=i.session_ref AND f.stream=i.stream
             WHERE i.end_offset>COALESCE(f.floor,0)
               AND NOT EXISTS(
                   SELECT 1 FROM session_wal_records w
                   WHERE w.session_ref=i.session_ref AND w.seq=i.seq
               )
             ORDER BY i.session_ref,i.stream,i.seq",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)? as u64,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    let mut highest = BTreeMap::new();
    for (session, stream, end, chaining, tail) in candidates {
        highest.insert((session, stream), (end, chaining, tail));
    }
    for ((session, stream), (end, chaining, tail)) in highest {
        let session = fixed_bytes::<16>(session, "invalid record-index session")?;
        conn.execute(
            "INSERT INTO session_stream_floors(session_ref,stream,floor,sha_chaining,sha_tail)
             VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(session_ref,stream) DO UPDATE SET
               floor=excluded.floor,
               sha_chaining=excluded.sha_chaining,
               sha_tail=excluded.sha_tail
             WHERE excluded.floor>session_stream_floors.floor",
            params![session, stream, sql_u64(end)?, chaining, tail],
        )?;
    }
    Ok(())
}

/// Containers whose lease is being dropped need a durable local-ownership
/// marker. Handed-off containers and receiver-fenced containers are excluded:
/// neither is held by this computer.
fn record_dropped_lease_authority(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO session_local_authority(session_ref)
         SELECT l.session_ref FROM lease_state l
         WHERE NOT EXISTS(
             SELECT 1 FROM session_handed_off h WHERE h.session_ref=l.session_ref
         ) AND NOT EXISTS(
             SELECT 1 FROM session_hub_receiver_fences f WHERE f.session_ref=l.session_ref
         )",
        [],
    )?;
    Ok(())
}

/// Preserve the local sequence and stream history before deleting cloud rows.
/// All callers run this inside the same transaction as their clear.
pub(crate) fn preserve_local_session_state(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    raise_sequence_floors(conn)?;
    promote_pruned_floors(conn)?;
    // The clear discards cloud confirmation, not the local read floor.
    conn.execute(
        "INSERT OR IGNORE INTO session_local_only_floors(session_ref,stream)
         SELECT session_ref,stream FROM session_stream_floors WHERE floor>0",
        [],
    )?;
    record_dropped_lease_authority(conn)?;
    // Remember the loss even if a later enrollment installs a lease row before
    // the handoff job resumes. The old cloud binding can only expire now.
    conn.execute(
        "UPDATE session_hub_handoff_progress SET state='expiring',failure_code=NULL
         WHERE state IN ('in_progress','failed') AND lease_term IS NOT NULL",
        [],
    )?;
    Ok(())
}

/// Clear only cloud-route cuts. Hub rows and their child state remain usable
/// without enrollment; a hub latch marker distinguishes its row in the shared
/// `session_handed_off` table from a cloud latch.
pub(crate) fn clear_cloud_cut_coordination(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM session_cut_cancelled_floors
         WHERE cut_id IN (SELECT cut_id FROM session_cuts WHERE route<>'hub')",
        [],
    )?;
    conn.execute(
        "DELETE FROM session_cut_containers
         WHERE cut_id IN (SELECT cut_id FROM session_cuts WHERE route<>'hub')",
        [],
    )?;
    conn.execute(
        "DELETE FROM session_released_cuts
         WHERE NOT EXISTS(
             SELECT 1 FROM session_cuts c
             WHERE c.cut_id=session_released_cuts.cut_id AND c.route='hub'
         )",
        [],
    )?;
    conn.execute(
        "DELETE FROM session_handed_off
         WHERE NOT EXISTS(
             SELECT 1 FROM session_hub_latches l
             WHERE l.session_ref=session_handed_off.session_ref
         )",
        [],
    )?;
    conn.execute("DELETE FROM session_cuts WHERE route<>'hub'", [])?;
    Ok(())
}

/// Purge completion uses the same session-table classification as backup wipe,
/// but does not delete the unrelated generation backup plane.
pub(crate) fn clear_cloud_session_bookkeeping(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    for table in module_tables(conn)? {
        if is_kept_local_session_table(&table)
            || is_route_cleared_cut_table(&table)
            || BACKUP_WIPE_KEPT_TABLES.contains(&table.as_str())
            || BACKUP_WIPE_PLANE_TABLES.contains(&table.as_str())
        {
            continue;
        }
        if BACKUP_WIPE_SESSION_TABLES.contains(&table.as_str())
            || has_session_ref_column(conn, &table)?
        {
            conn.execute(&format!("DELETE FROM \"{table}\""), [])?;
        }
    }
    clear_cloud_cut_coordination(conn)
}

pub(crate) fn floor_is_local_only(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    stream: &str,
) -> rusqlite::Result<bool> {
    if !local_session_schema_ready(conn)? {
        return Ok(false);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_local_only_floors WHERE session_ref=?1 AND stream=?2)",
        params![session, stream],
        |row| row.get(0),
    )
}

fn mark_local_authority(conn: &rusqlite::Connection, session: [u8; 16]) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO session_local_authority(session_ref) VALUES(?1)",
        params![session],
    )?;
    Ok(())
}

impl EngramStore {
    /// Raise the durable allocator floor, for example after a hub import whose
    /// records retain their original sequence numbers.
    pub fn raise_session_sequence_floor(
        &self,
        session: [u8; 16],
        floor: u64,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| raise_sequence_floor(conn, session, floor))
    }

    pub fn session_sequence_floor(&self, session: [u8; 16]) -> Result<u64, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT floor FROM session_sequence_floors WHERE session_ref=?1",
                    params![session],
                    |row| row.get::<_, i64>(0),
                )
                .optional()
            })
            .map(|floor| floor.unwrap_or(0) as u64)
            .map_err(Into::into)
    }

    pub fn mark_session_local_authority(&self, session: [u8; 16]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| mark_local_authority(conn, session))
    }

    /// Append under local authority without consulting the device lease. Check
    /// cut fences and record ownership in the same transaction as the append.
    pub fn append_session_local_record(
        &self,
        session: [u8; 16],
        stream: &str,
        from_offset: u64,
        payload_len: u64,
        frame: impl Fn(u64) -> Result<Vec<u8>, String>,
    ) -> Result<DoorAppend, EngramStoreError> {
        if stream.is_empty() || stream.len() > 64 {
            return Err(EngramStoreError::InvalidData(
                "invalid session stream label".into(),
            ));
        }
        cut_admission_interleave();
        self.with_session_change(Some(session), |conn| {
            if let Some((cut_id, handed_off)) = cut_fence(conn, session)? {
                return Ok(DoorAppend::Fenced { cut_id, handed_off });
            }
            let append = append_record_conn(
                conn,
                session,
                stream,
                Some(from_offset),
                payload_len,
                &frame,
            )?;
            if matches!(append, SessionRecordAppend::Appended { .. }) {
                mark_local_authority(conn, session)?;
            }
            Ok(DoorAppend::Record(append))
        })
    }

    pub fn clear_session_local_authority(&self, session: [u8; 16]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "DELETE FROM session_local_authority WHERE session_ref=?1",
                params![session],
            )?;
            Ok(())
        })
    }

    /// Containers held under local authority, in stable order for scheduler
    /// passes that later acquire cloud leases.
    pub fn locally_held_containers(&self) -> Result<Vec<[u8; 16]>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut statement = conn.prepare(
                    "SELECT session_ref FROM session_local_authority ORDER BY session_ref",
                )?;
                let rows = statement
                    .query_map([], |row| row.get::<_, Vec<u8>>(0))?
                    .map(|row| {
                        row.and_then(|session| {
                            fixed_bytes(session, "invalid local-authority session")
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .map_err(Into::into)
    }

    pub fn session_floor_is_local_only(
        &self,
        session: [u8; 16],
        stream: &str,
    ) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| floor_is_local_only(conn, session, stream))
            .map_err(Into::into)
    }
}

use engram_core::{cut::CutItem, session_index::RunningSha256};

/// A held source range. `bytes` contains only the requested slice, but the
/// whole frozen range is checked against its index and digest.
pub struct HubSourceRange {
    pub floor: u64,
    pub chaining: [u8; 32],
    pub tail: Vec<u8>,
    pub records: Vec<(u64, u64)>,
    pub seq_head: u64,
    pub bytes: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct HubSourceCut {
    pub row: CutRow,
    pub receiver: [u8; 16],
    pub upload_state: String,
    pub objects: u64,
    pub object_count: u64,
    pub bytes: u64,
    pub manifest_sha256: Option<[u8; 32]>,
    pub sealed_key: Option<[u8; 80]>,
    pub failure_code: Option<String>,
    pub release_outcome: Option<String>,
    pub handoff: BTreeMap<String, String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct HubOutstandingDelete {
    pub cut_id: [u8; 16],
    pub name: String,
    pub chunk_token: String,
    pub complete: bool,
}

pub struct HubHandoffStep {
    pub cut_id: [u8; 16],
    pub session_ref: [u8; 16],
    pub lease_term: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubHandoffResult {
    Released,
    TakenOver,
    Expiring,
    Unavailable,
    Pending,
}

impl HubHandoffResult {
    fn state(self) -> &'static str {
        match self {
            Self::Released => "released",
            Self::TakenOver => "taken_over",
            Self::Expiring => "expiring",
            Self::Unavailable => "failed",
            Self::Pending => "in_progress",
        }
    }
}

fn cut_receiver(conn: &rusqlite::Connection, id: [u8; 16]) -> rusqlite::Result<Option<[u8; 16]>> {
    conn.query_row(
        "SELECT receiver FROM session_cuts WHERE cut_id=?1",
        params![id],
        |r| r.get::<_, Option<Vec<u8>>>(0),
    )
    .optional()?
    .flatten()
    .map(|receiver| fixed_bytes(receiver, "bad hub receiver"))
    .transpose()
}

pub(crate) fn is_hub_cut(conn: &rusqlite::Connection, id: [u8; 16]) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM session_cuts WHERE cut_id=?1 AND route='hub')",
        params![id],
        |r| r.get(0),
    )
}

fn seal_replay(
    conn: &rusqlite::Connection,
    id: [u8; 16],
    digest: [u8; 32],
    receiver: Option<[u8; 16]>,
) -> rusqlite::Result<Option<CutOutcome>> {
    let Some(row) = cut_load(conn, id)? else {
        return Ok(None);
    };
    let matches = row.local
        && row.digest == digest
        && is_hub_cut(conn, id)? == receiver.is_some()
        && cut_receiver(conn, id)? == receiver;
    Ok(Some(if matches {
        CutOutcome::Row(row)
    } else {
        CutOutcome::refused("id_reused")
    }))
}

fn sealed_reply(
    conn: &rusqlite::Connection,
    id: [u8; 16],
    outcome: CutOutcome,
) -> rusqlite::Result<SealSessionCut> {
    let cancelled_floors = if matches!(outcome, CutOutcome::Row(_)) {
        conn.query_row(
            "SELECT data FROM session_cut_cancelled_floors WHERE cut_id=?1",
            params![id],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?
        .map(|bytes| serde_json::from_slice(&bytes).map_err(|e| index_error(&e.to_string())))
        .transpose()?
        .unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok(SealSessionCut {
        outcome,
        cancelled_floors,
    })
}

fn read_source_range(
    conn: &rusqlite::Connection,
    item: &CutItem,
    seq_head: u64,
    frozen_floor: Option<u64>,
    take: std::ops::Range<u64>,
) -> rusqlite::Result<Option<HubSourceRange>> {
    let (floor, chaining, tail) =
        match retention::floor_state(conn, item.session_ref, &item.stream)? {
            Some((floor, chaining, tail)) => {
                (floor, fixed_bytes(chaining, "bad floor chaining")?, tail)
            }
            None => (0, RunningSha256::new().chaining_value(), Vec::new()),
        };
    let Some(mut hash) = RunningSha256::from_parts(chaining, &tail, floor) else {
        return Ok(None);
    };
    if frozen_floor.is_some_and(|expected| floor != expected)
        || floor > item.end_offset
        || seq_head >= i64::MAX as u64
        || (floor == 0 && chaining != RunningSha256::new().chaining_value())
    {
        return Ok(None);
    }
    // Walking the index, rather than scanning the container's other streams,
    // detects an index-only record and a missing middle record the same way.
    let mut q = conn.prepare(
        "SELECT i.seq,i.start_offset,i.end_offset,w.bytes
        FROM session_record_index i LEFT JOIN session_wal_records w
            ON w.session_ref=i.session_ref AND w.seq=i.seq
        WHERE i.session_ref=?1 AND i.stream=?2 AND i.end_offset>?3 AND i.end_offset<=?4
        ORDER BY i.seq",
    )?;
    let mut rows = q.query(params![
        item.session_ref,
        item.stream,
        sql_u64(floor)?,
        sql_u64(item.end_offset)?
    ])?;
    let mut records = Vec::new();
    let mut bytes = Vec::new();
    while let Some(row) = rows.next()? {
        let (seq, start, end) = (
            row.get::<_, u64>(0)?,
            row.get::<_, u64>(1)?,
            row.get::<_, u64>(2)?,
        );
        let Some(raw) = row.get::<_, Option<Vec<u8>>>(3)? else {
            return Ok(None);
        };
        let Ok(record) = engram_core::session_index::parse_record_frame(&raw) else {
            return Ok(None);
        };
        if start != hash.len()
            || start >= end
            || seq == 0
            || seq > seq_head
            || record.offset != start
            || record.stream != item.stream
            || record.payload.len() as u64 != end - start
        {
            return Ok(None);
        }
        hash.update(record.payload);
        records.push((seq, end));
        let from = start.max(take.start);
        let to = end.min(take.end);
        if from < to {
            bytes
                .extend_from_slice(&record.payload[(from - start) as usize..(to - start) as usize]);
        }
    }
    if hash.len() != item.end_offset || hash.finish() != item.digest {
        return Ok(None);
    }
    Ok(Some(HubSourceRange {
        floor,
        chaining,
        tail,
        records,
        seq_head,
        bytes,
    }))
}

fn hub_floor_key(item: &CutItem) -> String {
    format!("{}/{}", cut_hex(&item.session_ref), item.stream)
}

fn whole_containers(
    conn: &rusqlite::Connection,
    items: &[CutItem],
    sessions: &std::collections::BTreeSet<[u8; 16]>,
) -> rusqlite::Result<bool> {
    let mut q = conn.prepare("SELECT stream FROM session_stream_offsets WHERE session_ref=?1")?;
    for session in sessions {
        for stream in q.query_map(params![session], |r| r.get::<_, String>(0))? {
            let stream = stream?;
            if !items
                .iter()
                .any(|item| item.session_ref == *session && item.stream == stream)
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

impl EngramStore {
    pub fn session_cut_is_hub(&self, id: [u8; 16]) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| is_hub_cut(conn, id))
            .map_err(Into::into)
    }

    pub fn replay_session_seal(
        &self,
        id: [u8; 16],
        items: &[CutItem],
        receiver: Option<[u8; 16]>,
    ) -> Result<Option<SealSessionCut>, EngramStoreError> {
        let digest = engram_core::cut::items_digest(items)
            .map_err(|e| EngramStoreError::InvalidData(e.to_string()))?;
        self.inner
            .with_conn(|conn| {
                seal_replay(conn, id, digest, receiver)?
                    .map(|outcome| sealed_reply(conn, id, outcome))
                    .transpose()
            })
            .map_err(Into::into)
    }

    pub fn seal_hub_session_cut(
        &self,
        id: [u8; 16],
        items: &[CutItem],
        author: [u8; 16],
        receiver: [u8; 16],
    ) -> Result<SealSessionCut, EngramStoreError> {
        self.seal_cut_on_route(id, items, author, Some(receiver))
    }

    pub(crate) fn seal_cut_on_route(
        &self,
        id: [u8; 16],
        items: &[CutItem],
        author: [u8; 16],
        receiver: Option<[u8; 16]>,
    ) -> Result<SealSessionCut, EngramStoreError> {
        let encoded = engram_core::cut::encode_items(items)
            .map_err(|e| EngramStoreError::InvalidData(e.to_string()))?;
        let digest = engram_core::cut::items_digest(items)
            .map_err(|e| EngramStoreError::InvalidData(e.to_string()))?;
        self.with_conn_fenced(|conn| {
            let refused = |outcome| Ok(SealSessionCut { outcome, cancelled_floors: Vec::new() });
            if receiver == Some(author) {
                return refused(CutOutcome::refused("invalid_request"));
            }
            if let Some(outcome) = seal_replay(conn, id, digest, receiver)? {
                return sealed_reply(conn, id, outcome);
            }
            let sessions: std::collections::BTreeSet<_> = items.iter().map(|item| item.session_ref).collect();
            let mut hub_seq_heads = BTreeMap::new();
            let mut hub_floors = BTreeMap::new();
            if receiver.is_some() && !whole_containers(conn, items, &sessions)? {
                return refused(CutOutcome::refused("cut_container_incomplete"));
            }
            for &session in &sessions {
                if retention::has_compaction_plan(conn, session)? {
                    return refused(CutOutcome::refused("cut_trim_in_flight"));
                }
                if retention::reserving_cuts(conn, session)?.len() >= 16 {
                    return refused(CutOutcome::refused("cut_reservations_full"));
                }
                if receiver.is_some() {
                    let seq: u64 = conn.query_row(SESSION_WAL_HEAD_SQL, params![session], |r| r.get(0))?;
                    hub_seq_heads.insert(cut_hex(&session), seq);
                }
            }
            for item in items {
                let end: Option<u64> = conn.query_row("SELECT end_offset FROM session_stream_offsets WHERE session_ref=?1 AND stream=?2", params![item.session_ref, item.stream], |r| r.get(0)).optional()?;
                let fail = |code: &str| refused(CutOutcome::Refused { code: code.into(), session_ref: Some(item.session_ref), stream: Some(item.stream.clone()), end });
                if end.is_none() && (receiver.is_none() || item.end_offset != 0) {
                    return fail("cut_item_unknown");
                }
                if end.unwrap_or(0) != item.end_offset {
                    return fail("cut_end_mismatch");
                }
                if receiver.is_some() {
                    if let Some((_, chaining, tail)) = retention::indexed_state(conn, item.session_ref, &item.stream, item.end_offset)? {
                        let indexed = RunningSha256::from_parts(fixed_bytes(chaining, "bad chaining")?, &tail, item.end_offset).ok_or_else(|| index_error("bad running hash"))?;
                        if indexed.finish() != item.digest {
                            return fail("cut_digest_mismatch");
                        }
                    }
                    let seq_head = hub_seq_heads[&cut_hex(&item.session_ref)];
                    let Some(range) = read_source_range(conn, item, seq_head, None, 0..0)? else {
                        return fail("cut_range_not_local");
                    };
                    hub_floors.insert(hub_floor_key(item), range.floor);
                } else {
                    let Some((_, chaining, tail)) = retention::indexed_state(conn, item.session_ref, &item.stream, item.end_offset)? else { return fail("cut_item_unknown"); };
                    let running = RunningSha256::from_parts(fixed_bytes(chaining, "bad chaining")?, &tail, item.end_offset).ok_or_else(|| index_error("bad running hash"))?;
                    if running.finish() != item.digest {
                        return fail("cut_digest_mismatch");
                    }
                }
            }
            let row = CutRow { cut_id: id, items: encoded, digest, author, local: true, state: CutState::Pending, publish_sent: false, fenced: true, abort_requested: false, failure: None, handoff: BTreeMap::new(), takeover: BTreeMap::new(), handoff_started: false, hub_seq_heads, hub_floors };
            cut_save(conn, &row)?;
            if let Some(receiver) = receiver {
                conn.execute("UPDATE session_cuts SET route='hub',receiver=?2 WHERE cut_id=?1", params![id, receiver])?;
                conn.execute("INSERT INTO session_hub_upload_jobs(cut_id,state,object_count) VALUES(?1,'queued',?2)", params![id, items.len() + 1])?;
            }
            for session in sessions {
                conn.execute("INSERT INTO session_cut_containers(cut_id,session_ref) VALUES(?1,?2)", params![id,session])?;
            }
            let cancelled_floors = retention::cancel_unplanned_floors(conn, items)?;
            conn.execute("INSERT INTO session_cut_cancelled_floors(cut_id,data) VALUES(?1,?2)", params![id,serde_json::to_vec(&cancelled_floors).map_err(|e| index_error(&e.to_string()))?])?;
            Ok(SealSessionCut { outcome: CutOutcome::Row(row), cancelled_floors })
        })
    }

    pub fn read_hub_source_range(
        &self,
        row: &CutRow,
        item: &CutItem,
        take: std::ops::Range<u64>,
    ) -> Result<Option<HubSourceRange>, EngramStoreError> {
        let seq_head = row
            .hub_seq_heads
            .get(&cut_hex(&item.session_ref))
            .copied()
            .ok_or_else(|| EngramStoreError::InvalidData("missing hub freeze sequence".into()))?;
        // A later lifecycle clear can promote the local floor over pruned
        // bytes. That must not silently shorten the source's sealed range.
        let floor = row
            .hub_floors
            .get(&hub_floor_key(item))
            .copied()
            .ok_or_else(|| EngramStoreError::InvalidData("missing hub freeze floor".into()))?;
        self.inner
            .with_conn(|conn| read_source_range(conn, item, seq_head, Some(floor), take))
            .map_err(Into::into)
    }

    /// Reread a bounded piece of a verified range during upload. Each sequence
    /// and record boundary comes from the pre-check's local range walk.
    pub fn read_hub_source_frame(
        &self,
        session_ref: [u8; 16],
        stream: &str,
        floor: u64,
        records: &[(u64, u64)],
        take: std::ops::Range<u64>,
    ) -> Result<Option<Vec<u8>>, EngramStoreError> {
        if take.start < floor
            || take.end > records.last().map_or(floor, |&(_, end)| end)
            || take.start > take.end
        {
            return Ok(None);
        }
        self.inner
            .with_conn(|conn| {
                let mut q = conn.prepare(
                    "SELECT bytes FROM session_wal_records WHERE session_ref=?1 AND seq=?2",
                )?;
                let first = records.partition_point(|&(_, end)| end <= take.start);
                let mut start = first.checked_sub(1).map_or(floor, |i| records[i].1);
                let mut out = Vec::new();
                for &(seq, end) in &records[first..] {
                    if start >= take.end {
                        break;
                    }
                    let raw: Option<Vec<u8>> = q
                        .query_row(params![session_ref, sql_u64(seq)?], |r| r.get(0))
                        .optional()?;
                    let Some(raw) = raw else {
                        return Ok(None);
                    };
                    let Ok(record) = engram_core::session_index::parse_record_frame(&raw) else {
                        return Ok(None);
                    };
                    if end <= start
                        || record.stream != stream
                        || record.offset != start
                        || record.payload.len() as u64 != end - start
                    {
                        return Ok(None);
                    }
                    let from = start.max(take.start);
                    let to = end.min(take.end);
                    out.extend_from_slice(
                        &record.payload[(from - start) as usize..(to - start) as usize],
                    );
                    start = end;
                }
                Ok((out.len() as u64 == take.end - take.start).then_some(out))
            })
            .map_err(Into::into)
    }
}

fn cut_rows(conn: &rusqlite::Connection, route: &str) -> rusqlite::Result<Vec<CutRow>> {
    let mut q = conn.prepare("SELECT data FROM session_cuts WHERE route=?1 ORDER BY cut_id")?;
    let rows = q
        .query_map(params![route], |r| {
            let data: Vec<u8> = r.get(0)?;
            serde_json::from_slice(&data).map_err(|e| index_error(&e.to_string()))
        })?
        .collect();
    rows
}

fn source_cut(conn: &rusqlite::Connection, row: CutRow) -> rusqlite::Result<Option<HubSourceCut>> {
    if !row.local {
        return Ok(None);
    }
    let Some(receiver) = cut_receiver(conn, row.cut_id)? else {
        return Ok(None);
    };
    let mut handoff_q = conn.prepare("SELECT session_ref,state,failure_code FROM session_hub_handoff_progress WHERE cut_id=?1 ORDER BY session_ref")?;
    let handoff = handoff_q
        .query_map(params![row.cut_id], |r| {
            let session = r.get::<_, Vec<u8>>(0)?;
            let state: String = r.get(1)?;
            let code: Option<String> = r.get(2)?;
            Ok((
                cut_hex(&session),
                code.filter(|_| state == "failed")
                    .map_or(state, |v| format!("failed:{v}")),
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let id = row.cut_id;
    conn.query_row("SELECT state,objects,object_count,bytes,manifest_sha256,sealed_key,failure_code,release_outcome FROM session_hub_upload_jobs WHERE cut_id=?1", params![id], |r| {
        let hash = r.get::<_, Option<Vec<u8>>>(4)?;
        let key = r.get::<_, Option<Vec<u8>>>(5)?;
        Ok(HubSourceCut {
            row, receiver, handoff, upload_state: r.get(0)?, objects: r.get(1)?, object_count: r.get(2)?, bytes: r.get(3)?,
            manifest_sha256: hash.map(|v| fixed_bytes(v, "bad hub manifest hash")).transpose()?,
            sealed_key: key.map(|v| fixed_bytes(v, "bad hub sealed key")).transpose()?,
            failure_code: r.get(6)?, release_outcome: r.get(7)?,
        })
    }).optional()
}

fn pending_source(conn: &rusqlite::Connection, id: [u8; 16]) -> rusqlite::Result<Option<CutRow>> {
    if !is_hub_cut(conn, id)? {
        return Ok(None);
    }
    Ok(cut_load(conn, id)?
        .filter(|row| row.local && row.state == CutState::Pending && !row.abort_requested))
}

fn queue_source_deletes(
    conn: &rusqlite::Connection,
    id: [u8; 16],
    held: bool,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO session_hub_outstanding_deletes(cut_id,name,chunk_token,complete,held)
         SELECT cut_id,name,chunk_token,complete,?2 FROM session_hub_object_tokens WHERE cut_id=?1
         ON CONFLICT(cut_id,name,chunk_token) DO NOTHING",
        params![id, held],
    )?;
    Ok(())
}

fn drop_source_reservation(conn: &rusqlite::Connection, id: [u8; 16]) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM session_cut_containers WHERE cut_id=?1",
        params![id],
    )?;
    Ok(())
}

fn abort_source(conn: &rusqlite::Connection, row: &mut CutRow, held: bool) -> rusqlite::Result<()> {
    if row.abort_requested {
        return Ok(());
    }
    // Keep a failed cut marked failed after cleanup is requested, so
    // `cut.status` still reports why the upload failed to the agent-move
    // service (Entorhinal) that started the move.
    if row.state != CutState::Failed {
        row.state = CutState::Aborted;
    }
    row.abort_requested = true;
    row.fenced = false;
    cut_save(conn, row)?;
    drop_source_reservation(conn, row.cut_id)?;
    // Failure cleanup may already have deleted these tokens. Do not enqueue
    // them again or disturb any outstanding rows from that attempt.
    if row.state != CutState::Failed {
        queue_source_deletes(conn, row.cut_id, held)?;
    }
    Ok(())
}

fn latch_source(
    conn: &rusqlite::Connection,
    row: &mut CutRow,
    check_lease: bool,
) -> rusqlite::Result<()> {
    if row.handoff_started {
        return Ok(());
    }
    for session in cut_items(row)?
        .into_iter()
        .map(|item| item.session_ref)
        .collect::<BTreeSet<_>>()
    {
        conn.execute(
            "INSERT INTO session_handed_off(session_ref,cut_id) VALUES(?1,?2)
             ON CONFLICT(session_ref) DO UPDATE SET cut_id=excluded.cut_id",
            params![session, row.cut_id],
        )?;
        conn.execute(
            "INSERT INTO session_hub_latches(session_ref,cut_id) VALUES(?1,?2)
             ON CONFLICT(session_ref) DO UPDATE SET cut_id=excluded.cut_id",
            params![session, row.cut_id],
        )?;
        conn.execute(
            "DELETE FROM session_accepted_hub_imports WHERE session_ref=?1",
            params![session],
        )?;
        conn.execute(
            "INSERT INTO session_hub_handoff_progress(cut_id,session_ref,state,lease_term)
             VALUES(?1,?2,?3,CASE WHEN ?4 THEN
                (SELECT classification_term FROM lease_state WHERE session_ref=?2) END)",
            params![
                row.cut_id,
                session,
                if check_lease {
                    "in_progress"
                } else {
                    "released"
                },
                check_lease
            ],
        )?;
    }
    row.handoff_started = true;
    row.fenced = false;
    cut_save(conn, row)
}

fn fail_source(conn: &rusqlite::Connection, id: [u8; 16], code: &str) -> rusqlite::Result<()> {
    let Some(mut row) = pending_source(conn, id)? else {
        return Ok(());
    };
    queue_source_deletes(conn, id, false)?;
    conn.execute(
        "UPDATE session_hub_upload_jobs SET state='failed',failure_code=?2 WHERE cut_id=?1",
        params![id, code],
    )?;
    row.state = CutState::Failed;
    row.fenced = false;
    cut_save(conn, &row)?;
    drop_source_reservation(conn, id)
}

impl EngramStore {
    pub fn cloud_session_cuts(&self) -> Result<Vec<CutRow>, EngramStoreError> {
        self.inner
            .with_conn(|conn| cut_rows(conn, "cloud"))
            .map_err(Into::into)
    }

    pub fn hub_source_cuts(&self) -> Result<Vec<HubSourceCut>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                let mut sources = Vec::new();
                for row in cut_rows(conn, "hub")? {
                    sources.extend(source_cut(conn, row)?);
                }
                Ok(sources)
            })
            .map_err(Into::into)
    }

    pub fn hub_source_cut(&self, id: [u8; 16]) -> Result<Option<HubSourceCut>, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                if !is_hub_cut(conn, id)? {
                    return Ok(None);
                }
                cut_load(conn, id)?
                    .map(|row| source_cut(conn, row))
                    .transpose()
                    .map(Option::flatten)
            })
            .map_err(Into::into)
    }

    pub fn hub_source_upload_pending(&self, id: [u8; 16]) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| Ok(pending_source(conn, id)?.is_some()))
            .map_err(Into::into)
    }

    pub fn recover_hub_source_uploads(&self) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            for row in cut_rows(conn, "hub")? {
                if row.local && row.state == CutState::Pending {
                    fail_source(conn, row.cut_id, "cut_upload_interrupted")?;
                }
            }
            conn.execute(
                "UPDATE session_hub_outstanding_deletes SET held=0 WHERE held=1",
                [],
            )?;
            Ok(())
        })
    }

    pub fn fail_hub_source_upload(&self, id: [u8; 16], code: &str) -> Result<(), EngramStoreError> {
        self.with_session_change(None, |conn| fail_source(conn, id, code))
    }

    pub fn abort_hub_source(
        &self,
        id: [u8; 16],
        upload_live: bool,
    ) -> Result<CutOutcome, EngramStoreError> {
        self.with_session_change(None, |conn| {
            let Some(mut row) = cut_load(conn, id)?.filter(|row| row.local) else {
                return Ok(CutOutcome::refused("not_found"));
            };
            if !is_hub_cut(conn, id)? {
                return Ok(CutOutcome::refused("not_found"));
            }
            if row.handoff_started {
                return Ok(CutOutcome::refused("cut_handoff_started"));
            }
            let held = upload_live && row.state == CutState::Pending;
            abort_source(conn, &mut row, held)?;
            Ok(CutOutcome::Row(row))
        })
    }

    pub fn unhold_hub_source_deletes(&self, id: [u8; 16]) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE session_hub_outstanding_deletes SET held=0 WHERE cut_id=?1 AND held=1",
                params![id],
            )?;
            Ok(())
        })
    }

    pub fn start_hub_source_handoff(
        &self,
        id: [u8; 16],
        check_lease: bool,
    ) -> Result<CutOutcome, EngramStoreError> {
        self.with_session_change(None, |conn| {
            let Some(mut row) = cut_load(conn, id)?.filter(|row| row.local) else {
                return Ok(CutOutcome::refused("not_found"));
            };
            if !is_hub_cut(conn, id)? {
                return Ok(CutOutcome::refused("not_found"));
            }
            if row.state != CutState::Published {
                return Ok(CutOutcome::refused("cut_not_published"));
            }
            latch_source(conn, &mut row, check_lease)?;
            Ok(CutOutcome::Row(row))
        })
    }

    pub fn release_hub_source(
        &self,
        id: [u8; 16],
        check_lease: bool,
        upload_live: bool,
    ) -> Result<CutOutcome, EngramStoreError> {
        self.with_session_change(None, |conn| {
            let Some(mut row) = cut_load(conn, id)?.filter(|row| row.local) else {
                return Ok(CutOutcome::refused("not_found"));
            };
            if !is_hub_cut(conn, id)? {
                return Ok(CutOutcome::refused("not_found"));
            }
            if row.state != CutState::Published {
                let held = upload_live && row.state == CutState::Pending;
                abort_source(conn, &mut row, held)?;
            } else {
                latch_source(conn, &mut row, check_lease)?;
                if conn.execute(
                    "UPDATE session_hub_upload_jobs SET release_outcome='published' WHERE cut_id=?1 AND release_outcome IS NULL",
                    params![id],
                )? == 1 {
                    drop_source_reservation(conn, id)?;
                    queue_source_deletes(conn, id, false)?;
                }
            }
            Ok(CutOutcome::Row(row))
        })
    }

    pub fn pending_hub_handoffs(&self) -> Result<Vec<HubHandoffStep>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            let mut q = conn.prepare("SELECT cut_id,session_ref,lease_term FROM session_hub_handoff_progress WHERE state IN ('in_progress','failed') ORDER BY cut_id,session_ref")?;
            let steps = q.query_map([], |r| Ok(HubHandoffStep {
                cut_id: fixed_bytes(r.get(0)?, "bad hub handoff cut id")?,
                session_ref: fixed_bytes(r.get(1)?, "bad hub handoff session ref")?,
                lease_term: r.get(2)?,
            }))?.collect();
            steps
        }).map_err(Into::into)
    }

    pub fn hub_handoff_pending(&self, step: &HubHandoffStep) -> Result<bool, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM session_hub_handoff_progress
             WHERE cut_id=?1 AND session_ref=?2 AND state IN ('in_progress','failed'))",
                    params![step.cut_id, step.session_ref],
                    |r| r.get(0),
                )
            })
            .map_err(Into::into)
    }

    pub fn record_hub_handoff_result(
        &self,
        step: &HubHandoffStep,
        result: HubHandoffResult,
    ) -> Result<(), EngramStoreError> {
        self.with_session_change(Some(step.session_ref), |conn| {
            let updated = conn.execute(
                "UPDATE session_hub_handoff_progress SET state=?3,failure_code=?4
                 WHERE cut_id=?1 AND session_ref=?2 AND state IN ('in_progress','failed')",
                params![step.cut_id, step.session_ref, result.state(), (result == HubHandoffResult::Unavailable).then_some("unavailable")],
            )?;
            if updated != 0 && matches!(result, HubHandoffResult::Released | HubHandoffResult::TakenOver) {
                // Close the local authority only for the term this job recorded.
                let closed = conn.execute(
                    "UPDATE lease_state SET state='local_only',acquire_id=NULL,renewal_deadline_unix_ms=NULL,loss_cause=?3
                     WHERE session_ref=?1 AND classification_term=?2",
                    params![step.session_ref, step.lease_term, if result == HubHandoffResult::TakenOver { "foreign_holder" } else { "expired" }],
                )?;
                if closed != 0 {
                    clear_session_authority_v3_rows(conn, Some(step.session_ref))?;
                }
            }
            Ok(())
        })
    }

    pub fn record_hub_source_token(
        &self,
        id: [u8; 16],
        name: &str,
        token: &str,
    ) -> Result<bool, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if pending_source(conn, id)?.is_none() {
                return Ok(false);
            }
            conn.execute(
                "INSERT INTO session_hub_object_tokens(cut_id,name,chunk_token) VALUES(?1,?2,?3)",
                params![id, name, token],
            )?;
            Ok(true)
        })
    }

    pub fn record_hub_source_chunk(
        &self,
        id: [u8; 16],
        name: &str,
        bytes: u64,
    ) -> Result<bool, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if pending_source(conn, id)?.is_none() { return Ok(false); }
            if conn.execute("UPDATE session_hub_object_tokens SET bytes=bytes+?3 WHERE cut_id=?1 AND name=?2 AND complete=0", params![id,name,sql_u64(bytes)?])? != 1 {
                return Err(index_error("hub upload chunk has no live object token"));
            }
            conn.execute("UPDATE session_hub_upload_jobs SET state='uploading',bytes=bytes+?2 WHERE cut_id=?1", params![id,sql_u64(bytes)?])?;
            Ok(true)
        })
    }

    pub fn complete_hub_source_object(
        &self,
        id: [u8; 16],
        name: &str,
    ) -> Result<bool, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            if pending_source(conn, id)?.is_none() { return Ok(false); }
            if conn.execute("UPDATE session_hub_object_tokens SET complete=1 WHERE cut_id=?1 AND name=?2 AND complete=0 AND bytes>0", params![id,name])? != 1 {
                return Err(index_error("hub upload completion has no live object token"));
            }
            conn.execute("UPDATE session_hub_upload_jobs SET objects=objects+1 WHERE cut_id=?1", params![id])?;
            Ok(true)
        })
    }

    pub fn finish_hub_source_upload(
        &self,
        id: [u8; 16],
        hash: [u8; 32],
        key: [u8; 80],
    ) -> Result<bool, EngramStoreError> {
        self.with_conn_fenced(|conn| {
            let Some(mut row) = pending_source(conn, id)? else { return Ok(false); };
            if conn.execute("UPDATE session_hub_upload_jobs SET manifest_sha256=?2,sealed_key=?3 WHERE cut_id=?1 AND objects=object_count AND manifest_sha256 IS NULL", params![id,hash,key.as_slice()])? != 1 {
                return Err(index_error("hub upload cannot seal before every object completes"));
            }
            // `Published` is the shared store state for a completed source
            // manifest; the hub door renders it as `sealed`.
            row.state = CutState::Published;
            cut_save(conn, &row)?;
            Ok(true)
        })
    }

    pub fn hub_outstanding_deletes(&self) -> Result<Vec<HubOutstandingDelete>, EngramStoreError> {
        self.inner.with_conn(|conn| {
            let mut q = conn.prepare("SELECT cut_id,name,chunk_token,complete FROM session_hub_outstanding_deletes WHERE held=0 ORDER BY cut_id,name,chunk_token")?;
            let deletes = q.query_map([], |r| Ok(HubOutstandingDelete {
                cut_id: fixed_bytes(r.get(0)?, "bad hub delete cut id")?, name: r.get(1)?, chunk_token: r.get(2)?, complete: r.get(3)?,
            }))?.collect();
            deletes
        }).map_err(Into::into)
    }

    pub fn hub_outstanding_delete_count(&self) -> Result<u64, EngramStoreError> {
        self.inner
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM session_hub_outstanding_deletes",
                    [],
                    |r| r.get(0),
                )
            })
            .map_err(Into::into)
    }

    pub fn complete_hub_outstanding_delete(
        &self,
        delete: &HubOutstandingDelete,
    ) -> Result<(), EngramStoreError> {
        self.with_conn_fenced(|conn| {
            conn.execute("DELETE FROM session_hub_outstanding_deletes WHERE cut_id=?1 AND name=?2 AND chunk_token=?3 AND held=0", params![delete.cut_id,delete.name,delete.chunk_token])?;
            Ok(())
        })
    }

    /// Only the fold/commit signer uses this set: hub reservations protect
    /// local bytes and must never appear in a signed cloud commit.
    pub fn session_cloud_commit_reservations(
        &self,
        session: [u8; 16],
    ) -> Result<std::collections::BTreeSet<[u8; 16]>, EngramStoreError> {
        self.inner
            .with_conn(|conn| retention::cloud_commit_reservations(conn, session))
            .map_err(Into::into)
    }
}

pub(crate) fn local_hub_reservations(
    conn: &rusqlite::Connection,
    session: [u8; 16],
) -> rusqlite::Result<Vec<[u8; 16]>> {
    let mut q = conn.prepare("SELECT cut_id FROM session_cut_containers i JOIN session_cuts c USING(cut_id) WHERE i.session_ref=?1 AND c.route='hub'")?;
    let ids = q
        .query_map(params![session], |r| {
            fixed_bytes(r.get(0)?, "bad hub reservation cut id")
        })?
        .collect();
    ids
}

pub(crate) fn prune_uploaded_wal(
    conn: &rusqlite::Connection,
    session: [u8; 16],
    retention_floor: u64,
) -> rusqlite::Result<()> {
    if !local_session_schema_ready(conn)? {
        // Historical stores can complete an older fold before the hub schema
        // exists. That schema could not have installed a payload pin yet.
        conn.execute(
            "DELETE FROM session_wal_records WHERE session_ref=?1 AND seq<?2",
            params![session, sql_u64(retention_floor)?],
        )?;
        return Ok(());
    }
    // A pending hub cut covers every nonempty stream in its fenced container.
    // Only post-floor records belong to the cut; lower payloads may still be
    // pruned by ordinary folds. The upload commit saves the manifest hash and
    // sealed key, ending the payload pin without dropping the trim reservation.
    conn.execute(
        "DELETE FROM session_wal_records AS w WHERE w.session_ref=?1 AND w.seq<?2
        AND NOT EXISTS (
            SELECT 1 FROM session_cut_containers i JOIN session_hub_upload_jobs j USING(cut_id)
            JOIN session_record_index r ON r.session_ref=i.session_ref AND r.seq=w.seq
            LEFT JOIN session_stream_floors f ON f.session_ref=r.session_ref AND f.stream=r.stream
            WHERE i.session_ref=w.session_ref AND j.manifest_sha256 IS NULL AND j.state<>'failed'
                AND r.end_offset>COALESCE(f.floor,0)
        )",
        params![session, sql_u64(retention_floor)?],
    )?;
    Ok(())
}
