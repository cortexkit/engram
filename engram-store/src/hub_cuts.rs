//! Local session ownership and hub-cut persistence.
//!
//! Cloud enrollment is optional for locally held sessions. The tables here keep
//! the local WAL usable when cloud bookkeeping is cleared, and keep hub moves
//! independent of that cloud lifecycle.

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
    record_dropped_lease_authority(conn)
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
